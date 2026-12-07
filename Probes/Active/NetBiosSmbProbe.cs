using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// NetBIOS-NS (137/UDP NBSTAT + 1 tekrar deneme) ve SMB2 / NTLMSSP Challenge (445/TCP) salt-okunur bilgisayar kimlik modülü (G11, G12c).
/// KESİN KURAL: Oturum açma (NTLMSSP_AUTH Type 3) kesinlikle gönderilmez; yalnızca SMB2 Negotiate (DialectRevision)
/// ve NTLMSSP_CHALLENGE (Type 2) okunup soket anında kapatılır.
/// </summary>
public sealed class NetBiosSmbProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 137, 445 };
    private static readonly byte[] NtlmSignature = "NTLMSSP\0"u8.ToArray();

    public string ProtocolName => "NetBIOS & SMB";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableNetBiosSmb &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        if (!IPAddress.TryParse(device.IpAddress, out var ip))
            return;

        await QueryNetBiosNodeStatusAsync(device, ip, Math.Min(config.SocketTimeoutMs, 800), onLog, cancellationToken);
        await QuerySmb2NtlmChallengeAsync(device, ip, config.SocketTimeoutMs, onLog, cancellationToken);
    }

    private static async Task QueryNetBiosNodeStatusAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        // İlk pakete yanıt gelmezse 1 kez tekrar dene (UDP güvenilirliği + G11 GROUP <00> okuma)
        for (int attempt = 0; attempt < 2; attempt++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var udp = new UdpClient(AddressFamily.InterNetwork);
                byte[] req = BuildNbstatWildcardPacket((ushort)Random.Shared.Next(1, 65530));
                await udp.SendAsync(req, new IPEndPoint(ip, 137), ct);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                cts.CancelAfter(attempt == 0 ? timeoutMs : Math.Min(timeoutMs, 550));

                var res = await udp.ReceiveAsync(cts.Token);
                if (!TryParseNbstatResponse(res.Buffer, out var computerName, out var workgroup, out var hasFileServer, out var unitMac))
                    return;

                device.AddOpenPort(137);
                device.AddProtocol("NetBIOS-NS");

                if (!string.IsNullOrWhiteSpace(computerName))
                {
                    device.NetBiosName = computerName;
                    device.SetFinding("NetBIOS-NS", "Bilgisayar Adı (<00>)", computerName);
                }

                // G11: NBSTAT GROUP (<00>) bayraklı gerçek Workgroup/Domain adı
                if (!string.IsNullOrWhiteSpace(workgroup))
                {
                    device.WorkgroupOrDomain = workgroup;
                    device.SetFinding("NetBIOS-NS", "Workgroup / Domain (GROUP <00>)", workgroup);
                }

                device.SetFinding("NetBIOS-NS", "Servis Tipleri", hasFileServer ? "Workstation (<00>), File Server (<20>)" : "Workstation (<00>)");

                if (!string.IsNullOrWhiteSpace(unitMac) && unitMac != "00:00:00:00:00:00")
                {
                    device.SetFinding("NetBIOS-NS", "Adapter Unit ID (MAC)", unitMac);
                    if (string.IsNullOrWhiteSpace(device.MacAddress))
                        device.MacAddress = unitMac;
                }

                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "NetBIOS-NS",
                    Message = $"{device.IpAddress}:137 NetBIOS adı okundu: {computerName} (Workgroup: {workgroup})."
                });
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (SocketException)
            {
                // ICMP Port Unreachable -> tekrar denemeye gerek yok
                return;
            }
            catch
            {
                // İlk deneme zaman aşımı -> 1 kez tekrar dene
            }
        }
    }

    private static byte[] BuildNbstatWildcardPacket(ushort txId)
    {
        byte[] packet = new byte[50];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2, 2), 0x0000);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(4, 2), 0x0001);

        packet[12] = 0x20;
        Encoding.ASCII.GetBytes("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").CopyTo(packet.AsSpan(13, 32));
        packet[45] = 0x00;

        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(46, 2), 0x0021);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(48, 2), 0x0001);
        return packet;
    }

    private static bool TryParseNbstatResponse(
        ReadOnlySpan<byte> buf,
        out string computerName,
        out string workgroup,
        out bool hasFileServer,
        out string unitMac)
    {
        computerName = string.Empty;
        workgroup = string.Empty;
        hasFileServer = false;
        unitMac = string.Empty;

        if (buf.Length < 57)
            return false;

        int anCount = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(6, 2));
        if (anCount < 1)
            return false;

        int offset = 12;
        while (offset < buf.Length && buf[offset] != 0)
        {
            if ((buf[offset] & 0xC0) == 0xC0)
            {
                offset += 2;
                goto AfterName;
            }
            offset += 1 + buf[offset];
        }
        offset++;

    AfterName:
        if (offset + 11 > buf.Length)
            return false;

        ushort rType = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(offset, 2));
        ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(offset + 8, 2));
        offset += 10;

        if (rType != 0x0021 || offset + rdLen > buf.Length || rdLen < 1)
            return false;

        int numNames = buf[offset];
        offset++;

        for (int i = 0; i < numNames && offset + 18 <= buf.Length; i++)
        {
            string rawName = Encoding.ASCII.GetString(buf.Slice(offset, 15)).Trim();
            byte suffix = buf[offset + 15];
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(offset + 16, 2));
            bool isGroup = (flags & 0x8000) != 0;

            if (!string.IsNullOrWhiteSpace(rawName))
            {
                if (!isGroup && suffix == 0x00 && string.IsNullOrWhiteSpace(computerName))
                    computerName = rawName;
                else if (isGroup && suffix == 0x00 && string.IsNullOrWhiteSpace(workgroup))
                    workgroup = rawName;
                else if (!isGroup && suffix == 0x20)
                    hasFileServer = true;
            }

            offset += 18;
        }

        if (offset + 6 <= buf.Length)
        {
            unitMac = string.Join(":", buf.Slice(offset, 6).ToArray().Select(b => b.ToString("X2")));
        }

        return !string.IsNullOrWhiteSpace(computerName) || !string.IsNullOrWhiteSpace(workgroup);
    }

    private static async Task QuerySmb2NtlmChallengeAsync(
        DiscoveredDevice device,
        IPAddress ip,
        int timeoutMs,
        Action<LogEntry> onLog,
        CancellationToken ct)
    {
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        connectCts.CancelAfter(Math.Min(timeoutMs, 900));

        try
        {
            await tcp.ConnectAsync(ip, 445, connectCts.Token);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            device.AddFilteredPort(445);
            return;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            device.AddClosedPort(445);
            return;
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.TimedOut)
        {
            device.AddFilteredPort(445);
            return;
        }
        catch
        {
            return;
        }

        device.AddOpenPort(445);
        device.AddProtocol("SMB (445)");

        try
        {
            var stream = tcp.GetStream();
            using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            ioCts.CancelAfter(Math.Clamp(timeoutMs + 400, 1000, 2000));

            // 1) SMB2 Negotiate Request gönder ve gerçek SMB sürümünü (DialectRevision) oku (G12c)
            byte[] negPacket = FrameNetBiosSession(BuildSmb2NegotiateRequest());
            await stream.WriteAsync(negPacket, ioCts.Token);

            byte[]? negResp = await ReadNetBiosFrameAsync(stream, ioCts.Token);
            if (negResp is null || negResp.Length < 64 || negResp[0] != 0xFE || negResp[1] != (byte)'S')
            {
                device.SetFinding("SMB / NTLMSSP", "SMB Durumu", "Port 445 Açık (SMB1 veya Özel Sunucu)");
                return;
            }

            if (TryParseSmb2NegotiateDialect(negResp, out var dialectLabel))
            {
                device.SetFinding("SMB / NTLMSSP", "SMB Sürümü (Dialect)", dialectLabel);
            }

            // 2) Oturum açmadan yalnızca NTLMSSP_NEGOTIATE (Type 1) içeren SMB2 SessionSetup gönder
            byte[] sessSetupPacket = FrameNetBiosSession(BuildSmb2SessionSetupType1Request());
            await stream.WriteAsync(sessSetupPacket, ioCts.Token);

            byte[]? challengeResp = await ReadNetBiosFrameAsync(stream, ioCts.Token);
            if (challengeResp is not null && TryParseNtlmChallenge(challengeResp, out var info))
            {
                if (info.IsSamba)
                    device.SetFinding("SMB / NTLMSSP", "SMB Sunucu Türü", "Samba (Linux / Gömülü)");

                if (!string.IsNullOrWhiteSpace(info.NbComputer))
                {
                    if (string.IsNullOrWhiteSpace(device.NetBiosName))
                        device.NetBiosName = info.NbComputer;
                    device.SetFinding("SMB / NTLMSSP", "NetBIOS Bilgisayar Adı", info.NbComputer);
                }

                // G11: NTLM NetBIOS domain adı bilgisayar adıyla aynıysa (tekil makine hedef adı) Workgroup sütununa yazma!
                if (!string.IsNullOrWhiteSpace(info.NbDomain))
                {
                    bool sameAsComputer = !string.IsNullOrWhiteSpace(info.NbComputer) &&
                                          string.Equals(info.NbDomain, info.NbComputer, StringComparison.OrdinalIgnoreCase);

                    if (sameAsComputer)
                    {
                        device.SetFinding("SMB / NTLMSSP", "NTLM Hedef Adı (Yerel Makine)", info.NbDomain);
                    }
                    else
                    {
                        if (string.IsNullOrWhiteSpace(device.WorkgroupOrDomain))
                            device.WorkgroupOrDomain = info.NbDomain;
                        device.SetFinding("SMB / NTLMSSP", "NetBIOS Domain / Workgroup", info.NbDomain);
                    }
                }

                if (!string.IsNullOrWhiteSpace(info.DnsComputer))
                    device.SetFinding("SMB / NTLMSSP", "DNS Bilgisayar Adı", info.DnsComputer);

                if (!string.IsNullOrWhiteSpace(info.DnsDomain) &&
                    !string.Equals(info.DnsDomain, info.DnsComputer, StringComparison.OrdinalIgnoreCase))
                {
                    device.SetFinding("SMB / NTLMSSP", "DNS Domain Adı", info.DnsDomain);
                }

                if (!string.IsNullOrWhiteSpace(info.OsVersionText))
                    device.SetFinding("SMB / NTLMSSP", "Windows Sürümü", info.OsVersionText);

                onLog(new LogEntry
                {
                    Severity = LogSeverity.Success,
                    Module = "SMB/NTLMSSP",
                    Message = $"{device.IpAddress}:445 NTLMSSP Challenge okundu: {info.NbComputer} ({info.OsVersionText})."
                });
            }
            else
            {
                device.SetFinding("SMB / NTLMSSP", "SMB Durumu", "SMB2/3 Aktif");
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            device.SetFinding("SMB / NTLMSSP", "SMB Durumu", "Port 445 Açık");
        }
    }

    /// <summary>
    /// SMB2 Negotiate Response paketinden DialectRevision (offset 64 + 4 = 68) değerini okur (G12c).
    /// </summary>
    public static bool TryParseSmb2NegotiateDialect(ReadOnlySpan<byte> smb2Resp, out string dialectLabel)
    {
        dialectLabel = string.Empty;
        // 64B SMB2 Header + StructureSize(2) + SecurityMode(2) + DialectRevision(2) = en az 70 bayt
        if (smb2Resp.Length < 70 || smb2Resp[0] != 0xFE || smb2Resp[1] != (byte)'S' || smb2Resp[2] != (byte)'M' || smb2Resp[3] != (byte)'B')
            return false;

        ushort dialect = BinaryPrimitives.ReadUInt16LittleEndian(smb2Resp.Slice(68, 2));
        dialectLabel = dialect switch
        {
            0x0202 => "SMB 2.0.2 (0x0202)",
            0x0210 => "SMB 2.1 (0x0210)",
            0x0300 => "SMB 3.0 (0x0300)",
            0x0302 => "SMB 3.0.2 (0x0302)",
            0x0311 => "SMB 3.1.1 (0x0311)",
            0x02FF => "SMB 2.x (0x02FF)",
            _ => $"SMB2 Dialect 0x{dialect:X4}"
        };
        return true;
    }

    private static byte[] FrameNetBiosSession(byte[] smbPayload)
    {
        byte[] framed = new byte[4 + smbPayload.Length];
        BinaryPrimitives.WriteUInt32BigEndian(framed.AsSpan(0, 4), (uint)smbPayload.Length & 0x00FFFFFF);
        Buffer.BlockCopy(smbPayload, 0, framed, 4, smbPayload.Length);
        return framed;
    }

    private static async Task<byte[]?> ReadNetBiosFrameAsync(NetworkStream stream, CancellationToken ct)
    {
        byte[] hdr = new byte[4];
        if (!await ReadExactAsync(stream, hdr, ct))
            return null;

        int len = (hdr[1] << 16) | (hdr[2] << 8) | hdr[3];
        if (len <= 0 || len > 65536)
            return null;

        byte[] body = new byte[len];
        return await ReadExactAsync(stream, body, ct) ? body : null;
    }

    private static async Task<bool> ReadExactAsync(NetworkStream stream, byte[] buf, CancellationToken ct)
    {
        int total = 0;
        while (total < buf.Length)
        {
            int n = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), ct);
            if (n <= 0)
                return false;
            total += n;
        }
        return true;
    }

    private static byte[] BuildSmb2NegotiateRequest()
    {
        byte[] buf = new byte[108];
        buf[0] = 0xFE;
        buf[1] = (byte)'S';
        buf[2] = (byte)'M';
        buf[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4, 2), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 0);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(14, 2), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(24, 8), 0);

        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(64, 2), 36);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(66, 2), 4);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(68, 2), 1);
        Random.Shared.NextBytes(buf.AsSpan(76, 16));

        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(100, 2), 0x0202);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(102, 2), 0x0210);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(104, 2), 0x0300);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(106, 2), 0x0302);
        return buf;
    }

    private static byte[] BuildSmb2SessionSetupType1Request()
    {
        byte[] ntlmType1 = new byte[32];
        NtlmSignature.CopyTo(ntlmType1.AsSpan(0, 8));
        BinaryPrimitives.WriteUInt32LittleEndian(ntlmType1.AsSpan(8, 4), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(ntlmType1.AsSpan(12, 4), 0x62888205);

        byte[] spnegoPrefix =
        {
            0x60, 0x48, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02,
            0xA0, 0x3E, 0x30, 0x3C, 0xA0, 0x0E, 0x30, 0x0C, 0x06, 0x0A,
            0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
            0xA2, 0x2A, 0x04, 0x28
        };

        byte[] ntlm40 = new byte[40];
        Buffer.BlockCopy(ntlmType1, 0, ntlm40, 0, 32);
        ntlm40[32] = 10;
        ntlm40[33] = 0;
        ntlm40[39] = 15;

        byte[] secBlob = new byte[spnegoPrefix.Length + ntlm40.Length];
        Buffer.BlockCopy(spnegoPrefix, 0, secBlob, 0, spnegoPrefix.Length);
        Buffer.BlockCopy(ntlm40, 0, secBlob, spnegoPrefix.Length, ntlm40.Length);

        byte[] buf = new byte[64 + 24 + secBlob.Length];
        buf[0] = 0xFE;
        buf[1] = (byte)'S';
        buf[2] = (byte)'M';
        buf[3] = (byte)'B';
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(4, 2), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(6, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(12, 2), 1);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(14, 2), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(buf.AsSpan(24, 8), 1);

        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(64, 2), 25);
        buf[67] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(76, 2), 88);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(78, 2), (ushort)secBlob.Length);

        Buffer.BlockCopy(secBlob, 0, buf, 88, secBlob.Length);
        return buf;
    }

    public static bool TryParseNtlmChallenge(ReadOnlySpan<byte> smbPacket, out NtlmChallengeInfo info)
    {
        info = new NtlmChallengeInfo();
        int idx = smbPacket.IndexOf(NtlmSignature);
        if (idx < 0)
            return false;

        var ntlm = smbPacket[idx..];
        if (ntlm.Length < 48)
            return false;

        uint msgType = BinaryPrimitives.ReadUInt32LittleEndian(ntlm.Slice(8, 4));
        if (msgType != 2)
            return false;

        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(ntlm.Slice(20, 4));
        ushort targetInfoLen = BinaryPrimitives.ReadUInt16LittleEndian(ntlm.Slice(40, 2));
        int targetInfoOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(ntlm.Slice(44, 4));

        // OS Sürüm Yapısı (Offset 48..55) — G12c: Build==0 ise Samba'dır, ASLA "SMB v6.1" yazılmaz!
        if ((flags & 0x02000000) != 0 && ntlm.Length >= 56)
        {
            byte major = ntlm[48];
            byte minor = ntlm[49];
            ushort build = BinaryPrimitives.ReadUInt16LittleEndian(ntlm.Slice(50, 2));
            if (major > 0)
            {
                bool isSamba = build == 0;
                string winLabel = (major, minor, build, isSamba) switch
                {
                    (10, 0, >= 22000, false) => $"Windows 11 / Server ({major}.{minor} Build {build})",
                    (10, 0, > 0, false) => $"Windows 10 / Server ({major}.{minor} Build {build})",
                    (6, 3, _, false) => $"Windows 8.1 / Server 2012 R2 (Build {build})",
                    (6, 2, _, false) => $"Windows 8 / Server 2012 (Build {build})",
                    (6, 1, _, false) => $"Windows 7 / Server 2008 R2 (Build {build})",
                    _ when isSamba => "Samba (Linux / Gömülü)",
                    _ => $"Windows NT {major}.{minor} (Build {build})"
                };
                info.OsVersionText = winLabel;
                info.IsSamba = isSamba;
            }
        }

        if (targetInfoLen > 0 && targetInfoOffset >= 48 && targetInfoOffset + targetInfoLen <= ntlm.Length)
        {
            var avSpan = ntlm.Slice(targetInfoOffset, targetInfoLen);
            int cur = 0;
            while (cur + 4 <= avSpan.Length)
            {
                ushort avId = BinaryPrimitives.ReadUInt16LittleEndian(avSpan.Slice(cur, 2));
                ushort avLen = BinaryPrimitives.ReadUInt16LittleEndian(avSpan.Slice(cur + 2, 2));
                cur += 4;

                if (avId == 0 || cur + avLen > avSpan.Length)
                    break;

                string val = Encoding.Unicode.GetString(avSpan.Slice(cur, avLen)).Trim('\0');
                switch (avId)
                {
                    case 1: info.NbComputer = val; break;
                    case 2: info.NbDomain = val; break;
                    case 3: info.DnsComputer = val; break;
                    case 4: info.DnsDomain = val; break;
                }

                cur += avLen;
            }
        }

        return !string.IsNullOrWhiteSpace(info.NbComputer) || !string.IsNullOrWhiteSpace(info.OsVersionText);
    }

    public sealed class NtlmChallengeInfo
    {
        public string NbComputer { get; set; } = string.Empty;
        public string NbDomain { get; set; } = string.Empty;
        public string DnsComputer { get; set; } = string.Empty;
        public string DnsDomain { get; set; } = string.Empty;
        public string OsVersionText { get; set; } = string.Empty;
        public bool IsSamba { get; set; }
    }
}
