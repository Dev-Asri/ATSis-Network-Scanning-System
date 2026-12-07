using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;
using ATSisNetworkScanningSystem.Core.Services;
using Sharp7;

namespace ATSisNetworkScanningSystem.Probes.Active;

/// <summary>
/// Siemens S7comm / ISO-on-TCP (102/TCP) çoklu TSAP + COTP doğrulaması yapan salt-okunur modül (G6).
/// KESİN OT KURALI: Yalnızca SZL / CPU kimlik, modül listesi ve durum okuma (GetOrderCode, GetCpuInfo, PlcGetStatus, ReadSZL)
/// çağrılır; DBWrite, PlcStop veya Start fonksiyonları kesinlikle kullanılmaz ve soket anında kapatılır.
/// </summary>
public sealed class S7CommProbe : IProtocolProbe
{
    private static readonly int[] Ports = { 102 };

    // S7-1200/1500/ET200SP: Rack 0 Slot 1 | S7-300/WinAC: Rack 0 Slot 2 | S7-400: Rack 0 Slot 3 | Özel: 0/0
    private static readonly (int Rack, int Slot)[] CandidateRackSlots =
    {
        (0, 1),
        (0, 2),
        (0, 3),
        (0, 0)
    };

    // Siemens LOGO! 0BA7 / 0BA8 / 8.3 özel TSAP çiftleri
    private static readonly (ushort LocalTsap, ushort RemoteTsap, string Label)[] LogoTsapPairs =
    {
        (0x0100, 0x0200, "LOGO! TSAP 0x0100->0x0200"),
        (0x0200, 0x0200, "LOGO! TSAP 0x0200->0x0200")
    };

    private enum CotpProbeResult
    {
        Rejected,
        StandardTsapAccepted,
        SimaticRootHmiAccepted
    }

    public string ProtocolName => "Siemens S7comm";
    public IReadOnlyList<int> DefinedPorts => Ports;

    public bool CanProbe(DiscoveredDevice device, ScanConfig config)
    {
        return config.EnableS7Comm &&
               !string.IsNullOrWhiteSpace(device.IpAddress) &&
               device.IpAddress != "0.0.0.0";
    }

    public async Task ProbeAsync(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        bool portOpen = await SocketProbeHelper.ProbeAndRecordTcpPortAsync(
            device,
            102,
            config.SocketTimeoutMs,
            cancellationToken);

        if (!portOpen)
            return;

        bool classicS7Connected = await Task.Run(() => QueryClassicS7ReadOnly(device, config, onLog, cancellationToken), cancellationToken);
        if (classicS7Connected)
            return;

        // G6: Klasik S7 oturumu kurulamadıysa COTP katmanını doğrula
        var cotpResult = IPAddress.TryParse(device.IpAddress, out var ip)
            ? await InspectCotpAsync(ip, Math.Min(config.SocketTimeoutMs, 800), cancellationToken)
            : CotpProbeResult.Rejected;

        switch (cotpResult)
        {
            case CotpProbeResult.SimaticRootHmiAccepted:
                device.AddProtocol("ISO-on-TCP (102)");
                device.S7SecurityMode = "S7CommPlus (COTP Açık, Klasik S7 Kapalı)";
                device.SetFinding("Siemens S7comm", "COTP", "Kabul Edildi (SIMATIC-ROOT-HMI / S7CommPlus)");
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Info,
                    Module = "S7comm",
                    Message = $"{device.IpAddress}:102 ISO-on-TCP COTP kabul edildi (SIMATIC-ROOT-HMI / S7CommPlus)."
                });
                break;

            case CotpProbeResult.StandardTsapAccepted:
                device.AddProtocol("ISO-on-TCP (102)");
                device.S7SecurityMode = "Erişim Korumalı (COTP Açık, Klasik S7 Kapalı)";
                device.SetFinding("Siemens S7comm", "COTP", "Kabul Edildi (TSAP 0x0101, S7 Yanıtı Yok)");
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Info,
                    Module = "S7comm",
                    Message = $"{device.IpAddress}:102 ISO-on-TCP COTP kabul edildi ancak klasik S7 oturumu kapalı."
                });
                break;

            default:
                // G6: COTP reddedildiyse S7comm EKLEME, S7SecurityMode sütununu BOŞ bırak, sonucu ham özete yaz
                device.AddProtocol("ISO-on-TCP (102, doğrulanamadı)");
                device.S7SecurityMode = string.Empty;
                device.SetFinding("Siemens S7comm", "COTP", "Reddedildi");
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Info,
                    Module = "S7comm",
                    Message = $"{device.IpAddress}:102 TCP açık ancak COTP reddedildi (ISO-on-TCP doğrulanamadı)."
                });
                break;
        }
    }

    private static bool QueryClassicS7ReadOnly(
        DiscoveredDevice device,
        ScanConfig config,
        Action<LogEntry> onLog,
        CancellationToken cancellationToken)
    {
        var client = new S7Client
        {
            ConnTimeout = config.SocketTimeoutMs,
            RecvTimeout = config.SocketTimeoutMs,
            SendTimeout = config.SocketTimeoutMs
        };

        try
        {
            // PG yerine OP (0x02) bağlantı tipi TIA Portal mühendislik kanalını meşgul etmez
            client.SetConnectionType(S7Client.CONNTYPE_OP);

            string connectionDesc = string.Empty;

            foreach (var (rack, slot) in CandidateRackSlots)
            {
                cancellationToken.ThrowIfCancellationRequested();
                int err = client.ConnectTo(device.IpAddress, rack, slot);
                if (err == 0 && client.Connected)
                {
                    connectionDesc = $"Rack {rack}, Slot {slot} (PDU: {client.PduSizeNegotiated} B)";
                    break;
                }
            }

            if (string.IsNullOrEmpty(connectionDesc))
            {
                foreach (var (localTsap, remoteTsap, label) in LogoTsapPairs)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    client.SetConnectionParams(device.IpAddress, localTsap, remoteTsap);
                    int err = client.Connect();
                    if (err == 0 && client.Connected)
                    {
                        connectionDesc = $"{label} (PDU: {client.PduSizeNegotiated} B)";
                        break;
                    }
                }
            }

            if (string.IsNullOrEmpty(connectionDesc))
                return false;

            // G6: Yalnızca S7 Setup Communication başarılı olduğunda S7comm (102) protokolünü ekle
            device.AddProtocol("S7comm (102)");
            device.S7SecurityMode = "Açık (Klasik S7 COTP + SZL Erişilebilir)";
            device.SetFinding("Siemens S7comm", "COTP", "Kabul Edildi");
            device.SetFinding("Siemens S7comm", "Bağlantı (Rack/Slot)", connectionDesc);

            // 1) GetOrderCode (SZL 0x0011 - MLFB ve Donanım/FW Sürümü)
            var orderCode = new S7Client.S7OrderCode();
            if (client.GetOrderCode(ref orderCode) == 0 && !string.IsNullOrWhiteSpace(orderCode.Code))
            {
                string mlfb = orderCode.Code.Trim();
                if (string.IsNullOrWhiteSpace(device.ModelOrOrderCode))
                    device.ModelOrOrderCode = mlfb;
                device.SetFinding("Siemens S7comm", "Sipariş Kodu (MLFB)", mlfb);

                if (orderCode.V1 > 0 || orderCode.V2 > 0 || orderCode.V3 > 0)
                {
                    string fw = $"V{orderCode.V1}.{orderCode.V2}.{orderCode.V3}";
                    if (string.IsNullOrWhiteSpace(device.FirmwareVersion))
                        device.FirmwareVersion = fw;
                    device.SetFinding("Siemens S7comm", "Firmware Sürümü", fw);
                }
            }

            // 2) GetCpuInfo (SZL 0x001C - Modül Adı, Seri No, AS Adı, Copyright)
            var cpuInfo = new S7Client.S7CpuInfo();
            if (client.GetCpuInfo(ref cpuInfo) == 0)
            {
                device.SetFinding("Siemens S7comm", "Module Type Name", cpuInfo.ModuleTypeName);
                device.SetFinding("Siemens S7comm", "Module Name", cpuInfo.ModuleName);
                device.SetFinding("Siemens S7comm", "AS Name", cpuInfo.ASName);
                device.SetFinding("Siemens S7comm", "Serial Number", cpuInfo.SerialNumber);
                device.SetFinding("Siemens S7comm", "Copyright", cpuInfo.Copyright);

                if (!string.IsNullOrWhiteSpace(cpuInfo.SerialNumber) && string.IsNullOrWhiteSpace(device.SerialNumber))
                    device.SerialNumber = cpuInfo.SerialNumber.Trim();
            }

            // 3) PlcGetStatus (SZL 0x0424 - RUN / STOP durumu)
            int plcStatus = 0;
            if (client.PlcGetStatus(ref plcStatus) == 0)
            {
                string statusStr = plcStatus switch
                {
                    S7Consts.S7CpuStatusRun => "RUN",
                    S7Consts.S7CpuStatusStop => "STOP",
                    _ => $"UNKNOWN (0x{plcStatus:X2})"
                };

                device.OperatingState = statusStr;
                device.SetFinding("Siemens S7comm", "CPU Çalışma Durumu", statusStr);
            }

            // 4) SZL 0x0011 alt bileşen kayıtları
            ReadRackSubModulesSzl(client, device);

            onLog(new LogEntry
            {
                Severity = LogSeverity.Success,
                Module = "S7comm",
                Message = $"{device.IpAddress} Siemens S7 oturumu doğrulandı ({connectionDesc}, Durum: {device.OperatingState})."
            });

            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "S7comm",
                Message = $"{device.IpAddress}:102 yoklama uyarısı: {ex.Message}"
            });
            return false;
        }
        finally
        {
            try { client.Disconnect(); } catch { }
        }
    }

    private static void ReadRackSubModulesSzl(S7Client client, DiscoveredDevice device)
    {
        try
        {
            var szl = new S7Client.S7SZL();
            int size = 4096;
            if (client.ReadSZL(0x0011, 0x0000, ref szl, ref size) == 0 &&
                szl.Header.LENTHDR >= 28 &&
                szl.Header.N_DR > 0)
            {
                int recLen = szl.Header.LENTHDR;
                int count = Math.Min((int)szl.Header.N_DR, 12);
                for (int i = 0; i < count; i++)
                {
                    int offset = i * recLen;
                    if (offset + 28 > szl.Data.Length)
                        break;

                    ushort idx = BinaryPrimitives.ReadUInt16BigEndian(szl.Data.AsSpan(offset, 2));
                    string mlfb = Encoding.ASCII.GetString(szl.Data, offset + 2, 20).Trim('\0', ' ');
                    ushort v1 = szl.Data[offset + 25];
                    ushort v2 = szl.Data[offset + 26];
                    ushort v3 = szl.Data[offset + 27];

                    if (!string.IsNullOrWhiteSpace(mlfb))
                    {
                        string tag = idx switch
                        {
                            0x0001 => "Modül Donanımı",
                            0x0006 => "Temel Donanım",
                            0x0007 => "Temel Firmware",
                            _ => $"SZL#0x{idx:X4}"
                        };
                        device.AddSubModule($"{tag}: {mlfb} (V{v1}.{v2}.{v3})");
                    }
                }
            }
        }
        catch
        {
            // Opsiyonel alt modül okuması
        }
    }

    private static async Task<CotpProbeResult> InspectCotpAsync(IPAddress ip, int timeoutMs, CancellationToken ct)
    {
        byte[] tsapSimaticRootHmi = Encoding.ASCII.GetBytes("SIMATIC-ROOT-HMI");
        if (await TryCotpHandshakeAsync(ip, tsapSimaticRootHmi, timeoutMs, ct))
            return CotpProbeResult.SimaticRootHmiAccepted;

        if (await TryCotpHandshakeAsync(ip, new byte[] { 0x01, 0x01 }, timeoutMs, ct))
            return CotpProbeResult.StandardTsapAccepted;

        return CotpProbeResult.Rejected;
    }

    private static async Task<bool> TryCotpHandshakeAsync(IPAddress ip, byte[] calledTsap, int timeoutMs, CancellationToken ct)
    {
        using var tcp = new TcpClient(AddressFamily.InterNetwork);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);

        try
        {
            await tcp.ConnectAsync(ip, 102, cts.Token);
            var stream = tcp.GetStream();

            int cotpBodyLen = 6 + 3 + 4 + (2 + calledTsap.Length);
            int totalLen = 4 + 1 + cotpBodyLen;
            byte[] pkt = new byte[totalLen];

            pkt[0] = 0x03;
            pkt[1] = 0x00;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)totalLen);

            pkt[4] = (byte)cotpBodyLen;
            pkt[5] = 0xE0; // COTP Connection Request
            pkt[6] = 0x00; pkt[7] = 0x00;
            pkt[8] = 0x00; pkt[9] = 0x01;
            pkt[10] = 0x00;

            pkt[11] = 0xC0; pkt[12] = 0x01; pkt[13] = 0x0A;
            pkt[14] = 0xC1; pkt[15] = 0x02; pkt[16] = 0x01; pkt[17] = 0x00;
            pkt[18] = 0xC2; pkt[19] = (byte)calledTsap.Length;
            Buffer.BlockCopy(calledTsap, 0, pkt, 20, calledTsap.Length);

            await stream.WriteAsync(pkt, cts.Token);

            byte[] resp = new byte[64];
            int n = await stream.ReadAsync(resp, cts.Token);
            return n >= 6 && resp[0] == 0x03 && (resp[5] & 0xF0) == 0xD0;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }
}
