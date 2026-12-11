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

            // 1) GetOrderCode (SZL 0x0011/0x0001 - MLFB ve Donanım/FW Sürümü)
            string mlfb = string.Empty;
            var orderCode = new S7Client.S7OrderCode();
            if (client.GetOrderCode(ref orderCode) == 0 && !string.IsNullOrWhiteSpace(orderCode.Code))
            {
                mlfb = orderCode.Code.Trim();
                if (string.IsNullOrWhiteSpace(device.ModelOrOrderCode))
                    device.ModelOrOrderCode = mlfb;
                device.SetFinding("Siemens S7comm", "Sipariş Kodu (MLFB)", mlfb);

                // S7-1200'de SZL 0x0011/0x0001 V2=32 (0x20), V3=32 (0x20) ASCII boşluk ve V1=HW Rev döndürür;
                // sahte "V12.32.32" firmware olarak yazılmamalı, HW revizyonu olarak ayrılmalıdır.
                if (TryParseOrderCodeVersion(orderCode.V1, orderCode.V2, orderCode.V3, out var orderFw, out var hwRev))
                {
                    if (!string.IsNullOrWhiteSpace(orderFw))
                    {
                        if (string.IsNullOrWhiteSpace(device.FirmwareVersion))
                            device.FirmwareVersion = orderFw;
                        device.SetFinding("Siemens S7comm", "Firmware Sürümü", orderFw);
                    }
                    else if (hwRev is > 0)
                    {
                        device.SetFinding("Siemens S7comm", "Donanım Revizyonu (HW)", $"HW {hwRev}");
                    }
                }
            }

            // 2) GetCpuInfo (SZL 0x001C - Modül Adı, Seri No, AS Adı, Copyright) + S7-1200 tekil SZL 0x011C yedeği
            var cpuInfo = new S7Client.S7CpuInfo();
            bool gotCpuInfo = client.GetCpuInfo(ref cpuInfo) == 0;
            if (gotCpuInfo)
            {
                device.SetFinding("Siemens S7comm", "Module Type Name", cpuInfo.ModuleTypeName);
                device.SetFinding("Siemens S7comm", "Module Name", cpuInfo.ModuleName);
                device.SetFinding("Siemens S7comm", "AS Name", cpuInfo.ASName);
                device.SetFinding("Siemens S7comm", "Serial Number", cpuInfo.SerialNumber);
                device.SetFinding("Siemens S7comm", "Copyright", cpuInfo.Copyright);

                if (!string.IsNullOrWhiteSpace(cpuInfo.SerialNumber) && string.IsNullOrWhiteSpace(device.SerialNumber))
                    device.SerialNumber = cpuInfo.SerialNumber.Trim();
            }

            if (!gotCpuInfo || string.IsNullOrWhiteSpace(device.SerialNumber))
            {
                ReadIndividualCpuInfoSzl(client, device);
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

            // 4) SZL 0x0011 / 0x0111 alt bileşen ve kesin Temel Firmware (Index 0x0007) / Temel Donanım (Index 0x0006) okuması
            ReadRackSubModulesAndFirmwareSzl(client, device);

            // 5) Doğrulanmış MLFB + Firmware'den minimum destekleyen TIA Portal / STEP 7 referansı (tahmini, açıkça etiketli)
            string minTool = EstimateMinimumEngineeringTool(
                !string.IsNullOrWhiteSpace(mlfb) ? mlfb : device.ModelOrOrderCode,
                device.FirmwareVersion);
            if (!string.IsNullOrWhiteSpace(minTool))
            {
                device.SetFinding("Siemens S7comm", "Min. Mühendislik Yazılımı (Tahmini)", minTool);
            }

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

    /// <summary>
    /// Sharp7 GetOrderCode (SZL 0x0011/0x0001) sürüm baytlarını doğrular.
    /// Siemens S7-1200 V4.x cihazlarında V2=32 (0x20) ve V3=32 (0x20) ASCII boşluktur ve V1 donanım revizyonudur (ör. HW 12).
    /// </summary>
    public static bool TryParseOrderCodeVersion(byte v1, byte v2, byte v3, out string firmwareVersion, out int? hardwareRevision)
    {
        firmwareVersion = string.Empty;
        hardwareRevision = null;

        if (v1 == 0 && v2 == 0 && v3 == 0)
            return false;

        // S7-1200/1500 SZL 0x0011/0x0001 boşluk dolgusu (0x20 = 32): sahte V12.32.32 yerine HW Rev döndür
        if ((v2 == 0x20 && (v3 == 0x20 || v3 == 0)) || v3 == 0x20)
        {
            if (v1 > 0 && v1 < 0x20)
            {
                hardwareRevision = v1;
                return true;
            }
            return false;
        }

        // Geçerli PLC firmware sürüm oktetleri küçük tamsayılardır (< 32); yazdırılabilir ASCII baytları elenir
        if (v1 >= 0x20 || v2 >= 0x20 || v3 >= 0x20)
            return false;

        firmwareVersion = $"V{v1:D2}.{v2:D2}.{v3:D2}";
        return true;
    }

    public readonly record struct ParsedSzl0011Entry(
        ushort Index,
        string TextField,
        string FirmwareVersion,
        int? HardwareRevision);

    /// <summary>
    /// 28 baytlık Siemens SZL 0x0011 / 0x0111 kaydını ayrıştırır (Index 0x0001, 0x0006 Temel Donanım, 0x0007 Temel Firmware).
    /// </summary>
    public static ParsedSzl0011Entry? ParseSzl0011Record(ReadOnlySpan<byte> record)
    {
        if (record.Length < 28)
            return null;

        ushort idx = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(0, 2));
        string textField = Encoding.ASCII.GetString(record.Slice(2, 20)).Trim('\0', ' ');
        byte b24 = record[24];
        byte b25 = record[25];
        byte b26 = record[26];
        byte b27 = record[27];

        string fw = string.Empty;
        int? hwRev = null;

        if (idx is 0x0007 or 0x0008) // Temel Firmware / Firmware Uzantısı
        {
            // Önce 20 baytlık metin alanında doğrudan "V04.05.00..." gibi açık sürüm var mı bak
            string? textFw = ExtractFirmwareTextFromSzlField(textField);
            if (!string.IsNullOrWhiteSpace(textFw))
            {
                fw = textFw;
            }
            else if (b25 < 0x20 && b26 < 0x20 && b27 < 0x20 && (b25 > 0 || b26 > 0 || b27 > 0))
            {
                // Standart Siemens SZL 0x0011/0x0007 ikili sürüm baytları: [24]='V'/0x00, [25]=Major, [26]=Minor, [27]=Patch
                fw = $"V{b25:D2}.{b26:D2}.{b27:D2}";
            }
            else if (b24 < 0x20 && b25 < 0x20 && b26 < 0x20 && (b24 > 0 || b25 > 0 || b26 > 0))
            {
                fw = $"V{b24:D2}.{b25:D2}.{b26:D2}";
            }
        }
        else if (idx == 0x0006) // Temel Donanım
        {
            ushort rawHw = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(24, 2));
            if (rawHw is > 0 and < 1000)
                hwRev = rawHw;
        }
        else if (idx == 0x0001) // Modül Kimliği
        {
            if (TryParseOrderCodeVersion(b25, b26, b27, out var orderFw, out var orderHw))
            {
                fw = orderFw;
                hwRev = orderHw;
            }
        }

        return new ParsedSzl0011Entry(idx, textField, fw, hwRev);
    }

    private static string? ExtractFirmwareTextFromSzlField(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return null;

        string clean = text.Trim();
        // Örn. "V 04.05.00" veya "V04.05.00_00.00.00.00"
        if ((clean.StartsWith("V ", StringComparison.OrdinalIgnoreCase) ||
             clean.StartsWith("V", StringComparison.OrdinalIgnoreCase)) &&
            clean.Any(char.IsDigit) &&
            clean.Contains('.'))
        {
            return clean.Replace("V ", "V", StringComparison.OrdinalIgnoreCase);
        }

        return null;
    }

    /// <summary>
    /// Doğrulanmış Siemens CPU MLFB + Firmware sürümünden resmi minimum destekleyen TIA Portal / STEP 7 sürümünü üretir.
    /// Kesin proje yükleme sürümü klasik S7comm SZL'de bulunmadığından her zaman "Min. ... (Tahmini)" olarak etiketlenir.
    /// </summary>
    public static string EstimateMinimumEngineeringTool(string? mlfb, string? firmwareVersion)
    {
        if (string.IsNullOrWhiteSpace(mlfb) || string.IsNullOrWhiteSpace(firmwareVersion))
            return string.Empty;

        string uMlfb = mlfb.ToUpperInvariant().Replace(" ", string.Empty);
        var parts = firmwareVersion.TrimStart('V', 'v', ' ').Split('.', '_', '-');
        if (parts.Length < 2 ||
            !int.TryParse(parts[0], out int major) ||
            !int.TryParse(parts[1], out int minor))
        {
            return string.Empty;
        }

        // SIMATIC S7-1200 (6ES7 21x-...)
        if (uMlfb.StartsWith("6ES721", StringComparison.Ordinal))
        {
            string? minTia = (major, minor) switch
            {
                (4, >= 7) => "TIA Portal V20+",
                (4, 6) => "TIA Portal V18 / V19",
                (4, 5) => "TIA Portal V17",
                (4, 4) => "TIA Portal V16",
                (4, 3) => "TIA Portal V15.1",
                (4, 2) => "TIA Portal V14",
                (4, 1) => "TIA Portal V13 SP1",
                (4, 0) => "TIA Portal V13",
                (3, _) => "TIA Portal V11 / V12",
                (2, _) => "TIA Portal V11",
                (1, _) => "TIA Portal V10.5",
                _ => null
            };
            if (minTia is not null)
                return $"Min. {minTia} (Firmware V{major:D2}.{minor:D2} uyumluluğu; kesin proje sürümü S7CommPlus gerektirir)";
        }

        // SIMATIC S7-1500 / ET 200SP CPU (6ES7 51x-...)
        if (uMlfb.StartsWith("6ES751", StringComparison.Ordinal))
        {
            string? minTia = (major, minor) switch
            {
                (3, >= 1) => "TIA Portal V19",
                (3, 0) => "TIA Portal V18",
                (2, >= 9) => "TIA Portal V17",
                (2, 8) => "TIA Portal V16",
                (2, 6) or (2, 7) => "TIA Portal V15.1",
                (2, 5) => "TIA Portal V15",
                (2, >= 0) => "TIA Portal V14",
                (1, >= 8) => "TIA Portal V13 SP1",
                (1, _) => "TIA Portal V12 / V13",
                _ => null
            };
            if (minTia is not null)
                return $"Min. {minTia} (Firmware V{major:D2}.{minor:D2} uyumluluğu; kesin proje sürümü S7CommPlus gerektirir)";
        }

        // SIMATIC S7-300 / S7-400 (6ES7 31x / 6ES7 41x)
        if (uMlfb.StartsWith("6ES731", StringComparison.Ordinal) || uMlfb.StartsWith("6ES741", StringComparison.Ordinal))
        {
            return "STEP 7 Classic (V5.x) veya TIA Portal (Kesin sürüm klasik SZL'de yer almaz)";
        }

        return string.Empty;
    }

    private static void ReadRackSubModulesAndFirmwareSzl(S7Client client, DiscoveredDevice device)
    {
        bool gotFirmwareRecord = false;
        bool gotHardwareRecord = false;

        void ProcessSzl0011Buffer(S7Client.S7SZL szl)
        {
            if (szl.Header.LENTHDR < 28 || szl.Header.N_DR == 0)
                return;

            int recLen = szl.Header.LENTHDR;
            int count = Math.Min((int)szl.Header.N_DR, 16);
            for (int i = 0; i < count; i++)
            {
                int offset = i * recLen;
                if (offset + 28 > szl.Data.Length)
                    break;

                var parsed = ParseSzl0011Record(szl.Data.AsSpan(offset, 28));
                if (parsed is null)
                    continue;

                var entry = parsed.Value;
                if (entry.Index == 0x0007 && !string.IsNullOrWhiteSpace(entry.FirmwareVersion))
                {
                    gotFirmwareRecord = true;
                    device.FirmwareVersion = entry.FirmwareVersion;
                    device.SetFinding("Siemens S7comm", "Firmware Sürümü", entry.FirmwareVersion);
                }
                else if (entry.Index == 0x0008 && !string.IsNullOrWhiteSpace(entry.FirmwareVersion))
                {
                    device.SetFinding("Siemens S7comm", "Firmware Uzantısı (0x0008)", entry.FirmwareVersion);
                }
                else if (entry.Index == 0x0006 && entry.HardwareRevision is > 0)
                {
                    gotHardwareRecord = true;
                    device.SetFinding("Siemens S7comm", "Donanım Revizyonu (HW)", $"HW {entry.HardwareRevision}");
                }

                if (!string.IsNullOrWhiteSpace(entry.TextField) || !string.IsNullOrWhiteSpace(entry.FirmwareVersion))
                {
                    string tag = entry.Index switch
                    {
                        0x0001 => "Modül Donanımı",
                        0x0006 => "Temel Donanım",
                        0x0007 => "Temel Firmware",
                        0x0008 => "Firmware Uzantısı",
                        _ => $"SZL#0x{entry.Index:X4}"
                    };
                    string detail = !string.IsNullOrWhiteSpace(entry.FirmwareVersion)
                        ? $"{tag}: {(string.IsNullOrWhiteSpace(entry.TextField) ? entry.FirmwareVersion : $"{entry.TextField} ({entry.FirmwareVersion})")}"
                        : (entry.HardwareRevision is > 0
                            ? $"{tag}: {entry.TextField} (HW {entry.HardwareRevision})"
                            : $"{tag}: {entry.TextField}");
                    device.AddSubModule(detail);
                }
            }
        }

        // 1) Önce toplu okuma (SZL 0x0011 / Index 0x0000)
        try
        {
            var szl = new S7Client.S7SZL();
            int size = 4096;
            if (client.ReadSZL(0x0011, 0x0000, ref szl, ref size) == 0)
                ProcessSzl0011Buffer(szl);
        }
        catch { }

        // 2) S7-1200 V4.x uyumluluğu: Toplu okuma (0x0000) desteklenmiyorsa Index 0x0007 (Firmware) ve 0x0006 (HW) tekil oku
        if (!gotFirmwareRecord)
        {
            foreach (int szlId in new[] { 0x0011, 0x0111 })
            {
                try
                {
                    var szlFw = new S7Client.S7SZL();
                    int size = 1024;
                    if (client.ReadSZL(szlId, 0x0007, ref szlFw, ref size) == 0)
                    {
                        ProcessSzl0011Buffer(szlFw);
                        if (gotFirmwareRecord)
                            break;
                    }
                }
                catch { }
            }
        }

        if (!gotHardwareRecord)
        {
            foreach (int szlId in new[] { 0x0011, 0x0111 })
            {
                try
                {
                    var szlHw = new S7Client.S7SZL();
                    int size = 1024;
                    if (client.ReadSZL(szlId, 0x0006, ref szlHw, ref size) == 0)
                    {
                        ProcessSzl0011Buffer(szlHw);
                        if (gotHardwareRecord)
                            break;
                    }
                }
                catch { }
            }
        }
    }

    private static void ReadIndividualCpuInfoSzl(S7Client client, DiscoveredDevice device)
    {
        var indices = new (int Index, string Key, bool IsSerial)[]
        {
            (0x0001, "AS Name", false),
            (0x0002, "Module Name", false),
            (0x0005, "Serial Number", true),
            (0x0007, "Module Type Name", false)
        };

        foreach (var (index, key, isSerial) in indices)
        {
            try
            {
                var szl = new S7Client.S7SZL();
                int size = 512;
                if (client.ReadSZL(0x011C, index, ref szl, ref size) == 0 &&
                    szl.Header.LENTHDR >= 26 &&
                    szl.Header.N_DR > 0 &&
                    szl.Data.Length >= 26)
                {
                    int textLen = Math.Min(szl.Header.LENTHDR - 2, szl.Data.Length - 2);
                    string val = Encoding.ASCII.GetString(szl.Data, 2, textLen).Trim('\0', ' ');
                    if (!string.IsNullOrWhiteSpace(val))
                    {
                        device.SetFinding("Siemens S7comm", key, val);
                        if (isSerial && string.IsNullOrWhiteSpace(device.SerialNumber))
                            device.SerialNumber = val;
                    }
                }
            }
            catch { }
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
