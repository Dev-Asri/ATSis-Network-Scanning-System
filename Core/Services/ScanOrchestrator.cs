using System.Collections.Concurrent;
using ATSisNetworkScanningSystem.Core.Fingerprinting;
using ATSisNetworkScanningSystem.Core.Interfaces;
using ATSisNetworkScanningSystem.Core.Models;

namespace ATSisNetworkScanningSystem.Core.Services;

    public sealed class ScanOrchestrator
    {
        private readonly IReadOnlyList<ILayer2DiscoveryProvider> _layer2Providers;
        private readonly IReadOnlyList<IProtocolProbe> _protocolProbes;
        private readonly IReadOnlyList<IFieldbusGatewayProbe> _fieldbusProbes;
        private readonly DeviceClassifier _classifier;
        private readonly object _mergeLock = new();

    public ScanOrchestrator(
        IEnumerable<ILayer2DiscoveryProvider> layer2Providers,
        IEnumerable<IProtocolProbe> protocolProbes,
        IEnumerable<IFieldbusGatewayProbe> fieldbusProbes,
        DeviceClassifier classifier)
    {
        _layer2Providers = layer2Providers.ToList();
        _protocolProbes = protocolProbes.ToList();
        _fieldbusProbes = fieldbusProbes.ToList();
        _classifier = classifier;
    }

    public async Task<ScanExecutionSummary> RunScanAsync(
        ScanConfig config,
        EnvironmentStatus envStatus,
        Action<DiscoveredDevice> onDeviceUpserted,
        Action<LogEntry> onLog,
        Action<double, string> onProgress,
        CancellationToken cancellationToken)
    {
        config.ValidateAndClamp();
        var activeTrafficPlan = OtTrafficBudgetCalculator.Calculate(config.EstimatedDeviceCount, config.SafetyProfile);

        var summary = new ScanExecutionSummary
        {
            StartedAtLocal = DateTime.Now,
            AdapterName = config.SelectedAdapter?.Name ?? "Bilinmiyor",
            AdapterDescription = config.SelectedAdapter?.Description ?? string.Empty,
            AdapterIp = config.SelectedAdapter?.IpAddress ?? string.Empty,
            AdapterInterfaceType = config.SelectedAdapter?.InterfaceTypeLabel ?? "Bilinmiyor",
            IsWireless = config.SelectedAdapter?.IsWireless ?? false,
            TargetCidr = config.TargetCidr,
            IsNpcapActive = envStatus.CanUseRawLayer2
        };

        var targetIpSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (CidrHelper.TryExpandTargets(config.TargetCidr, out var expandedTargetIps, out _))
        {
            foreach (var tip in expandedTargetIps)
                targetIpSet.Add(tip.ToString());
        }

        var deviceRegistry = new ConcurrentDictionary<string, DiscoveredDevice>(StringComparer.OrdinalIgnoreCase);
        var classificationContext = BuildClassificationContext(config);

        void HandleDiscoveredDevice(DiscoveredDevice incoming)
        {
            var merged = MergeOrAddDevice(deviceRegistry, incoming);

            // PROFINET DCP / LLDP ile bulunan IP atanmamış veya farklı alt ağ cihazlarını açıkça işaretle
            bool isL2Industrial = merged.SnapshotProtocols().Any(p =>
                p.Equals("PROFINET DCP", StringComparison.OrdinalIgnoreCase) ||
                p.Equals("LLDP", StringComparison.OrdinalIgnoreCase));
            if (isL2Industrial)
            {
                bool isUnassigned = string.IsNullOrWhiteSpace(merged.IpAddress) || merged.IpAddress == "0.0.0.0";
                bool isOutOfSubnet = !isUnassigned && targetIpSet.Count > 0 && !targetIpSet.Contains(merged.IpAddress);
                if (isUnassigned || isOutOfSubnet)
                {
                    merged.OperatingState = isUnassigned ? "Farklı Alt Ağ / IP Atanmamış (0.0.0.0)" : "Farklı Alt Ağ / IP Atanmamış";
                    merged.SetFinding("Layer 2 / Topoloji", "Alt Ağ Durumu", merged.OperatingState);
                }
            }

            _classifier.Classify(merged, classificationContext);
            onDeviceUpserted(merged);
        }

        onLog(new LogEntry
        {
            Severity = LogSeverity.Info,
            Module = "Orchestrator",
            Message = $"Salt-okunur OT/IT taraması başlatıldı. Arayüz: {summary.AdapterName} ({summary.AdapterInterfaceType}), Hedef: {config.TargetCidr} | OT Trafik Planı [{activeTrafficPlan.TierLabelTr}]: Eşzamanlı={config.MaxConcurrency}, Sorgu Arası={config.InterProbeDelayMs} ms, ARP={config.ArpPacketsPerSecond} pkt/sn, Timeout={config.SocketTimeoutMs} ms (~{activeTrafficPlan.EstimatedPacketsPerSecond} pkt/sn, ~{activeTrafficPlan.EstimatedBandwidthKbps} KB/sn)"
        });

        // G14b: Wi-Fi arayüz uyarısı
        if (summary.IsWireless)
        {
            const string wifiWarning = "Wi-Fi arayüzde DCP/LLDP görülemez";
            summary.Warnings.Add(wifiWarning);
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "Orchestrator",
                Message = $"{wifiWarning} (PROFINET DCP ve LLDP yalnızca kablolu Ethernet arayüzlerde tam çalışır)."
            });
        }

        // G14c: LLDP pasif dinleyiciyi diğer tüm sondajlarla PARALEL başlat (>= 35 sn, yalnızca Ethernet + Npcap)
        var activeL2 = _layer2Providers.Where(p => p.IsEnabled(config)).ToList();
        var lldpProvider = activeL2.FirstOrDefault(p => p.ProtocolName.Equals("LLDP", StringComparison.OrdinalIgnoreCase));
        Task? parallelLldpTask = null;
        bool lldpExecuted = false;
        string lldpNote = string.Empty;

        if (lldpProvider is not null)
        {
            if (!envStatus.CanUseRawLayer2)
            {
                lldpNote = "Npcap veya Yönetici yetkisi yok";
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Warning,
                    Module = "LLDP",
                    Message = "LLDP atlandı (Npcap veya Yönetici yetkisi mevcut değil)."
                });
            }
            else if (summary.IsWireless)
            {
                lldpNote = "Wi-Fi arayüzde DCP/LLDP görülemez";
            }
            else
            {
                lldpExecuted = true;
                lldpNote = $"Paralel pasif dinleme ({config.LldpListenSeconds} sn)";
                parallelLldpTask = Task.Run(() => lldpProvider.DiscoverAsync(
                    config,
                    envStatus.CanUseRawLayer2,
                    HandleDiscoveredDevice,
                    onLog,
                    cancellationToken), cancellationToken);
            }
        }

        // FAZ A: Layer 2 / Multicast Keşif Modülleri (LLDP hariç — o paralel çalışıyor)
        // Tarama başladığı anda ilerleme %2'den başlar; ARP %2..%22, diğer L2 modülleri %22..%36 aralığında canlı ilerler.
        onProgress(2.0, "Tarama başlatıldı — Layer 2 / ARP keşfi hazırlanıyor...");

        var sequentialL2 = activeL2.Where(p => !ReferenceEquals(p, lldpProvider)).ToList();
        bool hasArp = sequentialL2.Any(p => p.ProtocolName.Equals("ARP", StringComparison.OrdinalIgnoreCase));
        int nonArpCount = sequentialL2.Count(p => !p.ProtocolName.Equals("ARP", StringComparison.OrdinalIgnoreCase));
        double currentPct = 2.0;

        foreach (var provider in sequentialL2)
        {
            cancellationToken.ThrowIfCancellationRequested();

            bool isArp = provider.ProtocolName.Equals("ARP", StringComparison.OrdinalIgnoreCase);
            double sliceSpan = isArp
                ? (nonArpCount > 0 ? 20.0 : 34.0)
                : ((hasArp ? 14.0 : 34.0) / Math.Max(1, nonArpCount));

            double sliceStart = currentPct;
            double sliceEnd = Math.Min(36.0, sliceStart + sliceSpan);

            if (provider.RequiresNpcap && !envStatus.CanUseRawLayer2)
            {
                onLog(new LogEntry
                {
                    Severity = LogSeverity.Warning,
                    Module = provider.ProtocolName,
                    Message = $"{provider.ProtocolName} atlandı (Npcap veya Yönetici yetkisi mevcut değil)."
                });
                currentPct = sliceEnd;
                onProgress(currentPct, $"Layer 2: {provider.ProtocolName} atlandı (L3 Modu)");
                continue;
            }

            onProgress(Math.Min(sliceEnd, sliceStart + 0.6), $"Layer 2 Keşfi: {provider.ProtocolName} çalışıyor...");
            config.OnPhaseSubProgress = (fraction, detail) =>
            {
                double mapped = sliceStart + (Math.Clamp(fraction, 0.0, 1.0) * (sliceEnd - sliceStart));
                onProgress(mapped, detail);
            };

            try
            {
                await provider.DiscoverAsync(
                    config,
                    envStatus.CanUseRawLayer2,
                    HandleDiscoveredDevice,
                    onLog,
                    cancellationToken);
            }
            finally
            {
                config.OnPhaseSubProgress = null;
            }

            currentPct = sliceEnd;
            onProgress(currentPct, $"Layer 2 Keşfi: {provider.ProtocolName} tamamlandı ({deviceRegistry.Count} cihaz).");
        }

        // FAZ A.2: Yönlendirilmiş alt ağ yedeği (L2 cihaz döndürmediyse)
        var ipDevices = deviceRegistry.Values
            .Where(d => !string.IsNullOrWhiteSpace(d.IpAddress) && d.IpAddress != "0.0.0.0")
            .ToList();

        if (ipDevices.Count == 0 && CidrHelper.TryExpandTargets(config.TargetCidr, out var l3Targets, out _))
        {
            onLog(new LogEntry
            {
                Severity = LogSeverity.Info,
                Module = "Layer 3 Sweep",
                Message = $"Layer 2 üzerinden cihaz görülmedi; yönlendirilmiş alt ağ için ICMP taraması yapılıyor ({l3Targets.Count} IP)..."
            });

            int l3Done = 0;
            int l3Total = Math.Max(1, l3Targets.Count);
            using var pingSem = new SemaphoreSlim(config.MaxConcurrency, config.MaxConcurrency);
            var pingTasks = l3Targets.Select(async targetIp =>
            {
                await pingSem.WaitAsync(cancellationToken);
                try
                {
                    var probeDev = new DiscoveredDevice { IpAddress = targetIp.ToString(), OperatingState = "Online (ICMP)" };
                    if (await Probes.Active.IcmpDnsProbe.MeasureIcmpPhaseAsync(probeDev, config.SocketTimeoutMs, cancellationToken, echoCount: 4))
                    {
                        HandleDiscoveredDevice(probeDev);
                    }
                }
                finally
                {
                    int done = Interlocked.Increment(ref l3Done);
                    if (done % 4 == 0 || done == l3Total)
                        onProgress(22.0 + ((double)done / l3Total * 16.0), $"Layer 3 ICMP Tarama ({done}/{l3Total})...");
                    pingSem.Release();
                }
            });

            await Task.WhenAll(pingTasks);

            ipDevices = deviceRegistry.Values
                .Where(d => !string.IsNullOrWhiteSpace(d.IpAddress) && d.IpAddress != "0.0.0.0")
                .ToList();
        }
        else if (config.EnableIcmpAndDns && ipDevices.Count > 0)
        {
            // G10: Yoğun TCP port taramasından ÖNCE ayrı, hafif 5 örnekli medyan ICMP RTT ölçüm fazı
            onProgress(38.0, $"Hafif ICMP Fazı: {ipDevices.Count} hedef için 5 örnekli medyan RTT ölçülüyor...");
            using var icmpSem = new SemaphoreSlim(Math.Min(config.MaxConcurrency, 8), Math.Min(config.MaxConcurrency, 8));
            int icmpDone = 0;

            var icmpTasks = ipDevices.Select(async device =>
            {
                await icmpSem.WaitAsync(cancellationToken);
                try
                {
                    await Probes.Active.IcmpDnsProbe.MeasureIcmpPhaseAsync(device, config.SocketTimeoutMs, cancellationToken);
                    _classifier.Classify(device, classificationContext);
                    onDeviceUpserted(device);
                }
                finally
                {
                    int done = Interlocked.Increment(ref icmpDone);
                    onProgress(38.0 + ((double)done / ipDevices.Count * 12.0), $"ICMP Medyan RTT ({done}/{ipDevices.Count}): {device.IpAddress}");
                    icmpSem.Release();
                }
            });

            await Task.WhenAll(icmpTasks);
        }

        // FAZ B: Layer 3/4 Aktif Endüstriyel ve BT Yoklama Modülleri
        if (_protocolProbes.Count > 0 && ipDevices.Count > 0)
        {
            // Gerçekte bulunan cihaz sayısı tahmini aştıysa yalnızca daha güvenli kademeye otomatik kalibre et
            if (config.EnforceAutoTrafficBudget && ipDevices.Count > config.EstimatedDeviceCount)
            {
                var calibrated = OtTrafficBudgetCalculator.CalibrateForObservedDevices(activeTrafficPlan, ipDevices.Count);
                if (calibrated.MaxConcurrency < config.MaxConcurrency ||
                    calibrated.InterProbeDelayMs > config.InterProbeDelayMs ||
                    calibrated.SocketTimeoutMs > config.SocketTimeoutMs)
                {
                    config.MaxConcurrency = calibrated.MaxConcurrency;
                    config.InterProbeDelayMs = calibrated.InterProbeDelayMs;
                    config.SocketTimeoutMs = calibrated.SocketTimeoutMs;
                    activeTrafficPlan = calibrated;

                    onLog(new LogEntry
                    {
                        Severity = LogSeverity.Warning,
                        Module = "OT Trafik Koruması",
                        Message = $"Ağda {ipDevices.Count} aktif cihaz tespit edildi (tahmin: {config.EstimatedDeviceCount}). Ağ yükünü korumak için daha güvenli kademeye geçildi: Eşzamanlı={config.MaxConcurrency}, Sorgu Arası={config.InterProbeDelayMs} ms, Timeout={config.SocketTimeoutMs} ms."
                    });
                }
            }

            using var semaphore = new SemaphoreSlim(config.MaxConcurrency, config.MaxConcurrency);
            int completed = 0;

            var probeTasks = ipDevices.Select(async device =>
            {
                await semaphore.WaitAsync(cancellationToken);
                try
                {
                    bool firstProbeDone = false;
                    foreach (var probe in _protocolProbes)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        if (!probe.CanProbe(device, config))
                            continue;

                        if (firstProbeDone && config.InterProbeDelayMs > 0)
                        {
                            await Task.Delay(config.InterProbeDelayMs, cancellationToken);
                        }

                        await probe.ProbeAsync(device, config, onLog, cancellationToken);
                        firstProbeDone = true;
                        _classifier.Classify(device, classificationContext);
                        onDeviceUpserted(device);
                    }
                }
                finally
                {
                    int done = Interlocked.Increment(ref completed);
                    double pct = 50.0 + ((double)done / ipDevices.Count * 38.0);
                    onProgress(pct, $"Aktif Protokol Yoklaması ({done}/{ipDevices.Count}): {device.IpAddress}");
                    semaphore.Release();
                }
            });

            await Task.WhenAll(probeTasks);
        }

        // FAZ C: PROFIBUS Saha Ağı Köprü Modülleri
        if (_fieldbusProbes.Count > 0 && ipDevices.Count > 0)
        {
            onProgress(90.0, "Saha Ağı (PROFIBUS) köprü diagnostikleri kontrol ediliyor...");
            foreach (var device in ipDevices)
            {
                cancellationToken.ThrowIfCancellationRequested();
                foreach (var fbProbe in _fieldbusProbes.Where(p => !p.RequiresHardwareAdapter && p.CanInspect(device, config)))
                {
                    await fbProbe.ProbeFieldbusAsync(device, config, onLog, cancellationToken);
                    _classifier.Classify(device, classificationContext);
                    onDeviceUpserted(device);
                }
            }
        }

        // Paralel pasif LLDP dinleyicisinin (>= 35 sn) tamamlanmasını bekle (Durdur ile iptal edilebilir)
        if (parallelLldpTask is not null)
        {
            if (!parallelLldpTask.IsCompleted)
            {
                onProgress(95.0, $"Pasif LLDP (0x88CC) {config.LldpListenSeconds} sn dinleme penceresi tamamlanıyor...");
            }

            try
            {
                await parallelLldpTask;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // LLDP kapatma uyarısını yoksay
            }
        }

        // Tarama sonu PROFINET İstasyon Adı çakışma kontrolü
        DetectProfinetNameDuplicates(deviceRegistry.Values, onDeviceUpserted, onLog);

        summary.CompletedAtLocal = DateTime.Now;
        summary.TotalDiscoveredDevices = deviceRegistry.Count;
        PopulateSummaryMethodStats(summary, config, envStatus, deviceRegistry.Values.ToList(), lldpExecuted, lldpNote);

        onProgress(100.0, $"Tarama tamamlandı. Toplam {deviceRegistry.Count} cihaz envantere alındı.");
        onLog(new LogEntry
        {
            Severity = LogSeverity.Success,
            Module = "Orchestrator",
            Message = $"Tarama başarıyla tamamlandı ({deviceRegistry.Count} benzersiz cihaz)."
        });

        return summary;
    }

    private static void DetectProfinetNameDuplicates(
        ICollection<DiscoveredDevice> devices,
        Action<DiscoveredDevice> onDeviceUpserted,
        Action<LogEntry> onLog)
    {
        var duplicateGroups = devices
            .Where(d => !string.IsNullOrWhiteSpace(d.ProfinetStationName))
            .GroupBy(d => d.ProfinetStationName, StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1);

        foreach (var group in duplicateGroups)
        {
            string ips = string.Join(", ", group.Select(d => $"{d.IpAddress} ({d.MacAddress})"));
            string warning = $"Yinelenen PROFINET İstasyon Adı ({group.Key}): {ips}";
            foreach (var d in group)
            {
                d.AddWarning(warning);
                onDeviceUpserted(d);
            }
            onLog(new LogEntry
            {
                Severity = LogSeverity.Warning,
                Module = "PROFINET",
                Message = warning
            });
        }
    }

    public static void PopulateSummaryMethodStats(
        ScanExecutionSummary summary,
        ScanConfig config,
        EnvironmentStatus envStatus,
        IReadOnlyCollection<DiscoveredDevice> devices,
        bool lldpExecuted,
        string lldpNote)
    {
        summary.MethodStats.Clear();

        int CountProto(Func<DiscoveredDevice, bool> pred) => devices.Count(pred);

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "ARP (EtherType 0x0806 / SendARP)",
            Executed = config.EnableArp,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("ARP"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "PROFINET DCP Identify All (EtherType 0x8892)",
            Executed = config.EnableProfinetDcp && envStatus.CanUseRawLayer2,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("PROFINET DCP")),
            Note = !envStatus.CanUseRawLayer2 ? "Npcap/Admin yok" : (summary.IsWireless ? "Wi-Fi arayüzde DCP/LLDP görülemez" : "En az 3 sn dinleme")
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "LLDP Pasif Dinleme (EtherType 0x88CC)",
            Executed = lldpExecuted,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("LLDP")),
            Note = lldpNote
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "ICMP Echo (5 örnekli medyan RTT / TTL)",
            Executed = config.EnableIcmpAndDns,
            ResponderCount = CountProto(d => d.PingRttMs is not null)
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "TCP Port Sondajları (HTTP/HTTPS/S7/Modbus/SMB/OPC UA/SSH/RDP/VNC)",
            Executed = config.EnableHttpTls || config.EnableS7Comm || config.EnableModbusTcp || config.EnableNetBiosSmb || config.EnableOpcUa || config.EnableBannerAndHmiProbes,
            ResponderCount = CountProto(d => d.SnapshotOpenPorts().Count > 0)
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "SMB / NTLMSSP (445/TCP) & NetBIOS-NS (137/UDP)",
            Executed = config.EnableNetBiosSmb,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Any(p => p.StartsWith("SMB", StringComparison.OrdinalIgnoreCase) || p.StartsWith("NetBIOS", StringComparison.OrdinalIgnoreCase)))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "SSDP / UPnP (1900/UDP + XML)",
            Executed = config.EnableMdnsSsdp,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Any(p => p.Equals("SSDP", StringComparison.OrdinalIgnoreCase) || p.Equals("UPnP", StringComparison.OrdinalIgnoreCase)))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "mDNS (5353/UDP)",
            Executed = config.EnableMdnsSsdp || config.EnableIcmpAndDns,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("mDNS"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "WS-Discovery (3702/UDP)",
            Executed = config.EnableWsDiscoveryAndLlmnr,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("WS-Discovery"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "OPC UA Discovery (4840/TCP)",
            Executed = config.EnableOpcUa,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Any(p => p.StartsWith("OPC UA", StringComparison.OrdinalIgnoreCase)))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "Siemens S7comm / ISO-on-TCP (102/TCP)",
            Executed = config.EnableS7Comm,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Any(p => p.StartsWith("S7comm", StringComparison.OrdinalIgnoreCase) || p.StartsWith("ISO-on-TCP", StringComparison.OrdinalIgnoreCase)))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "PROFINET I&M0/I&M1 (34964/UDP)",
            Executed = config.EnableProfinetIm0,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("PROFINET I&M0"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "Modbus TCP (502/TCP)",
            Executed = config.EnableModbusTcp,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Any(p => p.StartsWith("Modbus", StringComparison.OrdinalIgnoreCase)))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "EtherNet/IP CIP (44818/UDP-TCP)",
            Executed = config.EnableEtherNetIp,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("EtherNet/IP (CIP)"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "SNMPv2c (161/UDP)",
            Executed = config.EnableSnmp,
            ResponderCount = CountProto(d => d.SnapshotProtocols().Contains("SNMPv2c"))
        });

        summary.MethodStats.Add(new ScanMethodStat
        {
            MethodName = "PROFIBUS DP SZL Köprüsü",
            Executed = config.EnableProfibusSzl,
            ResponderCount = CountProto(d => d.SnapshotProfibusStations().Count > 0)
        });
    }

    private static ClassificationContext BuildClassificationContext(ScanConfig config)
    {
        var gateways = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var localIps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var localMacs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (config.SelectedAdapter is not null)
        {
            foreach (var gw in config.SelectedAdapter.GatewayIpAddresses)
                gateways.Add(gw);
            if (!string.IsNullOrWhiteSpace(config.SelectedAdapter.IpAddress))
                localIps.Add(config.SelectedAdapter.IpAddress);
            if (!string.IsNullOrWhiteSpace(config.SelectedAdapter.MacAddress))
                localMacs.Add(DiscoveredDevice.NormalizeMac(config.SelectedAdapter.MacAddress));
        }

        try
        {
            foreach (var nic in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up)
                    continue;

                var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (macBytes.Length >= 6)
                    localMacs.Add(string.Join(":", macBytes.Take(6).Select(b => b.ToString("X2"))));

                var props = nic.GetIPProperties();
                foreach (var u in props.UnicastAddresses)
                {
                    if (u.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                        localIps.Add(u.Address.ToString());
                }
                foreach (var g in props.GatewayAddresses)
                {
                    if (g.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork &&
                        g.Address.ToString() != "0.0.0.0")
                    {
                        gateways.Add(g.Address.ToString());
                    }
                }
            }
        }
        catch
        {
            // Adaptör sorgusu başarısızsa seçili adaptör bilgisiyle devam et
        }

        return new ClassificationContext
        {
            DefaultGatewayIps = gateways,
            LocalMachineIps = localIps,
            LocalMachineMacs = localMacs
        };
    }

    public DiscoveredDevice MergeOrAddDevice(
        ConcurrentDictionary<string, DiscoveredDevice> registry,
        DiscoveredDevice incoming)
    {
        DiscoveredDevice? existingByMac = null;
        DiscoveredDevice? existingByIp = null;

        lock (_mergeLock)
        {
            if (!string.IsNullOrWhiteSpace(incoming.MacAddress))
            {
                string normMac = DiscoveredDevice.NormalizeMac(incoming.MacAddress);
                incoming.MacAddress = normMac;
                existingByMac = registry.Values.FirstOrDefault(d =>
                    !string.IsNullOrWhiteSpace(d.MacAddress) &&
                    string.Equals(d.MacAddress, normMac, StringComparison.OrdinalIgnoreCase));
            }

            if (existingByMac is null &&
                !string.IsNullOrWhiteSpace(incoming.IpAddress) && incoming.IpAddress != "0.0.0.0")
            {
                existingByIp = registry.Values.FirstOrDefault(d =>
                    string.Equals(d.IpAddress, incoming.IpAddress, StringComparison.OrdinalIgnoreCase));
            }

            var existing = existingByMac ?? existingByIp;
            if (existing is not null)
            {
                MergeInto(existing, incoming);
                return existing;
            }

            if (!string.IsNullOrWhiteSpace(incoming.IpAddress) && incoming.IpAddress != "0.0.0.0")
                incoming.RecordObservedIp(incoming.IpAddress);

            return registry.AddOrUpdate(
                incoming.UniqueKey,
                incoming,
                (_, found) =>
                {
                    MergeInto(found, incoming);
                    return found;
                });
        }
    }

    public static void MergeInto(DiscoveredDevice target, DiscoveredDevice source)
    {
        bool targetHasIp = !string.IsNullOrWhiteSpace(target.IpAddress) && target.IpAddress != "0.0.0.0";
        bool sourceHasIp = !string.IsNullOrWhiteSpace(source.IpAddress) && source.IpAddress != "0.0.0.0";

        if (targetHasIp)
            target.RecordObservedIp(target.IpAddress);
        if (sourceHasIp)
            target.RecordObservedIp(source.IpAddress);

        foreach (var obsIp in source.SnapshotObservedIps())
            target.RecordObservedIp(obsIp);

        // G1: Aynı MAC birden fazla IP ile görüldüyse tek kayıtta tut, tüm IP'leri sakla ve tutarlı ana IP seç
        if (targetHasIp && sourceHasIp &&
            !string.Equals(target.IpAddress, source.IpAddress, StringComparison.OrdinalIgnoreCase))
        {
            bool targetHasRichServices = target.SnapshotOpenPorts().Count > 0 ||
                                         target.SnapshotProtocols().Any(p => p != "ARP") ||
                                         !string.IsNullOrWhiteSpace(target.Hostname);
            bool sourceHasRichServices = source.SnapshotOpenPorts().Count > 0 ||
                                         source.SnapshotProtocols().Any(p => p != "ARP") ||
                                         !string.IsNullOrWhiteSpace(source.Hostname);

            // Aktif servis/hostname kanıtı olan IP önceliklidir; eşitlikte en son görülen IP yazılır (G1)
            if (sourceHasRichServices || !targetHasRichServices)
            {
                target.IpAddress = source.IpAddress;
            }

            var allIps = target.SnapshotObservedIps();
            target.AddWarning($"MAC birden fazla IP ile görüldü: {string.Join(", ", allIps)}");
            target.SetFinding("Layer 2 / ARP", "Görülen Tüm IP'ler", string.Join(", ", allIps));
        }
        else if (!targetHasIp && sourceHasIp)
        {
            target.IpAddress = source.IpAddress;
        }

        if (string.IsNullOrWhiteSpace(target.MacAddress) && !string.IsNullOrWhiteSpace(source.MacAddress))
            target.MacAddress = source.MacAddress;

        if (string.IsNullOrWhiteSpace(target.OuiVendor) && !string.IsNullOrWhiteSpace(source.OuiVendor))
            target.OuiVendor = source.OuiVendor;

        target.IsRandomizedMac |= source.IsRandomizedMac;
        target.IsVirtualProxyMac |= source.IsVirtualProxyMac;
        if (string.IsNullOrWhiteSpace(target.DerivedOuiPrefix) && !string.IsNullOrWhiteSpace(source.DerivedOuiPrefix))
            target.DerivedOuiPrefix = source.DerivedOuiPrefix;
        if (string.IsNullOrWhiteSpace(target.DerivedOuiVendor) && !string.IsNullOrWhiteSpace(source.DerivedOuiVendor))
            target.DerivedOuiVendor = source.DerivedOuiVendor;
        target.IsVirtualMachine |= source.IsVirtualMachine;

        if (string.IsNullOrWhiteSpace(target.Hostname) && !string.IsNullOrWhiteSpace(source.Hostname))
            target.Hostname = source.Hostname;

        if (string.IsNullOrWhiteSpace(target.DnsPtrName) && !string.IsNullOrWhiteSpace(source.DnsPtrName))
            target.DnsPtrName = source.DnsPtrName;

        if (string.IsNullOrWhiteSpace(target.NetBiosName) && !string.IsNullOrWhiteSpace(source.NetBiosName))
            target.NetBiosName = source.NetBiosName;

        if (string.IsNullOrWhiteSpace(target.WorkgroupOrDomain) && !string.IsNullOrWhiteSpace(source.WorkgroupOrDomain))
            target.WorkgroupOrDomain = source.WorkgroupOrDomain;

        if (string.IsNullOrWhiteSpace(target.WebTitle) && !string.IsNullOrWhiteSpace(source.WebTitle))
            target.WebTitle = source.WebTitle;

        if (string.IsNullOrWhiteSpace(target.TlsCommonName) && !string.IsNullOrWhiteSpace(source.TlsCommonName))
            target.TlsCommonName = source.TlsCommonName;

        if (!string.IsNullOrWhiteSpace(source.ProfinetStationName))
            target.ProfinetStationName = source.ProfinetStationName;

        if (!string.IsNullOrWhiteSpace(source.ProfinetVendorId))
            target.ProfinetVendorId = source.ProfinetVendorId;

        if (!string.IsNullOrWhiteSpace(source.ProfinetDeviceId))
            target.ProfinetDeviceId = source.ProfinetDeviceId;

        if (!string.IsNullOrWhiteSpace(source.ProfinetRole))
            target.ProfinetRole = source.ProfinetRole;

        if (!string.IsNullOrWhiteSpace(source.S7SecurityMode))
            target.S7SecurityMode = source.S7SecurityMode;

        if (string.IsNullOrWhiteSpace(target.OperatingSystem) && !string.IsNullOrWhiteSpace(source.OperatingSystem))
            target.OperatingSystem = source.OperatingSystem;

        if (target.PingRttMs is null && source.PingRttMs is not null)
            target.PingRttMs = source.PingRttMs;

        if (target.IcmpTtl is null && source.IcmpTtl is not null)
            target.IcmpTtl = source.IcmpTtl;

        if (string.IsNullOrWhiteSpace(target.EstimatedOsByTtl) && !string.IsNullOrWhiteSpace(source.EstimatedOsByTtl))
            target.EstimatedOsByTtl = source.EstimatedOsByTtl;

        if (source.Category != DeviceCategory.Unknown &&
            (target.Category == DeviceCategory.Unknown || source.SnapshotProtocols().Any(p => p != "ARP")))
        {
            target.Category = source.Category;
        }

        if (!string.IsNullOrWhiteSpace(source.Manufacturer) &&
            (string.IsNullOrWhiteSpace(target.Manufacturer) || !source.Manufacturer.StartsWith("Bilinmeyen", StringComparison.OrdinalIgnoreCase)))
        {
            target.Manufacturer = source.Manufacturer;
        }

        if (!string.IsNullOrWhiteSpace(source.ModelOrOrderCode) &&
            (string.IsNullOrWhiteSpace(target.ModelOrOrderCode) || source.ModelOrOrderCode.Length > target.ModelOrOrderCode.Length))
        {
            target.ModelOrOrderCode = source.ModelOrOrderCode;
        }

        if (string.IsNullOrWhiteSpace(target.SerialNumber) && !string.IsNullOrWhiteSpace(source.SerialNumber))
            target.SerialNumber = source.SerialNumber;

        if (string.IsNullOrWhiteSpace(target.FirmwareVersion) && !string.IsNullOrWhiteSpace(source.FirmwareVersion))
            target.FirmwareVersion = source.FirmwareVersion;

        if (!string.IsNullOrWhiteSpace(source.OperatingState) &&
            (string.IsNullOrWhiteSpace(target.OperatingState) || target.OperatingState == "Online"))
        {
            target.OperatingState = source.OperatingState;
        }

        if (!string.IsNullOrWhiteSpace(source.ConnectedSwitchPort))
            target.ConnectedSwitchPort = source.ConnectedSwitchPort;

        foreach (var port in source.SnapshotOpenPorts())
            target.AddOpenPort(port);

        foreach (var port in source.SnapshotClosedPorts())
            target.AddClosedPort(port);

        foreach (var port in source.SnapshotFilteredPorts())
            target.AddFilteredPort(port);

        foreach (var proto in source.SnapshotProtocols())
            target.AddProtocol(proto);

        foreach (var role in source.SnapshotRoles())
            target.AddRole(role);

        foreach (var warn in source.SnapshotWarnings())
            target.AddWarning(warn);

        var targetFindingsBefore = target.SnapshotFindings();
        bool targetHasIgdUpnp =
            targetFindingsBefore.TryGetValue("mDNS / SSDP", out var tUpnp) &&
            ((tUpnp.TryGetValue("UPnP Kök Cihaz Tipi", out var tRoot) && tRoot.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase)) ||
             (tUpnp.TryGetValue("UPnP Üretici", out var tManuf) && !string.IsNullOrWhiteSpace(tManuf) && !ClassificationRules.IsChipsetSdkVendor(tManuf)));

        foreach (var (category, kvps) in source.SnapshotFindings())
        {
            bool sourceIsSubUpnp =
                category.Equals("mDNS / SSDP", StringComparison.OrdinalIgnoreCase) &&
                ((kvps.TryGetValue("UPnP Üretici", out var sManuf) && ClassificationRules.IsChipsetSdkVendor(sManuf)) ||
                 (kvps.TryGetValue("UPnP Kök Cihaz Tipi", out var sRoot) && !sRoot.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase)));

            foreach (var (k, v) in kvps)
            {
                // G1: Ham ARP IP alanı ana target.IpAddress ile çelişmesin (tüm IP'ler "Görülen Tüm IP'ler" içinde saklanır)
                if (category.Equals("Layer 2 / ARP", StringComparison.OrdinalIgnoreCase) &&
                    k.Equals("IP Adresi", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Çoklu UPnP koruması: alt servis/SoC yanıtı (Econet, MediaTek vb.) mevcut IGD/root UPnP bilgilerini ezemez
                if (targetHasIgdUpnp && sourceIsSubUpnp &&
                    category.Equals("mDNS / SSDP", StringComparison.OrdinalIgnoreCase) &&
                    (k.Equals("UPnP Üretici", StringComparison.OrdinalIgnoreCase) ||
                     k.Equals("UPnP Model Adı", StringComparison.OrdinalIgnoreCase) ||
                     k.Equals("UPnP Model No", StringComparison.OrdinalIgnoreCase) ||
                     k.Equals("UPnP Adı (friendlyName)", StringComparison.OrdinalIgnoreCase) ||
                     k.Equals("UPnP Kök Cihaz Tipi", StringComparison.OrdinalIgnoreCase) ||
                     k.Equals("UPnP Cihaz Tipi", StringComparison.OrdinalIgnoreCase)))
                {
                    if (k.Equals("UPnP Üretici", StringComparison.OrdinalIgnoreCase))
                        target.SetFinding("mDNS / SSDP", "UPnP Alt Servis Üreticisi", v);
                    continue;
                }

                target.SetFinding(category, k, v);
            }
        }

        if (!string.IsNullOrWhiteSpace(target.IpAddress) && target.IpAddress != "0.0.0.0" &&
            target.SnapshotFindings().ContainsKey("Layer 2 / ARP"))
        {
            target.SetFinding("Layer 2 / ARP", "IP Adresi", target.IpAddress);
        }

        var pbStations = source.SnapshotProfibusStations();
        if (pbStations.Count > 0)
            target.SetProfibusStations(pbStations);

        foreach (var subMod in source.SnapshotSubModules())
            target.AddSubModule(subMod);
    }
}
