# ATSis Network Scanning System (ATSis Ağ Tarama Sistemi)

**%100 Salt-Okunur (Read-Only) OT / IT Endüstriyel Ağ Tarama, Cihaz Tanıma ve Envanter Sistemi**  
*100% Read-Only OT / IT Industrial Network Scanning, Asset Discovery & Diagnostics Suite*

**Geliştirici / Developer:** Asri Akdeniz — `asriakdeniz@gmail.com` • [www.asriakdeniz.com](https://www.asriakdeniz.com)

---

## Özellikler / Key Features

- **%100 Salt-Okunur (Read-Only) OT Güvenliği:** Hiçbir PLC, HMI, Sürücü veya Switch'e yazma, IP atama (`PROFINET DCP Set`), parametre değiştirme (`Modbus/S7 Write`, `SNMP SET`) veya reset komutu göndermez. Eşzamanlı hedef sayısı `1–15`, soket zaman aşımı `800–1500 ms` ve aktif tarama üst sınırı `/20` (4.094 cihaz) ile sınırlandırılmıştır.
- **18 Salt-Okunur OT & IT Keşif Modülü:**
  - Layer 2 & Saha Ağı: `ARP + 40.600+ Offline IEEE OUI + LAA/Türetilmiş OUI`, `PROFINET DCP (0x8892)`, `PROFINET I&M0/1 (34964/UDP)`, `Pasif LLDP (0x88CC)`, `Pasif EtherCAT / SERCOS III / POWERLINK`
  - Endüstriyel Protokoller: `Siemens S7comm / S7CommPlus (102/TCP)`, `Modbus TCP FC43/FC17 (502/TCP)`, `EtherNet/IP CIP (44818)`, `OPC UA Discovery (4840/TCP)`, `Beckhoff ADS`, `Omron FINS`, `CODESYS V3`, `Mitsubishi MELSEC 3E`, `BACnet/IP`, `Siemens S7 SZL PROFIBUS DP Köprüsü + GSD Sözlüğü`
  - BT / Ağ Protokolleri: `ICMP Medyan RTT / TTL + DNS PTR`, `NetBIOS-NS + SMB2/NTLMSSP`, `WS-Discovery (3702/UDP)`, `SNMPv2c (161/UDP)`, `HTTP / HTTPS + X.509 TLS`, `mDNS / SSDP + Konsolide UPnP XML`, `SSH / RDP / VNC & HMI Banner`
- **Bilinmeyen IP / Pasif Dinleme & Ethernet Kablosu Sök-Tak Sekmesi:**
  - PC'den farklı IP grubundaki cihazları (ör. PC `100.100.100.99` iken cihaz `10.10.10.66`) Npcap Promiscuous modda yakalar ve erişim için önerilen PC alt ağını gösterir.
  - Sessiz cihazlar için **Ethernet Kablosu Sök-Tak** modu (`RFC 5227 ARP Probe`, `Gratuitous ARP`, `DHCP Option 50`, `PROFINET DCP Hello` yakalama).
  - Satır bazlı **`İzleme Durdur`** (işaretli cihaz/IP'yi susturup alta alma) ve **`Aktar`** (seçilenleri ana envantere aktarma).
- **Akıllı Sınıflandırma & Güvenlik Uyarıları:**
  - `Router / Gateway` önceliği, çoklu UPnP XML birleştirme, `firstByte & 0xFD` türetilmiş LAA OUI (`Sanal / Proxy MAC (LAA)`), eski/EOL `OpenSSH < 8.0`, `HTTPS → HTTP` yönlendirme (301/302/307/308) ve eski `OPC UA` politika uyarıları.
- **Dışa Aktarma & Modern WPF Arayüzü:**
  - Tek tıkla **38 sütunlu CSV** (+ otomatik `OT_Tarama_Ozeti_*.txt`), **JSON** ve **A4 Yatay (Landscape) PDF** dışa aktarma.
  - Koyu/Açık tema, Türkçe/İngilizce (`TR`/`EN`) anlık dil desteği, Üstte Tut (`Topmost`) ve kapsamlı dahili Yardım kılavuzu.

---

## Gereksinimler & Çalıştırma / Requirements & Quick Start

- **İşletim Sistemi:** Windows 10 / 11 (x64)
- **SDK:** .NET 8 SDK (`net8.0-windows`)
- **Layer 2 (İsteğe Bağlı / Önerilen):** [Npcap](https://npcap.com/) + Yönetici yetkisi (Npcap yoksa uygulama otomatik olarak Layer 3 modunda çalışır).

```powershell
# Derle ve birim testlerini çalıştır
dotnet build OtNetworkDiscovery.sln -c Release
dotnet test OtNetworkDiscovery.sln -c Release --no-build
```

Windows üzerinde tek tıkla başlatmak için kök klasördeki **`baslat.bat`** dosyasını çalıştırın.
