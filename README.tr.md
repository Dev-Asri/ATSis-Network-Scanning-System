# ATSis Ağ Tarama Sistemi (ATSis Network Scanning System)

[![Dil: Türkçe](https://img.shields.io/badge/Dok%C3%BCmantasyon-T%C3%BCrk%C3%A7e-16A34A?style=for-the-badge)](README.tr.md)
[![Language: English](https://img.shields.io/badge/Docs-English-0284C7?style=for-the-badge)](README.md)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-1E293B?style=for-the-badge)](#6-kaynak-koddan-derleme-ve-testler)
[![.NET 8](https://img.shields.io/badge/.NET-8.0%20WPF-512BD4?style=for-the-badge)](#6-kaynak-koddan-derleme-ve-testler)
[![Güvenlik](https://img.shields.io/badge/OT%20G%C3%BCvenli%C4%9Fi-%25100%20Salt--Okunur-16A34A?style=for-the-badge)](#1-kritik-end%C3%BCstriyel-ot-g%C3%BCvenlik-ilkeleri)
[![İndir](https://img.shields.io/badge/%C4%B0ndir-Derlenmi%C5%9F%20S%C3%BCr%C3%BCm-DC2626?style=for-the-badge)](https://github.com/Dev-Asri/ATSis-Network-Scanning-System/releases/latest)

**%100 Salt-Okunur (Read-Only) OT / IT Endüstriyel Ağ Tarama, Cihaz Tanıma ve Envanter Sistemi**  
*(English name: **ATSis Network Scanning System** — [Click here for detailed English documentation](README.md))*

**Geliştirici & İletişim:** Asri Akdeniz — `asriakdeniz@gmail.com` • [www.asriakdeniz.com](https://www.asriakdeniz.com)

![ATSis Ağ Tarama Sistemi — Ana Envanter ve Pasif Dinleme & Sök-Tak Sekmeleri](atsis%20ag%20tarama%20sistemi.jpg)

---

## Portable (Kurulumsuz) Hazır Sürümü İndir

**Self-Contained Portable** (`.NET 8` kurulumu gerektirmeyen, USB bellekten bile doğrudan çalışan) Windows x64 paketini **[GitHub Releases](https://github.com/Dev-Asri/ATSis-Network-Scanning-System/releases/latest)** sayfasından indirin:
1. **`ATSis-Network-Scanning-System-v1.0.0-win-x64-Portable.zip`** arşivini istediğiniz klasöre veya USB belleğe çıkarın (`ATSisNetworkScanningSystem.exe` + `Data/`).
2. *(İsteğe Bağlı)* Katman 2 PROFINET DCP, LLDP ve Pasif Sök-Tak özellikleri için **[Npcap](https://npcap.com/)** kurabilirsiniz.
3. **`ATSisNetworkScanningSystem.exe`** dosyasını çalıştırın (tam Katman 2 erişimi için Yönetici olarak çalıştırın; Npcap veya Yönetici yetkisi yoksa otomatik olarak Layer 3 modunda güvenle açılır).

---

## 1. Kritik Endüstriyel (OT) Güvenlik İlkeleri

- **%100 Salt-Okunur (Read-Only):** Hiçbir PLC, HMI, Sürücü, Switch veya Router üzerine yazma, IP atama (`PROFINET DCP Set`), parametre değiştirme (`Modbus/S7 Write`, `SNMP SET`) veya reset paketi göndermez.
- **Otomatik OT Trafik Bütçesi ve Hız Sınırlaması:** Eski nesil PLC TCP soket havuzlarını kilitlememek için katı eşzamanlılık sınırı, yoklamalar arası bekleme, soket zaman aşımı (`800–1500 ms`) ve aktif tarama üst sınırı **`/20` (4.094 cihaz)** ile korunur. Tam port taraması (`1–65535`) kesinlikle yapılmaz.
- **%100 Çevrimdışı (Air-Gapped / Offline) Çalışma:** İnternete hiçbir zaman bağlanmaz. Yerel `Data/` klasöründe **40.600+ IEEE OUI** üretici sözlüğü, PROFINET VendorID/DeviceID, ODVA EtherNet/IP CIP, IANA SNMP Enterprise OID ve PROFIBUS DP GSD `Ident_Number` tabloları gömülüdür; ayrıca `Drivers\` klasörü üzerinden %100 çevrimdışı yerel Npcap kurulum asistanı sunar.
- **Npcap Yedekliliği:** Yönetici yetkisi veya Npcap sürücüsü yoksa çökmez; otomatik olarak Layer 3 (`SendARP` + TCP/UDP) moduna geçer.

---

## 2. Alt Ağ (CIDR) Rehberi — `/24` ve `/16` Farkı

| Giriş Biçimi | Alt Ağ Maskesi | Sabit Kısım | Taranan IP Aralığı | Cihaz Sayısı | Açıklama |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `192.168.1.50` veya `/32` | `255.255.255.255` | 32 bit | Tek cihaz | 1 | Tekil cihaz teşhisi |
| `192.168.1.1-192.168.1.50` | Özel aralık | — | `.1` – `.50` | 50 | Hızlı kısmi hat taraması |
| **`192.168.1.0/24`** | `255.255.255.0` | `192.168.1` (24 bit) | `192.168.1.1` – `192.168.1.254` | **254** | Standart makine / ofis ağı |
| `192.168.0.0/22` | `255.255.252.0` | 22 bit | `192.168.0.1` – `192.168.3.254` | 1.022 | Orta ölçekli saha ağı |
| `192.168.0.0/20` | `255.255.240.0` | 20 bit | `192.168.0.1` – `192.168.15.254` | **4.094** | Aktif OT tarama üst sınırı |
| **`192.168.0.0/16`** | `255.255.0.0` | `192.168` (16 bit) | `192.168.0.1` – `192.168.255.254` | **65.534** | OT güvenliği gereği aktif taramada engellenir — `/24` blokları veya **Bilinmeyen IP / Pasif Dinleme** sekmesini kullanın |

---

## 3. Desteklenen 20 Salt-Okunur Keşif Modülü

| Katman / Alan | Protokol Modülü | Port / EtherType | Okunan Bilgiler |
| :--- | :--- | :--- | :--- |
| **Katman 2 / Topoloji** | ARP + IEEE OUI + LAA | `0x0806` | Aktif IP–MAC eşleşmeleri, 40.600+ OUI çözümlemesi, LAA türetilmiş OUI (`firstByte & 0xFD`), VM NIC tespiti |
| **Katman 2 / OT** | PROFINET DCP Identify All | `0x8892` | İstasyon Adı, IP (`0.0.0.0` ve farklı alt ağ dahil), VendorID/DeviceID, IO-Controller/Device rolleri |
| **Katman 2 / OT** | PROFINET I&M0 / I&M1 | `34964/UDP` | Kesin MLFB sipariş kodu, seri no, donanım/yazılım revizyonları |
| **Katman 2 / Pasif** | LLDP Pasif Dinleyici | `0x88CC` | Hiç paket göndermeden paralel (`≥ 35 sn`) dinleme ile komşu switch şasi, port ve VLAN topolojisi |
| **Katman 2 / Hareket** | EtherCAT / SERCOS III / POWERLINK | `0x88A4` / `0x88CD` / `0x88AB` | Gerçek zamanlı hareket kontrol hatlarını pasif algılama |
| **OT PLC** | Siemens S7comm / S7CommPlus | `102/TCP` | COTP doğrulama, MLFB (`6ES7...`), seri no, firmware, CPU `RUN/STOP` durumu (COTP reddeden Windows/WinCC PC'ler PLC sayılmaz) |
| **OT PLC** | Modbus TCP FC43 / FC17 | `502/TCP` | Salt-okunur `Read Device Identification` (MEI 14) ve `Report Server ID` |
| **OT PLC** | EtherNet/IP CIP | `44818/UDP-TCP` | Salt-okunur `ListIdentity` (Üretici, Cihaz Tipi, Ürün Adı, Seri No, Revizyon) |
| **OT OPC** | OPC UA Discovery | `4840/TCP` | Oturum açmadan `GetEndpoints` ve `FindServers`, eski güvenlik politikası (`Basic128Rsa15` / `Basic256`) uyarısı |
| **OT Çoklu Marka** | ADS / FINS / CODESYS / MELSEC / BACnet | `48898`, `9600`, `11740`, `5007`, `47808` | Beckhoff TwinCAT ADS, Omron FINS, CODESYS V3, Mitsubishi MELSEC 3E, BACnet/IP |
| **Saha Ağı Köprüsü** | PROFIBUS DP SZL Köprüsü + GSD | S7 SZL (`0x0094/0x0294/0x00B4`) | Siemens PLC üzerinden bağlı RS-485 PROFIBUS DP slave istasyonları (`1–126`), arıza durumu ve yerel GSD `Ident_Number` modeli |
| **BT / Ağ** | ICMP Ping (Medyan RTT / TTL) + DNS PTR | ICMP / DNS | TCP taramasından önce hafif 5 örnekli medyan RTT, TTL OS tahmini ve ters DNS PTR adı |
| **BT / Windows** | NetBIOS-NS + SMB2 / NTLMSSP | `137/UDP`, `445/TCP` | Bilgisayar adı, Workgroup/Domain, gerçek SMB diyalekti (`2.0.2`–`3.1.1`), Windows / Gömülü Samba ayrımı |
| **BT / Servisler** | WS-Discovery | `3702/UDP` | Windows PC, yazıcı ve IP kamera multicast keşfi |
| **BT / Ağ** | SNMPv2c (Salt-Okunur) | `161/UDP` | Özelleştirilebilir Read-Only Community ile `sysDescr`, `sysName`, `sysObjectID` ve IANA üretici eşleştirmesi |
| **BT / Web** | HTTP / HTTPS & X.509 TLS | `80`, `443`, `8080`, `8443`, `8000` | Server başlığı, gerçek `<title>` (HTTPS öncelikli), TLS Sertifika CN/Subject/Issuer ve HTTPS→HTTP yönlendirme kontrolü |
| **BT / Keşif** | mDNS / SSDP + Konsolide UPnP XML | `5353/UDP`, `1900/UDP` | Çoklu UPnP XML konsolidasyonu (IGD root üretici korunur, EcoNet/MediaTek gibi SoC üreticileri ana üreticiyi ezmez), Android tespiti |
| **Uzak Erişim / HMI** | SSH / RDP / VNC & HMI Banner | `22`, `3389`, `5900`, `5800`, `2308`, `20248` | Parola denemesi olmadan karşılama banner'ı, eski OpenSSH (`< 8.0`) uyarısı, RDP X.224, VNC/Sm@rtServer ve WinCC/Weintek HMI portları |
| **Zaman / OT Senkron** | NTPv4 Sunucu & Saat Sapması | `123/UDP` | Salt-okunur Mode 3 Stratum, RefID (`GPS`/`LOCL`/IP), Sunucu Saati, Offset (ms), Delay, Leap ve Saat Sapması / Senkron Değil uyarıları (+ HTTP `Date` sapma kontrolü) |
| **Ağ / DNS** | Yerel DNS Sunucu & Bayat DDNS | `53/UDP` | Aktif yerel DNS keşfi, yetkisiz/bilinmeyen DNS uyarısı ve FCrDNS (`PTR ↔ A`) bayat DDNS uyuşmazlık tespiti |

---

## 4. Bilinmeyen IP / Pasif Dinleme & Ethernet Kablosu Sök-Tak Sekmesi

Bilgisayarınız **`100.100.100.99`** IP'sindeyken aynı switch/VLAN üzerindeki **`10.10.10.66`** gibi farklı bir IP grubundaki veya hiç paket göndermeyen sessiz bir cihazı bulmak için:

1. **`🔌 Bilinmeyen IP / Pasif Dinleme & Sök-Tak`** sekmesine geçip kablolu Ethernet kartınızı seçin.
2. **`👂 Pasif Dinlemeyi Başlat`** düğmesine tıklayın (Npcap Promiscuous modda tüm alt ağ trafiğini yakalar ve farklı alt ağdaki cihazlar için önerilen PC alt ağını, ör. `10.10.10.x`, gösterir).
3. Sessiz cihazlar için **`🔌 Sök-Tak Modu (Referans Al)`** düğmesine basın, ardından hedef cihazın Ethernet kablosunu söküp 2–3 saniye sonra geri takın. Cihazın açılışta yaydığı **`RFC 5227 ARP Probe (0.0.0.0 → IP)`**, **`Gratuitous ARP`**, **`DHCP Option 50`** veya **`PROFINET DCP Hello`** paketi en üst satırda yeşil olarak yakalanır.
4. **`📡 Alt Ağ Bağımsız Dürt (L2/Broadcast)`** ile PC IP'sinden bağımsız %100 salt-okunur PROFINET DCP Identify All ve `255.255.255.255` UDP broadcast (EtherNet/IP, Beckhoff ADS, CODESYS) sorguları gönderebilirsiniz.
5. Gürültülü cihaz/IP'lerin satırındaki **`İzleme Durdur`** kutusunu işaretleyerek izlemeyi durdurup en alta taşıyabilir, **`Aktar`** kutuları + **`➕ Seçilenleri Envantere Aktar`** ile yalnızca seçtiğiniz cihazları ana envantere (CSV/JSON/PDF raporu için) aktarabilirsiniz.

---

## 5. Gelişmiş Ping Testi Sekmesi (ICMP/TCP, Canlı RTT Grafiği, Jitter & Traceroute)

Sürekli veya belirli sayıda paketle OT/IT hat kararlılığını izlemek için **`📶 Gelişmiş Ping Testi`** sekmesini kullanabilirsiniz:

- **ICMP Echo + Firewall Dostu TCP Port Ping:** ICMP yanıtı kapalı cihazlarda `102` (S7), `502` (Modbus), `4840` (OPC UA), `80/443/445` portları (veya doğrudan `ip:port` yazımı) üzerinden veri yazmadan salt-okunur TCP bağlantı gecikmesi ölçer.
- **Çoklu Hedef Seçimi & Üstte Sabitleme:** Ana envanterden **`Tümünü Seç / Tümünü İptal Et`** seçim penceresiyle veya Pasif tablodan aktarım yapabilir, her satırda **`Ping`** kutusuyla ping atılacak hedefleri seçebilir ve kritik IP'leri **`Üstte`** kutusuyla listenin en tepesine sabitleyebilirsiniz.
- **OT Korumalı Parametreler & İstatistikler:** Aralık (`500–10.000 ms`), Timeout (`300–5.000 ms`), Paket Boyutu (`32–1472 B`), **DF (Parçalama Yok)** MTU testi, **Min/Ort/Medyan/Max RTT**, **Jitter (ms)**, **Kayıp %**, **Uptime %**, **TTL** ve kesinti süresi takibi.
- **Zoom Destekli Canlı RTT Grafiği & PNG Kayıt:** Alarm eşik çizgisi, gecikme sıçrama noktaları ve kırmızı paket kayıp çizgileri; buton/fare tekerleği ile yakınlaştırma (`1.0x–12.0x`), tek tıkla **Resim Kaydet (PNG)** ve seçili IP için **`🧹 Temizle`**.
- **Seçili & Tüm Ping Verileri + Alarmlar + Traceroute:** Seçili IP'ye özel **`📋 Ping Verisi`** (CSV/PDF kayıt butonlarıyla), sağda tek satırda yan yana **`🔔 Kesinti & Alarm`**, **`📊 Tüm Ping Verileri`** ve salt-okunur **`🧭 Traceroute`** sekmeleri — her sekmenin kendi ayrı **`🧹 Temizle`** butonu bulunur.

---

## 6. NTP Saat Testi & Yerel DNS / DDNS Tanılama Sekmeleri

- **`🕒 NTP Saat Testi` (123/UDP — Salt-Okunur):** Çoklu yerel NTP sunucu karşılaştırması (Stratum, RefID, Sunucu Saati, Sapma/Offset ms, Ort Sapma, Delay, Jitter, Root Dispersion, Leap), Envanterden seçimli aktarım, **`Üstte`** sabitleme, zoom'lu canlı **Offset (ms) Grafiği** (**PNG Resim Kaydet**), Mühendislik PC saat karşılaştırma kutusu ve sapma/senkron alarm günlüğü.
- **`🔎 DNS & DDNS` (53/UDP — Salt-Okunur):** Çoklu yerel DNS sunucusunda **`A / AAAA / PTR / CNAME / SRV / TXT / SOA / NS`** sorgulama ve **DNS Replikasyon Farkı** tespiti, tek tıkla **PTR↔A (Bayat DDNS)** doğrulaması, **AD / Kurumsal SRV** (`_ldap`, `_kerberos`, `_gc`, `_ntp`) keşfi ve periyodik **DDNS IP Değişim İzleyici**. Pasif dinleme sekmesi de UDP 123 (NTP), DNS `NXDOMAIN` ve RFC 2136 `DDNS Update` paketlerini ayrıştırır.

---

## 7. Akıllı Sınıflandırma, Yerel IP Atama, Kalıcı Hafıza ve Dışa Aktarma

- **Yerel Ethernet IP Ataması & 3 Sekmeli Sol Panel:** **`Ağ Ayarları`** sekmesinden seçili Ethernet kartına doğrudan Statik IP / Maske / Ağ Geçidi atayabilir veya DHCP'ye dönebilir; **`Cihaz Sayısı`** sekmesinden kilitli OT trafik planını, **`Protokol Ayarları`** sekmesinden 18 protokolü yönetebilirsiniz (alt kısımda sabit Başlat/Durdur + canlı ilerleme çubuğu).
- **Öncelikli Sınıflandırma Motoru:** Default Gateway IP, `UPnP InternetGatewayDevice / WANDevice / WANConnectionDevice` ve router/IAD modelleri (`EX3501`, `VMG3625` vb.) `Router / Gateway` önceliği alır; COTP reddeden IIS/WinCC Unified bilgisayarları doğru biçimde `PC` olarak kalır.
- **LAA / Sanal-Proxy MAC Çözümlemesi:** LAA bitini (`firstByte & 0xFD`, ör. `7A:8C:B5 → 78:8C:B5 TP-Link Systems Inc`) temizleyerek AP/Repeater/Router cihazların sanal/proxy MAC adreslerini doğru tanır.
- **Otomatik Güvenlik Uyarıları:** Eski/EOL **OpenSSH (`< 8.0`)**, **HTTPS → şifresiz HTTP** yönlendirmeleri (`301/302/307/308`), eski **OPC UA** güvenlik politikaları (`Basic128Rsa15`, `Basic256`), yinelenen PROFINET İstasyon Adları ve çoklu IP/MAC çakışmalarını `Uyarılar` sütununda raporlar.
- **Tüm Listelerde Sağ Tık CSV / Yatay PDF & Tek Tıkla Raporlar:**
  - Programdaki **tüm 12 liste** üzerinde sağ tıklayarak **`📄 CSV Olarak Kaydet`** ve **`📑 PDF Olarak Kaydet (Yatay)`** yapılabilir.
  - Ana Envanter için **38 sütunlu CSV** (+ **`OT_Tarama_Ozeti_*.txt`**), tam **JSON** ve yatayda taşmadan sığan **A4 Yatay PDF** üretir.
- **Varsayılan Açık Tema & Tüm Listelerin Hatırlanması:** Uygulama varsayılan olarak **Açık Tema** ile açılır (anlık Açık/Koyu tema, **TR/EN** dil geçişi, **Üstte Tut (`📌`)**) ve kapatıldığında tüm listeler, aktif sekmeler, protokol/adaptör/ping ayarları ile satır seçimleri (`atsis_user_state.json`) otomatik kaydedilip açılışta geri yüklenir.

---

## 8. Kaynak Koddan Derleme ve Testler

### Gereksinimler
- Windows 10 / 11 (x64)
- [.NET 8 SDK (x64)](https://dotnet.microsoft.com/download/dotnet/8.0)
- İsteğe Bağlı (Katman 2 için önerilir): [Npcap](https://npcap.com/)

### Komutlar
```powershell
# Release derleme
dotnet build ATSisNetworkScanningSystem.sln -c Release

# 81 birim ve regresyon testinin tamamını çalıştırma
dotnet test ATSisNetworkScanningSystem.sln -c Release --no-build

# Windows üzerinde tek tıkla derleme ve başlatma
.\baslat.bat
```

---

## İletişim

- **Geliştirici:** Asri Akdeniz
- **E-posta:** `asriakdeniz@gmail.com`
- **Web:** [www.asriakdeniz.com](https://www.asriakdeniz.com)
