# ATSis Network Scanning System

[![Language: English](https://img.shields.io/badge/Docs-English-0284C7?style=for-the-badge)](README.md)
[![Dil: Türkçe](https://img.shields.io/badge/Dok%C3%BCmantasyon-T%C3%BCrk%C3%A7e-16A34A?style=for-the-badge)](README.tr.md)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-1E293B?style=for-the-badge)](#requirements--quick-start)
[![.NET 8](https://img.shields.io/badge/.NET-8.0%20WPF-512BD4?style=for-the-badge)](#build-from-source)
[![Safety](https://img.shields.io/badge/OT%20Safety-100%25%20Read--Only-16A34A?style=for-the-badge)](#1-strict-industrial-ot-safety-principles)
[![Release](https://img.shields.io/badge/Download-Compiled%20Release-DC2626?style=for-the-badge)](https://github.com/Dev-Asri/ATSis-Network-Scanning-System/releases/latest)

**100% Read-Only OT / IT Industrial Network Scanning, Asset Discovery & Diagnostics Suite**  
*(Türkçe ad: **ATSis Ağ Tarama Sistemi** — [Detaylı Türkçe açıklama sayfası için tıklayın](README.tr.md))*

**Developer & Contact:** Asri Akdeniz — `asriakdeniz@gmail.com` • [www.asriakdeniz.com](https://www.asriakdeniz.com)

![ATSis Network Scanning System — Main Inventory & Passive Cable-Swap Tabs](atsis%20ag%20tarama%20sistemi.jpg)

---

## Download Portable Compiled Binary (No Installation Required)

Download the **Self-Contained Portable** Windows x64 package from **[GitHub Releases](https://github.com/Dev-Asri/ATSis-Network-Scanning-System/releases/latest)** (no `.NET 8 Runtime` installation needed — runs directly from any folder or USB drive):
1. Extract **`ATSis-Network-Scanning-System-v1.0.0-win-x64-Portable.zip`** to any folder or USB stick (`ATSisNetworkScanningSystem.exe` + `Data/`).
2. *(Optional)* Install **[Npcap](https://npcap.com/)** for full Layer 2 PROFINET DCP, LLDP & Passive Cable-Swap features.
3. Run **`ATSisNetworkScanningSystem.exe`** (Run as Administrator for full Layer 2 access; runs safely in Layer 3 fallback mode without Admin/Npcap).

---

## 1. Strict Industrial (OT) Safety Principles

- **100% Read-Only Operation:** Never sends write, configuration, IP assignment (`PROFINET DCP Set`), Modbus/S7 write, `SNMP SET`, or reset frames to any PLC, HMI, Drive, Switch, or Router.
- **Automatic OT Traffic Budget & Rate-Limiting:** Protects legacy PLC TCP socket pools with strict concurrency limits, inter-probe pacing delays, socket timeouts (`800–1500 ms`), and an active scan scope cap of **`/20` (4,094 hosts)**. Full 1–65535 port scans are never performed.
- **100% Air-Gapped / Offline Operation:** Zero internet connectivity required or attempted. Includes local offline dictionaries (`Data/`) with **40,600+ IEEE OUI** vendor prefixes, PROFINET VendorID/DeviceID tables, ODVA EtherNet/IP CIP codes, IANA SNMP Enterprise OIDs, and PROFIBUS DP GSD `Ident_Number` definitions, plus a 100% offline local Npcap installer assistant (`Drivers\`).
- **Graceful Npcap Fallback:** Automatically detects Administrator privileges and Npcap availability; if absent, falls back smoothly to Layer 3 (`SendARP` + TCP/UDP) without crashing.

---

## 2. Understanding CIDR Subnets (`/24` vs. `/16`)

| Target Input | Subnet Mask | Fixed Prefix | Usable IP Range | Host Count | Notes |
| :--- | :--- | :--- | :--- | ---: | :--- |
| `192.168.1.50` or `/32` | `255.255.255.255` | All 32 bits | Single host | 1 | Targeted device inspection |
| `192.168.1.1-192.168.1.50` | Custom range | — | `.1` – `.50` | 50 | Fast partial segment scan |
| **`192.168.1.0/24`** | `255.255.255.0` | `192.168.1` (24 bits) | `192.168.1.1` – `192.168.1.254` | **254** | Standard plant cell / LAN |
| `192.168.0.0/22` | `255.255.252.0` | 22 bits | `192.168.0.1` – `192.168.3.254` | 1,022 | Medium plant network |
| `192.168.0.0/20` | `255.255.240.0` | 20 bits | `192.168.0.1` – `192.168.15.254` | **4,094** | Max active OT scan cap |
| **`192.168.0.0/16`** | `255.255.0.0` | `192.168` (16 bits) | `192.168.0.1` – `192.168.255.254` | **65,534** | Blocked in active mode for OT safety — use `/24` blocks or the **Unknown IP / Passive** tab |

---

## 3. Supported Read-Only Discovery Modules (20 Protocols)

| Layer / Domain | Protocol Module | Port / EtherType | Data Extracted |
| :--- | :--- | :--- | :--- |
| **Layer 2 / Topology** | ARP + IEEE OUI + LAA | `0x0806` | Active IP–MAC pairs, 40,600+ OUI lookup, LAA derived OUI (`firstByte & 0xFD`), VM NIC detection |
| **Layer 2 / OT** | PROFINET DCP Identify All | `0x8892` | Station Name, IP suite (even `0.0.0.0` / out-of-subnet), VendorID/DeviceID, IO-Controller/Device roles |
| **Layer 2 / OT** | PROFINET I&M0 / I&M1 | `34964/UDP` | Verified MLFB order code, serial number, HW/SW firmware revisions |
| **Layer 2 / Passive** | Passive LLDP Listener | `0x88CC` | Parallel zero-transmit capture (`≥ 35s`) of neighbor switch Chassis ID, Port ID, System Name & VLAN |
| **Layer 2 / Motion** | EtherCAT / SERCOS III / POWERLINK | `0x88A4` / `0x88CD` / `0x88AB` | Passive real-time motion bus frame detection |
| **OT PLC** | Siemens S7comm / S7CommPlus | `102/TCP` | COTP verification, MLFB (`6ES7...`), serial number, firmware, CPU `RUN/STOP` state (PCs rejecting COTP are never misclassified as PLCs) |
| **OT PLC** | Modbus TCP FC43 / FC17 | `502/TCP` | Read Device Identification (MEI 14) & Report Server ID |
| **OT PLC** | EtherNet/IP CIP | `44818/UDP-TCP` | Read-only `ListIdentity` (Vendor, Device Type, Product Name, Serial, Revision) |
| **OT OPC** | OPC UA Discovery | `4840/TCP` | Sessionless `GetEndpoints` & `FindServers`, application info, deprecated policy checks (`Basic128Rsa15` / `Basic256`) |
| **OT Multi-Vendor** | ADS / FINS / CODESYS / MELSEC / BACnet | `48898`, `9600`, `11740`, `5007`, `47808` | Beckhoff TwinCAT ADS, Omron FINS, CODESYS V3, Mitsubishi MELSEC 3E, BACnet/IP |
| **Fieldbus Bridge** | PROFIBUS DP SZL Bridge + GSD | S7 SZL (`0x0094/0x0294/0x00B4`) | Attached RS-485 PROFIBUS DP slave addresses (`1–126`), fault states & local GSD `Ident_Number` matching |
| **IT / Network** | ICMP Ping (Median RTT / TTL) + DNS PTR | ICMP / DNS | Lightweight 5-sample median RTT (before TCP probes), TTL OS estimation & reverse DNS PTR |
| **IT / Windows** | NetBIOS-NS + SMB2 / NTLMSSP | `137/UDP`, `445/TCP` | Computer name, Workgroup/Domain, exact SMB dialect (`2.0.2`–`3.1.1`), Windows vs. Embedded Samba detection |
| **IT / Services** | WS-Discovery | `3702/UDP` | Multicast discovery of Windows hosts, printers & IP cameras |
| **IT / Network** | SNMPv2c (Read-Only) | `161/UDP` | `sysDescr`, `sysName`, `sysObjectID`, IANA Enterprise mapping (customizable read-only Community) |
| **IT / Web** | HTTP / HTTPS & X.509 TLS | `80`, `443`, `8080`, `8443`, `8000` | Server header, meaningful `<title>` (HTTPS priority), TLS Certificate CN/Subject/Issuer, HTTPS→HTTP redirect check |
| **IT / Discovery** | mDNS / SSDP + Consolidated UPnP XML | `5353/UDP`, `1900/UDP` | Multi-XML UPnP consolidation (IGD root vendor preserved over nested SoC vendors like EcoNet/MediaTek), Android detection |
| **Remote / HMI** | SSH / RDP / VNC & HMI Banners | `22`, `3389`, `5900`, `5800`, `2308`, `20248` | Zero-login greeting banners, EOL OpenSSH (`< 8.0`) alerting, RDP X.224, VNC/Sm@rtServer & WinCC/Weintek HMI ports |
| **Time / OT Sync** | NTPv4 Server & Clock Drift | `123/UDP` | Read-only Mode 3 Stratum, RefID (`GPS`/`LOCL`/IP), Server Time, Offset (ms), Delay, Leap status & Clock Drift / Unsynchronized alerts (+ HTTP `Date` drift check) |
| **Network / DNS** | Local DNS Server & Stale DDNS | `53/UDP` | Active local DNS discovery, rogue/unknown DNS warning & FCrDNS (`PTR ↔ A`) stale DDNS mismatch detection |

---

## 4. Unknown IP / Passive Listening & Ethernet Cable-Swap Tab

Need to locate a device configured on **`10.10.10.66`** while your PC is on **`100.100.100.99`**, or a completely silent device that sends no periodic traffic?

1. Switch to the **`🔌 Unknown IP / Passive & Cable Swap`** tab and select your wired Ethernet adapter.
2. Click **`👂 Start Passive Listen`** (Npcap Promiscuous mode captures all Layer 2/3 broadcast/multicast frames across unknown subnets and suggests the matching PC subnet, e.g., `10.10.10.x`).
3. For silent devices, click **`🔌 Cable-Swap Mode (Baseline)`**, unplug the device's Ethernet cable for 2–3 seconds, and reconnect it. The device's link-up **`RFC 5227 ARP Probe (0.0.0.0 → IP)`**, **`Gratuitous ARP`**, **`DHCP Option 50`**, or **`PROFINET DCP Hello`** frame is pinned to the top in green.
4. Click **`📡 Subnet-Independent Probe (L2/Broadcast)`** to send strictly read-only PROFINET DCP Identify All + `255.255.255.255` UDP broadcast queries (EtherNet/IP, Beckhoff ADS, CODESYS).
5. Use **`Pause Watch`** (before Status) to ignore packets from noisy devices and move them to the bottom of the table, and **`Import`** checkboxes + **`➕ Import Selected`** to copy selected rows into the main inventory for CSV/JSON/PDF export.

---

## 5. Advanced Ping Test Tab (ICMP/TCP, Live RTT Chart, Jitter & Traceroute)

Switch to **`📶 Advanced Ping Test`** for continuous or counted OT/IT line stability diagnostics:

- **ICMP Echo + Firewall-Friendly TCP Port Ping:** Measure latency even when ICMP is blocked using read-only TCP handshakes (`102` S7, `502` Modbus, `4840` OPC UA, `80/443/445`, or `ip:port` syntax).
- **Multi-Target Selection & Pin-Top:** Import devices selectively from the main Inventory (**Select All / Deselect All** dialog) or Passive tab, toggle individual **`Ping`** checkboxes, and pin critical IPs to the top of the list with the **`Top`** (`Üstte`) checkbox.
- **OT-Safe Parameters & Live Metrics:** Configurable interval (`500–10,000 ms`), timeout (`300–5,000 ms`), payload size (`32–1472 B`), **DF (Don't Fragment)** MTU test, **Min/Avg/Median/Max RTT**, **Jitter (ms)**, **Loss %**, **Uptime %**, **TTL**, and outage duration tracking.
- **Zoomable Live RTT Chart & PNG Export:** Pure-WPF vector chart with threshold line, spike dots, red loss markers, button & mouse-wheel zoom (`1.0x–12.0x`), one-click **Save PNG**, and per-IP **`🧹 Clear`**.
- **Selected & All Ping Data + Alerts + Traceroute:** Dedicated **`📋 Ping Data`** tab (for the selected IP, with CSV/PDF export), side-by-side **`🔔 Alerts`**, **`📊 All Ping Data`** (all selected IPs chronologically), and read-only **`🧭 Traceroute`** tabs — each with its own **`🧹 Clear`** button and full **CSV / A4 Landscape PDF** reporting.

---

## 6. NTP Clock Test & Local DNS / DDNS Diagnostics Tabs

- **`🕒 NTP Clock Test` (123/UDP — Read-Only):** Multi-target local NTP comparison (Stratum, RefID, Server Time, Offset ms, Avg Offset, Delay, Jitter, Root Dispersion, Leap), Inventory import dialog, **`Top`** pin-to-top, zoomable live **Offset (ms) Chart** with **Save PNG**, engineering PC clock comparison box, and drift/unsynchronized alert log.
- **`🔎 DNS & DDNS` (53/UDP — Read-Only):** Query & compare **`A / AAAA / PTR / CNAME / SRV / TXT / SOA / NS`** records across multiple local DNS servers (**DNS Replication Mismatch** detection), one-click **PTR↔A (Stale DDNS)** audit, **AD / Enterprise SRV** (`_ldap`, `_kerberos`, `_gc`, `_ntp`) discovery, and periodic **DDNS IP Change Monitor**. Passive sniffing also decodes UDP 123 (NTP), DNS `NXDOMAIN`, and RFC 2136 `DDNS Update` packets.

---

## 7. Smart Classification, Local IP Assignment, Persistence & Reporting

- **Local Ethernet IP Assignment & 3-Tab Left Sidebar:** Assign static IPv4 / Subnet Mask / Gateway or revert to DHCP directly from the **`Network`** tab, configure locked OT traffic budgets in **`Device Count`**, and toggle all 18 protocols in **`Protocols`** — with Start/Stop and live progress bar pinned at the bottom.
- **Priority Classification Engine:** Default Gateway IP, `UPnP InternetGatewayDevice / WANDevice / WANConnectionDevice`, and router models (`EX3501`, `VMG3625`, etc.) are classified as `Router / Gateway` ahead of AP/Repeater signatures; WinCC Unified / IIS hosts rejecting S7 COTP remain `PC`.
- **Virtual / Proxy MAC (LAA) Resolution:** Clears the LAA bit (`firstByte & 0xFD`, e.g., `7A:8C:B5 → 78:8C:B5 TP-Link Systems Inc`) to accurately identify virtual/proxy MACs on repeaters/APs/routers.
- **Automated Security Warnings:** Flags EOL **OpenSSH (`< 8.0`)**, **HTTPS → unencrypted HTTP** redirects (`301/302/307/308`), deprecated **OPC UA** security policies (`Basic128Rsa15`, `Basic256`), duplicate PROFINET Station Names, and multi-IP MAC anomalies.
- **Universal Right-Click Exports & Reports:**
  - **Every table (`DataGrid`)** across the entire application supports right-click **`📄 Save as CSV (UTF-8)`** and **`📑 Save as PDF (Landscape)`**.
  - Main Inventory exports **38-column CSV** (+ companion **`OT_Tarama_Ozeti_*.txt`**), full **JSON**, and auto-fitted **A4 Landscape PDF**.
- **Default Light Theme & Persistent Workspace:** Launches in **Light Theme** by default (instant Light/Dark & **TR/EN** switch, **Always On Top (`📌`)**) and automatically saves & restores all lists, active tabs, protocol switches, adapter settings, and row checkboxes in `atsis_user_state.json`.

---

## 8. Build from Source & Tests

### Requirements
- Windows 10 / 11 (x64)
- [.NET 8 SDK (x64)](https://dotnet.microsoft.com/download/dotnet/8.0)
- Optional (recommended for Layer 2): [Npcap](https://npcap.com/)

### Commands
```powershell
# Build Release
dotnet build ATSisNetworkScanningSystem.sln -c Release

# Run all 81 unit & regression tests
dotnet test ATSisNetworkScanningSystem.sln -c Release --no-build

# One-click build & launch on Windows
.\baslat.bat
```

---

## Contact & License

- **Author:** Asri Akdeniz
- **Email:** `asriakdeniz@gmail.com`
- **Website:** [www.asriakdeniz.com](https://www.asriakdeniz.com)
