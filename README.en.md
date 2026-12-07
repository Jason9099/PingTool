<div align="center">

# PingTool

**Dual-Stack GUI Ping Monitor & Network Packet Host Discovery Tool**

[![.NET](https://img.shields.io/badge/.NET-10.0%20WPF-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows)](https://github.com/Jason9099/PingTool/releases)
[![Zero Dependencies](https://img.shields.io/badge/NuGet%20Dependencies-0-16A34A)](#architecture)
[![Release](https://img.shields.io/github/v/release/Jason9099/PingTool)](https://github.com/Jason9099/PingTool/releases)

[简体中文](./README.md) | **English**

</div>

---

## Overview

**PingTool** is a lightweight Windows desktop utility built with **.NET 10 WPF** and **zero third-party NuGet dependencies**, designed for network engineers, sysadmins, and industrial automation engineers. It combines **IPv4/IPv6 dual-stack real-time Ping monitoring**, **single-host deep inspection & TCP port probing**, and **packet-based LAN host discovery & fingerprinting**.

---

## Key Features

### 1. Dual-Stack Real-Time Ping Monitor
- Supports **IPv4**, **IPv6**, and **Dual-Stack (v4 + v6)** concurrent Ping with independent live stat cards (sent, received, loss rate, current/min/max/avg latency).
- Configurable interval, timeout, buffer size, and count (`0` for continuous Ping), with live packet-by-packet log, auto-scroll, reset, and one-click summary copy.
- Persistent **Favorites** sidebar (search, add/edit/delete, reorder, double-click to Ping) shared across both Ping Monitor and Host Discovery workspaces.

### 2. Single-Host Deep Inspection & Fingerprinting
- **DNS & Address Classification**: A / AAAA records, reverse PTR lookup, automatic address classification (Public, Private, Loopback, Link-Local, ULA), and one-click copy.
- **Protocol Fingerprint & Link Info**: Local-subnet ARP MAC resolution, built-in MAC OUI vendor lookup (IT, networking, virtualization, and industrial PLC vendors such as Siemens, Rockwell, Schneider, Omron), NetBIOS name/workgroup, HTTP `Server` / `<title>`, SSH banner, TLS certificate `CN`, and combined OS/device inference.
- **Public GeoIP Lookup**: Country/region, city, ISP, organization, ASN, and timezone.
- **Configurable TCP Port Probe**: Supports comma/space lists and port ranges with built-in IT & industrial port mapping (`102 S7comm`, `502 Modbus`, `4840 OPC-UA`, `9600 FINS`, etc.).

### 3. LAN Host Discovery (Active Scan + Passive Packet Capture)
- **Hybrid Dual-Mode Engine** (permanently displayed and toggleable in the bottom global status bar):
  - **Standard Probe Mode (Pure .NET, Zero Dependencies)**: Works out of the box without any driver or admin privileges. Supports ARP, ICMP, NetBIOS (UDP 137), SNMP v2c (UDP 161), multi-service mDNS (UDP 5353), SSDP/UPnP + XML friendly name fetch (UDP 1900), LLMNR (UDP 5355), WS-Discovery/ONVIF (UDP 3702), HTTP/SSH/TLS banners, and reverse PTR.
  - **Enhanced Probe Mode (Npcap)**: Dynamically loads `wpcap.dll` via .NET `NativeLibrary` (zero external packages, graceful fallback when unavailable). Unlocks Layer-2 raw frame sniffing for **ARP broadcast/gratuitous ARP, DHCP hostname & vendor class, LLDP neighbor announcements, Cisco/H3C CDP, PROFINET DCP industrial device discovery, and TCP SYN Window+TTL OS fingerprinting**.
- **Interactive Workflow**: Live host table, collapsible real-time packet feed, instant search/filtering, sorting, double-click row to Ping, context menu (Ping / Inspect / Deep Probe / Add to Favorites / Copy IP or MAC), and UTF-8 CSV export.

### 4. PROFINET Online Access (TIA Portal Style)
- **Cross-Subnet Layer-2 Discovery (Update Accessible Devices)**: Built on IEC 61158-6-10 PROFINET DCP (`0x8892`), supporting physical NICs and virtual L2 adapters such as `TAP-Windows Adapter V9` (with Windows NDIS filter driver noise filtered out) — discovers devices across different IP subnets in the same L2 domain.
- **Rich Industrial Metadata**: Automatically classifies device roles (**PLC Controller / HMI Panel / IO-Device / Industrial Switch**) and displays NameOfStation, IP / Subnet Mask / Default Gateway, IP status, MAC, Device Type, and VendorID / DeviceID.
- **💡 Flash LED Identification**: Sends DCP `Set Signal` to blink the physical device's panel LEDs for on-site cabinet identification.
- **⚙ Online IP & Station Name Assignment**: Assigns IPv4 address, subnet mask, gateway, and PROFINET station name via DCP `Set IP` / `Set NameOfStation` with **Permanent (retentive)** or **Temporary** write options and live device confirmation feedback.

---

## Supported Protocols Matrix

| Protocol / Layer | Mode | Extracted Host Intelligence | Engine |
| :--- | :--- | :--- | :--- |
| **ARP / SendARP** | Active + Passive | IP, MAC address, OUI vendor (detects ICMP-blocked hosts) | Standard / Enhanced |
| **ICMP Echo** | Active | Reachability, RTT latency, initial TTL OS hint | Standard |
| **NetBIOS (UDP 137)** | Active + Passive | Hostname, workgroup/domain, file sharing service, Unit ID MAC | Standard / Enhanced |
| **SNMP v2c (UDP 161)** | Active + Passive | `sysName`, `sysDescr` (switches, routers, printers, gateways) | Standard / Enhanced |
| **mDNS / LLMNR** | Trigger + Passive | `.local` hostname, services (AirPlay/Chromecast/HTTP/SMB), TXT model info | Standard / Enhanced |
| **SSDP / UPnP XML** | Trigger + Passive | `SERVER` header, `<friendlyName>`, `<manufacturer>`, `<modelName>` | Standard / Enhanced |
| **WS-Discovery** | Trigger + Passive | Windows WSD hosts, network printers, ONVIF cameras/NVRs | Standard / Enhanced |
| **HTTP / SSH / TLS** | Active | HTTP `Server` & `<title>`, SSH distro banner, TLS cert `CN`, industrial ports | Standard |
| **DHCP (UDP 67/68)** | Passive L2 | Option 12 Hostname, Option 50 Requested IP, Option 60 Vendor Class | Enhanced (Npcap) |
| **LLDP / CDP** | Passive L2 | Switch/AP system name, platform, Port ID (MAC/IP/text subtypes), Mgmt IP | Enhanced (Npcap) |
| **PROFINET DCP** | Broadcast + Passive | Industrial PLC NameOfStation, DeviceVendorValue, IP & MAC | Enhanced (Npcap) |
| **TCP SYN / SYN-ACK** | Passive L2 | Combined TTL + TCP Window Size OS fingerprint, open service ports | Enhanced (Npcap) |

---

## Getting Started

### Download Pre-built Binary (Recommended)
1. Download `PingTool-v1.0.0-win-x64.zip` or `PingTool.exe` from the [Releases](https://github.com/Jason9099/PingTool/releases) page.
2. Ensure [.NET 10 Desktop Runtime (Windows x64)](https://dotnet.microsoft.com/download/dotnet/10.0) is installed.
3. Double-click `PingTool.exe` to launch.
4. *(Optional)* Install [Npcap](https://npcap.com/) to automatically unlock **Enhanced Probe Mode (Npcap)** in the bottom status bar.

### Build & Test from Source

```powershell
# Clone repository
git clone https://github.com/Jason9099/PingTool.git
cd PingTool

# Run unit tests (39 tests covering packet codecs, range parsing, dual-stack ping, stats & storage)
dotnet test PingTool.sln

# Run in debug mode
dotnet run --project src/PingTool/PingTool.csproj

# Publish single-file Release binary
dotnet publish src/PingTool/PingTool.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o publish
```

---

## Architecture

```text
PingTool/
├── PingTool.sln
├── src/PingTool/
│   ├── Models/                # Stats, favorites, host details, packet observations & host aggregation
│   ├── Services/
│   │   ├── Packets/           # Pure managed zero-dep packet codecs (ARP/LLDP/CDP/DCP/DHCP/SNMP/NetBIOS/mDNS/SSDP/WSD)
│   │   ├── Discovery/         # Active/passive discovery orchestration, multicast listener, banner probe & dynamic Npcap P/Invoke
│   │   └── *.cs               # Dual-stack Ping, DNS resolver, GeoIP, ARP, TCP port probe & JSON storage
│   ├── ViewModels/            # MVVM ViewModels (MainViewModel / HostDiscoveryViewModel / ProtocolStatsViewModel)
│   └── Views/                 # WPF views & card controls
└── tests/PingTool.Tests/      # xUnit test suite
```

---

## License

Licensed under the [MIT License](https://opensource.org/licenses/MIT).
