<div align="center">

# PingTool

**双栈 GUI Ping 实时统计与网络报文主机探测工具**

[![.NET](https://img.shields.io/badge/.NET-10.0%20WPF-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64-0078D6?logo=windows)](https://github.com/Jason9099/PingTool/releases)
[![Zero Dependencies](https://img.shields.io/badge/NuGet%20Dependencies-0-16A34A)](#技术架构)
[![Release](https://img.shields.io/github/v/release/Jason9099/PingTool)](https://github.com/Jason9099/PingTool/releases)

**简体中文** | [English](./README.en.md)

</div>

---

## 简介

**PingTool** 是一款面向网络工程师、运维人员与工业自动化工程师的轻量级 Windows 桌面工具，基于 **.NET 10 WPF** 构建，**零第三方 NuGet 依赖**。它集成了 **IPv4/IPv6 双栈实时 Ping 统计**、**单主机深度详情与端口探测**，以及 **基于网络报文的局域网主机发现与指纹识别**。

---

## 核心功能

### 1. 双栈实时 Ping 监控
- 支持 **IPv4**、**IPv6** 以及 **双栈并行（v4+v6）** 探测，两个协议族独立展示实时统计卡片（已发送、成功、丢包率、当前/最小/最大/平均延时）。
- 支持自定义探测间隔、超时时间、包长与次数（`0` 为持续 Ping），实时逐包日志支持自动滚动、重置统计与一键复制摘要。
- 内置持久化**收藏夹**（支持搜索、增删改、排序与双击立即 Ping），在「Ping 监控」与「主机探测」视图间共享。

### 2. 单主机深度详情与协议指纹
- **DNS 与地址属性**：A / AAAA 记录解析、反向 PTR、公网/私网/回环/链路本地/ULA 自动分类与一键复制。
- **协议指纹与链路信息**：同网段 ARP MAC 地址解析、内置 MAC OUI 厂商库（涵盖网络设备、PC/虚拟化及西门子/罗克韦尔/施耐德/欧姆龙等工业厂商）、NetBIOS 名称/工作组、HTTP `Server`/`<title>`、SSH Banner、TLS 证书 `CN` 提取及综合操作系统/设备推断。
- **公网归属地 (GeoIP)**：国家/地区、省州/城市、ISP、所属机构、ASN 与时区查询。
- **可配置 TCP 端口连通性探测**：支持逗号/空格分隔与端口区间，内置常见 IT 与工控协议端口识别（`102 S7comm`、`502 Modbus`、`4840 OPC-UA`、`9600 FINS` 等）。

### 3. 局域网主机探测（主动扫描 + 被动报文监听）
- **双模式混合引擎**（底部全局状态栏常驻显示并支持一键切换）：
  - **标准探测模式（纯 .NET 零依赖）**：无需安装任何驱动、无需管理员权限即可运行。支持 ARP、ICMP、NetBIOS (UDP 137)、SNMP v2c (UDP 161)、多服务 mDNS (UDP 5353)、SSDP/UPnP + XML 友好名解析 (UDP 1900)、LLMNR (UDP 5355)、WS-Discovery/ONVIF (UDP 3702)、HTTP/SSH/TLS Banner 与反向 PTR。
  - **增强探测模式 (Npcap)**：通过 .NET `NativeLibrary` 动态加载系统 `wpcap.dll`（不引入任何外部包，未安装或无权限时平滑降级）。额外解锁二层原始帧监听，支持 **ARP 广播/免费 ARP、DHCP 主机名与厂商类、LLDP 邻居通告、CDP 思科/华三发现协议、PROFINET DCP 工业设备发现、TCP SYN Window+TTL 组合指纹**。
- **交互与联动**：实时在线主机列表、可折叠「实时网络报文解析流」、关键字过滤、列排序、双击数据行立即 Ping、右键查看详情 / 深度探测 / 加入收藏夹 / 复制 IP/MAC，以及 UTF-8 CSV 导出。

### 4. PROFINET 在线访问（西门子博途风格）
- **跨网段二层直扫（更新可访问的设备）**：基于 IEC 61158-6-10 PROFINET DCP 协议（EtherType `0x8892`），支持物理网卡及 `TAP-Windows Adapter V9` 等虚拟二层网卡（自动过滤 Windows NDIS 过滤驱动噪点），无需同网段 IP 即可扫出同一二层网络中的所有西门子/PROFINET 设备。
- **完整工控信息解析**：自动分类设备角色（**PLC 控制器 / HMI 触摸屏 / IO 从站 / 工业交换机**），展示站名（NameOfStation）、IP / 子网掩码 / 默认网关、IP 状态、MAC、设备型号/系列及 VendorID / DeviceID。
- **💡 闪烁 LED 定位**：向目标设备发送 DCP `Set Signal` 指令，触发面板指示灯闪烁，便于现场机柜定位物理设备。
- **⚙ 在线分配 IP / 修改站名**：通过 DCP `Set IP` / `Set NameOfStation` 在线配置设备 IP、子网掩码、默认网关与站名，支持**永久写入（掉电保持）**与**临时写入**，并实时反馈设备应答结果。

---

## 支持的协议与信息提取一览

| 协议 / 层级 | 探测方式 | 提取的主机信息 | 所需模式 |
| :--- | :--- | :--- | :--- |
| **ARP / SendARP** | 主动 + 被动 | IP、MAC 地址、OUI 设备厂商（可发现禁 Ping 设备） | 标准 / 增强 |
| **ICMP Echo** | 主动 | 在线状态、RTT 延时、TTL 操作系统初判 | 标准 |
| **NetBIOS (UDP 137)** | 主动 + 被动 | 计算机名、工作组/域、文件共享服务、Unit ID MAC | 标准 / 增强 |
| **SNMP v2c (UDP 161)** | 主动 + 被动 | `sysName`、`sysDescr`（交换机/路由/打印机/网关型号） | 标准 / 增强 |
| **mDNS / LLMNR** | 主动触发 + 被动 | `.local` 主机名、服务实例（AirPlay/Chromecast/HTTP/SMB）、TXT 设备型号 | 标准 / 增强 |
| **SSDP / UPnP XML** | 主动触发 + 被动 | `SERVER` 版本、`<friendlyName>`、`<manufacturer>`、`<modelName>` | 标准 / 增强 |
| **WS-Discovery** | 主动触发 + 被动 | Windows WSD 主机、网络打印机、ONVIF 摄像机/NVR | 标准 / 增强 |
| **HTTP / SSH / TLS** | 主动 | HTTP `Server` 与 `<title>`、SSH 版本发行版、TLS 证书 `CN`、工控端口特征 | 标准 |
| **DHCP (UDP 67/68)** | 被动二层 | Option 12 主机名、Option 50 请求 IP、Option 60 厂商类（OS 指纹） | 增强 (Npcap) |
| **LLDP / CDP** | 被动二层 | 交换机/AP 系统名、型号平台、端口 ID（支持 MAC/IP/文本子类型）、管理 IP | 增强 (Npcap) |
| **PROFINET DCP** | 主动广播 + 被动 | 工业 PLC 站名（NameOfStation）、型号（DeviceVendorValue）、IP 与 MAC | 增强 (Npcap) |
| **TCP SYN / SYN-ACK** | 被动二层 | TTL + TCP Window Size 组合操作系统指纹、开放服务端口 | 增强 (Npcap) |

---

## 快速开始

### 直接下载运行（推荐）
1. 前往 [Releases](https://github.com/Jason9099/PingTool/releases) 页面下载最新版本的 `PingTool-v1.0.0-win-x64.zip` 或 `PingTool.exe`。
2. 确保系统已安装 [.NET 10 Desktop Runtime (Windows x64)](https://dotnet.microsoft.com/download/dotnet/10.0)。
3. 双击 `PingTool.exe` 即可运行。
4. *(可选)* 如需启用底部状态栏的 **增强探测模式 (Npcap)**，安装 [Npcap](https://npcap.com/) 即可自动识别解锁。

### 从源码构建与测试

```powershell
# 克隆仓库
git clone https://github.com/Jason9099/PingTool.git
cd PingTool

# 运行单元测试（39 项核心逻辑与协议报文解析测试）
dotnet test PingTool.sln

# 启动调试运行
dotnet run --project src/PingTool/PingTool.csproj

# 发布单文件 Release 二进制
dotnet publish src/PingTool/PingTool.csproj -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true -o publish
```

---

## 技术架构

```text
PingTool/
├── PingTool.sln
├── src/PingTool/
│   ├── Models/                # 统计、收藏、主机详情、报文观测与聚合模型
│   ├── Services/
│   │   ├── Packets/           # 纯托管零依赖协议编解码器 (ARP/LLDP/CDP/DCP/DHCP/SNMP/NetBIOS/mDNS/SSDP/WSD)
│   │   ├── Discovery/         # 主被动探测编排、多播监听、Banner 抓取与动态 Npcap P/Invoke
│   │   └── *.cs               # 双栈 Ping、DNS 解析、GeoIP、ARP、TCP 端口探测与 JSON 存储
│   ├── ViewModels/            # MVVM ViewModel (MainViewModel / HostDiscoveryViewModel / ProtocolStatsViewModel)
│   └── Views/                 # WPF 界面视图与卡片组件
└── tests/PingTool.Tests/      # xUnit 单元测试（协议报文解析、网段计算、双栈 Ping、统计与存储）
```

---

## License

本项目采用 [MIT License](https://opensource.org/licenses/MIT) 许可协议。
