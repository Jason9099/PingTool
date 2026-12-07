using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using PingTool.Models;
using PingTool.Services.Packets;

namespace PingTool.Services.Discovery;

public sealed class HostDiscoveryService
{
    public const int MaxScanHosts = 1024;

    private readonly PassiveMulticastListener _multicastListener;
    private readonly NpcapNativeCapture _npcapCapture;
    private readonly ActiveBannerProbeService _bannerProbeService;

    public HostDiscoveryService(
        PassiveMulticastListener? multicastListener = null,
        NpcapNativeCapture? npcapCapture = null,
        ActiveBannerProbeService? bannerProbeService = null)
    {
        _multicastListener = multicastListener ?? new PassiveMulticastListener();
        _npcapCapture = npcapCapture ?? new NpcapNativeCapture();
        _bannerProbeService = bannerProbeService ?? new ActiveBannerProbeService();
    }

    public static IReadOnlyList<NetworkAdapterOption> GetAvailableAdapters()
    {
        var result = new List<NetworkAdapterOption>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                var props = nic.GetIPProperties();
                var macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                string macStr = macBytes.Length == 6 ? MacVendorLookup.FormatMacBytes(macBytes) : "-";

                foreach (var uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork || uni.IPv4Mask is null)
                    {
                        continue;
                    }

                    int prefix = CountMaskBits(uni.IPv4Mask);
                    // For very wide subnets like /16, default UI suggestion to /24 around local IP
                    int suggestedPrefix = prefix < 22 ? 24 : prefix;
                    string cidr = BuildNetworkCidr(uni.Address, suggestedPrefix);

                    result.Add(new NetworkAdapterOption
                    {
                        InterfaceId = nic.Id,
                        Name = nic.Name,
                        Description = nic.Description,
                        LocalIp = uni.Address,
                        SubnetMask = uni.IPv4Mask,
                        PrefixLength = prefix,
                        DefaultCidr = cidr,
                        MacAddress = macStr,
                        PhysicalAddressBytes = macBytes
                    });
                }
            }
        }
        catch
        {
            // Ignore NIC enumeration errors
        }

        return result;
    }

    public static (IReadOnlyList<IPAddress> Addresses, string? ErrorMessage) ParseTargetRange(
        string? rawRange,
        int maxHosts = MaxScanHosts)
    {
        if (string.IsNullOrWhiteSpace(rawRange))
        {
            return ([], "请输入网段（如 192.168.1.0/24）或 IP 区间（如 192.168.1.1-192.168.1.254）。");
        }

        string text = rawRange.Trim();

        // Case 1: CIDR notation (e.g. 192.168.1.0/24)
        int slashIdx = text.IndexOf('/');
        if (slashIdx > 0)
        {
            if (!IPAddress.TryParse(text[..slashIdx].Trim(), out var baseIp) ||
                baseIp.AddressFamily != AddressFamily.InterNetwork ||
                !int.TryParse(text[(slashIdx + 1)..].Trim(), out int prefix) ||
                prefix is < 0 or > 32)
            {
                return ([], "无效的 IPv4 CIDR 格式，示例：192.168.1.0/24");
            }

            uint ipVal = Ipv4ToUint(baseIp);
            uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
            uint network = ipVal & mask;
            uint broadcast = network | ~mask;

            uint firstHost = prefix >= 31 ? network : network + 1;
            uint lastHost = prefix >= 31 ? broadcast : broadcast - 1;
            long count = (long)lastHost - firstHost + 1;

            if (count <= 0)
            {
                return ([], "该网段没有可扫描的主机地址。");
            }

            if (count > maxHosts)
            {
                return ([], $"网段包含 {count} 个地址，超过单次安全扫描上限 ({maxHosts})，请缩小范围（如 /24 或 /22）。");
            }

            var list = new List<IPAddress>((int)count);
            for (uint cur = firstHost; cur <= lastHost; cur++)
            {
                list.Add(UintToIpv4(cur));
                if (cur == uint.MaxValue) break;
            }

            return (list, null);
        }

        // Case 2: Range notation (e.g. 192.168.1.1-192.168.1.100 or 192.168.1.1-100)
        int dashIdx = text.IndexOf('-');
        if (dashIdx > 0)
        {
            string left = text[..dashIdx].Trim();
            string right = text[(dashIdx + 1)..].Trim();

            if (!IPAddress.TryParse(left, out var startIp) || startIp.AddressFamily != AddressFamily.InterNetwork)
            {
                return ([], "无效的起始 IPv4 地址。");
            }

            IPAddress? endIp;
            if (byte.TryParse(right, out byte lastOctet))
            {
                byte[] b = startIp.GetAddressBytes();
                endIp = new IPAddress([b[0], b[1], b[2], lastOctet]);
            }
            else if (!IPAddress.TryParse(right, out endIp) || endIp.AddressFamily != AddressFamily.InterNetwork)
            {
                return ([], "无效的结束 IPv4 地址。");
            }

            uint startVal = Ipv4ToUint(startIp);
            uint endVal = Ipv4ToUint(endIp);
            if (endVal < startVal)
            {
                return ([], "结束 IP 不能小于起始 IP。");
            }

            long count = (long)endVal - startVal + 1;
            if (count > maxHosts)
            {
                return ([], $"IP 区间包含 {count} 个地址，超过单次安全扫描上限 ({maxHosts})。");
            }

            var list = new List<IPAddress>((int)count);
            for (uint cur = startVal; cur <= endVal; cur++)
            {
                list.Add(UintToIpv4(cur));
                if (cur == uint.MaxValue) break;
            }

            return (list, null);
        }

        // Case 3: Single IPv4 address
        if (IPAddress.TryParse(text, out var singleIp) && singleIp.AddressFamily == AddressFamily.InterNetwork)
        {
            return ([singleIp], null);
        }

        return ([], "无法识别的网段格式，支持 192.168.1.0/24、192.168.1.1-192.168.1.50 或单个 IPv4。");
    }

    public Task RunActiveScanAsync(
        NetworkAdapterOption? adapter,
        IReadOnlyList<IPAddress> targets,
        bool useEnhancedNpcap,
        Action<HostPacketObservation> onObservation,
        Action<int, int> onProgress,
        CancellationToken cancellationToken)
    {
        if (targets.Count == 0)
        {
            return Task.CompletedTask;
        }

        // Run entire scan orchestration on background thread pool so UI thread is never blocked
        return Task.Run(async () =>
        {
            // Snapshot local IPv4 subnets once to avoid thousands of NetworkInterface enumerations
            var localSubnets = SnapshotLocalIpv4Subnets();
            var localOwnIps = SnapshotLocalOwnIpv4Map();

            // 1. Fire multicast active discovery triggers in background (SSDP, WS-Discovery, mDNS)
            Task multicastTriggerTask = adapter is not null
                ? _multicastListener.SendActiveDiscoveryTriggersAsync(adapter.LocalIp, onObservation, cancellationToken)
                : Task.CompletedTask;

            // 2. If Enhanced Npcap mode is enabled, also broadcast a PROFINET DCP Identify All frame
            if (useEnhancedNpcap && adapter is not null && adapter.PhysicalAddressBytes.Length == 6)
            {
                byte[] dcpFrame = EthernetFrameParser.BuildProfinetDcpIdentifyAllFrame(adapter.PhysicalAddressBytes);
                _npcapCapture.TrySendRawFrame(adapter, dcpFrame, out _);
            }

            // 3. Scan each target concurrently (ARP + ICMP, then NetBIOS + SNMP + PTR + quick banners for live hosts)
            int completed = 0;
            int total = targets.Count;
            using var gate = new SemaphoreSlim(32, 32);

            var scanTasks = targets.Select(async ip =>
            {
                await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await ProbeTargetHostInScanAsync(ip, localSubnets, localOwnIps, onObservation, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    gate.Release();
                    int done = Interlocked.Increment(ref completed);
                    onProgress(done, total);
                }
            }).ToArray();

            await Task.WhenAll(scanTasks).ConfigureAwait(false);
            await multicastTriggerTask.ConfigureAwait(false);
        }, cancellationToken);
    }

    public async Task<(bool UsingEnhancedNpcap, string StatusNote)> RunPassiveListenAsync(
        NetworkAdapterOption adapter,
        bool preferEnhancedNpcap,
        Action<HostPacketObservation> onObservation,
        Action<bool, string> onEngineStatusChanged,
        CancellationToken cancellationToken)
    {
        var tasks = new List<Task>
        {
            _multicastListener.RunAsync(adapter.LocalIp, onObservation, cancellationToken)
        };

        bool usingNpcap = false;
        string note = "标准探测监听中（mDNS / SSDP / LLMNR / WS-Discovery）";

        if (preferEnhancedNpcap && NpcapNativeCapture.ProbeAvailability().IsAvailable)
        {
            var npcapTask = _npcapCapture.RunCaptureLoopAsync(adapter, onObservation, cancellationToken);
            // Give Npcap a brief moment to report immediate open failure (e.g., lack of admin rights)
            var quickCheck = await Task.WhenAny(npcapTask, Task.Delay(150, cancellationToken)).ConfigureAwait(false);
            if (quickCheck == npcapTask)
            {
                var (started, err) = await npcapTask.ConfigureAwait(false);
                if (!started)
                {
                    note = $"Npcap 启动受限（{err}），已自动回退为标准探测监听";
                    onEngineStatusChanged(false, note);
                }
            }
            else
            {
                usingNpcap = true;
                note = "增强探测监听中（Npcap 二层原始帧 + 多播报文）";
                onEngineStatusChanged(true, note);
                tasks.Add(npcapTask);
            }
        }
        else
        {
            onEngineStatusChanged(false, note);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return (usingNpcap, note);
    }

    public async Task DeepProbeSingleHostAsync(
        IPAddress ip,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        var result = await _bannerProbeService.ProbeHostAsync(ip, [22, 80, 102, 443, 445, 502, 3389, 8080], cancellationToken).ConfigureAwait(false);
        string ipText = ip.ToString();

        if (result.Ttl.HasValue || result.RttMs.HasValue)
        {
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Icmp,
                ipText,
                null,
                null,
                null,
                OsFingerprintAnalyzer.InferFromTtl(result.Ttl),
                null,
                null,
                result.Ttl,
                result.RttMs,
                $"ICMP 深度探测: RTT={result.RttMs ?? 0}ms, TTL={result.Ttl?.ToString() ?? "-"}"));
        }

        if (!string.IsNullOrWhiteSpace(result.NetBiosHostName) || !string.IsNullOrWhiteSpace(result.NetBiosMac))
        {
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.NetBios,
                ipText,
                result.NetBiosMac,
                result.NetBiosHostName,
                result.NetBiosMac is not null ? MacVendorLookup.Lookup(result.NetBiosMac) : null,
                "Windows / Samba (NetBIOS)",
                result.NetBiosWorkgroup is not null ? $"工作组/域: {result.NetBiosWorkgroup}" : null,
                "NetBIOS",
                null,
                null,
                $"NetBIOS: 主机={result.NetBiosHostName ?? "-"}, 组={result.NetBiosWorkgroup ?? "-"}"));
        }

        if (result.SnmpObservation is not null)
        {
            onObservation(result.SnmpObservation);
        }

        foreach (var banner in result.Banners)
        {
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.TcpBanner,
                ipText,
                null,
                null,
                null,
                null,
                banner,
                banner,
                null,
                null,
                $"服务 Banner: {banner}"));
        }
    }

    private async Task ProbeTargetHostInScanAsync(
        IPAddress ip,
        IReadOnlyList<(uint Network, uint Mask)> localSubnets,
        IReadOnlyDictionary<uint, string> localOwnIps,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        string ipText = ip.ToString();
        uint ipVal = Ipv4ToUint(ip);
        bool isAlive = false;

        // ARP check (fast L2 discovery for local subnet, detects ping-blocked hosts)
        string? mac = null;
        if (localOwnIps.TryGetValue(ipVal, out var ownMac))
        {
            mac = ownMac;
            isAlive = true;
            string vendor = MacVendorLookup.Lookup(mac);
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Arp,
                ipText,
                mac,
                Environment.MachineName,
                vendor,
                "Windows (本机)",
                "本机网卡",
                null,
                null,
                0,
                $"本机接口: {ipText} -> {mac} ({vendor})"));
        }
        else if (IsInAnySubnet(ipVal, localSubnets))
        {
            mac = await ArpHelper.ResolveLocalSubnetMacFastAsync(ip, 700, cancellationToken).ConfigureAwait(false);
            if (mac is not null)
            {
                isAlive = true;
                string vendor = MacVendorLookup.Lookup(mac);
                onObservation(new HostPacketObservation(
                    DateTime.Now,
                    PacketSourceProtocol.Arp,
                    ipText,
                    mac,
                    null,
                    vendor,
                    null,
                    null,
                    null,
                    null,
                    null,
                    $"ARP 响应: {ipText} -> {mac} ({vendor})"));
            }
        }

        // ICMP Echo check for RTT + TTL
        var (ttl, rtt) = await _bannerProbeService.ProbeIcmpTtlAsync(ip, 650, cancellationToken).ConfigureAwait(false);
        if (ttl.HasValue || rtt.HasValue)
        {
            isAlive = true;
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Icmp,
                ipText,
                mac,
                null,
                null,
                OsFingerprintAnalyzer.InferFromTtl(ttl),
                null,
                null,
                ttl,
                rtt,
                $"ICMP 响应: {ipText} RTT={rtt ?? 0}ms TTL={ttl?.ToString() ?? "-"}"));
        }

        if (!isAlive)
        {
            return;
        }

        // Enrich alive host with NetBIOS NBSTAT + SNMP + Reverse PTR + fast high-value port banners concurrently
        var nbTask = _bannerProbeService.ProbeNetBiosAsync(ip, 650, cancellationToken);
        var snmpTask = _bannerProbeService.ProbeSnmpAsync(ip, 650, cancellationToken);
        var ptrTask = ResolvePtrFastAsync(ip, cancellationToken);
        var quickBannerTask = _bannerProbeService.ProbeBannersForOpenPortsAsync(
            ip,
            [22, 80, 102, 443, 445, 502, 3389, 8080],
            450,
            cancellationToken);

        await Task.WhenAll(nbTask, snmpTask, ptrTask, quickBannerTask).ConfigureAwait(false);

        var (nbObs, _) = await nbTask;
        if (nbObs is not null)
        {
            onObservation(nbObs);
        }

        var snmpObs = await snmpTask;
        if (snmpObs is not null)
        {
            onObservation(snmpObs);
        }

        string? ptr = await ptrTask;
        if (!string.IsNullOrWhiteSpace(ptr) && !string.Equals(ptr, ipText, StringComparison.OrdinalIgnoreCase))
        {
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.ReverseDns,
                ipText,
                null,
                ptr,
                null,
                null,
                null,
                null,
                null,
                null,
                $"PTR 反向解析: {ipText} -> {ptr}"));
        }

        foreach (var banner in await quickBannerTask)
        {
            onObservation(new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.TcpBanner,
                ipText,
                null,
                null,
                null,
                null,
                banner,
                banner,
                null,
                null,
                $"服务指纹: {banner}"));
        }
    }

    private static async Task<string?> ResolvePtrFastAsync(IPAddress ip, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(700);
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), cts.Token).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(entry.HostName) ? null : entry.HostName;
        }
        catch
        {
            return null;
        }
    }

    private static int CountMaskBits(IPAddress mask)
    {
        uint m = Ipv4ToUint(mask);
        int bits = 0;
        while ((m & 0x80000000u) != 0)
        {
            bits++;
            m <<= 1;
        }
        return bits;
    }

    private static string BuildNetworkCidr(IPAddress ip, int prefix)
    {
        uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        uint net = Ipv4ToUint(ip) & mask;
        return $"{UintToIpv4(net)}/{prefix}";
    }

    private static uint Ipv4ToUint(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private static IPAddress UintToIpv4(uint val) =>
        new([(byte)(val >> 24), (byte)(val >> 16), (byte)(val >> 8), (byte)val]);

    private static List<(uint Network, uint Mask)> SnapshotLocalIpv4Subnets()
    {
        var list = new List<(uint, uint)>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily == AddressFamily.InterNetwork && uni.IPv4Mask is not null)
                    {
                        uint mask = Ipv4ToUint(uni.IPv4Mask);
                        uint net = Ipv4ToUint(uni.Address) & mask;
                        list.Add((net, mask));
                    }
                }
            }
        }
        catch
        {
            // Ignore
        }
        return list;
    }

    private static Dictionary<uint, string> SnapshotLocalOwnIpv4Map()
    {
        var map = new Dictionary<uint, string>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                byte[] macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (macBytes.Length != 6) continue;
                string mac = MacVendorLookup.FormatMacBytes(macBytes);

                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        map[Ipv4ToUint(uni.Address)] = mac;
                    }
                }
            }
        }
        catch
        {
            // Ignore
        }
        return map;
    }

    private static bool IsInAnySubnet(uint ipVal, IReadOnlyList<(uint Network, uint Mask)> subnets)
    {
        for (int i = 0; i < subnets.Count; i++)
        {
            if ((ipVal & subnets[i].Mask) == subnets[i].Network)
            {
                return true;
            }
        }
        return false;
    }
}
