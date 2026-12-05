using System.Net;
using PingTool.Models;
using PingTool.Services.Discovery;
using PingTool.Services.Packets;

namespace PingTool.Services;

public sealed class HostInspectorService
{
    private readonly TargetResolverService _resolver;
    private readonly GeoIpService _geoIpService;
    private readonly TcpPortProbeService _portProbeService;
    private readonly ActiveBannerProbeService _bannerProbeService;

    public HostInspectorService(
        TargetResolverService resolver,
        GeoIpService geoIpService,
        TcpPortProbeService portProbeService,
        ActiveBannerProbeService? bannerProbeService = null)
    {
        _resolver = resolver;
        _geoIpService = geoIpService;
        _portProbeService = portProbeService;
        _bannerProbeService = bannerProbeService ?? new ActiveBannerProbeService();
    }

    public async Task InspectAsync(
        string rawHost,
        ProtocolMode mode,
        string portListText,
        int portTimeoutMs,
        Action<HostDetailInfo> onUpdate,
        ResolvedTarget? preResolved = null,
        CancellationToken cancellationToken = default)
    {
        var resolved = preResolved ?? await _resolver.ResolveAsync(rawHost, cancellationToken).ConfigureAwait(false);

        if (resolved.ErrorMessage is not null && resolved.Ipv4List.Count == 0 && resolved.Ipv6List.Count == 0)
        {
            onUpdate(new HostDetailInfo
            {
                InputHost = resolved.CleanHost,
                CanonicalOrPtrHost = resolved.ErrorMessage,
                IpCategoryText = "解析失败"
            });
            return;
        }

        // Choose representative primary IP according to selected mode
        IPAddress? primaryIp = mode switch
        {
            ProtocolMode.IPv4 => resolved.PreferredIpv4 ?? resolved.PreferredIpv6,
            ProtocolMode.IPv6 => resolved.PreferredIpv6 ?? resolved.PreferredIpv4,
            _ => resolved.PreferredIpv4 ?? resolved.PreferredIpv6
        };

        var v4Strings = resolved.Ipv4List.Select(a => a.ToString()).ToList();
        var v6Strings = resolved.Ipv6List.Select(a => a.ToString()).ToList();

        string ipSummary = primaryIp?.ToString() ?? "-";
        string categoryText = BuildCategorySummary(resolved.PreferredIpv4, resolved.PreferredIpv6);
        string outboundNic = primaryIp is not null
            ? IpClassifier.ResolveOutboundInterfaceSummary(primaryIp)
            : "-";

        var info = new HostDetailInfo
        {
            InputHost = resolved.CleanHost,
            CanonicalOrPtrHost = "正在查询反向 DNS...",
            Ipv4Addresses = v4Strings,
            Ipv6Addresses = v6Strings,
            PrimaryIpSummary = ipSummary,
            IpCategoryText = categoryText,
            MacAddressText = "正在检测链路信息...",
            MacVendorText = "检测中...",
            OsFingerprintText = "正在分析协议指纹...",
            NetBiosSummaryText = "检测中...",
            OutboundInterfaceText = outboundNic,
            GeoInfo = new GeoIpInfo
            {
                Found = false,
                QueryIp = ipSummary,
                Note = "正在查询归属地信息..."
            }
        };

        // Emit immediate DNS/local snapshot
        onUpdate(CloneInfo(info));

        // Launch PTR, ARP MAC, ICMP TTL, NetBIOS, GeoIP, and TCP Port Probe concurrently
        var ptrTask = QueryReverseDnsAsync(resolved.CleanHost, primaryIp, cancellationToken);
        var arpTask = ArpHelper.ResolveMacAddressAsync(resolved.PreferredIpv4 ?? primaryIp, cancellationToken);
        var ttlTask = primaryIp is not null
            ? _bannerProbeService.ProbeIcmpTtlAsync(primaryIp, 1000, cancellationToken)
            : Task.FromResult<(int? Ttl, long? RttMs)>((null, null));
        var nbTask = (resolved.PreferredIpv4 ?? primaryIp) is IPAddress lanIp && IpClassifier.IsIpv4LanCandidate(lanIp)
            ? _bannerProbeService.ProbeNetBiosAsync(lanIp, 800, cancellationToken)
            : Task.FromResult<(HostPacketObservation? Observation, string? Workgroup)>((null, null));

        // Prefer public IP for GeoIP if available
        IPAddress? geoTargetIp = ChoosePublicIpOrPrimary(resolved, primaryIp);
        var geoTask = _geoIpService.QueryAsync(geoTargetIp, cancellationToken);

        var ports = TcpPortProbeService.ParsePorts(portListText);
        var portTask = _portProbeService.ProbeAllAsync(primaryIp, ports, portTimeoutMs, cancellationToken);

        // Wait for fast local tasks first
        string ptrHost = await ptrTask.ConfigureAwait(false);
        string macText = await arpTask.ConfigureAwait(false);
        var (ttl, _) = await ttlTask.ConfigureAwait(false);
        var (nbObs, nbWorkgroup) = await nbTask.ConfigureAwait(false);

        string? normalizedMac = MacVendorLookup.NormalizeMac(macText) ?? nbObs?.MacAddress;
        string vendorText = normalizedMac is not null ? MacVendorLookup.Lookup(normalizedMac) : "-";

        info.CanonicalOrPtrHost = ptrHost == "无反向 PTR 记录" && !string.IsNullOrWhiteSpace(nbObs?.HostName)
            ? $"{nbObs.HostName} (NetBIOS)"
            : ptrHost;
        info.MacAddressText = macText;
        info.MacVendorText = vendorText;
        info.NetBiosSummaryText = nbObs is not null
            ? $"{nbObs.HostName ?? "-"}" + (string.IsNullOrWhiteSpace(nbWorkgroup) ? string.Empty : $" / 组: {nbWorkgroup}")
            : "无 NetBIOS 响应";

        var discoveredProtocols = new List<PacketSourceProtocol>();
        if (nbObs is not null) discoveredProtocols.Add(PacketSourceProtocol.NetBios);
        info.OsFingerprintText = OsFingerprintAnalyzer.InferCombined(
            ttl,
            nbObs?.OsHint,
            vendorText == "-" ? null : vendorText,
            null,
            discoveredProtocols);
        onUpdate(CloneInfo(info));

        var geoResult = await geoTask.ConfigureAwait(false);
        info.GeoInfo = geoResult;
        onUpdate(CloneInfo(info));

        var portResults = await portTask.ConfigureAwait(false);
        info.PortResults = portResults;
        onUpdate(CloneInfo(info));

        // Probe application-layer banners on discovered open ports
        if (primaryIp is not null)
        {
            var openPorts = portResults.Where(p => p.IsOpen).Select(p => p.Port).ToList();
            if (openPorts.Count > 0)
            {
                var banners = await _bannerProbeService.ProbeBannersForOpenPortsAsync(primaryIp, openPorts, 1200, cancellationToken).ConfigureAwait(false);
                info.BannerSummaries = banners;

                var serviceHints = portResults
                    .Where(p => p.IsOpen && !string.IsNullOrEmpty(p.ServiceName))
                    .Select(p => p.ServiceName)
                    .Concat(banners);

                info.OsFingerprintText = OsFingerprintAnalyzer.InferCombined(
                    ttl,
                    nbObs?.OsHint,
                    vendorText == "-" ? null : vendorText,
                    serviceHints,
                    discoveredProtocols);
                onUpdate(CloneInfo(info));
            }
        }
    }

    public async Task<IReadOnlyList<PortProbeResult>> RescanPortsAsync(
        string rawHost,
        ProtocolMode mode,
        string portListText,
        int portTimeoutMs,
        CancellationToken cancellationToken = default)
    {
        var resolved = await _resolver.ResolveAsync(rawHost, cancellationToken).ConfigureAwait(false);
        IPAddress? primaryIp = mode switch
        {
            ProtocolMode.IPv4 => resolved.PreferredIpv4 ?? resolved.PreferredIpv6,
            ProtocolMode.IPv6 => resolved.PreferredIpv6 ?? resolved.PreferredIpv4,
            _ => resolved.PreferredIpv4 ?? resolved.PreferredIpv6
        };

        var ports = TcpPortProbeService.ParsePorts(portListText);
        return await _portProbeService.ProbeAllAsync(primaryIp, ports, portTimeoutMs, cancellationToken).ConfigureAwait(false);
    }

    private static string BuildCategorySummary(IPAddress? v4, IPAddress? v6)
    {
        if (v4 is not null && v6 is not null)
        {
            return $"v4: {IpClassifier.Classify(v4)}\nv6: {IpClassifier.Classify(v6)}";
        }

        if (v4 is not null)
        {
            return IpClassifier.Classify(v4);
        }

        if (v6 is not null)
        {
            return IpClassifier.Classify(v6);
        }

        return "-";
    }

    private static IPAddress? ChoosePublicIpOrPrimary(ResolvedTarget resolved, IPAddress? primaryIp)
    {
        if (primaryIp is not null && IpClassifier.IsPublicRoutable(primaryIp))
        {
            return primaryIp;
        }

        var pubV4 = resolved.Ipv4List.FirstOrDefault(IpClassifier.IsPublicRoutable);
        if (pubV4 is not null)
        {
            return pubV4;
        }

        var pubV6 = resolved.Ipv6List.FirstOrDefault(IpClassifier.IsPublicRoutable);
        return pubV6 ?? primaryIp;
    }

    private static async Task<string> QueryReverseDnsAsync(
        string cleanHost,
        IPAddress? primaryIp,
        CancellationToken cancellationToken)
    {
        if (primaryIp is null)
        {
            return "-";
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromMilliseconds(2500));

        try
        {
            var entryTask = Dns.GetHostEntryAsync(primaryIp.ToString(), cts.Token);
            var entry = await entryTask.ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(entry.HostName))
            {
                return entry.HostName;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Reverse PTR record often does not exist
        }

        return IPAddress.TryParse(cleanHost, out _) ? "无反向 PTR 记录" : cleanHost;
    }

    private static HostDetailInfo CloneInfo(HostDetailInfo src) => new()
    {
        InputHost = src.InputHost,
        CanonicalOrPtrHost = src.CanonicalOrPtrHost,
        Ipv4Addresses = src.Ipv4Addresses,
        Ipv6Addresses = src.Ipv6Addresses,
        PrimaryIpSummary = src.PrimaryIpSummary,
        IpCategoryText = src.IpCategoryText,
        MacAddressText = src.MacAddressText,
        MacVendorText = src.MacVendorText,
        OsFingerprintText = src.OsFingerprintText,
        NetBiosSummaryText = src.NetBiosSummaryText,
        BannerSummaries = src.BannerSummaries,
        OutboundInterfaceText = src.OutboundInterfaceText,
        GeoInfo = src.GeoInfo,
        PortResults = src.PortResults
    };
}
