namespace PingTool.Models;

public sealed record PortProbeResult(
    int Port,
    string ServiceName,
    string TargetIp,
    bool IsOpen,
    long? ElapsedMs,
    string StatusText)
{
    public string PortHeader => string.IsNullOrEmpty(ServiceName) ? $"{Port}" : $"{Port} ({ServiceName})";
    public string ResultBadge => IsOpen
        ? $"开放 · {ElapsedMs ?? 0} ms"
        : StatusText;
}

public sealed class GeoIpInfo
{
    public bool Found { get; init; }
    public string QueryIp { get; init; } = string.Empty;
    public string Country { get; init; } = "-";
    public string RegionAndCity { get; init; } = "-";
    public string Isp { get; init; } = "-";
    public string Organization { get; init; } = "-";
    public string Asn { get; init; } = "-";
    public string Timezone { get; init; } = "-";
    public string Note { get; init; } = string.Empty;
}

public sealed class HostDetailInfo
{
    public string InputHost { get; set; } = string.Empty;
    public string CanonicalOrPtrHost { get; set; } = "-";
    public IReadOnlyList<string> Ipv4Addresses { get; set; } = [];
    public IReadOnlyList<string> Ipv6Addresses { get; set; } = [];
    public string PrimaryIpSummary { get; set; } = "-";
    public string IpCategoryText { get; set; } = "-";
    public string MacAddressText { get; set; } = "-";
    public string MacVendorText { get; set; } = "-";
    public string OsFingerprintText { get; set; } = "-";
    public string NetBiosSummaryText { get; set; } = "-";
    public IReadOnlyList<string> BannerSummaries { get; set; } = [];
    public string OutboundInterfaceText { get; set; } = "-";
    public GeoIpInfo? GeoInfo { get; set; }
    public IReadOnlyList<PortProbeResult> PortResults { get; set; } = [];
}
