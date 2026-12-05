namespace PingTool.Models;

public enum PacketSourceProtocol
{
    Arp,
    Icmp,
    NetBios,
    Mdns,
    Ssdp,
    Llmnr,
    WsDiscovery,
    Dhcp,
    Lldp,
    Cdp,
    ProfinetDcp,
    Snmp,
    TcpBanner,
    ReverseDns
}

public static class PacketSourceProtocolExtensions
{
    public static string ToBadgeText(this PacketSourceProtocol protocol) => protocol switch
    {
        PacketSourceProtocol.Arp => "ARP",
        PacketSourceProtocol.Icmp => "ICMP",
        PacketSourceProtocol.NetBios => "NetBIOS",
        PacketSourceProtocol.Mdns => "mDNS",
        PacketSourceProtocol.Ssdp => "SSDP",
        PacketSourceProtocol.Llmnr => "LLMNR",
        PacketSourceProtocol.WsDiscovery => "WS-Disc",
        PacketSourceProtocol.Dhcp => "DHCP",
        PacketSourceProtocol.Lldp => "LLDP",
        PacketSourceProtocol.Cdp => "CDP",
        PacketSourceProtocol.ProfinetDcp => "PN-DCP",
        PacketSourceProtocol.Snmp => "SNMP",
        PacketSourceProtocol.TcpBanner => "Banner",
        PacketSourceProtocol.ReverseDns => "PTR",
        _ => protocol.ToString()
    };
}

public sealed record HostPacketObservation(
    DateTime Timestamp,
    PacketSourceProtocol Protocol,
    string? IpAddress,
    string? MacAddress,
    string? HostName,
    string? VendorHint,
    string? OsHint,
    string? DeviceInfo,
    string? ServiceTag,
    int? Ttl,
    long? RttMs,
    string Summary)
{
    public string TimeText => Timestamp.ToString("HH:mm:ss.fff");
    public string ProtocolBadge => Protocol.ToBadgeText();
    public string SourceEndpointText => !string.IsNullOrWhiteSpace(IpAddress)
        ? IpAddress
        : (!string.IsNullOrWhiteSpace(MacAddress) ? MacAddress : "-");
}
