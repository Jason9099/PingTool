using System.Net;

namespace PingTool.Models;

public sealed class NetworkAdapterOption
{
    public required string InterfaceId { get; init; }
    public required string Name { get; init; }
    public required string Description { get; init; }
    public required IPAddress LocalIp { get; init; }
    public required IPAddress SubnetMask { get; init; }
    public required int PrefixLength { get; init; }
    public required string DefaultCidr { get; init; }
    public required string MacAddress { get; init; }
    public byte[] PhysicalAddressBytes { get; init; } = [];

    public string DisplayName => $"{Name} ({LocalIp}/{PrefixLength})";

    public override string ToString() => DisplayName;
}
