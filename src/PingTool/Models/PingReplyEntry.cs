using System.Net.Sockets;

namespace PingTool.Models;

public sealed record PingSample(
    AddressFamily Family,
    int Sequence,
    DateTime Timestamp,
    string TargetIp,
    int BufferSize,
    bool IsSuccess,
    long? RttMs,
    int? Ttl,
    string StatusText);

public sealed class PingReplyEntry
{
    public int GlobalIndex { get; init; }
    public int Sequence { get; init; }
    public string TimeText { get; init; } = string.Empty;
    public string ProtocolText { get; init; } = string.Empty;
    public string TargetIp { get; init; } = string.Empty;
    public int Bytes { get; init; }
    public string RttText { get; init; } = "-";
    public string TtlText { get; init; } = "-";
    public string StatusText { get; init; } = string.Empty;
    public bool IsSuccess { get; init; }
    public bool IsIpv6 { get; init; }
}
