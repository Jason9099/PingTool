namespace PingTool.Models;

public enum ProtocolMode
{
    IPv4 = 0,
    IPv6 = 1,
    Both = 2
}

public static class ProtocolModeExtensions
{
    public static string ToDisplayText(this ProtocolMode mode) => mode switch
    {
        ProtocolMode.IPv4 => "IPv4",
        ProtocolMode.IPv6 => "IPv6",
        ProtocolMode.Both => "双栈(v4+v6)",
        _ => "IPv4"
    };
}
