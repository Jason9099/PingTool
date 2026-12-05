namespace PingTool.Models;

public sealed class AppSettings
{
    public const string DefaultPorts = "22, 80, 102, 443, 445, 502, 3389, 8080";

    public int IntervalMs { get; set; } = 1000;
    public int TimeoutMs { get; set; } = 2000;
    public int BufferSize { get; set; } = 32;
    public int PingCount { get; set; } = 0;
    public ProtocolMode LastProtocolMode { get; set; } = ProtocolMode.Both;
    public string LastTargetHost { get; set; } = "localhost";
    public string PortListText { get; set; } = DefaultPorts;
    public int PortTimeoutMs { get; set; } = 1200;
    public bool AutoScrollLog { get; set; } = true;
    public bool PreferEnhancedProbeMode { get; set; } = true;
}
