using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

public static class SsdpPacketParser
{
    public static byte[] BuildMSearchPacket()
    {
        const string payload =
            "M-SEARCH * HTTP/1.1\r\n" +
            "HOST: 239.255.255.250:1900\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: 2\r\n" +
            "ST: ssdp:all\r\n" +
            "USER-AGENT: PingTool/1.0 UPnP/1.1\r\n\r\n";

        return Encoding.ASCII.GetBytes(payload);
    }

    public static bool TryParseSsdpMessage(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        out HostPacketObservation? observation)
    {
        return TryParseSsdpMessage(packet, sourceIp, out observation, out _);
    }

    public static bool TryParseSsdpMessage(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        out HostPacketObservation? observation,
        out string? locationUrl)
    {
        observation = null;
        locationUrl = null;
        if (packet.Length < 16)
        {
            return false;
        }

        string text = Encoding.UTF8.GetString(packet);
        if (!text.StartsWith("HTTP/1.1 200", StringComparison.OrdinalIgnoreCase) &&
            !text.StartsWith("NOTIFY ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string? server = null;
        string? stOrNt = null;
        string? location = null;

        var lines = text.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
        for (int i = 1; i < lines.Length; i++)
        {
            int colon = lines[i].IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = lines[i][..colon].Trim();
            string val = lines[i][(colon + 1)..].Trim();

            if (key.Equals("SERVER", StringComparison.OrdinalIgnoreCase))
            {
                server = val;
            }
            else if (key.Equals("ST", StringComparison.OrdinalIgnoreCase) ||
                     key.Equals("NT", StringComparison.OrdinalIgnoreCase))
            {
                stOrNt ??= val;
            }
            else if (key.Equals("LOCATION", StringComparison.OrdinalIgnoreCase))
            {
                location = val;
            }
        }

        if (server is null && stOrNt is null && location is null)
        {
            return false;
        }

        string? osHint = null;
        if (server is not null)
        {
            if (server.Contains("Windows", StringComparison.OrdinalIgnoreCase))
                osHint = $"Windows (SSDP: {Truncate(server, 36)})";
            else if (server.Contains("Linux", StringComparison.OrdinalIgnoreCase))
                osHint = $"Linux (SSDP: {Truncate(server, 36)})";
            else if (server.Contains("Darwin", StringComparison.OrdinalIgnoreCase) ||
                     server.Contains("MacOSX", StringComparison.OrdinalIgnoreCase))
                osHint = $"macOS / iOS (SSDP)";
        }

        string serviceTag = SimplifyUrn(stOrNt) ?? "UPnP/SSDP";
        string deviceInfo = server ?? location ?? serviceTag;
        string summary = $"SSDP: {Truncate(deviceInfo, 70)}";
        locationUrl = location;

        observation = new HostPacketObservation(
            DateTime.Now,
            PacketSourceProtocol.Ssdp,
            sourceIp,
            null,
            null,
            null,
            osHint,
            Truncate(deviceInfo, 80),
            serviceTag,
            null,
            null,
            summary);

        return true;
    }

    private static string? SimplifyUrn(string? urn)
    {
        if (string.IsNullOrWhiteSpace(urn))
        {
            return null;
        }

        if (urn.Contains("InternetGatewayDevice", StringComparison.OrdinalIgnoreCase))
            return "UPnP 路由器/网关";
        if (urn.Contains("MediaRenderer", StringComparison.OrdinalIgnoreCase))
            return "DLNA 媒体渲染器";
        if (urn.Contains("MediaServer", StringComparison.OrdinalIgnoreCase))
            return "DLNA 媒体服务器";
        if (urn.Contains("BasicDevice", StringComparison.OrdinalIgnoreCase))
            return "UPnP BasicDevice";

        int lastColon = urn.LastIndexOf(':');
        return lastColon > 0 && lastColon < urn.Length - 1
            ? $"UPnP:{urn[(lastColon + 1)..]}"
            : "UPnP";
    }

    private static string Truncate(string input, int maxLen) =>
        input.Length <= maxLen ? input : input[..maxLen] + "...";
}
