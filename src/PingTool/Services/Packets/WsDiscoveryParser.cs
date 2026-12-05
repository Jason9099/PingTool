using System.Text;
using System.Text.RegularExpressions;
using PingTool.Models;

namespace PingTool.Services.Packets;

public static partial class WsDiscoveryParser
{
    public static byte[] BuildProbePacket()
    {
        string msgId = $"urn:uuid:{Guid.NewGuid()}";
        string xml =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
            "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" " +
            "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" " +
            "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
            "<e:Header>" +
            $"<w:MessageID>{msgId}</w:MessageID>" +
            "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>" +
            "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>" +
            "</e:Header>" +
            "<e:Body><d:Probe/></e:Body>" +
            "</e:Envelope>";

        return Encoding.UTF8.GetBytes(xml);
    }

    public static bool TryParseMessage(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        out HostPacketObservation? observation)
    {
        observation = null;
        if (packet.Length < 40)
        {
            return false;
        }

        string xml = Encoding.UTF8.GetString(packet);
        if (!xml.Contains("ProbeMatches", StringComparison.OrdinalIgnoreCase) &&
            !xml.Contains("Hello", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string? types = ExtractElementValue(TypesRegex(), xml);
        string? xaddrs = ExtractElementValue(XAddrsRegex(), xml);

        if (string.IsNullOrWhiteSpace(types) && string.IsNullOrWhiteSpace(xaddrs))
        {
            return false;
        }

        string? osHint = null;
        string serviceTag = "WS-Discovery";
        if (types is not null)
        {
            if (types.Contains("NetworkVideoTransmitter", StringComparison.OrdinalIgnoreCase))
            {
                osHint = "ONVIF 网络摄像机 / NVR";
                serviceTag = "ONVIF";
            }
            else if (types.Contains("Computer", StringComparison.OrdinalIgnoreCase))
            {
                osHint = "Windows 主机 (WSD)";
                serviceTag = "WSD-Computer";
            }
            else if (types.Contains("PrintDevice", StringComparison.OrdinalIgnoreCase))
            {
                osHint = "网络打印机 (WSD)";
                serviceTag = "WSD-Printer";
            }
        }

        string deviceInfo = !string.IsNullOrWhiteSpace(types)
            ? types
            : (xaddrs ?? "WS-Discovery 设备");

        string summary = $"WS-Discovery: {serviceTag}" + (!string.IsNullOrWhiteSpace(xaddrs) ? $" ({xaddrs})" : string.Empty);

        observation = new HostPacketObservation(
            DateTime.Now,
            PacketSourceProtocol.WsDiscovery,
            sourceIp,
            null,
            null,
            null,
            osHint,
            deviceInfo.Length > 80 ? deviceInfo[..80] + "..." : deviceInfo,
            serviceTag,
            null,
            null,
            summary);

        return true;
    }

    private static string? ExtractElementValue(Regex regex, string xml)
    {
        var match = regex.Match(xml);
        if (!match.Success)
        {
            return null;
        }

        string val = match.Groups[1].Value.Trim();
        return string.IsNullOrWhiteSpace(val) ? null : val;
    }

    [GeneratedRegex(@"<[a-zA-Z0-9_]*:?Types[^>]*>([^<]+)</[a-zA-Z0-9_]*:?Types>", RegexOptions.IgnoreCase)]
    private static partial Regex TypesRegex();

    [GeneratedRegex(@"<[a-zA-Z0-9_]*:?XAddrs[^>]*>([^<]+)</[a-zA-Z0-9_]*:?XAddrs>", RegexOptions.IgnoreCase)]
    private static partial Regex XAddrsRegex();
}
