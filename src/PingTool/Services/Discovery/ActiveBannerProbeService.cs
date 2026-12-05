using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using PingTool.Models;
using PingTool.Services.Packets;

namespace PingTool.Services.Discovery;

public sealed record SingleHostPacketProbeResult(
    int? Ttl,
    long? RttMs,
    string? NetBiosHostName,
    string? NetBiosWorkgroup,
    string? NetBiosMac,
    HostPacketObservation? SnmpObservation,
    IReadOnlyList<string> Banners);

public sealed partial class ActiveBannerProbeService
{
    private static readonly HttpClient UpnpHttpClient = new()
    {
        Timeout = TimeSpan.FromMilliseconds(900)
    };

    private static readonly ConcurrentDictionary<string, byte> FetchedUpnpLocations = new(StringComparer.OrdinalIgnoreCase);

    public async Task<HostPacketObservation?> ProbeSnmpAsync(
        IPAddress targetIp,
        int timeoutMs = 650,
        CancellationToken cancellationToken = default)
    {
        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            byte[] req = SnmpPacketCodec.BuildSysInfoGetRequest(Random.Shared.Next(1, int.MaxValue));
            await udp.SendAsync(req, req.Length, new IPEndPoint(targetIp, 161)).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeoutMs);

            var resp = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            if (SnmpPacketCodec.TryParseSysInfoResponse(resp.Buffer, targetIp.ToString(), out var obs))
            {
                return obs;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // SNMP not enabled or community != public
        }

        return null;
    }

    public static async Task<HostPacketObservation?> TryFetchUpnpDeviceInfoAsync(
        string? locationUrl,
        string sourceIp,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(locationUrl) ||
            !Uri.TryCreate(locationUrl, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            return null;
        }

        if (!FetchedUpnpLocations.TryAdd(locationUrl, 1))
        {
            return null;
        }

        try
        {
            string xml = await UpnpHttpClient.GetStringAsync(uri, cancellationToken).ConfigureAwait(false);
            string? friendlyName = MatchXmlTag(FriendlyNameRegex(), xml);
            string? manufacturer = MatchXmlTag(ManufacturerRegex(), xml);
            string? modelName = MatchXmlTag(ModelNameRegex(), xml);

            if (friendlyName is null && manufacturer is null && modelName is null)
            {
                return null;
            }

            string deviceDesc = string.Join(" / ", new[] { manufacturer, modelName }.Where(s => !string.IsNullOrWhiteSpace(s)));
            string summary = $"UPnP XML: {friendlyName ?? "-"}" + (string.IsNullOrEmpty(deviceDesc) ? string.Empty : $" ({deviceDesc})");

            return new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Ssdp,
                sourceIp,
                null,
                friendlyName,
                manufacturer,
                null,
                string.IsNullOrEmpty(deviceDesc) ? friendlyName : deviceDesc,
                modelName is not null ? $"UPnP:{modelName}" : "UPnP",
                null,
                null,
                summary);
        }
        catch
        {
            return null;
        }
    }
    public async Task<(HostPacketObservation? Observation, string? Workgroup)> ProbeNetBiosAsync(
        IPAddress targetIp,
        int timeoutMs = 800,
        CancellationToken cancellationToken = default)
    {
        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
        {
            return (null, null);
        }

        try
        {
            using var udp = new UdpClient(AddressFamily.InterNetwork);
            var req = NetBiosPacketCodec.BuildNodeStatusRequest();
            await udp.SendAsync(req, req.Length, new IPEndPoint(targetIp, 137)).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeoutMs);

            var resp = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            if (NetBiosPacketCodec.TryParseNodeStatusResponse(resp.Buffer, targetIp.ToString(), out var obs, out var wg))
            {
                return (obs, wg);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Host does not expose UDP 137 NetBIOS
        }

        return (null, null);
    }

    public async Task<(int? Ttl, long? RttMs)> ProbeIcmpTtlAsync(
        IPAddress targetIp,
        int timeoutMs = 1000,
        CancellationToken cancellationToken = default)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(targetIp, TimeSpan.FromMilliseconds(timeoutMs), new byte[16], new PingOptions(128, false), cancellationToken).ConfigureAwait(false);
            if (reply.Status == IPStatus.Success)
            {
                return (reply.Options?.Ttl, reply.RoundtripTime);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // ICMP blocked or unreachable
        }

        return (null, null);
    }

    public async Task<IReadOnlyList<string>> ProbeBannersForOpenPortsAsync(
        IPAddress targetIp,
        IEnumerable<int> openPorts,
        int timeoutMs = 1000,
        CancellationToken cancellationToken = default)
    {
        var candidatePorts = openPorts.Where(p => p is 21 or 22 or 25 or 80 or 102 or 443 or 445 or 502 or 3389 or 4840 or 8080 or 8443).Distinct().Take(10).ToList();
        if (candidatePorts.Count == 0)
        {
            return [];
        }

        var tasks = candidatePorts.Select(p => ProbePortBannerAsync(targetIp, p, timeoutMs, cancellationToken));
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);
        return results.Where(r => !string.IsNullOrWhiteSpace(r)).Select(r => r!).ToList();
    }

    public async Task<SingleHostPacketProbeResult> ProbeHostAsync(
        IPAddress targetIp,
        IEnumerable<int>? knownOpenPorts = null,
        CancellationToken cancellationToken = default)
    {
        var ttlTask = ProbeIcmpTtlAsync(targetIp, 1000, cancellationToken);
        bool isLan = IpClassifier.IsIpv4LanCandidate(targetIp);
        var nbTask = isLan
            ? ProbeNetBiosAsync(targetIp, 800, cancellationToken)
            : Task.FromResult<(HostPacketObservation?, string?)>((null, null));
        var snmpTask = isLan
            ? ProbeSnmpAsync(targetIp, 700, cancellationToken)
            : Task.FromResult<HostPacketObservation?>(null);

        var ports = knownOpenPorts?.ToList() ?? [22, 80, 102, 443, 445, 502, 3389, 8080];
        var bannerTask = ProbeBannersForOpenPortsAsync(targetIp, ports, 900, cancellationToken);

        await Task.WhenAll(ttlTask, nbTask, snmpTask, bannerTask).ConfigureAwait(false);
        var (ttl, rtt) = await ttlTask;
        var (nbObs, wg) = await nbTask;
        var snmpObs = await snmpTask;
        var banners = await bannerTask;

        return new SingleHostPacketProbeResult(
            ttl,
            rtt,
            nbObs?.HostName,
            wg,
            nbObs?.MacAddress,
            snmpObs,
            banners);
    }

    private static async Task<string?> ProbePortBannerAsync(
        IPAddress targetIp,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeoutMs);

        try
        {
            using var client = new TcpClient(targetIp.AddressFamily);
            await client.ConnectAsync(targetIp, port, timeoutCts.Token).ConfigureAwait(false);
            using var stream = client.GetStream();

            if (port is 443 or 8443)
            {
                using var ssl = new SslStream(stream, leaveInnerStreamOpen: false, (_, _, _, _) => true);
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = targetIp.ToString()
                }, timeoutCts.Token).ConfigureAwait(false);

                string? subject = ssl.RemoteCertificate?.Subject;
                if (!string.IsNullOrWhiteSpace(subject))
                {
                    string cn = ExtractCn(subject);
                    return $"TLS({port}): {cn}";
                }
                return $"TLS({port}): {ssl.SslProtocol}";
            }

            if (port is 102 or 445 or 502 or 3389 or 4840)
            {
                string svc = TcpPortProbeService.GetServiceName(port);
                return $"{svc}({port}): 开放";
            }

            if (port is 80 or 8080)
            {
                byte[] req = Encoding.ASCII.GetBytes($"GET / HTTP/1.0\r\nHost: {targetIp}\r\nUser-Agent: PingTool/1.0\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(req, timeoutCts.Token).ConfigureAwait(false);
                byte[] buf = new byte[2048];
                int read = await stream.ReadAsync(buf, timeoutCts.Token).ConfigureAwait(false);
                if (read > 0)
                {
                    string resp = Encoding.UTF8.GetString(buf, 0, read);
                    var lines = resp.Split(["\r\n", "\n"], StringSplitOptions.RemoveEmptyEntries);
                    string? serverVal = lines
                        .FirstOrDefault(l => l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase))?[7..].Trim();
                    string? titleVal = MatchXmlTag(HtmlTitleRegex(), resp);

                    var parts = new List<string>(2);
                    if (!string.IsNullOrWhiteSpace(serverVal)) parts.Add(serverVal);
                    if (!string.IsNullOrWhiteSpace(titleVal)) parts.Add($"「{(titleVal.Length > 36 ? titleVal[..36] + "..." : titleVal)}」");

                    if (parts.Count > 0)
                    {
                        return $"HTTP({port}): {string.Join(" | ", parts)}";
                    }

                    if (lines.Length > 0 && lines[0].StartsWith("HTTP/", StringComparison.OrdinalIgnoreCase))
                    {
                        return $"HTTP({port}): {lines[0].Trim()}";
                    }
                }
                return null;
            }

            // Banner-first protocols: SSH(22), FTP(21), SMTP(25)
            byte[] bannerBuf = new byte[256];
            int n = await stream.ReadAsync(bannerBuf, timeoutCts.Token).ConfigureAwait(false);
            if (n > 0)
            {
                string line = Encoding.ASCII.GetString(bannerBuf, 0, n)
                    .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
                    .FirstOrDefault()?.Trim() ?? string.Empty;
                if (!string.IsNullOrWhiteSpace(line))
                {
                    string prefix = TcpPortProbeService.GetServiceName(port);
                    if (string.IsNullOrEmpty(prefix)) prefix = "TCP";
                    return $"{prefix}({port}): {(line.Length > 60 ? line[..60] + "..." : line)}";
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            // Banner read failed or port closed
        }

        return null;
    }

    private static string ExtractCn(string subject)
    {
        foreach (var part in subject.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                return part;
            }
        }

        return subject.Length > 50 ? subject[..50] + "..." : subject;
    }

    private static string? MatchXmlTag(Regex regex, string input)
    {
        var m = regex.Match(input);
        if (!m.Success) return null;
        string val = WebUtility.HtmlDecode(m.Groups[1].Value).Replace('\r', ' ').Replace('\n', ' ').Trim();
        return string.IsNullOrWhiteSpace(val) ? null : val;
    }

    [GeneratedRegex(@"<title[^>]*>([^<]+)</title>", RegexOptions.IgnoreCase)]
    private static partial Regex HtmlTitleRegex();

    [GeneratedRegex(@"<friendlyName[^>]*>([^<]+)</friendlyName>", RegexOptions.IgnoreCase)]
    private static partial Regex FriendlyNameRegex();

    [GeneratedRegex(@"<manufacturer[^>]*>([^<]+)</manufacturer>", RegexOptions.IgnoreCase)]
    private static partial Regex ManufacturerRegex();

    [GeneratedRegex(@"<modelName[^>]*>([^<]+)</modelName>", RegexOptions.IgnoreCase)]
    private static partial Regex ModelNameRegex();
}
