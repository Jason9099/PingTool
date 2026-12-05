using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using PingTool.Models;

namespace PingTool.Services;

public sealed class TcpPortProbeService
{
    private static readonly IReadOnlyDictionary<int, string> KnownServices = new Dictionary<int, string>
    {
        [20] = "FTP-Data",
        [21] = "FTP",
        [22] = "SSH",
        [23] = "Telnet",
        [25] = "SMTP",
        [53] = "DNS",
        [80] = "HTTP",
        [102] = "S7comm",
        [110] = "POP3",
        [135] = "RPC",
        [139] = "NetBIOS",
        [143] = "IMAP",
        [443] = "HTTPS",
        [445] = "SMB",
        [502] = "Modbus",
        [1433] = "MSSQL",
        [1521] = "Oracle",
        [1883] = "MQTT",
        [3306] = "MySQL",
        [3389] = "RDP",
        [4840] = "OPC-UA",
        [5432] = "PostgreSQL",
        [5900] = "VNC",
        [6379] = "Redis",
        [8080] = "HTTP-Alt",
        [8443] = "HTTPS-Alt",
        [9600] = "FINS"
    };

    private static readonly char[] PortDelimiters = [',', '，', ';', '；', ' ', '\t', '\r', '\n'];

    public static IReadOnlyList<int> ParsePorts(string? rawPortsText, int maxPorts = 32)
    {
        if (string.IsNullOrWhiteSpace(rawPortsText))
        {
            return [];
        }

        var result = new List<int>();
        var seen = new HashSet<int>();

        var tokens = rawPortsText.Split(PortDelimiters, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var token in tokens)
        {
            int dashIdx = token.IndexOf('-');
            if (dashIdx > 0 && dashIdx < token.Length - 1)
            {
                if (int.TryParse(token[..dashIdx], out int start) &&
                    int.TryParse(token[(dashIdx + 1)..], out int end) &&
                    start >= 1 && end <= 65535 && start <= end)
                {
                    for (int p = start; p <= end && result.Count < maxPorts; p++)
                    {
                        if (seen.Add(p))
                        {
                            result.Add(p);
                        }
                    }
                }
                continue;
            }

            if (int.TryParse(token, out int port) && port is >= 1 and <= 65535)
            {
                if (seen.Add(port))
                {
                    result.Add(port);
                    if (result.Count >= maxPorts)
                    {
                        break;
                    }
                }
            }
        }

        return result;
    }

    public static string GetServiceName(int port) =>
        KnownServices.TryGetValue(port, out var name) ? name : string.Empty;

    public async Task<IReadOnlyList<PortProbeResult>> ProbeAllAsync(
        IPAddress? targetIp,
        IReadOnlyList<int> ports,
        int timeoutMs = 1200,
        CancellationToken cancellationToken = default)
    {
        if (targetIp is null || ports.Count == 0)
        {
            return [];
        }

        int clampedTimeout = Math.Clamp(timeoutMs, 200, 10000);
        using var gate = new SemaphoreSlim(8, 8);

        var tasks = ports.Select(async port =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                return await ProbeSinglePortAsync(targetIp, port, clampedTimeout, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
            }
        });

        return await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private static async Task<PortProbeResult> ProbeSinglePortAsync(
        IPAddress targetIp,
        int port,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        string service = GetServiceName(port);
        string ipText = targetIp.ToString();
        using var client = new TcpClient(targetIp.AddressFamily);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs));

        var sw = Stopwatch.StartNew();
        try
        {
            await client.ConnectAsync(targetIp, port, timeoutCts.Token).ConfigureAwait(false);
            sw.Stop();
            return new PortProbeResult(port, service, ipText, true, sw.ElapsedMilliseconds, "开放");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            return new PortProbeResult(port, service, ipText, false, null, "超时");
        }
        catch (SocketException sex) when (sex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            sw.Stop();
            return new PortProbeResult(port, service, ipText, false, null, "拒绝连接");
        }
        catch
        {
            sw.Stop();
            return new PortProbeResult(port, service, ipText, false, null, "不可达");
        }
    }
}
