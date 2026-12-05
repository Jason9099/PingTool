using System.Net;
using System.Net.Sockets;

namespace PingTool.Services;

public sealed record ResolvedTarget(
    string CleanHost,
    bool IsIpLiteral,
    IReadOnlyList<IPAddress> Ipv4List,
    IReadOnlyList<IPAddress> Ipv6List,
    string? ErrorMessage = null)
{
    public IPAddress? PreferredIpv4 => Ipv4List.Count > 0 ? Ipv4List[0] : null;
    public IPAddress? PreferredIpv6 => Ipv6List.Count > 0 ? Ipv6List[0] : null;
}

public sealed class TargetResolverService
{
    public static string NormalizeHostInput(string? rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return string.Empty;
        }

        var text = rawInput.Trim();

        // Strip scheme if user pasted full URL like https://www.example.com/path
        if (text.Contains("://", StringComparison.Ordinal))
        {
            if (Uri.TryCreate(text, UriKind.Absolute, out var uri) && !string.IsNullOrWhiteSpace(uri.Host))
            {
                return uri.Host.Trim('[', ']');
            }
        }

        // Handle bracketed IPv6 like [2400:3200::1]:443 or [::1]
        if (text.StartsWith('['))
        {
            int closeIdx = text.IndexOf(']');
            if (closeIdx > 1)
            {
                return text[1..closeIdx];
            }
        }

        // Strip trailing slash/path if not IPv6
        int slashIdx = text.IndexOf('/');
        if (slashIdx > 0)
        {
            text = text[..slashIdx];
        }

        // If single colon (host:port or ipv4:port), strip :port; keep multi-colon IPv6 intact
        int firstColon = text.IndexOf(':');
        int lastColon = text.LastIndexOf(':');
        if (firstColon > 0 && firstColon == lastColon)
        {
            text = text[..firstColon];
        }

        return text.Trim();
    }

    public async Task<ResolvedTarget> ResolveAsync(string? rawInput, CancellationToken cancellationToken = default)
    {
        var cleanHost = NormalizeHostInput(rawInput);
        if (string.IsNullOrEmpty(cleanHost))
        {
            return new ResolvedTarget(string.Empty, false, [], [], "请输入有效的 IP 地址或域名。");
        }

        if (IPAddress.TryParse(cleanHost, out var literalIp))
        {
            if (literalIp.IsIPv4MappedToIPv6)
            {
                literalIp = literalIp.MapToIPv4();
            }

            return literalIp.AddressFamily switch
            {
                AddressFamily.InterNetwork => new ResolvedTarget(cleanHost, true, [literalIp], []),
                AddressFamily.InterNetworkV6 => new ResolvedTarget(cleanHost, true, [], [literalIp]),
                _ => new ResolvedTarget(cleanHost, true, [], [], $"不支持的地址族: {literalIp.AddressFamily}")
            };
        }

        try
        {
            var v4Task = QueryFamilySafeAsync(cleanHost, AddressFamily.InterNetwork, cancellationToken);
            var v6Task = QueryFamilySafeAsync(cleanHost, AddressFamily.InterNetworkV6, cancellationToken);
            await Task.WhenAll(v4Task, v6Task).ConfigureAwait(false);

            var v4List = (await v4Task.ConfigureAwait(false))
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Distinct()
                .ToList();

            var v6List = (await v6Task.ConfigureAwait(false))
                .Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv4MappedToIPv6)
                .OrderBy(a => a.IsIPv6LinkLocal ? 1 : 0)
                .Distinct()
                .ToList();

            // Ensure localhost always provides both 127.0.0.1 and ::1 on dual-stack Windows hosts
            if (string.Equals(cleanHost, "localhost", StringComparison.OrdinalIgnoreCase))
            {
                if (v4List.Count == 0)
                    v4List.Add(IPAddress.Loopback);
                if (v6List.Count == 0 && Socket.OSSupportsIPv6)
                    v6List.Add(IPAddress.IPv6Loopback);
            }

            if (v4List.Count == 0 && v6List.Count == 0)
            {
                return new ResolvedTarget(cleanHost, false, [], [], $"未能解析主机 \"{cleanHost}\" 的任何 IP 地址。");
            }

            return new ResolvedTarget(cleanHost, false, v4List, v6List);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new ResolvedTarget(cleanHost, false, [], [], $"DNS 解析失败: {ex.Message}");
        }
    }

    private static async Task<IPAddress[]> QueryFamilySafeAsync(
        string host,
        AddressFamily family,
        CancellationToken cancellationToken)
    {
        try
        {
            return await Dns.GetHostAddressesAsync(host, family, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (SocketException)
        {
            return [];
        }
    }
}
