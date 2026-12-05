using System.Net;
using System.Net.Http;
using System.Text.Json;
using PingTool.Models;

namespace PingTool.Services;

public sealed class GeoIpService
{
    private static readonly HttpClient SharedHttp = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(4.5)
        };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("PingTool/1.0");
        return client;
    }

    public async Task<GeoIpInfo> QueryAsync(IPAddress? ip, CancellationToken cancellationToken = default)
    {
        if (ip is null)
        {
            return new GeoIpInfo
            {
                Found = false,
                Note = "无可用 IP 地址"
            };
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        string ipText = ip.ToString();
        if (!IpClassifier.IsPublicRoutable(ip))
        {
            return new GeoIpInfo
            {
                Found = false,
                QueryIp = ipText,
                Country = "本地 / 内网地址",
                RegionAndCity = IpClassifier.Classify(ip),
                Isp = "局域网 / 本地网络",
                Organization = "-",
                Asn = "-",
                Timezone = TimeZoneInfo.Local.Id,
                Note = "非公网地址，无需请求外部归属地接口"
            };
        }

        var primary = await TryQueryIpWhoIsAsync(ipText, cancellationToken).ConfigureAwait(false);
        if (primary is not null)
        {
            return primary;
        }

        var fallback = await TryQueryIpApiAsync(ipText, cancellationToken).ConfigureAwait(false);
        if (fallback is not null)
        {
            return fallback;
        }

        return new GeoIpInfo
        {
            Found = false,
            QueryIp = ipText,
            Note = "公网归属地查询暂不可用（离线或接口受限）"
        };
    }

    private static async Task<GeoIpInfo?> TryQueryIpWhoIsAsync(string ipText, CancellationToken cancellationToken)
    {
        try
        {
            string url = $"https://ipwho.is/{Uri.EscapeDataString(ipText)}?lang=zh-CN";
            using var response = await SharedHttp.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
            var root = doc.RootElement;

            if (root.TryGetProperty("success", out var successProp) && !successProp.GetBoolean())
            {
                return null;
            }

            string country = GetString(root, "country");
            string region = GetString(root, "region");
            string city = GetString(root, "city");

            string isp = "-";
            string org = "-";
            string asn = "-";
            if (root.TryGetProperty("connection", out var conn) && conn.ValueKind == JsonValueKind.Object)
            {
                isp = GetString(conn, "isp");
                org = GetString(conn, "org");
                if (conn.TryGetProperty("asn", out var asnProp))
                {
                    asn = asnProp.ValueKind switch
                    {
                        JsonValueKind.Number when asnProp.TryGetInt64(out var n) && n > 0 => $"AS{n}",
                        JsonValueKind.String when !string.IsNullOrWhiteSpace(asnProp.GetString()) => asnProp.GetString()!,
                        _ => "-"
                    };
                }
            }

            string tz = "-";
            if (root.TryGetProperty("timezone", out var tzObj) && tzObj.ValueKind == JsonValueKind.Object)
            {
                string id = GetString(tzObj, "id");
                string utc = GetString(tzObj, "utc");
                tz = utc != "-" && id != "-" ? $"{id} (UTC{utc})" : id;
            }

            return new GeoIpInfo
            {
                Found = true,
                QueryIp = ipText,
                Country = country,
                RegionAndCity = CombineLocation(region, city),
                Isp = isp,
                Organization = org,
                Asn = asn,
                Timezone = tz,
                Note = $"查询 IP: {ipText}"
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static async Task<GeoIpInfo?> TryQueryIpApiAsync(string ipText, CancellationToken cancellationToken)
    {
        try
        {
            string url = $"http://ip-api.com/json/{Uri.EscapeDataString(ipText)}?lang=zh-CN&fields=status,message,country,regionName,city,isp,org,as,timezone";
            using var response = await SharedHttp.GetAsync(url, cancellationToken).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                return null;
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
            var root = doc.RootElement;

            if (GetString(root, "status") != "success")
            {
                return null;
            }

            string country = GetString(root, "country");
            string region = GetString(root, "regionName");
            string city = GetString(root, "city");

            return new GeoIpInfo
            {
                Found = true,
                QueryIp = ipText,
                Country = country,
                RegionAndCity = CombineLocation(region, city),
                Isp = GetString(root, "isp"),
                Organization = GetString(root, "org"),
                Asn = GetString(root, "as"),
                Timezone = GetString(root, "timezone"),
                Note = $"查询 IP: {ipText}"
            };
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static string GetString(JsonElement obj, string propName)
    {
        if (obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String)
        {
            var s = el.GetString()?.Trim();
            if (!string.IsNullOrEmpty(s))
            {
                return s;
            }
        }

        return "-";
    }

    private static string CombineLocation(string region, string city)
    {
        if (region == "-" && city == "-")
            return "-";
        if (region == "-")
            return city;
        if (city == "-" || string.Equals(region, city, StringComparison.OrdinalIgnoreCase))
            return region;
        return $"{region} · {city}";
    }
}
