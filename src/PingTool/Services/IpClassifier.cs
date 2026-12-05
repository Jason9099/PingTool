using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace PingTool.Services;

public static class IpClassifier
{
    public static string Classify(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);

        if (ip.IsIPv4MappedToIPv6)
        {
            var mapped = ip.MapToIPv4();
            return $"IPv4 映射地址 ({ClassifyIpv4(mapped)})";
        }

        return ip.AddressFamily switch
        {
            AddressFamily.InterNetwork => ClassifyIpv4(ip),
            AddressFamily.InterNetworkV6 => ClassifyIpv6(ip),
            _ => $"其他协议族 ({ip.AddressFamily})"
        };
    }

    public static bool IsPublicRoutable(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] == 10 || b[0] == 127)
                return false;
            if (b[0] == 169 && b[1] == 254)
                return false;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                return false;
            if (b[0] == 192 && b[1] == 168)
                return false;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                return false;
            if (b[0] == 192 && b[1] == 0 && (b[2] == 0 || b[2] == 2))
                return false;
            if (b[0] == 198 && (b[1] == 18 || b[1] == 19))
                return false;
            if (b[0] == 198 && b[1] == 51 && b[2] == 100)
                return false;
            if (b[0] == 203 && b[1] == 0 && b[2] == 113)
                return false;
            if (b[0] >= 224)
                return false;

            return true;
        }

        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IsLoopback(ip) ||
                ip.Equals(IPAddress.IPv6None) ||
                ip.IsIPv6LinkLocal ||
                ip.IsIPv6SiteLocal ||
                ip.IsIPv6Multicast)
            {
                return false;
            }

            var b = ip.GetAddressBytes();
            // fc00::/7 Unique Local Address
            if ((b[0] & 0xFE) == 0xFC)
                return false;

            // 2001:db8::/32 Documentation
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
                return false;

            // 2000::/3 Global Unicast
            return (b[0] & 0xE0) == 0x20;
        }

        return false;
    }

    public static bool IsIpv4LanCandidate(IPAddress ip)
    {
        ArgumentNullException.ThrowIfNull(ip);
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        if (ip.AddressFamily != AddressFamily.InterNetwork || IPAddress.IsLoopback(ip))
        {
            return false;
        }

        var b = ip.GetAddressBytes();
        if (b[0] == 0 || b[0] >= 224)
            return false;

        // Private RFC1918 or Link-local or same local subnet
        if (b[0] == 10 ||
            (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
            (b[0] == 192 && b[1] == 168) ||
            (b[0] == 169 && b[1] == 254))
        {
            return true;
        }

        return IsInLocalIpv4Subnet(ip);
    }

    public static bool IsInLocalIpv4Subnet(IPAddress targetIp)
    {
        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
            return false;

        try
        {
            var targetBytes = targetIp.GetAddressBytes();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork || uni.IPv4Mask is null)
                        continue;

                    var localBytes = uni.Address.GetAddressBytes();
                    var maskBytes = uni.IPv4Mask.GetAddressBytes();
                    bool same = true;
                    for (int i = 0; i < 4; i++)
                    {
                        if ((targetBytes[i] & maskBytes[i]) != (localBytes[i] & maskBytes[i]))
                        {
                            same = false;
                            break;
                        }
                    }

                    if (same)
                        return true;
                }
            }
        }
        catch
        {
            // Ignore NIC enumeration errors
        }

        return false;
    }

    public static string ResolveOutboundInterfaceSummary(IPAddress targetIp)
    {
        if (IPAddress.IsLoopback(targetIp))
        {
            return "Software Loopback (本机回环)";
        }

        try
        {
            var cleanTarget = targetIp;
            if (cleanTarget.AddressFamily == AddressFamily.InterNetworkV6 && cleanTarget.ScopeId != 0)
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    var v6Props = nic.GetIPProperties().GetIPv6Properties();
                    if (v6Props is not null && v6Props.Index == cleanTarget.ScopeId)
                    {
                        return $"{nic.Name} ({nic.Description})";
                    }
                }
            }

            using var socket = new Socket(cleanTarget.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Connect(new IPEndPoint(cleanTarget, 65530));
            if (socket.LocalEndPoint is IPEndPoint localEp)
            {
                var localIp = localEp.Address;
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (uni.Address.Equals(localIp))
                        {
                            return $"{nic.Name} (源 IP: {localIp})";
                        }
                    }
                }

                return $"源 IP: {localIp}";
            }
        }
        catch
        {
            // Route unavailable or offline
        }

        return "未匹配活动路由接口";
    }

    private static string ClassifyIpv4(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
            return "本机回环地址 (IPv4 Loopback)";

        var b = ip.GetAddressBytes();
        if (b[0] == 0)
            return "未指定网络地址 (0.0.0.0/8)";
        if (b[0] == 10)
            return "局域网私网地址 (A类 10.0.0.0/8)";
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
            return "局域网私网地址 (B类 172.16.0.0/12)";
        if (b[0] == 192 && b[1] == 168)
            return "局域网私网地址 (C类 192.168.0.0/16)";
        if (b[0] == 169 && b[1] == 254)
            return "链路本地地址 (APIPA 169.254.0.0/16)";
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
            return "运营商级 NAT 地址 (CGNAT 100.64.0.0/10)";
        if ((b[0] == 192 && b[1] == 0 && b[2] == 2) ||
            (b[0] == 198 && b[1] == 51 && b[2] == 100) ||
            (b[0] == 203 && b[1] == 0 && b[2] == 113))
            return "文档示例保留地址 (TEST-NET)";
        if (b[0] >= 224 && b[0] <= 239)
            return "多播地址 (IPv4 Multicast)";
        if (b[0] >= 240)
            return "保留/广播地址 (Reserved/Broadcast)";

        return "公网单播地址 (IPv4 Public Unicast)";
    }

    private static string ClassifyIpv6(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip))
            return "本机回环地址 (IPv6 Loopback ::1)";
        if (ip.Equals(IPAddress.IPv6None))
            return "未指定地址 (IPv6 Unspecified ::)";
        if (ip.IsIPv6LinkLocal)
            return "链路本地地址 (IPv6 Link-Local fe80::/10)";
        if (ip.IsIPv6SiteLocal)
            return "站点本地地址 (IPv6 Site-Local)";
        if (ip.IsIPv6Multicast)
            return "多播地址 (IPv6 Multicast ff00::/8)";

        var b = ip.GetAddressBytes();
        if ((b[0] & 0xFE) == 0xFC)
            return "局域网唯一本地地址 (IPv6 ULA fc00::/7)";
        if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8)
            return "文档示例保留地址 (2001:db8::/32)";
        if ((b[0] & 0xE0) == 0x20)
            return "全球公网单播地址 (IPv6 Global Unicast)";

        return "IPv6 保留/特殊地址";
    }
}
