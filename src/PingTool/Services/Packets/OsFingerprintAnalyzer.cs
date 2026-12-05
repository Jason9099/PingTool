using PingTool.Models;

namespace PingTool.Services.Packets;

public static class OsFingerprintAnalyzer
{
    public static string? InferFromTtl(int? ttl)
    {
        if (!ttl.HasValue || ttl.Value <= 0)
        {
            return null;
        }

        return ttl.Value switch
        {
            <= 64 => $"Linux / macOS / 嵌入式 (TTL={ttl.Value})",
            <= 128 => $"Windows (TTL={ttl.Value})",
            _ => $"网络设备 / 交换机 / Solaris (TTL={ttl.Value})"
        };
    }

    public static string? InferFromTcpSyn(int ttl, ushort windowSize)
    {
        if (ttl is > 64 and <= 128)
        {
            return windowSize switch
            {
                64240 or 65535 or 8192 => $"Windows (TTL={ttl}, Win={windowSize})",
                _ => $"Windows (TTL={ttl})"
            };
        }

        if (ttl is > 0 and <= 64)
        {
            return windowSize switch
            {
                65535 => $"macOS / iOS / FreeBSD (TTL={ttl}, Win=65535)",
                29200 or 64240 or 5840 => $"Linux (TTL={ttl}, Win={windowSize})",
                _ => $"Linux / macOS / 嵌入式 (TTL={ttl})"
            };
        }

        return InferFromTtl(ttl);
    }

    public static string? InferFromDhcpVendorClass(string? vendorClass)
    {
        if (string.IsNullOrWhiteSpace(vendorClass))
        {
            return null;
        }

        string vc = vendorClass.Trim();
        if (vc.Contains("MSFT", StringComparison.OrdinalIgnoreCase))
        {
            return $"Windows (DHCP: {vc})";
        }

        if (vc.Contains("android", StringComparison.OrdinalIgnoreCase))
        {
            return $"Android ({vc})";
        }

        if (vc.Contains("udhcp", StringComparison.OrdinalIgnoreCase) ||
            vc.Contains("dhcpcd", StringComparison.OrdinalIgnoreCase))
        {
            return $"Linux / 嵌入式 ({vc})";
        }

        if (vc.Contains("SIMATIC", StringComparison.OrdinalIgnoreCase) ||
            vc.Contains("SIEMENS", StringComparison.OrdinalIgnoreCase))
        {
            return $"Siemens 工业设备 ({vc})";
        }

        return vc;
    }

    public static string InferCombined(
        int? ttl,
        string? explicitOsHint,
        string? vendor,
        IEnumerable<string>? servicesOrBanners,
        IEnumerable<PacketSourceProtocol>? protocols = null,
        string? hostName = null)
    {
        var hints = new List<string>();
        string joinedServices = servicesOrBanners is null
            ? string.Empty
            : string.Join(" ", servicesOrBanners);
        string combinedText = $"{hostName} {joinedServices}";

        if (protocols is not null && protocols.Contains(PacketSourceProtocol.ProfinetDcp))
        {
            return !string.IsNullOrWhiteSpace(explicitOsHint)
                ? explicitOsHint
                : "工业 PLC / PROFINET 设备";
        }

        if (!string.IsNullOrWhiteSpace(explicitOsHint))
        {
            hints.Add(explicitOsHint.Trim());
        }

        if (combinedText.Contains("HiSmart-TV", StringComparison.OrdinalIgnoreCase) ||
            combinedText.Contains("MiTV", StringComparison.OrdinalIgnoreCase) ||
            combinedText.Contains("googlecast", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("智能电视 / Android TV");
        }
        else if (combinedText.Contains("Android", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("Android 设备");
        }
        else if (combinedText.Contains("U6Pro", StringComparison.OrdinalIgnoreCase) ||
                 combinedText.Contains("UniFi", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("Ubiquiti 无线 AP");
        }
        else if (joinedServices.Contains("Ubuntu", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("Ubuntu Linux");
        }
        else if (joinedServices.Contains("Debian", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("Debian Linux");
        }
        else if (joinedServices.Contains("Microsoft-IIS", StringComparison.OrdinalIgnoreCase) ||
                 joinedServices.Contains("Windows", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("Windows");
        }
        else if (joinedServices.Contains("S7comm", StringComparison.OrdinalIgnoreCase) ||
                 joinedServices.Contains("Modbus", StringComparison.OrdinalIgnoreCase) ||
                 joinedServices.Contains("OPC-UA", StringComparison.OrdinalIgnoreCase))
        {
            hints.Add("工业控制设备 / PLC");
        }
        else if (joinedServices.Contains("RDP", StringComparison.OrdinalIgnoreCase) ||
                 joinedServices.Contains("SMB", StringComparison.OrdinalIgnoreCase))
        {
            if (ttl is null or (> 64 and <= 128))
            {
                hints.Add("Windows 主机");
            }
        }
        else if (protocols is not null && protocols.Contains(PacketSourceProtocol.NetBios) && ttl is null or (> 64 and <= 128))
        {
            hints.Add("Windows / Samba 主机");
        }
        else if (protocols is not null && (protocols.Contains(PacketSourceProtocol.Lldp) || protocols.Contains(PacketSourceProtocol.Cdp)))
        {
            hints.Add("网络交换机 / AP / 路由器");
        }

        if (hints.Count == 0 && !string.IsNullOrWhiteSpace(vendor))
        {
            if (vendor.Contains("Apple", StringComparison.OrdinalIgnoreCase))
                hints.Add("Apple (macOS / iOS)");
            else if (vendor.Contains("Siemens", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("Rockwell", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("Schneider", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("Omron", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("Beckhoff", StringComparison.OrdinalIgnoreCase))
                hints.Add($"{vendor} 工业设备");
            else if (vendor.Contains("Hikvision", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("Dahua", StringComparison.OrdinalIgnoreCase))
                hints.Add($"{vendor} 网络摄像机 / NVR");
            else if (vendor.Contains("Raspberry Pi", StringComparison.OrdinalIgnoreCase))
                hints.Add("Linux (Raspberry Pi)");
            else if (vendor.Contains("Synology", StringComparison.OrdinalIgnoreCase) ||
                     vendor.Contains("QNAP", StringComparison.OrdinalIgnoreCase))
                hints.Add($"{vendor} NAS");
        }

        if (hints.Count > 0)
        {
            string primary = hints[0];
            if (ttl.HasValue && !primary.Contains("TTL=", StringComparison.OrdinalIgnoreCase))
            {
                return $"{primary} (TTL={ttl.Value})";
            }

            return primary;
        }

        return InferFromTtl(ttl) ?? "未知";
    }
}
