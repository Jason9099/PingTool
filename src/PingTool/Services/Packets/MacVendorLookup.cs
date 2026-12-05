namespace PingTool.Services.Packets;

public static class MacVendorLookup
{
    // High-frequency IT, networking, virtualization, IoT, and industrial automation OUI prefixes (XX-XX-XX)
    private static readonly Dictionary<string, string> OuiTable = new(StringComparer.OrdinalIgnoreCase)
    {
        // Siemens / Industrial Automation
        ["00-0E-8C"] = "Siemens",
        ["00-1B-1B"] = "Siemens",
        ["00-1C-06"] = "Siemens",
        ["08-00-06"] = "Siemens",
        ["20-87-56"] = "Siemens",
        ["28-63-36"] = "Siemens",
        ["50-7B-9D"] = "Siemens",
        ["6C-2B-59"] = "Siemens",
        ["78-7B-8A"] = "Siemens",
        ["AC-64-17"] = "Siemens",
        ["B4-B5-2F"] = "Siemens",
        ["E0-DC-A0"] = "Siemens",
        ["00-00-BC"] = "Rockwell Automation",
        ["00-1D-9C"] = "Rockwell Automation",
        ["5C-88-16"] = "Rockwell Automation",
        ["F4-54-33"] = "Rockwell Automation",
        ["00-00-54"] = "Schneider Electric",
        ["00-80-F4"] = "Schneider Electric",
        ["00-00-0A"] = "Omron",
        ["00-00-F8"] = "Omron",
        ["00-26-92"] = "Mitsubishi Electric",
        ["54-42-49"] = "Mitsubishi Electric",
        ["00-01-05"] = "Beckhoff Automation",
        ["00-A0-45"] = "Phoenix Contact",
        ["00-90-E8"] = "Moxa",
        ["00-0C-F1"] = "Intel",
        ["00-1B-21"] = "Intel",
        ["3C-FD-FE"] = "Intel",
        ["A4-BF-01"] = "Intel",
        ["B4-96-91"] = "Intel",
        ["D8-5E-D3"] = "Intel",
        ["F8-75-A4"] = "Intel",

        // Virtualization / Cloud
        ["00-05-69"] = "VMware",
        ["00-0C-29"] = "VMware",
        ["00-1C-14"] = "VMware",
        ["00-50-56"] = "VMware",
        ["00-15-5D"] = "Microsoft Hyper-V",
        ["08-00-27"] = "VirtualBox",
        ["52-54-00"] = "QEMU / KVM",
        ["00-16-3E"] = "Xen",

        // Networking (Cisco / Huawei / H3C / TP-Link / Ubiquiti / MikroTik / Netgear / ASUS)
        ["00-00-0C"] = "Cisco",
        ["00-1B-D4"] = "Cisco",
        ["00-26-0B"] = "Cisco",
        ["C8-9C-1D"] = "Cisco",
        ["00-E0-FC"] = "Huawei",
        ["00-25-9E"] = "Huawei",
        ["28-6E-D4"] = "Huawei",
        ["48-46-FB"] = "Huawei",
        ["70-72-3C"] = "Huawei",
        ["88-CF-98"] = "Huawei",
        ["00-0F-E2"] = "H3C",
        ["38-22-D6"] = "H3C",
        ["70-BA-EF"] = "H3C",
        ["50-C7-BF"] = "TP-Link",
        ["54-AF-97"] = "TP-Link",
        ["60-32-B1"] = "TP-Link",
        ["98-DA-C4"] = "TP-Link",
        ["B0-BE-76"] = "TP-Link",
        ["D8-07-B6"] = "TP-Link",
        ["EC-08-6B"] = "TP-Link",
        ["00-15-6D"] = "Ubiquiti",
        ["18-E8-29"] = "Ubiquiti",
        ["28-70-4E"] = "Ubiquiti",
        ["68-D7-9A"] = "Ubiquiti",
        ["74-83-C2"] = "Ubiquiti",
        ["78-45-58"] = "Ubiquiti",
        ["D0-21-F9"] = "Ubiquiti",
        ["E0-63-DA"] = "Ubiquiti",
        ["F0-9F-C2"] = "Ubiquiti",
        ["00-1A-A9"] = "Ruijie (锐捷)",
        ["58-69-6C"] = "Ruijie (锐捷)",
        ["80-05-88"] = "Ruijie (锐捷)",
        ["F4-1E-57"] = "Router / Network Vendor",
        ["D8-80-83"] = "Microchip Technology",
        ["E0-CE-C3"] = "Hisense / Smart TV",
        ["28-F5-2B"] = "Xiaomi / MiTV",
        ["00-0B-86"] = "Aruba / HPE",
        ["24-DE-C6"] = "Aruba / HPE",
        ["00-09-0F"] = "Fortinet",
        ["90-6C-AC"] = "Fortinet",
        ["4C-5E-0C"] = "MikroTik",
        ["64-D1-54"] = "MikroTik",
        ["D4-CA-6D"] = "MikroTik",
        ["00-14-6C"] = "Netgear",
        ["28-C6-8E"] = "Netgear",
        ["04-D4-C4"] = "ASUS",
        ["2C-FD-A1"] = "ASUS",
        ["F0-2F-74"] = "ASUS",

        // PC / NIC / Server Vendors
        ["00-E0-4C"] = "Realtek",
        ["52-54-4C"] = "Realtek",
        ["10-7B-44"] = "ASUSTek",
        ["00-14-22"] = "Dell",
        ["18-03-73"] = "Dell",
        ["B8-CA-3A"] = "Dell",
        ["F8-BC-12"] = "Dell",
        ["00-17-A4"] = "HP / HPE",
        ["3C-D9-2B"] = "HP / HPE",
        ["94-57-A5"] = "HP / HPE",
        ["00-21-5E"] = "Lenovo",
        ["54-EE-75"] = "Lenovo",
        ["98-FA-9B"] = "Lenovo",
        ["00-1D-60"] = "ASUSTek",
        ["00-25-90"] = "Supermicro",
        ["AC-1F-6B"] = "Supermicro",

        // Apple / Mobile / IoT / NAS / Camera
        ["00-03-93"] = "Apple",
        ["00-17-F2"] = "Apple",
        ["3C-15-C2"] = "Apple",
        ["A4-83-E7"] = "Apple",
        ["DC-A9-04"] = "Apple",
        ["F0-18-98"] = "Apple",
        ["B8-27-EB"] = "Raspberry Pi",
        ["DC-A6-32"] = "Raspberry Pi",
        ["E4-5F-01"] = "Raspberry Pi",
        ["2C-CF-67"] = "Raspberry Pi",
        ["00-11-32"] = "Synology",
        ["90-09-D0"] = "Synology",
        ["24-5E-BE"] = "QNAP",
        ["28-57-BE"] = "Hikvision",
        ["44-19-B6"] = "Hikvision",
        ["BC-AD-28"] = "Hikvision",
        ["C0-56-E3"] = "Hikvision",
        ["3C-EF-8C"] = "Dahua",
        ["A0-BD-1D"] = "Dahua",
        ["E0-50-8B"] = "Dahua",
        ["00-1E-8C"] = "Xiaomi",
        ["28-6C-07"] = "Xiaomi",
        ["64-CC-2E"] = "Xiaomi",
        ["7C-49-EB"] = "Xiaomi",
        ["24-0A-C4"] = "Espressif (ESP32/ESP8266)",
        ["30-AE-A4"] = "Espressif (ESP32/ESP8266)",
        ["84-CC-A8"] = "Espressif (ESP32/ESP8266)",
        ["A4-CF-12"] = "Espressif (ESP32/ESP8266)",
        ["00-0D-3A"] = "Microsoft",
        ["28-18-78"] = "Microsoft",
        ["7C-1E-52"] = "Microsoft"
    };

    public static string? NormalizeMac(string? rawMac)
    {
        if (string.IsNullOrWhiteSpace(rawMac))
        {
            return null;
        }

        Span<char> hex = stackalloc char[12];
        int count = 0;
        foreach (char c in rawMac)
        {
            if (Uri.IsHexDigit(c))
            {
                if (count < 12)
                {
                    hex[count++] = char.ToUpperInvariant(c);
                }
                else
                {
                    return null;
                }
            }
        }

        if (count != 12)
        {
            return null;
        }

        return $"{hex[0]}{hex[1]}-{hex[2]}{hex[3]}-{hex[4]}{hex[5]}-{hex[6]}{hex[7]}-{hex[8]}{hex[9]}-{hex[10]}{hex[11]}";
    }

    public static string FormatMacBytes(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 6)
        {
            return string.Empty;
        }

        return $"{bytes[0]:X2}-{bytes[1]:X2}-{bytes[2]:X2}-{bytes[3]:X2}-{bytes[4]:X2}-{bytes[5]:X2}";
    }

    public static string Lookup(string? macAddress)
    {
        var normalized = NormalizeMac(macAddress);
        if (normalized is null)
        {
            return "-";
        }

        string oui = normalized[..8];
        if (OuiTable.TryGetValue(oui, out var vendor))
        {
            return vendor;
        }

        // Check Locally Administered Address (LAA) bit (bit 1 of first octet)
        if (byte.TryParse(normalized[..2], System.Globalization.NumberStyles.HexNumber, null, out byte firstByte))
        {
            if (firstByte == 0xFF && normalized == "FF-FF-FF-FF-FF-FF")
            {
                return "广播地址";
            }

            if ((firstByte & 0x02) != 0)
            {
                return "本地管理 / 随机 MAC";
            }
        }

        return "未知厂商";
    }
}
