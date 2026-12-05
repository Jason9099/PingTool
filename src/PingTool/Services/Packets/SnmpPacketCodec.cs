using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

/// <summary>
/// Minimal zero-dependency SNMP v2c (public) GetRequest encoder and GetResponse BER decoder
/// for sysDescr.0 (1.3.6.1.2.1.1.1.0) and sysName.0 (1.3.6.1.2.1.1.5.0).
/// </summary>
public static class SnmpPacketCodec
{
    // Pre-encoded ASN.1 BER SNMPv2c GetRequest(community="public") for sysDescr.0 & sysName.0
    private static readonly byte[] SysInfoRequestTemplate =
    [
        0x30, 0x37,                                                 // SEQUENCE len=55
        0x02, 0x01, 0x01,                                           // version = SNMPv2c (1)
        0x04, 0x06, (byte)'p', (byte)'u', (byte)'b', (byte)'l', (byte)'i', (byte)'c', // community = "public"
        0xA0, 0x2A,                                                 // GetRequest-PDU len=42
        0x02, 0x04, 0x11, 0x22, 0x33, 0x44,                         // request-id (4 bytes)
        0x02, 0x01, 0x00,                                           // error-status = 0
        0x02, 0x01, 0x00,                                           // error-index = 0
        0x30, 0x1C,                                                 // VarBindList len=28
        // VarBind 1: 1.3.6.1.2.1.1.1.0 (sysDescr.0) = NULL
        0x30, 0x0C,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00,
        0x05, 0x00,
        // VarBind 2: 1.3.6.1.2.1.1.5.0 (sysName.0) = NULL
        0x30, 0x0C,
        0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00,
        0x05, 0x00
    ];

    private static readonly byte[] OidSysDescr = [0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    private static readonly byte[] OidSysName = [0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];

    public static byte[] BuildSysInfoGetRequest(int requestId = 0x11223344)
    {
        byte[] pkt = (byte[])SysInfoRequestTemplate.Clone();
        pkt[17] = (byte)((requestId >> 24) & 0xFF);
        pkt[18] = (byte)((requestId >> 16) & 0xFF);
        pkt[19] = (byte)((requestId >> 8) & 0xFF);
        pkt[20] = (byte)(requestId & 0xFF);
        return pkt;
    }

    public static bool TryParseSysInfoResponse(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        out HostPacketObservation? observation)
    {
        observation = null;
        int offset = 0;
        if (!TryReadTlv(packet, ref offset, out byte topTag, out var topVal) || topTag != 0x30)
        {
            return false;
        }

        int pos = 0;
        // Skip version (INTEGER) and community (OCTET STRING)
        if (!TryReadTlv(topVal, ref pos, out byte verTag, out _) || verTag != 0x02) return false;
        if (!TryReadTlv(topVal, ref pos, out byte commTag, out _) || commTag != 0x04) return false;

        // GetResponse-PDU = 0xA2
        if (!TryReadTlv(topVal, ref pos, out byte pduTag, out var pduVal) || pduTag != 0xA2) return false;

        int pduPos = 0;
        // Skip request-id, error-status, error-index
        if (!TryReadTlv(pduVal, ref pduPos, out _, out _)) return false;
        if (!TryReadTlv(pduVal, ref pduPos, out _, out _)) return false;
        if (!TryReadTlv(pduVal, ref pduPos, out _, out _)) return false;

        // VarBindList (SEQUENCE)
        if (!TryReadTlv(pduVal, ref pduPos, out byte vbListTag, out var vbList) || vbListTag != 0x30) return false;

        string? sysDescr = null;
        string? sysName = null;

        int vbPos = 0;
        while (vbPos < vbList.Length)
        {
            if (!TryReadTlv(vbList, ref vbPos, out byte vbTag, out var vb) || vbTag != 0x30)
            {
                break;
            }

            int itemPos = 0;
            if (!TryReadTlv(vb, ref itemPos, out byte oidTag, out var oidBytes) || oidTag != 0x06)
            {
                continue;
            }

            if (!TryReadTlv(vb, ref itemPos, out byte valTag, out var valBytes))
            {
                continue;
            }

            if (valTag == 0x04 && valBytes.Length > 0) // OCTET STRING
            {
                string text = CleanText(valBytes);
                if (string.IsNullOrWhiteSpace(text)) continue;

                if (oidBytes.SequenceEqual(OidSysDescr))
                {
                    sysDescr = text;
                }
                else if (oidBytes.SequenceEqual(OidSysName))
                {
                    sysName = text;
                }
            }
        }

        if (sysDescr is null && sysName is null)
        {
            return false;
        }

        string? osHint = InferOsFromSysDescr(sysDescr);
        string deviceInfo = sysDescr is not null
            ? (sysDescr.Length > 90 ? sysDescr[..90] + "..." : sysDescr)
            : (sysName ?? "SNMP 设备");

        observation = new HostPacketObservation(
            DateTime.Now,
            PacketSourceProtocol.Snmp,
            sourceIp,
            null,
            sysName,
            null,
            osHint,
            deviceInfo,
            "SNMP",
            null,
            null,
            $"SNMP: 名称={sysName ?? "-"}, 描述={deviceInfo}");

        return true;
    }

    private static bool TryReadTlv(ReadOnlySpan<byte> buf, ref int offset, out byte tag, out ReadOnlySpan<byte> value)
    {
        tag = 0;
        value = default;
        if (offset + 2 > buf.Length)
        {
            return false;
        }

        tag = buf[offset++];
        byte firstLen = buf[offset++];
        int len;
        if ((firstLen & 0x80) == 0)
        {
            len = firstLen;
        }
        else
        {
            int numBytes = firstLen & 0x7F;
            if (numBytes is 0 or > 4 || offset + numBytes > buf.Length)
            {
                return false;
            }

            len = 0;
            for (int i = 0; i < numBytes; i++)
            {
                len = (len << 8) | buf[offset++];
            }
        }

        if (len < 0 || offset + len > buf.Length)
        {
            return false;
        }

        value = buf.Slice(offset, len);
        offset += len;
        return true;
    }

    private static string? InferOsFromSysDescr(string? descr)
    {
        if (string.IsNullOrWhiteSpace(descr)) return null;
        if (descr.Contains("Cisco", StringComparison.OrdinalIgnoreCase)) return "Cisco 网络设备 (SNMP)";
        if (descr.Contains("Huawei", StringComparison.OrdinalIgnoreCase)) return "华为网络设备 (SNMP)";
        if (descr.Contains("H3C", StringComparison.OrdinalIgnoreCase)) return "H3C 网络设备 (SNMP)";
        if (descr.Contains("SIMATIC", StringComparison.OrdinalIgnoreCase) || descr.Contains("SCALANCE", StringComparison.OrdinalIgnoreCase))
            return "Siemens 工业设备 (SNMP)";
        if (descr.Contains("Windows", StringComparison.OrdinalIgnoreCase)) return "Windows (SNMP)";
        if (descr.Contains("Linux", StringComparison.OrdinalIgnoreCase)) return "Linux (SNMP)";
        if (descr.Contains("Printer", StringComparison.OrdinalIgnoreCase) || descr.Contains("LaserJet", StringComparison.OrdinalIgnoreCase))
            return "网络打印机 (SNMP)";
        return null;
    }

    private static string CleanText(ReadOnlySpan<byte> bytes)
    {
        string raw = Encoding.UTF8.GetString(bytes).Replace('\uFFFD', '?');
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (!char.IsControl(c)) sb.Append(c);
            else if (c is '\r' or '\n' or '\t') sb.Append(' ');
        }
        return sb.ToString().Trim();
    }
}
