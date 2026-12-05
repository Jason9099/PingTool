using System.Buffers.Binary;
using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

public static class NetBiosPacketCodec
{
    public static byte[] BuildNodeStatusRequest(ushort transactionId = 0x1337)
    {
        // Standard 50-byte NBSTAT wildcard query ("*" encoded as CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)
        byte[] packet = new byte[50];
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(0, 2), transactionId);
        // Flags: 0x0000 (Query), Questions: 1
        packet[4] = 0x00;
        packet[5] = 0x01;
        // Question Name length = 32
        packet[12] = 0x20;
        packet[13] = (byte)'C';
        packet[14] = (byte)'K';
        for (int i = 15; i < 45; i++)
        {
            packet[i] = (byte)'A';
        }
        packet[45] = 0x00; // Terminator
        // Type = NBSTAT (0x0021), Class = IN (0x0001)
        packet[46] = 0x00;
        packet[47] = 0x21;
        packet[48] = 0x00;
        packet[49] = 0x01;
        return packet;
    }

    public static bool TryParseNodeStatusResponse(
        ReadOnlySpan<byte> packet,
        string sourceIp,
        out HostPacketObservation? observation,
        out string? workgroupOrDomain)
    {
        observation = null;
        workgroupOrDomain = null;

        // Minimum NBSTAT response header + name + type/class/ttl/rdlen + num_names
        if (packet.Length < 57)
        {
            return false;
        }

        // Verify response bit (QR = 1)
        if ((packet[2] & 0x80) == 0)
        {
            return false;
        }

        ushort answerCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(6, 2));
        if (answerCount == 0)
        {
            return false;
        }

        // Skip 12-byte header and answer name
        int offset = 12;
        if (!SkipDnsName(packet, ref offset))
        {
            return false;
        }

        // Need Type(2) + Class(2) + TTL(4) + RDLENGTH(2) + NumNames(1)
        if (offset + 11 > packet.Length)
        {
            return false;
        }

        ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        if (rrType != 0x0021) // NBSTAT
        {
            return false;
        }

        ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
        offset += 10;

        if (offset + 1 > packet.Length || offset + rdLength > packet.Length)
        {
            return false;
        }

        int numNames = packet[offset++];
        int nameTableBytes = numNames * 18;
        if (offset + nameTableBytes > packet.Length)
        {
            return false;
        }

        string? hostName = null;
        string? groupName = null;
        bool hasFileServer = false;

        for (int i = 0; i < numNames; i++)
        {
            var entry = packet.Slice(offset + (i * 18), 18);
            string rawName = Encoding.ASCII.GetString(entry.Slice(0, 15)).Trim();
            byte suffix = entry[15];
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(entry.Slice(16, 2));
            bool isGroup = (flags & 0x8000) != 0;

            if (string.IsNullOrWhiteSpace(rawName) || rawName.StartsWith('\0'))
            {
                continue;
            }

            if (suffix == 0x00 && !isGroup && hostName is null)
            {
                hostName = rawName;
            }
            else if (suffix == 0x00 && isGroup && groupName is null)
            {
                groupName = rawName;
            }
            else if (suffix == 0x20 && !isGroup)
            {
                hasFileServer = true;
                hostName ??= rawName;
            }
        }

        offset += nameTableBytes;

        // Unit ID (6-byte MAC address) follows the name table
        string? mac = null;
        if (offset + 6 <= packet.Length)
        {
            var macSpan = packet.Slice(offset, 6);
            bool allZero = macSpan[0] == 0 && macSpan[1] == 0 && macSpan[2] == 0 &&
                           macSpan[3] == 0 && macSpan[4] == 0 && macSpan[5] == 0;
            if (!allZero)
            {
                mac = MacVendorLookup.FormatMacBytes(macSpan);
            }
        }

        if (hostName is null && groupName is null && mac is null)
        {
            return false;
        }

        workgroupOrDomain = groupName;
        string deviceInfo = groupName is not null
            ? $"工作组/域: {groupName}" + (hasFileServer ? " (文件共享)" : string.Empty)
            : (hasFileServer ? "NetBIOS 文件共享服务" : "NetBIOS 节点");

        string summary = $"NBSTAT: 主机={hostName ?? "-"}, 组={groupName ?? "-"}" + (mac is not null ? $", MAC={mac}" : string.Empty);

        observation = new HostPacketObservation(
            DateTime.Now,
            PacketSourceProtocol.NetBios,
            sourceIp,
            mac,
            hostName,
            mac is not null ? MacVendorLookup.Lookup(mac) : null,
            "Windows / Samba (NetBIOS)",
            deviceInfo,
            hasFileServer ? "SMB/NetBIOS" : "NetBIOS",
            null,
            null,
            summary);

        return true;
    }

    private static bool SkipDnsName(ReadOnlySpan<byte> packet, ref int offset)
    {
        int safety = 0;
        while (offset < packet.Length && safety++ < 64)
        {
            byte len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 2 > packet.Length)
                {
                    return false;
                }

                offset += 2;
                return true;
            }

            offset += 1 + len;
            if (offset > packet.Length)
            {
                return false;
            }
        }

        return false;
    }
}
