using System.Buffers.Binary;
using System.Net;
using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

public static class EthernetFrameParser
{
    public const ushort EtherTypeIpv4 = 0x0800;
    public const ushort EtherTypeArp = 0x0806;
    public const ushort EtherTypeVlan = 0x8100;
    public const ushort EtherTypeLldp = 0x88CC;
    public const ushort EtherTypeProfinet = 0x8892;

    public static byte[] BuildProfinetDcpIdentifyAllFrame(ReadOnlySpan<byte> sourceMac)
    {
        // Standard 60-byte Ethernet frame: PROFINET DCP Multicast Identify All (01-0E-CF-00-00-00)
        byte[] frame = new byte[60];
        // Destination MAC: 01-0E-CF-00-00-00
        frame[0] = 0x01;
        frame[1] = 0x0E;
        frame[2] = 0xCF;
        frame[3] = 0x00;
        frame[4] = 0x00;
        frame[5] = 0x00;

        if (sourceMac.Length >= 6)
        {
            sourceMac.Slice(0, 6).CopyTo(frame.AsSpan(6, 6));
        }

        // EtherType 0x8892 (PROFINET)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), EtherTypeProfinet);
        // FrameID: 0xFEFE (DCP Identify Multicast Request)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), 0xFEFE);
        // ServiceID = 0x05 (Identify), ServiceType = 0x00 (Request)
        frame[16] = 0x05;
        frame[17] = 0x00;
        // Xid = 0x01020304
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(18, 4), 0x01020304);
        // ResponseDelay = 0x0001
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(22, 2), 0x0001);
        // DCPDataLength = 4 (Option=0xFF, Suboption=0xFF, BlockLength=0)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24, 2), 0x0004);
        frame[26] = 0xFF; // All Selector
        frame[27] = 0xFF;
        frame[28] = 0x00;
        frame[29] = 0x00;
        return frame;
    }

    public static IReadOnlyList<HostPacketObservation> ParseFrame(ReadOnlySpan<byte> frame)
    {
        if (frame.Length < 14)
        {
            return [];
        }

        string srcMac = MacVendorLookup.FormatMacBytes(frame.Slice(6, 6));
        int offset = 12;
        ushort etherTypeOrLen = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset, 2));
        offset += 2;

        // Strip single/double 802.1Q VLAN tag if present
        while (etherTypeOrLen == EtherTypeVlan && offset + 4 <= frame.Length)
        {
            offset += 2; // TCI
            etherTypeOrLen = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset, 2));
            offset += 2;
        }

        // 802.3 LLC/SNAP frame (length <= 1500): check for CDP (Cisco Discovery Protocol, SNAP PID = 0x2000)
        if (etherTypeOrLen <= 1500 && offset + 8 <= frame.Length)
        {
            var llc = frame.Slice(offset, 8);
            if (llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03 &&
                llc[3] == 0x00 && llc[4] == 0x00 && llc[5] == 0x0C &&
                llc[6] == 0x20 && llc[7] == 0x00)
            {
                return ParseCdp(frame.Slice(offset + 8), srcMac);
            }

            return [];
        }

        var payload = frame.Slice(offset);
        return etherTypeOrLen switch
        {
            EtherTypeArp => ParseArp(payload),
            EtherTypeLldp => ParseLldp(payload, srcMac),
            EtherTypeProfinet => ParseProfinetDcp(payload, srcMac),
            EtherTypeIpv4 => ParseIpv4(payload, srcMac),
            _ => []
        };
    }

    private static IReadOnlyList<HostPacketObservation> ParseArp(ReadOnlySpan<byte> arp)
    {
        if (arp.Length < 28)
        {
            return [];
        }

        ushort htype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(0, 2));
        ushort ptype = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(2, 2));
        byte hlen = arp[4];
        byte plen = arp[5];
        ushort oper = BinaryPrimitives.ReadUInt16BigEndian(arp.Slice(6, 2));

        if (htype != 1 || ptype != EtherTypeIpv4 || hlen != 6 || plen != 4)
        {
            return [];
        }

        string senderMac = MacVendorLookup.FormatMacBytes(arp.Slice(8, 6));
        var senderIp = new IPAddress(arp.Slice(14, 4));
        var targetIp = new IPAddress(arp.Slice(24, 4));

        // Ignore 0.0.0.0 ARP probes
        if (senderIp.Equals(IPAddress.Any))
        {
            return [];
        }

        string opLabel = oper == 2 ? "Reply" : (senderIp.Equals(targetIp) ? "Gratuitous ARP" : "Request");
        string vendor = MacVendorLookup.Lookup(senderMac);

        return
        [
            new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Arp,
                senderIp.ToString(),
                senderMac,
                null,
                vendor,
                null,
                null,
                null,
                null,
                null,
                $"ARP {opLabel}: {senderIp} -> {senderMac} ({vendor})")
        ];
    }

    private static IReadOnlyList<HostPacketObservation> ParseLldp(ReadOnlySpan<byte> lldp, string srcMac)
    {
        string? sysName = null;
        string? sysDesc = null;
        string? portId = null;
        string? mgmtIp = null;

        int offset = 0;
        while (offset + 2 <= lldp.Length)
        {
            ushort tlvHeader = BinaryPrimitives.ReadUInt16BigEndian(lldp.Slice(offset, 2));
            int type = (tlvHeader >> 9) & 0x7F;
            int length = tlvHeader & 0x01FF;
            offset += 2;

            if (type == 0 || offset + length > lldp.Length)
            {
                break;
            }

            var val = lldp.Slice(offset, length);
            switch (type)
            {
                case 2 when length > 1: // Port ID (IEEE 802.1AB Subtype-aware)
                    portId = DecodeLldpPortId(val);
                    break;
                case 5 when length > 0: // System Name
                    sysName = DecodeSafeText(val);
                    break;
                case 6 when length > 0: // System Description
                    sysDesc = DecodeSafeText(val);
                    break;
                case 8 when length >= 7: // Management Address
                    byte addrLen = val[0];
                    byte addrSubtype = val[1];
                    if (addrSubtype == 1 && addrLen >= 5 && length >= 6) // IPv4
                    {
                        mgmtIp = new IPAddress(val.Slice(2, 4)).ToString();
                    }
                    break;
            }

            offset += length;
        }

        if (sysName is null && sysDesc is null && mgmtIp is null)
        {
            return [];
        }

        string vendor = MacVendorLookup.Lookup(srcMac);
        string deviceInfo = sysDesc is not null
            ? (sysDesc.Length > 70 ? sysDesc[..70] + "..." : sysDesc)
            : (portId is not null ? $"LLDP 端口: {portId}" : "LLDP 邻居设备");

        return
        [
            new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Lldp,
                mgmtIp,
                srcMac,
                sysName,
                vendor,
                "网络设备 (LLDP)",
                deviceInfo,
                portId is not null ? $"LLDP:{portId}" : "LLDP",
                null,
                null,
                $"LLDP: {sysName ?? srcMac} IP={mgmtIp ?? "-"} {deviceInfo}")
        ];
    }

    private static IReadOnlyList<HostPacketObservation> ParseCdp(ReadOnlySpan<byte> cdp, string srcMac)
    {
        // CDP Header: Version(1) + TTL(1) + Checksum(2) = 4 bytes
        if (cdp.Length < 8)
        {
            return [];
        }

        string? deviceId = null;
        string? platform = null;
        string? portId = null;
        string? mgmtIp = null;

        int offset = 4;
        while (offset + 4 <= cdp.Length)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(cdp.Slice(offset, 2));
            ushort len = BinaryPrimitives.ReadUInt16BigEndian(cdp.Slice(offset + 2, 2));
            if (len < 4 || offset + len > cdp.Length)
            {
                break;
            }

            var val = cdp.Slice(offset + 4, len - 4);
            switch (type)
            {
                case 0x0001: // Device ID
                    deviceId = DecodeSafeText(val);
                    break;
                case 0x0002 when val.Length >= 13: // Addresses (NumAddrs(4) + ProtoType(1) + ProtoLen(1) + Proto(1=0xCC IPv4) + AddrLen(2) + IP(4))
                    if (val[4] == 1 && val[5] == 1 && val[6] == 0xCC)
                    {
                        ushort addrLen = BinaryPrimitives.ReadUInt16BigEndian(val.Slice(7, 2));
                        if (addrLen == 4 && val.Length >= 13)
                        {
                            mgmtIp = new IPAddress(val.Slice(9, 4)).ToString();
                        }
                    }
                    break;
                case 0x0003: // Port ID
                    portId = DecodeSafeText(val);
                    break;
                case 0x0006: // Platform
                    platform = DecodeSafeText(val);
                    break;
            }

            offset += len;
        }

        if (deviceId is null && platform is null && mgmtIp is null)
        {
            return [];
        }

        string vendor = MacVendorLookup.Lookup(srcMac);
        string info = platform ?? "CDP 网络设备";
        return
        [
            new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Cdp,
                mgmtIp,
                srcMac,
                deviceId,
                vendor,
                $"网络设备 ({info})",
                info,
                portId is not null ? $"CDP:{portId}" : "CDP",
                null,
                null,
                $"CDP: {deviceId ?? srcMac} 型号={info} IP={mgmtIp ?? "-"}")
        ];
    }

    private static IReadOnlyList<HostPacketObservation> ParseProfinetDcp(ReadOnlySpan<byte> pn, string srcMac)
    {
        // FrameID(2) + ServiceID(1) + ServiceType(1) + Xid(4) + ResponseDelay(2) + DCPDataLength(2) = 12 bytes
        if (pn.Length < 12)
        {
            return [];
        }

        ushort frameId = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(0, 2));
        byte serviceId = pn[2];
        byte serviceType = pn[3];
        ushort dcpDataLen = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(10, 2));

        // 0xFEFF = Identify Response (ServiceID=5, ServiceType=1)
        if (frameId != 0xFEFF || serviceId != 0x05 || serviceType != 0x01)
        {
            return [];
        }

        int end = Math.Min(pn.Length, 12 + dcpDataLen);
        int offset = 12;

        string? stationName = null;
        string? vendorValue = null;
        string? ipText = null;

        while (offset + 4 <= end)
        {
            byte option = pn[offset];
            byte suboption = pn[offset + 1];
            ushort blockLen = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(offset + 2, 2));
            offset += 4;

            if (offset + blockLen > end)
            {
                break;
            }

            var block = pn.Slice(offset, blockLen);
            // Option 0x01 (IP), Suboption 0x02 (IP Parameter): BlockInfo(2) + IP(4) + Mask(4) + GW(4)
            if (option == 0x01 && suboption == 0x02 && blockLen >= 6)
            {
                var ip = new IPAddress(block.Slice(2, 4));
                if (!ip.Equals(IPAddress.Any))
                {
                    ipText = ip.ToString();
                }
            }
            // Option 0x02 (Device Properties), Suboption 0x01 (Manufacturer Specific / DeviceVendorValue)
            else if (option == 0x02 && suboption == 0x01 && blockLen > 2)
            {
                vendorValue = Encoding.ASCII.GetString(block.Slice(2)).Trim('\0', ' ');
            }
            // Option 0x02 (Device Properties), Suboption 0x02 (NameOfStation)
            else if (option == 0x02 && suboption == 0x02 && blockLen > 2)
            {
                stationName = Encoding.ASCII.GetString(block.Slice(2)).Trim('\0', ' ');
            }

            // DCP blocks are 16-bit padded
            offset += blockLen + (blockLen % 2);
        }

        if (stationName is null && vendorValue is null && ipText is null)
        {
            return [];
        }

        string vendor = MacVendorLookup.Lookup(srcMac);
        string deviceInfo = vendorValue ?? "PROFINET 设备";
        return
        [
            new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.ProfinetDcp,
                ipText,
                srcMac,
                stationName,
                vendor,
                $"PROFINET 工业设备 ({deviceInfo})",
                deviceInfo,
                "PROFINET",
                null,
                null,
                $"PROFINET DCP: 站名={stationName ?? "-"}, 型号={deviceInfo}, IP={ipText ?? "-"}")
        ];
    }

    private static IReadOnlyList<HostPacketObservation> ParseIpv4(ReadOnlySpan<byte> ipPacket, string srcMac)
    {
        if (ipPacket.Length < 20)
        {
            return [];
        }

        int version = ipPacket[0] >> 4;
        int ihl = (ipPacket[0] & 0x0F) * 4;
        if (version != 4 || ihl < 20 || ihl > ipPacket.Length)
        {
            return [];
        }

        byte ttl = ipPacket[8];
        byte protocol = ipPacket[9];
        var srcIp = new IPAddress(ipPacket.Slice(12, 4));
        string srcIpText = srcIp.ToString();
        var transport = ipPacket.Slice(ihl);

        // UDP = 17
        if (protocol == 17 && transport.Length >= 8)
        {
            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(0, 2));
            ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(2, 2));
            ushort udpLen = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(4, 2));
            int payloadLen = Math.Min(Math.Max(0, udpLen - 8), transport.Length - 8);
            var udpPayload = transport.Slice(8, payloadLen);

            if (srcPort is 67 or 68 || dstPort is 67 or 68)
            {
                return ParseDhcp(udpPayload, srcMac, ttl);
            }

            if (srcPort == 5353 || dstPort == 5353)
            {
                // RFC 6762 mandates TTL=255 for mDNS multicast; do not use mDNS TTL for OS inference
                var results = MdnsPacketParser.ParseDnsPacket(udpPayload, srcIpText, PacketSourceProtocol.Mdns);
                return AttachMac(results, srcMac);
            }

            if (srcPort == 5355 || dstPort == 5355)
            {
                var results = MdnsPacketParser.ParseDnsPacket(udpPayload, srcIpText, PacketSourceProtocol.Llmnr);
                return AttachMac(results, srcMac);
            }

            if (srcPort == 1900 || dstPort == 1900)
            {
                if (SsdpPacketParser.TryParseSsdpMessage(udpPayload, srcIpText, out var obs) && obs is not null)
                {
                    return [obs with { MacAddress = srcMac, VendorHint = obs.VendorHint ?? MacVendorLookup.Lookup(srcMac) }];
                }
            }

            if (srcPort == 3702 || dstPort == 3702)
            {
                if (WsDiscoveryParser.TryParseMessage(udpPayload, srcIpText, out var obs) && obs is not null)
                {
                    return [obs with { MacAddress = srcMac, VendorHint = obs.VendorHint ?? MacVendorLookup.Lookup(srcMac) }];
                }
            }

            if (srcPort == 137)
            {
                if (NetBiosPacketCodec.TryParseNodeStatusResponse(udpPayload, srcIpText, out var obs, out _) && obs is not null)
                {
                    return [obs with { MacAddress = obs.MacAddress ?? srcMac, Ttl = ttl }];
                }
            }

            if (srcPort == 161)
            {
                if (SnmpPacketCodec.TryParseSysInfoResponse(udpPayload, srcIpText, out var obs) && obs is not null)
                {
                    return [obs with { MacAddress = srcMac, VendorHint = MacVendorLookup.Lookup(srcMac), Ttl = ttl }];
                }
            }

            return [];
        }

        // TCP = 6 (Passive SYN / SYN-ACK OS TTL + Window Size fingerprint)
        if (protocol == 6 && transport.Length >= 20 && !srcIp.Equals(IPAddress.Any))
        {
            byte tcpFlags = transport[13];
            bool isSyn = (tcpFlags & 0x02) != 0;
            if (!isSyn)
            {
                return [];
            }

            ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(0, 2));
            ushort windowSize = BinaryPrimitives.ReadUInt16BigEndian(transport.Slice(14, 2));
            bool isSynAck = (tcpFlags & 0x10) != 0;
            string? svc = isSynAck ? TcpPortProbeService.GetServiceName(srcPort) : null;
            string? svcTag = !string.IsNullOrEmpty(svc) ? $"{svc}:{srcPort}" : null;
            string? osHint = OsFingerprintAnalyzer.InferFromTcpSyn(ttl, windowSize);

            return
            [
                new HostPacketObservation(
                    DateTime.Now,
                    PacketSourceProtocol.TcpBanner,
                    srcIpText,
                    srcMac,
                    null,
                    MacVendorLookup.Lookup(srcMac),
                    osHint,
                    null,
                    svcTag,
                    ttl,
                    null,
                    $"TCP {(isSynAck ? "SYN-ACK" : "SYN")}: {srcIpText}:{srcPort} TTL={ttl} Win={windowSize}")
            ];
        }

        return [];
    }

    private static IReadOnlyList<HostPacketObservation> ParseDhcp(ReadOnlySpan<byte> dhcp, string srcMac, byte ttl)
    {
        // BOOTP header is 236 bytes + 4-byte magic cookie (99.130.83.99)
        if (dhcp.Length < 240)
        {
            return [];
        }

        if (dhcp[236] != 99 || dhcp[237] != 130 || dhcp[238] != 83 || dhcp[239] != 99)
        {
            return [];
        }

        byte hlen = dhcp[2];
        string clientMac = hlen == 6 ? MacVendorLookup.FormatMacBytes(dhcp.Slice(28, 6)) : srcMac;
        var ciaddr = new IPAddress(dhcp.Slice(12, 4));
        var yiaddr = new IPAddress(dhcp.Slice(16, 4));

        string? hostName = null;
        string? vendorClass = null;
        string? requestedIp = null;

        int offset = 240;
        while (offset < dhcp.Length)
        {
            byte opt = dhcp[offset++];
            if (opt == 0) // Pad
                continue;
            if (opt == 255) // End
                break;
            if (offset >= dhcp.Length)
                break;

            byte len = dhcp[offset++];
            if (offset + len > dhcp.Length)
                break;

            var val = dhcp.Slice(offset, len);
            switch (opt)
            {
                case 12: // Hostname
                    hostName = Encoding.UTF8.GetString(val).Trim('\0', ' ');
                    break;
                case 50 when len == 4: // Requested IP
                    requestedIp = new IPAddress(val).ToString();
                    break;
                case 60: // Vendor Class Identifier
                    vendorClass = Encoding.ASCII.GetString(val).Trim('\0', ' ');
                    break;
            }

            offset += len;
        }

        string? ipText = requestedIp
            ?? (!ciaddr.Equals(IPAddress.Any) ? ciaddr.ToString() : null)
            ?? (!yiaddr.Equals(IPAddress.Any) ? yiaddr.ToString() : null);

        if (hostName is null && vendorClass is null && ipText is null)
        {
            return [];
        }

        string? osHint = OsFingerprintAnalyzer.InferFromDhcpVendorClass(vendorClass);
        string vendor = MacVendorLookup.Lookup(clientMac);
        string summary = $"DHCP: 主机={hostName ?? "-"}, IP={ipText ?? "-"}, Vendor={vendorClass ?? "-"}";

        return
        [
            new HostPacketObservation(
                DateTime.Now,
                PacketSourceProtocol.Dhcp,
                ipText,
                clientMac,
                hostName,
                vendor,
                osHint,
                vendorClass,
                "DHCP",
                ttl,
                null,
                summary)
        ];
    }

    private static IReadOnlyList<HostPacketObservation> AttachMac(
        IReadOnlyList<HostPacketObservation> list,
        string srcMac)
    {
        if (list.Count == 0)
        {
            return list;
        }

        return list.Select(item => item with
        {
            MacAddress = item.MacAddress ?? srcMac,
            VendorHint = item.VendorHint ?? MacVendorLookup.Lookup(srcMac)
        }).ToList();
    }

    private static string? DecodeLldpPortId(ReadOnlySpan<byte> val)
    {
        if (val.Length < 2)
        {
            return null;
        }

        byte subtype = val[0];
        var data = val.Slice(1);

        // Subtype 3: MAC address (6 raw bytes)
        if (subtype == 3 && data.Length == 6)
        {
            return MacVendorLookup.FormatMacBytes(data);
        }

        // Subtype 4: Network address (1 byte family + address bytes)
        if (subtype == 4 && data.Length >= 5 && data[0] == 1)
        {
            return new IPAddress(data.Slice(1, 4)).ToString();
        }

        // Text subtypes (1=Interface alias, 2=Port component, 5=Interface name, 7=Locally assigned)
        if (IsPrintableAsciiOrUtf8(data))
        {
            return DecodeSafeText(data);
        }

        // Fallback to readable hex for binary circuit IDs or non-ASCII vendor payloads
        return Convert.ToHexString(data);
    }

    private static bool IsPrintableAsciiOrUtf8(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return false;
        }

        try
        {
            string s = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(data).Trim('\0', ' ');
            if (string.IsNullOrEmpty(s))
            {
                return false;
            }

            foreach (char c in s)
            {
                if (char.IsControl(c) && c is not '\t' and not '\r' and not '\n')
                {
                    return false;
                }
            }

            return true;
        }
        catch (DecoderFallbackException)
        {
            return false;
        }
    }

    private static string? DecodeSafeText(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return null;
        }

        string raw = Encoding.UTF8.GetString(data).Replace('\uFFFD', '?').Trim('\0', ' ', '\r', '\n');
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (!char.IsControl(c))
            {
                sb.Append(c);
            }
            else if (c is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
            }
        }

        string cleaned = sb.ToString().Trim();
        return string.IsNullOrEmpty(cleaned) ? null : cleaned;
    }
}
