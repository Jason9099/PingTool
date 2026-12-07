using System.Buffers.Binary;
using System.Net;
using System.Text;
using PingTool.Models;
using PingTool.Services.Discovery;
using PingTool.Services.Packets;
using Xunit;

namespace PingTool.Tests;

public sealed class HostDiscoveryPacketTests
{
    [Fact]
    public void MacVendorLookup_IdentifiesKnownVendorsAndLaaMacs()
    {
        Assert.Equal("Siemens", MacVendorLookup.Lookup("00:1B:1B:12:34:56"));
        Assert.Equal("Cisco", MacVendorLookup.Lookup("00-00-0c-aa-bb-cc"));
        Assert.Equal("VMware", MacVendorLookup.Lookup("005056112233"));
        Assert.Equal("本地管理 / 随机 MAC", MacVendorLookup.Lookup("02-11-22-33-44-55"));
        Assert.Equal("00-1B-1B-12-34-56", MacVendorLookup.NormalizeMac("00:1b:1b:12:34:56"));
    }

    [Fact]
    public void NetBiosPacketCodec_BuildsValidRequestAndParsesNodeStatusResponse()
    {
        byte[] req = NetBiosPacketCodec.BuildNodeStatusRequest(0x4242);
        Assert.Equal(50, req.Length);
        Assert.Equal(0x42, req[0]);
        Assert.Equal(0x21, req[47]); // NBSTAT

        // Construct a realistic NetBIOS Node Status Response
        var resp = new List<byte>
        {
            0x42, 0x42, // Transaction ID
            0x84, 0x00, // Flags: Response + Authoritative
            0x00, 0x00, // QDCOUNT
            0x00, 0x01, // ANCOUNT = 1
            0x00, 0x00, 0x00, 0x00,
            0x20 // Name length 32
        };
        resp.Add((byte)'C');
        resp.Add((byte)'K');
        for (int i = 0; i < 30; i++) resp.Add((byte)'A');
        resp.Add(0x00); // Name terminator

        // Type = 0x0021, Class = 0x0001, TTL = 0, RDLENGTH = 1 + 2*18 + 6 = 43
        resp.AddRange([0x00, 0x21, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2B]);
        resp.Add(0x02); // 2 names

        // Entry 1: "PLC-ENG-PC     " suffix=0x00, unique (flags=0x0400)
        resp.AddRange(Encoding.ASCII.GetBytes("PLC-ENG-PC     "));
        resp.Add(0x00);
        resp.AddRange([0x04, 0x00]);

        // Entry 2: "WORKGROUP      " suffix=0x00, group (flags=0x8400)
        resp.AddRange(Encoding.ASCII.GetBytes("WORKGROUP      "));
        resp.Add(0x00);
        resp.AddRange([0x84, 0x00]);

        // Unit ID (MAC: 00-1B-1B-AA-BB-CC)
        resp.AddRange([0x00, 0x1B, 0x1B, 0xAA, 0xBB, 0xCC]);

        bool ok = NetBiosPacketCodec.TryParseNodeStatusResponse(resp.ToArray(), "192.168.1.50", out var obs, out var wg);
        Assert.True(ok);
        Assert.NotNull(obs);
        Assert.Equal("PLC-ENG-PC", obs!.HostName);
        Assert.Equal("WORKGROUP", wg);
        Assert.Equal("00-1B-1B-AA-BB-CC", obs.MacAddress);
        Assert.Equal("Siemens", obs.VendorHint);
    }

    [Fact]
    public void MdnsPacketParser_ParsesCompressedDnsResponse()
    {
        var pkt = new List<byte>
        {
            0x00, 0x00, // ID
            0x84, 0x00, // Flags: Response
            0x00, 0x00, // QDCOUNT
            0x00, 0x02, // ANCOUNT = 2 (A + TXT)
            0x00, 0x00, 0x00, 0x00
        };

        // Offset 12: "nas-box.local"
        int nameOffset = pkt.Count;
        pkt.Add(7);
        pkt.AddRange(Encoding.ASCII.GetBytes("nas-box"));
        pkt.Add(5);
        pkt.AddRange(Encoding.ASCII.GetBytes("local"));
        pkt.Add(0);

        // RR 1: Type A (1), Class IN (1), TTL 120, RDLEN 4, IP 192.168.1.88
        pkt.AddRange([0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 168, 1, 88]);

        // RR 2: Compressed pointer to offset 12 (0xC0 0x0C), Type TXT (16)
        pkt.Add(0xC0);
        pkt.Add((byte)nameOffset);
        byte[] txtEntry = Encoding.ASCII.GetBytes("model=DS920+");
        pkt.AddRange([0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78]);
        pkt.Add(0x00);
        pkt.Add((byte)(txtEntry.Length + 1));
        pkt.Add((byte)txtEntry.Length);
        pkt.AddRange(txtEntry);

        var observations = MdnsPacketParser.ParseDnsPacket(pkt.ToArray(), "192.168.1.88");
        Assert.Single(observations);
        Assert.Equal("nas-box", observations[0].HostName);
        Assert.Equal("192.168.1.88", observations[0].IpAddress);
        Assert.Contains("model=DS920+", observations[0].DeviceInfo);
    }

    [Fact]
    public void SsdpAndWsDiscoveryParsers_ExtractDeviceAndOsHints()
    {
        byte[] ssdp = Encoding.UTF8.GetBytes(
            "HTTP/1.1 200 OK\r\n" +
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" +
            "SERVER: Linux/4.14 UPnP/1.0 RouterOS/7.1\r\n" +
            "LOCATION: http://192.168.1.1:49152/igd.xml\r\n\r\n");

        Assert.True(SsdpPacketParser.TryParseSsdpMessage(ssdp, "192.168.1.1", out var ssdpObs));
        Assert.NotNull(ssdpObs);
        Assert.Contains("Linux", ssdpObs!.OsHint);
        Assert.Equal("UPnP 路由器/网关", ssdpObs.ServiceTag);

        byte[] wsd = Encoding.UTF8.GetBytes(
            "<s:Envelope><s:Body><d:ProbeMatches><d:ProbeMatch>" +
            "<d:Types>dn:NetworkVideoTransmitter</d:Types>" +
            "<d:XAddrs>http://192.168.1.64/onvif/device_service</d:XAddrs>" +
            "</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>");

        Assert.True(WsDiscoveryParser.TryParseMessage(wsd, "192.168.1.64", out var wsdObs));
        Assert.NotNull(wsdObs);
        Assert.Equal("ONVIF", wsdObs!.ServiceTag);
        Assert.Contains("ONVIF", wsdObs.OsHint);
    }

    [Fact]
    public void EthernetFrameParser_ParsesArpWithVlanTag()
    {
        // 14B Eth + 4B VLAN(802.1Q) + 28B ARP
        byte[] frame = new byte[46];
        // Src MAC: 00-50-56-11-22-33
        new byte[] { 0x00, 0x50, 0x56, 0x11, 0x22, 0x33 }.CopyTo(frame, 6);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), EthernetFrameParser.EtherTypeVlan);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), 100); // VLAN ID 100
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(16, 2), EthernetFrameParser.EtherTypeArp);

        int a = 18;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(a, 2), 1); // Ethernet
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(a + 2, 2), 0x0800); // IPv4
        frame[a + 4] = 6;
        frame[a + 5] = 4;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(a + 6, 2), 2); // Reply
        new byte[] { 0x00, 0x50, 0x56, 0x11, 0x22, 0x33 }.CopyTo(frame, a + 8);
        new byte[] { 10, 0, 0, 25 }.CopyTo(frame, a + 14);
        new byte[] { 10, 0, 0, 1 }.CopyTo(frame, a + 24);

        var list = EthernetFrameParser.ParseFrame(frame);
        Assert.Single(list);
        Assert.Equal(PacketSourceProtocol.Arp, list[0].Protocol);
        Assert.Equal("10.0.0.25", list[0].IpAddress);
        Assert.Equal("00-50-56-11-22-33", list[0].MacAddress);
        Assert.Equal("VMware", list[0].VendorHint);
    }

    [Fact]
    public void EthernetFrameParser_ParsesLldpAndProfinetDcpAndDhcpFrames()
    {
        // 1. LLDP Frame
        var lldp = new List<byte>(new byte[14]);
        new byte[] { 0x00, 0x00, 0x0C, 0xAA, 0xBB, 0xCC }.CopyTo(lldp.ToArray(), 6);
        byte[] lldpHdr = new byte[14];
        new byte[] { 0x00, 0x00, 0x0C, 0xAA, 0xBB, 0xCC }.CopyTo(lldpHdr, 6);
        BinaryPrimitives.WriteUInt16BigEndian(lldpHdr.AsSpan(12, 2), EthernetFrameParser.EtherTypeLldp);
        var lldpFrame = new List<byte>(lldpHdr);

        // TLV Type 2 (Port ID, Subtype 3 = MAC address 28-70-4E-EB-D3-76)
        ushort tlv2 = (ushort)((2 << 9) | 7);
        lldpFrame.Add((byte)(tlv2 >> 8));
        lldpFrame.Add((byte)(tlv2 & 0xFF));
        lldpFrame.AddRange([0x03, 0x28, 0x70, 0x4E, 0xEB, 0xD3, 0x76]);

        // TLV Type 5 (SysName) = "SW-CORE-01"
        byte[] sysName = Encoding.ASCII.GetBytes("SW-CORE-01");
        ushort tlv5 = (ushort)((5 << 9) | sysName.Length);
        lldpFrame.Add((byte)(tlv5 >> 8));
        lldpFrame.Add((byte)(tlv5 & 0xFF));
        lldpFrame.AddRange(sysName);

        // TLV Type 8 (Mgmt IPv4 192.168.10.1)
        ushort tlv8 = (ushort)((8 << 9) | 7);
        lldpFrame.Add((byte)(tlv8 >> 8));
        lldpFrame.Add((byte)(tlv8 & 0xFF));
        lldpFrame.AddRange([5, 1, 192, 168, 10, 1, 0]);
        lldpFrame.AddRange([0x00, 0x00]); // End TLV

        var lldpObs = EthernetFrameParser.ParseFrame(lldpFrame.ToArray());
        Assert.Single(lldpObs);
        Assert.Equal(PacketSourceProtocol.Lldp, lldpObs[0].Protocol);
        Assert.Equal("SW-CORE-01", lldpObs[0].HostName);
        Assert.Equal("192.168.10.1", lldpObs[0].IpAddress);
        Assert.Equal("LLDP:28-70-4E-EB-D3-76", lldpObs[0].ServiceTag);

        // 2. PROFINET DCP Identify Response
        var pn = new List<byte>(new byte[14]);
        byte[] pnArr = new byte[14];
        new byte[] { 0x00, 0x1B, 0x1B, 0x01, 0x02, 0x03 }.CopyTo(pnArr, 6);
        BinaryPrimitives.WriteUInt16BigEndian(pnArr.AsSpan(12, 2), EthernetFrameParser.EtherTypeProfinet);
        var pnFrame = new List<byte>(pnArr);

        // Blocks: NameOfStation ("plc-line1") + IP (192.168.0.10)
        var blocks = new List<byte>();
        byte[] station = Encoding.ASCII.GetBytes("plc-line1");
        blocks.AddRange([0x02, 0x02, 0x00, (byte)(station.Length + 2), 0x00, 0x00]);
        blocks.AddRange(station);
        if ((station.Length + 2) % 2 != 0) blocks.Add(0x00);

        blocks.AddRange([0x01, 0x02, 0x00, 14, 0x00, 0x01, 192, 168, 0, 10, 255, 255, 255, 0, 192, 168, 0, 1]);

        pnFrame.AddRange([0xFE, 0xFF, 0x05, 0x01, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00]);
        pnFrame.Add((byte)(blocks.Count >> 8));
        pnFrame.Add((byte)(blocks.Count & 0xFF));
        pnFrame.AddRange(blocks);

        var pnObs = EthernetFrameParser.ParseFrame(pnFrame.ToArray());
        Assert.Single(pnObs);
        Assert.Equal(PacketSourceProtocol.ProfinetDcp, pnObs[0].Protocol);
        Assert.Equal("plc-line1", pnObs[0].HostName);
        Assert.Equal("192.168.0.10", pnObs[0].IpAddress);
        Assert.Equal("Siemens", pnObs[0].VendorHint);
    }

    [Fact]
    public void HostDiscoveryService_ParseTargetRange_ValidatesCidrRangeAndLimit()
    {
        var (cidrIps, cidrErr) = HostDiscoveryService.ParseTargetRange("192.168.1.0/24");
        Assert.Null(cidrErr);
        Assert.Equal(254, cidrIps.Count);
        Assert.Equal("192.168.1.1", cidrIps[0].ToString());
        Assert.Equal("192.168.1.254", cidrIps[^1].ToString());

        var (rangeIps, rangeErr) = HostDiscoveryService.ParseTargetRange("10.0.0.10-20");
        Assert.Null(rangeErr);
        Assert.Equal(11, rangeIps.Count);

        var (tooBigIps, tooBigErr) = HostDiscoveryService.ParseTargetRange("10.0.0.0/16");
        Assert.Empty(tooBigIps);
        Assert.NotNull(tooBigErr);
    }

    [Fact]
    public void DiscoveredHost_Merge_AggregatesMultiProtocolObservations()
    {
        var host = new DiscoveredHost("192.168.1.20", DateTime.Now);

        host.Merge(new HostPacketObservation(DateTime.Now, PacketSourceProtocol.Arp, "192.168.1.20", "00-1B-1B-11-22-33", null, "Siemens", null, null, null, null, null, "ARP"));
        host.Merge(new HostPacketObservation(DateTime.Now, PacketSourceProtocol.Icmp, "192.168.1.20", null, null, null, null, null, null, 64, 2, "ICMP"));
        host.Merge(new HostPacketObservation(DateTime.Now, PacketSourceProtocol.ProfinetDcp, "192.168.1.20", "00-1B-1B-11-22-33", "s7-1500-main", "Siemens", "PROFINET 工业设备 (S7-1500)", "S7-1500", "PROFINET", null, null, "DCP"));

        Assert.Equal("00-1B-1B-11-22-33", host.MacAddress);
        Assert.Equal("Siemens", host.Vendor);
        Assert.Equal("s7-1500-main", host.HostName);
        Assert.Equal(3, host.PacketCount);
        Assert.Contains("ARP", host.ProtocolTagsText);
        Assert.Contains("ICMP", host.ProtocolTagsText);
        Assert.Contains("PN-DCP", host.ProtocolTagsText);
        Assert.Contains("S7-1500", host.OsGuess);
    }

    [Fact]
    public void NpcapNativeCapture_ProbeAvailability_DoesNotThrow()
    {
        var availability = NpcapNativeCapture.ProbeAvailability();
        Assert.False(string.IsNullOrWhiteSpace(availability.ShortLabel));
        Assert.False(string.IsNullOrWhiteSpace(availability.DetailMessage));
    }

    [Fact]
    public void SnmpPacketCodec_BuildsRequestAndParsesSysInfoResponse()
    {
        byte[] req = SnmpPacketCodec.BuildSysInfoGetRequest(0x01020304);
        Assert.Equal(57, req.Length);
        Assert.Equal(0x30, req[0]);
        Assert.Equal(55, req[1]);

        // Construct valid BER SNMPv2c GetResponse with sysDescr.0 and sysName.0
        static byte[] BuildOctetVarBind(byte[] oid, string val)
        {
            byte[] valBytes = Encoding.ASCII.GetBytes(val);
            var inner = new List<byte> { 0x06, (byte)oid.Length };
            inner.AddRange(oid);
            inner.Add(0x04);
            inner.Add((byte)valBytes.Length);
            inner.AddRange(valBytes);
            var seq = new List<byte> { 0x30, (byte)inner.Count };
            seq.AddRange(inner);
            return [.. seq];
        }

        byte[] vb1 = BuildOctetVarBind([0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00], "Cisco IOS Software C2960X");
        byte[] vb2 = BuildOctetVarBind([0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00], "CORE-SW-01");

        var vbList = new List<byte> { 0x30, (byte)(vb1.Length + vb2.Length) };
        vbList.AddRange(vb1);
        vbList.AddRange(vb2);

        var pduInner = new List<byte> { 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 };
        pduInner.AddRange(vbList);
        var pdu = new List<byte> { 0xA2, (byte)pduInner.Count };
        pdu.AddRange(pduInner);

        var msgInner = new List<byte> { 0x02, 0x01, 0x01, 0x04, 0x06, (byte)'p', (byte)'u', (byte)'b', (byte)'l', (byte)'i', (byte)'c' };
        msgInner.AddRange(pdu);
        var msg = new List<byte> { 0x30, (byte)msgInner.Count };
        msg.AddRange(msgInner);

        Assert.True(SnmpPacketCodec.TryParseSysInfoResponse(msg.ToArray(), "10.0.0.1", out var obs));
        Assert.NotNull(obs);
        Assert.Equal("CORE-SW-01", obs!.HostName);
        Assert.Contains("Cisco", obs.OsHint);
        Assert.Contains("C2960X", obs.DeviceInfo);
    }

    [Fact]
    public void EthernetFrameParser_ParsesCdpAndTcpSynFingerprint()
    {
        // 1. CDP frame (802.3 LLC/SNAP PID 0x2000)
        var cdpPayload = new List<byte> { 0x02, 0xB4, 0x00, 0x00 }; // Ver=2, TTL=180, Checksum=0
        byte[] devId = Encoding.ASCII.GetBytes("Switch-A");
        cdpPayload.AddRange([0x00, 0x01, 0x00, (byte)(4 + devId.Length)]);
        cdpPayload.AddRange(devId);
        byte[] platform = Encoding.ASCII.GetBytes("WS-C3750X");
        cdpPayload.AddRange([0x00, 0x06, 0x00, (byte)(4 + platform.Length)]);
        cdpPayload.AddRange(platform);

        int llcPlusCdpLen = 8 + cdpPayload.Count;
        var frame = new List<byte>
        {
            0x01, 0x00, 0x0C, 0xCC, 0xCC, 0xCC, // CDP Multicast dst
            0x00, 0x00, 0x0C, 0x11, 0x22, 0x33, // Cisco src MAC
            (byte)(llcPlusCdpLen >> 8), (byte)(llcPlusCdpLen & 0xFF),
            0xAA, 0xAA, 0x03, 0x00, 0x00, 0x0C, 0x20, 0x00 // LLC/SNAP CDP
        };
        frame.AddRange(cdpPayload);

        var cdpObs = EthernetFrameParser.ParseFrame(frame.ToArray());
        Assert.Single(cdpObs);
        Assert.Equal(PacketSourceProtocol.Cdp, cdpObs[0].Protocol);
        Assert.Equal("Switch-A", cdpObs[0].HostName);
        Assert.Contains("WS-C3750X", cdpObs[0].DeviceInfo);

        // 2. TCP SYN Window+TTL fingerprint
        Assert.Contains("macOS", OsFingerprintAnalyzer.InferFromTcpSyn(64, 65535));
        Assert.Contains("Windows", OsFingerprintAnalyzer.InferFromTcpSyn(128, 64240));
        Assert.Contains("Linux", OsFingerprintAnalyzer.InferFromTcpSyn(64, 29200));
    }

    [Fact]
    public void ProfinetDcpCodec_EncodesAndDecodesIdentifyFlashSetIpAndSetName()
    {
        byte[] srcMac = [0xAA, 0xBB, 0xCC, 0x01, 0x02, 0x03];
        byte[] plcMac = [0x00, 0x1B, 0x1B, 0x10, 0x20, 0x30];

        // 1. Identify All request
        byte[] idReq = ProfinetDcpCodec.BuildIdentifyAllFrame(srcMac, 0x12345678);
        Assert.Equal(60, idReq.Length);
        Assert.Equal(0x88, idReq[12]);
        Assert.Equal(0x92, idReq[13]);
        Assert.Equal(0xFE, idReq[14]);
        Assert.Equal(0xFE, idReq[15]);

        // 2. Identify Response with NameOfStation, DeviceVendorValue, VendorID/DeviceID, Role=Controller, IP/Mask/GW
        var blocks = new List<byte>();
        void AddBlock(byte opt, byte sub, byte[] data)
        {
            blocks.Add(opt);
            blocks.Add(sub);
            blocks.Add((byte)(data.Length >> 8));
            blocks.Add((byte)(data.Length & 0xFF));
            blocks.AddRange(data);
            if (data.Length % 2 != 0) blocks.Add(0x00);
        }

        AddBlock(0x02, 0x01, [0x00, 0x00, .. Encoding.ASCII.GetBytes("S7-1500")]);
        AddBlock(0x02, 0x02, [0x00, 0x00, .. Encoding.ASCII.GetBytes("g2_plc_1")]);
        AddBlock(0x02, 0x03, [0x00, 0x00, 0x00, 0x2A, 0x01, 0x0E]); // Siemens 0x002A
        AddBlock(0x02, 0x04, [0x00, 0x00, 0x02, 0x00]); // IO-Controller
        AddBlock(0x01, 0x02, [0x00, 0x01, 192, 168, 255, 10, 255, 255, 255, 0, 192, 168, 255, 1]);

        var respFrame = new List<byte>();
        respFrame.AddRange(srcMac);
        respFrame.AddRange(plcMac);
        respFrame.AddRange([0x88, 0x92, 0xFE, 0xFF, 0x05, 0x01, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00]);
        respFrame.Add((byte)(blocks.Count >> 8));
        respFrame.Add((byte)(blocks.Count & 0xFF));
        respFrame.AddRange(blocks);

        Assert.True(ProfinetDcpCodec.TryParseIdentifyResponseFrame(respFrame.ToArray(), out var dev));
        Assert.NotNull(dev);
        Assert.Equal("g2_plc_1", dev!.StationName);
        Assert.Equal("S7-1500", dev.DeviceType);
        Assert.Equal("192.168.255.10", dev.IpAddress);
        Assert.Equal("255.255.255.0", dev.SubnetMask);
        Assert.Equal("192.168.255.1", dev.Gateway);
        Assert.Equal("Siemens AG", dev.VendorName);
        Assert.Contains("PLC", dev.DeviceRoleText);

        // 3. Flash LED, Set IP, Set StationName frames
        byte[] flashFrame = ProfinetDcpCodec.BuildFlashLedFrame(srcMac, plcMac, 0x2001);
        Assert.Equal(60, flashFrame.Length);
        Assert.Equal(0x05, flashFrame[26]); // Option Control
        Assert.Equal(0x03, flashFrame[27]); // Suboption Signal

        byte[] setIpFrame = ProfinetDcpCodec.BuildSetIpFrame(srcMac, plcMac, 0x2002, IPAddress.Parse("10.10.66.10"), IPAddress.Parse("255.255.255.0"), IPAddress.Parse("10.10.66.1"), permanent: true);
        Assert.Equal(0x01, setIpFrame[26]);
        Assert.Equal(0x02, setIpFrame[27]);
        Assert.Equal(0x01, setIpFrame[31]); // Permanent qualifier

        byte[] setNameFrame = ProfinetDcpCodec.BuildSetStationNameFrame(srcMac, plcMac, 0x2003, "pn-ioa01", permanent: false);
        Assert.Equal(0x02, setNameFrame[26]);
        Assert.Equal(0x02, setNameFrame[27]);
        Assert.Equal(0x00, setNameFrame[31]); // Temporary qualifier

        // 4. Set Response parser
        var setResp = new List<byte>();
        setResp.AddRange(srcMac);
        setResp.AddRange(plcMac);
        setResp.AddRange([0x88, 0x92, 0xFE, 0xFD, 0x04, 0x01, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00, 0x00, 0x08]);
        setResp.AddRange([0x05, 0x04, 0x00, 0x03, 0x01, 0x02, 0x00, 0x00]); // BlockError = 0x00 (OK)

        Assert.True(ProfinetDcpCodec.TryParseSetResponseFrame(setResp.ToArray(), 0x2002, plcMac, out var setResult));
        Assert.NotNull(setResult);
        Assert.True(setResult!.Success);
    }
}
