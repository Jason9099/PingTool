using System.Buffers.Binary;
using System.Net;
using System.Text;
using PingTool.Models;

namespace PingTool.Services.Packets;

public sealed record ProfinetSetResponseResult(
    bool Success,
    byte BlockErrorCode,
    string Message);

/// <summary>
/// Full IEC 61158-6-10 PROFINET DCP frame encoder & decoder:
/// - Identify All Request / Identify Response (NameOfStation, DeviceType, VendorID/DeviceID, Role, IP/Mask/GW)
/// - Set Signal (Flash LED)
/// - Set IP Parameter (Temporary / Permanent)
/// - Set NameOfStation (Temporary / Permanent)
/// - Set Response parser
/// </summary>
public static class ProfinetDcpCodec
{
    public const ushort EtherTypeProfinet = 0x8892;
    public const ushort FrameIdIdentifyReq = 0xFEFE;
    public const ushort FrameIdIdentifyResp = 0xFEFF;
    public const ushort FrameIdGetSet = 0xFEFD;

    private static readonly byte[] DcpMulticastMac = [0x01, 0x0E, 0xCF, 0x00, 0x00, 0x00];

    private static readonly Dictionary<ushort, string> KnownProfinetVendors = new()
    {
        [0x002A] = "Siemens AG",
        [0x00B0] = "Phoenix Contact",
        [0x0101] = "Beckhoff Automation",
        [0x011F] = "WAGO",
        [0x010A] = "Festo",
        [0x0125] = "Murrelektronik",
        [0x0134] = "Pilz",
        [0x011B] = "SEW-EURODRIVE",
        [0x0107] = "Turck",
        [0x00E0] = "Balluff",
        [0x0109] = "IFM Electronic",
        [0x011D] = "SMC",
        [0x0110] = "ABB",
        [0x012E] = "Schneider Electric",
        [0x0143] = "Omron",
        [0x0131] = "Mitsubishi Electric",
        [0x0120] = "Sick AG",
        [0x0166] = "Keyence",
        [0x0118] = "Hirschmann",
        [0x0160] = "Moxa",
        [0x00E1] = "Rockwell Automation",
        [0x0184] = "Inovance (汇川)"
    };

    public static byte[] BuildIdentifyAllFrame(ReadOnlySpan<byte> sourceMac, uint xid)
    {
        byte[] frame = new byte[60];
        DcpMulticastMac.CopyTo(frame, 0);
        if (sourceMac.Length >= 6)
        {
            sourceMac.Slice(0, 6).CopyTo(frame.AsSpan(6, 6));
        }

        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), EtherTypeProfinet);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), FrameIdIdentifyReq);
        frame[16] = 0x05; // ServiceID = Identify
        frame[17] = 0x00; // ServiceType = Request
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(18, 4), xid);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(22, 2), 0x0020); // ResponseDelay (~320ms spread)
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24, 2), 0x0004); // DCPDataLength
        frame[26] = 0xFF; // All Selector
        frame[27] = 0xFF;
        frame[28] = 0x00;
        frame[29] = 0x00;
        return frame;
    }

    public static byte[] BuildFlashLedFrame(ReadOnlySpan<byte> sourceMac, ReadOnlySpan<byte> targetMac, uint xid)
    {
        // Control Option 0x05, Suboption 0x03 (Signal), BlockLen = 4, Qualifier = 0x0000, SignalValue = 0x0100 (Flash once)
        byte[] block = [0x05, 0x03, 0x00, 0x04, 0x00, 0x00, 0x01, 0x00];
        return BuildSetFrame(sourceMac, targetMac, xid, block);
    }

    public static byte[] BuildSetIpFrame(
        ReadOnlySpan<byte> sourceMac,
        ReadOnlySpan<byte> targetMac,
        uint xid,
        IPAddress ip,
        IPAddress subnetMask,
        IPAddress gateway,
        bool permanent)
    {
        byte[] block = new byte[18];
        block[0] = 0x01; // Option: IP
        block[1] = 0x02; // Suboption: IP Parameter
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(2, 2), 14); // BlockLength = 2 (Qualifier) + 12 (IP/Mask/GW)
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(4, 2), permanent ? (ushort)0x0001 : (ushort)0x0000);
        ip.GetAddressBytes().CopyTo(block, 6);
        subnetMask.GetAddressBytes().CopyTo(block, 10);
        gateway.GetAddressBytes().CopyTo(block, 14);
        return BuildSetFrame(sourceMac, targetMac, xid, block);
    }

    public static byte[] BuildSetStationNameFrame(
        ReadOnlySpan<byte> sourceMac,
        ReadOnlySpan<byte> targetMac,
        uint xid,
        string stationName,
        bool permanent)
    {
        byte[] nameBytes = Encoding.ASCII.GetBytes(stationName.Trim());
        int blockLen = 2 + nameBytes.Length;
        int paddedTotal = 4 + blockLen + (blockLen % 2);

        byte[] block = new byte[paddedTotal];
        block[0] = 0x02; // Option: Device Properties
        block[1] = 0x02; // Suboption: NameOfStation
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(2, 2), (ushort)blockLen);
        BinaryPrimitives.WriteUInt16BigEndian(block.AsSpan(4, 2), permanent ? (ushort)0x0001 : (ushort)0x0000);
        nameBytes.CopyTo(block, 6);

        return BuildSetFrame(sourceMac, targetMac, xid, block);
    }

    public static bool TryParseIdentifyResponseFrame(
        ReadOnlySpan<byte> frame,
        out ProfinetDevice? device)
    {
        device = null;
        if (!TryExtractProfinetPayload(frame, out byte[] srcMacBytes, out var pn))
        {
            return false;
        }

        if (pn.Length < 12)
        {
            return false;
        }

        ushort frameId = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(0, 2));
        byte serviceId = pn[2];
        byte serviceType = pn[3];
        ushort dcpDataLen = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(10, 2));

        if (frameId != FrameIdIdentifyResp || serviceId != 0x05 || serviceType != 0x01)
        {
            return false;
        }

        string macText = MacVendorLookup.FormatMacBytes(srcMacBytes);
        var dev = new ProfinetDevice(macText, srcMacBytes)
        {
            VendorName = MacVendorLookup.Lookup(macText),
            LastSeen = DateTime.Now
        };

        int end = Math.Min(pn.Length, 12 + dcpDataLen);
        int offset = 12;
        byte roleFlags = 0;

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

            if (option == 0x01 && suboption == 0x02 && blockLen >= 14) // IP Parameter
            {
                ushort blockInfo = BinaryPrimitives.ReadUInt16BigEndian(block.Slice(0, 2));
                dev.IpAddress = new IPAddress(block.Slice(2, 4)).ToString();
                dev.SubnetMask = new IPAddress(block.Slice(6, 4)).ToString();
                dev.Gateway = new IPAddress(block.Slice(10, 4)).ToString();
                dev.IpStatusText = (blockInfo & 0x0003) switch
                {
                    0x0000 => "未分配 IP",
                    0x0001 => "静态 IP",
                    0x0002 => "DHCP",
                    _ => $"状态 0x{blockInfo:X4}"
                };
            }
            else if (option == 0x02 && suboption == 0x01 && blockLen > 2) // DeviceVendorValue (Device Type)
            {
                string val = CleanAscii(block.Slice(2));
                if (!string.IsNullOrEmpty(val))
                {
                    dev.DeviceType = val;
                }
            }
            else if (option == 0x02 && suboption == 0x02 && blockLen > 2) // NameOfStation
            {
                string name = CleanAscii(block.Slice(2));
                if (!string.IsNullOrEmpty(name))
                {
                    dev.StationName = name;
                }
            }
            else if (option == 0x02 && suboption == 0x03 && blockLen >= 6) // Device ID (VendorID + DeviceID)
            {
                dev.VendorId = BinaryPrimitives.ReadUInt16BigEndian(block.Slice(2, 2));
                dev.DeviceId = BinaryPrimitives.ReadUInt16BigEndian(block.Slice(4, 2));
                if (KnownProfinetVendors.TryGetValue(dev.VendorId, out var knownVendor))
                {
                    dev.VendorName = knownVendor;
                }
            }
            else if (option == 0x02 && suboption == 0x04 && blockLen >= 4) // Device Role
            {
                roleFlags = block[2];
            }

            offset += blockLen + (blockLen % 2);
        }

        ApplyRoleClassification(dev, roleFlags);
        device = dev;
        return true;
    }

    public static bool TryParseSetResponseFrame(
        ReadOnlySpan<byte> frame,
        uint expectedXid,
        ReadOnlySpan<byte> expectedTargetMac,
        out ProfinetSetResponseResult? result)
    {
        result = null;
        if (!TryExtractProfinetPayload(frame, out byte[] srcMacBytes, out var pn))
        {
            return false;
        }

        if (expectedTargetMac.Length == 6 && !srcMacBytes.AsSpan().SequenceEqual(expectedTargetMac))
        {
            return false;
        }

        if (pn.Length < 12)
        {
            return false;
        }

        ushort frameId = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(0, 2));
        byte serviceId = pn[2];
        byte serviceType = pn[3];
        uint xid = BinaryPrimitives.ReadUInt32BigEndian(pn.Slice(4, 4));
        ushort dcpDataLen = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(10, 2));

        if (frameId != FrameIdGetSet || serviceId != 0x04 || serviceType != 0x01 || xid != expectedXid)
        {
            return false;
        }

        int end = Math.Min(pn.Length, 12 + dcpDataLen);
        int offset = 12;
        while (offset + 4 <= end)
        {
            byte option = pn[offset];
            byte suboption = pn[offset + 1];
            ushort blockLen = BinaryPrimitives.ReadUInt16BigEndian(pn.Slice(offset + 2, 2));
            offset += 4;
            if (offset + blockLen > end) break;

            // Control Response block: Option=0x05, Suboption=0x04, Data = [OrigOpt, OrigSubopt, BlockError]
            if (option == 0x05 && suboption == 0x04 && blockLen >= 3)
            {
                byte errCode = pn[offset + 2];
                result = new ProfinetSetResponseResult(
                    errCode == 0x00,
                    errCode,
                    TranslateBlockError(errCode));
                return true;
            }

            offset += blockLen + (blockLen % 2);
        }

        result = new ProfinetSetResponseResult(true, 0, "设备已应答");
        return true;
    }

    public static string TranslateBlockError(byte code) => code switch
    {
        0x00 => "成功（设备已确认执行）",
        0x01 => "设备不支持该选项 (Option unsupported)",
        0x02 => "设备不支持该子选项或数据无效",
        0x03 => "参数未能生效 (Suboption not set)",
        0x04 => "设备资源不足 (Resource error)",
        0x05 => "当前状态不允许修改 (SET not possible)",
        0x06 => "设备正处于运行通信中，禁止修改 (In operation)",
        _ => $"设备返回错误码 0x{code:X2}"
    };

    private static byte[] BuildSetFrame(
        ReadOnlySpan<byte> sourceMac,
        ReadOnlySpan<byte> targetMac,
        uint xid,
        ReadOnlySpan<byte> dcpBlock)
    {
        int totalLen = Math.Max(60, 26 + dcpBlock.Length);
        byte[] frame = new byte[totalLen];

        if (targetMac.Length >= 6) targetMac.Slice(0, 6).CopyTo(frame.AsSpan(0, 6));
        if (sourceMac.Length >= 6) sourceMac.Slice(0, 6).CopyTo(frame.AsSpan(6, 6));

        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12, 2), EtherTypeProfinet);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(14, 2), FrameIdGetSet);
        frame[16] = 0x04; // ServiceID = Set
        frame[17] = 0x00; // ServiceType = Request
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(18, 4), xid);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(22, 2), 0x0000); // Reserved
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24, 2), (ushort)dcpBlock.Length);
        dcpBlock.CopyTo(frame.AsSpan(26));
        return frame;
    }

    private static bool TryExtractProfinetPayload(
        ReadOnlySpan<byte> frame,
        out byte[] srcMacBytes,
        out ReadOnlySpan<byte> payload)
    {
        srcMacBytes = [];
        payload = default;

        if (frame.Length < 14)
        {
            return false;
        }

        srcMacBytes = frame.Slice(6, 6).ToArray();
        int offset = 12;
        ushort etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset, 2));
        offset += 2;

        while (etherType == 0x8100 && offset + 4 <= frame.Length)
        {
            offset += 2;
            etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(offset, 2));
            offset += 2;
        }

        if (etherType != EtherTypeProfinet)
        {
            return false;
        }

        payload = frame.Slice(offset);
        return true;
    }

    private static void ApplyRoleClassification(ProfinetDevice dev, byte roleFlags)
    {
        string typeAndName = $"{dev.DeviceType} {dev.StationName}";
        if (typeAndName.Contains("HMI", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("Panel", StringComparison.OrdinalIgnoreCase))
        {
            dev.RoleIcon = "🖥";
            dev.DeviceRoleText = "HMI 触摸屏";
            return;
        }

        if (typeAndName.Contains("SCALANCE", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("Switch", StringComparison.OrdinalIgnoreCase))
        {
            dev.RoleIcon = "🔀";
            dev.DeviceRoleText = "工业交换机";
            return;
        }

        if ((roleFlags & 0x02) != 0 ||
            typeAndName.Contains("S7-1500", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("S7-1200", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("S7-300", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("S7-400", StringComparison.OrdinalIgnoreCase) ||
            typeAndName.Contains("PLC", StringComparison.OrdinalIgnoreCase))
        {
            dev.RoleIcon = "🎛";
            dev.DeviceRoleText = (roleFlags & 0x01) != 0 ? "PLC (控制器/I-Device)" : "PLC 控制器";
            return;
        }

        if ((roleFlags & 0x01) != 0)
        {
            dev.RoleIcon = "🔌";
            dev.DeviceRoleText = "IO 从站 (IO-Device)";
            return;
        }

        if ((roleFlags & 0x08) != 0)
        {
            dev.RoleIcon = "💻";
            dev.DeviceRoleText = "IO 监控站";
            return;
        }

        dev.RoleIcon = "🏭";
        dev.DeviceRoleText = "PROFINET 设备";
    }

    private static string CleanAscii(ReadOnlySpan<byte> data)
    {
        string raw = Encoding.ASCII.GetString(data).Trim('\0', ' ');
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (c >= 0x20 && c <= 0x7E) sb.Append(c);
        }
        return sb.ToString().Trim();
    }
}
