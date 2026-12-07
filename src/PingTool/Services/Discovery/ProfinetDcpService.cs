using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using PingTool.Models;
using PingTool.Services.Packets;

namespace PingTool.Services.Discovery;

public sealed class ProfinetDcpService
{
    private const string ProfinetBpfFilter = "ether proto 0x8892 or (vlan and ether proto 0x8892)";

    private readonly NpcapNativeCapture _npcapCapture;
    private static int _xidCounter = 0x1000;

    public ProfinetDcpService(NpcapNativeCapture? npcapCapture = null)
    {
        _npcapCapture = npcapCapture ?? new NpcapNativeCapture();
    }

    /// <summary>
    /// Enumerates all active Layer-2 adapters (including Ethernet, Wi-Fi, and TAP-Windows virtual adapters),
    /// even if an adapter does not currently have an IPv4 address assigned.
    /// </summary>
    public static IReadOnlyList<NetworkAdapterOption> GetProfinetAdapters()
    {
        var result = new List<NetworkAdapterOption>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                byte[] macBytes = nic.GetPhysicalAddress().GetAddressBytes();
                if (macBytes.Length != 6)
                {
                    continue;
                }

                string macStr = MacVendorLookup.FormatMacBytes(macBytes);
                var props = nic.GetIPProperties();
                var v4Uni = props.UnicastAddresses
                    .FirstOrDefault(u => u.Address.AddressFamily == AddressFamily.InterNetwork);

                IPAddress localIp = v4Uni?.Address ?? IPAddress.Any;
                IPAddress mask = v4Uni?.IPv4Mask ?? IPAddress.Any;
                int prefix = v4Uni?.IPv4Mask is not null ? CountMaskBits(v4Uni.IPv4Mask) : 0;

                result.Add(new NetworkAdapterOption
                {
                    InterfaceId = nic.Id,
                    Name = $"{nic.Name} — {nic.Description}",
                    Description = nic.Description,
                    LocalIp = localIp,
                    SubnetMask = mask,
                    PrefixLength = prefix,
                    DefaultCidr = v4Uni is not null ? $"{localIp}/{prefix}" : "二层直连",
                    MacAddress = macStr,
                    PhysicalAddressBytes = macBytes
                });
            }
        }
        catch
        {
            // Ignore enumeration errors
        }

        return result;
    }

    public async Task<(bool Ok, string? ErrorMessage)> ScanAccessibleDevicesAsync(
        NetworkAdapterOption adapter,
        Action<ProfinetDevice> onDeviceDiscovered,
        int listenWindowMs = 2600,
        CancellationToken cancellationToken = default)
    {
        if (adapter.PhysicalAddressBytes.Length != 6)
        {
            return (false, "所选网卡缺少有效的 6 字节物理 MAC 地址，无法发送二层 PROFINET 帧。");
        }

        uint xid1 = NextXid();
        uint xid2 = NextXid();
        byte[] frame1 = ProfinetDcpCodec.BuildIdentifyAllFrame(adapter.PhysicalAddressBytes, xid1);
        byte[] frame2 = ProfinetDcpCodec.BuildIdentifyAllFrame(adapter.PhysicalAddressBytes, xid2);

        return await _npcapCapture.ExecuteRawExchangeAsync(
            adapter,
            ProfinetBpfFilter,
            [frame1, frame2],
            listenWindowMs,
            rawFrame =>
            {
                if (ProfinetDcpCodec.TryParseIdentifyResponseFrame(rawFrame, out var dev) && dev is not null)
                {
                    onDeviceDiscovered(dev);
                }
                return true;
            },
            cancellationToken).ConfigureAwait(false);
    }

    public async Task<ProfinetSetResponseResult> FlashLedAsync(
        NetworkAdapterOption adapter,
        ProfinetDevice device,
        CancellationToken cancellationToken = default)
    {
        uint xid = NextXid();
        byte[] frame = ProfinetDcpCodec.BuildFlashLedFrame(adapter.PhysicalAddressBytes, device.MacBytes, xid);
        return await SendSetAndWaitResponseAsync(adapter, device.MacBytes, xid, frame, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ProfinetSetResponseResult> SetIpAddressAsync(
        NetworkAdapterOption adapter,
        ProfinetDevice device,
        IPAddress ip,
        IPAddress subnetMask,
        IPAddress gateway,
        bool permanent,
        CancellationToken cancellationToken = default)
    {
        uint xid = NextXid();
        byte[] frame = ProfinetDcpCodec.BuildSetIpFrame(
            adapter.PhysicalAddressBytes,
            device.MacBytes,
            xid,
            ip,
            subnetMask,
            gateway,
            permanent);

        return await SendSetAndWaitResponseAsync(adapter, device.MacBytes, xid, frame, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ProfinetSetResponseResult> SetStationNameAsync(
        NetworkAdapterOption adapter,
        ProfinetDevice device,
        string newStationName,
        bool permanent,
        CancellationToken cancellationToken = default)
    {
        uint xid = NextXid();
        byte[] frame = ProfinetDcpCodec.BuildSetStationNameFrame(
            adapter.PhysicalAddressBytes,
            device.MacBytes,
            xid,
            newStationName,
            permanent);

        return await SendSetAndWaitResponseAsync(adapter, device.MacBytes, xid, frame, cancellationToken).ConfigureAwait(false);
    }

    private async Task<ProfinetSetResponseResult> SendSetAndWaitResponseAsync(
        NetworkAdapterOption adapter,
        byte[] targetMac,
        uint xid,
        byte[] frame,
        CancellationToken cancellationToken)
    {
        if (adapter.PhysicalAddressBytes.Length != 6 || targetMac.Length != 6)
        {
            return new ProfinetSetResponseResult(false, 0xFF, "源或目标 MAC 地址无效");
        }

        ProfinetSetResponseResult? response = null;
        var (ok, err) = await _npcapCapture.ExecuteRawExchangeAsync(
            adapter,
            ProfinetBpfFilter,
            [frame],
            listenWindowMs: 2500,
            rawFrame =>
            {
                if (ProfinetDcpCodec.TryParseSetResponseFrame(rawFrame, xid, targetMac, out var parsed) && parsed is not null)
                {
                    response = parsed;
                    return false; // Stop listening immediately on matching response
                }
                return true;
            },
            cancellationToken).ConfigureAwait(false);

        if (!ok)
        {
            return new ProfinetSetResponseResult(false, 0xFF, err ?? "发送 PROFINET DCP 命令失败");
        }

        return response ?? new ProfinetSetResponseResult(false, 0xFE, "超时未收到设备确认应答（请检查二层链路或设备是否禁止远程修改）");
    }

    private static uint NextXid() => (uint)Interlocked.Increment(ref _xidCounter);

    private static int CountMaskBits(IPAddress mask)
    {
        byte[] b = mask.GetAddressBytes();
        uint m = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        int bits = 0;
        while ((m & 0x80000000u) != 0)
        {
            bits++;
            m <<= 1;
        }
        return bits;
    }
}
