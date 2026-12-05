using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace PingTool.Services;

public static class ArpHelper
{
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int phyAddrLen);

    public static async Task<string> ResolveMacAddressAsync(IPAddress? targetIp, CancellationToken cancellationToken = default)
    {
        if (targetIp is null)
        {
            return "-";
        }

        if (targetIp.IsIPv4MappedToIPv6)
        {
            targetIp = targetIp.MapToIPv4();
        }

        if (IPAddress.IsLoopback(targetIp))
        {
            return "本机回环接口 (无物理 MAC)";
        }

        // Check if target IP belongs to one of this machine's own NICs
        var localNicMac = TryFindOwnInterfaceMac(targetIp);
        if (localNicMac is not null)
        {
            return $"{localNicMac} (本机网卡)";
        }

        if (targetIp.AddressFamily != AddressFamily.InterNetwork)
        {
            return "仅同网段 IPv4 支持 ARP 解析";
        }

        if (!IpClassifier.IsInLocalIpv4Subnet(targetIp))
        {
            return IpClassifier.IsPublicRoutable(targetIp)
                ? "公网跨路由主机 (非二层直连)"
                : "跨子网私网主机 (非本机同网段)";
        }

        var ipv4 = targetIp;
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TimeSpan.FromMilliseconds(1800));

        try
        {
            var arpTask = Task.Run(() => QuerySendArp(ipv4), timeoutCts.Token);
            var completed = await Task.WhenAny(arpTask, Task.Delay(Timeout.Infinite, timeoutCts.Token)).ConfigureAwait(false);
            if (completed == arpTask)
            {
                return await arpTask.ConfigureAwait(false);
            }

            return "ARP 查询超时 (主机可能不在线)";
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return "ARP 查询超时 (主机可能不在线)";
        }
    }

    private static string QuerySendArp(IPAddress ipv4)
    {
        byte[] ipBytes = ipv4.GetAddressBytes();
        uint destIp = BitConverter.ToUInt32(ipBytes, 0);
        byte[] macAddr = new byte[6];
        int macLen = macAddr.Length;

        int result = SendARP(destIp, 0, macAddr, ref macLen);
        if (result == 0 && macLen > 0)
        {
            return string.Join("-", macAddr.Take(macLen).Select(b => b.ToString("X2")));
        }

        return "未获取到 ARP 响应 (目标离线或隔离)";
    }

    private static string? TryFindOwnInterfaceMac(IPAddress targetIp)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                {
                    if (uni.Address.Equals(targetIp))
                    {
                        var bytes = nic.GetPhysicalAddress().GetAddressBytes();
                        if (bytes.Length > 0)
                        {
                            return string.Join("-", bytes.Select(b => b.ToString("X2")));
                        }
                    }
                }
            }
        }
        catch
        {
            // Ignore enumeration errors
        }

        return null;
    }
}
