using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using PingTool.Models;
using PingTool.Services.Packets;

namespace PingTool.Services.Discovery;

public sealed record NpcapAvailability(bool IsAvailable, string ShortLabel, string DetailMessage);

public sealed class NpcapNativeCapture
{
    private const string DefaultBpfFilter =
        "arp or ether proto 0x88cc or ether proto 0x8892 or ether dst 01:00:0c:cc:cc:cc or " +
        "udp port 67 or udp port 68 or udp port 137 or udp port 161 or udp port 1900 or udp port 3702 or udp port 5353 or udp port 5355 or " +
        "(tcp[tcpflags] & tcp-syn != 0)";

    [StructLayout(LayoutKind.Sequential)]
    private struct PcapPacketHeader
    {
        // On Windows (WinPcap/Npcap), timeval.tv_sec and tv_usec are C 'long' (32-bit int even on x64)
        public int TvSec;
        public int TvUsec;
        public uint CapLen;
        public uint Len;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BpfProgram
    {
        public uint BfLen;
        public IntPtr BfInsns;
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private delegate IntPtr PcapOpenLiveDelegate(string device, int snaplen, int promisc, int toMs, StringBuilder errbuf);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PcapNextExDelegate(IntPtr handle, out IntPtr pktHeader, out IntPtr pktData);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
    private delegate int PcapCompileDelegate(IntPtr handle, ref BpfProgram fp, string str, int optimize, uint netmask);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PcapSetFilterDelegate(IntPtr handle, ref BpfProgram fp);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void PcapFreeCodeDelegate(ref BpfProgram fp);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int PcapSendPacketDelegate(IntPtr handle, byte[] buf, int size);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate void PcapCloseDelegate(IntPtr handle);

    private static readonly object LoadLock = new();
    private static bool _initialized;
    private static IntPtr _wpcapHandle = IntPtr.Zero;
    private static string _loadFailureReason = string.Empty;

    private static PcapOpenLiveDelegate? _openLive;
    private static PcapNextExDelegate? _nextEx;
    private static PcapCompileDelegate? _compile;
    private static PcapSetFilterDelegate? _setFilter;
    private static PcapFreeCodeDelegate? _freeCode;
    private static PcapSendPacketDelegate? _sendPacket;
    private static PcapCloseDelegate? _close;

    public static NpcapAvailability ProbeAvailability()
    {
        EnsureLoaded();
        if (_wpcapHandle == IntPtr.Zero || _openLive is null || _nextEx is null || _close is null)
        {
            return new NpcapAvailability(
                false,
                "标准探测",
                string.IsNullOrEmpty(_loadFailureReason)
                    ? "未检测到 Npcap 驱动（wpcap.dll），当前使用纯 .NET 标准探测模式（ARP / ICMP / NetBIOS / mDNS / SSDP / LLMNR / WS-Discovery / Banner）。安装 Npcap 后可解锁二层原始帧增强探测。"
                    : $"Npcap 不可用（{_loadFailureReason}），当前使用纯 .NET 标准探测模式。");
        }

        return new NpcapAvailability(
            true,
            "增强探测 (Npcap)",
            "已检测到 Npcap 驱动：支持二层原始帧监听（ARP 广播、DHCP 主机名/厂商类、LLDP 交换机邻居、PROFINET DCP 工业设备、TCP SYN TTL 指纹）及所有标准协议。");
    }

    public static string BuildNpcapDeviceName(string interfaceId)
    {
        string trimmed = interfaceId.Trim();
        if (!trimmed.StartsWith('{'))
        {
            trimmed = "{" + trimmed + "}";
        }

        return $@"\Device\NPF_{trimmed}";
    }

    public bool TrySendRawFrame(NetworkAdapterOption adapter, byte[] frame, out string? error)
    {
        error = null;
        EnsureLoaded();
        if (_openLive is null || _sendPacket is null || _close is null)
        {
            error = "Npcap 未加载";
            return false;
        }

        string deviceName = BuildNpcapDeviceName(adapter.InterfaceId);
        var errBuf = new StringBuilder(256);
        IntPtr handle = _openLive(deviceName, 65536, 1, 100, errBuf);
        if (handle == IntPtr.Zero)
        {
            error = errBuf.Length > 0 ? errBuf.ToString() : "无法打开 Npcap 网卡句柄（可能需要管理员权限）";
            return false;
        }

        try
        {
            int rc = _sendPacket(handle, frame, frame.Length);
            if (rc != 0)
            {
                error = "发送二层原始帧失败";
                return false;
            }

            return true;
        }
        finally
        {
            _close(handle);
        }
    }

    public async Task<(bool Started, string? ErrorMessage)> RunCaptureLoopAsync(
        NetworkAdapterOption adapter,
        Action<HostPacketObservation> onObservation,
        CancellationToken cancellationToken)
    {
        EnsureLoaded();
        if (_openLive is null || _nextEx is null || _close is null)
        {
            return (false, "未检测到 Npcap 驱动");
        }

        string deviceName = BuildNpcapDeviceName(adapter.InterfaceId);
        var errBuf = new StringBuilder(256);
        IntPtr handle = _openLive(deviceName, 1600, 1, 250, errBuf);
        if (handle == IntPtr.Zero)
        {
            string reason = errBuf.Length > 0 ? errBuf.ToString() : "打开 Npcap 设备失败（可能需要管理员权限）";
            return (false, reason);
        }

        // Apply BPF filter if available (best-effort)
        if (_compile is not null && _setFilter is not null && _freeCode is not null)
        {
            var fp = new BpfProgram();
            if (_compile(handle, ref fp, DefaultBpfFilter, 1, 0xFFFFFFFF) == 0)
            {
                _setFilter(handle, ref fp);
                _freeCode(ref fp);
            }
        }

        await Task.Run(() =>
        {
            byte[] managedBuffer = new byte[2048];
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    int res = _nextEx(handle, out IntPtr headerPtr, out IntPtr dataPtr);
                    if (res == 0)
                    {
                        continue; // Timeout
                    }

                    if (res < 0)
                    {
                        break; // Error or EOF
                    }

                    if (headerPtr == IntPtr.Zero || dataPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    var header = Marshal.PtrToStructure<PcapPacketHeader>(headerPtr);
                    int capLen = (int)Math.Min(header.CapLen, (uint)managedBuffer.Length);
                    if (capLen < 14)
                    {
                        continue;
                    }

                    Marshal.Copy(dataPtr, managedBuffer, 0, capLen);
                    var observations = EthernetFrameParser.ParseFrame(managedBuffer.AsSpan(0, capLen));
                    foreach (var obs in observations)
                    {
                        onObservation(obs);
                    }
                }
            }
            finally
            {
                _close(handle);
            }
        }, CancellationToken.None).ConfigureAwait(false);

        return (true, null);
    }

    /// <summary>
    /// Opens an Npcap handle with a custom BPF filter, sends one or more raw Ethernet frames on the same handle,
    /// and invokes <paramref name="onRawFrame"/> for each received frame until <paramref name="onRawFrame"/> returns false
    /// or the listen window expires.
    /// </summary>
    public async Task<(bool Ok, string? ErrorMessage)> ExecuteRawExchangeAsync(
        NetworkAdapterOption adapter,
        string bpfFilter,
        IReadOnlyList<byte[]> framesToSend,
        int listenWindowMs,
        Func<ReadOnlySpan<byte>, bool> onRawFrame,
        CancellationToken cancellationToken)
    {
        EnsureLoaded();
        if (_openLive is null || _nextEx is null || _sendPacket is null || _close is null)
        {
            return (false, "未检测到 Npcap 驱动（wpcap.dll），PROFINET DCP 需要安装 Npcap 后使用。");
        }

        string deviceName = BuildNpcapDeviceName(adapter.InterfaceId);
        var errBuf = new StringBuilder(256);
        IntPtr handle = _openLive(deviceName, 1600, 1, 100, errBuf);
        if (handle == IntPtr.Zero)
        {
            string reason = errBuf.Length > 0 ? errBuf.ToString() : "无法打开 Npcap 网卡句柄（请确认已安装 Npcap 且具备权限）";
            return (false, reason);
        }

        if (!string.IsNullOrWhiteSpace(bpfFilter) &&
            _compile is not null && _setFilter is not null && _freeCode is not null)
        {
            var fp = new BpfProgram();
            if (_compile(handle, ref fp, bpfFilter, 1, 0xFFFFFFFF) == 0)
            {
                _setFilter(handle, ref fp);
                _freeCode(ref fp);
            }
        }

        string? sendError = null;
        await Task.Run(() =>
        {
            byte[] managedBuffer = new byte[2048];
            try
            {
                for (int i = 0; i < framesToSend.Count; i++)
                {
                    var frame = framesToSend[i];
                    if (_sendPacket(handle, frame, frame.Length) != 0)
                    {
                        sendError = "发送二层 PROFINET 原始帧失败";
                        return;
                    }

                    if (i + 1 < framesToSend.Count)
                    {
                        Thread.Sleep(180);
                    }
                }

                var deadline = Environment.TickCount64 + Math.Max(300, listenWindowMs);
                while (!cancellationToken.IsCancellationRequested && Environment.TickCount64 < deadline)
                {
                    int res = _nextEx(handle, out IntPtr headerPtr, out IntPtr dataPtr);
                    if (res == 0)
                    {
                        continue;
                    }

                    if (res < 0)
                    {
                        break;
                    }

                    if (headerPtr == IntPtr.Zero || dataPtr == IntPtr.Zero)
                    {
                        continue;
                    }

                    var header = Marshal.PtrToStructure<PcapPacketHeader>(headerPtr);
                    int capLen = (int)Math.Min(header.CapLen, (uint)managedBuffer.Length);
                    if (capLen < 14)
                    {
                        continue;
                    }

                    Marshal.Copy(dataPtr, managedBuffer, 0, capLen);
                    if (!onRawFrame(managedBuffer.AsSpan(0, capLen)))
                    {
                        break;
                    }
                }
            }
            finally
            {
                _close(handle);
            }
        }, CancellationToken.None).ConfigureAwait(false);

        return sendError is null ? (true, null) : (false, sendError);
    }

    private static void EnsureLoaded()
    {
        if (_initialized)
        {
            return;
        }

        lock (LoadLock)
        {
            if (_initialized)
            {
                return;
            }

            _initialized = true;
            try
            {
                string systemDir = Environment.GetFolderPath(Environment.SpecialFolder.System);
                string npcapDir = Path.Combine(systemDir, "Npcap");
                string npcapWpcap = Path.Combine(npcapDir, "wpcap.dll");
                string npcapPacket = Path.Combine(npcapDir, "Packet.dll");

                if (File.Exists(npcapPacket))
                {
                    NativeLibrary.TryLoad(npcapPacket, out _);
                }

                if (File.Exists(npcapWpcap) && NativeLibrary.TryLoad(npcapWpcap, out var hNpcap))
                {
                    _wpcapHandle = hNpcap;
                }
                else if (NativeLibrary.TryLoad("wpcap.dll", out var hSys))
                {
                    _wpcapHandle = hSys;
                }

                if (_wpcapHandle == IntPtr.Zero)
                {
                    _loadFailureReason = "未找到 wpcap.dll";
                    return;
                }

                _openLive = GetExport<PcapOpenLiveDelegate>(_wpcapHandle, "pcap_open_live");
                _nextEx = GetExport<PcapNextExDelegate>(_wpcapHandle, "pcap_next_ex");
                _compile = GetExport<PcapCompileDelegate>(_wpcapHandle, "pcap_compile");
                _setFilter = GetExport<PcapSetFilterDelegate>(_wpcapHandle, "pcap_setfilter");
                _freeCode = GetExport<PcapFreeCodeDelegate>(_wpcapHandle, "pcap_freecode");
                _sendPacket = GetExport<PcapSendPacketDelegate>(_wpcapHandle, "pcap_sendpacket");
                _close = GetExport<PcapCloseDelegate>(_wpcapHandle, "pcap_close");
            }
            catch (Exception ex)
            {
                _wpcapHandle = IntPtr.Zero;
                _loadFailureReason = ex.Message;
            }
        }
    }

    private static T? GetExport<T>(IntPtr handle, string name) where T : Delegate
    {
        return NativeLibrary.TryGetExport(handle, name, out IntPtr addr)
            ? Marshal.GetDelegateForFunctionPointer<T>(addr)
            : null;
    }
}
