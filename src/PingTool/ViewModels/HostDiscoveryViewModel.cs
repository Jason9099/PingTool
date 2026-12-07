using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using Microsoft.Win32;
using PingTool.Models;
using PingTool.Services.Discovery;
using PingTool.Services.Packets;

namespace PingTool.ViewModels;

public sealed class HostDiscoveryViewModel : ObservableObject
{
    private const int MaxPacketFeedEntries = 200;

    private readonly HostDiscoveryService _discoveryService;
    private readonly Dictionary<string, DiscoveredHost> _hostByKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentQueue<HostPacketObservation> _pendingObservations = new();
    private readonly DispatcherTimer? _uiFlushTimer;

    private int _pendingScanDone;
    private int _pendingScanTotal;
    private bool _hasPendingScanProgress;

    private CancellationTokenSource? _scanCts;
    private CancellationTokenSource? _listenCts;

    private NetworkAdapterOption? _selectedAdapter;
    private string _targetRangeText = string.Empty;
    private string _searchFilterText = string.Empty;
    private DiscoveredHost? _selectedHost;
    private bool _isScanning;
    private bool _isListening;
    private double _scanProgressPercent;
    private string _statusText = "就绪 — 选择网卡后点击“开始网段扫描”或“开启报文监听”以探测局域网主机。";
    private int _totalPacketsCount;
    private bool _isPacketFeedExpanded = true;

    // Standard vs Enhanced (Npcap) probe mode state
    private readonly NpcapAvailability _npcapAvailability;
    private bool _preferEnhancedProbeMode;
    private bool _runtimeFallbackToStandard;
    private string? _runtimeFallbackReason;

    public HostDiscoveryViewModel(bool preferEnhancedProbeMode = true, HostDiscoveryService? discoveryService = null)
    {
        _discoveryService = discoveryService ?? new HostDiscoveryService();
        _npcapAvailability = NpcapNativeCapture.ProbeAvailability();
        _preferEnhancedProbeMode = preferEnhancedProbeMode;

        Adapters = new ObservableCollection<NetworkAdapterOption>();
        Hosts = new ObservableCollection<DiscoveredHost>();
        HostsView = CollectionViewSource.GetDefaultView(Hosts);
        HostsView.Filter = FilterHostPredicate;
        HostsView.SortDescriptions.Add(new SortDescription(nameof(DiscoveredHost.IpSortKey), ListSortDirection.Ascending));

        RecentPackets = new ObservableCollection<HostPacketObservation>();

        RefreshAdaptersCommand = new RelayCommand(RefreshAdapters);
        ToggleScanCommand = new RelayCommand(async () => await ToggleScanAsync());
        ToggleListenCommand = new RelayCommand(async () => await ToggleListenAsync(), () => SelectedAdapter is not null);
        DeepProbeSelectedCommand = new RelayCommand(async () => await DeepProbeSelectedAsync(), () => SelectedHost is not null && IPAddress.TryParse(SelectedHost.IpAddress, out _));
        ClearResultsCommand = new RelayCommand(ClearResults);
        ExportCsvCommand = new RelayCommand(ExportCsv, () => Hosts.Count > 0);
        ToggleProbeModeCommand = new RelayCommand(ToggleProbeMode);

        PingSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedHost is not null && SelectedHost.IpAddress != "-")
            {
                RequestPingHost?.Invoke(SelectedHost.IpAddress);
            }
        }, () => SelectedHost is not null && SelectedHost.IpAddress != "-");

        InspectSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedHost is not null && SelectedHost.IpAddress != "-")
            {
                RequestInspectHost?.Invoke(SelectedHost.IpAddress);
            }
        }, () => SelectedHost is not null && SelectedHost.IpAddress != "-");

        FavoriteSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedHost is not null && SelectedHost.IpAddress != "-")
            {
                string name = SelectedHost.HostName != "-" ? SelectedHost.HostName : SelectedHost.IpAddress;
                RequestFavoriteHost?.Invoke(SelectedHost.IpAddress, name);
            }
        }, () => SelectedHost is not null && SelectedHost.IpAddress != "-");

        CopyIpCommand = new RelayCommand(() => CopyToClipboard(SelectedHost?.IpAddress, "IP 地址"), () => SelectedHost is not null && SelectedHost.IpAddress != "-");
        CopyMacCommand = new RelayCommand(() => CopyToClipboard(SelectedHost?.MacAddress, "MAC 地址"), () => SelectedHost is not null && SelectedHost.MacAddress != "-");

        if (Application.Current?.Dispatcher is not null)
        {
            _uiFlushTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(120), DispatcherPriority.Background, (_, _) => FlushPendingUpdates(), Application.Current.Dispatcher);
            _uiFlushTimer.Start();
        }

        RefreshAdapters();
    }

    public event Action<string>? RequestPingHost;
    public event Action<string>? RequestInspectHost;
    public event Action<string, string>? RequestFavoriteHost;
    public event Action<bool>? ProbeModePreferenceChanged;

    public ObservableCollection<NetworkAdapterOption> Adapters { get; }
    public ObservableCollection<DiscoveredHost> Hosts { get; }
    public ICollectionView HostsView { get; }
    public ObservableCollection<HostPacketObservation> RecentPackets { get; }

    public RelayCommand RefreshAdaptersCommand { get; }
    public RelayCommand ToggleScanCommand { get; }
    public RelayCommand ToggleListenCommand { get; }
    public RelayCommand DeepProbeSelectedCommand { get; }
    public RelayCommand ClearResultsCommand { get; }
    public RelayCommand ExportCsvCommand { get; }
    public RelayCommand ToggleProbeModeCommand { get; }
    public RelayCommand PingSelectedCommand { get; }
    public RelayCommand InspectSelectedCommand { get; }
    public RelayCommand FavoriteSelectedCommand { get; }
    public RelayCommand CopyIpCommand { get; }
    public RelayCommand CopyMacCommand { get; }

    public NetworkAdapterOption? SelectedAdapter
    {
        get => _selectedAdapter;
        set
        {
            if (SetProperty(ref _selectedAdapter, value))
            {
                if (value is not null)
                {
                    TargetRangeText = value.DefaultCidr;
                }
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string TargetRangeText
    {
        get => _targetRangeText;
        set => SetProperty(ref _targetRangeText, value);
    }

    public string SearchFilterText
    {
        get => _searchFilterText;
        set
        {
            if (SetProperty(ref _searchFilterText, value))
            {
                HostsView.Refresh();
            }
        }
    }

    public DiscoveredHost? SelectedHost
    {
        get => _selectedHost;
        set
        {
            if (SetProperty(ref _selectedHost, value))
            {
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                OnPropertyChanged(nameof(ScanButtonText));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ScanButtonText => IsScanning ? "■ 停止扫描" : "▶ 开始网段扫描";

    public bool IsListening
    {
        get => _isListening;
        private set
        {
            if (SetProperty(ref _isListening, value))
            {
                OnPropertyChanged(nameof(ListenButtonText));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ListenButtonText => IsListening ? "■ 停止报文监听" : "◉ 开启报文监听";

    public double ScanProgressPercent
    {
        get => _scanProgressPercent;
        private set => SetProperty(ref _scanProgressPercent, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public int TotalHostsCount => Hosts.Count;

    public int TotalPacketsCount
    {
        get => _totalPacketsCount;
        private set => SetProperty(ref _totalPacketsCount, value);
    }

    public bool IsPacketFeedExpanded
    {
        get => _isPacketFeedExpanded;
        set => SetProperty(ref _isPacketFeedExpanded, value);
    }

    public bool IsEnhancedProbeAvailable => _npcapAvailability.IsAvailable;

    public bool PreferEnhancedProbeMode
    {
        get => _preferEnhancedProbeMode;
        set
        {
            if (SetProperty(ref _preferEnhancedProbeMode, value))
            {
                _runtimeFallbackToStandard = false;
                _runtimeFallbackReason = null;
                NotifyProbeModePropertiesChanged();
                ProbeModePreferenceChanged?.Invoke(value);
            }
        }
    }

    public bool IsEnhancedProbeActive =>
        _npcapAvailability.IsAvailable && _preferEnhancedProbeMode && !_runtimeFallbackToStandard;

    public string ProbeModeBadgeText => IsEnhancedProbeActive
        ? "增强探测模式 (Npcap)"
        : "标准探测模式";

    public string ProbeModeSwitchHint => _npcapAvailability.IsAvailable
        ? (IsEnhancedProbeActive ? "点击切换至标准探测" : "点击切换至增强探测")
        : "未检测到 Npcap";

    public string ProbeModeDetailTooltip
    {
        get
        {
            if (IsEnhancedProbeActive)
            {
                return _npcapAvailability.DetailMessage + "\n\n点击可手动切换回纯 .NET 标准探测模式。";
            }

            if (_runtimeFallbackToStandard && !string.IsNullOrWhiteSpace(_runtimeFallbackReason))
            {
                return $"增强探测回退提示：{_runtimeFallbackReason}\n当前运行在纯 .NET 标准探测模式（ARP / ICMP / NetBIOS / mDNS / SSDP / LLMNR / WS-Discovery / Banner）。";
            }

            if (_npcapAvailability.IsAvailable && !_preferEnhancedProbeMode)
            {
                return "当前已手动选择纯 .NET 标准探测模式（ARP / ICMP / NetBIOS / mDNS / SSDP / LLMNR / WS-Discovery / Banner）。\n检测到本机已安装 Npcap，点击可一键切换至增强探测模式（额外支持二层 ARP 广播 / DHCP / LLDP / PROFINET DCP）。";
            }

            return _npcapAvailability.DetailMessage;
        }
    }

    public void RefreshAdapters()
    {
        var list = HostDiscoveryService.GetAvailableAdapters();
        Adapters.Clear();
        foreach (var item in list)
        {
            Adapters.Add(item);
        }

        if (Adapters.Count > 0)
        {
            SelectedAdapter = Adapters[0];
        }
        else
        {
            SelectedAdapter = null;
            TargetRangeText = "192.168.1.0/24";
            StatusText = "未检测到活动的 IPv4 物理网卡，可手动输入网段扫描。";
        }
    }

    public void ToggleProbeMode()
    {
        if (!_npcapAvailability.IsAvailable)
        {
            StatusText = "当前系统未安装 Npcap 驱动，无法启用增强探测模式（已使用纯 .NET 标准探测模式）。";
            return;
        }

        bool next = !IsEnhancedProbeActive;
        PreferEnhancedProbeMode = next;
        StatusText = next
            ? "已切换至【增强探测模式 (Npcap)】：支持二层原始帧监听（ARP 广播 / DHCP / LLDP / PROFINET DCP）与标准多播探测。"
            : "已切换至【标准探测模式】：使用纯 .NET 零依赖引擎（ARP / ICMP / NetBIOS / mDNS / SSDP / LLMNR / WS-Discovery）。";

        // If passive listener is currently running, restart it to apply the new capture engine
        if (IsListening)
        {
            _ = RestartListenerAsync();
        }
    }

    public async Task ToggleScanAsync()
    {
        if (IsScanning)
        {
            StopScan();
            return;
        }

        var (targets, error) = HostDiscoveryService.ParseTargetRange(TargetRangeText);
        if (error is not null)
        {
            StatusText = error;
            return;
        }

        _scanCts?.Cancel();
        _scanCts?.Dispose();
        var cts = new CancellationTokenSource();
        _scanCts = cts;

        IsScanning = true;
        ScanProgressPercent = 0;
        StatusText = $"正在使用{(IsEnhancedProbeActive ? "增强探测模式" : "标准探测模式")}扫描 {TargetRangeText}（共 {targets.Count} 个地址）...";

        try
        {
            Volatile.Write(ref _pendingScanDone, 0);
            Volatile.Write(ref _pendingScanTotal, targets.Count);
            Volatile.Write(ref _hasPendingScanProgress, false);

            await _discoveryService.RunActiveScanAsync(
                SelectedAdapter,
                targets,
                IsEnhancedProbeActive,
                obs => _pendingObservations.Enqueue(obs),
                (done, total) =>
                {
                    Volatile.Write(ref _pendingScanDone, done);
                    Volatile.Write(ref _pendingScanTotal, total);
                    Volatile.Write(ref _hasPendingScanProgress, true);
                },
                cts.Token);

            FlushPendingUpdates();

            if (!cts.IsCancellationRequested)
            {
                ScanProgressPercent = 100;
                StatusText = $"扫描完成：共发现 {Hosts.Count} 台在线主机，累计解析 {TotalPacketsCount} 条网络报文。";
            }
        }
        catch (OperationCanceledException)
        {
            StatusText = $"扫描已停止（当前已发现 {Hosts.Count} 台在线主机）。";
        }
        catch (Exception ex)
        {
            StatusText = $"网段扫描异常：{ex.Message}";
        }
        finally
        {
            if (ReferenceEquals(_scanCts, cts))
            {
                IsScanning = false;
            }
        }
    }

    public void StopScan()
    {
        _scanCts?.Cancel();
        IsScanning = false;
    }

    public async Task ToggleListenAsync()
    {
        if (IsListening)
        {
            StopListen();
            return;
        }

        if (SelectedAdapter is null)
        {
            StatusText = "请先选择一个活动的 IPv4 网卡再开启报文监听。";
            return;
        }

        _listenCts?.Cancel();
        _listenCts?.Dispose();
        var cts = new CancellationTokenSource();
        _listenCts = cts;

        IsListening = true;
        _runtimeFallbackToStandard = false;
        _runtimeFallbackReason = null;
        NotifyProbeModePropertiesChanged();

        var adapter = SelectedAdapter;
        bool wantEnhanced = PreferEnhancedProbeMode && IsEnhancedProbeAvailable;
        StatusText = $"正在网卡 {adapter.Name} 上启动{(wantEnhanced ? "增强" : "标准")}报文监听...";

        try
        {
            await _discoveryService.RunPassiveListenAsync(
                adapter,
                wantEnhanced,
                obs => _pendingObservations.Enqueue(obs),
                (usingEnhanced, note) => DispatchToUi(() =>
                {
                    if (wantEnhanced && !usingEnhanced)
                    {
                        _runtimeFallbackToStandard = true;
                        _runtimeFallbackReason = note;
                        NotifyProbeModePropertiesChanged();
                    }
                    StatusText = note;
                }),
                cts.Token);
        }
        catch (OperationCanceledException)
        {
            // Expected on stop
        }
        catch (Exception ex)
        {
            StatusText = $"报文监听异常：{ex.Message}";
        }
        finally
        {
            if (ReferenceEquals(_listenCts, cts))
            {
                IsListening = false;
                if (cts.IsCancellationRequested)
                {
                    StatusText = "已停止网络报文监听。";
                }
            }
        }
    }

    public void StopListen()
    {
        _listenCts?.Cancel();
        IsListening = false;
    }

    public async Task DeepProbeSelectedAsync()
    {
        if (SelectedHost is null || !IPAddress.TryParse(SelectedHost.IpAddress, out var ip))
        {
            return;
        }

        StatusText = $"正在对 {ip} 执行深度报文探测（ICMP / NetBIOS / HTTP / SSH / TLS Banner）...";
        try
        {
            await _discoveryService.DeepProbeSingleHostAsync(
                ip,
                obs => _pendingObservations.Enqueue(obs),
                CancellationToken.None);

            FlushPendingUpdates();
            StatusText = $"已完成对 {ip} 的深度报文探测。";
        }
        catch (Exception ex)
        {
            StatusText = $"深度探测 {ip} 失败：{ex.Message}";
        }
    }

    public void ClearResults()
    {
        while (_pendingObservations.TryDequeue(out _)) { }
        _hostByKey.Clear();
        Hosts.Clear();
        RecentPackets.Clear();
        TotalPacketsCount = 0;
        ScanProgressPercent = 0;
        OnPropertyChanged(nameof(TotalHostsCount));
        RelayCommand.RaiseCanExecuteChanged();
        StatusText = "已清空主机探测列表与报文记录。";
    }

    public void ShutDown()
    {
        _uiFlushTimer?.Stop();
        _scanCts?.Cancel();
        _listenCts?.Cancel();
    }

    public void FlushPendingUpdates()
    {
        bool addedAnyHost = false;
        int processed = 0;

        while (processed < 150 && _pendingObservations.TryDequeue(out var obs))
        {
            if (IngestObservationCore(obs))
            {
                addedAnyHost = true;
            }
            processed++;
        }

        if (processed > 0)
        {
            OnPropertyChanged(nameof(TotalPacketsCount));
        }

        if (addedAnyHost)
        {
            OnPropertyChanged(nameof(TotalHostsCount));
            RelayCommand.RaiseCanExecuteChanged();
        }

        if (Volatile.Read(ref _hasPendingScanProgress))
        {
            Volatile.Write(ref _hasPendingScanProgress, false);
            int done = Volatile.Read(ref _pendingScanDone);
            int total = Volatile.Read(ref _pendingScanTotal);
            ScanProgressPercent = total > 0 ? (double)done / total * 100.0 : 100.0;
            if (IsScanning)
            {
                StatusText = $"正在扫描 {TargetRangeText}：{done}/{total}（已发现 {Hosts.Count} 台在线主机）";
            }
        }
    }

    public void IngestObservation(HostPacketObservation obs)
    {
        bool addedHost = IngestObservationCore(obs);
        OnPropertyChanged(nameof(TotalPacketsCount));
        if (addedHost)
        {
            OnPropertyChanged(nameof(TotalHostsCount));
            RelayCommand.RaiseCanExecuteChanged();
        }
    }

    private bool IngestObservationCore(HostPacketObservation obs)
    {
        _totalPacketsCount++;

        RecentPackets.Insert(0, obs);
        while (RecentPackets.Count > MaxPacketFeedEntries)
        {
            RecentPackets.RemoveAt(RecentPackets.Count - 1);
        }

        string? key = !string.IsNullOrWhiteSpace(obs.IpAddress)
            ? obs.IpAddress.Trim()
            : MacVendorLookup.NormalizeMac(obs.MacAddress);

        if (string.IsNullOrWhiteSpace(key))
        {
            return false;
        }

        bool addedHost = false;
        if (!_hostByKey.TryGetValue(key, out var host))
        {
            // Try merging with an existing MAC-only entry if IP is now known
            string? normMac = MacVendorLookup.NormalizeMac(obs.MacAddress);
            if (!string.IsNullOrWhiteSpace(obs.IpAddress) && normMac is not null &&
                _hostByKey.TryGetValue(normMac, out var macOnlyHost))
            {
                _hostByKey.Remove(normMac);
                _hostByKey[key] = macOnlyHost;
                host = macOnlyHost;
            }
            else
            {
                host = new DiscoveredHost(key, obs.Timestamp);
                _hostByKey[key] = host;
                Hosts.Add(host);
                addedHost = true;
            }
        }

        host.Merge(obs);
        return addedHost;
    }

    private async Task RestartListenerAsync()
    {
        StopListen();
        await Task.Delay(120);
        await ToggleListenAsync();
    }

    private void ExportCsv()
    {
        var dlg = new SaveFileDialog
        {
            Title = "导出主机探测结果",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"PingTool_Hosts_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dlg.ShowDialog() != true)
        {
            return;
        }

        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("IP地址,MAC地址,设备厂商,主机名/设备名,操作系统/设备推断,延时/TTL,协议来源,服务/摘要,报文数,最后活跃");
            foreach (var h in Hosts.OrderBy(x => x.IpSortKey))
            {
                sb.AppendLine(string.Join(",",
                    EscapeCsv(h.IpAddress),
                    EscapeCsv(h.MacAddress),
                    EscapeCsv(h.Vendor),
                    EscapeCsv(h.HostName),
                    EscapeCsv(h.OsGuess),
                    EscapeCsv(h.RttAndTtlText),
                    EscapeCsv(h.ProtocolTagsText),
                    EscapeCsv(h.ServicesSummary),
                    h.PacketCount,
                    EscapeCsv(h.LastSeen.ToString("yyyy-MM-dd HH:mm:ss"))));
            }

            File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            StatusText = $"已导出 {Hosts.Count} 条主机记录至 {dlg.FileName}";
        }
        catch (Exception ex)
        {
            StatusText = $"导出 CSV 失败：{ex.Message}";
        }
    }

    private bool FilterHostPredicate(object obj)
    {
        if (obj is not DiscoveredHost h)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(SearchFilterText))
        {
            return true;
        }

        string q = SearchFilterText.Trim();
        return h.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.MacAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.Vendor.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.HostName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.OsGuess.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.ProtocolTagsText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               h.ServicesSummary.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void NotifyProbeModePropertiesChanged()
    {
        OnPropertyChanged(nameof(IsEnhancedProbeActive));
        OnPropertyChanged(nameof(ProbeModeBadgeText));
        OnPropertyChanged(nameof(ProbeModeSwitchHint));
        OnPropertyChanged(nameof(ProbeModeDetailTooltip));
    }

    private void CopyToClipboard(string? value, string label)
    {
        if (string.IsNullOrWhiteSpace(value) || value == "-")
        {
            return;
        }

        try
        {
            Clipboard.SetText(value);
            StatusText = $"已复制{label}：{value}";
        }
        catch
        {
            // Ignore clipboard contention
        }
    }

    private static string EscapeCsv(string? val)
    {
        if (string.IsNullOrEmpty(val))
        {
            return "\"\"";
        }

        return "\"" + val.Replace("\"", "\"\"") + "\"";
    }

    private static void DispatchToUi(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            dispatcher.BeginInvoke(action);
        }
    }
}
