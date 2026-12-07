using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Net.Sockets;
using System.Text;
using System.Windows;
using System.Windows.Data;
using PingTool.Models;
using PingTool.Services;

namespace PingTool.ViewModels;

public sealed class MainViewModel : ObservableObject
{
    private const int MaxLogEntries = 1000;

    private readonly JsonStorageService _storageService;
    private readonly TargetResolverService _resolverService;
    private readonly DualStackPingService _pingService;
    private readonly HostInspectorService _hostInspectorService;

    private CancellationTokenSource? _pingCts;
    private CancellationTokenSource? _inspectCts;
    private int _globalReplyCounter;

    private string _targetHost = "localhost";
    private ProtocolMode _selectedProtocolMode = ProtocolMode.Both;
    private int _intervalMs = 1000;
    private int _timeoutMs = 2000;
    private int _bufferSize = 32;
    private int _pingCount;
    private bool _autoScrollLog = true;
    private bool _isPinging;
    private bool _isInspectingHost;
    private int _activeTabIndex; // 0=Ping, 1=Discovery, 2=Profinet
    private bool _preferEnhancedProbeMode = true;
    private string _statusMessage = "就绪 — 输入 IP 或域名后点击“开始 Ping”或双击左侧收藏项。";

    private string _favoriteSearchText = string.Empty;
    private FavoriteItem? _selectedFavorite;

    // Host Details Bindable Properties
    private string _detailInputHost = "-";
    private string _detailCanonicalHost = "-";
    private string _detailIpv4Text = "-";
    private string _detailIpv6Text = "-";
    private string _detailIpCategory = "-";
    private string _detailMacAddress = "-";
    private string _detailMacVendor = "-";
    private string _detailOsFingerprint = "-";
    private string _detailNetBiosSummary = "-";
    private string _detailBannerText = "暂无应用层 Banner";
    private string _detailOutboundInterface = "-";
    private string _detailGeoCountry = "-";
    private string _detailGeoRegionCity = "-";
    private string _detailGeoIsp = "-";
    private string _detailGeoOrg = "-";
    private string _detailGeoAsn = "-";
    private string _detailGeoTimezone = "-";
    private string _detailGeoNote = "查询主机后显示归属地与网络详情";
    private string _portListText = AppSettings.DefaultPorts;
    private int _portTimeoutMs = 1200;

    public MainViewModel()
        : this(new JsonStorageService())
    {
    }

    public MainViewModel(JsonStorageService storageService)
    {
        _storageService = storageService;
        _resolverService = new TargetResolverService();
        _pingService = new DualStackPingService();
        _hostInspectorService = new HostInspectorService(
            _resolverService,
            new GeoIpService(),
            new TcpPortProbeService());

        Ipv4Stats = new ProtocolStatsViewModel("IPv4");
        Ipv6Stats = new ProtocolStatsViewModel("IPv6");

        Favorites = new ObservableCollection<FavoriteItem>(_storageService.LoadFavorites());
        FavoritesView = CollectionViewSource.GetDefaultView(Favorites);
        FavoritesView.Filter = FilterFavoritePredicate;

        ReplyLogs = [];
        PortProbeResults = [];

        LoadPersistedSettings();

        HostDiscovery = new HostDiscoveryViewModel(_preferEnhancedProbeMode);
        HostDiscovery.RequestPingHost += host =>
        {
            IsPingTabActive = true;
            if (IsPinging) StopPing();
            TargetHost = host;
            _ = StartPingAsync();
        };
        HostDiscovery.RequestInspectHost += host =>
        {
            IsPingTabActive = true;
            TargetHost = host;
            _ = InspectHostOnlyAsync();
        };
        HostDiscovery.RequestFavoriteHost += (ip, name) => RequestFavoriteFromDiscovery?.Invoke(ip, name);
        HostDiscovery.ProbeModePreferenceChanged += pref =>
        {
            _preferEnhancedProbeMode = pref;
            SaveCurrentSettings();
        };
        HostDiscovery.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(HostDiscoveryViewModel.StatusText))
            {
                OnPropertyChanged(nameof(GlobalFooterStatusText));
            }
        };

        ProfinetOnline = new ProfinetOnlineViewModel();
        ProfinetOnline.RequestPingHost += host =>
        {
            IsPingTabActive = true;
            if (IsPinging) StopPing();
            TargetHost = host;
            _ = StartPingAsync();
        };
        ProfinetOnline.RequestInspectHost += host =>
        {
            IsPingTabActive = true;
            TargetHost = host;
            _ = InspectHostOnlyAsync();
        };
        ProfinetOnline.RequestFavoriteHost += (ip, name) => RequestFavoriteFromDiscovery?.Invoke(ip, name);
        ProfinetOnline.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(ProfinetOnlineViewModel.StatusText))
            {
                OnPropertyChanged(nameof(GlobalFooterStatusText));
            }
        };

        TogglePingCommand = new RelayCommand(async () => await TogglePingAsync());
        InspectHostCommand = new RelayCommand(async () => await InspectHostOnlyAsync(), () => !string.IsNullOrWhiteSpace(TargetHost));
        RescanPortsCommand = new RelayCommand(async () => await RescanPortsOnlyAsync(), () => !string.IsNullOrWhiteSpace(TargetHost) && !IsInspectingHost);
        ResetStatsCommand = new RelayCommand(ResetStatsAndLogs);
        CopySummaryCommand = new RelayCommand(CopySummaryToClipboard);
        CopyIpv4Command = new RelayCommand(() => CopyTextIfValid(DetailIpv4Text, "IPv4 地址列表"));
        CopyIpv6Command = new RelayCommand(() => CopyTextIfValid(DetailIpv6Text, "IPv6 地址列表"));

        QuickFavoriteCommand = new RelayCommand(() => RequestQuickFavorite?.Invoke());
        AddFavoriteCommand = new RelayCommand(() => RequestAddFavorite?.Invoke());
        EditFavoriteCommand = new RelayCommand(() => RequestEditFavorite?.Invoke(SelectedFavorite), () => SelectedFavorite is not null);
        DeleteFavoriteCommand = new RelayCommand(DeleteSelectedFavorite, () => SelectedFavorite is not null);
        MoveFavoriteUpCommand = new RelayCommand(MoveFavoriteUp, CanMoveFavoriteUp);
        MoveFavoriteDownCommand = new RelayCommand(MoveFavoriteDown, CanMoveFavoriteDown);

        UpdateProtocolCardEnableState();
    }

    public event Action<PingReplyEntry>? ReplyAdded;
    public event Action? RequestQuickFavorite;
    public event Action? RequestAddFavorite;
    public event Action<FavoriteItem?>? RequestEditFavorite;
    public event Action<string, string>? RequestFavoriteFromDiscovery;

    public HostDiscoveryViewModel HostDiscovery { get; }
    public ProfinetOnlineViewModel ProfinetOnline { get; }
    public ProtocolStatsViewModel Ipv4Stats { get; }
    public ProtocolStatsViewModel Ipv6Stats { get; }

    public ObservableCollection<FavoriteItem> Favorites { get; }
    public ICollectionView FavoritesView { get; }
    public ObservableCollection<PingReplyEntry> ReplyLogs { get; }
    public ObservableCollection<PortProbeResult> PortProbeResults { get; }

    public RelayCommand TogglePingCommand { get; }
    public RelayCommand InspectHostCommand { get; }
    public RelayCommand RescanPortsCommand { get; }
    public RelayCommand ResetStatsCommand { get; }
    public RelayCommand CopySummaryCommand { get; }
    public RelayCommand CopyIpv4Command { get; }
    public RelayCommand CopyIpv6Command { get; }

    public RelayCommand QuickFavoriteCommand { get; }
    public RelayCommand AddFavoriteCommand { get; }
    public RelayCommand EditFavoriteCommand { get; }
    public RelayCommand DeleteFavoriteCommand { get; }
    public RelayCommand MoveFavoriteUpCommand { get; }
    public RelayCommand MoveFavoriteDownCommand { get; }

    public string TargetHost
    {
        get => _targetHost;
        set
        {
            if (SetProperty(ref _targetHost, value))
            {
                OnPropertyChanged(nameof(IsCurrentTargetFavorited));
                OnPropertyChanged(nameof(QuickFavoriteButtonText));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ProtocolMode SelectedProtocolMode
    {
        get => _selectedProtocolMode;
        set
        {
            if (SetProperty(ref _selectedProtocolMode, value))
            {
                OnPropertyChanged(nameof(IsModeIpv4));
                OnPropertyChanged(nameof(IsModeIpv6));
                OnPropertyChanged(nameof(IsModeBoth));
                UpdateProtocolCardEnableState();
                SaveCurrentSettings();
            }
        }
    }

    public bool IsModeIpv4
    {
        get => SelectedProtocolMode == ProtocolMode.IPv4;
        set { if (value) SelectedProtocolMode = ProtocolMode.IPv4; }
    }

    public bool IsModeIpv6
    {
        get => SelectedProtocolMode == ProtocolMode.IPv6;
        set { if (value) SelectedProtocolMode = ProtocolMode.IPv6; }
    }

    public bool IsModeBoth
    {
        get => SelectedProtocolMode == ProtocolMode.Both;
        set { if (value) SelectedProtocolMode = ProtocolMode.Both; }
    }

    public int IntervalMs
    {
        get => _intervalMs;
        set => SetProperty(ref _intervalMs, Math.Clamp(value, 100, 60000));
    }

    public int TimeoutMs
    {
        get => _timeoutMs;
        set => SetProperty(ref _timeoutMs, Math.Clamp(value, 200, 30000));
    }

    public int BufferSize
    {
        get => _bufferSize;
        set => SetProperty(ref _bufferSize, Math.Clamp(value, 0, 65500));
    }

    public int PingCount
    {
        get => _pingCount;
        set => SetProperty(ref _pingCount, Math.Max(0, value));
    }

    public bool AutoScrollLog
    {
        get => _autoScrollLog;
        set
        {
            if (SetProperty(ref _autoScrollLog, value))
            {
                SaveCurrentSettings();
            }
        }
    }

    public bool IsPinging
    {
        get => _isPinging;
        private set
        {
            if (SetProperty(ref _isPinging, value))
            {
                OnPropertyChanged(nameof(IsNotPinging));
                OnPropertyChanged(nameof(PingActionButtonText));
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsNotPinging => !IsPinging;

    public string PingActionButtonText => IsPinging ? "■ 停止 Ping" : "▶ 开始 Ping";

    public bool IsInspectingHost
    {
        get => _isInspectingHost;
        private set
        {
            if (SetProperty(ref _isInspectingHost, value))
            {
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string StatusMessage
    {
        get => _statusMessage;
        set
        {
            if (SetProperty(ref _statusMessage, value))
            {
                OnPropertyChanged(nameof(GlobalFooterStatusText));
            }
        }
    }

    public bool IsPingTabActive
    {
        get => _activeTabIndex == 0;
        set
        {
            if (value && SetProperty(ref _activeTabIndex, 0))
            {
                NotifyTabPropertiesChanged();
            }
        }
    }

    public bool IsDiscoveryTabActive
    {
        get => _activeTabIndex == 1;
        set
        {
            if (value && SetProperty(ref _activeTabIndex, 1))
            {
                NotifyTabPropertiesChanged();
            }
        }
    }

    public bool IsProfinetTabActive
    {
        get => _activeTabIndex == 2;
        set
        {
            if (value && SetProperty(ref _activeTabIndex, 2))
            {
                NotifyTabPropertiesChanged();
            }
        }
    }

    public string GlobalFooterStatusText => _activeTabIndex switch
    {
        0 => StatusMessage,
        1 => HostDiscovery.StatusText,
        _ => ProfinetOnline.StatusText
    };

    private void NotifyTabPropertiesChanged()
    {
        OnPropertyChanged(nameof(IsPingTabActive));
        OnPropertyChanged(nameof(IsDiscoveryTabActive));
        OnPropertyChanged(nameof(IsProfinetTabActive));
        OnPropertyChanged(nameof(GlobalFooterStatusText));
    }

    public string FavoriteSearchText
    {
        get => _favoriteSearchText;
        set
        {
            if (SetProperty(ref _favoriteSearchText, value))
            {
                FavoritesView.Refresh();
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public FavoriteItem? SelectedFavorite
    {
        get => _selectedFavorite;
        set
        {
            if (SetProperty(ref _selectedFavorite, value))
            {
                if (value is not null && !IsPinging)
                {
                    TargetHost = value.Host;
                    SelectedProtocolMode = value.PreferredMode;
                }
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsCurrentTargetFavorited => FindMatchingFavorite(TargetHost) is not null;

    public string QuickFavoriteButtonText => IsCurrentTargetFavorited ? "★ 已收藏" : "☆ 收藏";

    public string DetailInputHost
    {
        get => _detailInputHost;
        private set => SetProperty(ref _detailInputHost, value);
    }

    public string DetailCanonicalHost
    {
        get => _detailCanonicalHost;
        private set => SetProperty(ref _detailCanonicalHost, value);
    }

    public string DetailIpv4Text
    {
        get => _detailIpv4Text;
        private set => SetProperty(ref _detailIpv4Text, value);
    }

    public string DetailIpv6Text
    {
        get => _detailIpv6Text;
        private set => SetProperty(ref _detailIpv6Text, value);
    }

    public string DetailIpCategory
    {
        get => _detailIpCategory;
        private set => SetProperty(ref _detailIpCategory, value);
    }

    public string DetailMacAddress
    {
        get => _detailMacAddress;
        private set => SetProperty(ref _detailMacAddress, value);
    }

    public string DetailMacVendor
    {
        get => _detailMacVendor;
        private set => SetProperty(ref _detailMacVendor, value);
    }

    public string DetailOsFingerprint
    {
        get => _detailOsFingerprint;
        private set => SetProperty(ref _detailOsFingerprint, value);
    }

    public string DetailNetBiosSummary
    {
        get => _detailNetBiosSummary;
        private set => SetProperty(ref _detailNetBiosSummary, value);
    }

    public string DetailBannerText
    {
        get => _detailBannerText;
        private set => SetProperty(ref _detailBannerText, value);
    }

    public string DetailOutboundInterface
    {
        get => _detailOutboundInterface;
        private set => SetProperty(ref _detailOutboundInterface, value);
    }

    public string DetailGeoCountry
    {
        get => _detailGeoCountry;
        private set => SetProperty(ref _detailGeoCountry, value);
    }

    public string DetailGeoRegionCity
    {
        get => _detailGeoRegionCity;
        private set => SetProperty(ref _detailGeoRegionCity, value);
    }

    public string DetailGeoIsp
    {
        get => _detailGeoIsp;
        private set => SetProperty(ref _detailGeoIsp, value);
    }

    public string DetailGeoOrg
    {
        get => _detailGeoOrg;
        private set => SetProperty(ref _detailGeoOrg, value);
    }

    public string DetailGeoAsn
    {
        get => _detailGeoAsn;
        private set => SetProperty(ref _detailGeoAsn, value);
    }

    public string DetailGeoTimezone
    {
        get => _detailGeoTimezone;
        private set => SetProperty(ref _detailGeoTimezone, value);
    }

    public string DetailGeoNote
    {
        get => _detailGeoNote;
        private set => SetProperty(ref _detailGeoNote, value);
    }

    public string PortListText
    {
        get => _portListText;
        set => SetProperty(ref _portListText, value);
    }

    public FavoriteItem? FindMatchingFavorite(string? rawHost)
    {
        string normalized = TargetResolverService.NormalizeHostInput(rawHost);
        if (string.IsNullOrEmpty(normalized))
        {
            return null;
        }

        return Favorites.FirstOrDefault(f =>
            string.Equals(TargetResolverService.NormalizeHostInput(f.Host), normalized, StringComparison.OrdinalIgnoreCase));
    }

    public void AddOrUpdateFavorite(FavoriteItem item, FavoriteItem? editingOriginal = null)
    {
        item.Host = TargetResolverService.NormalizeHostInput(item.Host);
        if (string.IsNullOrWhiteSpace(item.Name))
        {
            item.Name = item.Host;
        }

        if (editingOriginal is not null)
        {
            int idx = Favorites.IndexOf(editingOriginal);
            if (idx >= 0)
            {
                Favorites[idx] = item;
                SelectedFavorite = item;
            }
        }
        else
        {
            var existing = FindMatchingFavorite(item.Host);
            if (existing is not null)
            {
                int idx = Favorites.IndexOf(existing);
                item.Id = existing.Id;
                Favorites[idx] = item;
                SelectedFavorite = item;
            }
            else
            {
                Favorites.Add(item);
                SelectedFavorite = item;
            }
        }

        _storageService.SaveFavorites(Favorites);
        FavoritesView.Refresh();
        OnPropertyChanged(nameof(IsCurrentTargetFavorited));
        OnPropertyChanged(nameof(QuickFavoriteButtonText));
        StatusMessage = $"已保存收藏项：{item.Name} ({item.Host})";
    }

    public async Task StartFavoriteDirectlyAsync(FavoriteItem item)
    {
        IsPingTabActive = true;
        if (IsPinging)
        {
            StopPing();
        }

        TargetHost = item.Host;
        SelectedProtocolMode = item.PreferredMode;
        await StartPingAsync();
    }

    public async Task TogglePingAsync()
    {
        if (IsPinging)
        {
            StopPing();
        }
        else
        {
            await StartPingAsync();
        }
    }

    public void StopPing()
    {
        _pingCts?.Cancel();
        Ipv4Stats.MarkStopped();
        Ipv6Stats.MarkStopped();
        IsPinging = false;
        StatusMessage = "Ping 已停止。";
    }

    public async Task StartPingAsync()
    {
        string cleanHost = TargetResolverService.NormalizeHostInput(TargetHost);
        if (string.IsNullOrEmpty(cleanHost))
        {
            StatusMessage = "请输入有效的 IP 地址或域名。";
            return;
        }

        TargetHost = cleanHost;
        SaveCurrentSettings();

        _pingCts?.Cancel();
        _pingCts?.Dispose();
        var sessionCts = new CancellationTokenSource();
        _pingCts = sessionCts;

        IsPinging = true;
        ReplyLogs.Clear();
        _globalReplyCounter = 0;
        StatusMessage = $"正在解析目标 {cleanHost} ...";

        ResolvedTarget resolved;
        try
        {
            resolved = await _resolverService.ResolveAsync(cleanHost, sessionCts.Token);
        }
        catch (OperationCanceledException)
        {
            IsPinging = false;
            return;
        }

        if (resolved.ErrorMessage is not null && resolved.Ipv4List.Count == 0 && resolved.Ipv6List.Count == 0)
        {
            Ipv4Stats.PrepareForSession(IsModeIpv4 || IsModeBoth, null, "解析失败");
            Ipv6Stats.PrepareForSession(IsModeIpv6 || IsModeBoth, null, "解析失败");
            StatusMessage = resolved.ErrorMessage;
            IsPinging = false;
            return;
        }

        bool wantV4 = SelectedProtocolMode is ProtocolMode.IPv4 or ProtocolMode.Both;
        bool wantV6 = SelectedProtocolMode is ProtocolMode.IPv6 or ProtocolMode.Both;

        string? v4Reason = resolved.IsIpLiteral && resolved.PreferredIpv4 is null
            ? "输入为纯 IPv6 地址"
            : "未解析到 A 记录";
        string? v6Reason = resolved.IsIpLiteral && resolved.PreferredIpv6 is null
            ? "输入为纯 IPv4 地址"
            : "未解析到 AAAA 记录";

        Ipv4Stats.PrepareForSession(wantV4, resolved.PreferredIpv4, v4Reason);
        Ipv6Stats.PrepareForSession(wantV6, resolved.PreferredIpv6, v6Reason);

        // Kick off host details inspection in parallel without blocking Ping loop
        _ = RunHostInspectionInternalAsync(cleanHost, resolved);

        bool canRunV4 = wantV4 && resolved.PreferredIpv4 is not null;
        bool canRunV6 = wantV6 && resolved.PreferredIpv6 is not null;

        if (!canRunV4 && !canRunV6)
        {
            StatusMessage = SelectedProtocolMode == ProtocolMode.IPv4
                ? $"目标 {cleanHost} 无可用 IPv4 地址（仅存在 IPv6 地址，可切换至 IPv6 或双栈模式）。"
                : $"目标 {cleanHost} 无可用 IPv6 地址（仅存在 IPv4 地址，可切换至 IPv4 或双栈模式）。";
            IsPinging = false;
            return;
        }

        var options = new PingSessionOptions(
            SelectedProtocolMode,
            IntervalMs,
            TimeoutMs,
            BufferSize,
            PingCount);

        StatusMessage = BuildActivePingStatusText(cleanHost, canRunV4 ? resolved.PreferredIpv4?.ToString() : null, canRunV6 ? resolved.PreferredIpv6?.ToString() : null);

        try
        {
            await _pingService.RunSessionAsync(
                resolved,
                options,
                sample => DispatchToUi(() => HandlePingSample(sample)),
                sessionCts.Token);
        }
        finally
        {
            if (ReferenceEquals(_pingCts, sessionCts))
            {
                Ipv4Stats.MarkStopped();
                Ipv6Stats.MarkStopped();
                IsPinging = false;
                if (!sessionCts.IsCancellationRequested)
                {
                    StatusMessage = $"已完成对 {cleanHost} 的指定次数 ({PingCount}) Ping 探测。";
                }
            }
        }
    }

    public async Task InspectHostOnlyAsync()
    {
        string cleanHost = TargetResolverService.NormalizeHostInput(TargetHost);
        if (string.IsNullOrEmpty(cleanHost))
        {
            StatusMessage = "请输入要查询的 IP 地址或域名。";
            return;
        }

        TargetHost = cleanHost;
        SaveCurrentSettings();
        StatusMessage = $"正在查询主机 {cleanHost} 的详细信息...";
        await RunHostInspectionInternalAsync(cleanHost, preResolved: null);
        if (!IsPinging)
        {
            StatusMessage = $"已完成主机 {cleanHost} 的详细信息与端口探测。";
        }
    }

    public async Task RescanPortsOnlyAsync()
    {
        string cleanHost = TargetResolverService.NormalizeHostInput(TargetHost);
        if (string.IsNullOrEmpty(cleanHost))
        {
            return;
        }

        SaveCurrentSettings();
        _inspectCts?.Cancel();
        _inspectCts?.Dispose();
        var cts = new CancellationTokenSource();
        _inspectCts = cts;

        IsInspectingHost = true;
        PortProbeResults.Clear();
        try
        {
            var results = await _hostInspectorService.RescanPortsAsync(
                cleanHost,
                SelectedProtocolMode,
                PortListText,
                _portTimeoutMs,
                cts.Token);

            DispatchToUi(() =>
            {
                PortProbeResults.Clear();
                foreach (var r in results)
                {
                    PortProbeResults.Add(r);
                }
            });
        }
        catch (OperationCanceledException)
        {
            // Superseded by newer request
        }
        finally
        {
            if (ReferenceEquals(_inspectCts, cts))
            {
                IsInspectingHost = false;
            }
        }
    }

    public void ShutDown()
    {
        _pingCts?.Cancel();
        _inspectCts?.Cancel();
        HostDiscovery.ShutDown();
        ProfinetOnline.ShutDown();
        SaveCurrentSettings();
    }

    private async Task RunHostInspectionInternalAsync(string cleanHost, ResolvedTarget? preResolved)
    {
        _inspectCts?.Cancel();
        _inspectCts?.Dispose();
        var cts = new CancellationTokenSource();
        _inspectCts = cts;

        IsInspectingHost = true;
        PortProbeResults.Clear();

        try
        {
            await _hostInspectorService.InspectAsync(
                cleanHost,
                SelectedProtocolMode,
                PortListText,
                _portTimeoutMs,
                info => DispatchToUi(() => ApplyHostDetailInfo(info)),
                preResolved,
                cts.Token);
        }
        catch (OperationCanceledException)
        {
            // Cancelled due to target switch
        }
        catch (Exception ex)
        {
            DispatchToUi(() => DetailGeoNote = $"详情查询异常: {ex.Message}");
        }
        finally
        {
            if (ReferenceEquals(_inspectCts, cts))
            {
                IsInspectingHost = false;
            }
        }
    }

    private void ApplyHostDetailInfo(HostDetailInfo info)
    {
        DetailInputHost = string.IsNullOrEmpty(info.InputHost) ? "-" : info.InputHost;
        DetailCanonicalHost = info.CanonicalOrPtrHost;
        DetailIpv4Text = info.Ipv4Addresses.Count > 0 ? string.Join("\n", info.Ipv4Addresses) : "无 A 记录";
        DetailIpv6Text = info.Ipv6Addresses.Count > 0 ? string.Join("\n", info.Ipv6Addresses) : "无 AAAA 记录";
        DetailIpCategory = info.IpCategoryText;
        DetailMacAddress = info.MacAddressText;
        DetailMacVendor = info.MacVendorText;
        DetailOsFingerprint = info.OsFingerprintText;
        DetailNetBiosSummary = info.NetBiosSummaryText;
        DetailBannerText = info.BannerSummaries.Count > 0
            ? string.Join("\n", info.BannerSummaries)
            : "暂无应用层 Banner";
        DetailOutboundInterface = info.OutboundInterfaceText;

        if (info.GeoInfo is not null)
        {
            DetailGeoCountry = info.GeoInfo.Country;
            DetailGeoRegionCity = info.GeoInfo.RegionAndCity;
            DetailGeoIsp = info.GeoInfo.Isp;
            DetailGeoOrg = info.GeoInfo.Organization;
            DetailGeoAsn = info.GeoInfo.Asn;
            DetailGeoTimezone = info.GeoInfo.Timezone;
            DetailGeoNote = info.GeoInfo.Note;
        }

        PortProbeResults.Clear();
        foreach (var item in info.PortResults)
        {
            PortProbeResults.Add(item);
        }
    }

    private void HandlePingSample(PingSample sample)
    {
        bool isV6 = sample.Family == AddressFamily.InterNetworkV6;
        if (isV6)
        {
            Ipv6Stats.ApplySample(sample);
        }
        else
        {
            Ipv4Stats.ApplySample(sample);
        }

        _globalReplyCounter++;
        var entry = new PingReplyEntry
        {
            GlobalIndex = _globalReplyCounter,
            Sequence = sample.Sequence,
            TimeText = sample.Timestamp.ToString("HH:mm:ss.fff"),
            ProtocolText = isV6 ? "IPv6" : "IPv4",
            TargetIp = sample.TargetIp,
            Bytes = sample.BufferSize,
            RttText = sample.IsSuccess && sample.RttMs.HasValue
                ? (sample.RttMs.Value == 0 ? "<1 ms" : $"{sample.RttMs.Value} ms")
                : "-",
            TtlText = sample.Ttl.HasValue ? sample.Ttl.Value.ToString() : "-",
            StatusText = sample.StatusText,
            IsSuccess = sample.IsSuccess,
            IsIpv6 = isV6
        };

        ReplyLogs.Add(entry);
        while (ReplyLogs.Count > MaxLogEntries)
        {
            ReplyLogs.RemoveAt(0);
        }

        ReplyAdded?.Invoke(entry);
    }

    private void ResetStatsAndLogs()
    {
        Ipv4Stats.Reset();
        Ipv6Stats.Reset();
        ReplyLogs.Clear();
        _globalReplyCounter = 0;
        StatusMessage = "已重置延时统计与响应日志。";
    }

    private void CopySummaryToClipboard()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"=== PingTool 统计摘要 ({DateTime.Now:yyyy-MM-dd HH:mm:ss}) ===");
        sb.AppendLine($"目标主机: {TargetHost}  |  模式: {SelectedProtocolMode.ToDisplayText()}");

        if (Ipv4Stats.IsActiveProtocol)
        {
            sb.AppendLine($"[IPv4 -> {Ipv4Stats.TargetAddress}] {Ipv4Stats.PacketSummaryText} (丢包率 {Ipv4Stats.LossRateText}) | 最小={Ipv4Stats.MinRttText}, 最大={Ipv4Stats.MaxRttText}, 平均={Ipv4Stats.AvgRttText}");
        }

        if (Ipv6Stats.IsActiveProtocol)
        {
            sb.AppendLine($"[IPv6 -> {Ipv6Stats.TargetAddress}] {Ipv6Stats.PacketSummaryText} (丢包率 {Ipv6Stats.LossRateText}) | 最小={Ipv6Stats.MinRttText}, 最大={Ipv6Stats.MaxRttText}, 平均={Ipv6Stats.AvgRttText}");
        }

        if (DetailCanonicalHost != "-")
        {
            sb.AppendLine($"反向/规范主机名: {DetailCanonicalHost} | MAC: {DetailMacAddress}");
        }

        try
        {
            Clipboard.SetText(sb.ToString().TrimEnd());
            StatusMessage = "已将实时延时统计摘要复制到剪贴板。";
        }
        catch
        {
            StatusMessage = "写入剪贴板失败，请稍后重试。";
        }
    }

    private void CopyTextIfValid(string text, string label)
    {
        if (string.IsNullOrWhiteSpace(text) || text == "-" || text.StartsWith("无 ", StringComparison.Ordinal))
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
            StatusMessage = $"已复制{label}到剪贴板。";
        }
        catch
        {
            // Ignore clipboard contention
        }
    }

    private void DeleteSelectedFavorite()
    {
        if (SelectedFavorite is null)
        {
            return;
        }

        var removed = SelectedFavorite;
        Favorites.Remove(removed);
        SelectedFavorite = Favorites.FirstOrDefault();
        _storageService.SaveFavorites(Favorites);
        OnPropertyChanged(nameof(IsCurrentTargetFavorited));
        OnPropertyChanged(nameof(QuickFavoriteButtonText));
        StatusMessage = $"已删除收藏：{removed.Name}";
    }

    private bool CanMoveFavoriteUp() =>
         string.IsNullOrWhiteSpace(FavoriteSearchText) &&
         SelectedFavorite is not null &&
         Favorites.IndexOf(SelectedFavorite) > 0;

    private void MoveFavoriteUp()
    {
        if (!CanMoveFavoriteUp() || SelectedFavorite is null)
        {
            return;
        }

        int idx = Favorites.IndexOf(SelectedFavorite);
        Favorites.Move(idx, idx - 1);
        _storageService.SaveFavorites(Favorites);
        RelayCommand.RaiseCanExecuteChanged();
    }

    private bool CanMoveFavoriteDown() =>
        string.IsNullOrWhiteSpace(FavoriteSearchText) &&
        SelectedFavorite is not null &&
        Favorites.IndexOf(SelectedFavorite) >= 0 &&
        Favorites.IndexOf(SelectedFavorite) < Favorites.Count - 1;

    private void MoveFavoriteDown()
    {
        if (!CanMoveFavoriteDown() || SelectedFavorite is null)
        {
            return;
        }

        int idx = Favorites.IndexOf(SelectedFavorite);
        Favorites.Move(idx, idx + 1);
        _storageService.SaveFavorites(Favorites);
        RelayCommand.RaiseCanExecuteChanged();
    }

    private bool FilterFavoritePredicate(object obj)
    {
        if (obj is not FavoriteItem fav)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(FavoriteSearchText))
        {
            return true;
        }

        string q = FavoriteSearchText.Trim();
        return fav.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               fav.Host.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateProtocolCardEnableState()
    {
        if (!IsPinging)
        {
            Ipv4Stats.IsActiveProtocol = SelectedProtocolMode is ProtocolMode.IPv4 or ProtocolMode.Both;
            Ipv6Stats.IsActiveProtocol = SelectedProtocolMode is ProtocolMode.IPv6 or ProtocolMode.Both;
        }
    }

    private void LoadPersistedSettings()
    {
        var s = _storageService.LoadSettings();
        _intervalMs = Math.Clamp(s.IntervalMs, 100, 60000);
        _timeoutMs = Math.Clamp(s.TimeoutMs, 200, 30000);
        _bufferSize = Math.Clamp(s.BufferSize, 0, 65500);
        _pingCount = Math.Max(0, s.PingCount);
        _selectedProtocolMode = s.LastProtocolMode;
        _targetHost = string.IsNullOrWhiteSpace(s.LastTargetHost) ? "localhost" : s.LastTargetHost;
        _portListText = string.IsNullOrWhiteSpace(s.PortListText) ? AppSettings.DefaultPorts : s.PortListText;
        _portTimeoutMs = Math.Clamp(s.PortTimeoutMs, 200, 10000);
        _autoScrollLog = s.AutoScrollLog;
        _preferEnhancedProbeMode = s.PreferEnhancedProbeMode;
    }

    private void SaveCurrentSettings()
    {
        _storageService.SaveSettings(new AppSettings
        {
            IntervalMs = IntervalMs,
            TimeoutMs = TimeoutMs,
            BufferSize = BufferSize,
            PingCount = PingCount,
            LastProtocolMode = SelectedProtocolMode,
            LastTargetHost = TargetHost,
            PortListText = PortListText,
            PortTimeoutMs = _portTimeoutMs,
            AutoScrollLog = AutoScrollLog,
            PreferEnhancedProbeMode = _preferEnhancedProbeMode
        });
    }

    private static string BuildActivePingStatusText(string host, string? v4, string? v6)
    {
        if (v4 is not null && v6 is not null)
        {
            return $"正在双栈并行 Ping {host}  (IPv4: {v4}  |  IPv6: {v6})";
        }

        if (v4 is not null)
        {
            return $"正在 Ping {host} [IPv4: {v4}]";
        }

        return $"正在 Ping {host} [IPv6: {v6}]";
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
