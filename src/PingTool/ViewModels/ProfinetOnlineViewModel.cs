using System.Collections.ObjectModel;
using System.ComponentModel;
using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Data;
using Microsoft.Win32;
using PingTool.Models;
using PingTool.Services.Discovery;
using PingTool.Services.Packets;

namespace PingTool.ViewModels;

public sealed class ProfinetOnlineViewModel : ObservableObject
{
    private readonly ProfinetDcpService _dcpService;
    private readonly Dictionary<string, ProfinetDevice> _deviceByMac = new(StringComparer.OrdinalIgnoreCase);

    private CancellationTokenSource? _scanCts;
    private NetworkAdapterOption? _selectedAdapter;
    private ProfinetDevice? _selectedDevice;
    private string _searchFilterText = string.Empty;
    private bool _isScanning;
    private bool _isBusyOperation;
    private string _statusText = "就绪 — 选择网卡（支持物理网卡与 TAP 虚拟网卡）后点击“更新可访问的设备”进行跨网段 PROFINET DCP 扫描。";

    public ProfinetOnlineViewModel(ProfinetDcpService? dcpService = null)
    {
        _dcpService = dcpService ?? new ProfinetDcpService();

        Adapters = new ObservableCollection<NetworkAdapterOption>();
        Devices = new ObservableCollection<ProfinetDevice>();
        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = FilterDevicePredicate;
        DevicesView.SortDescriptions.Add(new SortDescription(nameof(ProfinetDevice.StationName), ListSortDirection.Ascending));

        RefreshAdaptersCommand = new RelayCommand(RefreshAdapters);
        ScanDevicesCommand = new RelayCommand(async () => await ScanDevicesAsync(), () => SelectedAdapter is not null && !IsBusyOperation);
        FlashLedCommand = new RelayCommand(async () => await FlashSelectedLedAsync(), () => SelectedAdapter is not null && SelectedDevice is not null && !IsScanning && !IsBusyOperation);
        ConfigureDeviceCommand = new RelayCommand(() =>
        {
            if (SelectedAdapter is not null && SelectedDevice is not null)
            {
                RequestConfigureDevice?.Invoke(SelectedAdapter, SelectedDevice);
            }
        }, () => SelectedAdapter is not null && SelectedDevice is not null && !IsScanning && !IsBusyOperation);

        ClearCommand = new RelayCommand(ClearDevices, () => Devices.Count > 0 && !IsScanning);
        ExportCsvCommand = new RelayCommand(ExportCsv, () => Devices.Count > 0);

        PingSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedDevice is not null && SelectedDevice.HasValidIp)
            {
                RequestPingHost?.Invoke(SelectedDevice.IpAddress);
            }
        }, () => SelectedDevice is not null && SelectedDevice.HasValidIp);

        InspectSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedDevice is not null && SelectedDevice.HasValidIp)
            {
                RequestInspectHost?.Invoke(SelectedDevice.IpAddress);
            }
        }, () => SelectedDevice is not null && SelectedDevice.HasValidIp);

        FavoriteSelectedCommand = new RelayCommand(() =>
        {
            if (SelectedDevice is not null && SelectedDevice.HasValidIp)
            {
                string name = SelectedDevice.StationName != "-" ? SelectedDevice.StationName : SelectedDevice.IpAddress;
                RequestFavoriteHost?.Invoke(SelectedDevice.IpAddress, name);
            }
        }, () => SelectedDevice is not null && SelectedDevice.HasValidIp);

        CopyIpCommand = new RelayCommand(() => CopyValue(SelectedDevice?.IpAddress, "IP 地址"), () => SelectedDevice is not null && SelectedDevice.HasValidIp);
        CopyMacCommand = new RelayCommand(() => CopyValue(SelectedDevice?.MacAddress, "MAC 地址"), () => SelectedDevice is not null);
        CopyStationNameCommand = new RelayCommand(() => CopyValue(SelectedDevice?.StationName, "PROFINET 站名"), () => SelectedDevice is not null && SelectedDevice.StationName != "-");

        RefreshAdapters();
    }

    public event Action<string>? RequestPingHost;
    public event Action<string>? RequestInspectHost;
    public event Action<string, string>? RequestFavoriteHost;
    public event Action<NetworkAdapterOption, ProfinetDevice>? RequestConfigureDevice;

    public ObservableCollection<NetworkAdapterOption> Adapters { get; }
    public ObservableCollection<ProfinetDevice> Devices { get; }
    public ICollectionView DevicesView { get; }

    public RelayCommand RefreshAdaptersCommand { get; }
    public RelayCommand ScanDevicesCommand { get; }
    public RelayCommand FlashLedCommand { get; }
    public RelayCommand ConfigureDeviceCommand { get; }
    public RelayCommand ClearCommand { get; }
    public RelayCommand ExportCsvCommand { get; }
    public RelayCommand PingSelectedCommand { get; }
    public RelayCommand InspectSelectedCommand { get; }
    public RelayCommand FavoriteSelectedCommand { get; }
    public RelayCommand CopyIpCommand { get; }
    public RelayCommand CopyMacCommand { get; }
    public RelayCommand CopyStationNameCommand { get; }

    public NetworkAdapterOption? SelectedAdapter
    {
        get => _selectedAdapter;
        set
        {
            if (SetProperty(ref _selectedAdapter, value))
            {
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ProfinetDevice? SelectedDevice
    {
        get => _selectedDevice;
        set
        {
            if (SetProperty(ref _selectedDevice, value))
            {
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string SearchFilterText
    {
        get => _searchFilterText;
        set
        {
            if (SetProperty(ref _searchFilterText, value))
            {
                DevicesView.Refresh();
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

    public bool IsBusyOperation
    {
        get => _isBusyOperation;
        private set
        {
            if (SetProperty(ref _isBusyOperation, value))
            {
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ScanButtonText => IsScanning ? "■ 停止更新" : "🔄 更新可访问的设备";

    public int TotalDevicesCount => Devices.Count;

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public void RefreshAdapters()
    {
        var prevId = SelectedAdapter?.InterfaceId;
        var list = ProfinetDcpService.GetProfinetAdapters();
        Adapters.Clear();
        foreach (var item in list)
        {
            Adapters.Add(item);
        }

        SelectedAdapter = Adapters.FirstOrDefault(a => a.InterfaceId == prevId) ?? Adapters.FirstOrDefault();
    }

    public async Task ScanDevicesAsync()
    {
        if (IsScanning)
        {
            _scanCts?.Cancel();
            IsScanning = false;
            StatusText = $"已停止更新（当前共发现 {Devices.Count} 台 PROFINET 设备）。";
            return;
        }

        if (SelectedAdapter is null)
        {
            StatusText = "请先选择一个活动的二层网卡。";
            return;
        }

        if (!NpcapNativeCapture.ProbeAvailability().IsAvailable)
        {
            StatusText = "PROFINET DCP 需要 Npcap 驱动支持（未检测到 wpcap.dll），请先安装 Npcap。";
            return;
        }

        _scanCts?.Cancel();
        _scanCts?.Dispose();
        var cts = new CancellationTokenSource();
        _scanCts = cts;

        IsScanning = true;
        _deviceByMac.Clear();
        Devices.Clear();
        OnPropertyChanged(nameof(TotalDevicesCount));
        StatusText = $"正在通过 {SelectedAdapter.Name} 广播 PROFINET DCP Identify All...";

        try
        {
            var (ok, err) = await _dcpService.ScanAccessibleDevicesAsync(
                SelectedAdapter,
                dev => DispatchToUi(() => UpsertDevice(dev)),
                listenWindowMs: 2600,
                cts.Token);

            if (!ok)
            {
                StatusText = $"PROFINET 扫描失败：{err}";
            }
            else if (!cts.IsCancellationRequested)
            {
                StatusText = Devices.Count > 0
                    ? $"更新完成：在 {SelectedAdapter.Name} 上共发现 {Devices.Count} 台可访问的 PROFINET 设备。"
                    : $"更新完成：未在 {SelectedAdapter.Name} 上收到 PROFINET 设备应答（请确认网卡连接正确且对端处于同一二层链路）。";
            }
        }
        catch (OperationCanceledException)
        {
            StatusText = $"扫描已取消（已发现 {Devices.Count} 台 PROFINET 设备）。";
        }
        catch (Exception ex)
        {
            StatusText = $"PROFINET 扫描异常：{ex.Message}";
        }
        finally
        {
            if (ReferenceEquals(_scanCts, cts))
            {
                IsScanning = false;
                RelayCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public async Task FlashSelectedLedAsync()
    {
        if (SelectedAdapter is null || SelectedDevice is null)
        {
            return;
        }

        var target = SelectedDevice;
        IsBusyOperation = true;
        StatusText = $"正在向 {target.StationName} ({target.MacAddress}) 发送 LED 闪烁定位指令...";

        try
        {
            var res = await _dcpService.FlashLedAsync(SelectedAdapter, target);
            StatusText = res.Success
                ? $"💡 已触发 {target.StationName} ({target.MacAddress}) LED 闪烁定位：{res.Message}"
                : $"LED 闪烁失败 ({target.StationName})：{res.Message}";
        }
        catch (Exception ex)
        {
            StatusText = $"LED 闪烁异常：{ex.Message}";
        }
        finally
        {
            IsBusyOperation = false;
        }
    }

    public async Task ApplyDeviceConfigurationAsync(
        NetworkAdapterOption adapter,
        ProfinetDevice device,
        bool changeName,
        string? newStationName,
        bool changeIp,
        IPAddress? newIp,
        IPAddress? newMask,
        IPAddress? newGateway,
        bool permanent)
    {
        IsBusyOperation = true;
        var messages = new List<string>();
        bool anySuccess = false;

        try
        {
            if (changeName && !string.IsNullOrWhiteSpace(newStationName))
            {
                StatusText = $"正在修改 {device.MacAddress} 的 PROFINET 站名为 {newStationName}...";
                var nameRes = await _dcpService.SetStationNameAsync(adapter, device, newStationName, permanent);
                messages.Add($"站名: {nameRes.Message}");
                if (nameRes.Success)
                {
                    device.StationName = newStationName.Trim();
                    anySuccess = true;
                }
            }

            if (changeIp && newIp is not null && newMask is not null && newGateway is not null)
            {
                StatusText = $"正在修改 {device.MacAddress} 的 IP 参数为 {newIp}...";
                var ipRes = await _dcpService.SetIpAddressAsync(adapter, device, newIp, newMask, newGateway, permanent);
                messages.Add($"IP: {ipRes.Message}");
                if (ipRes.Success)
                {
                    device.IpAddress = newIp.ToString();
                    device.SubnetMask = newMask.ToString();
                    device.Gateway = newGateway.ToString();
                    device.IpStatusText = permanent ? "静态 IP (永久)" : "静态 IP (临时)";
                    anySuccess = true;
                }
            }

            string modeLabel = permanent ? "永久写入" : "临时写入";
            StatusText = $"[{modeLabel}] {device.MacAddress} -> {string.Join(" | ", messages)}";
            if (anySuccess)
            {
                DevicesView.Refresh();
            }
        }
        catch (Exception ex)
        {
            StatusText = $"下发 PROFINET 参数异常：{ex.Message}";
        }
        finally
        {
            IsBusyOperation = false;
        }
    }

    public void ClearDevices()
    {
        _deviceByMac.Clear();
        Devices.Clear();
        OnPropertyChanged(nameof(TotalDevicesCount));
        RelayCommand.RaiseCanExecuteChanged();
        StatusText = "已清空 PROFINET 设备列表。";
    }

    public void ShutDown()
    {
        _scanCts?.Cancel();
    }

    private void UpsertDevice(ProfinetDevice incoming)
    {
        if (_deviceByMac.TryGetValue(incoming.MacAddress, out var existing))
        {
            if (incoming.StationName != "-") existing.StationName = incoming.StationName;
            if (incoming.DeviceType != "-") existing.DeviceType = incoming.DeviceType;
            existing.RoleIcon = incoming.RoleIcon;
            existing.DeviceRoleText = incoming.DeviceRoleText;
            existing.IpAddress = incoming.IpAddress;
            existing.SubnetMask = incoming.SubnetMask;
            existing.Gateway = incoming.Gateway;
            existing.IpStatusText = incoming.IpStatusText;
            existing.VendorId = incoming.VendorId;
            existing.DeviceId = incoming.DeviceId;
            existing.VendorName = incoming.VendorName;
            existing.LastSeen = incoming.LastSeen;
        }
        else
        {
            _deviceByMac[incoming.MacAddress] = incoming;
            Devices.Add(incoming);
            OnPropertyChanged(nameof(TotalDevicesCount));
            RelayCommand.RaiseCanExecuteChanged();
        }
    }

    private bool FilterDevicePredicate(object obj)
    {
        if (obj is not ProfinetDevice d) return false;
        if (string.IsNullOrWhiteSpace(SearchFilterText)) return true;

        string q = SearchFilterText.Trim();
        return d.StationName.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.IpAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.MacAddress.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.DeviceType.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.DeviceRoleText.Contains(q, StringComparison.OrdinalIgnoreCase) ||
               d.VendorName.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    private void ExportCsv()
    {
        var dlg = new SaveFileDialog
        {
            Title = "导出 PROFINET 可访问设备列表",
            Filter = "CSV 文件 (*.csv)|*.csv",
            FileName = $"PingTool_PROFINET_{DateTime.Now:yyyyMMdd_HHmmss}.csv"
        };

        if (dlg.ShowDialog() != true) return;

        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("角色,PROFINET 站名,IP 地址,子网掩码,默认网关,IP 状态,MAC 地址,设备型号/系列,厂商,VendorID/DeviceID");
            foreach (var d in Devices.OrderBy(x => x.StationName, StringComparer.OrdinalIgnoreCase))
            {
                sb.AppendLine(string.Join(",",
                    Esc(d.DeviceRoleText),
                    Esc(d.StationName),
                    Esc(d.IpAddress),
                    Esc(d.SubnetMask),
                    Esc(d.Gateway),
                    Esc(d.IpStatusText),
                    Esc(d.MacAddress),
                    Esc(d.DeviceType),
                    Esc(d.VendorName),
                    Esc(d.VendorDeviceIdText)));
            }

            File.WriteAllText(dlg.FileName, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            StatusText = $"已导出 {Devices.Count} 台 PROFINET 设备至 {dlg.FileName}";
        }
        catch (Exception ex)
        {
            StatusText = $"导出 CSV 失败：{ex.Message}";
        }
    }

    private void CopyValue(string? val, string label)
    {
        if (string.IsNullOrWhiteSpace(val) || val == "-") return;
        try
        {
            Clipboard.SetText(val);
            StatusText = $"已复制{label}：{val}";
        }
        catch
        {
            // Ignore clipboard contention
        }
    }

    private static string Esc(string? s) => "\"" + (s ?? string.Empty).Replace("\"", "\"\"") + "\"";

    private static void DispatchToUi(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.BeginInvoke(action);
    }
}
