using System.Windows;
using System.Windows.Input;
using PingTool.Models;
using PingTool.Services;
using PingTool.ViewModels;
using PingTool.Views;

namespace PingTool;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;

    public MainWindow()
    {
        InitializeComponent();

        _viewModel = new MainViewModel();
        DataContext = _viewModel;

        _viewModel.ReplyAdded += OnReplyAdded;
        _viewModel.RequestQuickFavorite += OnRequestQuickFavorite;
        _viewModel.RequestAddFavorite += OnRequestAddFavorite;
        _viewModel.RequestEditFavorite += OnRequestEditFavorite;
        _viewModel.RequestFavoriteFromDiscovery += OnRequestFavoriteFromDiscovery;
        _viewModel.ProfinetOnline.RequestConfigureDevice += OnRequestConfigureProfinetDevice;

        Closed += (_, _) => _viewModel.ShutDown();
    }

    private void OnReplyAdded(PingReplyEntry entry)
    {
        if (_viewModel.AutoScrollLog && ReplyLogDataGrid.Items.Count > 0)
        {
            ReplyLogDataGrid.ScrollIntoView(entry);
        }
    }

    private void OnRequestQuickFavorite()
    {
        string cleanHost = TargetResolverService.NormalizeHostInput(_viewModel.TargetHost);
        var existing = _viewModel.FindMatchingFavorite(cleanHost);
        if (existing is not null)
        {
            var dlg = new FavoriteEditDialog(existing, "编辑已收藏主机") { Owner = this };
            if (dlg.ShowDialog() == true && dlg.ResultItem is not null)
            {
                _viewModel.AddOrUpdateFavorite(dlg.ResultItem, existing);
            }
        }
        else
        {
            var draft = new FavoriteItem
            {
                Name = cleanHost,
                Host = cleanHost,
                PreferredMode = _viewModel.SelectedProtocolMode
            };
            var dlg = new FavoriteEditDialog(draft, "收藏当前主机") { Owner = this };
            if (dlg.ShowDialog() == true && dlg.ResultItem is not null)
            {
                _viewModel.AddOrUpdateFavorite(dlg.ResultItem);
            }
        }
    }

    private void OnRequestAddFavorite()
    {
        var draft = new FavoriteItem
        {
            PreferredMode = _viewModel.SelectedProtocolMode
        };
        var dlg = new FavoriteEditDialog(draft, "新增收藏主机") { Owner = this };
        if (dlg.ShowDialog() == true && dlg.ResultItem is not null)
        {
            _viewModel.AddOrUpdateFavorite(dlg.ResultItem);
        }
    }

    private void OnRequestEditFavorite(FavoriteItem? selected)
    {
        if (selected is null)
        {
            return;
        }

        var dlg = new FavoriteEditDialog(selected.Clone(), "编辑收藏主机") { Owner = this };
        if (dlg.ShowDialog() == true && dlg.ResultItem is not null)
        {
            _viewModel.AddOrUpdateFavorite(dlg.ResultItem, selected);
        }
    }

    private void OnRequestFavoriteFromDiscovery(string ip, string suggestedName)
    {
        var existing = _viewModel.FindMatchingFavorite(ip);
        if (existing is not null)
        {
            var dlg = new FavoriteEditDialog(existing.Clone(), "编辑已收藏主机") { Owner = this };
            if (dlg.ShowDialog() == true && dlg.ResultItem is not null)
            {
                _viewModel.AddOrUpdateFavorite(dlg.ResultItem, existing);
            }
            return;
        }

        var draft = new FavoriteItem
        {
            Name = string.IsNullOrWhiteSpace(suggestedName) ? ip : suggestedName,
            Host = ip,
            PreferredMode = ProtocolMode.IPv4
        };
        var addDlg = new FavoriteEditDialog(draft, "从探测结果加入收藏") { Owner = this };
        if (addDlg.ShowDialog() == true && addDlg.ResultItem is not null)
        {
            _viewModel.AddOrUpdateFavorite(addDlg.ResultItem);
        }
    }

    private async void OnRequestConfigureProfinetDevice(NetworkAdapterOption adapter, ProfinetDevice device)
    {
        var dlg = new ProfinetConfigDialog(device) { Owner = this };
        if (dlg.ShowDialog() == true)
        {
            await _viewModel.ProfinetOnline.ApplyDeviceConfigurationAsync(
                adapter,
                device,
                dlg.ChangeName,
                dlg.NewStationName,
                dlg.ChangeIp,
                dlg.NewIp,
                dlg.NewMask,
                dlg.NewGateway,
                dlg.Permanent);
        }
    }

    private async void FavoritesListBox_MouseDoubleClick(object sender, MouseButtonEventArgs e)
    {
        if (_viewModel.SelectedFavorite is FavoriteItem fav)
        {
            await _viewModel.StartFavoriteDirectlyAsync(fav);
        }
    }

    private async void TargetHostTextBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && !_viewModel.IsPinging)
        {
            e.Handled = true;
            await _viewModel.StartPingAsync();
        }
    }

    private async void PortListTextBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && !_viewModel.IsInspectingHost)
        {
            e.Handled = true;
            await _viewModel.RescanPortsOnlyAsync();
        }
    }
}
