using System.Windows;
using PingTool.Models;
using PingTool.Services;

namespace PingTool.Views;

public partial class FavoriteEditDialog : Window
{
    private readonly string _existingId;

    public FavoriteItem? ResultItem { get; private set; }

    public FavoriteEditDialog(FavoriteItem? initial = null, string dialogTitle = "添加收藏")
    {
        InitializeComponent();
        Title = dialogTitle;

        _existingId = initial?.Id ?? Guid.NewGuid().ToString("N");
        NameTextBox.Text = initial?.Name ?? string.Empty;
        HostTextBox.Text = initial?.Host ?? string.Empty;

        var mode = initial?.PreferredMode ?? ProtocolMode.Both;
        ModeV4Radio.IsChecked = mode == ProtocolMode.IPv4;
        ModeV6Radio.IsChecked = mode == ProtocolMode.IPv6;
        ModeBothRadio.IsChecked = mode == ProtocolMode.Both;

        Loaded += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(HostTextBox.Text))
            {
                HostTextBox.Focus();
            }
            else
            {
                NameTextBox.Focus();
                NameTextBox.SelectAll();
            }
        };
    }

    private void SaveButton_Click(object sender, RoutedEventArgs e)
    {
        string cleanHost = TargetResolverService.NormalizeHostInput(HostTextBox.Text);
        if (string.IsNullOrEmpty(cleanHost))
        {
            ValidationHint.Text = "请输入有效的 IP 地址或域名。";
            ValidationHint.Visibility = Visibility.Visible;
            HostTextBox.Focus();
            return;
        }

        string name = NameTextBox.Text.Trim();
        if (string.IsNullOrEmpty(name))
        {
            name = cleanHost;
        }

        var mode = ModeV4Radio.IsChecked == true
            ? ProtocolMode.IPv4
            : ModeV6Radio.IsChecked == true
                ? ProtocolMode.IPv6
                : ProtocolMode.Both;

        ResultItem = new FavoriteItem
        {
            Id = _existingId,
            Name = name,
            Host = cleanHost,
            PreferredMode = mode
        };

        DialogResult = true;
    }
}
