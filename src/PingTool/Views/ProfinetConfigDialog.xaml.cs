using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using System.Windows;
using PingTool.Models;

namespace PingTool.Views;

public partial class ProfinetConfigDialog : Window
{
    private static readonly Regex ValidStationNameRegex = new(@"^[a-z0-9]([a-z0-9\-\.]*[a-z0-9])?$", RegexOptions.Compiled);

    public ProfinetConfigDialog(ProfinetDevice device)
    {
        InitializeComponent();

        TargetSummaryText.Text =
            $"目标设备: {device.StationName}  ({device.DeviceType})\n" +
            $"MAC 地址: {device.MacAddress}  |  当前 IP: {device.IpAddress}";

        StationNameTextBox.Text = device.StationName == "-" ? string.Empty : device.StationName;
        IpTextBox.Text = device.IpAddress == "0.0.0.0" ? "192.168.0.10" : device.IpAddress;
        MaskTextBox.Text = device.SubnetMask == "0.0.0.0" ? "255.255.255.0" : device.SubnetMask;
        GatewayTextBox.Text = device.Gateway;
    }

    public bool ChangeName => ChangeNameCheckBox.IsChecked == true;
    public string NewStationName => StationNameTextBox.Text.Trim();
    public bool ChangeIp => ChangeIpCheckBox.IsChecked == true;
    public IPAddress? NewIp { get; private set; }
    public IPAddress? NewMask { get; private set; }
    public IPAddress? NewGateway { get; private set; }
    public bool Permanent => PermanentCheckBox.IsChecked == true;

    private void OkButton_Click(object sender, RoutedEventArgs e)
    {
        ErrorTextBlock.Visibility = Visibility.Collapsed;

        if (!ChangeName && !ChangeIp)
        {
            ShowError("请至少勾选一项要修改的参数（站名或 IP）。");
            return;
        }

        if (ChangeName)
        {
            string name = NewStationName;
            if (string.IsNullOrWhiteSpace(name) || name.Length > 240 || !ValidStationNameRegex.IsMatch(name))
            {
                ShowError("PROFINET 站名仅允许小写字母、数字、连字符(-)与点(.)，且不能以连字符或点开头/结尾。");
                return;
            }
        }

        if (ChangeIp)
        {
            if (!TryParseIpv4(IpTextBox.Text, out var ip) ||
                !TryParseIpv4(MaskTextBox.Text, out var mask) ||
                !TryParseIpv4(GatewayTextBox.Text, out var gw))
            {
                ShowError("请输入有效的 IPv4 地址、子网掩码与默认网关（无网关可填 0.0.0.0）。");
                return;
            }

            NewIp = ip;
            NewMask = mask;
            NewGateway = gw;
        }

        DialogResult = true;
    }

    private static bool TryParseIpv4(string text, out IPAddress address)
    {
        return IPAddress.TryParse(text.Trim(), out address!) &&
               address.AddressFamily == AddressFamily.InterNetwork;
    }

    private void ShowError(string message)
    {
        ErrorTextBlock.Text = message;
        ErrorTextBlock.Visibility = Visibility.Visible;
    }
}
