using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;

namespace PingTool.Models;

public sealed class ProfinetDevice : INotifyPropertyChanged
{
    private string _stationName = "-";
    private string _deviceType = "-";
    private string _deviceRoleText = "PROFINET 设备";
    private string _roleIcon = "🏭";
    private string _ipAddress = "0.0.0.0";
    private string _subnetMask = "0.0.0.0";
    private string _gateway = "0.0.0.0";
    private string _ipStatusText = "-";
    private string _vendorName = "-";
    private ushort _vendorId;
    private ushort _deviceId;
    private DateTime _lastSeen;

    public ProfinetDevice(string macAddress, byte[] macBytes)
    {
        MacAddress = macAddress;
        MacBytes = macBytes;
        _lastSeen = DateTime.Now;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public string MacAddress { get; }
    public byte[] MacBytes { get; }

    public string StationName
    {
        get => _stationName;
        set => SetField(ref _stationName, value);
    }

    public string DeviceType
    {
        get => _deviceType;
        set => SetField(ref _deviceType, value);
    }

    public string DeviceRoleText
    {
        get => _deviceRoleText;
        set => SetField(ref _deviceRoleText, value);
    }

    public string RoleIcon
    {
        get => _roleIcon;
        set => SetField(ref _roleIcon, value);
    }

    public string RoleDisplay => $"{RoleIcon} {DeviceRoleText}";

    public string IpAddress
    {
        get => _ipAddress;
        set
        {
            if (SetField(ref _ipAddress, value))
            {
                OnPropertyChanged(nameof(IpSortKey));
                OnPropertyChanged(nameof(HasValidIp));
            }
        }
    }

    public bool HasValidIp => IPAddress.TryParse(_ipAddress, out var ip) && !ip.Equals(IPAddress.Any);

    public uint IpSortKey
    {
        get
        {
            if (!IPAddress.TryParse(_ipAddress, out var ip) ||
                ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
            {
                return uint.MaxValue;
            }

            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }
    }

    public string SubnetMask
    {
        get => _subnetMask;
        set => SetField(ref _subnetMask, value);
    }

    public string Gateway
    {
        get => _gateway;
        set => SetField(ref _gateway, value);
    }

    public string IpStatusText
    {
        get => _ipStatusText;
        set => SetField(ref _ipStatusText, value);
    }

    public string VendorName
    {
        get => _vendorName;
        set => SetField(ref _vendorName, value);
    }

    public ushort VendorId
    {
        get => _vendorId;
        set
        {
            if (SetField(ref _vendorId, value))
            {
                OnPropertyChanged(nameof(VendorDeviceIdText));
            }
        }
    }

    public ushort DeviceId
    {
        get => _deviceId;
        set
        {
            if (SetField(ref _deviceId, value))
            {
                OnPropertyChanged(nameof(VendorDeviceIdText));
            }
        }
    }

    public string VendorDeviceIdText => _vendorId == 0 && _deviceId == 0
        ? "-"
        : $"0x{_vendorId:X4} / 0x{_deviceId:X4}";

    public DateTime LastSeen
    {
        get => _lastSeen;
        set
        {
            if (SetField(ref _lastSeen, value))
            {
                OnPropertyChanged(nameof(LastSeenText));
            }
        }
    }

    public string LastSeenText => _lastSeen.ToString("HH:mm:ss");

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        if (propertyName is nameof(RoleIcon) or nameof(DeviceRoleText))
        {
            OnPropertyChanged(nameof(RoleDisplay));
        }
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
