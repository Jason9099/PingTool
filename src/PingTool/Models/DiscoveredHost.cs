using System.ComponentModel;
using System.Net;
using System.Runtime.CompilerServices;
using PingTool.Services.Packets;

namespace PingTool.Models;

public sealed class DiscoveredHost : INotifyPropertyChanged
{
    private readonly HashSet<PacketSourceProtocol> _protocols = [];
    private readonly HashSet<string> _services = new(StringComparer.OrdinalIgnoreCase);

    private string _ipAddress = string.Empty;
    private string _macAddress = "-";
    private string _vendor = "-";
    private string _hostName = "-";
    private int _hostNamePriority;
    private string _osGuess = "未知";
    private string? _explicitOsHint;
    private string _deviceInfo = "-";
    private int? _ttl;
    private long? _rttMs;
    private int _packetCount;
    private DateTime _firstSeen;
    private DateTime _lastSeen;

    public DiscoveredHost(string key, DateTime firstSeen)
    {
        Key = key;
        _firstSeen = firstSeen;
        _lastSeen = firstSeen;
        if (IPAddress.TryParse(key, out var ip))
        {
            _ipAddress = ip.ToString();
            IpSortKey = ComputeIpv4SortKey(ip);
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public string Key { get; }
    public uint IpSortKey { get; private set; }

    public string IpAddress
    {
        get => string.IsNullOrEmpty(_ipAddress) ? "-" : _ipAddress;
        private set
        {
            if (_ipAddress != value)
            {
                _ipAddress = value;
                if (IPAddress.TryParse(value, out var ip))
                {
                    IpSortKey = ComputeIpv4SortKey(ip);
                }
                OnPropertyChanged();
            }
        }
    }

    public string MacAddress
    {
        get => _macAddress;
        private set => SetField(ref _macAddress, value);
    }

    public string Vendor
    {
        get => _vendor;
        private set => SetField(ref _vendor, value);
    }

    public string HostName
    {
        get => _hostName;
        private set => SetField(ref _hostName, value);
    }

    public string OsGuess
    {
        get => _osGuess;
        private set => SetField(ref _osGuess, value);
    }

    public string DeviceInfo
    {
        get => _deviceInfo;
        private set => SetField(ref _deviceInfo, value);
    }

    public int? Ttl
    {
        get => _ttl;
        private set
        {
            if (SetField(ref _ttl, value))
            {
                OnPropertyChanged(nameof(RttAndTtlText));
            }
        }
    }

    public long? RttMs
    {
        get => _rttMs;
        private set
        {
            if (SetField(ref _rttMs, value))
            {
                OnPropertyChanged(nameof(RttAndTtlText));
            }
        }
    }

    public string RttAndTtlText
    {
        get
        {
            string rtt = _rttMs.HasValue ? (_rttMs.Value == 0 ? "<1ms" : $"{_rttMs.Value}ms") : "-";
            return _ttl.HasValue ? $"{rtt} / TTL {_ttl.Value}" : rtt;
        }
    }

    public int PacketCount
    {
        get => _packetCount;
        private set => SetField(ref _packetCount, value);
    }

    public DateTime FirstSeen => _firstSeen;

    public DateTime LastSeen
    {
        get => _lastSeen;
        private set
        {
            if (SetField(ref _lastSeen, value))
            {
                OnPropertyChanged(nameof(LastSeenText));
            }
        }
    }

    public string LastSeenText => _lastSeen.ToString("HH:mm:ss");

    public string ProtocolTagsText => _protocols.Count == 0
        ? "-"
        : string.Join(", ", _protocols.OrderBy(p => p).Select(p => p.ToBadgeText()));

    public string ServicesSummary => _services.Count == 0
        ? (_deviceInfo != "-" ? _deviceInfo : "-")
        : string.Join(" · ", _services.Take(4));

    public IReadOnlyCollection<PacketSourceProtocol> Protocols => _protocols;

    public void Merge(HostPacketObservation obs)
    {
        PacketCount++;
        LastSeen = obs.Timestamp;

        if (!string.IsNullOrWhiteSpace(obs.IpAddress) && string.IsNullOrEmpty(_ipAddress))
        {
            IpAddress = obs.IpAddress.Trim();
        }

        if (!string.IsNullOrWhiteSpace(obs.MacAddress))
        {
            var normalizedMac = MacVendorLookup.NormalizeMac(obs.MacAddress);
            if (normalizedMac is not null && (MacAddress == "-" || MacAddress != normalizedMac))
            {
                MacAddress = normalizedMac;
                string lookedUp = MacVendorLookup.Lookup(normalizedMac);
                if (Vendor == "-" || Vendor == "未知厂商")
                {
                    Vendor = lookedUp;
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(obs.VendorHint) && (Vendor == "-" || Vendor == "未知厂商"))
        {
            Vendor = obs.VendorHint.Trim();
        }

        if (!string.IsNullOrWhiteSpace(obs.HostName))
        {
            int prio = GetHostNamePriority(obs.Protocol);
            if (HostName == "-" || prio >= _hostNamePriority)
            {
                HostName = obs.HostName.Trim();
                _hostNamePriority = prio;
            }
        }

        if (!string.IsNullOrWhiteSpace(obs.DeviceInfo) &&
            (DeviceInfo == "-" || obs.DeviceInfo.Length > DeviceInfo.Length))
        {
            DeviceInfo = obs.DeviceInfo.Trim();
        }

        if (!string.IsNullOrWhiteSpace(obs.ServiceTag))
        {
            if (_services.Add(obs.ServiceTag.Trim()))
            {
                OnPropertyChanged(nameof(ServicesSummary));
            }
        }

        if (!string.IsNullOrWhiteSpace(obs.OsHint))
        {
            _explicitOsHint = obs.OsHint.Trim();
        }

        if (obs.Ttl.HasValue && obs.Ttl.Value > 0)
        {
            Ttl = obs.Ttl.Value;
        }

        if (obs.RttMs.HasValue && obs.RttMs.Value >= 0)
        {
            RttMs = obs.RttMs.Value;
        }

        if (_protocols.Add(obs.Protocol))
        {
            OnPropertyChanged(nameof(ProtocolTagsText));
        }

        OsGuess = OsFingerprintAnalyzer.InferCombined(
            _ttl,
            _explicitOsHint,
            Vendor == "-" ? null : Vendor,
            _services,
            _protocols,
            HostName == "-" ? null : HostName);

        OnPropertyChanged(nameof(ServicesSummary));
    }

    private static int GetHostNamePriority(PacketSourceProtocol protocol) => protocol switch
    {
        PacketSourceProtocol.ProfinetDcp => 100,
        PacketSourceProtocol.Lldp => 96,
        PacketSourceProtocol.Cdp => 95,
        PacketSourceProtocol.Snmp => 93,
        PacketSourceProtocol.NetBios => 90,
        PacketSourceProtocol.Mdns => 85,
        PacketSourceProtocol.Dhcp => 80,
        PacketSourceProtocol.Llmnr => 75,
        PacketSourceProtocol.Ssdp => 70,
        PacketSourceProtocol.ReverseDns => 60,
        _ => 50
    };

    private static uint ComputeIpv4SortKey(IPAddress ip)
    {
        if (ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return uint.MaxValue;
        }

        byte[] b = ip.GetAddressBytes();
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    private bool SetField<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? propertyName = null)
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
    }
}
