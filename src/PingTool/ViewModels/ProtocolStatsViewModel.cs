using System.Net;
using PingTool.Models;

namespace PingTool.ViewModels;

public sealed class ProtocolStatsViewModel : ObservableObject
{
    private readonly PingStatsTracker _tracker = new();

    private bool _isActiveProtocol = true;
    private string _targetAddress = "未开始";
    private string _stateBadgeText = "待命";
    private string _stateLevel = "Idle"; // Idle, Good, Warn, Error
    private string _currentRttText = "-";
    private string _minRttText = "-";
    private string _maxRttText = "-";
    private string _avgRttText = "-";
    private string _packetSummaryText = "已发 0 · 已收 0 · 丢失 0";
    private string _lossRateText = "0.0%";

    public ProtocolStatsViewModel(string protocolName)
    {
        ProtocolName = protocolName;
    }

    public string ProtocolName { get; }

    public bool IsActiveProtocol
    {
        get => _isActiveProtocol;
        set => SetProperty(ref _isActiveProtocol, value);
    }

    public string TargetAddress
    {
        get => _targetAddress;
        set => SetProperty(ref _targetAddress, value);
    }

    public string StateBadgeText
    {
        get => _stateBadgeText;
        set => SetProperty(ref _stateBadgeText, value);
    }

    public string StateLevel
    {
        get => _stateLevel;
        set => SetProperty(ref _stateLevel, value);
    }

    public string CurrentRttText
    {
        get => _currentRttText;
        set => SetProperty(ref _currentRttText, value);
    }

    public string MinRttText
    {
        get => _minRttText;
        set => SetProperty(ref _minRttText, value);
    }

    public string MaxRttText
    {
        get => _maxRttText;
        set => SetProperty(ref _maxRttText, value);
    }

    public string AvgRttText
    {
        get => _avgRttText;
        set => SetProperty(ref _avgRttText, value);
    }

    public string PacketSummaryText
    {
        get => _packetSummaryText;
        set => SetProperty(ref _packetSummaryText, value);
    }

    public string LossRateText
    {
        get => _lossRateText;
        set => SetProperty(ref _lossRateText, value);
    }

    public PingStatsSnapshot Snapshot => _tracker.CreateSnapshot();

    public void PrepareForSession(bool isProtocolSelected, IPAddress? resolvedIp, string? unavailableReason = null)
    {
        _tracker.Reset();
        RefreshMetricsFromTracker();

        IsActiveProtocol = isProtocolSelected;
        if (!isProtocolSelected)
        {
            TargetAddress = "当前模式未启用";
            StateBadgeText = "未启用";
            StateLevel = "Idle";
            return;
        }

        if (resolvedIp is null)
        {
            TargetAddress = unavailableReason ?? $"无可用 {ProtocolName} 地址";
            StateBadgeText = "无地址";
            StateLevel = "Warn";
            return;
        }

        TargetAddress = resolvedIp.ToString();
        StateBadgeText = "探测中";
        StateLevel = "Idle";
    }

    public void ApplySample(PingSample sample)
    {
        TargetAddress = sample.TargetIp;
        if (sample.IsSuccess && sample.RttMs.HasValue)
        {
            _tracker.RecordSuccess(sample.RttMs.Value);
            CurrentRttText = FormatRtt(sample.RttMs.Value, includeSubMsHint: true);
            StateBadgeText = sample.RttMs.Value <= 100 ? "正常" : "高延时";
            StateLevel = sample.RttMs.Value <= 100 ? "Good" : "Warn";
        }
        else
        {
            _tracker.RecordFailure();
            CurrentRttText = "超时/失败";
            StateBadgeText = sample.StatusText;
            StateLevel = "Error";
        }

        RefreshMetricsFromTracker();
    }

    public void MarkStopped()
    {
        if (!IsActiveProtocol)
        {
            return;
        }

        if (_tracker.SentCount > 0)
        {
            StateBadgeText = "已停止";
            if (_tracker.ReceivedCount == 0)
            {
                StateLevel = "Error";
            }
            else if (_tracker.LostCount > 0)
            {
                StateLevel = "Warn";
            }
            else
            {
                StateLevel = "Good";
            }
        }
        else if (StateBadgeText == "探测中")
        {
            StateBadgeText = "已停止";
            StateLevel = "Idle";
        }
    }

    public void Reset()
    {
        _tracker.Reset();
        CurrentRttText = "-";
        RefreshMetricsFromTracker();
        if (IsActiveProtocol && StateBadgeText != "无地址")
        {
            StateBadgeText = "待命";
            StateLevel = "Idle";
        }
    }

    private void RefreshMetricsFromTracker()
    {
        var snap = _tracker.CreateSnapshot();
        MinRttText = snap.MinRttMs.HasValue ? $"{snap.MinRttMs.Value} ms" : "-";
        MaxRttText = snap.MaxRttMs.HasValue ? $"{snap.MaxRttMs.Value} ms" : "-";
        AvgRttText = snap.AvgRttMs.HasValue ? $"{snap.AvgRttMs.Value:F1} ms" : "-";
        PacketSummaryText = $"已发 {snap.SentCount} · 已收 {snap.ReceivedCount} · 丢失 {snap.LostCount}";
        LossRateText = $"{snap.LossPercentage:F1}%";
        if (snap.SentCount == 0)
        {
            CurrentRttText = "-";
        }
    }

    private static string FormatRtt(long rttMs, bool includeSubMsHint) =>
        rttMs == 0 && includeSubMsHint ? "<1 ms" : $"{rttMs} ms";
}
