namespace PingTool.Models;

public readonly record struct PingStatsSnapshot(
    int SentCount,
    int ReceivedCount,
    int LostCount,
    double LossPercentage,
    long? LastRttMs,
    long? MinRttMs,
    long? MaxRttMs,
    double? AvgRttMs);

public sealed class PingStatsTracker
{
    private long _sumRttMs;

    public int SentCount { get; private set; }
    public int ReceivedCount { get; private set; }
    public int LostCount => SentCount - ReceivedCount;
    public double LossPercentage => SentCount == 0 ? 0.0 : (double)LostCount * 100.0 / SentCount;

    public long? LastRttMs { get; private set; }
    public long? MinRttMs { get; private set; }
    public long? MaxRttMs { get; private set; }
    public double? AvgRttMs => ReceivedCount == 0 ? null : (double)_sumRttMs / ReceivedCount;

    public void RecordSuccess(long rttMs)
    {
        if (rttMs < 0)
        {
            rttMs = 0;
        }

        SentCount++;
        ReceivedCount++;
        LastRttMs = rttMs;
        _sumRttMs += rttMs;
        MinRttMs = MinRttMs.HasValue ? Math.Min(MinRttMs.Value, rttMs) : rttMs;
        MaxRttMs = MaxRttMs.HasValue ? Math.Max(MaxRttMs.Value, rttMs) : rttMs;
    }

    public void RecordFailure()
    {
        SentCount++;
        LastRttMs = null;
    }

    public void Reset()
    {
        SentCount = 0;
        ReceivedCount = 0;
        LastRttMs = null;
        MinRttMs = null;
        MaxRttMs = null;
        _sumRttMs = 0;
    }

    public PingStatsSnapshot CreateSnapshot() => new(
        SentCount,
        ReceivedCount,
        LostCount,
        LossPercentage,
        LastRttMs,
        MinRttMs,
        MaxRttMs,
        AvgRttMs);
}
