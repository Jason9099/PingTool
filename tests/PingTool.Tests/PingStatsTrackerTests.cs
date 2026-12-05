using PingTool.Models;
using Xunit;

namespace PingTool.Tests;

public sealed class PingStatsTrackerTests
{
    [Fact]
    public void InitialState_HasZeroCountsAndNullLatencies()
    {
        var tracker = new PingStatsTracker();

        Assert.Equal(0, tracker.SentCount);
        Assert.Equal(0, tracker.ReceivedCount);
        Assert.Equal(0, tracker.LostCount);
        Assert.Equal(0.0, tracker.LossPercentage);
        Assert.Null(tracker.LastRttMs);
        Assert.Null(tracker.MinRttMs);
        Assert.Null(tracker.MaxRttMs);
        Assert.Null(tracker.AvgRttMs);
    }

    [Fact]
    public void RecordSuccess_ZeroMillisecondSubMs_IsTrackedAccurately()
    {
        var tracker = new PingStatsTracker();

        tracker.RecordSuccess(0);
        tracker.RecordSuccess(1);

        Assert.Equal(2, tracker.SentCount);
        Assert.Equal(2, tracker.ReceivedCount);
        Assert.Equal(0L, tracker.MinRttMs);
        Assert.Equal(1L, tracker.MaxRttMs);
        Assert.NotNull(tracker.AvgRttMs);
        Assert.Equal(0.5, tracker.AvgRttMs!.Value, precision: 4);
    }

    [Fact]
    public void MixedSuccessAndFailure_ComputesMinMaxAvgAndLossRate()
    {
        var tracker = new PingStatsTracker();

        tracker.RecordSuccess(10);
        tracker.RecordFailure();
        tracker.RecordSuccess(25);
        tracker.RecordSuccess(13);

        var snap = tracker.CreateSnapshot();
        Assert.Equal(4, snap.SentCount);
        Assert.Equal(3, snap.ReceivedCount);
        Assert.Equal(1, snap.LostCount);
        Assert.Equal(25.0, snap.LossPercentage, precision: 3);
        Assert.Equal(13L, snap.LastRttMs);
        Assert.Equal(10L, snap.MinRttMs);
        Assert.Equal(25L, snap.MaxRttMs);
        Assert.NotNull(snap.AvgRttMs);
        Assert.Equal(16.0, snap.AvgRttMs!.Value, precision: 3);
    }

    [Fact]
    public void Reset_ClearsAllAccumulatedMetrics()
    {
        var tracker = new PingStatsTracker();
        tracker.RecordSuccess(42);
        tracker.RecordFailure();

        tracker.Reset();

        Assert.Equal(0, tracker.SentCount);
        Assert.Equal(0, tracker.ReceivedCount);
        Assert.Null(tracker.MinRttMs);
        Assert.Null(tracker.MaxRttMs);
        Assert.Null(tracker.AvgRttMs);
    }
}
