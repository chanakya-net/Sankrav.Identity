using Sankrav.Identity.Application.Events;
using Sankrav.Identity.Worker.Services;

namespace Sankrav.Identity.Worker.Unit.Tests;

public sealed class DeliveryScheduleTests
{
    [Fact]
    public void DefaultUsesSixIdleRecoveriesPerHourDespiteOtherWakeups()
    {
        var (clock, schedule) = CreateSut();
        var scans = 0;
        schedule.ScanCompleted();
        for (var second = 1; second <= 3600; second++)
        {
            clock.Advance(TimeSpan.FromSeconds(1));
            if (schedule.MaintenanceDue)
            {
                schedule.MaintenanceCompleted();
            }
            if (schedule.RecheckDue)
            {
                schedule.RecheckCompleted();
            }
            if (schedule.IdleRemaining <= TimeSpan.Zero)
            {
                Assert.Equal(0, second % 600);
                scans++;
                schedule.ScanCompleted();
            }
        }

        Assert.Equal(6, scans);
    }

    [Fact]
    public void ChangeRecalculatesDeadlineFromLastScanAndIgnoresOutOfOrderSettings()
    {
        var (clock, schedule) = CreateSut();
        schedule.Apply(1, 10);
        clock.Advance(TimeSpan.FromMinutes(8));
        schedule.Apply(2, 15);
        Assert.Equal(TimeSpan.FromMinutes(7), schedule.IdleRemaining);
        clock.Advance(TimeSpan.FromMinutes(4));
        Assert.Equal(TimeSpan.FromMinutes(3), schedule.IdleRemaining);
        schedule.Apply(3, 10);
        schedule.Apply(2, 22);
        schedule.Apply(4, 0);
        Assert.Equal(3, schedule.Version);
        Assert.Equal(TimeSpan.Zero, schedule.WaitDuration());
        Assert.Equal(TimeSpan.FromMinutes(-2), schedule.IdleRemaining);
        schedule.ScanCompleted();
        Assert.Equal(TimeSpan.FromMinutes(10), schedule.IdleRemaining);
        schedule.Apply(4, int.MaxValue);
        Assert.Equal(TimeSpan.FromMinutes(int.MaxValue), schedule.IdleRemaining);
    }

    private static (ElapsedClock Clock, DeliverySchedule Schedule) CreateSut()
    {
        var clock = new ElapsedClock();
        return (clock, new DeliverySchedule(clock, new SessionsEventsOptions()));
    }

    private sealed class ElapsedClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan delta) => _ticks += delta.Ticks;
    }
}
