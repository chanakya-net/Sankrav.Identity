using Sankrav.Identity.Host.Services;

namespace Sankrav.Identity.Host.Unit.Tests;

public sealed class CredentialRefreshScheduleTests
{
    private static CredentialRefreshSchedule CreateSut(int fullSeconds = 3600)
    {
        var schedule = new CredentialRefreshSchedule(new CredentialRefreshOptions { FullVerificationSeconds = fullSeconds });
        schedule.Record(CredentialCheck.Full, TimeSpan.Zero, TimeSpan.Zero, true);
        return schedule;
    }

    [Fact]
    public void DevSchedule_VerifiesSigningTwelveTimesAndFullRingOncePerHourRegardlessOfNotifications()
    {
        var schedule = CreateSut();
        var signing = 0;
        var full = 0;
        for (var seconds = 1; seconds <= 3600; seconds++)
        {
            var now = TimeSpan.FromSeconds(seconds);
            var check = schedule.Due(now, true, false);
            if (check == CredentialCheck.Full)
            {
                full++;
                signing++;
            }
            else if (check == CredentialCheck.Signing)
            {
                signing++;
            }
            else
            {
                Assert.Equal(CredentialCheck.Registry, check);
            }

            schedule.Record(check, now, now, true);
        }

        Assert.Equal(12, signing);
        Assert.Equal(1, full);
        Assert.Equal(TimeSpan.FromHours(1), schedule.LastFull);
    }

    [Fact]
    public void MissedNotificationsAndUnhealthyProbes_AreCaughtWithoutWaitingAnHour()
    {
        var schedule = CreateSut();
        Assert.Equal(CredentialCheck.None, schedule.Due(TimeSpan.FromSeconds(299), false, false));
        Assert.Equal(TimeSpan.FromSeconds(1), schedule.Wait(TimeSpan.FromSeconds(299)));
        Assert.Equal(CredentialCheck.Signing, schedule.Due(TimeSpan.FromMinutes(5), false, false));
        Assert.Equal(CredentialCheck.Full, schedule.Due(TimeSpan.FromSeconds(1), false, true));
        Assert.Equal(CredentialCheck.Full, CreateSut(300).Due(TimeSpan.FromMinutes(5), false, false));
    }

    [Fact]
    public void Failures_BackOffWithoutDelayingRegistryChangesAndResetAfterRecovery()
    {
        var schedule = CreateSut();
        var now = TimeSpan.Zero;
        foreach (var seconds in new[] { 5, 10, 20, 40, 60, 60 })
        {
            schedule.Record(CredentialCheck.Full, now, now, false);
            Assert.Equal(CredentialCheck.Registry, schedule.Due(now, true, true));
            schedule.Record(CredentialCheck.Registry, now, now, false);
            now += TimeSpan.FromSeconds(seconds);
            Assert.Equal(CredentialCheck.None, schedule.Due(now - TimeSpan.FromTicks(1), false, true));
            Assert.Equal(CredentialCheck.Full, schedule.Due(now, false, true));
        }

        schedule.Record(CredentialCheck.Full, now, now, true);
        Assert.Equal(CredentialCheck.None, schedule.Due(now, false, false));
        schedule.Record(CredentialCheck.Signing, now, now, false);
        Assert.Equal(CredentialCheck.Full, schedule.Due(now + TimeSpan.FromSeconds(5), false, true));
    }

    [Fact]
    public void Configuration_CapsSigningAtFiveMinutesAndFullVerificationAtAnHour()
    {
        var defaults = new CredentialRefreshOptions();
        Assert.True(defaults.IsValid);
        Assert.Equal(300, defaults.FullVerificationSeconds);
        Assert.False(new CredentialRefreshOptions { SigningKeyVerificationSeconds = 301, FullVerificationSeconds = 3600 }.IsValid);
        Assert.False(new CredentialRefreshOptions { FullVerificationSeconds = 3601 }.IsValid);
        Assert.False(new CredentialRefreshOptions { RegistryReconciliationSeconds = 0 }.IsValid);
        Assert.False(new CredentialRefreshOptions { FailureRetryMaximumSeconds = 4 }.IsValid);
    }
}
