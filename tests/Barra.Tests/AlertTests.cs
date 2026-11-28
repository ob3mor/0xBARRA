using Barra.Core;

namespace Barra.Tests;

public sealed class AlertTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 27, 10, 0, 0, TimeSpan.Zero);

    private static Status Snapshot(string mode = "enforce", long inspected = 10, long flagged = 0, long quarantined = 0,
        int held = 0, int roots = 9, string health = "online", string profile = "balanced", string intel = "not configured",
        string firewall = "not configured", long matches = 0, string? issue = null, Control[]? controls = null) =>
        new("Windows service", health, Product.Version, profile, "10.0.26200", T0,
            controls ?? [new("Microsoft Defender", "Running", "Antivirus service state")],
            new(intel, null, 0, 0), new(mode, roots, inspected, flagged, quarantined, 0, held, null),
            new("disabled", 0, 0, matches, null), new(firewall, 0, 0, "detail"), new("no snapshot", null, null), issue);

    private static IReadOnlyList<Alert> Step(Status before, Status after)
    {
        var feed = new AlertFeed();
        feed.Observe(before, null, T0);
        return feed.Observe(after, null, T0.AddSeconds(3));
    }

    [Fact]
    public void FirstSnapshotIsTheBaseline()
    {
        var feed = new AlertFeed();
        Assert.Empty(feed.Observe(Snapshot(quarantined: 4, held: 4), null, T0));
        Assert.Empty(feed.Observe(Snapshot(quarantined: 4, held: 4), null, T0.AddSeconds(3)));
        Assert.Equal(0, feed.Unread);
    }

    [Fact]
    public void QuarantineRaisesOneCriticalAlertWithCountsOnly()
    {
        var alert = Assert.Single(Step(Snapshot(flagged: 1, quarantined: 1, held: 1),
            Snapshot(inspected: 20, flagged: 3, quarantined: 3, held: 3)));
        Assert.Equal(AlertLevel.Critical, alert.Level);
        Assert.Equal("2 files quarantined", alert.Title);
        Assert.Contains("quarantine list", alert.Detail);
        Assert.DoesNotContain("\\", alert.Detail); // counts only, never a path
    }

    [Fact]
    public void RecordedFilesAreSeparatedFromQuarantinedOnes()
    {
        var alerts = Step(Snapshot(), Snapshot(flagged: 3, quarantined: 1, held: 1));
        Assert.Equal(["1 file quarantined", "2 suspicious files recorded"], alerts.Select(a => a.Title));
        Assert.Contains("balanced profile", alerts[1].Detail);
    }

    [Fact]
    public void AuditModeSaysTheFileWasLeftInPlace()
    {
        var alert = Assert.Single(Step(Snapshot(mode: "audit"), Snapshot(mode: "audit", flagged: 1)));
        Assert.Equal(AlertLevel.Warning, alert.Level);
        Assert.Contains("Audit mode", alert.Detail);
    }

    [Fact]
    public void RestartResetsCountersWithoutFalseAlerts()
    {
        var alert = Assert.Single(Step(Snapshot(inspected: 500, flagged: 9, quarantined: 9, held: 9),
            Snapshot(inspected: 2, held: 9)));
        Assert.Equal("Service restarted", alert.Title);
    }

    [Fact]
    public void ReleaseFromQuarantineIsReported()
    {
        var alert = Assert.Single(Step(Snapshot(held: 3), Snapshot(held: 1)));
        Assert.Equal("2 files released from quarantine", alert.Title);
    }

    [Fact]
    public void LosingAndRegainingTheServiceRaisesEachOnce()
    {
        var feed = new AlertFeed();
        feed.Observe(Snapshot(), null, T0);
        var lost = Assert.Single(feed.Observe(null, "No current response from the local service.", T0.AddSeconds(3)));
        Assert.Equal(AlertLevel.Critical, lost.Level);
        Assert.Empty(feed.Observe(null, "still down", T0.AddSeconds(6)));
        var back = feed.Observe(Snapshot(flagged: 1, quarantined: 1, held: 1), null, T0.AddSeconds(9));
        Assert.Equal(["Service connected", "1 file quarantined"], back.Select(a => a.Title));
        Assert.Equal(3, feed.Unread);
        Assert.Equal("1 file quarantined", feed.Items[0].Title);
    }

    [Fact]
    public void StartingDisconnectedOnlyReportsTheConnection()
    {
        var feed = new AlertFeed();
        feed.Observe(null, "down", T0);
        Assert.Equal("Service connected", Assert.Single(feed.Observe(Snapshot(), null, T0.AddSeconds(3))).Title);
    }

    [Theory]
    [InlineData("enforce", "audit", AlertLevel.Warning)]
    [InlineData("audit", "enforce", AlertLevel.Info)]
    [InlineData("starting", "audit", AlertLevel.Info)]
    [InlineData("enforce", "unavailable", AlertLevel.Critical)]
    public void ShieldModeChangesAreGraded(string before, string after, AlertLevel level) =>
        Assert.Equal(level, Assert.Single(Step(Snapshot(mode: before), Snapshot(mode: after))).Level);

    [Fact]
    public void HealthFeedFirewallAndControlChangesAreReported()
    {
        var before = Snapshot(controls: [new("SmartScreen", "warn", "Policy")]);
        var after = Snapshot(health: "degraded", issue: "Settings could not be verified.", intel: "rejected",
            firewall: "drift", controls: [new("SmartScreen", "off", "Policy")]);
        var alerts = Step(before, after);
        Assert.Equal(["Service degraded", "Intelligence feed rejected", "Firewall drift", "SmartScreen changed"],
            alerts.Select(a => a.Title));
        Assert.Equal("Settings could not be verified.", alerts[0].Detail);
        Assert.Equal(AlertLevel.Warning, alerts[3].Level);
        Assert.Equal("warn → off", alerts[3].Detail);
    }

    [Fact]
    public void FeedKeepsTheNewestAlertsUpToCapacity()
    {
        var feed = new AlertFeed();
        feed.Observe(Snapshot(), null, T0);
        for (int i = 1; i <= AlertFeed.Capacity + 10; i++)
            feed.Observe(Snapshot(flagged: i, quarantined: i, held: i), null, T0.AddSeconds(i));
        Assert.Equal(AlertFeed.Capacity, feed.Items.Count);
        Assert.Equal(AlertFeed.Capacity, feed.Unread);
        Assert.Equal(T0.AddSeconds(AlertFeed.Capacity + 10), feed.Items[0].At);
        feed.MarkRead();
        Assert.Equal(0, feed.Unread);
    }

    [Theory]
    [InlineData("AppLocker executable rules", "enforced", Tone.Good)]
    [InlineData("AppLocker executable rules", "audit only", Tone.Caution)]
    [InlineData("Attack surface reduction", "9 block, 0 audit", Tone.Good)]
    [InlineData("Attack surface reduction", "0 block, 9 audit", Tone.Caution)]
    [InlineData("Attack surface reduction", "no rules", Tone.Caution)]
    [InlineData("Windows Script Host", "disabled", Tone.Good)]
    [InlineData("Windows Script Host", "enabled", Tone.Caution)]
    [InlineData("Microsoft Defender", "Stopped", Tone.Bad)]
    [InlineData("Defender real-time protection", "on", Tone.Good)]
    [InlineData("SmartScreen", "off by policy", Tone.Bad)]
    [InlineData("User Account Control", "Windows default", Tone.Good)]
    [InlineData("App Control", "tool detected", Tone.Neutral)]
    [InlineData("Windows Firewall", "unknown", Tone.Neutral)]
    public void PostureRatesControlReadings(string name, string state, Tone tone) =>
        Assert.Equal(tone, Posture.Assess(new Control(name, state, "")));

    [Fact]
    public void PostureSummaryIgnoresUnratedControls()
    {
        var summary = Posture.Summarize([new("Microsoft Defender", "Running", ""), new("SmartScreen", "off", ""),
            new("AutoRun", "Windows default", ""), new("App Control", "tool detected", "")]);
        Assert.Equal((1, 3, 1), summary);
    }
}
