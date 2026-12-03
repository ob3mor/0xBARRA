using Barra.Core;

namespace Barra.Tests;

public sealed class NotificationTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 27, 10, 0, 0, TimeSpan.Zero);

    private static Status Snapshot(string mode = "enforce", long flagged = 0, long quarantined = 0, int held = 0,
        long inspected = 10, string intel = "not configured", string health = "online") =>
        new("Windows service", health, Product.Version, "balanced", "10.0.26200", T0,
            [new("Microsoft Defender", "Running", "Antivirus service state")],
            new(intel, null, 0, 0), new(mode, 9, inspected, flagged, quarantined, 0, held, null),
            new("disabled", 0, 0, 0, null), new("not configured", 0, 0, "detail"), new("no snapshot", null, null), null);

    private static NotificationGate Started(Status? first = null)
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(first ?? Snapshot(), null, T0));
        return gate;
    }

    [Fact]
    public void FilesHeldBeforeTheAgentStartedAreNotAnnounced()
    {
        var gate = Started(Snapshot(flagged: 5, quarantined: 5, held: 5));
        Assert.Null(gate.Observe(Snapshot(flagged: 5, quarantined: 5, held: 5), null, T0.AddSeconds(5)));
    }

    [Fact]
    public void OneQuarantineNotifiesWithoutNamingAFile()
    {
        var note = Started().Observe(Snapshot(flagged: 1, quarantined: 1, held: 1), null, T0.AddSeconds(5));
        Assert.NotNull(note);
        Assert.Equal(AlertLevel.Critical, note.Level);
        Assert.Equal("1 file was quarantined", note.Title);
        Assert.Contains("administrator", note.Text);
        Assert.DoesNotContain("\\", note.Title + note.Text);
        Assert.DoesNotContain(":", note.Title + note.Text);
    }

    [Fact]
    public void BurstIsMergedAndSpacedOut()
    {
        var gate = Started();
        Assert.Equal("1 file was quarantined", gate.Observe(Snapshot(flagged: 1, quarantined: 1), null, T0.AddSeconds(5))?.Title);
        // Two more polls inside the spacing window add up instead of raising two more notifications.
        Assert.Null(gate.Observe(Snapshot(flagged: 40, quarantined: 40), null, T0.AddSeconds(8)));
        Assert.Null(gate.Observe(Snapshot(flagged: 100, quarantined: 100), null, T0.AddSeconds(11)));
        Assert.Equal("99 files were quarantined", gate.Observe(Snapshot(flagged: 100, quarantined: 100), null, T0.AddSeconds(16))?.Title);
        Assert.Null(gate.Observe(Snapshot(flagged: 100, quarantined: 100), null, T0.AddSeconds(30)));
    }

    [Fact]
    public void AuditRecordsAndSettingChangesStayInTheDashboard()
    {
        var gate = Started(Snapshot(mode: "audit"));
        Assert.Null(gate.Observe(Snapshot(mode: "audit", flagged: 3), null, T0.AddSeconds(5)));
        Assert.Null(gate.Observe(Snapshot(mode: "enforce", flagged: 3), null, T0.AddSeconds(10)));
        Assert.Null(gate.Observe(Snapshot(mode: "audit", flagged: 3), null, T0.AddSeconds(15)));
    }

    [Fact]
    public void ShortSilenceDuringARestartIsNotReported()
    {
        var gate = Started(Snapshot(inspected: 500, flagged: 4, quarantined: 4, held: 4));
        Assert.Null(gate.Observe(null, "down", T0.AddSeconds(5)));
        Assert.Null(gate.Observe(null, "down", T0.AddSeconds(25)));
        // Back with counters at zero: neither an outage nor a false quarantine.
        Assert.Null(gate.Observe(Snapshot(inspected: 1, held: 4), null, T0.AddSeconds(30)));
        Assert.Null(gate.Observe(Snapshot(inspected: 2, held: 4), null, T0.AddSeconds(60)));
    }

    [Fact]
    public void LongOutageIsReportedOnceAndSoIsTheRecovery()
    {
        var gate = Started();
        Assert.Null(gate.Observe(null, "down", T0.AddSeconds(5)));
        var down = gate.Observe(null, "down", T0.AddSeconds(40));
        Assert.Equal($"{Product.DisplayName} is not running", down?.Title);
        Assert.Null(gate.Observe(null, "down", T0.AddSeconds(100)));
        var back = gate.Observe(Snapshot(), null, T0.AddSeconds(120));
        Assert.Equal($"{Product.DisplayName} is running again", back?.Title);
        Assert.Equal(AlertLevel.Info, back?.Level);
    }

    [Fact]
    public void AtSignInTheServiceGetsLongerToStart()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(null, "down", T0));
        Assert.Null(gate.Observe(null, "down", T0.AddSeconds(90)));
        Assert.NotNull(gate.Observe(null, "down", T0.AddSeconds(121)));
        // Service comes up at last: the files it already holds are still not announced.
        Assert.Equal(AlertLevel.Info, gate.Observe(Snapshot(quarantined: 2, held: 2), null, T0.AddSeconds(140))?.Level);
        Assert.Null(gate.Observe(Snapshot(quarantined: 2, held: 2), null, T0.AddSeconds(160)));
    }

    [Fact]
    public void ShieldStoppingAndFeedRejectionNotify()
    {
        var gate = Started();
        Assert.Equal("File shield is not protecting", gate.Observe(Snapshot(mode: "unavailable"), null, T0.AddSeconds(5))?.Title);
        Assert.Equal("Blocklist rejected", gate.Observe(Snapshot(mode: "unavailable", intel: "rejected"), null, T0.AddSeconds(20))?.Title);
    }

    [Fact]
    public void QuarantineIsShownBeforeOtherWaitingNotifications()
    {
        var gate = Started();
        Assert.Equal("1 file was quarantined",
            gate.Observe(Snapshot(mode: "unavailable", flagged: 1, quarantined: 1), null, T0.AddSeconds(5))?.Title);
        Assert.Equal("File shield is not protecting",
            gate.Observe(Snapshot(mode: "unavailable", flagged: 1, quarantined: 1), null, T0.AddSeconds(15))?.Title);
    }

    [Fact]
    public void PauseHoldsNotificationsAndReportsTheTotalAfterwards()
    {
        var gate = Started();
        gate.Pause(T0);
        Assert.True(gate.Paused(T0.AddMinutes(59)));
        Assert.Null(gate.Observe(Snapshot(flagged: 2, quarantined: 2), null, T0.AddMinutes(10)));
        Assert.Null(gate.Observe(Snapshot(flagged: 3, quarantined: 3), null, T0.AddMinutes(59)));
        Assert.False(gate.Paused(T0.AddMinutes(61)));
        Assert.Equal("3 files were quarantined", gate.Observe(Snapshot(flagged: 3, quarantined: 3), null, T0.AddMinutes(61))?.Title);
    }

    [Fact]
    public void ResumeEndsAPauseAtOnce()
    {
        var gate = Started();
        gate.Pause(T0);
        gate.Resume();
        Assert.NotNull(gate.Observe(Snapshot(flagged: 1, quarantined: 1), null, T0.AddSeconds(5)));
    }

    private static Detection Taken(long sequence, string name, string folder = "Downloads", string reason = "Name ends in .pdf.exe") =>
        new(sequence, T0, name, folder, "suspicious", "quarantined", reason);

    [Fact]
    public void AQuarantineOfTheUsersOwnFileIsNamed()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var note = gate.Observe(Snapshot(flagged: 1, quarantined: 1, held: 1), null, T0.AddSeconds(5), [Taken(1, "invoice.pdf.exe")]);
        Assert.Equal("invoice.pdf.exe was quarantined", note?.Title);
        Assert.Equal("Taken from Downloads. Name ends in .pdf.exe. Ask an administrator if you need it back.", note?.Text);
        Assert.DoesNotContain("\\", note!.Title + note.Text); // a name and a folder label, never a path
        Assert.Null(gate.Observe(Snapshot(flagged: 1, quarantined: 1, held: 1), null, T0.AddSeconds(30), []));
    }

    [Fact]
    public void AnotherUsersQuarantineRaisesNothingOnceTheServiceListsDetections()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        // The computer-wide counter moved, and the service listed nothing for this user.
        Assert.Null(gate.Observe(Snapshot(flagged: 3, quarantined: 3, held: 3), null, T0.AddSeconds(5), []));
        Assert.Null(gate.Observe(Snapshot(flagged: 3, quarantined: 3, held: 3), null, T0.AddSeconds(30), []));
    }

    [Fact]
    public void SeveralNamedFilesBecomeOneNotification()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var note = gate.Observe(Snapshot(flagged: 4, quarantined: 4), null, T0.AddSeconds(5),
            [Taken(1, "a.pdf.exe"), Taken(2, "b.jpg.exe"), Taken(3, "c.docx.exe"), Taken(4, "d.exe")]);
        Assert.Equal("4 files were quarantined", note?.Title);
        Assert.Equal("a.pdf.exe, b.jpg.exe and 2 more. Ask an administrator if you need one back.", note?.Text);
    }

    [Fact]
    public void ALongNameMovesIntoTheTextAndBothFitWhatWindowsShows()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var name = DetectionLog.CleanName(new string('n', 200) + ".pdf.exe");
        var note = gate.Observe(Snapshot(flagged: 1, quarantined: 1), null, T0.AddSeconds(5),
            [Taken(1, name, "Public Desktop", new string('r', 120))]);
        Assert.Equal("A file was quarantined", note?.Title);
        Assert.StartsWith(name + ". Taken from Public Desktop.", note!.Text);
        Assert.True(note.Title.Length <= 63 && note.Text.Length <= 255, $"text is {note.Text.Length} characters");
    }

    [Fact]
    public void AProgramThatWasStoppedIsAnnouncedAsStopped()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var stopped = new Detection(1, T0, "invoice.pdf.exe", "Downloads", "suspicious", "stopped", "Name ends in .pdf.exe");
        var note = gate.Observe(Snapshot(flagged: 1, quarantined: 1), null, T0.AddSeconds(5), [stopped]);
        Assert.Equal("invoice.pdf.exe was stopped and quarantined", note?.Title);
        Assert.StartsWith("It was running and has been stopped. Taken from Downloads.", note!.Text);
        Assert.True(note.Title.Length <= 63 && note.Text.Length <= 255);

        var many = gate.Observe(Snapshot(flagged: 3, quarantined: 3), null, T0.AddSeconds(30),
            [stopped with { Sequence = 2, Name = "a.pdf.exe" }, Taken(3, "b.pdf.exe")]);
        Assert.Equal("2 files were quarantined", many?.Title);
        Assert.Contains("1 of them were running and were stopped", many!.Text);
    }

    [Fact]
    public void AFlaggedProgramThatIsStillRunningIsAnnouncedAndThenItsQuarantine()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var running = new Detection(1, T0, "scan-report.pdf.exe", "Downloads", "suspicious", "in use", "Name ends in .pdf.exe");
        var note = gate.Observe(Snapshot(flagged: 1, health: "degraded"), null, T0.AddSeconds(5), [running]);
        Assert.Equal("scan-report.pdf.exe is still running", note?.Title);
        Assert.Equal(AlertLevel.Critical, note?.Level);
        Assert.Contains("when it exits", note!.Text);
        var taken = gate.Observe(Snapshot(flagged: 1, quarantined: 1), null, T0.AddSeconds(60), [Taken(2, "scan-report.pdf.exe")]);
        Assert.Equal("scan-report.pdf.exe was quarantined", taken?.Title);
    }

    [Fact]
    public void ADeceptiveFileRenamedWhereItIsIsAnnouncedByName()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var renamed = new Detection(1, T0, "holiday-film.mp4.exe", "Downloads", "suspicious", "renamed", "Name ends in .mp4.exe");
        var note = gate.Observe(Snapshot(flagged: 1), null, T0.AddSeconds(5), [renamed]);
        Assert.Equal("holiday-film.mp4.exe was blocked", note?.Title);
        Assert.Equal(AlertLevel.Critical, note?.Level);
        Assert.Contains("renamed in Downloads", note!.Text);

        var longName = renamed with { Sequence = 2, Name = new string('a', 60) + ".pdf.exe" };
        var other = gate.Observe(Snapshot(flagged: 2), null, T0.AddSeconds(60), [longName]);
        Assert.Equal("A deceptive file was blocked", other?.Title);
        Assert.StartsWith(longName.Name, other!.Text);
        Assert.True(other.Text.Length <= 255);
    }

    [Fact]
    public void RecordedOnlyDetectionsAndPausedNamesBehaveLikeCounts()
    {
        var gate = new NotificationGate();
        Assert.Null(gate.Observe(Snapshot(), null, T0, []));
        var recorded = new Detection(1, T0, "notes.pdf.exe", "Downloads", "suspicious", "recorded", "Name ends in .pdf.exe");
        Assert.Null(gate.Observe(Snapshot(flagged: 1), null, T0.AddSeconds(5), [recorded]));
        gate.Pause(T0.AddSeconds(5));
        Assert.Null(gate.Observe(Snapshot(flagged: 2, quarantined: 1), null, T0.AddMinutes(10), [Taken(2, "x.pdf.exe")]));
        Assert.Equal("x.pdf.exe was quarantined", gate.Observe(Snapshot(flagged: 2, quarantined: 1), null, T0.AddMinutes(70), [])?.Title);
    }

    [Theory]
    [InlineData("enforce", "online", 2, "Online · enforcing · 2 held")]
    [InlineData("audit", "online", 0, "Online · audit only · 0 held")]
    [InlineData("unavailable", "degraded", 0, "Degraded · shield unavailable · 0 held")]
    public void DescribeFitsATooltip(string mode, string health, int held, string expected) =>
        Assert.Equal(expected, NotificationGate.Describe(Snapshot(mode: mode, health: health, held: held)));

    [Fact]
    public void DescribeWithoutASnapshot() => Assert.Equal("Service not answering", NotificationGate.Describe(null));
}
