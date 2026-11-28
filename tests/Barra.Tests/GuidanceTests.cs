using System.Text;
using Barra.Core;

namespace Barra.Tests;

public sealed class GuidanceTests : IDisposable
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 28, 10, 0, 0, TimeSpan.Zero);
    private readonly string state = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "BarraTests-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() => Directory.Delete(state, recursive: true);

    private static Status Snapshot(string mode = "enforce", int held = 0, string health = "online", string? issue = null,
        string applocker = "enforced") =>
        new("Windows service", health, Product.Version, "balanced", "10.0.26200", T0,
            [new("AppLocker executable rules", applocker, "Local policy registry")],
            new("not configured", null, 0, 0), new(mode, 9, 10, 0, 0, 0, held, null),
            new("disabled", 0, 0, 0, null), new("not configured", 0, 0, "detail"), new("no snapshot", null, null), issue);

    [Fact]
    public void AdministratorIsToldTheMostImportantThingFirst()
    {
        Assert.Equal(Destination.More, Guidance.Next(null, true, 0).Opens);
        Assert.Equal(Destination.Protection, Guidance.Next(Snapshot(mode: "unavailable"), true, 0).Opens);
        // A problem outranks held files, and held files outrank turning quarantine on.
        Assert.Equal(Destination.More, Guidance.Next(Snapshot(held: 3, health: "degraded", issue: "The intelligence feed could not be verified."), true, 0).Opens);
        var held = Guidance.Next(Snapshot(mode: "audit", held: 3), true, 0);
        Assert.Equal((Destination.Quarantine, "3 files are held in quarantine."), (held.Opens, held.Text));
        Assert.Equal(Destination.Protection, Guidance.Next(Snapshot(mode: "audit"), true, 0).Opens);
        Assert.Equal(Destination.Hardening, Guidance.Next(Snapshot(applocker: "not configured"), true, 0).Opens);
    }

    [Fact]
    public void WhenNothingNeedsAnyoneItSaysSo()
    {
        var fine = Guidance.Next(Snapshot(), true, 0);
        Assert.Equal((Tone.Good, Destination.None), (fine.Tone, fine.Opens));
        Assert.Null(fine.Action);
    }

    [Fact]
    public void AFlaggedFileInUseLeadsToTheFilesPage() =>
        Assert.Equal(Destination.Files, Guidance.Next(Snapshot(health: "degraded",
            issue: "A flagged file is in use by a running program. It will be quarantined when the program exits."), true, 0).Opens);

    [Fact]
    public void AStandardUserHearsOnlyAboutTheirOwnFiles()
    {
        // The computer has held files, is in audit and is not hardened: none of that is this user's to act on.
        var quiet = Guidance.Next(Snapshot(mode: "audit", held: 5, applocker: "not configured"), false, 0);
        Assert.Equal((Tone.Neutral, Destination.None), (quiet.Tone, quiet.Opens));
        Assert.Null(quiet.Action);
        Assert.Equal(Tone.Good, Guidance.Next(Snapshot(held: 5, applocker: "not configured"), false, 0).Tone);
        var own = Guidance.Next(Snapshot(held: 5), false, 2);
        Assert.Equal((Destination.Files, "2 of your files were flagged."), (own.Opens, own.Text));
        Assert.Null(Guidance.Next(null, false, 0).Action);
    }

    [Theory]
    [InlineData("overview", Destination.None)]
    [InlineData("Detections", Destination.Files)]
    [InlineData("alerts", Destination.Files)]
    [InlineData("quarantine", Destination.Quarantine)]
    [InlineData("shield", Destination.Protection)]
    [InlineData("settings", Destination.Protection)]
    [InlineData("policies", Destination.Hardening)]
    [InlineData("feed", Destination.More)]
    [InlineData("diagnostics", Destination.More)]
    [InlineData("scan", Destination.Scan)]
    public void EveryOldViewNameStillOpensAPage(string name, Destination page) => Assert.Equal(page, Guidance.Page(name));

    [Fact]
    public void AnUnknownViewNameIsRefused() => Assert.Null(Guidance.Page("nope"));

    private void Write(string json) => File.WriteAllText(SettingsStore.FilePath(state), json, new UTF8Encoding(false));

    [Fact]
    public void SavingKeepsWhatItWasNotAskedToChange()
    {
        var folder = Directory.CreateDirectory(Path.Combine(state, "uploads")).FullName.Replace(@"\", @"\\");
        Write($$"""{"schemaVersion":2,"profile":"balanced","shieldMode":"audit","guardMode":"review-only","scanIntervalSeconds":7,"watchFolders":["{{folder}}"]}""");
        var saved = SettingsStore.Save(state, "strict", "enforce", stopRunning: false);
        var read = SettingsStore.Read(state);
        Assert.Equal(saved, read with { WatchFolders = saved.WatchFolders });
        Assert.Equal(("strict", "enforce", "review-only", 7), (read.Profile, read.ShieldMode, read.GuardMode, read.ScanIntervalSeconds));
        Assert.Single(read.WatchFolders!);
        Assert.False(read.StopsRunningPrograms);
    }

    [Fact]
    public void BasicNeverEnforcesAndSwitchesProcessReviewOff()
    {
        Write("""{"schemaVersion":2,"profile":"balanced","shieldMode":"enforce","guardMode":"review-only","scanIntervalSeconds":3}""");
        Assert.Throws<InvalidOperationException>(() => SettingsStore.Save(state, "basic", "enforce", true));
        Assert.Equal("balanced", SettingsStore.Read(state).Profile); // a refused save changes nothing
        var basic = SettingsStore.Save(state, "basic", "audit", true);
        Assert.Equal(("basic", "audit", "disabled"), (basic.Profile, basic.ShieldMode, basic.GuardMode));
    }

    [Fact]
    public void WithoutASettingsFileTheDefaultsAreTheStartingPoint()
    {
        var saved = SettingsStore.Save(state, "balanced", "enforce", true);
        Assert.Equal(("balanced", "enforce", 3), (saved.Profile, saved.ShieldMode, saved.ScanIntervalSeconds));
        Assert.True(SettingsStore.Read(state).StopsRunningPrograms);
    }

    [Fact]
    public void OnlyOneChangeAtATime()
    {
        using var held = new FileStream(Path.Combine(state, "admin.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        Assert.Throws<IOException>(() => SettingsStore.Save(state, "balanced", "audit", true));
    }
}
