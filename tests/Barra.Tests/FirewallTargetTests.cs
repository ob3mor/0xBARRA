using Barra.Core;

namespace Barra.Tests;

public sealed class FirewallTargetTests
{
    // The range form is what the firewall COM interface returned on Windows 11 build 26200 for a rule
    // created with a single address. Not recognising it made the service report a healthy rule as drift.
    [Theory]
    [InlineData("203.0.113.77-203.0.113.77", "203.0.113.77")]
    [InlineData("203.0.113.77", "203.0.113.77")]
    [InlineData("203.0.113.77/32", "203.0.113.77")]
    [InlineData("203.0.113.77/255.255.255.255", "203.0.113.77")]
    [InlineData("203.0.113.64/28", "203.0.113.64/28")]
    [InlineData("203.0.113.64/255.255.255.240", "203.0.113.64/28")]
    [InlineData("203.0.113.64-203.0.113.79", "203.0.113.64/28")]
    [InlineData(" 203.0.113.77 ", "203.0.113.77")]
    public void EveryFormWindowsReportsIsRecognized(string reported, string approved) =>
        Assert.True(Intelligence.SameFirewallTarget(reported, approved));

    [Theory]
    [InlineData("203.0.113.78", "203.0.113.77")]
    [InlineData("203.0.113.77-203.0.113.78", "203.0.113.77")]
    [InlineData("203.0.113.64/27", "203.0.113.64/28")]
    [InlineData("203.0.113.64-203.0.113.80", "203.0.113.64/28")]
    [InlineData("203.0.113.64/255.255.0.240", "203.0.113.64/28")]
    [InlineData("203.0.113.77,198.51.100.1", "203.0.113.77")]
    [InlineData("*", "203.0.113.77")]
    [InlineData("", "203.0.113.77")]
    [InlineData(null, "203.0.113.77")]
    [InlineData("2001:db8::1", "203.0.113.77")]
    public void AWiderOrDifferentAddressIsNotOwned(string? reported, string approved) =>
        Assert.False(Intelligence.SameFirewallTarget(reported, approved));
}

public sealed class WatchFolderSettingsTests
{
    private static Settings With(params string[] folders) => new(2, "balanced", "enforce", "disabled", 3, folders);

    [Theory]
    [InlineData(@"D:\Uploads")]
    [InlineData(@"E:\Shares\Public\Incoming")]
    [InlineData(@"C:\inetpub\ftproot")]
    [InlineData(@"D:\Team~Files\In.coming")]
    // Spellings that hide where a folder is. A settings file with one loaded in 5.0.0 and must still load:
    // rejecting the file would put the whole shield back to its defaults. The service refuses the folder
    // itself by its real location, see AFolderIsJudgedByWhereItReallyIs.
    [InlineData(@"D:\Uploads\INCOMI~2")]
    [InlineData(@"C:\PROGRA~1\Common Files")]
    public void LocalDataFoldersAreAccepted(string folder) => With(folder).Validate();

    [Theory]
    [InlineData(@"C:\Windows\Temp")]
    [InlineData(@"C:\Program Files\App")]
    [InlineData(@"C:\Program Files (x86)\App")]
    [InlineData(@"C:\ProgramData\App")]
    [InlineData(@"\\server\share")]
    [InlineData(@"D:\Uploads\..\Windows")]
    [InlineData(@"Uploads")]
    [InlineData(@"D:")]
    [InlineData("D:/Uploads")]
    public void SystemRemoteAndRelativeFoldersAreRefused(string folder) =>
        Assert.Throws<InvalidDataException>(() => With(folder).Validate());

    [Fact]
    public void AFolderIsJudgedByWhereItReallyIs()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        Assert.True(Settings.InsideSystemFolder(windows));
        Assert.True(Settings.InsideSystemFolder(Path.Combine(windows, "System32")));
        Assert.True(Settings.InsideSystemFolder(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)));
        Assert.True(Settings.InsideSystemFolder(@"Q:\Program Files (x86)\App"));
        Assert.False(Settings.InsideSystemFolder(@"D:\Uploads"));
        Assert.False(Settings.InsideSystemFolder(@"C:\WindowsApps-backup"));

        // The same folders, spelled so that the text does not show it. Short names can be switched off on a
        // volume, and then that spelling names nothing.
        var programs = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        Assert.True(Settings.InsideSystemFolder(NativeFiles.ResolveDirectory(windows + @".\System32")!));
        var shortName = Path.Combine(Path.GetPathRoot(programs)!, "PROGRA~1");
        if (NativeFiles.ResolveDirectory(shortName) is { } real)
            Assert.True(Settings.InsideSystemFolder(real));
    }

    [Fact]
    public void OlderSettingsWithoutWatchFoldersStillLoad()
    {
        var json = """{"schemaVersion":2,"profile":"basic","shieldMode":"audit","guardMode":"disabled","scanIntervalSeconds":3}"""u8.ToArray();
        var settings = Protocol.Parse<Settings>(json);
        settings.Validate();
        Assert.Null(settings.WatchFolders);
        Assert.Throws<InvalidDataException>(() => With([.. Enumerable.Repeat(@"D:\Uploads", 17)]).Validate());
    }
}

public sealed class WorkOrderTests
{
    private static readonly DateTime T0 = new(2026, 12, 3, 9, 0, 0, DateTimeKind.Utc);

    [Fact]
    public void AFloodInOneFolderDoesNotHoldBackAnotherFolder()
    {
        var flood = Enumerable.Range(0, 500).Select(i => (Folder: @"C:\Users\a\Downloads", Since: T0.AddMilliseconds(i), Name: $"a{i}"));
        var late = (Folder: @"C:\Users\b\Desktop", Since: T0.AddSeconds(30), Name: "b0");
        var next = WorkOrder.Next(flood.Append(late).Reverse(), item => item.Folder, item => item.Since, 24);

        Assert.Equal(24, next.Count);
        Assert.Equal("a0", next[0].Name);
        Assert.Equal("b0", next[1].Name);
        Assert.Equal(Enumerable.Range(0, 23).Select(i => $"a{i}"), next.Where(item => item.Name[0] == 'a').Select(item => item.Name));
    }

    [Fact]
    public void WithinAFolderTheLongestWaitingFileGoesFirst()
    {
        var items = new[] { 5, 1, 4, 2, 3 }.Select(i => (Folder: "f", Since: T0.AddSeconds(i), Name: i));
        Assert.Equal([1, 2, 3], WorkOrder.Next(items, item => item.Folder, item => item.Since, 3).Select(item => item.Name));
        Assert.Empty(WorkOrder.Next(items.Take(0), item => item.Folder, item => item.Since, 3));
        Assert.Equal(5, WorkOrder.Next(items, item => item.Folder, item => item.Since, 24).Count);
    }
}

public sealed class ProfileFolderTests : IDisposable
{
    private readonly string home = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "BarraTests-" + Guid.NewGuid().ToString("N"))).FullName;

    public void Dispose() => Directory.Delete(home, recursive: true);

    [Fact]
    public void WorkAndPersonalOneDriveFoldersAreIncluded()
    {
        Directory.CreateDirectory(Path.Combine(home, "OneDrive", "Desktop"));
        Directory.CreateDirectory(Path.Combine(home, "OneDrive - Contoso", "Documents"));
        Directory.CreateDirectory(Path.Combine(home, "Dropbox", "Desktop"));

        var folders = ProfileFolders.Of(home);
        Assert.Contains(Path.Combine(home, "Downloads"), folders);
        Assert.Contains(Path.Combine(home, @"AppData\Local\Temp"), folders);
        Assert.Contains(Path.Combine(home, @"OneDrive\Desktop"), folders);
        Assert.Contains(Path.Combine(home, @"OneDrive - Contoso\Desktop"), folders);
        Assert.Contains(Path.Combine(home, @"OneDrive - Contoso\Documents"), folders);
        Assert.DoesNotContain(folders, folder => folder.Contains("Dropbox", StringComparison.Ordinal));

        // A profile cannot add watched folders without end.
        for (int i = 0; i < 40; i++)
            Directory.CreateDirectory(Path.Combine(home, $"OneDrive - {i:D2}"));
        Assert.True(ProfileFolders.Of(home).Count <= 5 + 2 * 8);
        Assert.Equal(5, ProfileFolders.Of(Path.Combine(home, "missing")).Count);
    }
}
