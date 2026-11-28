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
    public void OlderSettingsWithoutWatchFoldersStillLoad()
    {
        var json = """{"schemaVersion":2,"profile":"basic","shieldMode":"audit","guardMode":"disabled","scanIntervalSeconds":3}"""u8.ToArray();
        var settings = Protocol.Parse<Settings>(json);
        settings.Validate();
        Assert.Null(settings.WatchFolders);
        Assert.Throws<InvalidDataException>(() => With([.. Enumerable.Repeat(@"D:\Uploads", 17)]).Validate());
    }
}
