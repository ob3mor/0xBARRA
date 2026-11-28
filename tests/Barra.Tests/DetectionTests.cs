using System.Text;
using System.Text.Json;
using Barra.Core;

namespace Barra.Tests;

public sealed class DetectionTests
{
    private const string Alice = "S-1-5-21-1-2-3-1001", Bob = "S-1-5-21-1-2-3-1002";
    private static readonly DateTimeOffset T0 = new(2026, 11, 27, 10, 0, 0, TimeSpan.Zero);

    private static DetectionLog Log()
    {
        var log = new DetectionLog();
        log.Add(Alice, T0, "invoice.pdf.exe", "Downloads", "suspicious", "quarantined", "Name ends in .pdf.exe");
        log.Add(Bob, T0, "bobs-setup.exe", "Desktop", "suspicious", "quarantined", "Downloaded from the internet without a trusted signature");
        log.Add(DetectionLog.Everyone, T0, "shared.jpg.exe", "Public Desktop", "block", "quarantined", "Windows program stored with a .jpg name");
        log.Add(null, T0, "upload.docx.exe", "Uploads", "suspicious", "quarantined", "Name ends in .docx.exe");
        return log;
    }

    [Fact]
    public void AUserSeesTheirOwnFilesAndSharedOnesAndNobodyElses()
    {
        var (items, latest) = Log().Read(Alice, administrator: false, after: 0);
        Assert.Equal(["invoice.pdf.exe", "shared.jpg.exe"], items.Select(item => item.Name));
        Assert.Equal(["Downloads", "Public Desktop"], items.Select(item => item.Folder));
        // The cursor moves past the entries this caller was not shown.
        Assert.True(latest > items[^1].Sequence);
        Assert.Empty(Log().Read(Alice, false, long.MaxValue).Items);
    }

    [Fact]
    public void SidComparisonIgnoresCaseAndAnUnknownCallerSeesOnlySharedFiles()
    {
        Assert.Contains(Log().Read(Alice.ToLowerInvariant(), false, 0).Items, item => item.Name == "invoice.pdf.exe");
        Assert.Equal(["shared.jpg.exe"], Log().Read(null, false, 0).Items.Select(item => item.Name));
        Assert.Equal(["shared.jpg.exe"], Log().Read("S-1-5-21-9-9-9-1001", false, 0).Items.Select(item => item.Name));
    }

    [Fact]
    public void AnElevatedAdministratorSeesEverything()
    {
        Assert.Equal(4, Log().Read(Bob, administrator: true, after: 0).Items.Length);
    }

    [Fact]
    public void OnlyNewerEntriesAreReturnedAndAtMostOneReplyFull()
    {
        var log = Log();
        var first = log.Read(Alice, false, 0);
        Assert.Empty(log.Read(Alice, false, first.Latest).Items);
        for (int i = 0; i < 50; i++)
            log.Add(Alice, T0, $"file{i:d2}.pdf.exe", "Downloads", "suspicious", "quarantined", "");
        var next = log.Read(Alice, false, first.Latest);
        Assert.Equal(DetectionLog.PerReply, next.Items.Length);
        Assert.Equal("file49.pdf.exe", next.Items[^1].Name); // the newest ones are kept when there are too many
        Assert.True(next.Items.Zip(next.Items.Skip(1)).All(pair => pair.First.Sequence < pair.Second.Sequence));
    }

    [Fact]
    public void LogIsBoundedAndSequencesNeverRepeatAcrossInstances()
    {
        var log = new DetectionLog();
        for (int i = 0; i < DetectionLog.Capacity + 100; i++)
            log.Add(Alice, T0, $"f{i}.exe", "Downloads", "block", "quarantined", "");
        Assert.Equal(DetectionLog.PerReply, log.Read(Alice, false, 0).Items.Length);
        // A restarted service starts a new log. Its numbers must still be above a cursor from before.
        var before = new DetectionLog().Read(null, false, 0).Latest;
        Thread.Sleep(20);
        Assert.True(new DetectionLog().Read(null, false, 0).Latest > before);
    }

    [Fact]
    public void AFileThatIsOnlyRecordedIsListedOnceHoweverOftenItIsInspected()
    {
        var log = new DetectionLog();
        for (int i = 0; i < 5; i++)
            log.Add(Alice, T0, "notes.pdf.exe", "Downloads", "suspicious", "recorded", "Name ends in .pdf.exe");
        log.Add(Alice, T0, "notes.pdf.exe", "Downloads", "suspicious", "quarantined", "Name ends in .pdf.exe");
        log.Add(Alice, T0, "notes.pdf.exe", "Downloads", "suspicious", "quarantined", "Name ends in .pdf.exe");
        Assert.Equal(["recorded", "quarantined", "quarantined"], log.Read(Alice, false, 0).Items.Select(item => item.Action));
    }

    [Theory]
    [InlineData("annual‮fdp.exe", "annualfdp.exe")]              // right-to-left override: shown in stored order
    [InlineData("a‏b⁦c⁩d؜e.exe", "abcde.exe")]
    [InlineData("line\r\nbreak\t.exe", "linebreak.exe")]
    [InlineData("  spaced.exe  ", "spaced.exe")]
    public void NamesAreShownWithoutControlOrDirectionCharacters(string stored, string shown) =>
        Assert.Equal(shown, DetectionLog.CleanName(stored));

    [Fact]
    public void ALongNameKeepsItsStartAndItsRealExtension()
    {
        var shown = DetectionLog.CleanName(new string('a', 300) + ".pdf.exe");
        Assert.Equal(DetectionLog.NameLength, shown.Length);
        Assert.StartsWith("aaaa", shown);
        Assert.EndsWith(".pdf.exe", shown);
        Assert.Contains("…", shown);
    }

    [Fact]
    public void RequestAndReplyWithoutTheNewMembersAreUnchangedOnTheWire()
    {
        var id = Guid.NewGuid();
        var request = JsonSerializer.Serialize(new Request(Product.SchemaVersion, id, "status"), Protocol.Json);
        Assert.DoesNotContain("after", request);
        var reply = JsonSerializer.Serialize(new Reply(Product.SchemaVersion, id, null, "Unsupported request."), Protocol.Json);
        Assert.DoesNotContain("detections", reply);
        Assert.DoesNotContain("latest", reply);
        // What a client or service from before this change sends still parses.
        Assert.Null(Protocol.Parse<Request>(Encoding.UTF8.GetBytes(request)).After);
        Assert.Null(Protocol.Parse<Reply>(Encoding.UTF8.GetBytes(reply)).Detections);
    }

    [Fact]
    public void RequestAndReplyCarryTheNewMembersWhenSet()
    {
        var id = Guid.NewGuid();
        var request = Protocol.Parse<Request>(JsonSerializer.SerializeToUtf8Bytes(
            new Request(Product.SchemaVersion, id, "status", 42), Protocol.Json));
        Assert.Equal(42, request.After);
        var (items, latest) = Log().Read(Alice, false, 0);
        var reply = Protocol.Parse<Reply>(JsonSerializer.SerializeToUtf8Bytes(
            new Reply(Product.SchemaVersion, id, null, null, items, latest), Protocol.Json));
        Assert.Equal(items, reply.Detections);
        Assert.Equal(latest, reply.Latest);
        Assert.True(JsonSerializer.SerializeToUtf8Bytes(reply, Protocol.Json).Length < 65536);
    }
}
