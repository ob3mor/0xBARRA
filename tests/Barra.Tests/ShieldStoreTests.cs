using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Barra.Core;

namespace Barra.Tests;

/// <summary>
/// Real file operations inside one temporary folder per test. Samples are inert: plain text with a deceptive
/// name, or a header that parses as a program and contains no code.
/// </summary>
public sealed class ShieldStoreTests : IDisposable
{
    private static readonly IReadOnlySet<string> None = new HashSet<string>();
    private static readonly byte[] Text = "0xBARRA synthetic sample"u8.ToArray();
    private readonly string sandbox = Directory.CreateDirectory(
        Path.Combine(Path.GetTempPath(), "BarraTests-" + Guid.NewGuid().ToString("N"))).FullName;
    private readonly string watch, root;
    private readonly ShieldStore store;
    private readonly FileShield shield;

    public ShieldStoreTests()
    {
        watch = Directory.CreateDirectory(Path.Combine(sandbox, "watch")).FullName;
        root = NativeFiles.ResolveDirectory(watch) ?? throw new InvalidOperationException("Temporary folder is behind a link.");
        store = new ShieldStore(Directory.CreateDirectory(Path.Combine(sandbox, "state")).FullName);
        shield = new FileShield(store);
    }

    public void Dispose() => Directory.Delete(sandbox, recursive: true);

    [Fact]
    public void StrictQuarantinesThenRestoreAllowlistsTheFile()
    {
        var path = Drop("invoice.pdf.exe", Text);
        var taken = shield.Process(path, root, new("enforce", "strict", None));

        Assert.Equal(ShieldAction.Quarantine, taken!.Action);
        Assert.False(File.Exists(path));
        var receipt = Assert.Single(store.List());
        Assert.Equal(("held", taken.Quarantine, Convert.ToHexStringLower(SHA256.HashData(Text))),
            (receipt.State, receipt.Id, receipt.Sha256));
        Assert.Contains("double-extension", receipt.Findings);
        Assert.Equal(1, store.HeldCount);
        Assert.Equal("quarantine", Assert.Single(store.Journal(10)).Action);

        Assert.Equal("restored", store.Restore(receipt.Id).State);
        Assert.Equal(Text, File.ReadAllBytes(path));
        Assert.Equal(0, store.HeldCount);
        Assert.Contains(receipt.Sha256, store.Allowed());

        var again = shield.Process(path, root, new("enforce", "strict", None));
        Assert.Equal((ShieldAction.None, "allowlisted"), (again!.Action, Assert.Single(again.Verdict.Findings).Code));
        Assert.True(File.Exists(path));
        Assert.Throws<InvalidOperationException>(() => store.Restore(receipt.Id));
    }

    [Fact]
    public void AuditRecordsOnceAndLeavesTheFile()
    {
        var path = Drop("invoice.pdf.exe", Text);
        for (int i = 0; i < 3; i++)
            Assert.Equal(ShieldAction.Record, shield.Process(path, root, new("audit", "strict", None))!.Action);
        Assert.True(File.Exists(path));
        Assert.Empty(store.List());
        Assert.Equal("audit", Assert.Single(store.Journal(10)).Action);
    }

    [Fact]
    public void BalancedTakesOnlyBlockLevelFiles()
    {
        var suspicious = Drop("invoice.pdf.exe", Text);
        var masquerade = Drop("photo.jpg", InspectorTests.Program());
        var context = new ShieldContext("enforce", "balanced", None);

        Assert.Equal(ShieldAction.Record, shield.Process(suspicious, root, context)!.Action);
        Assert.Equal(ShieldAction.Quarantine, shield.Process(masquerade, root, context)!.Action);
        Assert.True(File.Exists(suspicious));
        Assert.False(File.Exists(masquerade));
    }

    [Fact]
    public void SignedFeedHashIsQuarantinedWhateverTheName()
    {
        var path = Drop("tool.exe", InspectorTests.Program());
        var listed = new HashSet<string> { Convert.ToHexStringLower(SHA256.HashData(InspectorTests.Program())) };
        Assert.Null(shield.Process(Drop("readme.md", Text), root, new("enforce", "strict", listed)));
        Assert.Equal(ShieldAction.None, shield.Process(path, root, new("enforce", "balanced", None))!.Action);
        Assert.Equal(ShieldAction.Quarantine, shield.Process(path, root, new("enforce", "balanced", listed))!.Action);
        Assert.Equal(["feed-hash"], Assert.Single(store.List()).Findings);
    }

    [Fact]
    public void MarkOfTheWebIsReadScoredAndRestored()
    {
        var path = Drop("tool.exe", InspectorTests.Program());
        NativeFiles.WriteZone(path, 3);

        var inspection = FileShield.Inspect(path, root)!;
        Assert.Equal(3, inspection.ZoneId);
        Assert.Contains(inspection.Verdict.Findings, f => f.Code == "internet-unsigned");

        var held = shield.Process(path, root, new("enforce", "strict", None))!;
        store.Restore(held.Quarantine!.Value);
        Assert.Equal(3, NativeFiles.ReadZone(path));
    }

    [Fact]
    public void FolderLinkIsNeitherFollowedNorWatched()
    {
        var outside = Directory.CreateDirectory(Path.Combine(sandbox, "outside")).FullName;
        var victim = Path.Combine(outside, "invoice.pdf.exe");
        File.WriteAllBytes(victim, Text);
        var link = Path.Combine(watch, "link");
        using (var mklink = Process.Start(new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", link, outside])
            { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!)
        {
            mklink.WaitForExit();
            Assert.Equal(0, mklink.ExitCode);
        }

        try
        {
            Assert.Null(shield.Process(Path.Combine(link, "invoice.pdf.exe"), root, new("enforce", "strict", None)));
            Assert.True(File.Exists(victim));
            Assert.Null(NativeFiles.ResolveDirectory(link));
            Assert.Null(NativeFiles.ResolveDirectory(Path.Combine(link, "missing")));
            Assert.Throws<IOException>(() => NativeFiles.CreateVerified(Path.Combine(link, "restored.exe")).Dispose());
            Assert.False(File.Exists(Path.Combine(outside, "restored.exe")));
        }
        finally
        {
            Directory.Delete(link);
        }
    }

    [Fact]
    public void RestoreNeverOverwritesAndDetectsATamperedCopy()
    {
        var path = Drop("invoice.pdf.exe", Text);
        var id = shield.Process(path, root, new("enforce", "strict", None))!.Quarantine!.Value;

        File.WriteAllText(path, "a newer file with the same name");
        Assert.Throws<IOException>(() => store.Restore(id));
        Assert.Equal("a newer file with the same name", File.ReadAllText(path));
        Assert.Equal(1, store.HeldCount);

        File.Delete(path);
        var blob = Directory.GetFiles(Path.Combine(sandbox, "state", "shield", "quarantine"), "*.bin").Single();
        File.AppendAllText(blob, "tampered");
        Assert.Throws<InvalidDataException>(() => store.Restore(id));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void SameFileArrivingAgainIsQuarantinedAndRecordedAgain()
    {
        var context = new ShieldContext("enforce", "strict", None);
        var first = shield.Process(Drop("invoice.pdf.exe", Text), root, context)!;
        var second = shield.Process(Drop("invoice.pdf.exe", Text), root, context)!;
        Assert.NotNull(first.Quarantine);
        Assert.NotNull(second.Quarantine);
        Assert.NotEqual(first.Quarantine, second.Quarantine);
        Assert.Equal(2, store.Journal(10).Count(entry => entry.Action == "quarantine"));
    }

    [Fact]
    public void RestoreToAnotherFolderWhenTheOriginalIsGone()
    {
        var folder = Directory.CreateDirectory(Path.Combine(watch, "extracted")).FullName;
        var path = Path.Combine(folder, "invoice.pdf.exe");
        File.WriteAllBytes(path, Text);
        var id = shield.Process(path, root, new("enforce", "strict", None))!.Quarantine!.Value;
        Directory.Delete(folder);

        // The original folder is gone, so the plain restore fails and must not leave the hash allowlisted.
        Assert.ThrowsAny<IOException>(() => store.Restore(id));
        Assert.Empty(store.Allowed());
        Assert.Equal(1, store.HeldCount);

        var recovered = Directory.CreateDirectory(Path.Combine(sandbox, "recovered")).FullName;
        Assert.Equal("restored", store.Restore(id, recovered).State);
        Assert.Equal(Text, File.ReadAllBytes(Path.Combine(recovered, "invoice.pdf.exe")));
        Assert.Single(store.Allowed());
    }

    [Fact]
    public void DamagedAllowlistDoesNotStopInspection()
    {
        var folder = Path.Combine(sandbox, "state", "shield");
        File.WriteAllText(Path.Combine(folder, "allow.json"), "{ not json");
        var taken = shield.Process(Drop("invoice.pdf.exe", Text), root, new("enforce", "strict", None))!;
        Assert.Equal(ShieldAction.Quarantine, taken.Action);
        Assert.True(store.AllowlistUnreadable);

        store.Restore(taken.Quarantine!.Value);
        Assert.False(store.AllowlistUnreadable);
        Assert.Single(store.Allowed());
    }

    [Fact]
    public void RecreatedFolderHasADifferentIdentity()
    {
        var folder = Path.Combine(sandbox, "Downloads");
        Directory.CreateDirectory(folder);
        var before = NativeFiles.DirectoryId(folder);
        Assert.NotNull(before);
        Assert.Equal(before, NativeFiles.DirectoryId(folder));

        Directory.Move(folder, folder + "-old");
        Directory.CreateDirectory(folder);
        Assert.NotEqual(before, NativeFiles.DirectoryId(folder));
        Assert.Equal(before, NativeFiles.DirectoryId(folder + "-old"));
        Assert.Null(NativeFiles.DirectoryId(Path.Combine(sandbox, "missing")));
    }

    [Fact]
    public void DeleteDropsTheHeldCopyAndKeepsTheReceipt()
    {
        var id = shield.Process(Drop("invoice.pdf.exe", Text), root, new("enforce", "strict", None))!.Quarantine!.Value;
        Assert.Equal("deleted", store.Delete(id).State);
        Assert.Equal(0, store.HeldCount);
        Assert.Equal("deleted", Assert.Single(store.List()).State);
        Assert.Throws<InvalidOperationException>(() => store.Delete(id));
    }

    [Fact]
    public void RunningProgramIsReportedInUseAndTakenOnceItExits()
    {
        // A copy of a Windows tool under a deceptive name, started so that Windows refuses to delete it.
        var tool = Path.Combine(Environment.SystemDirectory, "ping.exe");
        var path = Drop("invoice.pdf.exe", File.ReadAllBytes(tool));
        System.Diagnostics.Process running;
        try
        {
            running = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path, "-n 60 127.0.0.1")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
            })!;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return; // this computer's policy does not let a program start from a temporary folder
        }

        var context = new ShieldContext("enforce", "strict", None);
        try
        {
            var first = shield.Process(path, root, context);
            Assert.True(first is { InUse: true, Quarantine: null, Action: ShieldAction.Quarantine });
            Assert.True(NativeFiles.IsMapped(path));
            Assert.True(File.Exists(path));
            Assert.Empty(store.List());
            Assert.Equal(0, store.HeldCount);
            Assert.Equal("in-use", Assert.Single(store.Journal(10)).Action);
            // Trying again while it still runs changes nothing and is not journaled twice.
            Assert.True(shield.Process(path, root, context)?.InUse);
            Assert.Single(store.Journal(10));
        }
        finally
        {
            running.Kill();
            running.WaitForExit();
            running.Dispose();
        }

        Inspection? taken = null;
        for (int attempt = 0; attempt < 50 && taken?.Quarantine is null; attempt++)
        {
            taken = shield.Process(path, root, context);
            if (taken is { InUse: true })
                Thread.Sleep(100); // Windows releases the image a moment after the process exits
        }
        Assert.NotNull(taken?.Quarantine);
        Assert.False(taken!.InUse);
        Assert.False(File.Exists(path));
        Assert.Equal(["in-use", "quarantine"], store.Journal(10).Select(entry => entry.Action).Order());
    }

    /// <summary>Starts a copy of a Windows tool that keeps running for a minute. Null when policy forbids it here.</summary>
    private static System.Diagnostics.Process? StartTool(string path)
    {
        try
        {
            return System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path, "-n 60 127.0.0.1")
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
            });
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return null;
        }
    }

    [Fact]
    public void RunningProgramIsStoppedAndTakenAtOnceAndOnlyThatProgram()
    {
        var tool = File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "ping.exe"));
        var flagged = Drop("invoice.pdf.exe", tool);
        // The same program under an ordinary name outside the watched folder: a different file, so not a target.
        var bystanderPath = Path.Combine(sandbox, "ordinary-tool.exe");
        File.WriteAllBytes(bystanderPath, tool);
        var running = StartTool(flagged);
        var bystander = StartTool(bystanderPath);
        if (running is null || bystander is null)
        {
            running?.Kill();
            bystander?.Kill();
            return; // this computer's policy does not let a program start from a temporary folder
        }

        try
        {
            var result = shield.Process(flagged, root, new ShieldContext("enforce", "strict", None, StopRunning: true));
            Assert.True(result is { InUse: false, Stopped: 1 });
            Assert.NotNull(result!.Quarantine);
            Assert.True(running.WaitForExit(5000));
            Assert.False(File.Exists(flagged));
            Assert.Equal(1, store.HeldCount);
            Assert.Equal(["quarantine", "terminated"], store.Journal(10).Select(entry => entry.Action).Order());
            Assert.False(bystander.HasExited);
        }
        finally
        {
            foreach (var process in new[] { running, bystander })
            {
                if (!process.HasExited)
                    process.Kill();
                process.WaitForExit();
                process.Dispose();
            }
        }
    }

    [Fact]
    public void StoppingAFileNobodyRunsEndsNothing()
    {
        var path = Drop("invoice.pdf.exe", Text);
        var identity = NativeFiles.IdentityOf(path);
        Assert.NotNull(identity);
        Assert.Equal(0, RunningPrograms.Stop(identity.Value, new string('0', 64)));
        Assert.Null(NativeFiles.IdentityOf(Path.Combine(watch, "missing.exe")));
        // Two names for one file share an identity, and two files never do.
        var other = Drop("other.pdf.exe", Text);
        Assert.NotEqual(identity, NativeFiles.IdentityOf(other));
    }

    [Fact]
    public void AnOrdinaryFileIsNotReportedAsMapped()
    {
        var path = Drop("invoice.pdf.exe", Text);
        Assert.False(NativeFiles.IsMapped(path));
        File.SetAttributes(path, FileAttributes.ReadOnly); // refused for another reason: must not look like a running program
        Assert.False(NativeFiles.IsMapped(path));
        File.SetAttributes(path, FileAttributes.Normal);
        Assert.False(NativeFiles.IsMapped(Path.Combine(watch, "missing.exe")));
        Assert.Equal(Text, File.ReadAllBytes(path)); // asking never writes
    }

    [Fact]
    public void OpenFileIsReportedBusyNotLost()
    {
        var path = Drop("invoice.pdf.exe", Text);
        using (new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.Read))
        {
            var busy = Assert.ThrowsAny<IOException>(() => shield.Process(path, root, new("enforce", "strict", None)));
            Assert.True(NativeFiles.IsBusy(busy));
        }
        Assert.True(File.Exists(path));
        Assert.Empty(store.List());
    }

    [Fact]
    public void JournalRotatesInsteadOfGrowingWithoutBound()
    {
        var entry = new JournalEntry(DateTimeOffset.UnixEpoch, "audit", new string('p', 200), new string('a', 64), 1, 60,
            "suspicious", ["double-extension"], null);
        for (int i = 0; i < 5000; i++)
            store.Append(entry);
        var folder = Path.Combine(sandbox, "state", "shield");
        Assert.True(File.Exists(Path.Combine(folder, "journal.jsonl.1")));
        Assert.True(new FileInfo(Path.Combine(folder, "journal.jsonl")).Length <= 1024 * 1024);
        Assert.Equal(1000, store.Journal(5000).Length);
    }

    [Fact]
    public void EmbeddedMicrosoftSignatureIsTrustedOffline()
    {
        var runtime = Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "coreclr.dll");
        using var signed = NativeFiles.Open(runtime, capture: false);
        Assert.Equal(SignatureState.Trusted, Authenticode.Verify(runtime, signed));

        var path = Drop("plain.exe", Text);
        using var unsigned = NativeFiles.Open(path, capture: false);
        Assert.NotEqual(SignatureState.Trusted, Authenticode.Verify(path, unsigned));
    }

    [Fact]
    public void FullQuarantineIsJournaledOnceAndTheFileIsTakenWhenThereIsRoom()
    {
        var held = Path.Combine(sandbox, "state", "shield", "quarantine");
        for (int i = 0; i < ShieldStore.MaxHeld; i++)
            File.WriteAllBytes(Path.Combine(held, $"{Guid.NewGuid():D}.bin"), []);
        var path = Drop("invoice.pdf.exe", Text);
        var strict = new ShieldContext("enforce", "strict", None);

        var refused = shield.Process(path, root, strict)!;
        Assert.Equal((ShieldAction.Quarantine, true, true), (refused.Action, refused.StoreFull, refused.Fresh));
        Assert.Null(refused.Quarantine);
        Assert.True(File.Exists(path));
        Assert.Equal("quarantine-full", Assert.Single(store.Journal(10)).Action);

        // The file is looked at again on every write. The journal and the counters must hear about it once.
        var again = shield.Process(path, root, strict)!;
        Assert.Equal((true, false), (again.StoreFull, again.Fresh));
        Assert.Single(store.Journal(10));

        foreach (var blob in Directory.GetFiles(held, "*.bin"))
            File.Delete(blob);
        Assert.NotNull(shield.Process(path, root, strict)!.Quarantine);
        Assert.False(File.Exists(path));
        Assert.Equal(["quarantine-full", "quarantine"], store.Journal(10).Select(entry => entry.Action));
    }

    [Fact]
    public void OneUsersFoldersCannotFillTheWholeQuarantine()
    {
        var strict = new ShieldContext("enforce", "strict", None);
        for (int i = 0; i < ShieldStore.MaxHeldPerUser; i++)
            Assert.NotNull(shield.Process(Drop($"invoice{i}.pdf.exe", Text), root, strict, share: root)!.Quarantine);

        var over = Drop("one-more.pdf.exe", Text);
        var refused = shield.Process(over, root, strict, share: root)!;
        Assert.True(refused.StoreFull);
        Assert.True(File.Exists(over));
        Assert.Equal(ShieldStore.MaxHeldPerUser, store.HeldCount);

        // Another user's folder, and a folder an administrator added, which has no share, still have room.
        var other = Directory.CreateDirectory(Path.Combine(sandbox, "other")).FullName;
        var theirs = Path.Combine(other, "invoice.pdf.exe");
        File.WriteAllBytes(theirs, Text);
        Assert.NotNull(shield.Process(theirs, other, strict, share: other)!.Quarantine);
        Assert.NotNull(shield.Process(over, root, strict)!.Quarantine);

        // Room made from the command line, by another ShieldStore, is seen: the count of held files changed.
        var review = new ShieldStore(Path.Combine(sandbox, "state"));
        review.Delete(review.List().First(receipt => receipt.State == "held" && receipt.OriginalPath.StartsWith(root, StringComparison.OrdinalIgnoreCase)).Id);
        review.Delete(review.List().First(receipt => receipt.State == "held" && receipt.OriginalPath.StartsWith(root, StringComparison.OrdinalIgnoreCase)).Id);
        Assert.NotNull(shield.Process(Drop("after-review.pdf.exe", Text), root, strict, share: root)!.Quarantine);
    }

    [Fact]
    public void DeceptiveFileTooLargeToHoldIsRenamedWhereItIsAndAnHonestOneIsOnlyRecorded()
    {
        var strict = new ShieldContext("enforce", "strict", None);
        var lure = Large("invoice.pdf.exe");
        var result = shield.Process(lure, root, strict)!;

        var renamed = lure + FileShield.BlockedSuffix;
        Assert.Equal((ShieldAction.Record, Path.GetFileName(renamed)), (result.Action, result.RenamedTo));
        Assert.False(File.Exists(lure));
        Assert.Equal(ShieldStore.MaxItemBytes + 1, new FileInfo(renamed).Length);
        Assert.Equal("renamed", Assert.Single(store.Journal(10)).Action);
        Assert.Empty(store.List());
        Assert.False(FileInspector.Interesting(Path.GetFileName(renamed)), "The new name must not be inspected again.");
        File.Delete(renamed);

        // A large file whose name is honest is flagged for another reason. Renaming would not answer that
        // reason, and an administrator could not allow the file again, so it is recorded and left.
        var download = Large("setup.exe");
        NativeFiles.WriteZone(download, 3);
        var recorded = shield.Process(download, root, strict)!;
        Assert.Equal((ShieldAction.Record, null), (recorded.Action, recorded.RenamedTo));
        Assert.True(File.Exists(download));
        Assert.Equal("oversize", store.Journal(10)[^1].Action);

        // In audit nothing is renamed.
        var audited = Large("report.pdf.exe");
        Assert.Null(shield.Process(audited, root, new("audit", "strict", None))!.RenamedTo);
        Assert.True(File.Exists(audited));
    }

    [Fact]
    public void ADeceptiveLargeFileIsStillRenamedWhenItsNewNameIsTaken()
    {
        // An archive can carry both files, and the folder's owner can make the second one beforehand.
        var taken = Drop("invoice.pdf.exe" + FileShield.BlockedSuffix, Text);
        var lure = Large("invoice.pdf.exe");

        var result = shield.Process(lure, root, new("enforce", "strict", None))!;

        Assert.NotNull(result.RenamedTo);
        Assert.NotEqual(Path.GetFileName(taken), result.RenamedTo);
        Assert.StartsWith("invoice.pdf.exe.", result.RenamedTo);
        Assert.EndsWith(FileShield.BlockedSuffix, result.RenamedTo);
        Assert.False(File.Exists(lure));
        Assert.Equal(ShieldStore.MaxItemBytes + 1, new FileInfo(Path.Combine(watch, result.RenamedTo!)).Length);
        Assert.Equal(Text, File.ReadAllBytes(taken));
        Assert.False(FileInspector.Interesting(result.RenamedTo!), "The new name must not be inspected again.");
    }

    [Fact]
    public void RenameInPlaceCannotLeaveTheFolderOrReplaceAFile()
    {
        var folder = Directory.CreateDirectory(Path.Combine(watch, "sub")).FullName;
        var outside = Directory.CreateDirectory(Path.Combine(sandbox, "outside")).FullName;
        var path = Path.Combine(folder, "invoice.pdf.exe");
        File.WriteAllBytes(path, Text);
        File.WriteAllBytes(Path.Combine(folder, "taken.txt"), Text);
        var moved = Path.Combine(watch, "moved");
        bool linked = false;

        using (var handle = NativeFiles.Open(path, capture: true))
        {
            Assert.Throws<ArgumentException>(() => NativeFiles.RenameInPlace(handle, @"..\escaped.txt"));
            Assert.Throws<ArgumentException>(() => NativeFiles.RenameInPlace(handle, Path.Combine(outside, "escaped.txt")));
            Assert.Throws<IOException>(() => NativeFiles.RenameInPlace(handle, "taken.txt"));
            Assert.Equal(Text, File.ReadAllBytes(Path.Combine(folder, "taken.txt")));

            // Swap the folder for a link after the file was opened. Windows normally refuses to move a folder
            // that has an open file in it, which is protection in itself. Where it allows the move, the rename
            // must follow the file, not the path.
            try
            {
                Directory.Move(folder, moved);
                using var mklink = Process.Start(new ProcessStartInfo("cmd.exe", ["/c", "mklink", "/J", folder, outside])
                    { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
                mklink.WaitForExit();
                Assert.Equal(0, mklink.ExitCode);
                linked = true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                moved = folder;
            }
            NativeFiles.RenameInPlace(handle, "invoice.pdf.exe" + FileShield.BlockedSuffix);
        }

        try
        {
            Assert.True(File.Exists(Path.Combine(moved, "invoice.pdf.exe" + FileShield.BlockedSuffix)));
            Assert.False(File.Exists(Path.Combine(moved, "invoice.pdf.exe")));
            Assert.Empty(Directory.GetFileSystemEntries(outside));
        }
        finally
        {
            if (linked)
                Directory.Delete(folder);
        }
    }

    [Fact]
    public void ProgramHeaderBeyondTheFirstFourKilobytesIsStillFound()
    {
        var image = new byte[0x2000 + 0x200];
        image[0] = (byte)'M';
        image[1] = (byte)'Z';
        BitConverter.TryWriteBytes(image.AsSpan(0x3C), 0x2000);
        "PE\0\0"u8.CopyTo(image.AsSpan(0x2000));

        var inspection = FileShield.Inspect(Drop("photo.jpg", image), root)!;
        Assert.Contains(inspection.Verdict.Findings, f => f.Code == "masquerade");
        Assert.Equal("block", inspection.Verdict.Level);

        // Two letters at the start of a picture are not a program.
        var notProgram = new byte[0x3000];
        image.AsSpan(0, 2).CopyTo(notProgram);
        Assert.Null(FileShield.Inspect(Drop("scan.png", notProgram), root));
    }

    [Fact]
    public void MarkOfTheWebIsReplacedWhole()
    {
        var path = Drop("tool.exe", InspectorTests.Program());
        File.WriteAllText(path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://example.invalid/a/long/address\r\n");
        NativeFiles.WriteZone(path, 4);
        Assert.Equal("[ZoneTransfer]\r\nZoneId=4\r\n", File.ReadAllText(path + ":Zone.Identifier"));
    }

    /// <summary>One byte more than the quarantine holds. The length is set without writing: the file is zeros after its text.</summary>
    private string Large(string name)
    {
        var path = Path.Combine(watch, name);
        using var stream = new FileStream(path, FileMode.CreateNew);
        stream.Write(Text);
        stream.SetLength(ShieldStore.MaxItemBytes + 1);
        return path;
    }

    private string Drop(string name, byte[] content)
    {
        var path = Path.Combine(watch, name);
        File.WriteAllBytes(path, content);
        return path;
    }
}
