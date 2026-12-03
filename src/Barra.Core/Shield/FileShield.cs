using System.Runtime.Versioning;

namespace Barra.Core;

public sealed record ShieldContext(string Mode, string Profile, IReadOnlySet<string> Blocked, bool StopRunning = false);

/// <summary>
/// InUse means the policy said quarantine and Windows would not let the file go, because a program started
/// from it is running and could not be ended. Nothing was taken, and the caller should try again.
/// Stopped is how many running processes were ended to take the file.
/// StoreFull means the policy said quarantine and there was no room: the file is still there, and the caller
/// should try again once held items were reviewed.
/// RenamedTo is the name a deceptive file too large to hold was given, in the folder it is in.
/// Fresh is false when this exact file was already recorded for the same reason and nothing new was written.
/// </summary>
public sealed record Inspection(string Path, long Size, string? Sha256, int? ZoneId, Verdict Verdict,
    ShieldAction Action = ShieldAction.None, Guid? Quarantine = null, bool InUse = false, int Stopped = 0,
    bool StoreFull = false, string? RenamedTo = null, bool Fresh = true);

/// <summary>
/// Inspects a file where it lies and, when the policy says so, moves it into quarantine before anyone runs it.
/// The file is never executed, loaded or sent anywhere.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class FileShield(ShieldStore store)
{
    /// <summary>
    /// Added to the name of a deceptive file that is too large to quarantine. Windows has no program for
    /// this extension, so a double-click no longer starts the file.
    /// </summary>
    public const string BlockedSuffix = ".0xBARRA-blocked";

    private static readonly IReadOnlySet<string> None = new HashSet<string>();
    private readonly HashSet<string> recorded = [];

    /// <summary>
    /// Read-only verdict for one file. Returns null for anything that is not a regular local file of a type
    /// worth inspecting, or that resolves outside <paramref name="root"/>.
    /// </summary>
    public static Inspection? Inspect(string path, string? root = null, IReadOnlySet<string>? blocked = null,
        IReadOnlySet<string>? allowed = null, bool alwaysHash = false)
    {
        blocked ??= None;
        allowed ??= None;
        if (!FileInspector.Interesting(Path.GetFileName(path)))
            return null;

        using var handle = NativeFiles.Open(path, capture: false);
        var final = NativeFiles.FinalPath(handle);
        if (root is not null && !NativeFiles.IsUnder(final, root))
            return null;
        var size = RandomAccess.GetLength(handle);
        if (size == 0)
            return null;

        var name = Path.GetFileName(final);
        var named = FileInspector.KindOf(name) != FileKind.None;
        var head = Head(handle, size, named ? FileInspector.HeadBytes : 4096);
        // A document or picture name is only worth more than its first 4 KB when it starts the way a program
        // does. The program header that the first bytes point to may lie further in, so look as far as for
        // a file that is named as a program.
        if (!named && size > head.Length && FileInspector.StartsLikeProgram(head) && !FileInspector.IsPortableExecutable(head))
            head = Head(handle, size, FileInspector.HeadBytes);
        if (!named && !FileInspector.IsPortableExecutable(head))
            return null;

        var hashable = size <= ShieldStore.MaxItemBytes;
        var sha = hashable && (alwaysHash || blocked.Count > 0 || allowed.Count > 0) ? NativeFiles.Sha256(handle) : null;
        var zone = NativeFiles.ReadZone(final);
        var startup = final.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase);
        var verdict = FileInspector.Inspect(new FileFacts(name, head, sha, zone, startup), blocked, allowed,
            () => Authenticode.Verify(final, handle));
        if (verdict.Level != "clean" && sha is null && hashable)
            sha = NativeFiles.Sha256(handle);
        return new Inspection(final, size, sha, zone, verdict);
    }

    private static byte[] Head(Microsoft.Win32.SafeHandles.SafeFileHandle handle, long size, int limit)
    {
        var head = new byte[(int)Math.Min(size, limit)];
        return head[..NativeFiles.Read(handle, head)];
    }

    /// <summary>
    /// Inspects, then records or quarantines according to the active mode and profile.
    /// <paramref name="share"/> is the profile folder of the user the watched folder belongs to, if it is a
    /// user's: see <see cref="ShieldStore.Capture"/>.
    /// </summary>
    public Inspection? Process(string path, string root, ShieldContext context, string? share = null)
    {
        var inspection = Inspect(path, root, context.Blocked, store.Allowed());
        if (inspection is null)
            return null;
        var action = ShieldPolicy.Decide(inspection.Verdict, context.Mode, context.Profile);
        if (action == ShieldAction.None)
            return inspection;

        Guid? held = null;
        int stopped = 0;
        bool full = false;
        string? renamed = null;
        var label = "audit";
        if (action == ShieldAction.Quarantine && inspection.Sha256 is null)
        {
            // Too large to copy into quarantine. A file whose name is the lie is given an honest one where it
            // lies, so that a double-click no longer starts it. Any other large file is recorded and left.
            renamed = FileInspector.NameDeceives(inspection.Verdict) ? Disarm(inspection, root) : null;
            action = ShieldAction.Record;
            label = renamed is null ? "oversize" : "renamed";
        }
        else if (action == ShieldAction.Quarantine)
        {
            try
            {
                held = store.Capture(inspection.Path, root, inspection.Sha256!, inspection.Verdict, inspection.ZoneId, share).Id;
                label = "quarantine";
            }
            catch (QuarantineFullException)
            {
                // No room. The file stays, and the journal and its owner must still hear about it.
                full = true;
                label = "quarantine-full";
            }
            catch (FileInUseException)
            {
                // A program started from this file is running, so Windows will not let it be deleted.
                stopped = context.StopRunning ? StopPrograms(inspection, root) : 0;
                try
                {
                    for (int attempt = 0; stopped > 0 && held is null && attempt < 20; attempt++)
                    {
                        try
                        {
                            held = store.Capture(inspection.Path, root, inspection.Sha256!, inspection.Verdict, inspection.ZoneId, share).Id;
                            label = "quarantine";
                        }
                        catch (FileInUseException)
                        {
                            Thread.Sleep(150); // Windows lets go of a program's file a moment after the process ends
                        }
                    }
                }
                finally
                {
                    // Whatever the capture then ran into, a program was ended, and the journal must say so.
                    if (stopped > 0)
                        Record("terminated", inspection, null);
                }
                if (held is null)
                {
                    // Nothing was taken. The journal says why the file is still there, and the caller tries again.
                    Record("in-use", inspection, null);
                    return inspection with { Action = action, InUse = true, Stopped = stopped };
                }
            }
        }

        var fresh = Record(label, inspection, held, always: renamed is not null);
        return inspection with
        {
            Action = action, Quarantine = held, Stopped = stopped, StoreFull = full, RenamedTo = renamed, Fresh = fresh
        };
    }

    /// <summary>
    /// Ends the processes running from the flagged file. Before anything is ended, the file is opened again
    /// without following a link, and it must still be inside the watched folder and still hash to what was
    /// inspected. The processes are then matched to the identity of that open file, not to its path, so a
    /// file swapped in after the inspection cannot aim this at another program.
    /// </summary>
    private static int StopPrograms(Inspection inspection, string root)
    {
        try
        {
            using var handle = NativeFiles.Open(inspection.Path, capture: false);
            if (!NativeFiles.IsUnder(NativeFiles.FinalPath(handle), root) || NativeFiles.Sha256(handle) != inspection.Sha256)
                return 0;
            return NativeFiles.Identity(handle) is { } identity ? RunningPrograms.Stop(identity, inspection.Sha256!) : 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    /// <summary>
    /// Renames a deceptive file that is too large to quarantine, in the folder it is in. The file is opened
    /// again without following a link, and it must still be the inspected file: the same location inside the
    /// watched folder, the same name and the same size. The rename then goes through that handle and passes
    /// only a name, so nothing can move the file elsewhere. Returns the new name, or null when nothing changed.
    /// </summary>
    private static string? Disarm(Inspection inspection, string root)
    {
        try
        {
            using var handle = NativeFiles.Open(inspection.Path, capture: true);
            var final = NativeFiles.FinalPath(handle);
            if (!NativeFiles.IsUnder(final, root) || !string.Equals(final, inspection.Path, StringComparison.OrdinalIgnoreCase)
                || RandomAccess.GetLength(handle) != inspection.Size)
                return null;
            // The plain new name first. A file of that name may already be there: an archive can carry both, and
            // the folder's owner can make one. The rename never replaces a file, so the name then gets a random
            // part, which nobody can have put there beforehand.
            for (int attempt = 0; attempt < 4; attempt++)
            {
                var name = Path.GetFileName(final) + (attempt == 0 ? "" : "." + Guid.NewGuid().ToString("N")[..8]) + BlockedSuffix;
                if (name.Length > 255)
                    return null;
                try
                {
                    NativeFiles.RenameInPlace(handle, name);
                    return name;
                }
                catch (IOException ex) when (ex.InnerException is System.ComponentModel.Win32Exception { NativeErrorCode: 183 or 80 })
                {
                    // ERROR_ALREADY_EXISTS or ERROR_FILE_EXISTS: that name is taken.
                }
            }
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>Returns false when this file was already recorded under this label and nothing was written.</summary>
    private bool Record(string label, Inspection inspection, Guid? held, bool always = false)
    {
        // A file left in place raises a change event on every write, so record each distinct content once.
        // A quarantine or a rename is always recorded: the same file arriving again is a new event.
        var key = $"{label}|{inspection.Path}|{inspection.Sha256}";
        lock (recorded)
        {
            if (recorded.Count >= 4096)
                recorded.Clear();
            if (!recorded.Add(key) && held is null && !always)
                return false;
        }
        try
        {
            store.Append(new JournalEntry(DateTimeOffset.UtcNow, label, inspection.Path, inspection.Sha256, inspection.Size,
                inspection.Verdict.Score, inspection.Verdict.Level, [.. inspection.Verdict.Findings.Select(f => f.Code)], held));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // The file is already safely held and has a receipt. A journal that cannot be written must not hide that.
        }
        return true;
    }
}
