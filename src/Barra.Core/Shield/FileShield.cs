using System.Runtime.Versioning;

namespace Barra.Core;

public sealed record ShieldContext(string Mode, string Profile, IReadOnlySet<string> Blocked);

public sealed record Inspection(string Path, long Size, string? Sha256, int? ZoneId, Verdict Verdict,
    ShieldAction Action = ShieldAction.None, Guid? Quarantine = null);

/// <summary>
/// Inspects a file where it lies and, when the policy says so, moves it into quarantine before anyone runs it.
/// The file is never executed, loaded or sent anywhere.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class FileShield(ShieldStore store)
{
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
        var head = new byte[(int)Math.Min(size, named ? FileInspector.HeadBytes : 4096)];
        head = head[..NativeFiles.Read(handle, head)];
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

    /// <summary>Inspects, then records or quarantines according to the active mode and profile.</summary>
    public Inspection? Process(string path, string root, ShieldContext context)
    {
        var inspection = Inspect(path, root, context.Blocked, store.Allowed());
        if (inspection is null)
            return null;
        var action = ShieldPolicy.Decide(inspection.Verdict, context.Mode, context.Profile);
        if (action == ShieldAction.None)
            return inspection;

        Guid? held = null;
        var label = "audit";
        if (action == ShieldAction.Quarantine && inspection.Sha256 is null)
        {
            action = ShieldAction.Record;
            label = "oversize";
        }
        else if (action == ShieldAction.Quarantine)
        {
            held = store.Capture(inspection.Path, root, inspection.Sha256!, inspection.Verdict, inspection.ZoneId).Id;
            label = "quarantine";
        }

        // A file left in place raises a change event on every write, so record each distinct content once.
        // A quarantine is always recorded: the same file arriving again is a new event.
        var key = $"{label}|{inspection.Path}|{inspection.Sha256}";
        lock (recorded)
        {
            if (recorded.Count >= 4096)
                recorded.Clear();
            if (!recorded.Add(key) && held is null)
                return inspection with { Action = action };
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
        return inspection with { Action = action, Quarantine = held };
    }
}
