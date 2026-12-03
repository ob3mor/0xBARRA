using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Barra.Core;

public sealed record QuarantineReceipt(int SchemaVersion, Guid Id, string State, string OriginalPath, string Sha256,
    long Size, int Score, string Level, string[] Findings, int? ZoneId, DateTimeOffset QuarantinedAt,
    DateTimeOffset? ResolvedAt);

public sealed record JournalEntry(DateTimeOffset At, string Action, string Path, string? Sha256, long Size,
    int Score, string Level, string[] Findings, Guid? Quarantine);

public sealed record AllowList(int SchemaVersion, string[] Sha256);

/// <summary>
/// Nothing more can be held: the store is full, or the folders of one user already fill the share of it
/// they may. Nothing was taken and nothing was changed. The file is taken once held items were reviewed.
/// </summary>
public sealed class QuarantineFullException(string message) : InvalidOperationException(message);

/// <summary>
/// Quarantine, allowlist and detection journal under the protected state directory. A quarantined file is a
/// renamed copy that only administrators and SYSTEM can read, next to a receipt that says where it came from.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ShieldStore
{
    public const int MaxHeld = 1000;
    /// <summary>
    /// How much of the store the files from one user's folders may fill. Without it, one standard user
    /// could drop a thousand small deceptive files and leave no room for anybody else's.
    /// </summary>
    public const int MaxHeldPerUser = 250;
    public const long MaxItemBytes = 256L * 1024 * 1024;
    private const int MaxAllowed = 4096;
    private const int MaxJournalBytes = 1024 * 1024;

    private readonly string quarantine, allowPath, journalPath;
    private readonly Lock gate = new();
    private HashSet<string> allowed = [];
    // The allowlist as last read, with the write time and length of the file it was read from. Both are
    // compared: two writes can fall inside one tick of the clock Windows stamps files with, and adding or
    // removing a hash always changes the length.
    private (DateTime Written, long Length) allowedStamp;
    // Where the held files came from, as of a store holding originsFor files. Another process, the
    // dashboard or the command line, restores and deletes: a different count means read the receipts again.
    private List<string>? origins;
    private int originsFor = -1;

    public ShieldStore(string stateDirectory)
    {
        var root = Path.Combine(stateDirectory, "shield");
        quarantine = Path.Combine(root, "quarantine");
        allowPath = Path.Combine(root, "allow.json");
        journalPath = Path.Combine(root, "journal.jsonl");
        Directory.CreateDirectory(quarantine);
        RemoveOrphans();
    }

    public int HeldCount => Directory.EnumerateFiles(quarantine, "*.bin").Count();

    /// <summary>True when allow.json exists but cannot be read. The shield then runs with an empty allowlist.</summary>
    public bool AllowlistUnreadable { get; private set; }

    public IReadOnlySet<string> Allowed()
    {
        lock (gate)
        {
            var file = new FileInfo(allowPath);
            (DateTime Written, long Length) stamp = file.Exists ? (file.LastWriteTimeUtc, file.Length) : default;
            if (stamp != allowedStamp)
            {
                allowed = stamp == default ? [] : ReadAllowList();
                allowedStamp = stamp;
            }
            return allowed;
        }
    }

    /// <summary>Adds a hash. Returns false when it was already listed.</summary>
    public bool Allow(string sha256)
    {
        if (sha256.Length != 64 || !sha256.All(char.IsAsciiHexDigitLower))
            throw new ArgumentException("Expected a lower-case SHA-256.");
        lock (gate)
        {
            var list = File.Exists(allowPath) ? ReadAllowList().ToList() : [];
            if (list.Contains(sha256))
                return false;
            list.Add(sha256);
            LocalFiles.WriteJson(allowPath, new AllowList(1, [.. list.TakeLast(MaxAllowed)]));
            AllowlistUnreadable = false;
            return true;
        }
    }

    private void Disallow(string sha256)
    {
        var list = ReadAllowList();
        if (list.Remove(sha256))
            LocalFiles.WriteJson(allowPath, new AllowList(1, [.. list]));
    }

    /// <summary>A copy without a receipt is what an interrupted capture leaves behind. Its original was never deleted.</summary>
    private void RemoveOrphans()
    {
        try
        {
            foreach (var blob in Directory.EnumerateFiles(quarantine, "*.bin"))
                if (!File.Exists(Path.ChangeExtension(blob, ".json")) && File.GetLastWriteTimeUtc(blob) < DateTime.UtcNow.AddMinutes(-5))
                    File.Delete(blob);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>
    /// Copies the file into quarantine and removes the original through the same handle. Fails without
    /// changing anything if the file moved outside its watched folder or no longer matches what was inspected.
    /// <paramref name="share"/> is the folder of the user the file belongs to, their profile, when the watched
    /// folder is a user's: files from under it may fill <see cref="MaxHeldPerUser"/> places and no more.
    /// </summary>
    public QuarantineReceipt Capture(string path, string? root, string expectedSha256, Verdict verdict, int? zone,
        string? share = null)
    {
        lock (gate)
        {
            var heldNow = HeldCount;
            if (heldNow >= MaxHeld)
                throw new QuarantineFullException("Quarantine is full. Review and delete held items.");
            if (share is not null && HeldUnder(share, heldNow) >= MaxHeldPerUser)
                throw new QuarantineFullException("One user's share of the quarantine is full. Review and delete held items.");
            using var handle = NativeFiles.Open(path, capture: true);
            var final = NativeFiles.FinalPath(handle);
            if (root is not null && !NativeFiles.IsUnder(final, root))
                throw new IOException("The file is outside the watched folder.");
            var size = RandomAccess.GetLength(handle);
            if (size > MaxItemBytes)
                throw new IOException("The file is too large to quarantine.");

            var id = Guid.NewGuid();
            try
            {
                string sha;
                using (var copy = new FileStream(BlobPath(id), FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    sha = NativeFiles.Sha256(handle, copy);
                    copy.Flush(true);
                }
                if (sha != expectedSha256)
                    throw new IOException("The file changed after inspection.");
                var receipt = new QuarantineReceipt(1, id, "held", final, sha, size, verdict.Score, verdict.Level,
                    [.. verdict.Findings.Select(f => f.Code)], zone, DateTimeOffset.UtcNow, null);
                LocalFiles.WriteJson(ReceiptPath(id), receipt);
                NativeFiles.DeleteByHandle(handle);
                if (origins is not null && originsFor == heldNow)
                {
                    origins.Add(final);
                    originsFor++;
                }
                return receipt;
            }
            catch
            {
                File.Delete(BlobPath(id));
                File.Delete(ReceiptPath(id));
                throw;
            }
        }
    }

    private int HeldUnder(string share, int heldNow)
    {
        if (origins is null || originsFor != heldNow)
        {
            origins = [.. List().Where(receipt => receipt.State == "held").Select(receipt => receipt.OriginalPath)];
            originsFor = heldNow;
        }
        return origins.Count(origin => NativeFiles.IsUnder(origin, share));
    }

    public QuarantineReceipt[] List() => [.. Directory.EnumerateFiles(quarantine, "*.json")
        .Select(TryRead).OfType<QuarantineReceipt>().OrderByDescending(r => r.QuarantinedAt)];

    /// <summary>
    /// Puts a held file back, at its original path or in <paramref name="directory"/> when the original
    /// folder is gone. Its hash is allowlisted first, so the running shield does not take it again, and the
    /// allowlist entry is withdrawn if the restore fails. A hash in the signed feed still wins.
    /// </summary>
    public QuarantineReceipt Restore(Guid id, string? directory = null)
    {
        lock (gate)
        {
            var receipt = Held(id);
            var destination = directory is null ? receipt.OriginalPath
                : Path.Combine(Path.GetFullPath(directory), Path.GetFileName(receipt.OriginalPath));
            using (var source = new FileStream(BlobPath(id), FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (Convert.ToHexStringLower(SHA256.HashData(source)) != receipt.Sha256)
                    throw new InvalidDataException("The quarantined copy does not match its receipt.");
                source.Position = 0;
                var added = Allow(receipt.Sha256);
                FileStream? target = null;
                try
                {
                    target = NativeFiles.CreateVerified(destination);
                    source.CopyTo(target);
                    target.Flush(true);
                    target.Dispose();
                }
                catch
                {
                    // Undo through the handle that created the file, never by path.
                    if (target is not null)
                        NativeFiles.Discard(target.SafeFileHandle);
                    if (added)
                        Disallow(receipt.Sha256);
                    throw;
                }
            }
            if (receipt.ZoneId is { } zone)
                try { NativeFiles.WriteZone(destination, zone); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException) { }
            return Resolve(receipt, "restored");
        }
    }

    public QuarantineReceipt Delete(Guid id)
    {
        lock (gate)
            return Resolve(Held(id), "deleted");
    }

    public void Append(JournalEntry entry)
    {
        var line = JsonSerializer.Serialize(entry, Protocol.Json) + "\n";
        lock (gate)
        {
            if (File.Exists(journalPath) && new FileInfo(journalPath).Length + line.Length > MaxJournalBytes)
                File.Move(journalPath, journalPath + ".1", overwrite: true);
            File.AppendAllText(journalPath, line, new UTF8Encoding(false));
        }
    }

    public JournalEntry[] Journal(int last)
    {
        var entries = new List<JournalEntry>();
        foreach (var file in new[] { journalPath + ".1", journalPath })
        {
            if (!File.Exists(file))
                continue;
            using var reader = new StreamReader(new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete));
            while (reader.ReadLine() is { } line)
            {
                try { entries.Add(Protocol.Parse<JournalEntry>(Encoding.UTF8.GetBytes(line))); }
                catch (JsonException) { }
            }
        }
        return [.. entries.TakeLast(Math.Clamp(last, 1, 1000))];
    }

    private QuarantineReceipt Held(Guid id)
    {
        var receipt = File.Exists(ReceiptPath(id)) ? TryRead(ReceiptPath(id)) : null;
        if (receipt is not { State: "held" } || receipt.Id != id || !File.Exists(BlobPath(id)))
            throw new InvalidOperationException("No held item has this identifier.");
        return receipt;
    }

    private QuarantineReceipt Resolve(QuarantineReceipt receipt, string state)
    {
        File.Delete(BlobPath(receipt.Id));
        var resolved = receipt with { State = state, ResolvedAt = DateTimeOffset.UtcNow };
        LocalFiles.WriteJson(ReceiptPath(receipt.Id), resolved);
        return resolved;
    }

    /// <summary>
    /// A damaged allowlist must not stop inspection, so it reads as empty: files it used to exempt are
    /// treated like any other until an administrator restores them again.
    /// </summary>
    private HashSet<string> ReadAllowList()
    {
        try
        {
            var list = Protocol.Parse<AllowList>(LocalFiles.ReadBounded(allowPath, 512 * 1024));
            if (list.SchemaVersion != 1 || list.Sha256 is null || list.Sha256.Length > MaxAllowed
                || list.Sha256.Any(v => v is not { Length: 64 } || !v.All(char.IsAsciiHexDigitLower)))
                throw new InvalidDataException("Invalid shield allowlist.");
            AllowlistUnreadable = false;
            return list.Sha256.ToHashSet(StringComparer.Ordinal);
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex))
        {
            AllowlistUnreadable = true;
            return [];
        }
    }

    private static QuarantineReceipt? TryRead(string path)
    {
        try
        {
            var receipt = Protocol.Parse<QuarantineReceipt>(LocalFiles.ReadBounded(path, 16384));
            return receipt is { SchemaVersion: 1, OriginalPath: not null, Sha256: not null, Findings: not null }
                && receipt.State is "held" or "restored" or "deleted" ? receipt : null;
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex))
        {
            return null;
        }
    }

    private string BlobPath(Guid id) => Path.Combine(quarantine, $"{id:D}.bin");
    private string ReceiptPath(Guid id) => Path.Combine(quarantine, $"{id:D}.json");
}
