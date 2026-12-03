using System.Text;

namespace Barra.Core;

/// <summary>
/// The last detections, kept in memory so that the person a file belonged to can be told its name.
/// Who may see an entry is decided here, in the service, from where the file was:
/// a user's own profile folder (that user), a Public folder (everyone, since everyone can list it anyway),
/// or anywhere else, such as a server upload folder (administrators only). An elevated administrator sees all.
/// Nothing here is written to disk: the journal is the durable, administrator-only record.
/// </summary>
public sealed class DetectionLog
{
    public const int Capacity = 200, PerReply = 20, NameLength = 80;
    /// <summary>Owner value for a folder every local user can read.</summary>
    public const string Everyone = "*";

    private readonly Lock gate = new();
    private readonly Queue<(Detection Item, string? Owner)> entries = new();
    // Starts at the clock so that numbers keep rising across a service restart and a client's cursor stays valid.
    private long sequence = DateTime.UtcNow.Ticks;

    /// <summary>
    /// Records one detection. <paramref name="owner"/> is the SID of the user whose profile folder held the
    /// file, <see cref="Everyone"/> for a shared folder, or null when only administrators may be told.
    /// </summary>
    public void Add(string? owner, DateTimeOffset at, string name, string folder, string level, string action, string reason)
    {
        name = CleanName(name);
        folder = Clean(folder, 40);
        lock (gate)
        {
            // A file that is only recorded stays where it is and is inspected again on every write. One entry is enough.
            if (action is "recorded" or "in use" && entries.Any(entry => entry.Owner == owner && entry.Item.Action == action
                    && entry.Item.Name == name && entry.Item.Folder == folder))
                return;
            entries.Enqueue((new(++sequence, at, name, folder, level, action, Clean(reason, 120)), owner));
            while (entries.Count > Capacity)
                entries.Dequeue();
        }
    }

    /// <summary>
    /// What <paramref name="callerSid"/> may see after sequence <paramref name="after"/>, oldest first and at
    /// most <see cref="PerReply"/>, the newest ones when there are more. Latest is the newest sequence
    /// number of all, so a caller's cursor also moves past entries it may not see.
    /// </summary>
    public (Detection[] Items, long Latest) Read(string? callerSid, bool administrator, long after)
    {
        lock (gate)
        {
            var visible = entries.Where(entry => entry.Item.Sequence > after
                    && (administrator || entry.Owner == Everyone
                        || (callerSid is not null && string.Equals(entry.Owner, callerSid, StringComparison.OrdinalIgnoreCase))))
                .Select(entry => entry.Item).ToArray();
            return (visible.Length > PerReply ? visible[^PerReply..] : visible, sequence);
        }
    }

    /// <summary>
    /// A file name is chosen by whoever made the file and ends up in a notification. Control characters and
    /// the invisible direction marks used to disguise an extension are removed, so the name is shown in the
    /// order it is really stored. A long name keeps its start and its end, where the real extension is.
    /// </summary>
    public static string CleanName(string name)
    {
        var clean = Clean(name, int.MaxValue);
        return clean.Length <= NameLength ? clean : string.Concat(clean.AsSpan(0, NameLength - 26), "…", clean.AsSpan(clean.Length - 25));
    }

    /// <summary>Any attacker-chosen text, such as a full path, made safe to put on a screen.</summary>
    public static string CleanText(string text) => Clean(text, 1024);

    private static string Clean(string text, int limit)
    {
        var result = new StringBuilder(Math.Min(text.Length, 256));
        foreach (var c in text)
        {
            if (char.IsControl(c) || char.IsSurrogate(c) || c is '\u061C' or '\u200E' or '\u200F' or '\uFEFF'
                || c is >= '\u202A' and <= '\u202E' || c is >= '\u2066' and <= '\u2069')
                continue;
            result.Append(c);
            if (result.Length >= limit)
                break;
        }
        return result.ToString().Trim();
    }
}
