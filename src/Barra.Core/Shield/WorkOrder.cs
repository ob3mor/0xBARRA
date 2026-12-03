namespace Barra.Core;

/// <summary>
/// Which waiting files the shield inspects next. The longest-waiting file of each watched folder goes first,
/// and the folders take turns, so thousands of files written into one folder cannot hold back a file that
/// arrived in another, and no file waits behind ones that came after it.
/// </summary>
public static class WorkOrder
{
    public static List<T> Next<T>(IEnumerable<T> due, Func<T, string> folder, Func<T, DateTime> since, int count)
    {
        var lines = due.GroupBy(folder, StringComparer.OrdinalIgnoreCase)
            .Select(group => new Queue<T>(group.OrderBy(since)))
            .OrderBy(line => since(line.Peek()))
            .ToList();
        var next = new List<T>(Math.Max(0, count));
        while (next.Count < count && lines.Count > 0)
        {
            for (int i = 0; i < lines.Count && next.Count < count; i++)
                next.Add(lines[i].Dequeue());
            lines.RemoveAll(line => line.Count == 0);
        }
        return next;
    }
}

/// <summary>
/// The folders of one user profile where new files land. OneDrive moves Desktop and Documents into its own
/// folder, which is named "OneDrive" for a personal account and "OneDrive - Organisation" for a work or
/// school one, so every folder whose name starts that way is looked into. Only names inside the profile
/// are used. Where a user says their folders are, in their own registry, is not: a standard user writes
/// that, and it would let them aim the shield at any folder on the computer. A folder moved out of the
/// profile is added by an administrator as a watch folder.
/// </summary>
public static class ProfileFolders
{
    private const int MaxSyncFolders = 8;

    private static readonly string[] Fixed = ["Downloads", "Desktop", "Documents",
        @"AppData\Local\Temp", @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"];

    public static List<string> Of(string home)
    {
        var folders = Fixed.Select(folder => Path.Combine(home, folder)).ToList();
        try
        {
            foreach (var sync in Directory.EnumerateDirectories(home, "OneDrive*").Order(StringComparer.OrdinalIgnoreCase).Take(MaxSyncFolders))
            {
                folders.Add(Path.Combine(sync, "Desktop"));
                folders.Add(Path.Combine(sync, "Documents"));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // A profile that cannot be listed still has its fixed folders.
        }
        return folders;
    }
}
