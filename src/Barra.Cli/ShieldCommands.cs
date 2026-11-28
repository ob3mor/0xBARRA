using System.Text.Json;
using Barra.Core;

/// <summary>
/// Commands that read files directly instead of asking the service: an on-demand scan anyone can run on
/// their own files, and quarantine and journal access for an administrator.
/// </summary>
internal static class ShieldCommands
{
    private const int MaxFiles = 20000;

    /// <summary>What a scan found. Flagged is the subset that is not clean, strongest first.</summary>
    public sealed record ScanResult(int Files, int Inspected, int Unreadable, List<Inspection> Flagged);

    public static int Scan(string target, bool json)
    {
        var (seen, inspected, unreadable, flagged) = ScanFiles(target);
        if (json)
        {
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                files = seen, inspected, unreadable,
                flagged = flagged.Select(r => new
                {
                    r.Path, r.Verdict.Level, r.Verdict.Score, kind = r.Verdict.Kind.ToString(), r.Sha256, r.ZoneId, r.Verdict.Findings
                })
            }, Output.Indented));
        }
        else
        {
            foreach (var item in flagged)
            {
                Console.WriteLine($"{item.Verdict.Level.ToUpperInvariant(),-10} {item.Verdict.Score,3}  {item.Path}");
                foreach (var finding in item.Verdict.Findings)
                    Console.WriteLine($"{"",16}+{finding.Weight,-3} {finding.Code}: {finding.Detail}");
            }
            Console.WriteLine($"{seen} files, {inspected} inspected, {flagged.Count} flagged, {unreadable} unreadable. Nothing was run or moved.");
        }
        return flagged.Count > 0 ? 3 : 0;
    }

    /// <summary>Inspects a file or a folder in place. Nothing is run, moved or changed.</summary>
    public static ScanResult ScanFiles(string target)
    {
        if (!OperatingSystem.IsWindows())
            throw new InvalidOperationException("Scanning requires Windows.");
        var full = Path.GetFullPath(target);
        IEnumerable<string> files = File.Exists(full) ? [full]
            : Directory.Exists(full) ? Directory.EnumerateFiles(full, "*", new EnumerationOptions
            {
                RecurseSubdirectories = true,
                MaxRecursionDepth = 8,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline
            }).Take(MaxFiles)
            : throw new FileNotFoundException("No such file or folder.");

        var results = new List<Inspection>();
        int unreadable = 0, seen = 0;
        foreach (var file in files)
        {
            seen++;
            try
            {
                if (FileShield.Inspect(file, alwaysHash: true) is { } inspection)
                    results.Add(inspection);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                unreadable++;
            }
        }

        return new(seen, results.Count, unreadable,
            results.Where(r => r.Verdict.Level != "clean").OrderByDescending(r => r.Verdict.Score).ToList());
    }

    public static int Journal(string[] flags)
    {
        var options = Options(flags, "--last", "--state");
        int last = options.TryGetValue("--last", out var text)
            ? int.TryParse(text, out var count) && count is >= 1 and <= 1000 ? count
                : throw new ArgumentException("Use --last 1 to 1000.")
            : 50;
        Print(Store(options).Journal(last));
        return 0;
    }

    public static int Quarantine(string[] flags)
    {
        if (flags is not [var action and ("list" or "restore" or "delete"), .. var rest])
            throw new ArgumentException("Use quarantine list, restore --id ID or delete --id ID --confirm.");
        bool confirmed = rest.Contains("--confirm");
        var options = Options([.. rest.Where(flag => flag != "--confirm")], "--id", "--state", "--to");
        var store = Store(options);
        if (action == "list")
        {
            Print(store.List());
            return 0;
        }

        if (!options.TryGetValue("--id", out var value) || !Guid.TryParseExact(value, "D", out var id))
            throw new ArgumentException("Supply --id with an identifier from quarantine list.");
        if (action == "delete" && !confirmed)
            throw new ArgumentException("Deleting a held file is permanent. Add --confirm.");
        options.TryGetValue("--to", out var folder);
        if (folder is not null && action != "restore")
            throw new ArgumentException("--to applies to restore only.");
        Print(action == "restore" ? store.Restore(id, folder) : store.Delete(id));
        return 0;
    }

    private static ShieldStore Store(Dictionary<string, string> options)
    {
        if (!OperatingSystem.IsWindows())
            throw new InvalidOperationException("The shield store requires Windows.");
        var state = options.TryGetValue("--state", out var custom)
            ? Path.GetFullPath(custom)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "0xBARRA", "state");
        if (!Directory.Exists(state))
            throw new InvalidOperationException("No state directory. Install the service, or pass --state DIRECTORY.");
        try
        {
            return new ShieldStore(state);
        }
        catch (UnauthorizedAccessException)
        {
            throw new InvalidOperationException("The shield store is restricted to administrators. Use an elevated terminal.");
        }
    }

    private static Dictionary<string, string> Options(string[] flags, params string[] allowed)
    {
        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < flags.Length; i += 2)
            if (!allowed.Contains(flags[i]) || i + 1 == flags.Length || !options.TryAdd(flags[i], flags[i + 1]))
                throw new ArgumentException("Invalid or duplicate flag.");
        return options;
    }

    private static void Print<T>(T value) => Console.WriteLine(JsonSerializer.Serialize(value, Output.Indented));
}
