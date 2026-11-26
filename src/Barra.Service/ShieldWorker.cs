using Barra.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

/// <summary>
/// Watches the folders where new files land and hands each arrival to the shield before a user opens it.
/// Work is bounded: a short settle delay, a capped queue and a fixed number of files per tick, so a build
/// or an installer writing thousands of files slows the shield down instead of the computer.
/// </summary>
internal sealed class ShieldWorker(RuntimeOptions options, PolicyState policy, ShieldCounters counters,
    ILogger<ShieldWorker> logger) : BackgroundService
{
    private const int MaxPending = 4096, PerTick = 24, MaxAttempts = 5, SweepLimit = 2000;
    private static readonly TimeSpan Settle = TimeSpan.FromMilliseconds(800);

    private sealed record Pending(string Root, DateTime Due, DateTime Latest, int Attempts);
    private sealed record Watch(string Canonical, FileSystemWatcher Watcher);

    private readonly Dictionary<string, Pending> pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Watch> watches = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> resweep = new(StringComparer.OrdinalIgnoreCase);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.StateDirectory is not { } state)
        {
            counters.Report("not available in the development console", 0, 0);
            return;
        }

        ShieldStore store;
        try
        {
            store = new ShieldStore(state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            counters.Report("unavailable", 0, 0);
            logger.LogError("The shield store could not be opened. File protection is not running.");
            return;
        }

        var shield = new FileShield(store);
        var nextRoots = DateTime.MinValue;
        var nextReport = DateTime.MinValue;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var active = policy.Current;
                var mode = active?.Settings.ShieldMode ?? "starting";
                var now = DateTime.UtcNow;
                if (active is null || mode == "off")
                {
                    StopWatching();
                    nextRoots = DateTime.MinValue;
                }
                else
                {
                    if (now >= nextRoots)
                    {
                        RefreshRoots(state);
                        nextRoots = now.AddSeconds(60);
                    }
                    Resweep();
                    var context = new ShieldContext(mode, active.Settings.Profile, active.BlockedHashes);
                    foreach (var (path, item) in TakeDue(now))
                        Handle(shield, context, path, item);
                }

                if (now >= nextReport)
                {
                    counters.Report(mode, watches.Count, SafeHeld(store));
                    nextReport = now.AddSeconds(2);
                }
                await Task.Delay(250, stoppingToken);
            }
        }
        finally
        {
            StopWatching();
        }
    }

    private void Handle(FileShield shield, ShieldContext context, string path, Pending item)
    {
        try
        {
            var result = shield.Process(path, item.Root, context);
            if (result is null)
                return;
            counters.Inspected();
            if (result.Action == ShieldAction.None)
                return;
            counters.Flagged(result.Quarantine is not null);
            // The event log is readable by every local user, so it carries no path. Details are in the journal.
            if (result.Quarantine is not null)
                logger.LogWarning("Quarantined a {Level} file (score {Score}). Run '0xBARRA quarantine list' as an administrator.",
                    result.Verdict.Level, result.Verdict.Score);
        }
        catch (FileNotFoundException)
        {
            // Gone before it could be inspected. Nothing left to protect.
        }
        catch (Exception ex) when (NativeFiles.IsBusy(ex) && item.Attempts < MaxAttempts)
        {
            // Still being written or held open. Look again shortly.
            lock (pending)
                pending.TryAdd(path, item with { Due = DateTime.UtcNow.AddSeconds(2), Attempts = item.Attempts + 1 });
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is InvalidOperationException)
        {
            counters.Skipped();
        }
    }

    private List<KeyValuePair<string, Pending>> TakeDue(DateTime now)
    {
        lock (pending)
        {
            var due = pending.Where(entry => entry.Value.Due <= now).Take(PerTick).ToList();
            foreach (var entry in due)
                pending.Remove(entry.Key);
            return due;
        }
    }

    private void Enqueue(string root, string path)
    {
        if (!FileInspector.Interesting(Path.GetFileName(path)))
            return;
        lock (pending)
        {
            if (pending.Count >= MaxPending && !pending.ContainsKey(path))
            {
                counters.Skipped();
                return;
            }
            // Each further write pushes the inspection back, but never more than five seconds past the first one.
            var now = DateTime.UtcNow;
            var latest = pending.TryGetValue(path, out var known) ? known.Latest : now.AddSeconds(5);
            pending[path] = new Pending(root, now + Settle < latest ? now + Settle : latest, latest, 0);
        }
    }

    private void RefreshRoots(string state)
    {
        string[] wanted = options.ConsoleMode
            ? [Directory.CreateDirectory(Path.Combine(state, "watch")).FullName]
            : InstalledRoots();
        foreach (var gone in watches.Keys.Except(wanted, StringComparer.OrdinalIgnoreCase).ToList())
        {
            watches[gone].Watcher.Dispose();
            watches.Remove(gone);
        }
        foreach (var root in wanted.Where(root => !watches.ContainsKey(root)))
        {
            // A folder that is, or sits behind, a link is not watched: its owner could aim it anywhere.
            if (NativeFiles.ResolveDirectory(root) is not { } canonical)
                continue;
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                };
                watcher.Created += (_, e) => Enqueue(canonical, e.FullPath);
                watcher.Changed += (_, e) => Enqueue(canonical, e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(canonical, e.FullPath);
                watcher.Error += (_, _) => { lock (resweep) resweep.Add(root); };
                watcher.EnableRaisingEvents = true;
                watches[root] = new Watch(canonical, watcher);
                lock (resweep)
                    resweep.Add(root);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                counters.Skipped();
            }
        }
    }

    /// <summary>
    /// Catches up on files that arrived in the last day while nothing was watching: at service start, for a
    /// newly watched folder, and after Windows reports that change notifications were lost.
    /// </summary>
    private void Resweep()
    {
        string[] roots;
        lock (resweep)
        {
            roots = [.. resweep];
            resweep.Clear();
        }
        var recent = DateTime.UtcNow.AddDays(-1);
        var walk = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            MaxRecursionDepth = 3,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.System
        };
        foreach (var root in roots)
        {
            if (!watches.TryGetValue(root, out var watch))
                continue;
            try
            {
                foreach (var file in new DirectoryInfo(root).EnumerateFiles("*", walk).Take(20000)
                    .Where(f => FileInspector.Interesting(f.Name) && (f.LastWriteTimeUtc >= recent || f.CreationTimeUtc >= recent))
                    .Take(SweepLimit))
                    Enqueue(watch.Canonical, file.FullName);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                counters.Skipped();
            }
        }
    }

    private void StopWatching()
    {
        foreach (var watch in watches.Values)
            watch.Watcher.Dispose();
        watches.Clear();
        lock (pending)
            pending.Clear();
    }

    private static int SafeHeld(ShieldStore store)
    {
        try { return store.HeldCount; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    /// <summary>Every local profile's landing folders, plus the shared ones.</summary>
    private static string[] InstalledRoots()
    {
        string[] perUser = ["Downloads", "Desktop", "Documents", @"OneDrive\Desktop", @"OneDrive\Documents",
            @"AppData\Local\Temp", @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"];
        var roots = new List<string>();
        try
        {
            using var profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            foreach (var sid in profiles?.GetSubKeyNames() ?? [])
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal))
                    continue;
                using var profile = profiles!.OpenSubKey(sid);
                if (profile?.GetValue("ProfileImagePath") is string home && Path.IsPathFullyQualified(home))
                    roots.AddRange(perUser.Select(folder => Path.Combine(home, folder)));
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Shared folders are still watched below.
        }

        var shared = Environment.GetEnvironmentVariable("PUBLIC");
        if (shared is not null && Path.IsPathFullyQualified(shared))
            roots.AddRange(new[] { "Desktop", "Downloads", "Documents" }.Select(folder => Path.Combine(shared, folder)));
        roots.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)));
        return [.. roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}
