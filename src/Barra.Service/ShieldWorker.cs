using Barra.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

/// <summary>
/// Watches the folders where new files land and hands each arrival to the shield before a user opens it.
/// Work is bounded: a short settle delay, a capped queue and a fixed number of files per tick, so a build
/// or an installer writing thousands of files slows the shield down instead of the computer. Work that a
/// limit pushed out is not forgotten: the folder is swept again once the queue has drained.
/// </summary>
internal sealed class ShieldWorker(RuntimeOptions options, PolicyState policy, ShieldCounters counters,
    ILogger<ShieldWorker> logger) : BackgroundService
{
    private const int MaxPending = 4096, PerTick = 24, QuickAttempts = 5, MaxAttempts = 8, SweepLimit = 4000;
    private static readonly TimeSpan Settle = TimeSpan.FromMilliseconds(800);

    private sealed record Pending(string Root, string RootKey, DateTime Due, DateTime Latest, int Attempts,
        (long Length, long Written)? Stamp);
    private sealed record Watch(string Canonical, (uint, ulong)? Identity, FileSystemWatcher Watcher);

    private readonly Dictionary<string, Pending> pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Watch> watches = new(StringComparer.OrdinalIgnoreCase);

    // Size and write time of files a sweep has already had inspected. Without it, a sweep after an overflow
    // queues the same first few thousand files every time and never reaches the rest. A load test showed
    // exactly that: 15 of 100 deceptive files in a 6000-file burst were still there after ten minutes.
    // Used only by the worker loop.
    private readonly Dictionary<string, (long Length, long Written)> swept = new(StringComparer.OrdinalIgnoreCase);

    // Written by watcher callbacks on thread-pool threads and drained by the worker loop. All under one lock.
    private readonly Lock signals = new();
    private readonly HashSet<string> resweep = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> overflowed = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> broken = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<(string RootKey, string Directory)> arrivals = [];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Hand control back before doing any work. The host runs this method inline until its first await, and
        // Windows gives a service 30 seconds to report that it started. A first folder sweep can take longer.
        await Task.Yield();
        if (options.StateDirectory is not { } state)
        {
            counters.Report("not available in the development console", 0, 0, null);
            return;
        }

        ShieldStore store;
        try
        {
            store = new ShieldStore(state);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            counters.Report("unavailable", 0, 0, "The shield store could not be opened. File protection is not running.");
            logger.LogError("The shield store could not be opened. File protection is not running.");
            return;
        }

        var shield = new FileShield(store);
        var nextRoots = DateTime.MinValue;
        var nextReport = DateTime.MinValue;
        string? appliedStamp = null, lastFault = null;
        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Nothing a file, a folder or Windows does in one pass may end the worker: an unhandled exception
                // in a hosted service stops the whole process, and with it all protection.
                try
                {
                    var active = policy.Current;
                    var mode = active?.Settings.ShieldMode ?? "starting";
                    var now = DateTime.UtcNow;
                    if (active is null || mode == "off")
                    {
                        StopWatching();
                        nextRoots = DateTime.MinValue;
                        appliedStamp = null;
                    }
                    else
                    {
                        if (DropBroken() || now >= nextRoots)
                        {
                            RefreshRoots(state);
                            nextRoots = now.AddSeconds(15);
                        }
                        // A stricter mode, profile or feed applies to what is already there, not only to new arrivals:
                        // a file that audit merely recorded is taken once enforcement is switched on.
                        if (active.Stamp != appliedStamp)
                        {
                            appliedStamp = active.Stamp;
                            swept.Clear();
                            lock (signals)
                                resweep.UnionWith(watches.Keys);
                        }
                        Sweep();
                        var context = new ShieldContext(mode, active.Settings.Profile, active.BlockedHashes);
                        foreach (var (path, item) in TakeDue(now))
                            Handle(shield, context, path, item);
                    }

                    if (now >= nextReport)
                    {
                        var held = SafeHeld(store);
                        counters.Report(mode, watches.Count, held,
                            held >= ShieldStore.MaxHeld ? "Quarantine is full. Nothing more can be taken until held items are reviewed."
                            : store.AllowlistUnreadable ? "The shield allowlist is unreadable and is being ignored."
                            : null);
                        nextReport = now.AddSeconds(2);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    counters.Skipped();
                    if (ex.GetType().Name != lastFault)
                        logger.LogError("The shield hit an unexpected {Fault} and continued.", lastFault = ex.GetType().Name);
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
            if (item.Stamp is { } stamp)
            {
                if (swept.Count >= 100_000)
                    swept.Clear();
                swept[path] = stamp;
            }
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
            // Still being written or held open. Look again in 2 s, and after five tries every 30 s, so that a
            // file someone keeps open for a while is still inspected once it is released.
            var delay = item.Attempts < QuickAttempts ? 2 : 30;
            lock (pending)
                pending.TryAdd(path, item with { Due = DateTime.UtcNow.AddSeconds(delay), Attempts = item.Attempts + 1 });
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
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

    private void Enqueue(string rootKey, string canonical, string path, (long Length, long Written)? stamp = null)
    {
        if (!FileInspector.Interesting(Path.GetFileName(path)))
            return;
        lock (pending)
        {
            if (pending.Count < MaxPending || pending.ContainsKey(path))
            {
                // Each further write pushes the inspection back, but never more than five seconds past the first one.
                var now = DateTime.UtcNow;
                var latest = pending.TryGetValue(path, out var known) ? known.Latest : now.AddSeconds(5);
                pending[path] = new Pending(canonical, rootKey, now + Settle < latest ? now + Settle : latest, latest, 0, stamp);
                return;
            }
        }
        // Deferred, not dropped: the folder is swept again when the queue has room. The two locks are never held
        // together, so a watcher callback and the worker loop cannot deadlock.
        lock (signals)
            overflowed.Add(rootKey);
    }

    /// <summary>Disposes watchers that reported an error. Returns true when any did, so they are recreated at once.</summary>
    private bool DropBroken()
    {
        string[] roots;
        lock (signals)
        {
            roots = [.. broken];
            broken.Clear();
        }
        foreach (var root in roots)
            if (watches.Remove(root, out var watch))
                watch.Watcher.Dispose();
        return roots.Length > 0;
    }

    private void RefreshRoots(string state)
    {
        string[] wanted = options.ConsoleMode
            ? [Directory.CreateDirectory(Path.Combine(state, "watch")).FullName]
            : InstalledRoots();

        // A watcher keeps following the directory it opened. If that folder was deleted and recreated, or renamed
        // away and replaced, the path now names a different directory that nothing is watching.
        foreach (var (root, watch) in watches.ToList())
        {
            if (wanted.Contains(root, StringComparer.OrdinalIgnoreCase) && watch.Watcher.EnableRaisingEvents
                && SafeIdentity(root) is { } identity && identity == watch.Identity)
                continue;
            watch.Watcher.Dispose();
            watches.Remove(root);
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
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size
                };
                watcher.Created += (_, e) => Arrived(root, canonical, e.FullPath);
                watcher.Renamed += (_, e) => Arrived(root, canonical, e.FullPath);
                watcher.Changed += (_, e) => Enqueue(root, canonical, e.FullPath);
                watcher.Error += (_, _) => { lock (signals) broken.Add(root); };
                watcher.EnableRaisingEvents = true;
                watches[root] = new Watch(canonical, SafeIdentity(root), watcher);
                lock (signals)
                    resweep.Add(root);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                counters.Skipped();
            }
        }
    }

    /// <summary>
    /// A new or renamed entry. A file is queued. A folder is swept, because moving a whole folder into a
    /// watched one raises a single event for the folder and none for the files inside it.
    /// </summary>
    private void Arrived(string rootKey, string canonical, string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                lock (signals)
                    if (arrivals.Count < 256)
                        arrivals.Add((rootKey, path));
                    else
                        overflowed.Add(rootKey);
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
        }
        Enqueue(rootKey, canonical, path);
    }

    /// <summary>
    /// Queues files that no event announced: recent files in a newly watched folder or after a policy change,
    /// everything in a folder that was moved in, and whatever an overflow dropped once the queue has room.
    /// </summary>
    private void Sweep()
    {
        string[] roots;
        (string RootKey, string Directory)[] folders;
        int queued;
        lock (pending)
            queued = pending.Count;
        lock (signals)
        {
            if (overflowed.Count > 0 && queued < MaxPending / 4)
            {
                resweep.UnionWith(overflowed);
                overflowed.Clear();
            }
            roots = [.. resweep];
            resweep.Clear();
            folders = [.. arrivals];
            arrivals.Clear();
        }

        var recent = DateTime.UtcNow.AddDays(-1);
        foreach (var root in roots)
            if (watches.TryGetValue(root, out var watch))
                Walk(root, watch.Canonical, root, file => file.LastWriteTimeUtc >= recent || file.CreationTimeUtc >= recent);
        foreach (var (rootKey, directory) in folders)
            if (watches.TryGetValue(rootKey, out var watch))
                Walk(rootKey, watch.Canonical, directory, _ => true);
    }

    private void Walk(string rootKey, string canonical, string directory, Func<FileInfo, bool> include)
    {
        var options = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            MaxRecursionDepth = 8,
            IgnoreInaccessible = true,
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.System
        };
        try
        {
            foreach (var file in new DirectoryInfo(directory).EnumerateFiles("*", options).Take(50000)
                .Where(file => FileInspector.Interesting(file.Name) && include(file)
                    && !(swept.TryGetValue(file.FullName, out var known) && known == (file.Length, file.LastWriteTimeUtc.Ticks)))
                .Take(SweepLimit))
                Enqueue(rootKey, canonical, file.FullName, (file.Length, file.LastWriteTimeUtc.Ticks));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            counters.Skipped();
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

    private static (uint, ulong)? SafeIdentity(string directory)
    {
        try { return NativeFiles.DirectoryId(directory); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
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
        roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        return [.. roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase)];
    }
}
