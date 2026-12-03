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
    DetectionLog detections, ILogger<ShieldWorker> logger) : BackgroundService
{
    private const int MaxPending = 4096, PerTick = 24, QuickAttempts = 5, MaxAttempts = 8, SweepLimit = 4000;
    // A flagged file that Windows refuses to delete although no program is running from it is tried in full
    // this many times, about an hour, before it counts as skipped. A running program is never given up on.
    private const int InUseAttempts = MaxAttempts + 12;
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

    // Watched root to the SID of its user, DetectionLog.Everyone for a shared folder. Used only by the worker loop.
    private readonly Dictionary<string, string?> owners = new(StringComparer.OrdinalIgnoreCase);

    // Watched root to the profile folder of its user, or the Public folder for a shared one: what one user's
    // share of the quarantine is counted by. No entry for a folder an administrator added. Used only by the worker loop.
    private readonly Dictionary<string, string> shares = new(StringComparer.OrdinalIgnoreCase);

    // Flagged files that could not be taken yet because a program is using them. Used only by the worker loop.
    private readonly HashSet<string> inUse = new(StringComparer.OrdinalIgnoreCase);

    // Flagged files that could not be taken because the quarantine had no room. They are looked at again
    // when the number of held items goes down. Used only by the worker loop.
    private readonly Dictionary<string, Pending> noRoom = new(StringComparer.OrdinalIgnoreCase);
    private int heldBefore;

    // Watch folders from settings that turned out to be Windows, Program Files or ProgramData. Used only by the worker loop.
    private int refused;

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
                            RefreshRoots(state, active.Settings.WatchFolders ?? []);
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
                        var context = new ShieldContext(mode, active.Settings.Profile, active.BlockedHashes,
                            active.Settings.StopsRunningPrograms);
                        foreach (var (path, item) in TakeDue(now))
                            Handle(shield, context, path, item);
                    }

                    if (now >= nextReport)
                    {
                        var held = SafeHeld(store);
                        // Room was made: an administrator restored or deleted held items. Try the waiting files again.
                        if (held < heldBefore && noRoom.Count > 0)
                        {
                            lock (pending)
                                foreach (var (path, item) in noRoom)
                                    pending.TryAdd(path, item with { Due = now, Latest = now });
                            noRoom.Clear();
                        }
                        heldBefore = held;
                        counters.Report(mode, watches.Count, held,
                            held >= ShieldStore.MaxHeld ? "Quarantine is full. Nothing more can be taken until held items are reviewed."
                            : noRoom.Count > 0 ? $"{noRoom.Count} flagged file(s) could not be quarantined: one user's share of the quarantine is full. Review the held items."
                            : refused > 0 ? "A watch folder in settings is Windows, Program Files or ProgramData, or inside one of them, and is not watched."
                            : inUse.Count == 1 ? "A flagged file is in use by a running program. It will be quarantined when the program exits."
                            : inUse.Count > 1 ? $"{inUse.Count} flagged files are in use by running programs. They will be quarantined when the programs exit."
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
        bool wasInUse = inUse.Remove(path);
        bool hadNoRoom = noRoom.Remove(path);
        try
        {
            // A file already known to be flagged and in use is asked about cheaply first. While the program
            // runs, this never gives up: a known-bad program must not drop out of sight because time passed.
            // With stopping on, the full pass runs each time instead, because it is the one that ends the program:
            // a second copy that was started since, or stopping that was switched on since, is then acted on.
            if (wasInUse && !context.StopRunning && NativeFiles.IsMapped(path))
            {
                Later(path, item);
                return;
            }
            var result = shield.Process(path, item.Root, context, shares.GetValueOrDefault(item.RootKey));
            if (item.Stamp is { } stamp)
            {
                if (swept.Count >= 100_000)
                    swept.Clear();
                swept[path] = stamp;
            }
            if (result is null)
                return;
            if (result.InUse)
            {
                // Inspected and flagged, but Windows refuses the delete. A refusal that is not a running program
                // is tried for about an hour and then counted as skipped, because each try copies the file.
                if (item.Attempts >= InUseAttempts && !NativeFiles.IsMapped(path))
                {
                    counters.Skipped();
                    return;
                }
                Later(path, item);
                if (wasInUse)
                    return;
                counters.Inspected();
                counters.Flagged(false);
                Tell(item, result, "in use");
                logger.LogWarning("A flagged file is in use by a running program and could not be quarantined yet. It will be taken when the program exits. Run '0xBARRA shield log' as an administrator.");
                return;
            }
            if (!wasInUse)
                counters.Inspected();
            if (result.Action == ShieldAction.None)
                return;
            if (result.StoreFull && noRoom.Count < MaxPending)
                noRoom[path] = item;
            // A file that is left in place is inspected again on every write and on every sweep after a
            // change of policy. It was flagged once: it is counted once, journaled once and listed once.
            if (result.Quarantine is null && !result.Fresh)
                return;
            if ((wasInUse || hadNoRoom) && result.Quarantine is not null)
                counters.Taken(); // it was counted as flagged when it was first found in use, or found with no room for it
            else
                counters.Flagged(result.Quarantine is not null);
            Tell(item, result, result.RenamedTo is not null ? "renamed"
                : result.Quarantine is null ? "recorded" : result.Stopped > 0 ? "stopped" : "quarantined");
            if (result.RenamedTo is not null)
                logger.LogWarning("A {Level} file (score {Score}) with a deceptive name is too large to quarantine. It was renamed where it is, so it no longer opens as a program. Run '0xBARRA shield log' as an administrator.",
                    result.Verdict.Level, result.Verdict.Score);
            else if (result.StoreFull)
                logger.LogWarning("A {Level} file (score {Score}) could not be quarantined because the quarantine has no room. Run '0xBARRA quarantine list' as an administrator and review the held items.",
                    result.Verdict.Level, result.Verdict.Score);
            // The event log is readable by every local user, so it carries no path. Details are in the journal.
            if (result.Quarantine is not null && result.Stopped > 0)
                logger.LogWarning("Ended {Count} running process(es) of a {Level} file (score {Score}) and quarantined the file. Run '0xBARRA quarantine list' as an administrator.",
                    result.Stopped, result.Verdict.Level, result.Verdict.Score);
            else if (result.Quarantine is not null)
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

    /// <summary>Looks at an in-use file again: after 2 s five times, then every 30 s, then every five minutes.</summary>
    private void Later(string path, Pending item)
    {
        var delay = item.Attempts < QuickAttempts ? 2 : item.Attempts < MaxAttempts ? 30 : 300;
        lock (pending)
            pending.TryAdd(path, item with { Due = DateTime.UtcNow.AddSeconds(delay), Attempts = Math.Min(item.Attempts + 1, 100_000) });
        inUse.Add(path);
    }

    /// <summary>Lists a detection for whoever the folder belongs to. See DetectionLog for who that is.</summary>
    private void Tell(Pending item, Inspection result, string action)
    {
        var strongest = result.Verdict.Findings.OrderByDescending(finding => finding.Weight).FirstOrDefault();
        var owner = owners.GetValueOrDefault(item.RootKey);
        var folder = Path.GetFileName(item.RootKey);
        detections.Add(owner, DateTimeOffset.UtcNow, Path.GetFileName(result.Path),
            owner == DetectionLog.Everyone ? (folder == "Startup" ? "Startup for all users" : "Public " + folder) : folder,
            result.Verdict.Level, action, strongest?.Detail ?? "");
    }

    private List<KeyValuePair<string, Pending>> TakeDue(DateTime now)
    {
        lock (pending)
        {
            var due = WorkOrder.Next(pending.Where(entry => entry.Value.Due <= now), entry => entry.Value.RootKey,
                entry => entry.Value.Due, PerTick);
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

    private void RefreshRoots(string state, string[] extra)
    {
        // Folders an administrator added in settings, for example an upload folder on a server. In the
        // development console they are ignored: it watches its own temporary folder and nothing else.
        var installed = options.ConsoleMode ? [] : InstalledRoots();
        // A watch folder from settings is compared by its real location, not by how it was written: a short
        // name, a trailing dot or a link can spell Windows or Program Files in a way the text does not show.
        string[] added = options.ConsoleMode ? [] : [.. extra.Where(Directory.Exists).Select(Path.TrimEndingDirectorySeparator)];
        string[] safe = [.. added.Where(folder => NativeFiles.ResolveDirectory(folder) is not { } location || !Settings.InsideSystemFolder(location))];
        refused = added.Length - safe.Length;
        string[] wanted = options.ConsoleMode
            ? [Directory.CreateDirectory(Path.Combine(state, "watch")).FullName]
            : [.. installed.Select(root => root.Root).Concat(safe).Distinct(StringComparer.OrdinalIgnoreCase)];
        // Whose folder each root is: that decides who may be told the name of a file taken from it. A folder
        // an administrator added, such as a server upload folder, has no owner and stays with administrators.
        owners.Clear();
        shares.Clear();
        foreach (var (root, owner, share) in installed)
        {
            owners.TryAdd(root, owner);
            if (share is not null)
                shares.TryAdd(root, share);
        }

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
            // Not the System attribute: any user can set it on a file of their own, and a sweep must not skip those.
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline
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
        inUse.Clear();
        noRoom.Clear();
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

    /// <summary>
    /// Every local profile's landing folders with the SID of the profile's user, plus the shared ones, which
    /// every user can read and so belong to everyone. Share is the folder one user's part of the quarantine
    /// is counted by: the profile, or the Public folder. The all-users Startup folder has none, because only
    /// administrators can write to it.
    /// </summary>
    private static (string Root, string? Owner, string? Share)[] InstalledRoots()
    {
        var roots = new List<(string Root, string? Owner, string? Share)>();
        try
        {
            using var profiles = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            foreach (var sid in profiles?.GetSubKeyNames() ?? [])
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) && !sid.StartsWith("S-1-12-1-", StringComparison.Ordinal))
                    continue;
                using var profile = profiles!.OpenSubKey(sid);
                if (profile?.GetValue("ProfileImagePath") is string home && Path.IsPathFullyQualified(home))
                {
                    var share = NativeFiles.ResolveDirectory(home);
                    roots.AddRange(ProfileFolders.Of(home).Select(folder => (folder, (string?)sid, share)));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Shared folders are still watched below.
        }

        var shared = Environment.GetEnvironmentVariable("PUBLIC");
        if (shared is not null && Path.IsPathFullyQualified(shared))
        {
            var share = NativeFiles.ResolveDirectory(shared);
            roots.AddRange(new[] { "Desktop", "Downloads", "Documents" }
                .Select(folder => (Path.Combine(shared, folder), (string?)DetectionLog.Everyone, share)));
        }
        roots.Add((Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), DetectionLog.Everyone, null));
        return [.. roots.Where(root => Directory.Exists(root.Root)).DistinctBy(root => root.Root, StringComparer.OrdinalIgnoreCase)];
    }
}
