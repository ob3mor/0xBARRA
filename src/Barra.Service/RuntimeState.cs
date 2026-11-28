using Barra.Core;

internal sealed record RuntimeOptions(bool ConsoleMode, string? DevelopmentState)
{
    public string Pipe => ConsoleMode ? Product.DevelopmentPipe : Product.PipeName;

    /// <summary>Null in a plain development console, which reads posture and touches no state.</summary>
    public string? StateDirectory => ConsoleMode
        ? DevelopmentState
        : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "state"));
}

/// <summary>Latest status snapshot, published by the monitor and served by the pipe.</summary>
internal sealed class MonitorState
{
    private Status? status;
    public Status? Current => Volatile.Read(ref status);
    public void Update(Status snapshot) => Volatile.Write(ref status, snapshot);
}

/// <summary>Stamp changes whenever the shield mode, the profile or the set of blocked hashes changes.</summary>
internal sealed record ActivePolicy(Settings Settings, IReadOnlySet<string> BlockedHashes)
{
    public string Stamp { get; } =
        $"{Settings.ShieldMode}|{Settings.Profile}|{string.Join('|', Settings.WatchFolders ?? [])}|{string.Join(',', BlockedHashes.Order(StringComparer.Ordinal))}";
}

/// <summary>Verified settings and feed hashes, published by the monitor and read by the shield.</summary>
internal sealed class PolicyState
{
    private ActivePolicy? policy;
    public ActivePolicy? Current => Volatile.Read(ref policy);
    public void Update(ActivePolicy active) => Volatile.Write(ref policy, active);
}

/// <summary>Session counters only. Paths and hashes stay in the administrator-only journal.</summary>
internal sealed class ShieldCounters
{
    private long inspected, flagged, quarantined, skipped, lastDetection;
    private volatile string mode = "starting";
    private volatile string? problem;
    private volatile int roots, held;

    public void Inspected() => Interlocked.Increment(ref inspected);
    public void Skipped() => Interlocked.Increment(ref skipped);

    public void Flagged(bool moved)
    {
        Interlocked.Increment(ref flagged);
        if (moved)
            Interlocked.Increment(ref quarantined);
        Interlocked.Exchange(ref lastDetection, DateTimeOffset.UtcNow.UtcTicks);
    }

    /// <summary>A file that was already counted as flagged while it was in use has now been quarantined.</summary>
    public void Taken()
    {
        Interlocked.Increment(ref quarantined);
        Interlocked.Exchange(ref lastDetection, DateTimeOffset.UtcNow.UtcTicks);
    }

    /// <summary>Something that leaves the shield running but weaker, shown as a degraded status. Null when healthy.</summary>
    public string? Problem => problem;

    public void Report(string currentMode, int watchedRoots, int heldItems, string? currentProblem)
    {
        mode = currentMode;
        roots = watchedRoots;
        held = heldItems;
        problem = currentProblem;
    }

    public ShieldState Snapshot()
    {
        var last = Interlocked.Read(ref lastDetection);
        return new(mode, roots, Interlocked.Read(ref inspected), Interlocked.Read(ref flagged),
            Interlocked.Read(ref quarantined), Interlocked.Read(ref skipped), held,
            last == 0 ? null : new DateTimeOffset(last, TimeSpan.Zero));
    }
}
