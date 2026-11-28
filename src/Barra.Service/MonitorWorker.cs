using System.Security.Cryptography;
using System.Text;
using Barra.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Re-reads settings, the signed feed and firewall state on a short interval and publishes one status
/// snapshot. A file that fails verification never takes effect: the last valid settings stay active and
/// the feed contributes nothing until it verifies again.
/// </summary>
internal sealed class MonitorWorker(RuntimeOptions options, MonitorState state, PolicyState policy,
    ShieldCounters shield, ILogger<MonitorWorker> logger) : BackgroundService
{
    private static readonly IReadOnlySet<string> NoHashes = new HashSet<string>();
    private readonly SnapshotReview review = new();
    private DateTimeOffset nextExpiryAttempt, statusWritten;
    private string? lastIssue, statusMark;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield(); // see ShieldWorker: nothing may run inside service start
        var settings = Settings.Defaults;
        string? lastFault = null;
        while (!stoppingToken.IsCancellationRequested)
        {
            // An unhandled exception in a hosted service stops the whole process, shield included. One bad
            // cycle is logged and the next one runs.
            try
            {
                settings = await CycleAsync(settings, stoppingToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (ex.GetType().Name != lastFault)
                    logger.LogError("The monitor hit an unexpected {Fault} and continued.", lastFault = ex.GetType().Name);
            }
            await Task.Delay(TimeSpan.FromSeconds(settings.ScanIntervalSeconds), stoppingToken);
        }
    }

    private async Task<Settings> CycleAsync(Settings settings, CancellationToken stoppingToken)
    {
        {
            var now = DateTimeOffset.UtcNow;
            var intel = new IntelState("not configured", null, 0, 0);
            var guard = review.State("disabled");
            var firewall = new FirewallState("not configured", 0, 0, "No owned firewall transaction");
            var recovery = new RecoveryState("no snapshot", null, null);
            var blocked = NoHashes;
            var issues = new List<string>();

            if (options.StateDirectory is { } directory)
            {
                try
                {
                    var path = Path.Combine(directory, "settings.json");
                    if (!options.ConsoleMode || File.Exists(path))
                        settings = Settings.Read(path);
                }
                catch (Exception ex) when (LocalFiles.IsInputFault(ex))
                {
                    issues.Add("Settings could not be verified. The last valid settings stay active.");
                }

                try
                {
                    if (ReadFeed(directory, now) is { } feed)
                    {
                        var active = feed.Indicators.Count(item => item.ValidUntil > now);
                        intel = new IntelState(active > 0 ? "verified" : "verified / no active indicators",
                            feed.SourceId, active, feed.Indicators.Length - active);
                        blocked = Intelligence.ApprovedHashes(feed, now);
                        if (settings.GuardMode == "review-only")
                        {
                            var named = Intelligence.Compile(feed, "", settings.Profile, true, now).Decisions
                                .Where(d => d.Action == "file-block").Select(d => d.Id).ToHashSet();
                            guard = await review.SweepAsync(
                                feed.Indicators.Where(i => i.ImageName is not null && named.Contains(i.Id)),
                                Path.Combine(directory, "review-images"), stoppingToken);
                        }
                    }
                    else if (settings.GuardMode == "review-only")
                    {
                        guard = review.State("waiting for verified feed");
                    }
                }
                catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is System.ComponentModel.Win32Exception)
                {
                    issues.Add("The intelligence feed could not be verified and is not in use.");
                    intel = new IntelState("rejected", null, 0, 0);
                    guard = review.State("paused");
                }

                if (!options.ConsoleMode)
                    (firewall, recovery) = ReadFirewall(directory, now, issues);
            }

            policy.Update(new ActivePolicy(settings, blocked));
            if (shield.Problem is { } problem)
                issues.Add(problem);
            var issue = issues.Count == 0 ? null : string.Join(" ", issues);
            if (issue is not null && issue != lastIssue)
                logger.LogError("{Issue}", issue);
            lastIssue = issue;

            var degraded = issue is not null || firewall.State is "drift" or "expired" or "interrupted" or "unavailable";
            var status = new Status(options.ConsoleMode ? "development console" : "Windows service",
                degraded ? "degraded" : "online", Product.Version, settings.Profile,
                Environment.OSVersion.Version.ToString(), now, WindowsPosture.Inventory(), intel,
                shield.Snapshot(), guard, firewall, recovery, issue);
            state.Update(status);
            WriteStatusFile(status, now);
            return settings;
        }
    }

    /// <summary>
    /// The same snapshot as a file in the protected state folder, for an administrator who manages this
    /// computer from another one. The status pipe refuses every network logon on purpose, and a remote
    /// management session is one, so Fleet.ps1 reads this file instead. It holds nothing the pipe does not
    /// already give any local user, and only administrators can read the folder. Written when something an
    /// administrator would act on changes, and otherwise every 30 seconds as a sign of life.
    /// </summary>
    private void WriteStatusFile(Status status, DateTimeOffset now)
    {
        if (options.StateDirectory is not { } directory)
            return;
        var mark = $"{status.Health}|{status.Profile}|{status.Shield.Mode}|{status.Shield.Held}|{status.Shield.Flagged}|"
            + $"{status.Shield.Quarantined}|{status.Shield.Roots}|{status.Intel.State}|{status.Firewall.State}|{status.Issue}";
        if (mark == statusMark && now - statusWritten < TimeSpan.FromSeconds(30))
            return;
        try
        {
            LocalFiles.WriteJson(Path.Combine(directory, "status.json"), status);
            statusMark = mark;
            statusWritten = now;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A status file that cannot be written must not disturb the shield. The next cycle tries again.
        }
    }

    private (FirewallState, RecoveryState) ReadFirewall(string directory, DateTimeOffset now, List<string> issues)
    {
        try
        {
            var current = FirewallInventory.Read(directory, now);
            if (current.Item1.State != "expired" || now < nextExpiryAttempt)
                return current;
            // An approved block must not outlive its indicator. Remove the whole owned batch at the earliest expiry.
            nextExpiryAttempt = now.AddSeconds(30);
            FirewallInventory.RestoreExpired(directory, now);
            return FirewallInventory.Read(directory, DateTimeOffset.UtcNow);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) // COM and binder failures included
        {
            issues.Add("Firewall transaction state could not be verified. Check the protected state directory.");
            return (new("unavailable", 0, null, "Transaction state unreadable"), new("unknown", null, null));
        }
    }

    private static Feed? ReadFeed(string state, DateTimeOffset now)
    {
        var pointer = Path.Combine(state, "intel-current");
        if (!File.Exists(pointer))
            return null;
        var value = Encoding.ASCII.GetString(LocalFiles.ReadBounded(pointer, 36));
        if (!Guid.TryParseExact(value, "D", out var id) || id == Guid.Empty)
            throw new InvalidDataException("Invalid feed pointer.");

        var package = Path.Combine(state, "intel", id.ToString("D"));
        var payload = LocalFiles.ReadBounded(Path.Combine(package, "feed.json"), Intelligence.MaxFeedBytes);
        var signature = LocalFiles.ReadBounded(Path.Combine(package, "feed.sig"), 512);
        var publicKey = Encoding.UTF8.GetString(LocalFiles.ReadBounded(Path.Combine(package, "feed.pub"), 4096));
        if (!Intelligence.Verify(payload, signature, publicKey))
            throw new CryptographicException("Signature verification failed.");
        return Intelligence.Read(payload, now);
    }
}
