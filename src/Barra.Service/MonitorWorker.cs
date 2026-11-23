using System.Security.Cryptography;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Barra.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;

internal sealed class MonitorWorker(RuntimeOptions options, MonitorState state, ILogger<MonitorWorker> logger) : BackgroundService
{
    private readonly SnapshotReview review = new();
    private readonly Expiry expiry = new();
    private string? lastIssue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            var settings = Settings.Defaults;
            var intel = new IntelState("not configured", null, 0, 0);
            var guard = review.State("disabled");
            var controls = Inventory();
            var firewall = new FirewallState("not configured", 0, 0, "No transaction available");
            var recovery = new RecoveryState("no snapshot", null, null);
            string? issue = null;
            try
            {
                if (!options.ConsoleMode)
                {
                    var directory = options.StateDirectory;
                    (firewall, recovery) = FirewallInventory.Read(directory, now);
                    if (firewall.State == "expired")
                    {
                        await expiry.TryRestoreAsync(directory, stoppingToken);
                        (firewall, recovery) = FirewallInventory.Read(directory, DateTimeOffset.UtcNow);
                    }
                    settings = Protocol.Parse<Settings>(LocalFiles.ReadBounded(Path.Combine(directory, "settings.json"), 8192));
                    settings.Validate();
                    var activeFeed = ReadActiveFeed(directory);
                    if (activeFeed is not null)
                    {
                        var payload = LocalFiles.ReadBounded(Path.Combine(activeFeed, "feed.json"), Intelligence.MaxFeedBytes);
                        var signature = LocalFiles.ReadBounded(Path.Combine(activeFeed, "feed.sig"), 512);
                        var publicKey = Encoding.UTF8.GetString(LocalFiles.ReadBounded(Path.Combine(activeFeed, "feed.pub"), 4096));
                        if (!Intelligence.Verify(payload, signature, publicKey))
                            throw new InvalidDataException("Signature verification failed.");
                        var feed = Intelligence.Read(payload, now);
                        var active = feed.Indicators.Count(item => item.ValidUntil > now);
                        intel = new IntelState(active > 0 ? "verified" : "verified / no active indicators", feed.SourceId,
                            active, feed.Indicators.Length - active);
                        if (settings.GuardMode == "review-only")
                        {
                            var preview = Intelligence.Compile(feed, Convert.ToHexStringLower(SHA256.HashData(payload)),
                                settings.Profile, true, now);
                            var ids = preview.Decisions.Where(d => d.Action == "guard-review").Select(d => d.Id).ToHashSet();
                            guard = await review.SweepAsync(feed.Indicators.Where(i => ids.Contains(i.Id)),
                                Path.Combine(directory, "review-images"), stoppingToken);
                        }
                    }
                    if (settings.GuardMode == "review-only" && guard.Mode == "disabled")
                        guard = review.State("waiting for verified feed");
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException
                or ArgumentException or JsonException or System.ComponentModel.Win32Exception)
            {
                issue = "Configuration, feed or policy state could not be verified. Check the protected state directory.";
                guard = review.State("paused");
            }

            if (issue is not null && issue != lastIssue)
                logger.LogError("{Issue}", issue);
            lastIssue = issue;
            state.Update(new Status(options.ConsoleMode ? "development console" : "Windows service",
                issue is not null || firewall.State is "drift" or "expired" or "interrupted" or "unavailable"
                    ? "degraded" : "online",
                "4.0.0", settings.Profile, Environment.OSVersion.Version.ToString(), now, controls,
                intel, guard, firewall, recovery, issue));
            await Task.Delay(TimeSpan.FromSeconds(settings.ScanIntervalSeconds), stoppingToken);
        }
    }

    private static string? ReadActiveFeed(string state)
    {
        var pointer = Path.Combine(state, "intel-current");
        if (!File.Exists(pointer))
            return null;
        var value = Encoding.ASCII.GetString(LocalFiles.ReadBounded(pointer, 36));
        if (!Guid.TryParseExact(value, "D", out var id) || id == Guid.Empty)
            throw new InvalidDataException("Invalid feed pointer.");
        return Path.Combine(state, "intel", id.ToString("D"));
    }

    private static Control[] Inventory()
    {
        string ServiceState(string name)
        {
            try
            {
                using var service = new ServiceController(name);
                return service.Status.ToString();
            }
            catch (InvalidOperationException)
            {
                return "unavailable";
            }
        }

        string Dword(string key, string name)
        {
            try
            {
                return Registry.GetValue(key, name, null) is int value ? value.ToString() : "unconfigured";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
            {
                return "unknown";
            }
        }

        const string policies = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies";
        return
        [
            new("AppLocker", ServiceState("AppIDSvc"), "Application Identity service only"),
            new("App Control", File.Exists(Path.Combine(Environment.SystemDirectory, "CiTool.exe")) ? "tool detected" : "unknown",
                "CiTool availability only"),
            new("Windows Firewall", ServiceState("MpsSvc"), "Firewall service only"),
            new("UAC EnableLUA", Dword(policies + @"\System", "EnableLUA"), "Local registry posture"),
            new("AutoRun NoDriveTypeAutoRun", Dword(policies + @"\Explorer", "NoDriveTypeAutoRun"), "Local registry posture")
        ];
    }
}
