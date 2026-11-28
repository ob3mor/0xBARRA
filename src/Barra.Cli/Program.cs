using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Barra.Core;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

Console.OutputEncoding = Encoding.UTF8;
bool development = args.Length > 0 && args[0] == "--dev";
string[] command = development ? args[1..] : args;

try
{
    return await RunAsync(command);
}
catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is TimeoutException or OperationCanceledException
    or InvalidOperationException)
{
    Console.Error.WriteLine(ex.Message);
    return 2;
}

async Task<int> RunAsync(string[] input)
{
    switch (input)
    {
        case [] when !development && PortableBundle.Included:
        case ["open"]:
            return await Terminal.RunAsync(DashboardAsync);
        case ["open", "--snapshot"]:
            Terminal.RenderFrame(await DashboardAsync(0));
            return 0;
        case ["--extract", var directory] when PortableBundle.Included:
            PortableBundle.Extract(directory);
            return 0;
        case [] or ["--help"] or ["help"]:
            Console.WriteLine($"""
                {Product.DisplayName} {Product.Version} · offline Windows file shield
                Usage: 0xBARRA [--dev] <command>
                  open [--snapshot]              Dashboard, or standalone Windows posture
                  tui                            Dashboard: your detections, live alerts, and quarantine for an
                                                 administrator. Ctrl+P lists every command
                  tui --snapshot [--view NAME] [--keys "KEYS"]
                                                 One frame of a view, after pressing KEYS: letters, or enter esc
                                                 up down left right tab del backspace ctrl+p, space-separated
                  status [--json]                Current service snapshot
                  scan PATH [--json]             Inspect a file or folder without running anything
                  shield status                  Shield mode and session counters
                  shield log [--last N]          Detection journal (administrator)
                  quarantine list                Held files (administrator)
                  quarantine restore --id ID [--to DIR]   Put a file back and allowlist its hash
                  quarantine delete --id ID --confirm
                  diagnostics | capabilities     Windows controls and service state
                  policies list | verify         Read current policy posture
                  policies preview --profile PROFILE [feed options]
                  intel import --file PATH --dry-run [--signature PATH --key PATH]
                  intel list [--active-only]     Verified feed counts
                  guard status                   Process review counters
                  firewall list --owned          Owned batch and verification state
                  recovery list                  Latest transaction and restore state
                  privacy status                 What is and is not collected

                Feed options: --file PATH --signature PATH --key PATH (signature and key paired).
                shield log and quarantine accept --state DIRECTORY for a development state folder.
                scan exits 3 when it flags a file. Policy changes use the elevated scripts in admin.
                --dev selects the development console's separate pipe.
                """);
            if (PortableBundle.Included)
                Console.WriteLine("  --extract DIRECTORY            Export the complete bundle to a new directory.");
            return 0;
        case ["tui" or "dashboard", .. var flags]:
            return await DashboardCommandAsync(flags);
        case ["privacy", "status"]:
            Print(new { processEvents = false, processHistory = false, networkTelemetry = false,
                remoteFeedUpdates = false, cloudUpload = false, fileExecution = false,
                processTermination = "only a program running from a file the shield quarantines, unless turned off in settings",
                detectionJournal = "local, administrators only" });
            return 0;
        case ["scan", var target]: return ShieldCommands.Scan(target, json: false);
        case ["scan", var target, "--json"]: return ShieldCommands.Scan(target, json: true);
        case ["shield", "log", .. var flags]: return ShieldCommands.Journal(flags);
        case ["quarantine", .. var flags]: return ShieldCommands.Quarantine(flags);
        case ["intel", "import", .. var flags]:
            Print(PreviewFeed(flags, true));
            return 0;
        case ["policies", "preview", .. var flags]:
            Print(PreviewFeed(flags, false));
            return 0;
    }

    if (input is not (["status"] or ["status", "--json"] or ["diagnostics"] or ["capabilities"]
        or ["policies", "list" or "verify"] or ["intel", "list"] or ["intel", "list", "--active-only"]
        or ["shield", "status"] or ["guard", "status"] or ["firewall", "list", "--owned"] or ["recovery", "list"]))
        throw new ArgumentException("Unknown command or flags. Run 0xBARRA --help.");

    var connection = await FetchAsync();
    var snapshot = connection.Snapshot;
    if (snapshot is null)
    {
        if (input is ["status", "--json"])
            Print(new { health = "disconnected", error = connection.Error });
        else
            Console.Error.WriteLine(connection.Error);
        return 1;
    }

    switch (input)
    {
        case ["status"]:
            Console.WriteLine($"{Product.DisplayName} {snapshot.Version} | {snapshot.Health} | {snapshot.Profile} | shield {snapshot.Shield.Mode} | {snapshot.Host}");
            break;
        case ["status", "--json"] or ["diagnostics"]: Print(snapshot); break;
        case ["capabilities"] or ["policies", "list"]: Print(snapshot.Controls); break;
        case ["policies", "verify"]: Print(new { snapshot.Controls, snapshot.Firewall }); break;
        case ["intel", "list", "--active-only"]: Print(new { snapshot.Intel.State, snapshot.Intel.Source, snapshot.Intel.Active }); break;
        case ["intel", "list"]: Print(snapshot.Intel); break;
        case ["shield", "status"]: Print(snapshot.Shield); break;
        case ["guard", "status"]: Print(snapshot.Guard); break;
        case ["firewall", "list", "--owned"]: Print(snapshot.Firewall); break;
        case ["recovery", "list"]: Print(snapshot.Recovery); break;
    }
    return 0;
}

async Task<int> DashboardCommandAsync(string[] flags)
{
    const string usage = "Use tui [--snapshot [--view NAME] [--keys \"KEYS\"]] [--state DIRECTORY].";
    bool snapshot = false;
    string? view = null, state = null, keys = null;
    for (int i = 0; i < flags.Length; i++)
    {
        var value = i + 1 < flags.Length ? flags[i + 1] : null;
        switch (flags[i])
        {
            case "--snapshot" when !snapshot:
                snapshot = true;
                break;
            case "--view" when view is null && value is not null:
                view = flags[++i];
                break;
            case "--state" when state is null && value is not null:
                state = Path.GetFullPath(flags[++i]);
                break;
            case "--keys" when keys is null && value is not null:
                keys = flags[++i];
                break;
            default:
                throw new ArgumentException(usage);
        }
    }
    if (!snapshot && (view is not null || keys is not null))
        throw new ArgumentException(usage);
    // A state folder given here makes the dashboard treat this terminal as able to manage quarantine and
    // settings, and tells it where to look for them. That is for the development console's own temporary
    // folder only. On an installed copy the folder is always the one under Program Files.
    if (state is not null && !development)
        throw new ArgumentException("--state belongs to the development console: use it together with --dev.");
    if (!snapshot)
        return await Terminal.RunAsync(FetchAsync, state);
    Terminal.RenderFrame(await FetchAsync(0), view, state, keys);
    return 0;
}

Task<Connection> DashboardAsync(long? after)
{
    if (development || !OperatingSystem.IsWindows() || PortableBundle.ServiceInstalled())
        return FetchAsync(after);
    return Task.FromResult(new Connection(PortableBundle.ReadPosture(), null));
}

Task<Connection> FetchAsync(long? after = null) => StatusClient.FetchAsync(development, after);

static object PreviewFeed(string[] flags, bool import)
{
    var options = new Dictionary<string, string>(StringComparer.Ordinal);
    bool dryRun = false;
    for (int i = 0; i < flags.Length; i++)
    {
        var key = flags[i];
        if (key == "--dry-run" && !dryRun)
        {
            dryRun = true;
            continue;
        }
        if (key is not ("--file" or "--signature" or "--key" or "--profile") || i + 1 == flags.Length
            || flags[i + 1].StartsWith("--", StringComparison.Ordinal) || !options.TryAdd(key, flags[++i]))
            throw new ArgumentException("Invalid or duplicate preview flag.");
    }

    options.TryGetValue("--profile", out var profile);
    if (import && !dryRun)
        throw new ArgumentException("Use --dry-run for CLI import. Stage an approved feed using the operations guide.");
    profile ??= import ? "basic" : throw new ArgumentException("Use --profile basic|balanced|strict.");
    if (!Intelligence.IsProfile(profile))
        throw new ArgumentException("Select basic, balanced or strict.");
    bool signed = options.TryGetValue("--signature", out var signaturePath);
    if (signed != options.TryGetValue("--key", out var keyPath))
        throw new ArgumentException("Supply both --signature and --key.");
    if (!options.TryGetValue("--file", out var path))
    {
        if (import || signed)
            throw new ArgumentException("Supply --file PATH.");
        return new { profile, state = "preview only", firewall = profile == "basic" ? "review" : "signed reviewed candidates",
            shield = profile switch { "basic" => "audit only", "balanced" => "quarantine block-level files", _ => "quarantine suspicious files" },
            applicationControl = "inventory and hardening script", guard = profile == "basic" ? "disabled" : "optional review" };
    }

    var payload = LocalFiles.ReadBounded(path, Intelligence.MaxFeedBytes);
    if (signed && !Intelligence.Verify(payload, LocalFiles.ReadBounded(signaturePath!, 512),
            Encoding.UTF8.GetString(LocalFiles.ReadBounded(keyPath!, 4096))))
        throw new InvalidDataException("Feed signature verification failed.");

    var now = DateTimeOffset.UtcNow;
    var feed = Intelligence.Read(payload, now);
    return Intelligence.Compile(feed, Convert.ToHexStringLower(SHA256.HashData(payload)), profile, signed, now);
}

static void Print<T>(T value) => Console.WriteLine(JsonSerializer.Serialize(value, Output.Indented));

internal static class Output
{
    public static readonly JsonSerializerOptions Indented = new(Protocol.Json) { WriteIndented = true };
}
