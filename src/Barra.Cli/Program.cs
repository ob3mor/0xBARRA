using System.IO.Pipes;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Barra.Core;

Console.OutputEncoding = Encoding.UTF8;
bool development = args.Length > 0 && args[0] == "--dev";
string[] command = development ? args[1..] : args;

try
{
    return await RunAsync(command);
}
catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException
    or CryptographicException or JsonException or TimeoutException or OperationCanceledException or InvalidOperationException)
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
            Terminal.RenderFrame(await DashboardAsync());
            return 0;
        case ["--extract", var directory] when PortableBundle.Included:
            PortableBundle.Extract(directory);
            return 0;
        case [] or ["--help"] or ["help"]:
            Console.WriteLine("""
                0xBΛRRΛ · offline Windows protection
                Usage: 0xBARRA [--dev] <command>
                  open [--snapshot]              Dashboard or standalone Windows posture
                  tui [--snapshot]                Terminal console / single frame
                  status [--json]                Current service snapshot
                  diagnostics | capabilities     Windows capabilities and service state
                  privacy status                 Collection and storage settings
                  policies list | verify         Read current policy posture
                  policies preview --profile PROFILE [feed options]
                  intel import --file PATH --dry-run [--signature PATH --key PATH]
                  intel list [--active-only]     Verified feed counts
                  guard status                   Current session review counters
                  firewall list --owned          Owned batch and verification state
                  recovery list                  Latest transaction and restore state

                Feed options: --file PATH --signature PATH --key PATH (signature and key paired).
                Native mutation and recovery use elevated lab scripts in packaging.
                --dev selects the development console's separate pipe.
                """);
            if (PortableBundle.Included)
                Console.WriteLine("  --extract DIRECTORY            Export the complete lab bundle to a new directory.");
            return 0;
        case ["tui" or "dashboard"]:
            return await Terminal.RunAsync(FetchAsync);
        case ["tui", "--snapshot"]:
            Terminal.RenderFrame(await FetchAsync());
            return 0;
        case ["privacy", "status"]:
            Print(new { processEvents = false, processHistory = false, networkTelemetry = false,
                remoteFeedUpdates = false, processTermination = false, cloudUpload = false });
            return 0;
        case ["intel", "import", .. var flags]:
            Print(PreviewFeed(flags, true));
            return 0;
        case ["policies", "preview", .. var flags]: return ShowPreview(flags);
        case ["policies", "apply", .. var previewFlags] when previewFlags.Contains("--dry-run"): return ShowPreview(previewFlags);
    }

    if (input is not (["status"] or ["status", "--json"] or ["diagnostics"] or ["capabilities"]
        or ["policies", "list" or "verify"] or ["intel", "list"] or ["intel", "list", "--active-only"]
        or ["guard", "status"] or ["firewall", "list", "--owned"] or ["recovery", "list"]))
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
            Console.WriteLine($"{Product.DisplayName} {snapshot.Version} | {snapshot.Health} | {snapshot.Profile} | {snapshot.Host}");
            break;
        case ["status", "--json"] or ["diagnostics"]: Print(snapshot); break;
        case ["capabilities"] or ["policies", "list"]: Print(snapshot.Controls); break;
        case ["policies", "verify"]: Print(new { snapshot.Controls, snapshot.Firewall }); break;
        case ["intel", "list", "--active-only"]: Print(new { snapshot.Intel.State, snapshot.Intel.Source, snapshot.Intel.Active }); break;
        case ["intel", "list"]: Print(snapshot.Intel); break;
        case ["guard", "status"]: Print(snapshot.Guard); break;
        case ["firewall", "list", "--owned"]: Print(snapshot.Firewall); break;
        case ["recovery", "list"]: Print(snapshot.Recovery); break;
    }
    return 0;
}

Task<Connection> DashboardAsync()
{
    if (development || !OperatingSystem.IsWindows() || PortableBundle.ServiceInstalled())
        return FetchAsync();
    return Task.FromResult(new Connection(PortableBundle.ReadPosture(), null));
}

async Task<Connection> FetchAsync()
{
    if (!OperatingSystem.IsWindows())
        return new(null, "The Windows service requires Windows 11.");

    try
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(900));
        using var pipe = new NamedPipeClientStream(".", development ? Product.DevelopmentPipe : Product.PipeName,
            PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes
            | PipeAccessRights.Synchronize | PipeAccessRights.ReadPermissions, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification,
            HandleInheritability.None);
        await pipe.ConnectAsync(deadline.Token);
        if (!development && pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier { Value: "S-1-5-18" })
            return new(null, "Endpoint status pipe could not be authenticated.");
        var request = new Request(Product.SchemaVersion, Guid.NewGuid(), "status");
        await Protocol.WriteAsync(pipe, request, deadline.Token);
        var reply = await Protocol.ReadAsync<Reply>(pipe, 65536, deadline.Token);
        await pipe.WriteAsync(new byte[] { 1 }, deadline.Token);
        if (reply.SchemaVersion != Product.SchemaVersion || reply.RequestId != request.RequestId)
            return new(null, "Service returned an unsupported response.");
        if (reply.Status is { } status && DateTimeOffset.UtcNow - status.UpdatedAt > TimeSpan.FromSeconds(25))
            return new(null, "The service health snapshot is stale.");
        return new(reply.Status, reply.Error);
    }
    catch (UnauthorizedAccessException)
    {
        return new(null, "Access to the local service is denied.");
    }
    catch (Exception ex) when (ex is IOException or JsonException or TimeoutException or OperationCanceledException)
    {
        return new(null, "No current response from the local service.");
    }
}

static int ShowPreview(string[] flags)
{
    Print(PreviewFeed(flags, false));
    return 0;
}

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
        throw new ArgumentException("Use --dry-run for CLI import. Stage an approved feed using the lab guide.");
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
            applicationControl = "inventory only", guard = profile == "basic" ? "disabled" : "optional review" };
    }

    var payload = LocalFiles.ReadBounded(path, Intelligence.MaxFeedBytes);
    if (signed && !Intelligence.Verify(payload, LocalFiles.ReadBounded(signaturePath!, 512),
            Encoding.UTF8.GetString(LocalFiles.ReadBounded(keyPath!, 4096))))
        throw new InvalidDataException("Feed signature verification failed.");

    var now = DateTimeOffset.UtcNow;
    var feed = Intelligence.Read(payload, now);
    return Intelligence.Compile(feed, Convert.ToHexStringLower(SHA256.HashData(payload)), profile, signed, now);
}

static void Print<T>(T value)
{
    var json = new JsonSerializerOptions(Protocol.Json) { WriteIndented = true };
    Console.WriteLine(JsonSerializer.Serialize(value, json));
}

internal sealed record Connection(Status? Snapshot, string? Error);
