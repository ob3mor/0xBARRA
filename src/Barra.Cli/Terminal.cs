using System.Diagnostics;
using System.Security.Principal;
using Barra.Core;
using Spectre.Console;
using Spectre.Console.Rendering;
using Status = Barra.Core.Status;

/// <summary>
/// The terminal dashboard. It is built so that nobody has to know a command: the home screen says the one
/// thing worth doing next and lists where one can go, and every screen is moved through with the arrow keys,
/// Enter and Esc. An ordinary user sees their own files and a scan. The pages that change something appear
/// only on a terminal that runs as administrator, and each change asks for a yes first.
/// </summary>
internal static class Terminal
{
    private const string Accent = "#95cda4", Muted = "#8b9aab", Faint = "#4a5363", Ink = "#e6ebf2",
        Good = "#95cda4", Caution = "#f0c674", Bad = "#ff9f89", Info = "#80c8e5", BoxBack = "#1b2129", Cursor = "#dddddd";
    private static readonly TimeSpan ToastTime = TimeSpan.FromSeconds(12);
    private static readonly TimeSpan PollTime = TimeSpan.FromSeconds(3);
    private const int KeptDetections = 200;
    private static readonly System.Globalization.CultureInfo Invariant = System.Globalization.CultureInfo.InvariantCulture;

    // The product mark, one character per pixel: g green, x grey, W white. Two pixel rows make one row of
    // half blocks on screen. The shield is the "0" of 0xBARRA, and the arrow is a file being carried off.
    private static readonly string[] Mark =
    [
        "gggggggg.........WWWWW...WWWW..WWWWW..WWWWW...WWWW............",
        "gg....gg.........WW..WW.WW..WW.WW..WW.WW..WW.WW..WW.....gg...",
        "gg....gg.xx..xx..WW..WW.WW..WW.WW..WW.WW..WW.WW..WW......gg..",
        "gg..g.gg..xxxx...WWWWW..WWWWWW.WWWWW..WWWWW..WWWWWWggggggggg.",
        "gg....gg...xx....WW..WW.WW..WW.WW.WW..WW.WW..WW..WW......gg..",
        ".gg..gg...xxxx...WW..WW.WW..WW.WW..WW.WW..WW.WW..WW.....gg...",
        "..gggg...xx..xx..WWWWW..WW..WW.WW..WW.WW..WW.WW..WW..........",
        "...gg........................................................"
    ];

    private sealed record Entry(Destination Opens, string Name, string About);

    private static readonly Entry[] AdminMenu =
    [
        new(Destination.Files, "Detections", "what was flagged, by file name"),
        new(Destination.Quarantine, "Quarantine", "held files: put one back or delete it"),
        new(Destination.Protection, "Protection", "how strict the shield is, and turning it on"),
        new(Destination.Hardening, "Hardening", "stop unknown programs from starting at all"),
        new(Destination.Scan, "Scan a folder", "check files now, without moving anything"),
        new(Destination.More, "More", "blocklist, firewall, diagnostics")
    ];

    private static readonly Entry[] UserMenu =
    [
        new(Destination.Files, "My files", "what was flagged in your folders"),
        new(Destination.Scan, "Scan a folder", "check files now, without moving anything"),
        new(Destination.Help, "Help", "keys, privacy and limits")
    ];

    private static readonly string[] Profiles = ["basic", "balanced", "strict"], Modes = ["off", "audit", "enforce"];
    private static readonly (string Name, string Arguments, string About)[] HardeningActions =
    [
        ("Preview", "-Action Preview -Mode Enforce", "Shows what would change. Changes nothing."),
        ("Apply in Audit", "-Action Apply -Mode Audit -ConfirmChange", "Windows only logs what it would block. Safe first step."),
        ("Apply in Enforce", "-Action Apply -Mode Enforce -ConfirmChange", "Standard users can run only Windows, Program Files and Microsoft-signed programs."),
        ("Restore", "-Action Restore -ConfirmChange", "Puts every setting back exactly as it was before hardening.")
    ];

    private sealed class Session(Connection connection, string? stateDirectory)
    {
        public Connection Connection { get; private set; } = connection;
        public AlertFeed Alerts { get; } = new();
        public List<Detection> Detections { get; } = [];
        /// <summary>0 asks the service for everything it still remembers that this user may see.</summary>
        public long Cursor { get; private set; }
        public Destination Page;
        public int Selected;
        public bool Bell = true, Quit, RefreshNow, Searching;
        public string Filter = "";

        // Quarantine and settings are read and written on disk, which only an administrator can do. A state
        // folder given on the command line is the development console's own temporary one.
        public bool CanManage { get; } = stateDirectory is not null || IsElevated();
        public string State { get; } = stateDirectory
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "0xBARRA", "state");
        public ShieldStore? Store;
        public QuarantineReceipt[] Held = [];
        public (string Question, Action<Session> Do)? Confirm;
        public (string Text, bool Failed)? Notice;

        // Protection: what is chosen on screen and not saved yet.
        public int Profile = -1, Mode;
        public bool Stop = true;
        /// <summary>The running-programs choice as it was saved, to tell a pending change from none.</summary>
        public bool SavedStop = true;
        /// <summary>True while the Profile row sits on Basic and that alone switched enforce to audit.</summary>
        public bool EnforceSetAside;

        // Scan a folder.
        public string ScanPath = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) is { Length: > 0 } home
            ? Path.Combine(home, "Downloads") : "";
        public ShieldCommands.ScanResult? Scanned;

        public Entry[] Menu => CanManage ? AdminMenu : UserMenu;

        public void Go(Destination page)
        {
            Page = page;
            Selected = 0;
            Notice = null;
            Searching = false;
            Filter = "";
        }

        public IReadOnlyList<Alert> Observe(Connection next, DateTimeOffset now)
        {
            Connection = next;
            if (next.Detections is { } detections)
            {
                Detections.AddRange(detections.Where(d => Detections.Count == 0 || d.Sequence > Detections[^1].Sequence));
                if (Detections.Count > KeptDetections)
                    Detections.RemoveRange(0, Detections.Count - KeptDetections);
            }
            if (next.Latest is { } latest)
                Cursor = latest;
            return Alerts.Observe(next.Snapshot, next.Error, now);
        }
    }

    /// <summary>
    /// One frame of a page, for scripts and checks. <paramref name="keys"/> are pressed before it is drawn,
    /// exactly as if typed: single characters, or enter, esc, up, down, left, right, tab, del, backspace and
    /// ctrl+p, separated by spaces. Every name a view has ever had is accepted.
    /// </summary>
    public static void RenderFrame(Connection connection, string? view = null, string? stateDirectory = null, string? keys = null)
    {
        var page = view is null ? Destination.None : Guidance.Page(view)
            ?? throw new ArgumentException("Unknown view. Use one of: home, files, quarantine, protection, hardening, scan, more, help.");
        var session = new Session(connection, stateDirectory);
        session.Observe(connection, DateTimeOffset.UtcNow);
        Open(session, page);
        foreach (var token in (keys ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries))
            HandleKey(session, token.ToLowerInvariant() switch
            {
                "enter" => new('\r', ConsoleKey.Enter, false, false, false),
                "esc" => new('\u001b', ConsoleKey.Escape, false, false, false),
                "up" => new('\0', ConsoleKey.UpArrow, false, false, false),
                "down" => new('\0', ConsoleKey.DownArrow, false, false, false),
                "left" => new('\0', ConsoleKey.LeftArrow, false, false, false),
                "right" => new('\0', ConsoleKey.RightArrow, false, false, false),
                "tab" => new('\t', ConsoleKey.Tab, false, false, false),
                "del" => new('\0', ConsoleKey.Delete, false, false, false),
                "backspace" => new('\b', ConsoleKey.Backspace, false, false, false),
                "ctrl+p" => new('\u0010', ConsoleKey.P, false, false, true),
                { Length: 1 } => new(token[0], char.IsAsciiLetter(token[0]) ? ConsoleKey.A + (char.ToUpperInvariant(token[0]) - 'A') : ConsoleKey.NoName, false, false, false),
                _ => throw new ArgumentException($"Unknown key '{token}'.")
            });
        AnsiConsole.Write(Build(session));
    }

    public static async Task<int> RunAsync(Func<long?, Task<Connection>> fetch, string? stateDirectory = null)
    {
        var session = new Session(await fetch(0), stateDirectory);
        session.Observe(session.Connection, DateTimeOffset.UtcNow);
        if (!AnsiConsole.Profile.Capabilities.Interactive || Console.IsOutputRedirected)
        {
            AnsiConsole.Write(Build(session));
            return 0;
        }

        // Ctrl+C arrives as a key, so the screen is cleared and the terminal left tidy on the way out.
        Console.TreatControlCAsInput = true;
        await AnsiConsole.Live(Build(session)).AutoClear(true).StartAsync(async context =>
        {
            var nextPoll = DateTime.UtcNow + PollTime;
            var nextTick = DateTime.UtcNow.AddSeconds(1);
            var width = AnsiConsole.Profile.Width;
            var height = AnsiConsole.Profile.Height;
            while (!session.Quit)
            {
                bool refresh = width != AnsiConsole.Profile.Width || height != AnsiConsole.Profile.Height;
                width = AnsiConsole.Profile.Width;
                height = AnsiConsole.Profile.Height;
                while (Console.KeyAvailable && !session.Quit)
                {
                    HandleKey(session, Console.ReadKey(true));
                    refresh = true;
                }
                if (session.RefreshNow || DateTime.UtcNow >= nextPoll)
                {
                    session.RefreshNow = false;
                    var raised = session.Observe(await fetch(session.Cursor), DateTimeOffset.UtcNow);
                    if (session.Page == Destination.Quarantine)
                        LoadHeld(session);
                    if (session.Bell && raised.Any(a => a.Level == AlertLevel.Critical))
                        Console.Write('\a'); // Windows Terminal flashes the taskbar on a bell when it is in the background
                    nextPoll = DateTime.UtcNow + PollTime;
                    refresh = true;
                }
                if (DateTime.UtcNow >= nextTick)
                {
                    nextTick = DateTime.UtcNow.AddSeconds(1); // keeps "updated Ns ago" and the banner current
                    refresh = true;
                }
                if (refresh)
                {
                    context.UpdateTarget(Build(session));
                    if (session.Page == Destination.Files)
                        session.Alerts.MarkRead();
                }
                await Task.Delay(40);
            }
        });
        Console.TreatControlCAsInput = false;
        return 0;
    }

    // ---- keys: the same few everywhere ----

    /// <summary>The rows the arrow keys move over on the current page.</summary>
    private static int Rows(Session session) => session.Page switch
    {
        Destination.None => HomeRows(session).Count,
        Destination.Quarantine => session.CanManage ? session.Held.Length : 0,
        Destination.Protection => session.CanManage ? 3 : 0,
        Destination.Hardening => HardeningScript(session) is null ? 0 : HardeningActions.Length,
        _ => 0
    };

    private static void HandleKey(Session session, ConsoleKeyInfo key)
    {
        var letter = char.ToLowerInvariant(key.KeyChar);
        if (key.Key == ConsoleKey.C && key.Modifiers.HasFlag(ConsoleModifiers.Control))
        {
            session.Quit = true;
            return;
        }

        if (session.Confirm is { } pending)
        {
            session.Confirm = null;
            if (letter == 'y')
                pending.Do(session);
            else
                session.Notice = ("Nothing was changed.", false);
            return;
        }

        // Two places take typed text: the search over everything, and the folder to scan.
        bool typing = session.Searching || session.Page == Destination.Scan;
        if (typing)
        {
            switch (key.Key)
            {
                case ConsoleKey.Escape:
                    if (session.Searching)
                    {
                        session.Searching = false;
                        session.Filter = "";
                    }
                    else
                    {
                        session.Go(Destination.None);
                    }
                    return;
                case ConsoleKey.Enter when session.Searching:
                    var found = Matches(session);
                    session.Searching = false;
                    session.Filter = "";
                    if (found.Count > 0)
                        found[Math.Clamp(session.Selected, 0, found.Count - 1)].Run(session);
                    return;
                case ConsoleKey.Enter:
                    Scan(session);
                    return;
                case ConsoleKey.UpArrow when session.Searching:
                    session.Selected = Math.Max(0, session.Selected - 1);
                    return;
                case ConsoleKey.DownArrow or ConsoleKey.Tab when session.Searching:
                    session.Selected = Math.Min(Math.Max(0, Matches(session).Count - 1), session.Selected + 1);
                    return;
                case ConsoleKey.Backspace:
                    if (session.Searching)
                        session.Filter = session.Filter.Length > 0 ? session.Filter[..^1] : "";
                    else
                        session.ScanPath = session.ScanPath.Length > 0 ? session.ScanPath[..^1] : "";
                    session.Selected = 0;
                    return;
            }
            if (!char.IsControl(key.KeyChar))
            {
                if (session.Searching && session.Filter.Length < 40)
                    session.Filter += key.KeyChar;
                else if (!session.Searching && session.ScanPath.Length < 240)
                    session.ScanPath += key.KeyChar;
                session.Selected = 0;
            }
            return;
        }

        if ((key.Key == ConsoleKey.P && key.Modifiers.HasFlag(ConsoleModifiers.Control)) || letter == '/')
        {
            session.Searching = true;
            session.Filter = "";
            session.Selected = 0;
            return;
        }

        int rows = Rows(session);
        switch (key.Key)
        {
            case ConsoleKey.Escape:
                // Esc closes a message first, and otherwise goes back to the home screen.
                if (session.Notice is not null)
                    session.Notice = null;
                else if (session.Page != Destination.None)
                    session.Go(Destination.None);
                return;
            case ConsoleKey.UpArrow:
                session.Selected = rows == 0 ? 0 : (session.Selected + rows - 1) % rows;
                return;
            case ConsoleKey.DownArrow or ConsoleKey.Tab:
                session.Selected = rows == 0 ? 0 : (session.Selected + 1) % rows;
                return;
            case ConsoleKey.LeftArrow when session.Page == Destination.Protection && session.CanManage:
                Change(session, -1);
                return;
            case ConsoleKey.RightArrow when session.Page == Destination.Protection && session.CanManage:
                Change(session, 1);
                return;
            case ConsoleKey.Enter:
                Activate(session);
                return;
            case ConsoleKey.Delete when session.Page == Destination.Quarantine:
                AskDelete(session);
                return;
            case ConsoleKey.F1:
                session.Go(Destination.Help);
                return;
        }

        switch (letter)
        {
            case 'q':
                session.Quit = true;
                break;
            case >= '1' and <= '9' when session.Page == Destination.None && letter - '1' < session.Menu.Length:
                Open(session, session.Menu[letter - '1'].Opens);
                break;
            case 'h' or '?':
                session.Go(Destination.Help);
                break;
            case 'r':
                session.RefreshNow = true;
                break;
            case 'b':
                session.Bell = !session.Bell;
                break;
            case 'x' when session.Page == Destination.Quarantine:
                AskDelete(session);
                break;
        }
    }

    /// <summary>Opens a page and loads what it needs.</summary>
    private static void Open(Session session, Destination page)
    {
        session.Go(page);
        if (page == Destination.Quarantine)
            LoadHeld(session);
        if (page == Destination.Protection)
            LoadSettings(session);
    }

    /// <summary>Enter: do what the highlighted row says.</summary>
    private static void Activate(Session session)
    {
        switch (session.Page)
        {
            case Destination.None:
                var rows = HomeRows(session);
                if (rows.Count > 0)
                    Open(session, rows[Math.Clamp(session.Selected, 0, rows.Count - 1)].Opens);
                break;
            case Destination.Quarantine when Chosen(session) is { } item:
                session.Confirm = ($"Put {Name(item)} back where it was and allow it from now on?", s => Restore(s, item));
                break;
            case Destination.Protection when session.CanManage:
                var profile = Profiles[session.Profile];
                var mode = Modes[session.Mode];
                var stop = session.Stop;
                session.Confirm = ($"Save: {Title(profile)} profile, shield {mode}, running flagged programs are {(stop ? "stopped" : "left running")}?",
                    s => Save(s, profile, mode, stop));
                break;
            case Destination.Hardening when HardeningScript(session) is { } script:
                var action = HardeningActions[Math.Clamp(session.Selected, 0, HardeningActions.Length - 1)];
                if (action.Name == "Preview")
                    Harden(session, script, action);
                else
                    session.Confirm = ($"{action.Name}? {action.About} Restore undoes it.", s => Harden(s, script, action));
                break;
        }
    }

    private sealed record Command(string Name, Action<Session> Run);

    /// <summary>Everything that can be reached, for the search. The same places as the menu, plus the few switches.</summary>
    private static List<Command> Matches(Session session)
    {
        var all = session.Menu.Select(entry => new Command(entry.Name, s => Open(s, entry.Opens)))
            .Append(new("Home", s => s.Go(Destination.None)))
            .Append(new("Help", s => s.Go(Destination.Help)))
            .Append(new("Refresh now", s => s.RefreshNow = true))
            .Append(new("Bell on or off", s => s.Bell = !s.Bell))
            .Append(new("Quit", s => s.Quit = true));
        var words = session.Filter.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return [.. all.DistinctBy(command => command.Name)
            .Where(command => words.All(word => command.Name.Contains(word, StringComparison.OrdinalIgnoreCase)))];
    }

    /// <summary>The home screen's rows: the next step when it leads somewhere, then the menu.</summary>
    private static List<Entry> HomeRows(Session session)
    {
        var rows = new List<Entry>();
        var next = Advice(session);
        if (next.Action is not null && next.Opens != Destination.None)
            rows.Add(new(next.Opens, next.Action, ""));
        rows.AddRange(session.Menu);
        return rows;
    }

    private static NextStep Advice(Session session) => Guidance.Next(session.Connection.Snapshot, session.CanManage,
        session.Detections.Count(detection => detection.Action != "recorded"));

    // ---- the parts that change something, each behind a yes ----

    private static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows())
            return false;
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static QuarantineReceipt? Chosen(Session session) =>
        session.CanManage && session.Held.Length > 0 ? session.Held[Math.Clamp(session.Selected, 0, session.Held.Length - 1)] : null;

    private static string Name(QuarantineReceipt item) => DetectionLog.CleanName(Path.GetFileName(item.OriginalPath));

    private static void LoadHeld(Session session)
    {
        if (!session.CanManage || !OperatingSystem.IsWindows())
            return;
        try
        {
            if (!Directory.Exists(session.State))
            {
                session.Held = [];
                return;
            }
            session.Store ??= new ShieldStore(session.State);
            session.Held = [.. session.Store.List().Where(receipt => receipt.State == "held")];
            session.Selected = Math.Clamp(session.Selected, 0, Math.Max(0, session.Held.Length - 1));
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is InvalidOperationException)
        {
            session.Notice = ("The quarantine store could not be read: " + ex.Message, true);
        }
    }

    private static void AskDelete(Session session)
    {
        if (Chosen(session) is { } item)
            session.Confirm = ($"Delete the held copy of {Name(item)} for good? This cannot be undone.", s => Delete(s, item));
    }

    private static void Restore(Session session, QuarantineReceipt item) => Attempt(session, () =>
    {
        session.Store!.Restore(item.Id);
        return $"Restored {Name(item)} to where it was. The shield will leave this file alone from now on.";
    }, $"Could not restore {Name(item)}");

    private static void Delete(Session session, QuarantineReceipt item) => Attempt(session, () =>
    {
        session.Store!.Delete(item.Id);
        return $"Deleted the held copy of {Name(item)}. Its receipt is kept.";
    }, $"Could not delete {Name(item)}");

    private static void Attempt(Session session, Func<string> work, string failure)
    {
        try
        {
            session.Notice = (work(), false);
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is InvalidOperationException or NullReferenceException)
        {
            session.Notice = ($"{failure}: {ex.Message}", true);
        }
        LoadHeld(session);
    }

    /// <summary>Fills the choices on the Protection page from what is saved now.</summary>
    private static void LoadSettings(Session session)
    {
        var status = session.Connection.Snapshot;
        var profile = status?.Profile ?? "basic";
        var mode = status?.Shield.Mode ?? "audit";
        if (session.CanManage)
        {
            try
            {
                var saved = SettingsStore.Read(session.State);
                (profile, mode, session.Stop) = (saved.Profile, saved.ShieldMode, saved.StopsRunningPrograms);
                session.SavedStop = session.Stop;
            }
            catch (Exception ex) when (LocalFiles.IsInputFault(ex))
            {
                session.Notice = ("The saved settings could not be read. The values shown are what the service reports.", true);
            }
        }
        session.Profile = Math.Max(0, Array.IndexOf(Profiles, profile));
        session.Mode = Math.Max(0, Array.IndexOf(Modes, mode));
    }

    /// <summary>Left and right on the Protection page: the next or previous choice of the highlighted setting.</summary>
    private static void Change(Session session, int step)
    {
        switch (session.Selected)
        {
            case 0:
                session.Profile = (session.Profile + Profiles.Length + step) % Profiles.Length;
                if (Profiles[session.Profile] == "basic" && Modes[session.Mode] == "enforce")
                {
                    session.Mode = 1; // Basic only observes
                    session.EnforceSetAside = true;
                }
                else if (session.EnforceSetAside && Profiles[session.Profile] != "basic")
                {
                    // Only stepping past Basic on the way to another profile: enforcement comes back with it,
                    // so nobody ends up in audit without having chosen it.
                    session.Mode = 2;
                    session.EnforceSetAside = false;
                }
                break;
            case 1:
                session.EnforceSetAside = false; // the shield mode is now the person's own choice
                session.Mode = (session.Mode + Modes.Length + step) % Modes.Length;
                if (Profiles[session.Profile] == "basic" && Modes[session.Mode] == "enforce")
                    session.Profile = 1; // enforcing needs at least Balanced
                break;
            default:
                session.Stop = !session.Stop;
                break;
        }
    }

    private static void Save(Session session, string profile, string mode, bool stop)
    {
        try
        {
            SettingsStore.Save(session.State, profile, mode, stop);
            session.SavedStop = stop;
            session.Notice = ($"Saved. The service picks it up within a few seconds: {Title(profile)}, shield {mode}.", false);
            session.RefreshNow = true;
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is InvalidOperationException)
        {
            session.Notice = ("Not saved: " + ex.Message, true);
        }
    }

    /// <summary>The installed hardening script, when this terminal may run it. Hardening is never reimplemented here.</summary>
    private static string? HardeningScript(Session session)
    {
        if (!session.CanManage)
            return null;
        var script = Path.GetFullPath(Path.Combine(session.State, "..", "admin", "Harden.ps1"));
        return File.Exists(script) ? script : null;
    }

    private static void Harden(Session session, string script, (string Name, string Arguments, string About) action)
    {
        try
        {
            var arguments = action.Arguments;
            if (action.Name == "Restore")
            {
                // Harden.ps1 undoes one particular snapshot and must be told which. Its receipt names the one
                // that is applied. The id is parsed as a GUID before it goes anywhere near a command line.
                var receipt = Path.Combine(session.State, "hardening.json");
                Guid snapshot = Guid.Empty;
                string? state = null;
                if (File.Exists(receipt))
                {
                    using var document = System.Text.Json.JsonDocument.Parse(LocalFiles.ReadBounded(receipt, 1024 * 1024));
                    state = document.RootElement.TryGetProperty("state", out var value) ? value.GetString() : null;
                    if (document.RootElement.TryGetProperty("id", out var id))
                        Guid.TryParseExact(id.GetString(), "D", out snapshot);
                }
                if (snapshot == Guid.Empty || state == "restored")
                {
                    session.Notice = ("Nothing to restore: hardening is not applied on this computer.", false);
                    return;
                }
                arguments += $" -Snapshot {snapshot:D}";
            }
            var shell = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            // Its own window, kept open at the end, so the script's full output can be read.
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                $"/c \"\"{shell}\" -NoProfile -ExecutionPolicy Bypass -File \"{script}\" {arguments} & pause\"")
            {
                UseShellExecute = true
            });
            session.Notice = ($"{action.Name} is running in its own window. Read the result there: this page does not see it.", false);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException
            or System.Text.Json.JsonException || LocalFiles.IsInputFault(ex))
        {
            session.Notice = ($"{action.Name} could not be started: {ex.Message}", true);
        }
    }

    private static void Scan(Session session)
    {
        try
        {
            session.Scanned = ShieldCommands.ScanFiles(session.ScanPath.Trim().Trim('"'));
            session.Notice = null;
        }
        catch (Exception ex) when (LocalFiles.IsInputFault(ex) || ex is InvalidOperationException or NotSupportedException)
        {
            session.Scanned = null;
            session.Notice = ("Could not scan that: " + ex.Message, true);
        }
    }

    // ---- drawing ----

    private static IRenderable Build(Session session)
    {
        var now = DateTimeOffset.UtcNow;
        int width = AnsiConsole.Profile.Width, height = AnsiConsole.Profile.Height;
        var lines = new List<string>();
        bool home = session.Page == Destination.None && !session.Searching;

        if (home)
        {
            if (width >= Mark[0].Length + 4 && height >= 24)
            {
                var margin = new string(' ', (width - Mark[0].Length) / 2);
                lines.AddRange(Pixels().Select(row => margin + row));
                lines.Add("");
            }
        }
        else
        {
            lines.Add(Header(session, now));
            lines.Add("");
        }

        if (session.Confirm is { } confirm)
            lines.Add($"  [{Caution}]┃[/] [bold]{Escape(confirm.Question)}[/]   [bold]y[/] [{Muted}]yes[/]   [bold]n[/] [{Muted}]no[/]");
        else if (session.Notice is { } notice)
            lines.Add($"  [{(notice.Failed ? Bad : Good)}]┃[/] {Escape(notice.Text)}");
        else if (Toast(session, now) is { } toast)
            lines.Add(toast);

        lines.AddRange(session.Searching ? SearchView(session) : session.Page switch
        {
            Destination.None => HomeView(session, now),
            Destination.Files => FilesView(session),
            Destination.Quarantine => QuarantineView(session),
            Destination.Protection => ProtectionView(session),
            Destination.Hardening => HardeningView(session),
            Destination.Scan => ScanView(session),
            Destination.More => MoreView(session),
            _ => HelpView(session)
        });

        // The same hints in the same place on every screen, and the version in the corner.
        var hints = session.Confirm is not null ? Hint("y", "yes") + Hint("n", "no")
            : session.Searching ? Hint("type", "to find") + Hint("↑↓", "move") + Hint("enter", "open") + Hint("esc", "close")
            : session.Page == Destination.Scan ? Hint("type", "a folder") + Hint("enter", "scan") + Hint("esc", "back")
            : session.Page == Destination.Protection && session.CanManage ? Hint("↑↓", "move") + Hint("← →", "change") + Hint("enter", "save") + Hint("esc", "back")
            : session.Page == Destination.Quarantine && Chosen(session) is not null ? Hint("↑↓", "move") + Hint("enter", "put back") + Hint("x", "delete") + Hint("esc", "back")
            : Hint("↑↓", "move") + Hint("enter", "open") + (home ? Hint("/", "find") + Hint("?", "help") : Hint("esc", "back")) + Hint("q", "quit");
        var corner = $"[{Faint}]{Product.Version}[/]";
        var gap = width - 3 - Markup.Remove(hints).TrimEnd().Length - Product.Version.Length;
        var footer = "  " + hints.TrimEnd() + (gap > 0 ? new string(' ', gap) + corner : "");

        var rows = new List<IRenderable>();
        int free = Math.Max(0, height - 2 - lines.Count);
        int top = home ? free * 2 / 5 : 0;
        rows.AddRange(Enumerable.Repeat<IRenderable>(Text.Empty, top));
        rows.AddRange(lines.Select(line => line.Length == 0 ? Text.Empty : (IRenderable)new Markup(line) { Overflow = Overflow.Crop }));
        rows.AddRange(Enumerable.Repeat<IRenderable>(Text.Empty, free - top));
        rows.Add(new Markup(footer));
        return new Rows(rows);
    }

    /// <summary>The mark as half blocks: two pixel rows per line, each cell coloured by the pixels it covers.</summary>
    private static IEnumerable<string> Pixels()
    {
        static string? Colour(char pixel) => pixel switch { 'g' => Accent, 'x' => Muted, 'W' => Ink, _ => null };
        for (int row = 0; row < Mark.Length; row += 2)
        {
            var line = new System.Text.StringBuilder();
            for (int column = 0; column < Mark[0].Length; column++)
            {
                // The rows are written without trailing background, so a short row simply ends early.
                char At(string pixels) => column < pixels.Length ? pixels[column] : '.';
                var (upper, lower) = (Colour(At(Mark[row])), Colour(At(Mark[row + 1])));
                line.Append((upper, lower) switch
                {
                    (null, null) => " ",
                    (not null, null) => $"[{upper}]▀[/]",
                    (null, not null) => $"[{lower}]▄[/]",
                    _ when upper == lower => $"[{upper}]█[/]",
                    _ => $"[{upper} on {lower}]▀[/]"
                });
            }
            yield return line.ToString();
        }
    }

    private static string Header(Session session, DateTimeOffset now)
    {
        var model = session.Connection.Snapshot;
        var title = session.Searching ? "Find" : session.Page switch
        {
            Destination.Files => session.CanManage ? "Detections" : "My files",
            Destination.Scan => "Scan a folder",
            var page => page.ToString()
        };
        var left = $"  [bold {Accent}]{Product.DisplayName}[/] [{Faint}]›[/] [bold]{title}[/]";
        var right = $"{Badges(model)}  ";
        var facts = model is null ? "" : $"[{Muted}]{Escape(model.Profile)} · {Escape(model.Host)} · updated {Age(now - model.UpdatedAt)}[/]  ";
        var gap = AnsiConsole.Profile.Width - 1 - Markup.Remove(left).Length - Markup.Remove(facts + right).Length;
        return gap >= 2 ? left + new string(' ', gap) + facts + right : left + "  " + right;
    }

    private static string Badges(Status? model)
    {
        var badge = model?.Health switch
        {
            null => Badge("DISCONNECTED", Bad),
            "read-only" => Badge("READ-ONLY", Info),
            "online" => Badge("ONLINE", Good),
            _ => Badge("DEGRADED", Caution)
        };
        if (model is { Health: not "read-only" })
            badge += " " + model.Shield.Mode switch
            {
                "enforce" => Badge("ENFORCING", Good),
                "audit" => Badge("AUDIT ONLY", Caution),
                var mode => Badge($"SHIELD {mode.ToUpperInvariant()}", Bad)
            };
        return badge;
    }

    private static string? Toast(Session session, DateTimeOffset now)
    {
        var latest = session.Alerts.Items.FirstOrDefault();
        return latest is null || now - latest.At > ToastTime ? null
            : $"  [{LevelColor(latest.Level)}]┃[/] [bold]{Escape(latest.Title)}[/]   [{Muted}]{Escape(latest.Detail)}[/]";
    }

    /// <summary>Home: where things stand in one box, the next step, and the short list of places to go.</summary>
    private static IEnumerable<string> HomeView(Session session, DateTimeOffset now)
    {
        var model = session.Connection.Snapshot;
        int width = AnsiConsole.Profile.Width;
        int box = Math.Clamp(width - 16, 36, 92);
        var margin = new string(' ', Math.Max(0, (width - box) / 2));
        string InBox(string markup) =>
            $"{margin}[{Accent}]┃[/][on {BoxBack}]  {markup}{new string(' ', Math.Max(0, box - 3 - Markup.Remove(markup).Length))}[/]";

        var status = model switch
        {
            null => $"[{Bad}]DISCONNECTED[/] [{Muted}]·[/] {Escape(session.Connection.Error ?? "No response.")}",
            { Health: "read-only" } => $"[{Info}]READ-ONLY[/] [{Muted}]· portable dashboard on[/] {Escape(Environment.MachineName)}",
            _ => $"{Toned(model.Shield.Mode switch { "enforce" => "Enforcing", "audit" => "Audit only", var mode => "Shield " + mode },
                    model.Shield.Mode switch { "enforce" => Tone.Good, "audit" => Tone.Caution, _ => Tone.Bad })}"
                + $" [{Muted}]·[/] {Escape(model.Profile)} [{Muted}]· {Escape(model.Host)} ·[/] "
                + (model.Health == "online" ? $"[{Good}]ONLINE[/]" : $"[{Caution}]DEGRADED[/]")
                + (model.Shield.Held > 0 ? $" [{Muted}]·[/] {model.Shield.Held} held" : "")
        };
        var next = Advice(session);
        yield return InBox("");
        yield return InBox(status);
        yield return InBox($"[{ToneColor(next.Tone)}]{Escape(Middle(next.Text, box - 6))}[/]");
        yield return InBox("");
        yield return "";

        var rows = HomeRows(session);
        var menu = session.Menu;
        int offset = rows.Count - menu.Length; // 1 when the next step has its own row
        for (int i = 0; i < rows.Count; i++)
        {
            bool chosen = i == Math.Clamp(session.Selected, 0, rows.Count - 1);
            var pointer = chosen ? $"[{Accent}]▸[/]" : " ";
            if (i < offset)
            {
                yield return $"{margin}{pointer} [bold {ToneColor(next.Tone)}]{Escape(rows[i].Name)}[/]";
                yield return "";
                continue;
            }
            var entry = rows[i];
            var count = entry.Opens switch
            {
                Destination.Quarantine when model is { Shield.Held: > 0 } => $"  [{Caution}]{model.Shield.Held}[/]",
                Destination.Files when session.Detections.Count > 0 => $"  [{Muted}]{session.Detections.Count}[/]",
                _ => ""
            };
            var name = chosen ? $"[bold]{entry.Name,-15}[/]" : $"{entry.Name,-15}";
            yield return $"{margin}{pointer} [{Faint}]{i - offset + 1}[/]  {name} [{Muted}]{entry.About}[/]{count}";
        }
    }

    private static IEnumerable<string> SearchView(Session session)
    {
        var matches = Matches(session);
        var index = Math.Clamp(session.Selected, 0, Math.Max(0, matches.Count - 1));
        yield return $"  [{Accent}]┃[/]  {(session.Filter.Length == 0 ? $"[{Muted}]Type what you are looking for…[/]" : Escape(session.Filter))}[black on {Cursor}] [/]";
        yield return "";
        if (matches.Count == 0)
            yield return $"  [{Muted}]Nothing matches. Backspace to widen it.[/]";
        for (int i = 0; i < matches.Count; i++)
            yield return i == index ? $"  [{Accent}]▸[/] [bold]{matches[i].Name}[/]" : $"    {matches[i].Name}";
    }

    private static IEnumerable<string> DetectionLines(Detection detection)
    {
        var color = detection.Action == "recorded" ? Caution : Bad; // quarantined, stopped, or flagged and still running
        yield return $"  [{color}]┃[/]  [{Muted}]{Local(detection.At)}[/]  [bold]{Escape(detection.Name)}[/]  [{color}]{detection.Action}[/]  [{Muted}]from[/] {Escape(detection.Folder)}";
        yield return $"  [{Faint}]┃[/]  [{Muted}]{new string(' ', 10)}{Escape(detection.Reason.Length == 0 ? detection.Level : detection.Reason + " · " + detection.Level)}[/]";
    }

    private static IEnumerable<string> FilesView(Session session)
    {
        yield return session.CanManage
            ? $"  [{Muted}]Every user's flagged files, because this terminal runs as an administrator.[/]"
            : $"  [{Muted}]Your own flagged files and files from shared folders. Other users' files are not shown to you.[/]";
        yield return "";
        if (session.Detections.Count == 0)
        {
            yield return $"  [{Good}]┃[/]  Nothing has been flagged since the service started.";
        }
        else
        {
            var room = Math.Max(3, (AnsiConsole.Profile.Height - 14) / 2);
            foreach (var line in session.Detections.AsEnumerable().Reverse().Take(room).SelectMany(DetectionLines))
                yield return line;
            yield return "";
            yield return session.CanManage
                ? $"  [{Muted}]{session.Detections.Count} since the service started. To put a file back, go to Quarantine.[/]"
                : $"  [{Muted}]{session.Detections.Count} since the service started. An administrator can put a quarantined file back.[/]";
        }
        var changes = session.Alerts.Items.Where(alert => alert.Kind != AlertKind.Quarantined).Take(4).ToList();
        if (changes.Count > 0)
        {
            yield return "";
            yield return "  [bold]Other changes while this was open[/]";
            foreach (var alert in changes)
                yield return $"  [{LevelColor(alert.Level)}]┃[/]  [{Muted}]{Local(alert.At)}[/]  {Escape(alert.Title)}   [{Muted}]{Escape(alert.Detail)}[/]";
        }
    }

    private static IEnumerable<string> AdminOnly(Session session, string what) =>
    [
        $"  [{Info}]┃[/]  [bold]{what}[/] [{Muted}]needs an administrator.[/]",
        $"  [{Info}]┃[/]  [{Muted}]Open a terminal with[/] Run as administrator [{Muted}]and start[/] 0xBARRA tui [{Muted}]there.[/]",
        $"  [{Info}]┃[/]  [{Muted}]{(session.Connection.Snapshot?.Shield.Held ?? 0)} files are held on this computer. Your own files are named in My files.[/]"
    ];

    private static IEnumerable<string> QuarantineView(Session session)
    {
        if (!session.CanManage)
            return AdminOnly(session, "Quarantine");
        if (session.Held.Length == 0)
            return [$"  [{Good}]┃[/]  [bold]Quarantine is empty.[/]", $"  [{Good}]┃[/]  [{Muted}]Files the shield takes appear here. You can put one back or delete it.[/]"];

        var lines = new List<string>();
        var room = Math.Max(4, AnsiConsole.Profile.Height - 16);
        var first = Math.Clamp(session.Selected - room + 1, 0, Math.Max(0, session.Held.Length - room));
        for (int i = first; i < Math.Min(session.Held.Length, first + room); i++)
        {
            var item = session.Held[i];
            var chosen = i == session.Selected;
            var color = item.Level == "block" ? Bad : Caution;
            lines.Add($"  [{(chosen ? Accent : Faint)}]{(chosen ? "▸" : " ")}[/] [{color}]┃[/]  [{Muted}]{item.QuarantinedAt.ToLocalTime().ToString("MM-dd HH:mm", Invariant)}[/]  " +
                $"{(chosen ? "[bold]" : "")}{Escape(Name(item))}{(chosen ? "[/]" : "")}  [{color}]{Escape(item.Level)} {item.Score}[/]  [{Muted}]{item.Size:N0} bytes[/]");
        }
        if (Chosen(session) is { } selected)
        {
            lines.Add("");
            lines.Add($"  [{Faint}]┃[/]  [{Muted}]From[/]     {Escape(Middle(DetectionLog.CleanText(selected.OriginalPath), AnsiConsole.Profile.Width - 18))}");
            lines.Add($"  [{Faint}]┃[/]  [{Muted}]Why[/]      {Escape(string.Join(", ", selected.Findings))}");
            lines.Add($"  [{Faint}]┃[/]  [{Muted}]SHA-256[/]  {selected.Sha256}");
            lines.Add("");
            lines.Add($"  [bold]enter[/] [{Muted}]puts it back and allows it from now on[/]     [bold]x[/] [{Muted}]deletes the held copy for good[/]");
        }
        lines.Add($"  [{Muted}]{session.Held.Length} held of at most {ShieldStore.MaxHeld}.[/]");
        return lines;
    }

    private static IEnumerable<string> ProtectionView(Session session)
    {
        var model = session.Connection.Snapshot;
        if (!session.CanManage)
        {
            yield return $"  [{Info}]┃[/]  [{Muted}]Profile[/]  {Escape(model?.Profile ?? "unknown")}     [{Muted}]Shield[/]  {Escape(model?.Shield.Mode ?? "unknown")}";
            yield return $"  [{Info}]┃[/]  [{Muted}]{Escape(model is null ? "The service is not answering." : AlertFeed.ModeDetail(model.Shield.Mode == "enforce" ? model.Profile : "basic"))}[/]";
            yield return $"  [{Info}]┃[/]  [{Muted}]Changing this needs an administrator.[/]";
            yield break;
        }
        if (session.Profile < 0)
            LoadSettings(session);

        string Choices(string[] values, int current, bool row) => string.Join("  ", values.Select((value, i) =>
            i == current ? (row ? $"[black on {Accent}] {Title(value)} [/]" : $"[bold {Accent}] {Title(value)} [/]") : $"[{Muted}] {Title(value)} [/]"));
        string Row(int index, string name, string choices) =>
            $"  [{(session.Selected == index ? Accent : Faint)}]{(session.Selected == index ? "▸" : " ")}[/] {name,-18} {choices}";

        var profile = Profiles[session.Profile];
        var mode = Modes[session.Mode];
        yield return Row(0, "Profile", Choices(Profiles, session.Profile, session.Selected == 0));
        yield return $"    [{Muted}]{new string(' ', 18)} {profile switch
        {
            "basic" => "Observes only. Never moves a file.",
            "balanced" => "Takes files that are clearly disguised or listed. Records the merely suspicious.",
            _ => "Also takes suspicious files, such as any unsigned program downloaded from the internet."
        }}[/]";
        yield return "";
        yield return Row(1, "Shield", Choices(Modes, session.Mode, session.Selected == 1));
        yield return $"    [{Muted}]{new string(' ', 18)} {mode switch
        {
            "off" => "Nothing is watched.",
            "audit" => "Flagged files are recorded and left in place. Use this first.",
            _ => "Flagged files are moved to quarantine, as the profile says."
        }}[/]";
        yield return "";
        yield return Row(2, "Running programs", Choices(["stop", "leave"], session.Stop ? 0 : 1, session.Selected == 2));
        yield return $"    [{Muted}]{new string(' ', 18)} {(session.Stop
            ? "A flagged program that is running is ended, then its file is taken."
            : "A flagged program keeps running. Its file is taken when it exits.")}[/]";
        yield return "";
        bool changed = model is not null && (model.Profile != profile || model.Shield.Mode != mode || session.Stop != session.SavedStop);
        yield return changed
            ? $"  [{Caution}]┃[/]  Not saved yet. Now in force: {Escape(model!.Profile)}, shield {Escape(model.Shield.Mode)}, running programs {(session.SavedStop ? "stopped" : "left")}. Press [bold]enter[/] to save."
            : $"  [{Good}]┃[/]  [{Muted}]This is what is in force now. Change a row with ← → and press enter to save.[/]";
    }

    private static IEnumerable<string> HardeningView(Session session)
    {
        var model = session.Connection.Snapshot;
        if (!session.CanManage)
            return AdminOnly(session, "Hardening");
        var lines = new List<string>();
        if (model is not null)
        {
            var (strong, rated, weak) = Posture.Summarize(model.Controls);
            lines.Add($"  {strong} of {rated} Windows controls are at their strongest setting" + (weak > 0 ? $", [{Bad}]{weak} off or stopped[/]." : "."));
            lines.Add("");
            foreach (var control in model.Controls)
            {
                var tone = Posture.Assess(control);
                lines.Add($"  {Dot(tone)} {Escape(control.Name),-34} {Toned(control.State, tone)}");
            }
            lines.Add("");
        }
        if (HardeningScript(session) is null)
        {
            lines.Add($"  [{Info}]┃[/]  [{Muted}]Hardening can be applied from here on an installed copy. On this one, run[/] admin\\Harden.ps1[{Muted}].[/]");
            return lines;
        }
        for (int i = 0; i < HardeningActions.Length; i++)
        {
            bool chosen = i == Math.Clamp(session.Selected, 0, HardeningActions.Length - 1);
            lines.Add($"  [{(chosen ? Accent : Faint)}]{(chosen ? "▸" : " ")}[/] {(chosen ? "[bold]" : "")}{HardeningActions[i].Name,-18}{(chosen ? "[/]" : "")} [{Muted}]{HardeningActions[i].About}[/]");
        }
        lines.Add("");
        lines.Add($"  [{Muted}]Audit before Enforce. A value Windows shows as set is not proof that it is enforced.[/]");
        return lines;
    }

    private static IEnumerable<string> ScanView(Session session)
    {
        yield return $"  [{Muted}]Checks the files in a folder now. Nothing is run, moved or changed.[/]";
        yield return "";
        yield return $"  [{Accent}]┃[/]  {Escape(session.ScanPath)}[black on {Cursor}] [/]";
        yield return "";
        if (session.Scanned is not { } result)
        {
            yield return $"  [{Muted}]Type or paste a folder and press enter.[/]";
            yield break;
        }
        yield return result.Flagged.Count == 0
            ? $"  [{Good}]┃[/]  [bold]Nothing flagged.[/] [{Muted}]{result.Files:N0} files, {result.Inspected:N0} of a kind worth inspecting.[/]"
            : $"  [{Caution}]┃[/]  [bold]{result.Flagged.Count:N0} flagged[/] [{Muted}]of {result.Files:N0} files ({result.Inspected:N0} inspected).[/]";
        if (result.Unreadable > 0)
            yield return $"  [{Muted}]{result.Unreadable:N0} could not be read.[/]";
        yield return "";
        var room = Math.Max(3, (AnsiConsole.Profile.Height - 14) / 2);
        foreach (var item in result.Flagged.Take(room))
        {
            var color = item.Verdict.Level == "block" ? Bad : Caution;
            yield return $"  [{color}]┃[/]  [bold]{Escape(DetectionLog.CleanName(Path.GetFileName(item.Path)))}[/]  [{color}]{Escape(item.Verdict.Level)} {item.Verdict.Score}[/]";
            yield return $"  [{Faint}]┃[/]  [{Muted}]{Escape(string.Join(" · ", item.Verdict.Findings.Select(finding => finding.Detail)))}[/]";
        }
        if (result.Flagged.Count > room)
            yield return $"  [{Muted}]and {result.Flagged.Count - room:N0} more. The full list:[/] 0xBARRA scan PATH";
    }

    private static IEnumerable<string> MoreView(Session session)
    {
        var model = session.Connection.Snapshot;
        if (model is null)
            return
            [
                $"  [{Bad}]┃[/]  [bold]The service is not answering.[/] [{Muted}]{Escape(session.Connection.Error ?? "")}[/]",
                $"  [{Bad}]┃[/]  [{Muted}]If it is not installed, run[/] admin\\Install.ps1 -ConfirmChange [{Muted}]as an administrator.[/]",
                $"  [{Bad}]┃[/]  [{Muted}]If it is installed, check[/] Get-Service 0xBARRASvc[{Muted}]. Windows restarts it after a crash.[/]"
            ];
        return
        [
            "  [bold]Blocklist[/]",
            Label("Status", Toned(model.Intel.State, model.Intel.State switch { "rejected" => Tone.Bad, "verified" => Tone.Good, _ => Tone.Neutral })),
            Label("Source", Escape(model.Intel.Source ?? "No installed feed")),
            Label("Active / expired", $"{model.Intel.Active} / {model.Intel.Expired}"),
            "",
            "  [bold]Firewall[/]",
            Label("Status", Toned(model.Firewall.State, model.Firewall.State is "drift" or "expired" or "interrupted" or "unavailable" ? Tone.Caution : Tone.Neutral)),
            Label("Owned rules", model.Firewall.Owned.ToString()),
            Label("Detail", Escape(model.Firewall.Detail)),
            "",
            "  [bold]This computer[/]",
            Label("Service", $"{Escape(model.Health)} · {Escape(model.Host)} · version {Escape(model.Version)}"),
            Label("Windows", Escape(model.Windows)),
            Label("Watched folders", model.Shield.Roots.ToString()),
            Label("This session", $"{model.Shield.Inspected:N0} inspected · {model.Shield.Flagged:N0} flagged · {model.Shield.Quarantined:N0} quarantined · {model.Shield.Skipped:N0} skipped"),
            Label("Issue", Escape(model.Issue ?? "None")),
            "",
            $"  [{Muted}]Stage a blocklist with[/] admin\\Stage-Feed.ps1[{Muted}], block addresses with[/] admin\\Firewall.ps1[{Muted}].[/]"
        ];
    }

    private static IEnumerable<string> HelpView(Session session) =>
    [
        "  [bold]Keys[/]",
        $"  [{Muted}]↑ ↓[/]    move          [{Muted}]enter[/]  open or do the highlighted thing",
        $"  [{Muted}]esc[/]    back          [{Muted}]/[/]      find anything by name",
        $"  [{Muted}]1–{session.Menu.Length}[/]    open from the home screen     [{Muted}]r[/] refresh   [{Muted}]b[/] bell   [{Muted}]q[/] quit",
        "",
        "  [bold]What you can see[/]",
        "  The names of your own flagged files and of files from shared folders. Never another user's.",
        "  Full paths, hashes and the held files themselves are for administrators only.",
        "  Nothing leaves this computer. A file is inspected, never run and never uploaded.",
        "",
        "  [bold]Limits[/]",
        "  The shield looks at a file about a second after it arrives. A program started in that second runs,",
        "  and is then stopped and taken. Hardening is what stops it from starting at all.",
        "  This screen goes back to when the service started. The lasting record is the administrator's journal.",
        "  Quitting closes this screen only. The service keeps running."
    ];

    private static string Label(string name, string markup) => $"  [{Muted}]{name,-18}[/] {markup}";
    private static string Hint(string key, string what) => $"[bold]{key}[/] [{Muted}]{what}[/]   ";
    private static string Title(string word) => word.Length == 0 ? word : char.ToUpperInvariant(word[0]) + word[1..];

    /// <summary>A long path or sentence keeps its start and its end.</summary>
    private static string Middle(string text, int room) =>
        text.Length <= room || room < 12 ? text : string.Concat(text.AsSpan(0, room / 3), "…", text.AsSpan(text.Length - (room - room / 3 - 1)));

    private static string Toned(string value, Tone tone) => tone == Tone.Neutral ? Escape(value) : $"[{ToneColor(tone)}]{Escape(value)}[/]";
    private static string Dot(Tone tone) => tone == Tone.Neutral ? $"[{Faint}]○[/]" : $"[{ToneColor(tone)}]●[/]";
    private static string Badge(string text, string color) => $"[bold black on {color}] {text} [/]";
    private static string Escape(string value) => Markup.Escape(value);
    private static string ToneColor(Tone tone) => tone switch { Tone.Good => Good, Tone.Caution => Caution, Tone.Bad => Bad, _ => Muted };
    private static string LevelColor(AlertLevel level) => level switch { AlertLevel.Critical => Bad, AlertLevel.Warning => Caution, _ => Info };
    private static string Local(DateTimeOffset date) => date.ToLocalTime().ToString("HH:mm:ss", Invariant);

    private static string Age(TimeSpan age) => age.TotalSeconds < 1 ? "now"
        : age.TotalMinutes < 1 ? $"{age.TotalSeconds:0} s"
        : age.TotalHours < 1 ? $"{age.TotalMinutes:0} min" : $"{age.TotalHours:0} h";
}
