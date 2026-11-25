using Barra.Core;
using Spectre.Console;
using Spectre.Console.Rendering;

internal static class Terminal
{
    private static readonly string[] Views = ["Overview", "Policies", "Threat Intel", "Guard",
        "Firewall", "Settings", "Recovery", "Diagnostics"];
    private const string Accent = "#f0a35c";
    private const string Muted = "#aab2c0";
    private const string Border = "#4a5363";

    public static void RenderFrame(Connection connection) => AnsiConsole.Write(Build(connection, 0, false));

    public static async Task<int> RunAsync(Func<Task<Connection>> fetch)
    {
        var connection = await fetch();
        if (!AnsiConsole.Profile.Capabilities.Interactive || Console.IsOutputRedirected)
        {
            RenderFrame(connection);
            return 0;
        }

        int page = 0;
        bool help = false;
        await AnsiConsole.Live(Build(connection, page, help)).AutoClear(true).StartAsync(async context =>
        {
            var nextPoll = DateTime.UtcNow.AddSeconds(3);
            var width = AnsiConsole.Profile.Width;
            var height = AnsiConsole.Profile.Height;
            while (true)
            {
                bool refreshFrame = width != AnsiConsole.Profile.Width || height != AnsiConsole.Profile.Height;
                width = AnsiConsole.Profile.Width;
                height = AnsiConsole.Profile.Height;
                if (Console.KeyAvailable)
                {
                    var key = Console.ReadKey(true);
                    var letter = char.ToLowerInvariant(key.KeyChar);
                    if (letter == 'q' || key.Key is ConsoleKey.Q or ConsoleKey.Escape)
                        return;
                    if (key.KeyChar is >= '1' and <= '8')
                    {
                        page = key.KeyChar - '1';
                        help = false;
                    }
                    else if (key.Key is ConsoleKey.LeftArrow or ConsoleKey.UpArrow)
                        page = (page + Views.Length - 1) % Views.Length;
                    else if (key.Key is ConsoleKey.RightArrow or ConsoleKey.DownArrow or ConsoleKey.Tab)
                        page = (page + Views.Length + (key.Modifiers.HasFlag(ConsoleModifiers.Shift) ? -1 : 1)) % Views.Length;
                    else if (letter == 'h' || key.Key is ConsoleKey.H or ConsoleKey.F1)
                        help = !help;
                    else if (letter == 'r' || key.Key == ConsoleKey.R)
                        nextPoll = DateTime.MinValue;
                    if (key.Key is ConsoleKey.LeftArrow or ConsoleKey.RightArrow or ConsoleKey.UpArrow or ConsoleKey.DownArrow or ConsoleKey.Tab)
                        help = false;
                    refreshFrame = true;
                }
                if (DateTime.UtcNow >= nextPoll)
                {
                    connection = await fetch();
                    nextPoll = DateTime.UtcNow.AddSeconds(3);
                    refreshFrame = true;
                }
                if (refreshFrame)
                    context.UpdateTarget(Build(connection, page, help));
                await Task.Delay(60);
            }
        });
        return 0;
    }

    private static IRenderable Build(Connection connection, int page, bool help)
    {
        var model = connection.Snapshot;
        var wide = AnsiConsole.Profile.Width >= 104;
        var tiny = AnsiConsole.Profile.Height < 24;
        var title = $"[bold {Accent}]{Product.DisplayName}[/]  [{Muted}]endpoint protection[/]";
        var health = model is null ? "[#ff9f89]DISCONNECTED[/]"
            : model.Health == "read-only" ? "[#80e5cd]READ-ONLY[/]"
            : model.Health == "online" ? "[#95cda4]ONLINE[/]" : "[#f0a35c]DEGRADED[/]";
        var status = new Markup($"{health}   [{Muted}]{Markup.Escape(model?.Profile.ToUpperInvariant() ?? "NO PROFILE")}   •   LOCAL[/]");
        var sections = new List<IRenderable> { new Markup(title), status, Text.Empty };

        var rows = help ? Help(model) : Rows(model, connection.Error, page);
        var detail = new Panel(new Rows(rows.Select(r => new Markup(r))))
        {
            Header = new PanelHeader(help ? "  Privacy & limits  " : $"  {Views[page]}  "),
            Border = BoxBorder.Rounded,
            BorderStyle = Style.Parse(Border),
            Expand = true
        };

        if (wide)
        {
            var sidebar = new Rows(Views.Select((name, i) => new Markup(
                i == page ? $"[{Accent}]▸ {i + 1} {name}[/]" : $"[{Muted}]  {i + 1} {name}[/]")));
            var grid = new Grid().Expand();
            grid.AddColumn(new GridColumn().Width(20));
            grid.AddColumn();
            grid.AddRow(sidebar, detail);
            sections.Add(grid);
        }
        else
        {
            var navigation = Views.Select((name, i) => i == page ? $"[bold {Accent}]{i + 1} {name}[/]" : $"[{Muted}]{i + 1} {name}[/]").ToArray();
            sections.Add(new Markup(string.Join("   ", navigation.Take(4))));
            sections.Add(new Markup(string.Join("   ", navigation.Skip(4))));
            sections.Add(detail);
        }
        if (!tiny)
            sections.Add(Text.Empty);
        sections.Add(new Markup($"[{Muted}]1–8 / arrows[/] switch   [{Muted}]r[/] refresh   [{Muted}]h[/] help   [{Muted}]q[/] exit"));
        return new Rows(sections);
    }

    private static string[] Rows(Barra.Core.Status? model, string? error, int page)
    {
        if (model is null)
            return [Label("Service", error ?? "Waiting for a local connection."),
                Label("Retry", "Automatic refresh every 3 seconds")];

        return page switch
        {
            0 when model.Health == "read-only" => model.Controls.Select(c => Label(c.Name, c.State))
                .Append("Local Windows posture. Service features require a lab installation.").ToArray(),
            0 => [Label("Host", model.Host), Label("Profile", model.Profile),
                Label("Firewall", model.Firewall.State), Label("Intelligence", model.Intel.State),
                Label("Runtime guard", model.Guard.Mode), Label("Updated (UTC)", When(model.UpdatedAt))],
            1 => model.Controls.Select(c => Label(c.Name, $"{c.State} · {c.Detail}")).ToArray(),
            2 => [Label("Status", model.Intel.State), Label("Source", model.Intel.Source ?? "No installed feed"),
                Label("Active", model.Intel.Active.ToString()), Label("Expired", model.Intel.Expired.ToString())],
            3 => [Label("Mode", model.Guard.Mode), Label("Sweeps", model.Guard.Sweeps.ToString()),
                Label("Files hashed", model.Guard.FilesHashed.ToString()), Label("Matches", model.Guard.Matches.ToString()),
                Label("Last sweep (UTC)", When(model.Guard.LastSweep)), "Counters cover this service session."],
            4 => [Label("Status", model.Firewall.State), Label("Owned", model.Firewall.Owned.ToString()),
                Markup.Escape(model.Firewall.Detail)],
            5 => [Label("Profile", model.Profile), Label("Feed updates", "Local only"),
                Label("Process event history", "Disabled"), Label("Guard", model.Guard.Mode)],
            6 => [Label("Transaction", model.Recovery.Transaction ?? "None"), Label("State", model.Recovery.State),
                Label("Changed (UTC)", When(model.Recovery.LastChange)), "Rollback runs from the elevated lab shell."],
            _ => [Label("Windows", model.Windows), Label("Version", model.Version), Label("Service", model.Health),
                Label("Host", model.Host), Label("Details", model.Issue ?? "IPC health snapshot received")]
        };
    }

    private static string[] Help(Barra.Core.Status? model) => model?.Health == "read-only" ?
    [
        "This dashboard reads service status and local Windows settings.",
        "Use 2 to inspect the source of each policy reading.",
        "Q closes the portable dashboard."
    ] :
    [
        "The service publishes current posture and session counters.",
        "Review snapshots can miss short-lived processes.",
        "Firewall rules target IP addresses, while domains stay advisory.",
        "Q closes this terminal view. The Windows service keeps running."
    ];

    private static string Label(string name, string value) => $"[{Muted}]{name}[/]   {Markup.Escape(value)}";
    private static string When(DateTimeOffset? date) => date?.ToUniversalTime().ToString("HH:mm:ss") ?? "—";
}
