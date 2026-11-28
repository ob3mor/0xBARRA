using System.Diagnostics;
using System.Runtime.InteropServices;
using Barra.Core;
using static Native;

[assembly: System.Runtime.Versioning.SupportedOSPlatform("windows")]

/// <summary>
/// The notification agent: a tray icon in the signed-in user's own session. It reads the same status
/// snapshot as the dashboard, shows a Windows notification when the shield takes a file, and changes
/// nothing. It runs with the user's rights, never elevated, and writes no file and no registry value.
/// </summary>
internal static class Program
{
    private const int TrayMessage = WM_APP + 1, PolledMessage = WM_APP + 2;
    private const int OpenCommand = 1, PauseCommand = 2, ExitCommand = 3;
    private static readonly TimeSpan PollTime = TimeSpan.FromSeconds(5);
    private static readonly WindowProcedure Procedure = Handle; // kept alive for the life of the window
    private static readonly NotificationGate Gate = new();
    private static readonly CancellationTokenSource Stopping = new();
    private static bool development, iconAdded;
    private static IntPtr window, icon;
    private static uint taskbarCreated;
    private static readonly System.Collections.Concurrent.ConcurrentQueue<Connection> results = new();
    private static volatile Connection? polled; // only says that a first poll has happened
    private static long cursor = long.MaxValue; // read and written by the poll thread only
    private static Connection latest = new(null, null);

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Any(a => a is not ("--dev" or "--once" or "--check")))
            return 2;
        development = args.Contains("--dev");
        if (args.Contains("--once")) // one poll and no window, for the verification scripts
            return StatusClient.FetchAsync(development).GetAwaiter().GetResult().Snapshot is null ? 1 : 0;

        // --check asks the shell of this session to accept the icon, then leaves: 0 accepted, 3 refused.
        bool check = args.Contains("--check");

        // One agent per session. Local\ is the session namespace, so each signed-in user gets their own.
        using var single = new Mutex(true, (development ? @"Local\0xBARRA.Notify.dev" : @"Local\0xBARRA.Notify") + (check ? ".check" : ""), out var first);
        if (!first)
            return 0;

        var instance = GetModuleHandleW(null);
        var windowClass = new WindowClass
        {
            Size = Marshal.SizeOf<WindowClass>(), Procedure = Procedure, Instance = instance, ClassName = "0xBARRA.Notify"
        };
        if (RegisterClassExW(ref windowClass) == 0)
            return 1;
        // An ordinary hidden top-level window, not a message-only one: only top-level windows are told
        // when Explorer restarts and the icon has to be added again.
        window = CreateWindowExW(0, windowClass.ClassName, Product.DisplayName, 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, instance, IntPtr.Zero);
        if (window == IntPtr.Zero)
            return 1;
        taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
        icon = LoadOwnIcon();
        AddIcon();
        if (check)
        {
            var accepted = iconAdded;
            DestroyWindow(window);
            return accepted ? 0 : 3;
        }

        var poller = new Thread(Poll) { IsBackground = true, Name = "status poll" };
        poller.Start();
        while (GetMessageW(out var message, IntPtr.Zero, 0, 0) > 0)
        {
            TranslateMessage(ref message);
            DispatchMessageW(ref message);
        }
        Stopping.Cancel();
        return 0;
    }

    /// <summary>The pipe is read off the window thread so a slow answer never freezes the menu.</summary>
    private static void Poll()
    {
        while (!Stopping.IsCancellationRequested)
        {
            try
            {
                // The first poll asks only where the detection sequence stands, so nothing that happened
                // before this program started is announced. Later polls ask for what is new since then.
                var result = StatusClient.FetchAsync(development, cursor).GetAwaiter().GetResult();
                if (result.Latest is { } latest)
                    cursor = latest;
                // Queued, not kept in one slot: a reply the window thread has not handled yet must not be
                // replaced by the next one, or the detections it carried would be lost.
                results.Enqueue(result);
                polled = result;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                polled = new(null, "No current response from the local service.");
                results.Enqueue(polled);
            }
            PostMessageW(window, PolledMessage, IntPtr.Zero, IntPtr.Zero);
            Stopping.Token.WaitHandle.WaitOne(PollTime);
        }
    }

    private static IntPtr Handle(IntPtr handle, uint message, IntPtr wParam, IntPtr lParam)
    {
        switch (message)
        {
            case PolledMessage:
                if (!iconAdded)
                    AddIcon(); // at sign-in this program can start before the taskbar exists
                while (results.TryDequeue(out var connection))
                {
                    latest = connection;
                    UpdateIcon(Gate.Observe(connection.Snapshot, connection.Error, DateTimeOffset.UtcNow, connection.Detections));
                }
                return IntPtr.Zero;
            case TrayMessage:
                switch ((int)(lParam.ToInt64() & 0xFFFF))
                {
                    case WM_CONTEXTMENU or WM_RBUTTONUP or NIN_SELECT or NIN_KEYSELECT:
                        ShowMenu();
                        break;
                    case NIN_BALLOONUSERCLICK:
                        OpenDashboard();
                        break;
                }
                return IntPtr.Zero;
            case WM_CLOSE:
                DestroyWindow(handle);
                return IntPtr.Zero;
            case WM_DESTROY:
                var data = IconData();
                Shell_NotifyIconW(NIM_DELETE, ref data);
                PostQuitMessage(0);
                return IntPtr.Zero;
        }
        if (message == taskbarCreated && taskbarCreated != 0)
        {
            AddIcon(); // Explorer restarted and forgot every icon
            return IntPtr.Zero;
        }
        return DefWindowProcW(handle, message, wParam, lParam);
    }

    private static NotifyIconData IconData() => new()
    {
        Size = Marshal.SizeOf<NotifyIconData>(), Window = window, Id = 1, Tip = "", Info = "", InfoTitle = ""
    };

    private static string Tip() => polled is null ? Product.DisplayName // nothing is known before the first poll
        : $"{Product.DisplayName} · {NotificationGate.Describe(latest.Snapshot)}"
            + (Gate.Paused(DateTimeOffset.UtcNow) ? " · notifications paused" : "");

    private static void AddIcon()
    {
        var data = IconData();
        data.Flags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.CallbackMessage = TrayMessage;
        data.Icon = icon;
        data.Tip = Tip();
        iconAdded = Shell_NotifyIconW(NIM_ADD, ref data);
        data.Version = NOTIFYICON_VERSION_4;
        if (iconAdded)
            Shell_NotifyIconW(NIM_SETVERSION, ref data);
    }

    private static void UpdateIcon(Notification? note)
    {
        var data = IconData();
        data.Flags = NIF_TIP | NIF_SHOWTIP;
        data.Tip = Tip();
        if (note is not null)
        {
            data.Flags |= NIF_INFO;
            data.InfoTitle = Fit(note.Title, 63);
            data.Info = Fit(note.Text, 255);
            // No NIIF_RESPECT_QUIET_TIME: that flag drops the notification outright during a new account's
            // first hour. Do Not Disturb still applies, and Windows keeps the notification in its centre.
            // A warning sign, never the red error cross: a quarantine is the shield working, not a failure.
            data.InfoFlags = note.Level == AlertLevel.Info ? NIIF_INFO : NIIF_WARNING;
        }
        Shell_NotifyIconW(NIM_MODIFY, ref data);
    }

    private static void ShowMenu()
    {
        var menu = CreatePopupMenu();
        try
        {
            var paused = Gate.Paused(DateTimeOffset.UtcNow);
            AppendMenuW(menu, MF_STRING | MF_GRAYED, UIntPtr.Zero, NotificationGate.Describe(latest.Snapshot));
            AppendMenuW(menu, MF_SEPARATOR, UIntPtr.Zero, null);
            AppendMenuW(menu, MF_STRING, OpenCommand, "Open dashboard");
            AppendMenuW(menu, MF_STRING, PauseCommand, paused ? "Resume notifications" : "Pause notifications for 1 hour");
            AppendMenuW(menu, MF_SEPARATOR, UIntPtr.Zero, null);
            AppendMenuW(menu, MF_STRING, ExitCommand, "Exit (the file shield keeps running)");
            GetCursorPos(out var point);
            SetForegroundWindow(window); // without this the menu does not close when the user clicks elsewhere
            var command = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, point.X, point.Y, 0, window, IntPtr.Zero);
            PostMessageW(window, WM_NULL, IntPtr.Zero, IntPtr.Zero);
            switch (command)
            {
                case OpenCommand:
                    OpenDashboard();
                    break;
                case PauseCommand:
                    if (paused)
                        Gate.Resume();
                    else
                        Gate.Pause(DateTimeOffset.UtcNow);
                    UpdateIcon(null);
                    break;
                case ExitCommand:
                    DestroyWindow(window);
                    break;
            }
        }
        finally
        {
            DestroyMenu(menu);
        }
    }

    /// <summary>
    /// Starts the dashboard that was installed next to this program. The path is fixed relative to this
    /// executable: nothing from the service, a file or the registry decides what gets started.
    /// </summary>
    private static void OpenDashboard()
    {
        var installed = Path.Combine(AppContext.BaseDirectory, "0xBARRA.exe"); // installed side by side, sharing one runtime
        var built = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "Barra.Cli", "bin",
            new DirectoryInfo(AppContext.BaseDirectory).Parent?.Name ?? "Debug", "net10.0", "0xBARRA.exe"));
        var dashboard = File.Exists(installed) ? installed : development && File.Exists(built) ? built : null;
        try
        {
            if (dashboard is null)
                throw new FileNotFoundException();
            var start = new ProcessStartInfo(dashboard) { UseShellExecute = false };
            if (development)
                start.ArgumentList.Add("--dev");
            start.ArgumentList.Add("tui");
            using var process = Process.Start(start);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            UpdateIcon(new(AlertLevel.Warning, "Dashboard could not be opened", "Open a terminal and run: 0xBARRA tui"));
        }
    }

    private static IntPtr LoadOwnIcon()
    {
        if (Environment.ProcessPath is { } path && ExtractIconExW(path, 0, out var large, out var small, 1) > 0)
        {
            if (small != IntPtr.Zero)
            {
                if (large != IntPtr.Zero)
                    DestroyIcon(large);
                return small;
            }
            if (large != IntPtr.Zero)
                return large;
        }
        return LoadIconW(IntPtr.Zero, 32512); // the stock application icon
    }

    private static string Fit(string text, int limit) => text.Length <= limit ? text : text[..limit];
}
