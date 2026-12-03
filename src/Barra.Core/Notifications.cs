namespace Barra.Core;

public sealed record Notification(AlertLevel Level, string Title, string Text);

/// <summary>
/// Decides which status changes interrupt the signed-in user with a Windows notification. Far fewer than
/// the dashboard shows: a quarantine, the shield or the service no longer protecting, and a rejected feed.
/// A quarantine is named only from what the service chose to tell this user: the file's name, never its
/// full path, and never a file from another user's folders.
/// </summary>
public sealed class NotificationGate
{
    /// <summary>At most one notification in this time. A burst is reported as one count.</summary>
    public static readonly TimeSpan Spacing = TimeSpan.FromSeconds(10);
    /// <summary>A restart takes a few seconds, so a short silence from the service is not reported.</summary>
    public static readonly TimeSpan OutageDelay = TimeSpan.FromSeconds(30);
    /// <summary>At sign-in the service may still be starting, so the first contact is given longer.</summary>
    public static readonly TimeSpan StartupDelay = TimeSpan.FromMinutes(2);
    public static readonly TimeSpan PauseTime = TimeSpan.FromHours(1);

    private readonly AlertFeed feed = new();
    private readonly Queue<Notification> waiting = new();
    private readonly List<Detection> named = [];
    private bool byName;
    private long quarantined;
    private bool everConnected, outageReported;
    private DateTimeOffset? downSince;
    private DateTimeOffset lastShown = DateTimeOffset.MinValue, pausedUntil = DateTimeOffset.MinValue;

    public bool Paused(DateTimeOffset now) => now < pausedUntil;
    public void Pause(DateTimeOffset now) => pausedUntil = now + PauseTime;
    public void Resume() => pausedUntil = DateTimeOffset.MinValue;

    /// <summary>
    /// Records one poll and returns the notification to show now, if any. When the service lists
    /// <paramref name="detections"/>, they are this user's own files and files from shared folders, and the
    /// notification names them: another user's quarantine is then none of this user's business and raises
    /// nothing. Without that list, from an older service, only the computer-wide count is known.
    /// </summary>
    public Notification? Observe(Status? status, string? error, DateTimeOffset now, IReadOnlyList<Detection>? detections = null)
    {
        if (detections is not null)
        {
            byName = true;
            named.AddRange(detections.Where(detection => detection.Action is "quarantined" or "stopped"));
            // A flagged program that is running and could not be ended: the user must hear about it at once.
            foreach (var running in detections.Where(detection => detection.Action == "in use"))
            {
                var title = $"{running.Name} is still running";
                waiting.Enqueue(new(AlertLevel.Critical, title.Length <= 63 ? title : "A flagged program is still running",
                    $"{(title.Length <= 63 ? "It" : running.Name)} was flagged and could not be stopped. It will be quarantined when it exits. Close it and tell an administrator."));
            }
            // A deceptive file too large to quarantine was renamed where it is. Its owner will look for it.
            foreach (var renamed in detections.Where(detection => detection.Action == "renamed"))
            {
                var title = $"{renamed.Name} was blocked";
                waiting.Enqueue(new(AlertLevel.Critical, title.Length <= 63 ? title : "A deceptive file was blocked",
                    $"{(title.Length <= 63 ? "It" : renamed.Name)} is too large to quarantine, so it was renamed in {renamed.Folder} and no longer opens as a program. Tell an administrator."));
            }
        }
        foreach (var alert in feed.Observe(status, error, now))
        {
            if (alert.Kind == AlertKind.Quarantined && !byName)
                quarantined += alert.Count;
            else if (alert.Kind == AlertKind.Quarantined)
                continue;
            else if (alert.Kind == AlertKind.ShieldOff)
                waiting.Enqueue(new(AlertLevel.Critical, "File shield is not protecting",
                    "New files are not being inspected. Tell an administrator."));
            else if (alert.Kind == AlertKind.FeedRejected)
                waiting.Enqueue(new(AlertLevel.Warning, "Blocklist rejected",
                    "The signed blocklist failed verification and is not in use. Tell an administrator."));
        }

        if (status is null)
        {
            downSince ??= now;
            if (!outageReported && now - downSince >= (everConnected ? OutageDelay : StartupDelay))
            {
                outageReported = true;
                waiting.Enqueue(new(AlertLevel.Critical, $"{Product.DisplayName} is not running",
                    "The file shield service is not answering. Tell an administrator."));
            }
        }
        else
        {
            if (outageReported)
                waiting.Enqueue(new(AlertLevel.Info, $"{Product.DisplayName} is running again", Describe(status)));
            everConnected = true;
            outageReported = false;
            downSince = null;
        }

        if (now < pausedUntil || now - lastShown < Spacing)
            return null;
        Notification? next = null;
        if (named.Count > 0)
        {
            next = Name(named);
            named.Clear();
            quarantined = 0;
        }
        else if (quarantined > 0)
        {
            next = quarantined == 1
                ? new(AlertLevel.Critical, "1 file was quarantined",
                    "It was moved to a protected store. Ask an administrator if you need it back.")
                : new(AlertLevel.Critical, $"{quarantined:N0} files were quarantined",
                    "They were moved to a protected store. Ask an administrator if you need one back.");
            quarantined = 0;
        }
        else if (waiting.Count > 0)
        {
            next = waiting.Dequeue();
        }
        if (next is not null)
            lastShown = now;
        return next;
    }

    /// <summary>Windows shows at most 63 characters of a title and 255 of the text.</summary>
    private static Notification Name(List<Detection> files)
    {
        if (files.Count > 1)
        {
            var listed = string.Join(", ", files.Take(2).Select(file => file.Name))
                + (files.Count > 2 ? $" and {files.Count - 2:N0} more" : "");
            var running = files.Count(file => file.Action == "stopped");
            return new(AlertLevel.Critical, $"{files.Count:N0} files were quarantined",
                $"{listed}. {(running > 0 ? $"{running:N0} of them were running and were stopped. " : "")}Ask an administrator if you need one back.");
        }
        var one = files[0];
        // "stopped" means the program was running: it was ended first, then its file was taken.
        var wasRunning = one.Action == "stopped";
        var title = $"{one.Name} {(wasRunning ? "was stopped and quarantined" : "was quarantined")}";
        var fits = title.Length <= 63;
        var start = $"{(fits ? "" : one.Name + ". ")}{(wasRunning ? "It was running and has been stopped. " : "")}Taken from {one.Folder}. ";
        const string end = "Ask an administrator if you need it back.";
        // The reason is the part that gives way when the name is long.
        var room = 255 - start.Length - end.Length - 2;
        var reason = one.Reason.TrimEnd('.');
        if (reason.Length > room)
            reason = room >= 20 ? reason[..(room - 1)] + "…" : "";
        return new(AlertLevel.Critical, fits ? title : wasRunning ? "A running program was stopped and quarantined" : "A file was quarantined",
            start + (reason.Length == 0 ? "" : reason + ". ") + end);
    }

    /// <summary>One line for the tray tooltip and menu. Windows cuts a tooltip at 127 characters.</summary>
    public static string Describe(Status? status)
    {
        if (status is null)
            return "Service not answering";
        var shield = status.Shield.Mode switch
        {
            "enforce" => "enforcing",
            "audit" => "audit only",
            var mode => $"shield {mode}"
        };
        var text = $"{(status.Health == "online" ? "Online" : "Degraded")} · {shield} · {status.Shield.Held} held";
        return text.Length <= 100 ? text : text[..100];
    }
}
