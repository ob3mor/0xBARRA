namespace Barra.Core;

public enum AlertLevel { Info, Warning, Critical }

/// <summary>How a Windows control reading compares with its strongest setting.</summary>
public enum Tone { Neutral, Good, Caution, Bad }

/// <summary>The alerts a notification is built from. Everything else is Other and stays in the dashboard.</summary>
public enum AlertKind { Other, Quarantined, ShieldOff, FeedRejected }

public sealed record Alert(DateTimeOffset At, AlertLevel Level, string Title, string Detail,
    AlertKind Kind = AlertKind.Other, long Count = 0);

/// <summary>
/// Alerts raised by comparing one status snapshot with the next. The snapshot carries counters only, so an
/// alert says how many files were taken, never which ones: paths stay in the administrator-only journal.
/// The feed lives as long as the dashboard that owns it and is not a history of the service.
/// </summary>
public sealed class AlertFeed
{
    public const int Capacity = 50;
    private readonly List<Alert> items = [];
    private Status? last;
    private bool observed, connected;

    /// <summary>Newest first.</summary>
    public IReadOnlyList<Alert> Items => items;
    public int Unread { get; private set; }

    public void MarkRead() => Unread = 0;

    /// <summary>Records one poll. The first poll sets the baseline and raises nothing.</summary>
    public IReadOnlyList<Alert> Observe(Status? status, string? error, DateTimeOffset now)
    {
        var raised = new List<Alert>();
        if (!observed)
        {
            observed = true;
        }
        else if (status is null)
        {
            if (connected)
                raised.Add(new(now, AlertLevel.Critical, "Lost contact with the service",
                    error ?? "No current response from the local service."));
        }
        else
        {
            if (!connected)
                raised.Add(new(now, AlertLevel.Info, "Service connected", "Status is being received again."));
            if (last is not null)
                raised.AddRange(Compare(last, status, now));
        }

        connected = status is not null;
        last = status ?? last;
        foreach (var alert in raised)
            items.Insert(0, alert);
        if (items.Count > Capacity)
            items.RemoveRange(Capacity, items.Count - Capacity);
        Unread = Math.Min(Capacity, Unread + raised.Count);
        return raised;
    }

    public static IEnumerable<Alert> Compare(Status before, Status after, DateTimeOffset now)
    {
        if (before.Health != after.Health)
        {
            if (after.Health == "degraded")
                yield return new(now, AlertLevel.Warning, "Service degraded", after.Issue ?? "See Diagnostics.");
            else if (before.Health == "degraded" && after.Health == "online")
                yield return new(now, AlertLevel.Info, "Service healthy again", "No outstanding issue.");
        }
        else if (after.Health == "degraded" && after.Issue is { } issue && issue != before.Issue)
        {
            yield return new(now, AlertLevel.Warning, "New service issue", issue);
        }

        var shield = (Before: before.Shield, After: after.Shield);
        bool restarted = shield.After.Inspected < shield.Before.Inspected || shield.After.Flagged < shield.Before.Flagged
            || shield.After.Quarantined < shield.Before.Quarantined;
        if (restarted)
        {
            yield return new(now, AlertLevel.Info, "Service restarted", "Session counters started again from zero.");
        }
        else
        {
            var taken = shield.After.Quarantined - shield.Before.Quarantined;
            var recorded = shield.After.Flagged - shield.Before.Flagged - taken;
            if (taken > 0)
                // The held count is reported a cycle after the counter moves, so it is not quoted here.
                yield return new(now, AlertLevel.Critical, $"{Count(taken, "file")} quarantined",
                    "Moved to the protected store. An administrator can review with 0xBARRA quarantine list.",
                    AlertKind.Quarantined, taken);
            if (recorded > 0)
                yield return new(now, AlertLevel.Warning, $"{Count(recorded, "suspicious file")} recorded",
                    shield.After.Mode == "audit" ? "Audit mode: recorded in the journal and left in place."
                        : $"Recorded and left in place by the {after.Profile} profile.");
            var released = shield.Before.Held - shield.After.Held;
            if (released > 0 && taken == 0)
                yield return new(now, AlertLevel.Info, $"{Count(released, "file")} released from quarantine",
                    "Restored or deleted by an administrator.");
        }

        if (shield.Before.Mode != shield.After.Mode)
            yield return shield.After.Mode switch
            {
                "enforce" => new(now, AlertLevel.Info, "Shield is enforcing", ModeDetail(after.Profile)),
                "audit" when shield.Before.Mode == "starting" => new(now, AlertLevel.Info, "Shield started in audit",
                    "New files are recorded, not moved."),
                "audit" =>new(now, AlertLevel.Warning, "Shield switched to audit", "New files are recorded, not moved."),
                var mode => new(now, AlertLevel.Critical, "File shield is not protecting", $"Shield mode: {mode}.",
                    AlertKind.ShieldOff)
            };
        if (shield.After.Roots < shield.Before.Roots)
            yield return new(now, AlertLevel.Warning, "Fewer folders watched", $"{shield.Before.Roots} → {shield.After.Roots}");
        else if (shield.After.Roots > shield.Before.Roots && shield.Before.Roots > 0)
            yield return new(now, AlertLevel.Info, "More folders watched", $"{shield.Before.Roots} → {shield.After.Roots}");

        if (before.Profile != after.Profile)
            yield return new(now, AlertLevel.Info, "Profile changed", $"{before.Profile} → {after.Profile}");

        var matches = after.Guard.Matches - before.Guard.Matches;
        if (matches > 0 && !restarted)
            yield return new(now, AlertLevel.Warning, $"{Count(matches, "listed program")} found by process review",
                "A running program matched a hash in the signed feed.");

        if (before.Intel.State != after.Intel.State)
            yield return after.Intel.State == "rejected"
                ? new(now, AlertLevel.Critical, "Intelligence feed rejected", "It failed verification and is not in use.",
                    AlertKind.FeedRejected)
                : new(now, AlertLevel.Info, "Intelligence feed changed", $"{before.Intel.State} → {after.Intel.State}");

        if (before.Firewall.State != after.Firewall.State)
            yield return after.Firewall.State is "drift" or "expired" or "interrupted" or "unavailable"
                ? new(now, AlertLevel.Warning, $"Firewall {after.Firewall.State}", after.Firewall.Detail)
                : new(now, AlertLevel.Info, "Firewall changed", $"{before.Firewall.State} → {after.Firewall.State}");

        var previous = before.Controls.ToDictionary(c => c.Name, c => c.State, StringComparer.Ordinal);
        foreach (var control in after.Controls)
            if (previous.TryGetValue(control.Name, out var state) && state != control.State)
                yield return new(now, Posture.Assess(control) == Tone.Bad ? AlertLevel.Warning : AlertLevel.Info,
                    $"{control.Name} changed", $"{state} → {control.State}");
    }

    public static string ModeDetail(string profile) => profile switch
    {
        "strict" => "Quarantines block-level and suspicious files.",
        "balanced" => "Quarantines block-level files and records suspicious ones.",
        _ => "Records findings and moves nothing."
    };

    private static string Count(long value, string noun) => value == 1 ? $"1 {noun}" : $"{value} {noun}s";
}

/// <summary>Rates Windows control readings for display. A configured value is not proof of enforcement.</summary>
public static class Posture
{
    public static Tone Assess(Control control)
    {
        var state = control.State;
        if (state == "unknown")
            return Tone.Neutral;
        return control.Name switch
        {
            "Windows Script Host" => state == "disabled" ? Tone.Good : Tone.Caution,
            "AutoRun" => state == "off on every drive" ? Tone.Good : Tone.Caution,
            "Attack surface reduction" => state == "no rules" || state.StartsWith("0 block", StringComparison.Ordinal)
                ? Tone.Caution : Tone.Good,
            "AppLocker executable rules" => state == "enforced" ? Tone.Good : Tone.Caution,
            "AppLocker service" => state == "Running" ? Tone.Good : Tone.Caution,
            "App Control" => Tone.Neutral,
            "SmartScreen" => state switch { "block" => Tone.Good, "off" or "off by policy" => Tone.Bad, _ => Tone.Caution },
            "User Account Control" => state is "on" or "Windows default" ? Tone.Good : Tone.Bad,
            "PowerShell script block logging" or "Process command-line auditing" => state == "on" ? Tone.Good : Tone.Caution,
            _ => state switch
            {
                "Running" or "on" or "enforced" => Tone.Good,
                "Stopped" or "off" or "unavailable" => Tone.Bad,
                _ => Tone.Neutral
            }
        };
    }

    /// <summary>Controls at their strongest setting, out of the controls that can be rated.</summary>
    public static (int Strong, int Rated, int Weak) Summarize(IEnumerable<Control> controls)
    {
        int strong = 0, rated = 0, weak = 0;
        foreach (var tone in controls.Select(Assess))
        {
            if (tone == Tone.Neutral)
                continue;
            rated++;
            if (tone == Tone.Good)
                strong++;
            else if (tone == Tone.Bad)
                weak++;
        }
        return (strong, rated, weak);
    }
}
