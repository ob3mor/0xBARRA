namespace Barra.Core;

/// <summary>Where a piece of advice leads. Named by what the person wants to do, not by a screen.</summary>
public enum Destination { None, Files, Quarantine, Protection, Hardening, Scan, More, Help }

/// <summary>The one thing worth doing next, in a sentence, and where doing it happens.</summary>
public sealed record NextStep(Tone Tone, string Text, string? Action, Destination Opens);

/// <summary>
/// Turns the status into advice. The dashboard never leaves a person looking at numbers and wondering what
/// they mean: it says the most important thing that needs them, or that nothing does. An administrator is
/// told about the computer. Anyone else is told only about their own files.
/// </summary>
public static class Guidance
{
    public static NextStep Next(Status? status, bool administrator, int ownFlagged)
    {
        if (status is null)
            return new(Tone.Bad, "The file shield service is not answering.",
                administrator ? "See how to start it" : null, administrator ? Destination.More : Destination.None);
        if (status.Health == "read-only")
            return new(Tone.Neutral, "Portable mode: the file shield is not installed on this computer.",
                "Scan a folder now", Destination.Scan);

        if (!administrator)
            return ownFlagged > 0
                ? new(Tone.Caution, ownFlagged == 1 ? "One of your files was flagged." : $"{ownFlagged} of your files were flagged.",
                    "See which", Destination.Files)
                : status.Shield.Mode == "enforce"
                    ? new(Tone.Good, "Protected. Nothing needs you.", null, Destination.None)
                    : new(Tone.Neutral, "Watching only: files are not quarantined on this computer yet.", null, Destination.None);

        var mode = status.Shield.Mode;
        if (mode is not ("enforce" or "audit"))
            return new(Tone.Bad, $"The file shield is not protecting (shield {mode}).", "Open protection", Destination.Protection);
        if (status.Health == "degraded" && status.Issue is { } issue)
            return new(Tone.Caution, issue, "Look into it",
                issue.Contains("in use", StringComparison.OrdinalIgnoreCase) ? Destination.Files
                : issue.Contains("uarantine", StringComparison.Ordinal) ? Destination.Quarantine : Destination.More);
        if (status.Shield.Held > 0)
            return new(Tone.Caution, status.Shield.Held == 1 ? "1 file is held in quarantine." : $"{status.Shield.Held} files are held in quarantine.",
                "Review them", Destination.Quarantine);
        if (mode == "audit")
            return new(Tone.Caution, "Audit only: files are recorded, not moved yet.",
                "Turn on quarantine", Destination.Protection);
        var applocker = status.Controls.FirstOrDefault(control => control.Name == "AppLocker executable rules");
        if (applocker is not null && applocker.State != "enforced")
            return new(Tone.Caution, "Unknown programs can still start from user folders.", "Preview hardening", Destination.Hardening);
        return new(Tone.Good, "Protected. Nothing needs you.", null, Destination.None);
    }

    /// <summary>
    /// Every name a view has ever had on the command line, so that scripts written for the older dashboard
    /// keep working against the pages that replaced those views.
    /// </summary>
    public static Destination? Page(string name) => name.ToLowerInvariant() switch
    {
        "overview" or "home" => Destination.None,
        "detections" or "alerts" or "files" => Destination.Files,
        "quarantine" => Destination.Quarantine,
        "shield" or "settings" or "protection" => Destination.Protection,
        "policies" or "hardening" => Destination.Hardening,
        "scan" => Destination.Scan,
        "feed" or "firewall" or "diagnostics" or "more" => Destination.More,
        "help" => Destination.Help,
        _ => null
    };
}
