namespace Barra.Core;

/// <summary>
/// Administrator-controlled runtime settings. Basic observes only: it can audit the file shield but
/// never moves a file and never reviews processes.
/// </summary>
public sealed record Settings(int SchemaVersion, string Profile, string ShieldMode, string GuardMode, int ScanIntervalSeconds,
    string[]? WatchFolders = null, bool? StopRunning = null)
{
    public const int MaxBytes = 8192;

    /// <summary>
    /// When the shield decides to quarantine a file and a program started from it is running, that program
    /// is ended so the file can be taken at once. On unless an administrator turned it off. It only ever
    /// applies where the shield would quarantine, so never in audit and never in the Basic profile.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool StopsRunningPrograms => StopRunning ?? true;

    public static Settings Defaults { get; } = new(2, "basic", "audit", "disabled", 3);

    public void Validate()
    {
        if (SchemaVersion != 2 || !Intelligence.IsProfile(Profile)
            || ShieldMode is not ("off" or "audit" or "enforce")
            || GuardMode is not ("disabled" or "review-only")
            || (Profile == "basic" && (GuardMode != "disabled" || ShieldMode == "enforce"))
            || ScanIntervalSeconds is < 2 or > 15 || !ValidFolders(WatchFolders))
            throw new InvalidDataException("Invalid settings or unsupported mode.");
    }

    public const int MaxWatchFolders = 16;

    /// <summary>
    /// Extra folders to watch besides the user profiles: an upload folder, the local path behind a file
    /// share, an FTP drop. Each must be a full local drive path. Windows, Program Files and ProgramData are
    /// refused, because the shield has no business moving files out of them.
    /// </summary>
    private static bool ValidFolders(string[]? folders)
    {
        if (folders is null)
            return true;
        if (folders.Length > MaxWatchFolders)
            return false;
        foreach (var folder in folders)
        {
            if (folder is not { Length: >= 4 and <= 240 } || !char.IsAsciiLetter(folder[0]) || folder[1] != ':' || folder[2] != '\\'
                || folder.IndexOfAny(Path.GetInvalidPathChars()) >= 0 || folder.Contains("..", StringComparison.Ordinal)
                || folder.Contains('/'))
                return false;
            var top = folder[3..].Split('\\')[0];
            if (top.Equals("Windows", StringComparison.OrdinalIgnoreCase) || top.Equals("ProgramData", StringComparison.OrdinalIgnoreCase)
                || top.StartsWith("Program Files", StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    public static Settings Read(string path)
    {
        var settings = Protocol.Parse<Settings>(LocalFiles.ReadBounded(path, MaxBytes));
        settings.Validate();
        return settings;
    }
}
