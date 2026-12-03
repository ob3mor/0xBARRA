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
    /// refused, because the shield has no business moving files out of them. This compares the text only,
    /// and Windows can spell one of those folders in a way the text does not show: a dot or a space at the
    /// end of a name, a short name such as PROGRA~1, a link. Set-Settings.ps1 refuses such spellings when
    /// an administrator adds a folder, and the service compares each folder's real location before it
    /// watches it (<see cref="InsideSystemFolder"/>). The rules here are no stricter than in 5.0.0, so a
    /// settings file that loaded before still loads.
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
            if (IsSystemFolder(folder[3..].Split('\\')[0]))
                return false;
        }
        return true;
    }

    private static bool IsSystemFolder(string top) =>
        top.Equals("Windows", StringComparison.OrdinalIgnoreCase) || top.Equals("ProgramData", StringComparison.OrdinalIgnoreCase)
        || top.StartsWith("Program Files", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when a folder's real location, as Windows reports it for the open folder, is Windows, Program
    /// Files or ProgramData, or inside one of them, wherever this computer keeps them.
    /// </summary>
    public static bool InsideSystemFolder(string location)
    {
        if (location.Length >= 4 && location[1] == ':' && location[2] == '\\' && IsSystemFolder(location[3..].Split('\\')[0]))
            return true;
        foreach (var folder in new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles,
                     Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonApplicationData })
        {
            var system = Path.TrimEndingDirectorySeparator(Environment.GetFolderPath(folder));
            if (system.Length > 3 && (location.Equals(system, StringComparison.OrdinalIgnoreCase)
                    || location.StartsWith(system + '\\', StringComparison.OrdinalIgnoreCase)))
                return true;
        }
        return false;
    }

    public static Settings Read(string path)
    {
        var settings = Protocol.Parse<Settings>(LocalFiles.ReadBounded(path, MaxBytes));
        settings.Validate();
        return settings;
    }
}
