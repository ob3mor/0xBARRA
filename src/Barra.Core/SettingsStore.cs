namespace Barra.Core;

/// <summary>
/// Changes the administrator's settings from a program, under the same rules as Set-Settings.ps1: one change
/// at a time behind the administrative lock, Basic refused while a firewall batch is applied, the result
/// validated before it is written, and the file replaced in one step. Everything the caller does not set is
/// kept: the extra watch folders, process review and the scan interval. The state folder lets only
/// administrators write, so nothing here can be reached by a standard user.
/// </summary>
public static class SettingsStore
{
    public static string FilePath(string stateDirectory) => Path.Combine(stateDirectory, "settings.json");

    public static Settings Read(string stateDirectory) =>
        File.Exists(FilePath(stateDirectory)) ? Settings.Read(FilePath(stateDirectory)) : Settings.Defaults;

    /// <summary>Writes the new profile, shield mode and running-program choice. Throws with a sentence a person can act on.</summary>
    public static Settings Save(string stateDirectory, string profile, string shieldMode, bool stopRunning)
    {
        using var gate = new FileStream(Path.Combine(stateDirectory, "admin.lock"), FileMode.OpenOrCreate,
            FileAccess.ReadWrite, FileShare.None);
        var current = Read(stateDirectory);
        if (profile == "basic" && shieldMode == "enforce")
            throw new InvalidOperationException("Basic only observes. Choose Balanced or Strict to quarantine.");
        if (profile == "basic" && FirewallReceipt.Read(stateDirectory) is { State: not "restored" })
            throw new InvalidOperationException("Restore the active firewall transaction before returning to Basic.");
        var next = current with
        {
            Profile = profile,
            ShieldMode = shieldMode,
            GuardMode = profile == "basic" ? "disabled" : current.GuardMode,
            StopRunning = stopRunning
        };
        try
        {
            next.Validate();
        }
        catch (InvalidDataException)
        {
            throw new InvalidOperationException("That combination of settings is not allowed.");
        }
        LocalFiles.WriteJson(FilePath(stateDirectory), next);
        return next;
    }
}
