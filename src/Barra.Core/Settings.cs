namespace Barra.Core;

/// <summary>
/// Administrator-controlled runtime settings. Basic observes only: it can audit the file shield but
/// never moves a file and never reviews processes.
/// </summary>
public sealed record Settings(int SchemaVersion, string Profile, string ShieldMode, string GuardMode, int ScanIntervalSeconds)
{
    public const int MaxBytes = 8192;

    public static Settings Defaults { get; } = new(2, "basic", "audit", "disabled", 3);

    public void Validate()
    {
        if (SchemaVersion != 2 || !Intelligence.IsProfile(Profile)
            || ShieldMode is not ("off" or "audit" or "enforce")
            || GuardMode is not ("disabled" or "review-only")
            || (Profile == "basic" && (GuardMode != "disabled" || ShieldMode == "enforce"))
            || ScanIntervalSeconds is < 2 or > 15)
            throw new InvalidDataException("Invalid settings or unsupported mode.");
    }

    public static Settings Read(string path)
    {
        var settings = Protocol.Parse<Settings>(LocalFiles.ReadBounded(path, MaxBytes));
        settings.Validate();
        return settings;
    }
}
