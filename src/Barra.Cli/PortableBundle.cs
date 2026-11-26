using System.IO.Compression;
using System.Runtime.Versioning;
using Barra.Core;
using Microsoft.Win32;

internal static class PortableBundle
{
    private const string Resource = "Barra.LabBundle.zip";
    public static bool Included => typeof(PortableBundle).Assembly.GetManifestResourceInfo(Resource) is not null;

    [SupportedOSPlatform("windows")]
    public static bool ServiceInstalled()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Product.ServiceName);
        return key is not null;
    }

    [SupportedOSPlatform("windows")]
    public static Status ReadPosture() => new("portable dashboard", "read-only", Product.Version, "standalone",
        Environment.OSVersion.Version.ToString(), DateTimeOffset.UtcNow, WindowsPosture.Inventory(),
        new("service required", null, 0, 0), new("service required", 0, 0, 0, 0, 0, 0, null),
        new("service required", 0, 0, 0, null),
        new("service required", 0, null, "Install the service to inspect owned rules."),
        new("service required", null, null), "Windows posture read directly on this computer.");

    public static void Extract(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        var target = new DirectoryInfo(directory);
        var parent = target.Parent;
        if (parent is null || !parent.Exists || target.Exists || File.Exists(target.FullName))
            throw new IOException("Choose a new directory under an existing parent.");

        var staging = parent.CreateSubdirectory(".barra-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var zip = typeof(PortableBundle).Assembly.GetManifestResourceStream(Resource)
                ?? throw new InvalidDataException("The embedded bundle is missing.");
            ZipFile.ExtractToDirectory(zip, staging.FullName);
            Directory.Move(staging.FullName, target.FullName);
        }
        finally
        {
            if (Directory.Exists(staging.FullName))
                Directory.Delete(staging.FullName, true);
        }
        Console.WriteLine(target.FullName);
    }
}
