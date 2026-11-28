using System.IO.Compression;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Barra.Core;
using Microsoft.Win32;

internal static class PortableBundle
{
    private const string Resource = "Barra.Bundle.zip";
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

        var staging = new DirectoryInfo(Path.Combine(parent.FullName, ".barra-" + Guid.NewGuid().ToString("N")));
        if (OperatingSystem.IsWindows())
            ProtectedAcl().CreateDirectory(staging.FullName);
        else
            staging.Create();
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

    /// <summary>
    /// The bundle holds scripts an administrator is about to run elevated. A new folder under C:\ would
    /// inherit write access for every signed-in user, who could then change those scripts first. So the
    /// folder does not inherit: SYSTEM, Administrators and whoever extracted it may write, other users only read.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static DirectorySecurity ProtectedAcl()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        void Allow(IdentityReference who, FileSystemRights rights) =>
            security.AddAccessRule(new(who, rights, inherit, PropagationFlags.None, AccessControlType.Allow));
        Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl);
        Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl);
        using var identity = WindowsIdentity.GetCurrent();
        if (identity.User is { } user)
            Allow(user, FileSystemRights.FullControl);
        Allow(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute);
        return security;
    }
}
