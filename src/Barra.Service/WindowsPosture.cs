using System.Runtime.Versioning;
using System.ServiceProcess;
using Barra.Core;
using Microsoft.Win32;

[SupportedOSPlatform("windows")]
internal static class WindowsPosture
{
    internal static Control[] Inventory()
    {
        string ServiceState(string name)
        {
            try
            {
                using var service = new ServiceController(name);
                return service.Status.ToString();
            }
            catch (InvalidOperationException)
            {
                return "unavailable";
            }
        }

        string Dword(string key, string name)
        {
            try
            {
                return Registry.GetValue(key, name, null) is int value ? value.ToString() : "unconfigured";
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
            {
                return "unknown";
            }
        }

        const string policies = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies";
        return
        [
            new("AppLocker", ServiceState("AppIDSvc"), "Application Identity service only"),
            new("App Control", File.Exists(Path.Combine(Environment.SystemDirectory, "CiTool.exe")) ? "tool detected" : "unknown",
                "CiTool availability only"),
            new("Windows Firewall", ServiceState("MpsSvc"), "Firewall service only"),
            new("UAC EnableLUA", Dword(policies + @"\System", "EnableLUA"), "Local registry posture"),
            new("AutoRun NoDriveTypeAutoRun", Dword(policies + @"\Explorer", "NoDriveTypeAutoRun"), "Local registry posture")
        ];
    }
}
