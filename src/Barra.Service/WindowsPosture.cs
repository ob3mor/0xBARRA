using System.Runtime.Versioning;
using System.ServiceProcess;
using Barra.Core;
using Microsoft.Win32;

/// <summary>
/// Read-only inventory of the native Windows controls that keep an unknown file from running. Each row says
/// what was read. A configured value is not proof that Windows is enforcing it.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class WindowsPosture
{
    private const string Machine = @"HKEY_LOCAL_MACHINE\SOFTWARE\";
    private const string Asr = @"Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules";

    internal static Control[] Inventory() =>
    [
        new("Microsoft Defender", ServiceState("WinDefend"), "Antivirus service state"),
        new("Defender real-time protection",
            Value(@"Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring") switch
            {
                "1" => "off", "unknown" => "unknown", _ => "on"
            }, "Local Defender setting"),
        new("Attack surface reduction", AsrRules(), "Rules set to block or audit"),
        new("AppLocker service", ServiceState("AppIDSvc"), "Application Identity service"),
        new("AppLocker executable rules",
            Value(@"Policies\Microsoft\Windows\SrpV2\Exe", "EnforcementMode") switch
            {
                "1" => "enforced", "0" => "audit only", "unknown" => "unknown", _ => "not configured"
            }, "Local policy registry"),
        new("App Control", File.Exists(Path.Combine(Environment.SystemDirectory, "CiTool.exe")) ? "tool detected" : "unknown",
            "CiTool availability only"),
        new("SmartScreen", SmartScreen(), "Policy, then local Explorer setting"),
        new("Windows Script Host",
            Value(@"Microsoft\Windows Script Host\Settings", "Enabled") switch
            {
                "0" => "disabled", "unknown" => "unknown", _ => "enabled"
            }, "Runs .vbs and .js files on double-click when enabled"),
        new("Windows Firewall", ServiceState("MpsSvc"), "Firewall service state"),
        new("User Account Control", Default(Flag(Value(@"Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA"))),
            "EnableLUA registry value"),
        new("AutoRun", Value(@"Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoDriveTypeAutoRun") switch
            {
                "255" => "off on every drive", var other => Default(other)
            }, "NoDriveTypeAutoRun registry value"),
        new("PowerShell script block logging",
            Flag(Value(@"Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging")) switch
            {
                "unconfigured" => "off", var other => other
            }, "Policy registry"),
        new("Process command-line auditing",
            Flag(Value(@"Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled")) switch
            {
                "unconfigured" => "off", var other => other
            }, "Policy registry")
    ];

    private static string ServiceState(string name)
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

    /// <summary>The value as text, "unconfigured" when absent, "unknown" when it cannot be read.</summary>
    private static string Value(string key, string name)
    {
        try
        {
            return Registry.GetValue(Machine + key, name, null) switch
            {
                int number => number.ToString(),
                string text when text.Length is > 0 and <= 64 => text,
                _ => "unconfigured"
            };
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return "unknown";
        }
    }

    private static string Flag(string value) => value switch { "1" => "on", "0" => "off", _ => value };

    /// <summary>An absent value means Windows applies its built-in default, which this inventory does not guess.</summary>
    private static string Default(string value) => value == "unconfigured" ? "Windows default" : value;

    private static string SmartScreen()
    {
        var policy = Value(@"Policies\Microsoft\Windows\System", "EnableSmartScreen");
        if (policy == "0")
            return "off by policy";
        if (policy == "1")
            return Value(@"Policies\Microsoft\Windows\System", "ShellSmartScreenLevel") == "Block" ? "block" : "warn";
        return Value(@"Microsoft\Windows\CurrentVersion\Explorer", "SmartScreenEnabled") switch
        {
            "Off" => "off", "unknown" => "unknown", "unconfigured" => "Windows default", var level => level.ToLowerInvariant()
        };
    }

    /// <summary>Counts rule actions from policy and from local Defender preferences: 1 or 6 blocks, 2 audits.</summary>
    private static string AsrRules()
    {
        int block = 0, audit = 0;
        try
        {
            var actions = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var path in new[] { @"SOFTWARE\" + Asr, @"SOFTWARE\Policies\" + Asr })
            {
                using var key = Registry.LocalMachine.OpenSubKey(path);
                foreach (var rule in key?.GetValueNames() ?? [])
                    actions[rule] = Convert.ToString(key!.GetValue(rule)) ?? "";
            }
            foreach (var action in actions.Values)
            {
                if (action is "1" or "6")
                    block++;
                else if (action == "2")
                    audit++;
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return "unknown";
        }
        return block + audit == 0 ? "no rules" : $"{block} block, {audit} audit";
    }
}
