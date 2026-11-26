using System.Globalization;
using System.Runtime.InteropServices;
using Barra.Core;

/// <summary>
/// Reads the owned firewall batch back from Windows and removes it when an indicator expires. A rule is
/// treated as owned only if its name, group and transaction identifier all match the receipt.
/// </summary>
internal static class FirewallInventory
{
    private const int NotFound = unchecked((int)0x80070002);

    public static (FirewallState, RecoveryState) Read(string directory, DateTimeOffset now)
    {
        var receipt = FirewallReceipt.Read(directory);
        if (receipt is null)
            return (new("not configured", 0, 0, "No owned firewall transaction"), new("no snapshot", null, null));

        var recovery = new RecoveryState(receipt.State, receipt.Id.ToString("D"), receipt.ChangedAt);
        if (receipt.State == "restored")
            return (new("restored", 0, 0, "Owned transaction rolled back"), recovery);
        if (receipt.State == "pending")
            return (new("interrupted", receipt.Rules.Length, null, "Run lab recovery for the pending transaction"), recovery);
        if (receipt.Rules.Any(rule => rule.ValidUntil <= now))
            return (new("expired", receipt.Rules.Length, null, "An approved indicator expired. The batch is being removed."), recovery);

        try
        {
            var rules = OpenRules();
            int present = receipt.Rules.Count(rule => Owned(rules, receipt, rule) is not null);
            return present == receipt.Rules.Length
                ? (new("present", present, null, "Installed rule properties match. Effective traffic behavior requires a VM check."), recovery)
                : (new("drift", receipt.Rules.Length, null, $"{present} of {receipt.Rules.Length} rules still match"), recovery);
        }
        catch (COMException)
        {
            return (new("unavailable", receipt.Rules.Length, null, "Firewall rule inventory unavailable"), recovery);
        }
    }

    /// <summary>
    /// Removes a committed batch that contains an expired rule, then marks the receipt restored. Runs under
    /// the same lock file as the administrative scripts and does nothing while one of them holds it.
    /// </summary>
    public static void RestoreExpired(string directory, DateTimeOffset now)
    {
        FileStream gate;
        try
        {
            gate = new FileStream(Path.Combine(directory, "admin.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return;
        }
        using (gate)
        {
            var receipt = FirewallReceipt.Read(directory);
            if (receipt is not { State: "committed" } || receipt.Rules.All(rule => rule.ValidUntil > now))
                return;

            var rules = OpenRules();
            foreach (var rule in receipt.Rules)
            {
                if (Owned(rules, receipt, rule) is not null)
                    ((dynamic)rules).Remove(rule.Name);
                else if (Exists(rules, rule.Name))
                    throw new InvalidDataException("Rule ownership changed. Inspect the rule before restoring.");
            }
            if (receipt.Rules.Any(rule => Exists(rules, rule.Name)))
                throw new IOException("Expired firewall rules are still present.");
            LocalFiles.WriteJson(Path.Combine(directory, FirewallReceipt.FileName),
                receipt with { State = "restored", ChangedAt = DateTimeOffset.UtcNow });
        }
    }

    private static object OpenRules()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
        dynamic policy = Activator.CreateInstance(type)!;
        return policy.Rules;
    }

    /// <summary>The live rule when every owned property still matches the receipt, otherwise null.</summary>
    private static object? Owned(object rules, FirewallReceipt receipt, FirewallRule rule)
    {
        try
        {
            dynamic actual = ((dynamic)rules).Item(rule.Name);
            string target = actual.RemoteAddresses;
            return (string)actual.Grouping == Product.FirewallGroup && (string)actual.Description == receipt.Id.ToString("D")
                && (bool)actual.Enabled && (int)actual.Direction == 2 && (int)actual.Action == 0
                && EquivalentTarget(target, rule.Target) ? actual : null;
        }
        catch (COMException ex) when (ex.HResult == NotFound)
        {
            return null;
        }
    }

    private static bool Exists(object rules, string name)
    {
        try
        {
            return ((dynamic)rules).Item(name) is not null;
        }
        catch (COMException ex) when (ex.HResult == NotFound)
        {
            return false;
        }
    }

    private static bool EquivalentTarget(string actual, string expected)
    {
        if (actual == expected)
            return true;
        var parts = expected.Split('/');
        int prefix = parts.Length == 2 ? int.Parse(parts[1], CultureInfo.InvariantCulture) : 32;
        var mask = new System.Net.IPAddress([255, 255, 255, (byte)(255 << (32 - prefix))]);
        return actual == $"{parts[0]}/{mask}" || (prefix == 32 && actual == parts[0] + "/32");
    }
}
