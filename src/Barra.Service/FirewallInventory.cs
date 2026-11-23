using System.Runtime.InteropServices;
using Barra.Core;

internal static class FirewallInventory
{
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
            return (new("expired", receipt.Rules.Length, null, "An approved indicator expired. Restore or replace this batch."), recovery);

        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: true)!;
            dynamic policy = Activator.CreateInstance(type)!;
            dynamic rules = policy.Rules;
            int present = 0;
            foreach (var rule in receipt.Rules)
            {
                try
                {
                    dynamic actual = rules.Item(rule.Name);
                    string target = actual.RemoteAddresses;
                    if ((string)actual.Grouping == "0xBARRA managed" && (string)actual.Description == receipt.Id.ToString("D")
                        && (bool)actual.Enabled && (int)actual.Direction == 2 && (int)actual.Action == 0
                        && EquivalentTarget(target, rule.Target))
                        present++;
                }
                catch (COMException ex) when (ex.HResult == unchecked((int)0x80070002))
                {
                    // The transaction rule is absent.
                }
            }

            return present == receipt.Rules.Length
                ? (new("present", present, null, "Installed rule properties match. Effective traffic behavior requires a VM check."), recovery)
                : (new("drift", receipt.Rules.Length, null, $"{present} of {receipt.Rules.Length} rules still match"), recovery);
        }
        catch (COMException)
        {
            return (new("unavailable", receipt.Rules.Length, null, "Firewall rule inventory unavailable"), recovery);
        }
    }

    private static bool EquivalentTarget(string actual, string expected)
    {
        if (actual == expected)
            return true;

        var parts = expected.Split('/');
        int prefix = parts.Length == 2 ? int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture) : 32;
        var mask = new System.Net.IPAddress(new byte[]
        {
            255, 255, 255, (byte)(255 << (32 - prefix))
        });
        return actual == $"{parts[0]}/{mask}" || (prefix == 32 && actual == parts[0] + "/32");
    }
}
