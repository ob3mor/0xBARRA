namespace Barra.Core;

public sealed record FirewallRule(string Name, string Target, DateTimeOffset ValidUntil);

/// <summary>The one owned firewall batch. Written by the elevated script, read back by the service.</summary>
public sealed record FirewallReceipt(int SchemaVersion, Guid Id, string State, DateTimeOffset ChangedAt, FirewallRule[] Rules)
{
    public const string FileName = "firewall.json";

    public static FirewallReceipt? Read(string directory)
    {
        var path = Path.Combine(directory, FileName);
        if (!File.Exists(path))
            return null;
        var receipt = Protocol.Parse<FirewallReceipt>(LocalFiles.ReadBounded(path, 16384));
        if (receipt.SchemaVersion != 1 || receipt.Id == Guid.Empty || receipt.Rules is null
            || receipt.Rules.Length is < 1 or > 20 || receipt.State is not ("pending" or "committed" or "restored")
            || receipt.Rules.Where((rule, index) => rule is null || rule.Name != $"0xBARRA-{receipt.Id:D}-{index}"
                || rule.Target is null || !Intelligence.SafeFirewallTarget(rule.Target)).Any())
            throw new InvalidDataException("Invalid firewall transaction manifest.");
        return receipt;
    }
}
