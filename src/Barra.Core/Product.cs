using System.Text.Json.Serialization;

namespace Barra.Core;

public static class Product
{
    public const string DisplayName = "0xBΛRRΛ";
    public const string ServiceName = "0xBARRASvc";
    public const string Version = "5.1.0";
    public const int SchemaVersion = 2;
    public const string PipeName = "0xBARRA.v2";
    public const string DevelopmentPipe = "0xBARRA.dev.v2";
    public const string FirewallGroup = "0xBARRA managed";
}

/// <summary>
/// A caller that sets <paramref name="After"/> also asks for the detections it is allowed to see with a
/// later sequence number. The new members are left out of the JSON when null, so a request or a reply
/// without them is byte for byte what the first version of this schema sent.
/// </summary>
public sealed record Request(int SchemaVersion, Guid RequestId, string Operation,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? After = null);

public sealed record Reply(int SchemaVersion, Guid RequestId, Status? Status, string? Error,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Detection[]? Detections = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] long? Latest = null);

/// <summary>
/// One flagged file as its owner may see it: the name, never the full path or the hash. Action is
/// "quarantined", "stopped" (it was running: the program was ended and the file quarantined), "in use"
/// (running and not yet taken), "renamed" (a deceptive name on a file too large to quarantine: it was
/// renamed where it is) or "recorded". Folder is a label such as Downloads, and Reason is the strongest
/// finding.
/// </summary>
public sealed record Detection(long Sequence, DateTimeOffset At, string Name, string Folder, string Level,
    string Action, string Reason);

public sealed record Control(string Name, string State, string Detail);
public sealed record IntelState(string State, string? Source, int Active, int Expired);
public sealed record ShieldState(string Mode, int Roots, long Inspected, long Flagged, long Quarantined,
    long Skipped, int Held, DateTimeOffset? LastDetection);
public sealed record GuardState(string Mode, long Sweeps, long FilesHashed, long Matches, DateTimeOffset? LastSweep);
public sealed record FirewallState(string State, int Owned, int? Effective, string Detail);
public sealed record RecoveryState(string State, string? Transaction, DateTimeOffset? LastChange);

public sealed record Status(string Host, string Health, string Version, string Profile, string Windows,
    DateTimeOffset UpdatedAt, Control[] Controls, IntelState Intel, ShieldState Shield, GuardState Guard,
    FirewallState Firewall, RecoveryState Recovery, string? Issue);
