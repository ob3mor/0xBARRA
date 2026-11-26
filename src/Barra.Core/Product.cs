namespace Barra.Core;

public static class Product
{
    public const string DisplayName = "0xBΛRRΛ";
    public const string ServiceName = "0xBARRASvc";
    public const string Version = "5.0.0";
    public const int SchemaVersion = 2;
    public const string PipeName = "0xBARRA.v2";
    public const string DevelopmentPipe = "0xBARRA.dev.v2";
    public const string FirewallGroup = "0xBARRA managed";
}

public sealed record Request(int SchemaVersion, Guid RequestId, string Operation);
public sealed record Reply(int SchemaVersion, Guid RequestId, Status? Status, string? Error);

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
