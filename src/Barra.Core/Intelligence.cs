using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Barra.Core;

public sealed record Feed(int SchemaVersion, string SourceId, DateTimeOffset IssuedAt, Indicator[] Indicators);
public sealed record Indicator(string Id, string Type, string Value, DateTimeOffset FirstSeen,
    DateTimeOffset ValidUntil, int Confidence, string ReviewStatus, string Rationale, string? ImageName = null);
public sealed record Decision(string Id, string Type, string Value, string Action, string Reason, DateTimeOffset ValidUntil);
public sealed record Preview(string Profile, string SourceId, string FeedSha256, Decision[] Decisions);

public static partial class Intelligence
{
    public const int MaxFeedBytes = 512 * 1024;

    [GeneratedRegex(@"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}\z", RegexOptions.CultureInvariant)]
    private static partial Regex Identifier();

    [GeneratedRegex(@"\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,90}\.exe\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Executable();

    private static readonly HashSet<string> Profiles = new(StringComparer.Ordinal) { "basic", "balanced", "strict" };

    public static bool IsProfile(string? profile) => profile is not null && Profiles.Contains(profile);

    public static Feed Read(ReadOnlyMemory<byte> package, DateTimeOffset now)
    {
        if (package.Length is <= 0 or > MaxFeedBytes)
            throw new InvalidDataException("Feed size outside permitted bounds.");
        var feed = Protocol.Parse<Feed>(package);
        if (feed.SchemaVersion != 1 || feed.SourceId is null || !Identifier().IsMatch(feed.SourceId)
            || feed.IssuedAt == default || feed.IssuedAt.Offset != TimeSpan.Zero || feed.IssuedAt > now
            || feed.Indicators is null || feed.Indicators.Length > 512)
            throw new InvalidDataException("Invalid feed header.");

        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var values = new HashSet<(string, string)>();
        foreach (var item in feed.Indicators)
        {
            if (item is null || item.Id is null || !Identifier().IsMatch(item.Id) || !ids.Add(item.Id)
                || item.FirstSeen == default || item.FirstSeen.Offset != TimeSpan.Zero || item.FirstSeen > feed.IssuedAt
                || item.ValidUntil.Offset != TimeSpan.Zero || item.ValidUntil <= item.FirstSeen
                || item.ValidUntil > feed.IssuedAt.AddDays(90) || item.Confidence is < 0 or > 100
                || item.ReviewStatus is not ("approved" or "pending") || !CleanText(item.Rationale, 240)
                || !ValidValue(item) || !values.Add((item.Type, item.Value.ToLowerInvariant())))
                throw new InvalidDataException("Invalid or duplicate indicator.");
        }
        return feed;
    }

    public static bool Verify(ReadOnlySpan<byte> package, ReadOnlySpan<byte> signature, string publicKeyPem)
    {
        var pemBody = publicKeyPem.Trim();
        if (!pemBody.StartsWith("-----BEGIN PUBLIC KEY-----", StringComparison.Ordinal)
            || !pemBody.EndsWith("-----END PUBLIC KEY-----", StringComparison.Ordinal)
            || pemBody.IndexOf("-----BEGIN ", 1, StringComparison.Ordinal) >= 0)
            throw new InvalidDataException("Expected one PEM-encoded RSA public key.");
        using var key = RSA.Create();
        key.ImportFromPem(pemBody);
        return key.KeySize is >= 2048 and <= 4096
            && key.VerifyData(package, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
    }

    public static Preview Compile(Feed feed, string digest, string profile, bool verified, DateTimeOffset now)
    {
        if (!IsProfile(profile))
            throw new ArgumentException("Select basic, balanced or strict.");

        var decisions = feed.Indicators.OrderBy(x => x.Id, StringComparer.Ordinal)
            .Select(x => Decide(x, profile, verified, now)).ToArray();
        return new Preview(profile, feed.SourceId, digest, decisions);
    }

    private static Decision Decide(Indicator item, string profile, bool verified, DateTimeOffset now)
    {
        (string action, string reason) = item switch
        {
            { ValidUntil: var expiry } when expiry <= now => ("expired", "TTL elapsed"),
            _ when !verified => ("review", "Detached signature and trusted key required"),
            { ReviewStatus: "pending" } => ("review", "Local approval required"),
            { Confidence: < 90 } => ("review", "Confidence below 90"),
            _ when profile == "basic" => ("review", "Basic is preview-only"),
            { Type: "ip" or "cidr", Value: var value } when SafeFirewallTarget(value) =>
                ("firewall-candidate", "Eligible for the firewall transaction after explicit approval"),
            { Type: "sha256" } => ("file-block", "Shield quarantines a matching file when enforcing"),
            _ => ("review", "No supported action for this indicator")
        };
        return new Decision(item.Id, item.Type, item.Value, action, reason, item.ValidUntil);
    }

    /// <summary>
    /// SHA-256 values an administrator signed and approved. The profile is not consulted here: Basic still
    /// reports a match, and <see cref="ShieldPolicy"/> decides whether anything is moved.
    /// </summary>
    public static HashSet<string> ApprovedHashes(Feed feed, DateTimeOffset now) => feed.Indicators
        .Where(i => i is { Type: "sha256", ReviewStatus: "approved", Confidence: >= 90 } && i.ValidUntil > now)
        .Select(i => i.Value).ToHashSet(StringComparer.Ordinal);

    private static bool ValidValue(Indicator item)
    {
        if (item.Value is null || (item.ImageName is not null &&
            (item.Type != "sha256" || !Executable().IsMatch(item.ImageName))))
            return false;
        return item.Type switch
        {
            "sha256" => item.Value.Length == 64 && item.Value.All(c => char.IsAsciiHexDigitLower(c)),
            "ip" => TryNetwork(item.Value, false, out _, out _),
            "cidr" => TryNetwork(item.Value, true, out _, out _),
            "domain" => item.Value.Contains('.') && item.Value == item.Value.ToLowerInvariant()
                && Uri.CheckHostName(item.Value) == UriHostNameType.Dns && CleanText(item.Value, 253)
                && item.Value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'),
            "publisher" => CleanText(item.Value, 160),
            _ => false
        };
    }

    private static bool CleanText(string? value, int max) =>
        value is { Length: > 0 } && value.Length <= max && !string.IsNullOrWhiteSpace(value)
        && value.All(c => char.GetUnicodeCategory(c) is not (UnicodeCategory.Control or UnicodeCategory.Format
            or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator));

    private static bool TryNetwork(string value, bool cidr, out IPAddress address, out int prefix)
    {
        address = IPAddress.None;
        prefix = 0;
        var parts = value.Split('/');
        if (parts.Length != (cidr ? 2 : 1) || !IPAddress.TryParse(parts[0], out var parsed)
            || parsed.ToString() != parts[0] || parsed.ScopeIdIfV6() != 0 || parsed.IsIPv4MappedToIPv6)
            return false;
        address = parsed;
        var bytes = address.GetAddressBytes();
        prefix = bytes.Length * 8;
        if (cidr && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix)
            || prefix < 0 || prefix > bytes.Length * 8 || prefix.ToString(CultureInfo.InvariantCulture) != parts[1]))
            return false;
        for (var i = prefix; i < bytes.Length * 8; i++)
            if ((bytes[i / 8] & (128 >> (i % 8))) != 0)
                return false;
        return true;
    }

    private static long ScopeIdIfV6(this IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 ? address.ScopeId : 0;

    public static bool SafeFirewallTarget(string value)
    {
        if (!TryNetwork(value, value.Contains('/'), out var address, out var prefix)
            || address.AddressFamily != AddressFamily.InterNetwork || prefix < 28)
            return false;
        var bytes = address.GetAddressBytes();
        return bytes[0] is > 0 and < 224 and not (10 or 127)
            && !(bytes[0] == 169 && bytes[1] == 254)
            && !(bytes[0] == 172 && bytes[1] is >= 16 and <= 31)
            && !(bytes[0] == 192 && bytes[1] == 168)
            && !(bytes[0] == 100 && bytes[1] is >= 64 and <= 127)
            && !(bytes[0] == 198 && bytes[1] is 18 or 19);
    }

    /// <summary>
    /// True when a remote address as Windows Firewall reports it covers exactly the approved IPv4 target.
    /// Windows writes the same rule back in several forms: 203.0.113.7, 203.0.113.7/32,
    /// 203.0.113.7/255.255.255.255, or the range 203.0.113.7-203.0.113.7 (the form observed on Windows 11).
    /// Comparing the first and last address avoids depending on which form a given build uses.
    /// </summary>
    public static bool SameFirewallTarget(string? reported, string approved) =>
        TryRange(approved, out var wanted) && TryRange(reported, out var actual) && wanted == actual;

    private static bool TryRange(string? text, out (uint First, uint Last) range)
    {
        range = default;
        if (string.IsNullOrWhiteSpace(text))
            return false;
        text = text.Trim();
        if (text.Split('-') is [var first, var last])
            return TryAddress(first, out range.First) && TryAddress(last, out range.Last) && range.First <= range.Last;

        var parts = text.Split('/');
        if (parts.Length > 2 || !TryAddress(parts[0], out var address))
            return false;
        uint mask = uint.MaxValue;
        if (parts.Length == 2)
        {
            if (int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) && prefix is >= 0 and <= 32)
                mask = prefix == 0 ? 0 : uint.MaxValue << (32 - prefix);
            else if (!TryAddress(parts[1], out mask) || (~mask & (~mask + 1)) != 0)
                return false; // not a contiguous netmask
        }
        range = (address & mask, address | ~mask);
        return true;
    }

    private static bool TryAddress(string text, out uint value)
    {
        value = 0;
        if (!IPAddress.TryParse(text.Trim(), out var address) || address.AddressFamily != AddressFamily.InterNetwork)
            return false;
        var bytes = address.GetAddressBytes();
        value = ((uint)bytes[0] << 24) | ((uint)bytes[1] << 16) | ((uint)bytes[2] << 8) | bytes[3];
        return true;
    }
}
