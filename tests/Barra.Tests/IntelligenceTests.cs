using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Barra.Core;

namespace Barra.Tests;

public sealed class IntelligenceTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);
    private static readonly Indicator Example = new("test-ip", "ip", "192.0.2.12", Now.AddDays(-2),
        Now.AddDays(2), 98, "approved", "Synthetic documentation address", null);

    [Theory]
    [InlineData("basic", true, "review")]
    [InlineData("balanced", false, "review")]
    [InlineData("balanced", true, "firewall-candidate")]
    [InlineData("strict", true, "firewall-candidate")]
    public void ProfileAndSignatureControlPreview(string profile, bool verified, string action)
    {
        var preview = Intelligence.Compile(Read(Example), "test", profile, verified, Now);
        Assert.Equal(action, Assert.Single(preview.Decisions).Action);
    }

    [Fact]
    public void RsaPssAuthenticatesExactBytes()
    {
        using var key = RSA.Create(2048);
        var bytes = Bytes(Example);
        var signature = key.SignData(bytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        var publicKey = key.ExportSubjectPublicKeyInfoPem();

        Assert.True(Intelligence.Verify(bytes, signature, publicKey));
        Assert.False(Intelligence.Verify([.. bytes, (byte)' '], signature, publicKey));
        Assert.Throws<InvalidDataException>(() => Intelligence.Verify(bytes, signature, key.ExportPkcs8PrivateKeyPem()));
        using var wrongKey = RSA.Create(2048);
        Assert.False(Intelligence.Verify(bytes, signature, wrongKey.ExportSubjectPublicKeyInfoPem()));
    }

    [Theory]
    [InlineData("192.0.2.12", true)]
    [InlineData("192.0.2.0/28", true)]
    [InlineData("192.0.2.12/28", false)]
    [InlineData("192.0.2.0/24", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("10.0.0.1", false)]
    [InlineData("169.254.0.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("::1", false)]
    public void ScopeLimitsFirewallTargets(string value, bool safe) =>
        Assert.Equal(safe, Intelligence.SafeFirewallTarget(value));

    [Fact]
    public void RejectsDuplicateIdsAndRepeatedValues()
    {
        Assert.Throws<InvalidDataException>(() => Read(Example, Example with { Value = "192.0.2.21" }));
        Assert.Throws<InvalidDataException>(() => Read(Example, Example with { Id = "other" }));
    }

    [Theory]
    [InlineData("ip", "192.00.2.1")]
    [InlineData("cidr", "192.0.2.1/28")]
    [InlineData("sha256", "bad")]
    [InlineData("domain", "example.com\nexample.org")]
    [InlineData("publisher", "Name\u001b[1m")]
    public void RejectsInvalidValues(string type, string value) =>
        Assert.Throws<InvalidDataException>(() => Read(Example with { Type = type, Value = value }));

    [Fact]
    public void ExpirationAndPendingStateNeverCompileToAnAction()
    {
        var feed = Read(Example with { ValidUntil = Now },
            Example with { Id = "pending", Value = "192.0.2.34", ReviewStatus = "pending" });
        var preview = Intelligence.Compile(feed, "test", "strict", true, Now);
        Assert.Equal(new[] { "review", "expired" }, preview.Decisions.Select(d => d.Action));
    }

    [Fact]
    public void ApprovedHashBecomesAFileBlockOutsideBasic()
    {
        var rule = Example with { Type = "sha256", Value = new string('a', 64) };
        Assert.Equal("file-block", Assert.Single(Intelligence.Compile(Read(rule), "test", "balanced", true, Now).Decisions).Action);
        Assert.Equal("review", Assert.Single(Intelligence.Compile(Read(rule), "test", "basic", true, Now).Decisions).Action);
        Assert.Equal("review", Assert.Single(Intelligence.Compile(Read(rule), "test", "strict", false, Now).Decisions).Action);
        Assert.Throws<InvalidDataException>(() => Read(rule with { ImageName = @"..\other.exe" }));
    }

    [Fact]
    public void OnlyApprovedConfidentUnexpiredHashesReachTheShield()
    {
        var rule = Example with { Type = "sha256" };
        var feed = Read(
            rule with { Id = "approved", Value = new string('a', 64) },
            rule with { Id = "pending", Value = new string('b', 64), ReviewStatus = "pending" },
            rule with { Id = "unsure", Value = new string('c', 64), Confidence = 89 },
            rule with { Id = "expired", Value = new string('d', 64), ValidUntil = Now },
            Example);
        Assert.Equal([new string('a', 64)], Intelligence.ApprovedHashes(feed, Now));
    }

    [Fact]
    public void RepeatedJsonPropertyIsRejected()
    {
        var raw = Encoding.UTF8.GetBytes("""{"schemaVersion":1,"schemaVersion":1}""");
        Assert.Throws<JsonException>(() => Intelligence.Read(raw, Now));
    }

    [Theory]
    [InlineData(2, "basic", "audit", "review-only", 3)]
    [InlineData(2, "basic", "enforce", "disabled", 3)]
    [InlineData(2, "strict", "audit", "confirmed-hash-kill", 3)]
    [InlineData(2, "strict", "delete", "disabled", 3)]
    [InlineData(2, "balanced", "audit", "review-only", 1)]
    [InlineData(2, "missing", "audit", "disabled", 4)]
    [InlineData(1, "balanced", "audit", "disabled", 3)]
    public void UnsupportedSettingsFailClosed(int schema, string profile, string shield, string guard, int seconds) =>
        Assert.Throws<InvalidDataException>(() => new Settings(schema, profile, shield, guard, seconds).Validate());

    [Fact]
    public void DefaultsObserveWithoutMovingFiles()
    {
        Settings.Defaults.Validate();
        Assert.Equal(("basic", "audit", "disabled"),
            (Settings.Defaults.Profile, Settings.Defaults.ShieldMode, Settings.Defaults.GuardMode));
    }

    [Theory]
    [InlineData("settings.json", "basic", "audit")]
    [InlineData("profile-balanced.json", "balanced", "enforce")]
    [InlineData("profile-strict.json", "strict", "enforce")]
    public void ShippedSettingsExamplesAreValid(string file, string profile, string shield)
    {
        var settings = Settings.Read(Path.Combine(Repository.Root, "examples", file));
        Assert.Equal((profile, shield), (settings.Profile, settings.ShieldMode));
    }

    [Fact]
    public void ShippedFeedExampleParsesAndStaysPending()
    {
        var payload = File.ReadAllBytes(Path.Combine(Repository.Root, "examples", "local-intel.json"));
        var feed = Intelligence.Read(payload, new DateTimeOffset(2026, 12, 1, 0, 0, 0, TimeSpan.Zero));
        Assert.Equal("review", Assert.Single(Intelligence.Compile(feed, "test", "strict", true, feed.IssuedAt).Decisions).Action);
    }

    private static Feed Read(params Indicator[] items) => Intelligence.Read(Bytes(items), Now);

    private static byte[] Bytes(params Indicator[] items) =>
        JsonSerializer.SerializeToUtf8Bytes(new Feed(1, "synthetic-feed", Now.AddDays(-1), items), Protocol.Json);
}
