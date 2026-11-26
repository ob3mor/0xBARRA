using System.Runtime.Versioning;
using System.Text.Json;
using Barra.Core;

[assembly: SupportedOSPlatform("windows")]

namespace Barra.Tests;

internal static class Repository
{
    public static string Root { get; } = Find();

    private static string Find()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
            if (File.Exists(Path.Combine(directory.FullName, "0xBARRA.sln")))
                return directory.FullName;
        throw new DirectoryNotFoundException("Repository root not found.");
    }
}

public sealed class ProtocolTests
{
    [Fact]
    public async Task RequestSurvivesLengthFraming()
    {
        using var stream = new MemoryStream();
        var request = new Request(Product.SchemaVersion, Guid.NewGuid(), "status");
        await Protocol.WriteAsync(stream, request, CancellationToken.None);
        stream.Position = 0;
        Assert.Equal(request, await Protocol.ReadAsync<Request>(stream, 1024, CancellationToken.None));
    }

    [Theory]
    [InlineData(new byte[] { 0, 0, 1, 0 })]
    [InlineData(new byte[] { 0, 0, 0, 0 })]
    [InlineData(new byte[] { 0xFF, 0xFF, 0xFF, 0xFF })]
    public async Task FrameRejectsBadLengthBeforePayload(byte[] header)
    {
        using var stream = new MemoryStream(header);
        var fault = await Assert.ThrowsAsync<InvalidDataException>(() => Protocol.ReadAsync<Request>(stream, 1024, CancellationToken.None));
        // Regression: InvalidDataException is not an IOException. A filter that only named IOException let one
        // malformed frame from any local user stop the service.
        Assert.IsNotAssignableFrom<IOException>(fault);
        Assert.True(LocalFiles.IsInputFault(fault));
    }

    [Fact]
    public void InputFaultCoversWhatUntrustedInputCanRaise()
    {
        Assert.True(LocalFiles.IsInputFault(new EndOfStreamException()));
        Assert.True(LocalFiles.IsInputFault(new JsonException()));
        Assert.True(LocalFiles.IsInputFault(new UnauthorizedAccessException()));
        Assert.False(LocalFiles.IsInputFault(new NullReferenceException()));
    }

    [Fact]
    public void RequestRejectsAnUnknownField()
    {
        var raw = """{"schemaVersion":2,"requestId":"f0f7abfb-6cb1-4459-8171-321879cc5344","operation":"status","isAdmin":true}"""u8.ToArray();
        Assert.Throws<JsonException>(() => Protocol.Parse<Request>(raw));
    }

    [Fact]
    public void StatusRoundTripsWithShieldCounters()
    {
        var status = new Status("Windows service", "online", Product.Version, "balanced", "10.0.26100.0",
            DateTimeOffset.UnixEpoch, [new("SmartScreen", "block", "Policy")], new("verified", "lab", 1, 0),
            new("enforce", 7, 12, 3, 2, 1, 2, DateTimeOffset.UnixEpoch), new("disabled", 0, 0, 0, null),
            new("not configured", 0, 0, "None"), new("no snapshot", null, null), null);
        var copy = Protocol.Parse<Status>(JsonSerializer.SerializeToUtf8Bytes(status, Protocol.Json));
        Assert.Equal(status.Shield, copy.Shield);
        Assert.Equal(status.Controls, copy.Controls);
    }

    [Fact]
    public void AtomicWriteReplacesTheWholeFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"barra-{Guid.NewGuid():N}.json");
        try
        {
            LocalFiles.WriteAtomic(path, "first-and-longer"u8);
            LocalFiles.WriteAtomic(path, "second"u8);
            Assert.Equal("second"u8.ToArray(), LocalFiles.ReadBounded(path, 64));
            Assert.Empty(Directory.GetFiles(Path.GetTempPath(), Path.GetFileName(path) + ".*.tmp"));
        }
        finally
        {
            File.Delete(path);
        }
    }
}
