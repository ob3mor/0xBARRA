using System.Text.Json;
using Barra.Core;

namespace Barra.Tests;

public sealed class ProtocolTests
{
    [Fact]
    public async Task RequestSurvivesLengthFraming()
    {
        using var stream = new MemoryStream();
        var token = TestContextToken();
        var request = new Request(1, Guid.NewGuid(), "status");
        await Protocol.WriteAsync(stream, request, token);
        stream.Position = 0;
        Assert.Equal(request, await Protocol.ReadAsync<Request>(stream, 1024, token));
    }

    [Fact]
    public async Task FrameRejectsExcessiveLengthBeforePayload()
    {
        using var stream = new MemoryStream([0, 0, 1, 0]);
        await Assert.ThrowsAsync<InvalidDataException>(() => Protocol.ReadAsync<Request>(stream, 1024, TestContextToken()));
    }

    [Fact]
    public void RequestRejectsAnUnknownField()
    {
        var raw = """{"schemaVersion":1,"requestId":"f0f7abfb-6cb1-4459-8171-321879cc5344","operation":"status","isAdmin":true}"""u8.ToArray();
        Assert.Throws<JsonException>(() => Protocol.Parse<Request>(raw));
    }

    private static CancellationToken TestContextToken() => CancellationToken.None;
}
