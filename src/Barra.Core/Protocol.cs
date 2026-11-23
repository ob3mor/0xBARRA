using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Barra.Core;

public static class Product
{
    public const string DisplayName = "0xBΛRRΛ";
    public const string ServiceName = "0xBARRASvc";
    public const string PipeName = "0xBARRA.v1";
    public const string DevelopmentPipe = "0xBARRA.dev.v1";
    public const int SchemaVersion = 1;
}

public sealed record Request(int SchemaVersion, Guid RequestId, string Operation);
public sealed record Reply(int SchemaVersion, Guid RequestId, Status? Status, string? Error);
public sealed record Control(string Name, string State, string Detail);
public sealed record GuardState(string Mode, long Sweeps, long FilesHashed, long Matches, DateTimeOffset? LastSweep);
public sealed record IntelState(string State, string? Source, int Active, int Expired);
public sealed record FirewallState(string State, int Owned, int? Effective, string Detail);
public sealed record RecoveryState(string State, string? Transaction, DateTimeOffset? LastChange);
public sealed record Status(string Host, string Health, string Version, string Profile, string Windows,
    DateTimeOffset UpdatedAt, Control[] Controls, IntelState Intel, GuardState Guard,
    FirewallState Firewall, RecoveryState Recovery, string? Issue);

public static class Protocol
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectRequiredConstructorParameters = true,
        MaxDepth = 16
    };

    public static T Parse<T>(ReadOnlyMemory<byte> data)
    {
        using var document = JsonDocument.Parse(data, new JsonDocumentOptions { MaxDepth = 16 });
        EnsureUniqueProperties(document.RootElement);
        return document.RootElement.Deserialize<T>(Json) ?? throw new JsonException("Expected a JSON value.");
    }

    private static void EnsureUniqueProperties(JsonElement value)
    {
        if (value.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in value.EnumerateObject())
            {
                if (!names.Add(property.Name))
                    throw new JsonException("Repeated JSON property.");
                EnsureUniqueProperties(property.Value);
            }
        }
        if (value.ValueKind == JsonValueKind.Array)
            foreach (var item in value.EnumerateArray())
                EnsureUniqueProperties(item);
    }

    public static async Task<T> ReadAsync<T>(Stream stream, int limit, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length <= 0 || length > limit)
            throw new InvalidDataException("Invalid frame size.");
        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, token);
        return Parse<T>(payload);
    }

    public static async Task WriteAsync<T>(Stream stream, T value, CancellationToken token)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(value, Json);
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(payload, token);
        await stream.FlushAsync(token);
    }
}

public static class LocalFiles
{
    public static byte[] ReadBounded(string path, int limit)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (file.Length is <= 0 || file.Length > limit)
            throw new InvalidDataException("File size outside permitted bounds.");
        var bytes = new byte[(int)file.Length];
        file.ReadExactly(bytes);
        if (file.ReadByte() != -1)
            throw new InvalidDataException("File grew while being read.");
        return bytes;
    }
}
