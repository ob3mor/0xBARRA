using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Barra.Core;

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
    /// <summary>
    /// Untrusted or malformed local input. InvalidDataException derives from SystemException, not
    /// IOException, so every boundary that reads a file, feed or pipe frame filters with this.
    /// </summary>
    public static bool IsInputFault(Exception ex) => ex is IOException or InvalidDataException
        or UnauthorizedAccessException or JsonException or ArgumentException or FormatException
        or System.Security.Cryptography.CryptographicException;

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

    public static void WriteAtomic(string path, ReadOnlySpan<byte> bytes)
    {
        var temporary = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                file.Write(bytes);
                file.Flush(true);
            }
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    public static void WriteJson<T>(string path, T value) =>
        WriteAtomic(path, JsonSerializer.SerializeToUtf8Bytes(value, Protocol.Json));
}
