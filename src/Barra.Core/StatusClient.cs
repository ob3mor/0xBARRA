using System.IO.Pipes;
using System.Security.Principal;

namespace Barra.Core;

/// <summary>
/// One poll of the service: a snapshot, or the reason there is none. Detections and Latest are set only
/// when the poll asked for them and the service is new enough to answer.
/// </summary>
public sealed record Connection(Status? Snapshot, string? Error, Detection[]? Detections = null, long? Latest = null);

/// <summary>
/// The only way a client reads the service: one "status" request over the local pipe. Shared by the
/// dashboard and the notification agent so both authenticate the pipe the same way.
/// </summary>
public static class StatusClient
{
    /// <summary>
    /// With <paramref name="after"/> set, the reply also lists the detections this user may see with a later
    /// sequence number. Pass the Latest of the previous reply. <see cref="long.MaxValue"/> asks only where
    /// the sequence stands now, and 0 asks for everything the service still remembers.
    /// </summary>
    public static async Task<Connection> FetchAsync(bool development, long? after = null)
    {
        if (!OperatingSystem.IsWindows())
            return new(null, "The service requires Windows.");

        try
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(900));
            using var pipe = new NamedPipeClientStream(".", development ? Product.DevelopmentPipe : Product.PipeName,
                PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes
                | PipeAccessRights.Synchronize | PipeAccessRights.ReadPermissions, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification,
                HandleInheritability.None);
            await pipe.ConnectAsync(deadline.Token);
            // Only the installed service runs as SYSTEM. Any other owner is some other process using the name.
            if (!development && pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier { Value: "S-1-5-18" })
                return new(null, "Endpoint status pipe could not be authenticated.");
            var request = new Request(Product.SchemaVersion, Guid.NewGuid(), "status", after);
            await Protocol.WriteAsync(pipe, request, deadline.Token);
            var reply = await Protocol.ReadAsync<Reply>(pipe, 65536, deadline.Token);
            await pipe.WriteAsync(new byte[] { 1 }, deadline.Token);
            if (reply.SchemaVersion != Product.SchemaVersion || reply.RequestId != request.RequestId)
                return new(null, "Service returned an unsupported response.");
            if (reply.Status is { } status && DateTimeOffset.UtcNow - status.UpdatedAt > TimeSpan.FromSeconds(25))
                return new(null, "The service health snapshot is stale.");
            return new(reply.Status, reply.Error, reply.Detections, reply.Latest);
        }
        catch (UnauthorizedAccessException)
        {
            return new(null, "Access to the local service is denied.");
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException || LocalFiles.IsInputFault(ex))
        {
            return new(null, "No current response from the local service.");
        }
    }
}
