using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Barra.Core;
using Microsoft.Extensions.Hosting;

internal sealed record RuntimeOptions(bool ConsoleMode)
{
    public string Pipe => ConsoleMode ? Product.DevelopmentPipe : Product.PipeName;
    public string StateDirectory => Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "state"));
}

internal sealed class MonitorState
{
    private Status? status;
    public Status? Current => Volatile.Read(ref status);
    public void Update(Status snapshot) => Volatile.Write(ref status, snapshot);
}

internal sealed class PipeWorker(RuntimeOptions options, MonitorState state) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var acl = new PipeSecurity();
        var owner = options.ConsoleMode
            ? WindowsIdentity.GetCurrent().User!
            : new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        acl.SetAccessRuleProtection(true, false);
        acl.SetOwner(owner);
        acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));
        if (!options.ConsoleMode)
            acl.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadData | PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes
                | PipeAccessRights.ReadPermissions | PipeAccessRights.Synchronize, AccessControlType.Allow));

        using var pipe = NamedPipeServerStreamAcl.Create(options.Pipe, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
            4096, 4096, acl);
        while (!stoppingToken.IsCancellationRequested)
        {
            await pipe.WaitForConnectionAsync(stoppingToken);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(1));
            try
            {
                var request = await Protocol.ReadAsync<Request>(pipe, 1024, deadline.Token);
                var snapshot = request is { SchemaVersion: Product.SchemaVersion, Operation: "status" }
                    && request.RequestId != Guid.Empty ? state.Current : null;
                var error = snapshot is not null ? null : request.Operation == "status"
                    ? "Health snapshot unavailable or unsupported schema." : "Unsupported operation.";
                await Protocol.WriteAsync(pipe, new Reply(Product.SchemaVersion, request.RequestId, snapshot, error), deadline.Token);
                await pipe.ReadExactlyAsync(new byte[1], deadline.Token);
            }
            catch (Exception ex) when (ex is IOException or JsonException or OperationCanceledException)
            {
                // A malformed, disconnected or slow caller cannot stop the service.
            }
            finally
            {
                pipe.Disconnect();
            }
        }
    }
}
