using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Barra.Core;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

/// <summary>
/// Read-only status over a local named pipe. Everything a caller sends is untrusted: a malformed, slow or
/// disconnected caller costs one bounded exchange and can never stop the service.
/// </summary>
internal sealed class PipeWorker(RuntimeOptions options, MonitorState state, ILogger<PipeWorker> logger) : BackgroundService
{
    private const int Instances = 4;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Yield(); // see ShieldWorker: nothing may run inside service start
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

        // The first instance must create the name, so this service never serves next to a pipe it does not
        // control. If another process already holds the name, status is unavailable and creation is retried.
        // That must not stop the process: the shield does not depend on the pipe, and a local user could
        // otherwise switch protection off just by creating the name first.
        bool reported = false;
        while (!stoppingToken.IsCancellationRequested)
        {
            var pipes = new NamedPipeServerStream?[Instances];
            try
            {
                for (int i = 0; i < Instances; i++)
                    pipes[i] = NamedPipeServerStreamAcl.Create(options.Pipe, PipeDirection.InOut, Instances,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous | (i == 0 ? PipeOptions.FirstPipeInstance : PipeOptions.None),
                        4096, 4096, acl);
                reported = false;
                await Task.WhenAll(pipes.Select(pipe => ServeAsync(pipe!, stoppingToken)));
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                if (!reported)
                    logger.LogError("The status pipe is unavailable ({Fault}). File protection keeps running.", ex.GetType().Name);
                reported = true;
            }
            finally
            {
                foreach (var pipe in pipes)
                    pipe?.Dispose();
            }
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        }
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(stoppingToken);
                using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                deadline.CancelAfter(TimeSpan.FromSeconds(1));
                var request = await Protocol.ReadAsync<Request>(pipe, 1024, deadline.Token);
                var supported = request is { SchemaVersion: Product.SchemaVersion, Operation: "status" }
                    && request.RequestId != Guid.Empty;
                var snapshot = supported ? state.Current : null;
                var error = snapshot is not null ? null
                    : supported ? "Health snapshot is not ready yet." : "Unsupported request.";
                await Protocol.WriteAsync(pipe, new Reply(Product.SchemaVersion, request.RequestId, snapshot, error), deadline.Token);
                await pipe.ReadExactlyAsync(new byte[1], deadline.Token);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // Bad frame, timeout or dropped connection: drop this caller and keep serving.
                await Task.Delay(20, CancellationToken.None);
            }
            finally
            {
                // Required even after the client vanished, or the instance stays broken and never accepts again.
                try { pipe.Disconnect(); }
                catch (Exception ex) when (ex is InvalidOperationException or IOException) { }
            }
        }
    }
}
