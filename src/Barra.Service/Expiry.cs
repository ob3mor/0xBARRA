using System.Diagnostics;

internal sealed class Expiry
{
    private DateTimeOffset nextAttempt;

    public async Task TryRestoreAsync(string stateDirectory, CancellationToken token)
    {
        var now = DateTimeOffset.UtcNow;
        if (now < nextAttempt)
            return;

        nextAttempt = now.AddSeconds(30);
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
            CreateNoWindow = true,
            UseShellExecute = false,
            WorkingDirectory = stateDirectory
        };
        var script = Path.GetFullPath(Path.Combine(stateDirectory, "..", "admin", "Firewall.ps1"));
        foreach (var argument in new[] { "-NoProfile", "-NonInteractive", "-File", script, "-Action", "Expire" })
            start.ArgumentList.Add(argument);

        using var helper = Process.Start(start) ?? throw new IOException("Could not start expiry helper.");
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromSeconds(12));
        try
        {
            await helper.WaitForExitAsync(budget.Token);
            if (helper.ExitCode != 0)
                throw new IOException("Expiry helper did not verify rollback.");
        }
        catch (OperationCanceledException)
        {
            // Only the fixed helper spawned above may be stopped by this worker.
            try { helper.Kill(); }
            catch (InvalidOperationException) { }
            token.ThrowIfCancellationRequested();
            throw new IOException("Expiry helper timed out.");
        }
    }
}
