using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Barra.Core;
using Microsoft.Win32.SafeHandles;

internal sealed class SnapshotReview
{
    private const int MaxFilesPerSweep = 4;
    private const long MaxImageSize = 32L * 1024 * 1024;
    private long sweeps, hashed, matches;
    private DateTimeOffset? lastSweep;

    public GuardState State(string mode) => new(mode, sweeps, hashed, matches, lastSweep);

    public async Task<GuardState> SweepAsync(IEnumerable<Indicator> indicators, string folder, CancellationToken token)
    {
        var candidates = indicators.GroupBy(i => i.ImageName!, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);
        if (!Directory.Exists(folder) || (File.GetAttributes(folder) & FileAttributes.ReparsePoint) != 0)
            return State("review directory unavailable");
        if (candidates.Count == 0)
            return State("no eligible images");

        using var budget = CancellationTokenSource.CreateLinkedTokenSource(token);
        budget.CancelAfter(TimeSpan.FromMilliseconds(700));
        var processes = Process.GetProcesses();
        var filesInSweep = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var process in processes)
            {
                if (budget.IsCancellationRequested || filesInSweep.Count >= MaxFilesPerSweep)
                    break;
                try
                {
                    if (!candidates.TryGetValue(process.ProcessName + ".exe", out var rules))
                        continue;
                    using var handle = OpenProcess(0x1000, false, process.Id); // PROCESS_QUERY_LIMITED_INFORMATION
                    if (handle.IsInvalid)
                        continue;
                    var name = ReadImagePath(handle);
                    if (name is null || !name.Equals(Path.Combine(folder, rules[0].ImageName!), StringComparison.OrdinalIgnoreCase)
                        || !filesInSweep.Add(name) || (File.GetAttributes(name) & FileAttributes.ReparsePoint) != 0)
                        continue;
                    using var file = File.Open(name, FileMode.Open, FileAccess.Read, FileShare.Read);
                    if (file.Length is <= 0 or > MaxImageSize)
                        continue;
                    var hash = Convert.ToHexStringLower(await SHA256.HashDataAsync(file, budget.Token));
                    hashed++;
                    var now = DateTimeOffset.UtcNow;
                    if (rules.Any(i => i.ValidUntil > now && i.Value == hash))
                        matches++;
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
                {
                    // Transient inspection failure is skipped. No endpoint identity is persisted.
                }
            }
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested)
        {
            // The current sweep exhausted its time budget.
        }
        finally
        {
            foreach (var process in processes)
                process.Dispose();
        }
        sweeps++;
        lastSweep = DateTimeOffset.UtcNow;
        return State("review-only");
    }

    private static string? ReadImagePath(SafeProcessHandle handle)
    {
        var buffer = new StringBuilder(1024);
        var length = buffer.Capacity;
        return QueryFullProcessImageName(handle, 0, buffer, ref length) ? buffer.ToString() : null;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, uint flags,
        StringBuilder fileName, ref int size);
}
