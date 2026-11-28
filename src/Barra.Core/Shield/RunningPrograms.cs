using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text;

namespace Barra.Core;

/// <summary>
/// Ends the processes that were started from one particular file, so that a flagged program stops running and
/// its file can be taken. This runs as LocalSystem, so every step is chosen to keep a standard user from
/// aiming it at something else:
/// a process is matched by the identity of its program file and then by that file's SHA-256, never by a name
/// or a path; only program files on a local disk are opened, so nothing makes this computer sign in to
/// another one; one handle is held from the first look to the end, so the process cannot be swapped for
/// another with the same number; and processes that run as a Windows service account are left alone.
/// </summary>
[SupportedOSPlatform("windows")]
public static class RunningPrograms
{
    private const uint QueryLimitedInformation = 0x1000, Synchronize = 0x00100000, TokenQuery = 0x0008;

    /// <summary>
    /// Ends every process whose program file is <paramref name="target"/> and has the content
    /// <paramref name="sha256"/>, each with the processes it started. Returns how many were ended.
    /// </summary>
    public static int Stop((uint Volume, ulong Index) target, string sha256)
    {
        var known = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        int stopped = 0;
        foreach (var process in Process.GetProcesses())
        {
            using (process)
            {
                if (process.Id is 0 or 4 || process.Id == Environment.ProcessId)
                    continue;
                // While this handle is open, Windows cannot give the process's number to another process.
                var handle = OpenProcess(QueryLimitedInformation | Synchronize, false, process.Id);
                if (handle == IntPtr.Zero)
                    continue;
                try
                {
                    // The kernel's own name for the program file. Only a file on a local disk is considered:
                    // opening a network path as LocalSystem would sign this computer in to whoever serves it.
                    var image = ImagePath(handle);
                    if (image is null || !image.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase))
                        continue;
                    var local = @"\\?\GLOBALROOT" + image;
                    if (!known.TryGetValue(image, out var match))
                        known[image] = match = NativeFiles.IdentityOf(local) == target && SameContent(local, sha256);
                    if (!match || RunsAsService(handle))
                        continue;
                    process.Kill(entireProcessTree: true);
                    process.WaitForExit(3000);
                    stopped++;
                }
                catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException
                    or AggregateException or IOException or UnauthorizedAccessException)
                {
                    // Already gone, or protected by Windows. The caller sees the file is still in use and tries again.
                }
                finally
                {
                    CloseHandle(handle);
                }
            }
        }
        return stopped;
    }

    /// <summary>
    /// The identity of a file is a volume serial and a file index, which some file systems and cloned disks
    /// can repeat. The content settles it.
    /// </summary>
    private static bool SameContent(string path, string sha256)
    {
        using var file = NativeFiles.Open(path, capture: false);
        return NativeFiles.Sha256(file) == sha256;
    }

    /// <summary>
    /// True for LocalSystem, LocalService and NetworkService, and when the account cannot be read. A service
    /// that runs from a folder users can write is an administrator's mistake to fix, not something for a
    /// renamed file to bring down.
    /// </summary>
    private static bool RunsAsService(IntPtr process)
    {
        if (!OpenProcessToken(process, TokenQuery, out var token))
            return true;
        try
        {
            using var identity = new WindowsIdentity(token);
            return identity.User?.Value is null or "S-1-5-18" or "S-1-5-19" or "S-1-5-20";
        }
        catch (Exception ex) when (ex is ArgumentException or System.Security.SecurityException or UnauthorizedAccessException)
        {
            return true;
        }
        finally
        {
            CloseHandle(token);
        }
    }

    /// <summary>The program file of a process in the kernel's form, such as \Device\HarddiskVolume3\Users\…</summary>
    private static string? ImagePath(IntPtr process)
    {
        const uint NativeName = 1;
        var buffer = new StringBuilder(1024);
        int size = buffer.Capacity;
        return QueryFullProcessImageName(process, NativeName, buffer, ref size) ? buffer.ToString(0, size) : null;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);
}
