using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Barra.Core;

/// <summary>
/// Handle-based file access for a privileged process that works inside folders a standard user controls.
/// A file is opened without following a link, its real location is read back from the handle, and it is
/// removed through that same handle, so swapping a folder for a junction cannot redirect the operation.
/// </summary>
[SupportedOSPlatform("windows")]
public static class NativeFiles
{
    private const uint GenericRead = 0x80000000, Delete = 0x00010000;
    private const uint OpenReparsePoint = 0x00200000, BackupSemantics = 0x02000000, SequentialScan = 0x08000000;
    private const FileAttributes Unreadable = FileAttributes.Directory | FileAttributes.ReparsePoint | FileAttributes.Offline
        | (FileAttributes)0x00040000 | (FileAttributes)0x00400000; // recall on open, recall on data access

    /// <summary>Opens one regular file. A capture handle can delete the file and excludes writers.</summary>
    public static SafeFileHandle Open(string path, bool capture)
    {
        var handle = CreateFile(Extended(path), capture ? GenericRead | Delete : GenericRead,
            capture ? FileShare.Read | FileShare.Delete : FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, FileMode.Open, OpenReparsePoint | SequentialScan, IntPtr.Zero);
        if (handle.IsInvalid)
            throw Failure(path);
        if ((File.GetAttributes(handle) & Unreadable) != 0)
        {
            handle.Dispose();
            throw new IOException("Not a regular local file.");
        }
        return handle;
    }

    public static string FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[1024];
        var length = GetFinalPathNameByHandle(handle, buffer, (uint)buffer.Length, 0);
        if (length == 0 || length >= buffer.Length)
            throw new IOException("The file location could not be resolved.");
        var path = new string(buffer, 0, (int)length);
        return path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + path[8..]
            : path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    /// <summary>
    /// The directory's real location, or null when it is missing or when it or any parent is a link. Later
    /// checks compare a file's real location against this value, so a link added afterwards leads nowhere.
    /// </summary>
    public static string? ResolveDirectory(string directory)
    {
        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory));
            for (var part = full; part is not null; part = Path.GetDirectoryName(part))
                if ((File.GetAttributes(part) & FileAttributes.ReparsePoint) != 0)
                    return null;
            using var handle = CreateFile(Extended(full), 0x80 /* read attributes */, FileShare.ReadWrite | FileShare.Delete,
                IntPtr.Zero, FileMode.Open, BackupSemantics | OpenReparsePoint, IntPtr.Zero);
            return !handle.IsInvalid && (File.GetAttributes(handle) & (FileAttributes.Directory | FileAttributes.ReparsePoint))
                == FileAttributes.Directory ? FinalPath(handle) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    public static bool IsUnder(string path, string root) =>
        path.StartsWith(Path.TrimEndingDirectorySeparator(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);

    public static int Read(SafeFileHandle handle, Span<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            var read = RandomAccess.Read(handle, buffer[total..], total);
            if (read == 0)
                break;
            total += read;
        }
        return total;
    }

    /// <summary>Hashes the whole file, optionally copying it at the same time.</summary>
    public static string Sha256(SafeFileHandle handle, Stream? copyTo = null, CancellationToken token = default)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[128 * 1024];
        long offset = 0;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var read = RandomAccess.Read(handle, buffer, offset);
            if (read == 0)
                break;
            hash.AppendData(buffer, 0, read);
            copyTo?.Write(buffer, 0, read);
            offset += read;
        }
        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>Removes the file this handle refers to, whatever its path has become since it was opened.</summary>
    public static void DeleteByHandle(SafeFileHandle handle)
    {
        uint flags = 0x1 | 0x2 | 0x10; // delete, POSIX semantics, ignore the read-only attribute
        if (SetFileInformationByHandle(handle, 21, ref flags, sizeof(uint)))
            return;
        byte delete = 1;
        if (!SetFileInformationByHandle(handle, 4, ref delete, sizeof(byte)))
            throw new IOException("The file could not be removed.", new Win32Exception(Marshal.GetLastPInvokeError()));
    }

    /// <summary>Creates a new file and proves it landed at the requested path, not behind a link.</summary>
    public static FileStream CreateVerified(string path)
    {
        var full = Path.GetFullPath(path);
        var parent = Path.GetDirectoryName(full) is { } lexical ? ResolveDirectory(lexical) : null;
        if (parent is null)
            throw new IOException("The destination folder is missing or is a link.");
        var expected = Path.Combine(parent, Path.GetFileName(full));
        var stream = new FileStream(full, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            if (!string.Equals(FinalPath(stream.SafeFileHandle), expected, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The destination was redirected.");
            return stream;
        }
        catch
        {
            stream.Dispose();
            File.Delete(full);
            throw;
        }
    }

    /// <summary>Mark of the Web zone: 3 is the internet, 4 is restricted sites. Null when the file has none.</summary>
    public static int? ReadZone(string path)
    {
        try
        {
            using var stream = new FileStream(path + ":Zone.Identifier", FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[Math.Min(stream.Length, 4096)];
            stream.ReadExactly(buffer);
            foreach (var line in Encoding.UTF8.GetString(buffer).Split('\n'))
                if (line.Trim().StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(line.Trim().AsSpan(7), out var zone) && zone is >= 0 and <= 4)
                    return zone;
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    public static void WriteZone(string path, int zone) =>
        File.WriteAllText(path + ":Zone.Identifier", $"[ZoneTransfer]\r\nZoneId={zone}\r\n", Encoding.ASCII);

    private static string Extended(string path) =>
        path.Length >= 2 && path[1] == ':' && !path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\" + path : path;

    private static IOException Failure(string path)
    {
        var error = Marshal.GetLastPInvokeError();
        return error is 2 or 3
            ? new FileNotFoundException("The file is no longer there.", path)
            : new IOException(new Win32Exception(error).Message, unchecked((int)0x80070000) | error);
    }

    /// <summary>True when another process still has the file open in a way that prevents this access.</summary>
    public static bool IsBusy(Exception ex) => ex is IOException && (ex.HResult & 0xFFFF) is 32 or 33;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, [Out] char[] path, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref uint info, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref byte info, int size);
}
