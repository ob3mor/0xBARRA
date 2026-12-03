using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Barra.Core;

/// <summary>
/// The file was opened and read, and Windows refuses to delete it for now: typically a program started from
/// it is still running. Nothing was taken. The caller should try again later rather than give up.
/// </summary>
public sealed class FileInUseException(string message, Exception inner) : IOException(message, inner);

/// <summary>
/// Handle-based file access for a privileged process that works inside folders a standard user controls.
/// A file is opened without following a link, its real location is read back from the handle, and it is
/// removed through that same handle, so swapping a folder for a junction cannot redirect the operation.
/// </summary>
[SupportedOSPlatform("windows")]
public static class NativeFiles
{
    private const uint GenericRead = 0x80000000, GenericWrite = 0x40000000, Delete = 0x00010000;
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
        try
        {
            if ((File.GetAttributes(handle) & Unreadable) != 0)
                throw new IOException("Not a regular local file.");
            return handle;
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Volume serial and file index of a directory. A folder that was deleted and recreated, or renamed away
    /// and replaced, has the same path and a different identity.
    /// </summary>
    public static (uint Volume, ulong Index)? DirectoryId(string directory)
    {
        using var handle = CreateFile(Extended(Path.GetFullPath(directory)), 0x80, FileShare.ReadWrite | FileShare.Delete,
            IntPtr.Zero, FileMode.Open, BackupSemantics | OpenReparsePoint, IntPtr.Zero);
        return !handle.IsInvalid && GetFileInformationByHandle(handle, out var info)
            ? (info.VolumeSerialNumber, ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow) : null;
    }

    /// <summary>Volume serial and file index of an open file: what makes it this file, whatever its path says.</summary>
    public static (uint Volume, ulong Index)? Identity(SafeFileHandle handle) =>
        !handle.IsInvalid && GetFileInformationByHandle(handle, out var info)
            ? (info.VolumeSerialNumber, ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow) : null;

    /// <summary>The identity of the file a path names now, or null when it cannot be opened. Opens for attributes only.</summary>
    public static (uint Volume, ulong Index)? IdentityOf(string path)
    {
        using var handle = CreateFile(Extended(path), 0x80, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, 0, IntPtr.Zero);
        return Identity(handle);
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
        if (SetFileInformationByHandle(handle, 4, ref delete, sizeof(byte)))
            return;
        var error = Marshal.GetLastPInvokeError();
        // 5 is what Windows answers while a program started from this file is running, 1224 while it is
        // mapped into memory, 32 while another handle forbids deletion. All three pass when it is released.
        if (error is 5 or 32 or 1224)
            throw new FileInUseException("The file is in use and cannot be removed yet.", new Win32Exception(error));
        throw new IOException("The file could not be removed.", new Win32Exception(error));
    }

    /// <summary>
    /// Gives the open file a new name in the folder it is in. Only the name is passed, never a path, so
    /// Windows resolves nothing: the file cannot leave its folder, whatever a parent folder was swapped for
    /// since the handle was opened. An existing file of that name is never replaced. The handle must carry
    /// delete access, which <see cref="Open"/> gives a capture handle.
    /// </summary>
    public static void RenameInPlace(SafeFileHandle handle, string newName)
    {
        if (newName.Length is 0 or > 255 || newName.AsSpan().IndexOfAny('\\', '/', ':') >= 0
            || newName.AsSpan().IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
            throw new ArgumentException("Expected a plain file name.", nameof(newName));

        // FILE_RENAME_INFORMATION: ReplaceIfExists, RootDirectory, FileNameLength in bytes, then the name.
        // A null root directory with a bare name is a rename within the file's own directory.
        var name = Encoding.Unicode.GetBytes(newName);
        int nameOffset = 2 * IntPtr.Size + sizeof(uint);
        var buffer = Marshal.AllocHGlobal(nameOffset + name.Length);
        try
        {
            Marshal.WriteIntPtr(buffer, 0, IntPtr.Zero);
            Marshal.WriteIntPtr(buffer, IntPtr.Size, IntPtr.Zero);
            Marshal.WriteInt32(buffer, 2 * IntPtr.Size, name.Length);
            Marshal.Copy(name, 0, buffer + nameOffset, name.Length);
            var status = NtSetInformationFile(handle, out _, buffer, (uint)(nameOffset + name.Length), 10);
            if (status != 0)
                throw new IOException("The file could not be renamed.", new Win32Exception((int)RtlNtStatusToDosError(status)));
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    /// <summary>Creates a new file and proves it landed at the requested path, not behind a link.</summary>
    public static FileStream CreateVerified(string path)
    {
        var full = Path.GetFullPath(path);
        var parent = Path.GetDirectoryName(full) is { } lexical ? ResolveDirectory(lexical) : null;
        if (parent is null)
            throw new IOException("The destination folder is missing or is a link.");
        var expected = Path.Combine(parent, Path.GetFileName(full));
        // CREATE_NEW never overwrites, and the reparse flag stops a dangling link from being followed. The handle
        // carries delete access so that a failed restore is undone through the handle, never by path.
        var handle = CreateFile(Extended(full), GenericWrite | Delete, FileShare.None, IntPtr.Zero, FileMode.CreateNew,
            OpenReparsePoint, IntPtr.Zero);
        if (handle.IsInvalid)
            throw Failure(full);
        try
        {
            if (!string.Equals(FinalPath(handle), expected, StringComparison.OrdinalIgnoreCase))
                throw new IOException("The destination was redirected.");
            return new FileStream(handle, FileAccess.Write);
        }
        catch
        {
            Discard(handle);
            throw;
        }
    }

    /// <summary>Removes a file this process just created and closes its handle.</summary>
    public static void Discard(SafeFileHandle handle)
    {
        try { DeleteByHandle(handle); }
        catch (IOException) { }
        handle.Dispose();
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

    /// <summary>
    /// Writes the Mark of the Web. The stream's real location is read back from its handle and checked
    /// before anything is written or cut short, so a swapped parent folder cannot redirect the content and
    /// cannot get a mark that is already there emptied.
    /// </summary>
    public static void WriteZone(string path, int zone)
    {
        var full = Path.GetFullPath(path);
        // OpenOrCreate, not Create: Create would empty an existing stream before its location is known.
        using var stream = new FileStream(full + ":Zone.Identifier", FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
        var parent = ResolveDirectory(Path.GetDirectoryName(full)!);
        var actual = FinalPath(stream.SafeFileHandle);
        if (parent is null || !actual.StartsWith(Path.Combine(parent, Path.GetFileName(full)), StringComparison.OrdinalIgnoreCase))
            throw new IOException("The zone stream was redirected.");
        stream.SetLength(0);
        stream.Write(Encoding.ASCII.GetBytes($"[ZoneTransfer]\r\nZoneId={zone}\r\n"));
    }

    private static string Extended(string path) =>
        path.Length >= 2 && path[1] == ':' && !path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\" + path : path;

    private static IOException Failure(string path)
    {
        var error = Marshal.GetLastPInvokeError();
        return error is 2 or 3
            ? new FileNotFoundException("The file is no longer there.", path)
            : new IOException(new Win32Exception(error).Message, unchecked((int)0x80070000) | error);
    }

    /// <summary>
    /// True while a program started from this file is running, or the file is otherwise mapped as an image:
    /// Windows then refuses any handle that could write to it. Asking costs one failed open, where finding
    /// out by trying to quarantine costs a full copy. Nothing is written, and the handle is closed at once.
    /// </summary>
    public static bool IsMapped(string path)
    {
        var handle = CreateFile(Extended(path), GenericWrite, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero,
            FileMode.Open, OpenReparsePoint, IntPtr.Zero);
        var error = Marshal.GetLastPInvokeError(); // read before anything else can change it
        var refused = handle.IsInvalid;
        handle.Dispose();
        return refused && error is 32 or 1224;
    }

    /// <summary>True when another process still has the file open in a way that prevents this access.</summary>
    public static bool IsBusy(Exception ex) => ex is IOException && (ex.HResult & 0xFFFF) is 32 or 33;

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, FileShare share, IntPtr security,
        FileMode mode, uint flags, IntPtr template);

    // BY_HANDLE_FILE_INFORMATION: FILETIME is two DWORDs, so the native layout has no padding after Attributes.
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct FileInformation
    {
        public uint Attributes;
        public long CreationTime, LastAccessTime, LastWriteTime;
        public uint VolumeSerialNumber, FileSizeHigh, FileSizeLow, NumberOfLinks, FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, out FileInformation information);

    [DllImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, [Out] char[] path, uint size, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref uint info, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetFileInformationByHandle(SafeFileHandle file, int informationClass, ref byte info, int size);

    // IO_STATUS_BLOCK is two pointer-sized fields.
    [StructLayout(LayoutKind.Sequential)]
    private struct IoStatus
    {
        public IntPtr Status, Information;
    }

    // kernel32's SetFileInformationByHandle turns a rename target into a full path against the current
    // directory. The native call takes the bare name as it is.
    [DllImport("ntdll.dll")]
    private static extern int NtSetInformationFile(SafeFileHandle file, out IoStatus status, IntPtr information, uint length, int informationClass);

    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);
}
