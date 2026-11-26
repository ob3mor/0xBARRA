using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Win32.SafeHandles;

namespace Barra.Core;

/// <summary>
/// Embedded-signature check through WinVerifyTrust. It makes no network request: revocation is not checked
/// and certificate retrieval is limited to the local cache. Catalog-signed files report as unsigned.
/// </summary>
[SupportedOSPlatform("windows")]
public static class Authenticode
{
    public static SignatureState Verify(string path, SafeFileHandle handle)
    {
        var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
        var filePointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfo>());
        bool held = false, marshalled = false;
        try
        {
            handle.DangerousAddRef(ref held);
            var file = new FileInfo { Size = (uint)Marshal.SizeOf<FileInfo>(), Path = path, File = handle.DangerousGetHandle() };
            Marshal.StructureToPtr(file, filePointer, false);
            marshalled = true;
            var data = new TrustData
            {
                Size = (uint)Marshal.SizeOf<TrustData>(),
                UiChoice = 2,            // no UI
                RevocationChecks = 0,    // none
                UnionChoice = 1,         // file
                File = filePointer,
                StateAction = 1,         // verify
                ProviderFlags = 0x1000 | 0x10 // cache-only retrieval, no revocation check
            };
            var result = unchecked((uint)WinVerifyTrust(new IntPtr(-1), ref action, ref data));
            data.StateAction = 2;        // close
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            return result switch
            {
                0 => SignatureState.Trusted,
                0x800B0100 or 0x800B0003 or 0x800B0001 => SignatureState.Unsigned, // no signature or no handler for the type
                0x80096010 or 0x800B0111 => SignatureState.Invalid,               // digest mismatch or explicit distrust
                _ => SignatureState.Untrusted
            };
        }
        finally
        {
            if (marshalled)
                Marshal.DestroyStructure<FileInfo>(filePointer);
            Marshal.FreeHGlobal(filePointer);
            if (held)
                handle.DangerousRelease();
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfo
    {
        public uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] public string Path;
        public IntPtr File;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public uint Size;
        public IntPtr PolicyCallbackData;
        public IntPtr SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr File;
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr UrlReference;
        public uint ProviderFlags;
        public uint UiContext;
        public IntPtr SignatureSettings;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr window, ref Guid action, ref TrustData data);
}
