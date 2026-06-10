using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace SuperScanner.Core.Analysis;

/// <summary>
/// Verifies Windows code signatures via WinVerifyTrust — the same API the OS uses.
/// Checks the embedded Authenticode signature first; if there is none, falls back
/// to catalog signatures (how most Windows system binaries are actually signed).
/// Revocation/network retrieval is disabled for speed at scale.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsAuthenticodeVerifier : ISignatureVerifier
{
    public (SignatureStatus Status, string? Signer) Verify(string path)
    {
        var status = VerifyEmbedded(path);
        if (status == SignatureStatus.Unsigned)
            status = VerifyCatalog(path); // most OS files are catalog-signed, not embedded

        string? signer = status is SignatureStatus.Trusted or SignatureStatus.SignedUntrusted
            ? TryGetSigner(path)
            : null;
        return (status, signer);
    }

    // ── embedded Authenticode ───────────────────────────────────────────────────
    private static SignatureStatus VerifyEmbedded(string path)
    {
        IntPtr filePathPtr = Marshal.StringToCoTaskMemUni(path);
        IntPtr fileInfoPtr = IntPtr.Zero;
        try
        {
            var fileInfo = new WinTrustFileInfo
            {
                StructSize = (uint)Marshal.SizeOf<WinTrustFileInfo>(),
                FilePath = filePathPtr,
            };
            fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustFileInfo>());
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

            return HrToStatus(RunWinVerifyTrust(WTD_CHOICE_FILE, fileInfoPtr));
        }
        catch { return SignatureStatus.Unknown; }
        finally
        {
            if (fileInfoPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(fileInfoPtr);
            Marshal.FreeCoTaskMem(filePathPtr);
        }
    }

    // ── catalog signature ─────────────────────────────────────────────────────-─
    private static SignatureStatus VerifyCatalog(string path)
    {
        IntPtr hCatAdmin = IntPtr.Zero;
        IntPtr hCatInfo = IntPtr.Zero;
        SafeFileHandle? handle = null;
        IntPtr hashPtr = IntPtr.Zero;
        IntPtr catFilePtr = IntPtr.Zero, memberTagPtr = IntPtr.Zero, memberFilePtr = IntPtr.Zero, catInfoStructPtr = IntPtr.Zero;

        try
        {
            if (!CryptCATAdminAcquireContext(out hCatAdmin, IntPtr.Zero, 0))
                return SignatureStatus.Unsigned;

            handle = File.OpenHandle(path);
            IntPtr h = handle.DangerousGetHandle();

            uint hashSize = 0;
            CryptCATAdminCalcHashFromFileHandle(h, ref hashSize, null, 0); // first call: get size
            if (hashSize == 0) return SignatureStatus.Unsigned;

            var hash = new byte[hashSize];
            if (!CryptCATAdminCalcHashFromFileHandle(h, ref hashSize, hash, 0))
                return SignatureStatus.Unsigned;

            IntPtr prev = IntPtr.Zero;
            hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash, hashSize, 0, ref prev);
            if (hCatInfo == IntPtr.Zero)
                return SignatureStatus.Unsigned; // not a member of any catalog

            var catInfo = new CatalogInfo { cbStruct = (uint)Marshal.SizeOf<CatalogInfo>() };
            if (!CryptCATCatalogInfoFromContext(hCatInfo, ref catInfo, 0))
                return SignatureStatus.Unsigned;

            string memberTag = Convert.ToHexString(hash);
            hashPtr = Marshal.AllocCoTaskMem(hash.Length);
            Marshal.Copy(hash, 0, hashPtr, hash.Length);
            catFilePtr = Marshal.StringToCoTaskMemUni(catInfo.wszCatalogFile);
            memberTagPtr = Marshal.StringToCoTaskMemUni(memberTag);
            memberFilePtr = Marshal.StringToCoTaskMemUni(path);

            var ci = new WinTrustCatalogInfo
            {
                cbStruct = (uint)Marshal.SizeOf<WinTrustCatalogInfo>(),
                CatalogFilePath = catFilePtr,
                MemberTag = memberTagPtr,
                MemberFilePath = memberFilePtr,
                MemberFileHandle = h,
                CalculatedFileHash = hashPtr,
                CalculatedFileHashSize = hashSize,
            };
            catInfoStructPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustCatalogInfo>());
            Marshal.StructureToPtr(ci, catInfoStructPtr, false);

            return HrToStatus(RunWinVerifyTrust(WTD_CHOICE_CATALOG, catInfoStructPtr));
        }
        catch { return SignatureStatus.Unknown; }
        finally
        {
            if (catInfoStructPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catInfoStructPtr);
            if (memberFilePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(memberFilePtr);
            if (memberTagPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(memberTagPtr);
            if (catFilePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(catFilePtr);
            if (hashPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(hashPtr);
            if (hCatAdmin != IntPtr.Zero && hCatInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
            if (hCatAdmin != IntPtr.Zero) CryptCATAdminReleaseContext(hCatAdmin, 0);
            handle?.Dispose();
        }
    }

    private static SignatureStatus HrToStatus(int hr) => hr switch
    {
        0 => SignatureStatus.Trusted,
        TRUST_E_NOSIGNATURE => SignatureStatus.Unsigned,
        _ => SignatureStatus.SignedUntrusted,
    };

    private static int RunWinVerifyTrust(uint unionChoice, IntPtr unionInfoPtr)
    {
        var action = ActionGenericVerifyV2;
        var data = new WinTrustData
        {
            StructSize = (uint)Marshal.SizeOf<WinTrustData>(),
            UIChoice = WTD_UI_NONE,
            RevocationChecks = WTD_REVOKE_NONE,
            UnionChoice = unionChoice,
            UnionInfoPtr = unionInfoPtr,
            StateAction = WTD_STATEACTION_VERIFY,
            ProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
        };
        IntPtr dataPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf<WinTrustData>());
        try
        {
            Marshal.StructureToPtr(data, dataPtr, false);
            int hr = WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);

            var close = Marshal.PtrToStructure<WinTrustData>(dataPtr);
            close.StateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(close, dataPtr, false);
            WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);
            return hr;
        }
        finally { Marshal.FreeCoTaskMem(dataPtr); }
    }

    private static string? TryGetSigner(string path)
    {
        try
        {
            // CreateFromSignedFile is the only API to pull the Authenticode signer
            // cert; its obsoletion concerns cert construction, which is fine here.
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var name = cert.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
            return string.IsNullOrWhiteSpace(name) ? null : name;
        }
        catch { return null; }
    }

    // ── interop ─────────────────────────────────────────────────────────────────
    private static Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext(out IntPtr hCatAdmin, IntPtr pgSubsystem, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CatalogInfo psCatInfo, uint dwFlags);

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustFileInfo
    {
        public uint StructSize;
        public IntPtr FilePath;
        public IntPtr FileHandle;
        public IntPtr KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustData
    {
        public uint StructSize;
        public IntPtr PolicyCallbackData;
        public IntPtr SIPClientData;
        public uint UIChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public IntPtr UnionInfoPtr; // WINTRUST_FILE_INFO* or WINTRUST_CATALOG_INFO*
        public uint StateAction;
        public IntPtr StateData;
        public IntPtr URLReference;
        public uint ProvFlags;
        public uint UIContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WinTrustCatalogInfo
    {
        public uint cbStruct;
        public uint CatalogVersion;
        public IntPtr CatalogFilePath;
        public IntPtr MemberTag;
        public IntPtr MemberFilePath;
        public IntPtr MemberFileHandle;
        public IntPtr CalculatedFileHash;
        public uint CalculatedFileHashSize;
        public IntPtr CatalogContext;
        public IntPtr CatAdminHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }
}
