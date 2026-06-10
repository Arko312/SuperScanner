using System.Runtime.Versioning;

namespace SuperScanner.Core.Analysis;

/// <summary>
/// Linux "signature" trust via package-manager ownership. ELF binaries are rarely
/// individually signed, so the meaningful trust signal is: did this file come from
/// the distro's package manager? We treat package-owned files as Trusted and files
/// in package-managed locations that AREN'T owned as Unsigned.
///
/// Loads the set of dpkg-owned paths once from /var/lib/dpkg/info/*.list and does
/// O(1) lookups (fast enough for a full scan). On non-dpkg systems it returns
/// Unknown rather than guessing.
///
/// NOTE: ownership proves provenance, not integrity — a modified package file is
/// still "owned". Full integrity checking (dpkg -V / rpm -V) is a future addition.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxPackageVerifier : ISignatureVerifier
{
    private readonly Lazy<HashSet<string>?> _ownedFiles = new(LoadDpkgOwnedFiles);

    public (SignatureStatus Status, string? Signer) Verify(string path)
    {
        var owned = _ownedFiles.Value;
        if (owned is null)
            return (SignatureStatus.Unknown, null); // no package DB we understand — don't guess

        return owned.Contains(path)
            ? (SignatureStatus.Trusted, "system package (dpkg)")
            : (SignatureStatus.Unsigned, null);
    }

    private static HashSet<string>? LoadDpkgOwnedFiles()
    {
        const string infoDir = "/var/lib/dpkg/info";
        if (!Directory.Exists(infoDir)) return null;

        var owned = new HashSet<string>(StringComparer.Ordinal);
        try
        {
            foreach (var listFile in Directory.EnumerateFiles(infoDir, "*.list"))
            {
                try
                {
                    foreach (var line in File.ReadLines(listFile))
                        if (line.Length > 1) owned.Add(line);
                }
                catch { /* skip unreadable list */ }
            }
        }
        catch
        {
            return null;
        }
        return owned.Count > 0 ? owned : null;
    }
}
