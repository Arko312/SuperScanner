using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.Versioning;

namespace SuperScanner.Core.Analysis;

/// <summary>
/// macOS code-signature trust. SIP-protected Apple paths (/System, /usr/bin, …) are
/// integrity-guaranteed by the OS, so they're treated as Trusted without a
/// subprocess. Everything else is verified once (cached) via <c>codesign --verify</c>.
///
/// NOTE: <c>codesign --verify</c> proves the signature is internally valid and the
/// binary is untampered, but an ad-hoc signature also passes — it is NOT proof of a
/// trusted Developer-ID/Apple authority (that needs <c>spctl --assess</c>). Treat
/// Trusted here as "validly signed &amp; untampered". Real Gatekeeper assessment is a
/// future refinement.
/// </summary>
[SupportedOSPlatform("macos")]
public sealed class MacSignatureVerifier : ISignatureVerifier
{
    private readonly ConcurrentDictionary<string, (SignatureStatus Status, string? Signer)> _cache = new();

    public (SignatureStatus Status, string? Signer) Verify(string path)
    {
        if (IsSystemPath(path))
            return (SignatureStatus.Trusted, "Apple (system / SIP-protected)");

        return _cache.GetOrAdd(path, VerifyWithCodesign);
    }

    private static bool IsSystemPath(string p) =>
        p.StartsWith("/System/", StringComparison.Ordinal)
        || p.StartsWith("/usr/bin/", StringComparison.Ordinal)
        || p.StartsWith("/usr/sbin/", StringComparison.Ordinal)
        || p.StartsWith("/usr/lib/", StringComparison.Ordinal)
        || p.StartsWith("/bin/", StringComparison.Ordinal)
        || p.StartsWith("/sbin/", StringComparison.Ordinal);

    private static (SignatureStatus, string?) VerifyWithCodesign(string path)
    {
        try
        {
            var (exit, _, stderr) = Run("codesign", ["--verify", "--strict", path]);
            if (exit == 0)
                return (SignatureStatus.Trusted, ReadAuthority(path));

            if (stderr.Contains("not signed", StringComparison.OrdinalIgnoreCase)
                || stderr.Contains("no signature", StringComparison.OrdinalIgnoreCase))
                return (SignatureStatus.Unsigned, null);

            return (SignatureStatus.SignedUntrusted, null);
        }
        catch
        {
            return (SignatureStatus.Unknown, null);
        }
    }

    private static string? ReadAuthority(string path)
    {
        try
        {
            // `codesign -dvv` prints "Authority=..." lines to stderr.
            var (_, _, stderr) = Run("codesign", ["-dvv", path]);
            foreach (var line in stderr.Split('\n'))
            {
                var t = line.Trim();
                if (t.StartsWith("Authority=", StringComparison.Ordinal))
                    return t["Authority=".Length..];
            }
        }
        catch { /* best effort */ }
        return null;
    }

    private static (int Exit, string StdOut, string StdErr) Run(string file, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = file,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = Process.Start(psi)!;
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        if (!p.WaitForExit(10_000)) { try { p.Kill(true); } catch { } }
        return (p.HasExited ? p.ExitCode : -1, stdout, stderr);
    }
}
