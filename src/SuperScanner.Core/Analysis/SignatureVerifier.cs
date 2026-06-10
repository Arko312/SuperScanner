namespace SuperScanner.Core.Analysis;

/// <summary>Result of checking a file's code signature.</summary>
public enum SignatureStatus
{
    /// <summary>Not checked, or no verifier for this OS/format.</summary>
    Unknown,

    /// <summary>No embedded signature.</summary>
    Unsigned,

    /// <summary>Has a signature, but it doesn't validate (untrusted root, tampered, expired, revoked).</summary>
    SignedUntrusted,

    /// <summary>Validly signed and chains to a trusted root — a legitimate, untampered binary.</summary>
    Trusted,
}

/// <summary>Verifies a file's code signature. Read-only; OS-specific implementations.</summary>
public interface ISignatureVerifier
{
    (SignatureStatus Status, string? Signer) Verify(string path);
}

/// <summary>Used where signature verification isn't available (non-Windows, for now).</summary>
public sealed class NullSignatureVerifier : ISignatureVerifier
{
    public (SignatureStatus, string?) Verify(string path) => (SignatureStatus.Unknown, null);
}

/// <summary>Picks the signature verifier for the current OS.</summary>
public static class SignatureVerifierFactory
{
    public static ISignatureVerifier Create()
    {
        if (OperatingSystem.IsWindows()) return new WindowsAuthenticodeVerifier();
        if (OperatingSystem.IsLinux()) return new LinuxPackageVerifier();
        if (OperatingSystem.IsMacOS()) return new MacSignatureVerifier();
        return new NullSignatureVerifier();
    }
}
