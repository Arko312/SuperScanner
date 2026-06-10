namespace SuperScanner.Core.Analysis;

/// <summary>The executable container format detected from a file's magic bytes.</summary>
public enum ExecutableFormat
{
    None,
    PE,     // Windows .exe/.dll  (MZ)
    ELF,    // Linux binaries     (0x7F E L F)
    MachO,  // macOS binaries     (feedface / feedfacf / cafebabe)
    Script, // shebang script     (#!)
}

/// <summary>
/// The raw, objective facts gathered about a single file. Classification is a
/// separate step — this record makes no judgement, it only measures.
/// </summary>
public sealed record FileAnalysis
{
    public required string Path { get; init; }
    public long Size { get; init; }

    /// <summary>SHA-256 of the analyzed bytes. When <see cref="HashIsPartial"/> is true, this covers only the sampled prefix, not the whole file.</summary>
    public string Sha256 { get; init; } = "";

    /// <summary>True when the file was larger than the sampled prefix, so <see cref="Sha256"/> is of the prefix only (fast path, not a whole-file digest).</summary>
    public bool HashIsPartial { get; init; }

    /// <summary>Shannon entropy of the sampled bytes, 0.0–8.0. High (>7.2) hints at packing/encryption.</summary>
    public double Entropy { get; init; }

    public ExecutableFormat Format { get; init; }
    public bool IsExecutable => Format is ExecutableFormat.PE or ExecutableFormat.ELF or ExecutableFormat.MachO;

    /// <summary>Code-signature trust status (currently checked for PE files on Windows).</summary>
    public SignatureStatus Signature { get; init; } = SignatureStatus.Unknown;

    /// <summary>Signing publisher name, when available.</summary>
    public string? Signer { get; init; }

    /// <summary>Printable ASCII strings extracted from the sampled bytes (bounded).</summary>
    public IReadOnlyList<string> Strings { get; init; } = [];

    /// <summary>NTFS alternate data streams attached to this file (hidden data), excluding benign Zone.Identifier.</summary>
    public IReadOnlyList<AdsInfo> AlternateStreams { get; init; } = [];

    /// <summary>Set when the file could not be analyzed (e.g. access denied, locked).</summary>
    public string? Error { get; init; }
}
