using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.Processes;

/// <summary>What we learned about one running process.</summary>
public sealed record ProcessFinding
{
    public required int Pid { get; init; }
    public required string Name { get; init; }

    /// <summary>On-disk image backing the process, if readable.</summary>
    public string? ImagePath { get; init; }

    public SignatureStatus ImageSignature { get; init; } = SignatureStatus.Unknown;
    public string? Signer { get; init; }

    /// <summary>Indicators from classifying the image file (entropy, location, strings…).</summary>
    public IReadOnlyList<string> ImageReasons { get; init; } = [];

    /// <summary>Loaded modules that are unsigned/untrusted (possible injection).</summary>
    public IReadOnlyList<string> SuspiciousModules { get; init; } = [];

    /// <summary>Indicator strings found in the process's live memory (RAM).</summary>
    public IReadOnlyList<string> MemoryMatches { get; init; } = [];

    /// <summary>Overall severity, combining image, modules, and memory signals.</summary>
    public Severity Severity { get; init; } = Severity.Clean;

    /// <summary>Set when the process couldn't be inspected (e.g. access denied without admin).</summary>
    public string? Error { get; init; }
}
