using SuperScanner.Core.Consent;

namespace SuperScanner.Core.Scanning;

public sealed class ScanOptions
{
    /// <summary>Root directory to scan recursively.</summary>
    public required string RootPath { get; init; }

    /// <summary>Consent level this scan needs. Enforced before any file is touched.</summary>
    public ConsentLevel RequiredConsent { get; init; } = ConsentLevel.UserFiles;

    /// <summary>Files larger than this skip deep analysis (still listed). Avoids reading huge media/VM files.</summary>
    public long MaxFileSize { get; init; } = 2L * 1024 * 1024 * 1024; // 2 GiB

    /// <summary>Follow symbolic links / reparse points. Off by default to avoid loops and surprises.</summary>
    public bool FollowSymlinks { get; init; }

    /// <summary>How many files to analyze concurrently. Defaults to the CPU count.</summary>
    public int MaxConcurrency { get; init; } = Environment.ProcessorCount;

    /// <summary>Directory names to prune entirely (case-insensitive). Huge, low-value, or noisy trees.</summary>
    public IReadOnlySet<string> ExcludedDirNames { get; init; } = DefaultExcludedDirs;

    // Only prune developer-noise trees by default. We deliberately do NOT prune
    // $Recycle.Bin or System Volume Information — malware can hide there, so they
    // must be scanned (subject to permissions).
    public static readonly IReadOnlySet<string> DefaultExcludedDirs =
        new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "node_modules",
            ".git",
        };
}
