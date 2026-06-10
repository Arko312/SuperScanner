using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.Persistence;

/// <summary>One autostart / persistence entry and our assessment of its target.</summary>
public sealed record PersistenceEntry
{
    /// <summary>Where it lives, e.g. "HKCU Run", "Startup folder", "Scheduled task".</summary>
    public required string Source { get; init; }
    public required string Name { get; init; }
    public required string Command { get; init; }

    public string? TargetPath { get; init; }
    public SignatureStatus Signature { get; init; } = SignatureStatus.Unknown;
    public Severity Severity { get; init; } = Severity.Clean;
    public IReadOnlyList<string> Reasons { get; init; } = [];
}

/// <summary>
/// Audits the places malware installs itself to survive reboot: registry Run keys,
/// Winlogon, startup folders, and scheduled tasks. Read-only — it only reads these
/// locations and classifies the targets they launch; it never modifies them.
/// </summary>
public interface IPersistenceScanner
{
    bool IsSupported { get; }
    Task<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken ct = default);
}

public sealed class NullPersistenceScanner : IPersistenceScanner
{
    public bool IsSupported => false;
    public Task<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<PersistenceEntry>>([]);
}

public static class PersistenceScannerFactory
{
    public static IPersistenceScanner Create()
    {
        if (OperatingSystem.IsWindows())
            return new WindowsPersistenceScanner(new FileAnalyzer(), new HeuristicClassifier());
        if (OperatingSystem.IsLinux())
            return new LinuxPersistenceScanner(new FileAnalyzer(), new HeuristicClassifier());
        if (OperatingSystem.IsMacOS())
            return new MacPersistenceScanner(new FileAnalyzer(), new HeuristicClassifier());
        return new NullPersistenceScanner();
    }
}
