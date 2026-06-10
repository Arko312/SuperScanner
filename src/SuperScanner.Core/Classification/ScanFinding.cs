using SuperScanner.Core.Analysis;

namespace SuperScanner.Core.Classification;

/// <summary>
/// The result of classifying one file: a severity tier, the numeric score that
/// produced it, and the human-readable reasons behind that score. Reasons are
/// always populated so the user can see <i>why</i> something was flagged.
/// </summary>
public sealed record ScanFinding
{
    public required FileAnalysis Analysis { get; init; }
    public required Severity Severity { get; init; }

    /// <summary>0–100 heuristic risk score.</summary>
    public required int Score { get; init; }

    public required IReadOnlyList<string> Reasons { get; init; }

    public string Path => Analysis.Path;
}
