using SuperScanner.Core.Analysis;

namespace SuperScanner.Core.Classification;

/// <summary>
/// Turns objective <see cref="FileAnalysis"/> facts into a <see cref="ScanFinding"/>.
/// Implementations can be swapped/stacked (heuristics now; YARA, hash-reputation,
/// and ML models later) without touching the scanner.
/// </summary>
public interface IClassifier
{
    ScanFinding Classify(FileAnalysis analysis);
}
