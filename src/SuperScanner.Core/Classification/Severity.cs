namespace SuperScanner.Core.Classification;

/// <summary>
/// Threat severity tiers, ordered. Derived from a 0–100 heuristic score.
/// These are <b>indicators</b>, not verdicts — a High/Critical rating means
/// "worth a human (or AI) look", not "confirmed malware".
/// </summary>
public enum Severity
{
    Clean = 0,      // no suspicious indicators
    Low = 1,        // minor oddities, almost always benign
    Medium = 2,     // notable indicators, worth reviewing
    High = 3,       // strong indicators, recommend AI explanation
    Critical = 4,   // multiple strong indicators, treat as likely threat
}
