using SuperScanner.Core.Analysis;

namespace SuperScanner.Core.Classification;

/// <summary>
/// A first-pass, explainable heuristic classifier. It is deliberately simple and
/// transparent: every point added to the score comes with a stated reason. This
/// is a STARTING POINT — real detection should layer YARA rules, known-hash
/// reputation, and signature verification on top (all designed to plug in via
/// <see cref="IClassifier"/>).
/// </summary>
public sealed class HeuristicClassifier : IClassifier
{
    // Substrings that, in an executable or script, often indicate obfuscation,
    // remote download, or living-off-the-land techniques. Case-insensitive.
    private static readonly (string Needle, int Weight, string Reason)[] SuspiciousStrings =
    [
        ("powershell -enc",      25, "Encoded PowerShell command"),
        ("-encodedcommand",      25, "Encoded PowerShell command"),
        ("invoke-expression",    20, "Dynamic code execution (Invoke-Expression)"),
        ("iex(",                 20, "Dynamic code execution (iex)"),
        ("frombase64string",     15, "Base64-decoded payload"),
        ("downloadstring",       20, "Downloads and runs remote content"),
        ("webclient",            10, "Network download via WebClient"),
        ("curl ",                 8, "Shell download (curl)"),
        ("wget ",                 8, "Shell download (wget)"),
        ("/bin/sh",              10, "Spawns a shell"),
        ("cmd.exe /c",           10, "Spawns a command shell"),
        ("schtasks",             12, "Creates a scheduled task (persistence)"),
        ("reg add",              10, "Modifies the registry (possible persistence)"),
        ("vssadmin delete",      40, "Deletes shadow copies (ransomware behaviour)"),
        ("bcdedit",              20, "Alters boot configuration"),
        ("cryptoencrypt",        15, "Cryptographic API usage"),
        ("bitcoin",              10, "Cryptocurrency reference (ransom note?)"),
        (".onion",               15, "Tor hidden-service address"),
    ];

    // File extensions that are directly executed as scripts. The string indicators
    // above only count for these (plus binaries / shebang scripts) — not for source
    // code, docs, configs, or logs that merely contain the same text.
    private static readonly HashSet<string> ScriptExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta", ".sh", ".bash", ".zsh", ".py", ".pl", ".rb", ".php",
    };

    public ScanFinding Classify(FileAnalysis a)
    {
        if (a.Error is not null)
        {
            return new ScanFinding
            {
                Analysis = a,
                Severity = Severity.Clean,
                Score = 0,
                Reasons = [$"Not analyzed: {a.Error}"],
            };
        }

        int score = 0;
        var reasons = new List<string>();

        // A validly-signed, trusted binary is almost never malware and is expected
        // to have high-entropy (compressed) sections — so the entropy/location
        // heuristics below would only produce false positives on it. This single
        // gate is what stops legitimate signed system DLLs from being flagged.
        bool trusted = a.Signature == SignatureStatus.Trusted;

        // 1) High entropy in an executable suggests packing/encryption — but only
        //    counts for executables that are NOT trusted-signed.
        if (a.IsExecutable && a.Entropy > 7.2 && !trusted)
        {
            score += 25;
            reasons.Add($"Executable with very high entropy ({a.Entropy:0.00}/8.0) — likely packed or encrypted");
        }
        else if (a.Entropy > 7.5 && a.Size > 4096 && !a.IsExecutable)
        {
            score += 10;
            reasons.Add($"High entropy ({a.Entropy:0.00}/8.0) — encrypted or compressed content");
        }

        // An executable in a system/package-managed directory that isn't trusted
        // (Windows: unsigned PE; Linux: ELF not owned by any package) is a mild
        // oddity — legitimate binaries there are signed / package-owned.
        var lowerPath = a.Path.Replace('\\', '/').ToLowerInvariant();
        bool inSystemDir = lowerPath.Contains("/windows/") || lowerPath.Contains("/program files")
            || lowerPath.StartsWith("/usr/bin/") || lowerPath.StartsWith("/usr/sbin/")
            || lowerPath.StartsWith("/bin/") || lowerPath.StartsWith("/sbin/")
            || lowerPath.StartsWith("/usr/lib/") || lowerPath.StartsWith("/lib/")
            || lowerPath.StartsWith("/system/"); // macOS SIP
        if (a.IsExecutable && a.Signature == SignatureStatus.Unsigned && inSystemDir)
        {
            score += 15;
            reasons.Add("Executable in a system directory not signed / owned by a package");
        }

        // 2) Suspicious string indicators — ONLY for files that actually execute
        //    (binaries and scripts). A source file, doc, log, or rule set that merely
        //    *mentions* "Invoke-Expression" isn't running it. (This is why the
        //    scanner used to flag its own HeuristicClassifier.cs as Critical.)
        string ext = System.IO.Path.GetExtension(lowerPath);
        bool runnable = a.IsExecutable
                        || a.Format == ExecutableFormat.Script
                        || ScriptExtensions.Contains(ext);
        if (runnable)
        {
            var blob = string.Join('\n', a.Strings).ToLowerInvariant();
            foreach (var (needle, weight, reason) in SuspiciousStrings)
            {
                if (blob.Contains(needle, StringComparison.Ordinal))
                {
                    score += weight;
                    reasons.Add(reason);
                }
            }
        }

        // 3) Location-based risk: unsigned/untrusted executables in temp/download dirs.
        //    A trusted-signed installer in Downloads is normal, so skip when trusted.
        if (a.IsExecutable && !trusted && (lowerPath.Contains("/temp/") || lowerPath.Contains("/tmp/")
            || lowerPath.Contains("/downloads/") || lowerPath.Contains("/appdata/local/temp/")))
        {
            score += 15;
            reasons.Add("Executable located in a temporary/download directory");
        }

        // 3b) Hidden data in NTFS alternate data streams (Zone.Identifier already excluded).
        foreach (var ads in a.AlternateStreams)
        {
            score += 30;
            reasons.Add($"Hidden data in alternate stream \":{ads.Name}\" ({ads.Size} bytes)");
        }

        // 4) Double-extension masquerading (e.g. invoice.pdf.exe) — always suspicious.
        string name = System.IO.Path.GetFileName(lowerPath);
        if (HasDeceptiveDoubleExtension(name))
        {
            score += 20;
            reasons.Add("Deceptive double extension (e.g. 'document.pdf.exe')");
        }

        // Trusted signature is strong evidence of legitimacy: damp the score and
        // record the reassuring context.
        if (trusted)
        {
            score = Math.Max(0, score - 15);
            reasons.Add($"Digitally signed (trusted){(a.Signer is not null ? $": {a.Signer}" : "")}");
        }

        if (reasons.Count == 0)
            reasons.Add("No suspicious indicators detected");

        score = Math.Clamp(score, 0, 100);
        return new ScanFinding
        {
            Analysis = a,
            Severity = ToSeverity(score),
            Score = score,
            Reasons = reasons,
        };
    }

    private static bool HasDeceptiveDoubleExtension(string fileName)
    {
        string[] decoy = [".pdf", ".doc", ".docx", ".jpg", ".png", ".txt", ".xls", ".xlsx"];
        string[] danger = [".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".js", ".vbs"];
        foreach (var d in decoy)
            foreach (var x in danger)
                if (fileName.EndsWith(d + x, StringComparison.Ordinal)) return true;
        return false;
    }

    private static Severity ToSeverity(int score) => score switch
    {
        >= 70 => Severity.Critical,
        >= 45 => Severity.High,
        >= 25 => Severity.Medium,
        >= 10 => Severity.Low,
        _ => Severity.Clean,
    };
}
