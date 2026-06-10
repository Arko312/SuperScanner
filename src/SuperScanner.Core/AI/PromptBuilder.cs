using System.Text;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.AI;

/// <summary>
/// Builds the system + user prompt sent to whichever provider is configured.
/// Provider-neutral: every explainer reuses the same prompt so results are
/// comparable across backends.
/// </summary>
public static class PromptBuilder
{
    public const string SystemPrompt =
        "You are a malware analyst assisting a defensive security scanner. " +
        "Given a file's metadata, heuristic indicators, and (optionally) its contents, " +
        "explain in plain language what the file appears to do, why it might be dangerous, " +
        "and its most likely category (clean, adware, spyware, trojan, ransomware, downloader, etc.). " +
        "If it contacts remote servers, note that. Be concise and factual. " +
        "This is for detection and defense only — do not provide guidance on creating or improving malware.";

    public static string BuildUserPrompt(ScanFinding f, string? fileText, string? fileBase64)
    {
        var sb = new StringBuilder();
        sb.AppendLine("A local file scanner flagged this file. Analyze it.");
        sb.AppendLine();
        sb.AppendLine($"Path: {f.Path}");
        sb.AppendLine($"Size: {f.Analysis.Size} bytes");
        sb.AppendLine($"SHA-256: {f.Analysis.Sha256}");
        sb.AppendLine($"Executable format: {f.Analysis.Format}");
        sb.AppendLine($"Entropy: {f.Analysis.Entropy:0.00} / 8.0");
        sb.AppendLine($"Heuristic severity: {f.Severity} (score {f.Score}/100)");
        sb.AppendLine("Indicators detected:");
        foreach (var reason in f.Reasons)
            sb.AppendLine($"  - {reason}");

        if (fileText is not null)
        {
            sb.AppendLine();
            sb.AppendLine("--- FILE CONTENTS (text) ---");
            sb.AppendLine(fileText);
        }
        else if (fileBase64 is not null)
        {
            sb.AppendLine();
            sb.AppendLine("--- FILE CONTENTS (base64, possibly truncated) ---");
            sb.AppendLine(fileBase64);
        }

        sb.AppendLine();
        sb.AppendLine("Explain what this file does and how dangerous it is.");
        return sb.ToString();
    }

    /// <summary>
    /// Reads up to <paramref name="maxBytes"/> of the file for inclusion in the prompt.
    /// Returns text for script/plain files, base64 otherwise. Returns (null, null) on error.
    /// </summary>
    public static (string? Text, string? Base64) ReadContents(ScanFinding f, long maxBytes)
    {
        try
        {
            var info = new FileInfo(f.Path);
            int count = (int)Math.Min(info.Length, maxBytes);
            if (count <= 0) return (null, null);

            var buffer = new byte[count];
            using var fs = File.OpenRead(f.Path);
            int read = fs.ReadAtLeast(buffer, count, throwOnEndOfStream: false);
            var span = buffer.AsSpan(0, read);

            bool textLike = f.Analysis.Format is ExecutableFormat.Script or ExecutableFormat.None
                            && LooksLikeText(span);

            return textLike
                ? (Encoding.UTF8.GetString(span), null)
                : (null, Convert.ToBase64String(span));
        }
        catch
        {
            return (null, null);
        }
    }

    private static bool LooksLikeText(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return false;
        int printable = 0;
        foreach (byte b in data)
            if (b is >= 0x20 and <= 0x7E or 0x09 or 0x0A or 0x0D) printable++;
        return (double)printable / data.Length > 0.85;
    }
}
