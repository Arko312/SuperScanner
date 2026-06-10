using System.Runtime.Versioning;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Parsing;
using SuperScanner.Core.Tracing; // ProcessRunner

namespace SuperScanner.Core.Persistence;

/// <summary>
/// Windows autoruns audit. Reads Run/RunOnce keys, Winlogon, the Startup folders,
/// and scheduled tasks (via reg.exe / schtasks.exe — no extra dependencies), then
/// classifies each launch target. Read-only.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsPersistenceScanner(
    FileAnalyzer analyzer, IClassifier classifier) : IPersistenceScanner
{
    public bool IsSupported => true;

    private static readonly (string Key, string Label)[] RunKeys =
    [
        (@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
        (@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM RunOnce"),
        (@"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
        (@"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        (@"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run", "HKLM Policies\\Run"),
        (@"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (WOW64)"),
    ];

    // Evaluating the same target path repeatedly (many tasks point at the same exe)
    // is wasteful — cache by path.
    private readonly Dictionary<string, (Severity Sev, List<string> Reasons, SignatureStatus Sig)> _cache =
        new(StringComparer.OrdinalIgnoreCase);

    public async Task<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken ct = default)
    {
        var entries = new List<PersistenceEntry>();

        // 1) Registry Run keys
        foreach (var (key, label) in RunKeys)
        {
            string output;
            try { output = await ProcessRunner.RunAsync("reg", ["query", key], ct).ConfigureAwait(false); }
            catch { continue; }
            foreach (var (name, value) in AutorunParsing.ParseRegQuery(output))
                entries.Add(await EvaluateAsync(label, name, value, ct).ConfigureAwait(false));
        }

        // 2) Winlogon Shell / Userinit (default values are benign; appended payloads are not)
        await AddWinlogonAsync(entries, "Shell", ct).ConfigureAwait(false);
        await AddWinlogonAsync(entries, "Userinit", ct).ConfigureAwait(false);

        // 3) Startup folders (user + all-users)
        foreach (var folder in new[]
                 {
                     Environment.GetFolderPath(Environment.SpecialFolder.Startup),
                     Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
                 })
        {
            if (string.IsNullOrEmpty(folder) || !Directory.Exists(folder)) continue;
            string[] files;
            try { files = Directory.GetFiles(folder); } catch { continue; }
            foreach (var file in files)
                entries.Add(await EvaluateAsync("Startup folder", Path.GetFileName(file), file, ct).ConfigureAwait(false));
        }

        // 4) Scheduled tasks (best-effort CSV parse)
        try
        {
            var csv = await ProcessRunner.RunAsync("schtasks", ["/query", "/fo", "csv", "/v"], ct).ConfigureAwait(false);
            foreach (var (name, toRun) in ParseSchtasks(csv))
            {
                if (string.IsNullOrWhiteSpace(toRun) || toRun.Equals("N/A", StringComparison.OrdinalIgnoreCase)) continue;
                entries.Add(await EvaluateAsync("Scheduled task", name, toRun, ct).ConfigureAwait(false));
            }
        }
        catch { /* schtasks unavailable */ }

        return entries;
    }

    private async Task AddWinlogonAsync(List<PersistenceEntry> entries, string valueName, CancellationToken ct)
    {
        try
        {
            var output = await ProcessRunner.RunAsync("reg",
                ["query", @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "/v", valueName], ct)
                .ConfigureAwait(false);
            foreach (var (name, value) in AutorunParsing.ParseRegQuery(output))
                entries.Add(await EvaluateAsync("Winlogon", name, value, ct).ConfigureAwait(false));
        }
        catch { /* ignore */ }
    }

    private async Task<PersistenceEntry> EvaluateAsync(string source, string name, string command, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        var target = ExtractPath(command);
        var reasons = new List<string>();
        var severity = Severity.Clean;
        var signature = SignatureStatus.Unknown;

        if (target is not null && File.Exists(target))
        {
            if (!_cache.TryGetValue(target, out var ev))
            {
                var analysis = await analyzer.AnalyzeAsync(target, ct).ConfigureAwait(false);
                var finding = classifier.Classify(analysis);
                var rs = finding.Reasons.Where(r => r != "No suspicious indicators detected").ToList();
                var sev = finding.Severity;
                var sig = analysis.Signature;

                if (sig == SignatureStatus.Unsigned) { rs.Add("Autorun target is unsigned"); sev = Max(sev, Severity.Medium); }
                else if (sig == SignatureStatus.SignedUntrusted) { rs.Add("Autorun target has an invalid signature"); sev = Max(sev, Severity.High); }

                ev = (sev, rs, sig);
                _cache[target] = ev;
            }
            severity = ev.Sev;
            reasons.AddRange(ev.Reasons);
            signature = ev.Sig;
        }
        else
        {
            reasons.Add(target is null ? "Could not resolve the launch target" : "Launch target not found on disk");
            severity = Severity.Low;
        }

        return new PersistenceEntry
        {
            Source = source,
            Name = name,
            Command = command,
            TargetPath = target,
            Signature = signature,
            Severity = severity,
            Reasons = reasons,
        };
    }

    internal static string? ExtractPath(string command) => AutorunParsing.WindowsExtractPath(command);

    private static IEnumerable<(string Name, string ToRun)> ParseSchtasks(string csv)
    {
        int nameIdx = -1, runIdx = -1;
        foreach (var raw in csv.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            if (line.Length == 0) continue;
            var cols = AutorunParsing.SplitCsv(line);

            int ni = cols.FindIndex(c => c.Equals("TaskName", StringComparison.OrdinalIgnoreCase));
            int ri = cols.FindIndex(c => c.Equals("Task To Run", StringComparison.OrdinalIgnoreCase));
            if (ni >= 0 && ri >= 0) { nameIdx = ni; runIdx = ri; continue; } // (repeated) header row

            if (nameIdx < 0 || runIdx < 0 || cols.Count <= Math.Max(nameIdx, runIdx)) continue;
            if (cols[nameIdx].Equals("TaskName", StringComparison.OrdinalIgnoreCase)) continue;
            yield return (cols[nameIdx], cols[runIdx]);
        }
    }

    private static Severity Max(Severity a, Severity b) => (Severity)Math.Max((int)a, (int)b);
}
