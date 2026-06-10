using System.Diagnostics;
using System.Runtime.Versioning;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Parsing;

namespace SuperScanner.Core.Persistence;

/// <summary>
/// macOS autoruns audit: launchd LaunchAgents/LaunchDaemons (.plist) and cron.
/// Resolves the program each job launches, classifies it, and flags ones that
/// aren't validly signed. Read-only.
/// </summary>
[SupportedOSPlatform("macos")]
public sealed class MacPersistenceScanner(FileAnalyzer analyzer, IClassifier classifier) : IPersistenceScanner
{
    public bool IsSupported => true;

    private readonly Dictionary<string, (Severity Sev, List<string> Reasons, SignatureStatus Sig)> _cache =
        new(StringComparer.Ordinal);

    private static readonly string[] LaunchDirs =
    [
        "/Library/LaunchAgents", "/Library/LaunchDaemons",
        "/System/Library/LaunchAgents", "/System/Library/LaunchDaemons",
    ];

    public async Task<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken ct = default)
    {
        var entries = new List<PersistenceEntry>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1) launchd plists (system + per-user)
        var dirs = LaunchDirs.Append(Path.Combine(home, "Library/LaunchAgents"));
        foreach (var dir in dirs)
        {
            foreach (var plist in SafeFiles(dir, "*.plist"))
            {
                ct.ThrowIfCancellationRequested();
                var program = ReadPlistProgram(plist);
                entries.Add(await EvaluateAsync($"launchd ({Path.GetFileName(dir)})", Path.GetFileName(plist),
                    program ?? "(plist program not resolved)", program, ct));
            }
        }

        // 2) cron (same format as Linux/BSD)
        var cronTables = new List<string> { "/etc/crontab" };
        cronTables.AddRange(SafeFiles("/etc/cron.d", "*"));
        cronTables.AddRange(SafeFiles("/usr/lib/cron/tabs", "*")); // per-user crontabs (needs root)
        foreach (var table in cronTables)
        {
            bool system = table.StartsWith("/etc/", StringComparison.Ordinal);
            string[] lines;
            try { lines = File.ReadAllLines(table); } catch { continue; }
            foreach (var raw in lines)
            {
                if (!AutorunParsing.IsCronEntry(raw)) continue;
                ct.ThrowIfCancellationRequested();
                var command = AutorunParsing.CronCommand(raw.Trim(), system);
                if (command is null) continue;
                var target = ResolveTarget(command);
                entries.Add(await EvaluateAsync($"cron ({Path.GetFileName(table)})", "(cron)", command, target, ct));
            }
        }

        return entries;
    }

    private async Task<PersistenceEntry> EvaluateAsync(
        string source, string name, string command, string? target, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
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
                if (analysis.Signature == SignatureStatus.Unsigned)
                { rs.Add("Autorun target is not validly code-signed"); sev = Max(sev, Severity.Medium); }
                else if (analysis.Signature == SignatureStatus.SignedUntrusted)
                { rs.Add("Autorun target has an invalid signature"); sev = Max(sev, Severity.High); }
                ev = (sev, rs, analysis.Signature);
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
            Source = source, Name = name, Command = command,
            TargetPath = target, Signature = signature, Severity = severity, Reasons = reasons,
        };
    }

    private static string? ResolveTarget(string command)
    {
        var token = AutorunParsing.LinuxCommandToken(command);
        if (token is null) return null;
        if (token.StartsWith('/')) return token;
        foreach (var dir in new[] { "/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/sbin/" })
            if (File.Exists(dir + token)) return dir + token;
        return null;
    }

    /// <summary>Reads a launchd plist's program path. XML plists are parsed directly;
    /// binary plists are converted to XML via <c>plutil</c> first.</summary>
    private static string? ReadPlistProgram(string path)
    {
        try
        {
            string xml;
            using (var fs = File.OpenRead(path))
            {
                var head = new byte[8];
                int n = fs.Read(head, 0, head.Length);
                bool binary = n >= 6 && System.Text.Encoding.ASCII.GetString(head, 0, 6) == "bplist";
                if (binary)
                {
                    xml = ConvertBinaryPlist(path);
                }
                else
                {
                    fs.Position = 0;
                    using var reader = new StreamReader(fs);
                    xml = reader.ReadToEnd();
                }
            }
            return string.IsNullOrEmpty(xml) ? null : PlistParser.ExtractProgram(xml);
        }
        catch
        {
            return null;
        }
    }

    private static string ConvertBinaryPlist(string path)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "plutil",
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            psi.ArgumentList.Add("-convert");
            psi.ArgumentList.Add("xml1");
            psi.ArgumentList.Add("-o");
            psi.ArgumentList.Add("-");
            psi.ArgumentList.Add(path);

            using var p = Process.Start(psi)!;
            string xml = p.StandardOutput.ReadToEnd();
            p.WaitForExit(10_000);
            return xml;
        }
        catch
        {
            return "";
        }
    }

    private static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        if (!Directory.Exists(dir)) return [];
        try { return Directory.EnumerateFiles(dir, pattern); }
        catch { return []; }
    }

    private static Severity Max(Severity a, Severity b) => (Severity)Math.Max((int)a, (int)b);
}
