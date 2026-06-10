using System.Runtime.Versioning;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Parsing;

namespace SuperScanner.Core.Persistence;

/// <summary>
/// Linux autoruns audit: systemd unit ExecStart targets, cron jobs, and XDG
/// autostart .desktop entries. Resolves each launch target, classifies it, and
/// flags ones that aren't owned by a system package. Read-only.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxPersistenceScanner(FileAnalyzer analyzer, IClassifier classifier) : IPersistenceScanner
{
    public bool IsSupported => true;

    private readonly Dictionary<string, (Severity Sev, List<string> Reasons, SignatureStatus Sig)> _cache =
        new(StringComparer.Ordinal);

    private static readonly string[] SystemdDirs =
    [
        "/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system",
        "/etc/systemd/user", "/usr/lib/systemd/user",
    ];

    private static readonly string[] CronScriptDirs =
    [
        "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    ];

    private static readonly string[] AutostartDirs =
    [
        "/etc/xdg/autostart",
    ];

    public async Task<IReadOnlyList<PersistenceEntry>> ScanAsync(CancellationToken ct = default)
    {
        var entries = new List<PersistenceEntry>();
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1) systemd units (system + per-user)
        var systemdDirs = SystemdDirs.Append(Path.Combine(home, ".config/systemd/user"));
        foreach (var dir in systemdDirs)
        {
            foreach (var unit in SafeFiles(dir, "*.service"))
            {
                ct.ThrowIfCancellationRequested();
                var exec = ReadIniValue(unit, "ExecStart");
                if (exec is null) continue;
                var target = ExtractTarget(exec);
                entries.Add(await EvaluateAsync($"systemd ({Path.GetFileName(dir)})", Path.GetFileName(unit), exec, target, ct));
            }
        }

        // 2) cron: tables (time + maybe user + command) and script dirs (file = target)
        foreach (var table in CronTables(home))
        {
            foreach (var (line, isSystemTable) in SafeCronLines(table))
            {
                ct.ThrowIfCancellationRequested();
                var command = ExtractCronCommand(line, isSystemTable);
                if (command is null) continue;
                entries.Add(await EvaluateAsync($"cron ({Path.GetFileName(table)})", "(cron)", command, ExtractTarget(command), ct));
            }
        }
        foreach (var dir in CronScriptDirs)
        {
            foreach (var script in SafeFiles(dir, "*"))
            {
                ct.ThrowIfCancellationRequested();
                entries.Add(await EvaluateAsync($"cron ({Path.GetFileName(dir)})", Path.GetFileName(script), script, script, ct));
            }
        }

        // 3) XDG autostart (.desktop Exec=)
        var autostartDirs = AutostartDirs.Append(Path.Combine(home, ".config/autostart"));
        foreach (var dir in autostartDirs)
        {
            foreach (var desktop in SafeFiles(dir, "*.desktop"))
            {
                ct.ThrowIfCancellationRequested();
                var exec = ReadIniValue(desktop, "Exec");
                if (exec is null) continue;
                entries.Add(await EvaluateAsync("autostart", Path.GetFileName(desktop), exec, ExtractTarget(exec), ct));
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
                {
                    rs.Add("Autorun target is not owned by any system package");
                    sev = Max(sev, Severity.Medium);
                }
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
            Source = source,
            Name = name,
            Command = command,
            TargetPath = target,
            Signature = signature,
            Severity = severity,
            Reasons = reasons,
        };
    }

    // ── parsing helpers ─────────────────────────────────────────────────────────
    private static IEnumerable<string> CronTables(string home)
    {
        var tables = new List<string> { "/etc/crontab" };
        tables.AddRange(SafeFiles("/etc/cron.d", "*"));
        tables.AddRange(SafeFiles("/var/spool/cron/crontabs", "*")); // Debian per-user (needs root)
        tables.AddRange(SafeFiles("/var/spool/cron", "*"));          // RHEL per-user
        return tables;
    }

    private static IEnumerable<(string Line, bool IsSystemTable)> SafeCronLines(string path)
    {
        // System tables (/etc/crontab, /etc/cron.d/*) have a user field; spool ones don't.
        bool system = path.StartsWith("/etc/", StringComparison.Ordinal);
        string[] lines;
        try { lines = File.ReadAllLines(path); } catch { yield break; }
        foreach (var raw in lines)
            if (AutorunParsing.IsCronEntry(raw))
                yield return (raw.Trim(), system);
    }

    private static string? ExtractCronCommand(string line, bool systemTable) =>
        AutorunParsing.CronCommand(line, systemTable);

    /// <summary>Reads "Key=Value" from a simple INI/unit/desktop file (first match).</summary>
    private static string? ReadIniValue(string path, string key)
    {
        try { return AutorunParsing.IniFirstValue(File.ReadLines(path), key); }
        catch { return null; }
    }

    /// <summary>Resolves a launch command to an executable path on disk (bare names
    /// are searched in the common bin dirs).</summary>
    internal static string? ExtractTarget(string command)
    {
        var token = AutorunParsing.LinuxCommandToken(command);
        if (token is null) return null;
        if (token.StartsWith('/')) return token;
        foreach (var dir in new[] { "/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/" })
            if (File.Exists(dir + token)) return dir + token;
        return null;
    }

    private static IEnumerable<string> SafeFiles(string dir, string pattern)
    {
        if (!Directory.Exists(dir)) return [];
        try { return Directory.EnumerateFiles(dir, pattern); }
        catch { return []; }
    }

    private static Severity Max(Severity a, Severity b) => (Severity)Math.Max((int)a, (int)b);
}
