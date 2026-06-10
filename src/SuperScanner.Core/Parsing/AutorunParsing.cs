using System.Text;
using System.Text.RegularExpressions;

namespace SuperScanner.Core.Parsing;

/// <summary>
/// Pure, side-effect-free parsers for autoruns/persistence sources (Linux cron,
/// systemd/desktop INI, Windows registry/CSV, command lines). No filesystem or
/// OS access, so every function is unit-testable on any platform.
/// </summary>
public static class AutorunParsing
{
    // ── Linux cron ───────────────────────────────────────────────────────────────
    /// <summary>True if a crontab line is a real job entry (not blank, comment, or env assignment).</summary>
    public static bool IsCronEntry(string rawLine)
    {
        var line = rawLine.Trim();
        if (line.Length == 0 || line[0] == '#') return false;
        if (!line.Contains(' ')) return false; // bare token / env name
        if (line.Contains('=') && !line.StartsWith('@')
            && line.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length < 6)
            return false; // NAME=value env line
        return true;
    }

    /// <summary>
    /// Extracts the command from a cron line. System tables (/etc/crontab, /etc/cron.d)
    /// have a user field after the schedule; user spool crontabs don't.
    /// </summary>
    public static string? CronCommand(string line, bool systemTable)
    {
        var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length == 0) return null;

        int skip = fields[0].StartsWith('@')
            ? (systemTable ? 2 : 1)   // "@reboot [user] cmd"
            : (systemTable ? 6 : 5);  // 5 schedule fields (+ user on system tables)

        return fields.Length > skip ? string.Join(' ', fields[skip..]) : null;
    }

    // ── INI / systemd unit / .desktop ────────────────────────────────────────────
    /// <summary>First value for an exact key (e.g. "ExecStart", "Exec"). Avoids prefix
    /// collisions like ExecStartPre / TryExec.</summary>
    public static string? IniFirstValue(IEnumerable<string> lines, string key)
    {
        foreach (var raw in lines)
        {
            var line = raw.TrimStart();
            if (!line.StartsWith(key, StringComparison.Ordinal)) continue;
            int eq = line.IndexOf('=');
            if (eq > 0 && line[..eq].Trim() == key)
                return line[(eq + 1)..].Trim();
        }
        return null;
    }

    // ── command → executable token ───────────────────────────────────────────────
    /// <summary>First token of a Linux command after stripping systemd ExecStart
    /// prefixes (-, +, @, !) and quotes. No filesystem probing — returns the token
    /// (absolute path or bare name) or null.</summary>
    public static string? LinuxCommandToken(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = command.Trim();

        while (command.Length > 0 && command[0] is '-' or '+' or '@' or '!')
            command = command[1..].TrimStart();
        if (command.Length == 0) return null;

        if (command.StartsWith('"'))
        {
            int end = command.IndexOf('"', 1);
            if (end > 1) return command[1..end];
        }

        int space = command.IndexOf(' ');
        return space > 0 ? command[..space] : command;
    }

    private static readonly string[] WindowsDangerExtensions =
        [".exe", ".dll", ".bat", ".cmd", ".scr", ".com", ".ps1", ".vbs", ".js"];

    /// <summary>Extracts the executable path from a Windows launch command (quotes,
    /// args, up to a known extension). Pure aside from %ENV% expansion.</summary>
    public static string? WindowsExtractPath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = Environment.ExpandEnvironmentVariables(command.Trim());

        if (command.StartsWith('"'))
        {
            int end = command.IndexOf('"', 1);
            if (end > 1) return command[1..end];
        }

        var lower = command.ToLowerInvariant();
        foreach (var ext in WindowsDangerExtensions)
        {
            int i = lower.IndexOf(ext, StringComparison.Ordinal);
            if (i >= 0) return command[..(i + ext.Length)];
        }

        int space = command.IndexOf(' ');
        return space > 0 ? command[..space] : command;
    }

    // ── Windows reg query / CSV ──────────────────────────────────────────────────
    public static IEnumerable<(string Name, string Value)> ParseRegQuery(string output)
    {
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.TrimEnd('\r');
            var m = Regex.Match(line, @"^\s{4}(.+?)\s{4}(REG_\w+)\s{4}(.*)$");
            if (!m.Success) continue;
            var value = m.Groups[3].Value.Trim();
            if (value.Length == 0 || value == "(value not set)") continue;
            yield return (m.Groups[1].Value.Trim(), value);
        }
    }

    public static List<string> SplitCsv(string line)
    {
        var fields = new List<string>();
        var sb = new StringBuilder();
        bool inQuotes = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"')
            {
                if (inQuotes && i + 1 < line.Length && line[i + 1] == '"') { sb.Append('"'); i++; }
                else inQuotes = !inQuotes;
            }
            else if (c == ',' && !inQuotes) { fields.Add(sb.ToString()); sb.Clear(); }
            else sb.Append(c);
        }
        fields.Add(sb.ToString());
        return fields;
    }
}
