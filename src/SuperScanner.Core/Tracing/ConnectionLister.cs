using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace SuperScanner.Core.Tracing;

/// <summary>
/// Lists this machine's current outbound TCP connections. Read-only: it shells
/// out to the OS's own connection-listing tool and parses the output. It never
/// opens a socket, probes, or contacts any host.
/// </summary>
public interface IConnectionLister
{
    Task<IReadOnlyList<NetworkFlow>> ListAsync(CancellationToken ct = default);
}

/// <summary>Picks the right lister for the current OS.</summary>
public static class ConnectionListerFactory
{
    public static IConnectionLister Create()
    {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return new WindowsConnectionLister();
        if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX)) return new MacConnectionLister();
        return new LinuxConnectionLister();
    }
}

// ── Windows: netstat -ano (maps PID; name resolved via the process table) ───────
internal sealed class WindowsConnectionLister : IConnectionLister
{
    public async Task<IReadOnlyList<NetworkFlow>> ListAsync(CancellationToken ct = default)
    {
        string output = await ProcessRunner.RunAsync("netstat", ["-ano"], ct).ConfigureAwait(false);
        var flows = new List<NetworkFlow>();

        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("TCP", StringComparison.OrdinalIgnoreCase)) continue;

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5) continue; // Proto Local Foreign State PID

            if (!parts[3].Equals("ESTABLISHED", StringComparison.OrdinalIgnoreCase)) continue;

            var foreign = AddressParser.Parse(parts[2]);
            if (foreign is null || AddressParser.IsLocalOrWildcard(foreign.Value.Host)) continue;
            if (!int.TryParse(parts[4], out int pid)) continue;

            flows.Add(new NetworkFlow
            {
                ProcessId = pid,
                ProcessName = ProcessNames.TryGet(pid),
                RemoteAddress = foreign.Value.Host,
                RemotePort = foreign.Value.Port,
                State = parts[3],
            });
        }
        return flows;
    }
}

// ── Linux: ss -tnpH (preferred) with a netstat -tnp fallback ─────────────────────
internal sealed class LinuxConnectionLister : IConnectionLister
{
    private static readonly Regex PidRe = new(@"pid=(\d+)", RegexOptions.Compiled);
    private static readonly Regex NameRe = new("\"([^\"]+)\"", RegexOptions.Compiled);

    public async Task<IReadOnlyList<NetworkFlow>> ListAsync(CancellationToken ct = default)
    {
        try
        {
            var ssOut = await ProcessRunner.RunAsync("ss", ["-tnpH", "state", "established"], ct).ConfigureAwait(false);
            return ParseSs(ssOut);
        }
        catch
        {
            var nsOut = await ProcessRunner.RunAsync("netstat", ["-tnp"], ct).ConfigureAwait(false);
            return ParseNetstat(nsOut);
        }
    }

    private List<NetworkFlow> ParseSs(string output)
    {
        var flows = new List<NetworkFlow>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0) continue;
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // ESTAB Recv-Q Send-Q Local Peer [process]
            if (parts.Length < 5) continue;

            var peer = AddressParser.Parse(parts[4]);
            if (peer is null || AddressParser.IsLocalOrWildcard(peer.Value.Host)) continue;

            int pid = 0;
            string? name = null;
            var pidMatch = PidRe.Match(line);
            if (pidMatch.Success) int.TryParse(pidMatch.Groups[1].Value, out pid);
            var nameMatch = NameRe.Match(line);
            if (nameMatch.Success) name = nameMatch.Groups[1].Value;

            flows.Add(new NetworkFlow
            {
                ProcessId = pid,
                ProcessName = name,
                RemoteAddress = peer.Value.Host,
                RemotePort = peer.Value.Port,
                State = "ESTABLISHED",
            });
        }
        return flows;
    }

    private static List<NetworkFlow> ParseNetstat(string output)
    {
        var flows = new List<NetworkFlow>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (!line.StartsWith("tcp", StringComparison.OrdinalIgnoreCase)) continue;

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            // tcp Recv-Q Send-Q Local Foreign State PID/Program
            if (parts.Length < 6) continue;
            if (!parts[5].Equals("ESTABLISHED", StringComparison.OrdinalIgnoreCase)) continue;

            var foreign = AddressParser.Parse(parts[4]);
            if (foreign is null || AddressParser.IsLocalOrWildcard(foreign.Value.Host)) continue;

            int pid = 0;
            string? name = null;
            if (parts.Length >= 7 && parts[6].Contains('/'))
            {
                var pp = parts[6].Split('/', 2);
                int.TryParse(pp[0], out pid);
                name = pp.Length > 1 ? pp[1] : null;
            }

            flows.Add(new NetworkFlow
            {
                ProcessId = pid,
                ProcessName = name,
                RemoteAddress = foreign.Value.Host,
                RemotePort = foreign.Value.Port,
                State = "ESTABLISHED",
            });
        }
        return flows;
    }
}

// ── macOS: lsof -nP -iTCP -sTCP:ESTABLISHED ─────────────────────────────────────
internal sealed class MacConnectionLister : IConnectionLister
{
    private static readonly Regex ArrowRe = new(@"->(\S+)", RegexOptions.Compiled);

    public async Task<IReadOnlyList<NetworkFlow>> ListAsync(CancellationToken ct = default)
    {
        string output = await ProcessRunner
            .RunAsync("lsof", ["-nP", "-iTCP", "-sTCP:ESTABLISHED"], ct).ConfigureAwait(false);

        var flows = new List<NetworkFlow>();
        foreach (var raw in output.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("COMMAND", StringComparison.OrdinalIgnoreCase)) continue;

            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;

            var arrow = ArrowRe.Match(line);
            if (!arrow.Success) continue;

            var remote = AddressParser.Parse(arrow.Groups[1].Value);
            if (remote is null || AddressParser.IsLocalOrWildcard(remote.Value.Host)) continue;

            int.TryParse(parts[1], out int pid);
            flows.Add(new NetworkFlow
            {
                ProcessId = pid,
                ProcessName = parts[0],
                RemoteAddress = remote.Value.Host,
                RemotePort = remote.Value.Port,
                State = "ESTABLISHED",
            });
        }
        return flows;
    }
}

// ── shared helpers ──────────────────────────────────────────────────────────────
internal static class ProcessRunner
{
    public static async Task<string> RunAsync(string file, IReadOnlyList<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = file,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);

        using var p = new Process { StartInfo = psi };
        p.Start();
        var stdout = p.StandardOutput.ReadToEndAsync(ct);
        await p.WaitForExitAsync(ct).ConfigureAwait(false);
        return await stdout.ConfigureAwait(false);
    }
}

internal static class ProcessNames
{
    public static string? TryGet(int pid)
    {
        try { return Process.GetProcessById(pid).ProcessName; }
        catch { return null; }
    }
}

internal static class AddressParser
{
    /// <summary>Parses "1.2.3.4:443" or "[::1]:443" into (host, port).</summary>
    public static (string Host, int Port)? Parse(string endpoint)
    {
        if (string.IsNullOrEmpty(endpoint)) return null;
        int idx = endpoint.LastIndexOf(':');
        if (idx <= 0 || idx == endpoint.Length - 1) return null;

        string host = endpoint[..idx].Trim('[', ']');
        if (!int.TryParse(endpoint[(idx + 1)..], out int port)) return null;
        return (host, port);
    }

    public static bool IsLocalOrWildcard(string host) =>
        host.Length == 0 || host is "0.0.0.0" or "::" or "*" or "::1"
        || host.StartsWith("127.", StringComparison.Ordinal);
}
