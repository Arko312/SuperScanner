using System.Diagnostics;
using System.Runtime.Versioning;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.Behavior;

/// <summary>
/// Live behavior monitoring via Event Tracing for Windows (ETW). Opens a kernel
/// session for a short window, attributes file/process/network events to each
/// process, and flags suspicious behaviour (ransomware-style mass file changes,
/// connection beaconing, process-spawn floods). Requires administrator rights.
/// Read-only: it only observes events, never blocks or alters anything.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class EtwBehaviorMonitor : IBehaviorMonitor
{
    public bool IsSupported => TraceEventSession.IsElevated() == true;

    private sealed class Counters
    {
        public string Name = "";
        public int Writes, Renames, Deletes, Children, Connects;
        public readonly HashSet<string> RemoteIps = [];
    }

    public async Task<IReadOnlyList<BehaviorFinding>> MonitorAsync(TimeSpan duration, CancellationToken ct = default)
    {
        if (TraceEventSession.IsElevated() != true)
            throw new InvalidOperationException("ETW behavior monitoring requires administrator privileges.");

        var counters = new Dictionary<int, Counters>();
        Counters Get(int pid, string? name = null)
        {
            if (!counters.TryGetValue(pid, out var c)) { c = new Counters(); counters[pid] = c; }
            if (name is { Length: > 0 } && c.Name.Length == 0) c.Name = name;
            return c;
        }

        using var session = new TraceEventSession("SuperScannerBehaviorMonitor");
        session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.FileIO |
            KernelTraceEventParser.Keywords.FileIOInit |
            KernelTraceEventParser.Keywords.Process |
            KernelTraceEventParser.Keywords.NetworkTCPIP);

        var kernel = session.Source.Kernel;
        kernel.FileIOWrite += e => Get(e.ProcessID, e.ProcessName).Writes++;
        kernel.FileIORename += e => Get(e.ProcessID, e.ProcessName).Renames++;
        kernel.FileIODelete += e => Get(e.ProcessID, e.ProcessName).Deletes++;
        kernel.ProcessStart += e => { if (e.ParentID > 0) Get(e.ParentID).Children++; };
        kernel.TcpIpConnect += e =>
        {
            var c = Get(e.ProcessID, e.ProcessName);
            c.Connects++;
            c.RemoteIps.Add(e.daddr.ToString());
        };

        // ETW callbacks run on the processing thread; stop after the window.
        var processing = Task.Run(() => session.Source.Process(), CancellationToken.None);
        try { await Task.Delay(duration, ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { /* stop early */ }

        session.Stop();
        try { await processing.ConfigureAwait(false); } catch { /* stopping the source ends Process() */ }

        return counters.Select(kv => Build(kv.Key, kv.Value)).ToList();
    }

    private static BehaviorFinding Build(int pid, Counters c)
    {
        var reasons = new List<string>();
        var severity = Severity.Clean;

        // Ransomware fingerprint: a single process rapidly rewriting/renaming many files.
        if (c.Renames >= 50 || c.Writes >= 400)
        {
            severity = Max(severity, Severity.Critical);
            reasons.Add($"Mass file modification ({c.Writes} writes, {c.Renames} renames) — ransomware-like");
        }
        else if (c.Renames >= 20 || c.Writes >= 150)
        {
            severity = Max(severity, Severity.High);
            reasons.Add($"High file write/rename activity ({c.Writes} writes, {c.Renames} renames)");
        }

        if (c.Deletes >= 50)
        {
            severity = Max(severity, Severity.High);
            reasons.Add($"Many file deletions ({c.Deletes})");
        }
        if (c.RemoteIps.Count >= 20)
        {
            severity = Max(severity, Severity.Medium);
            reasons.Add($"Connected to {c.RemoteIps.Count} distinct remote IPs (possible beaconing/scanning)");
        }
        if (c.Children >= 15)
        {
            severity = Max(severity, Severity.Medium);
            reasons.Add($"Spawned {c.Children} child processes");
        }

        return new BehaviorFinding
        {
            Pid = pid,
            ProcessName = c.Name.Length > 0 ? c.Name : TryName(pid),
            FilesWritten = c.Writes,
            FilesRenamed = c.Renames,
            FilesDeleted = c.Deletes,
            ChildProcesses = c.Children,
            NetworkConnections = c.Connects,
            DistinctRemoteIps = c.RemoteIps.Count,
            Severity = severity,
            Reasons = reasons,
        };
    }

    private static Severity Max(Severity a, Severity b) => (Severity)Math.Max((int)a, (int)b);

    private static string TryName(int pid)
    {
        try { return Process.GetProcessById(pid).ProcessName; }
        catch { return $"pid {pid}"; }
    }
}
