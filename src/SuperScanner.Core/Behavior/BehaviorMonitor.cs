using SuperScanner.Core.Classification;

namespace SuperScanner.Core.Behavior;

/// <summary>What a process actually DID during a live monitoring window.</summary>
public sealed record BehaviorFinding
{
    public required int Pid { get; init; }
    public required string ProcessName { get; init; }

    public int FilesWritten { get; init; }
    public int FilesRenamed { get; init; }
    public int FilesDeleted { get; init; }
    public int ChildProcesses { get; init; }
    public int NetworkConnections { get; init; }
    public int DistinctRemoteIps { get; init; }

    public Severity Severity { get; init; } = Severity.Clean;
    public IReadOnlyList<string> Reasons { get; init; } = [];
}

/// <summary>
/// Watches live system activity for a short window and reports what each process
/// did — files written/renamed/deleted, children spawned, network connections.
/// This is the "what is it actually DOING" view (vs. static file inspection), and
/// it's how ransomware-style mass-file-encryption and beaconing get caught.
/// Read-only observation only.
/// </summary>
public interface IBehaviorMonitor
{
    bool IsSupported { get; }
    Task<IReadOnlyList<BehaviorFinding>> MonitorAsync(TimeSpan duration, CancellationToken ct = default);
}

/// <summary>Used where live monitoring isn't available (non-Windows for now).</summary>
public sealed class NullBehaviorMonitor : IBehaviorMonitor
{
    public bool IsSupported => false;
    public Task<IReadOnlyList<BehaviorFinding>> MonitorAsync(TimeSpan duration, CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<BehaviorFinding>>([]);
}

public static class BehaviorMonitorFactory
{
    public static IBehaviorMonitor Create() =>
        OperatingSystem.IsWindows() ? new EtwBehaviorMonitor() : new NullBehaviorMonitor();
    // Linux equivalent (future): eBPF / auditd; macOS: EndpointSecurity (needs entitlement).
}
