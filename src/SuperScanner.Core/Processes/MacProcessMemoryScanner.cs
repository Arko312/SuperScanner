using System.Runtime.Versioning;

namespace SuperScanner.Core.Processes;

/// <summary>
/// macOS does not generally permit reading another process's memory: System
/// Integrity Protection blocks <c>task_for_pid</c> for protected processes, and
/// the hardened runtime requires the inspecting tool to carry the
/// <c>com.apple.security.cs.debugger</c> entitlement (and usually root). A reliable
/// memory-injection scan therefore needs a separately-signed helper with that
/// entitlement — out of scope for the in-process scanner. We report this honestly
/// rather than pretend to scan.
/// </summary>
[SupportedOSPlatform("macos")]
public sealed class MacProcessMemoryScanner : IProcessMemoryScanner
{
    public MemoryScanResult Scan(int pid, CancellationToken ct = default) =>
        new() { Error = "macOS restricts process-memory inspection (SIP / task_for_pid); needs a signed helper with the debugger entitlement" };
}
