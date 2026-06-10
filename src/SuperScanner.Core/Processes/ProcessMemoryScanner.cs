namespace SuperScanner.Core.Processes;

/// <summary>
/// Result of inspecting a process's memory layout. We look for executable memory
/// that isn't backed by a file on disk — the hallmark of injected/unpacked code.
/// </summary>
public sealed record MemoryScanResult
{
    /// <summary>Committed private (not file-backed) regions that are BOTH writable and executable (RWX) — the strongest injection signal.</summary>
    public int RwxRegions { get; init; }
    public long RwxBytes { get; init; }

    /// <summary>Committed private executable regions overall (includes RWX). Reported for context; JIT engines use these legitimately.</summary>
    public int ExecutablePrivateRegions { get; init; }
    public long ExecutablePrivateBytes { get; init; }

    public string? Error { get; init; }

    public bool HasInjectionSignal => RwxRegions > 0;
}

/// <summary>
/// Inspects a running process's memory regions for injection signals. Reads only
/// memory metadata (region protection/type) via VirtualQueryEx — it does NOT read
/// the memory contents, and never writes to or injects into any process.
/// Requires elevation to inspect other processes.
/// </summary>
public interface IProcessMemoryScanner
{
    MemoryScanResult Scan(int pid, CancellationToken ct = default);
}

/// <summary>Used where memory inspection isn't available (non-Windows for now).</summary>
public sealed class NullProcessMemoryScanner : IProcessMemoryScanner
{
    public MemoryScanResult Scan(int pid, CancellationToken ct = default) =>
        new() { Error = "memory inspection not implemented on this OS" };
}

public static class ProcessMemoryScannerFactory
{
    public static IProcessMemoryScanner Create()
    {
        if (OperatingSystem.IsWindows()) return new WindowsProcessMemoryScanner();
        if (OperatingSystem.IsLinux()) return new LinuxProcessMemoryScanner();
        if (OperatingSystem.IsMacOS()) return new MacProcessMemoryScanner();
        return new NullProcessMemoryScanner();
    }
}
