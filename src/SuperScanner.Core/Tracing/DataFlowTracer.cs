namespace SuperScanner.Core.Tracing;

/// <summary>
/// A single observed outbound connection from this machine. Purely descriptive
/// data captured by passive observation of the local network stack.
/// </summary>
public sealed record NetworkFlow
{
    public required int ProcessId { get; init; }
    public string? ProcessName { get; init; }
    public required string RemoteAddress { get; init; }
    public required int RemotePort { get; init; }
    public string State { get; init; } = "";

    // Enrichment (filled in by reverse-DNS / RDAP / geo lookups — all read-only):
    public string? RemoteHost { get; init; }   // reverse-DNS name
    public string? Country { get; init; }
    public string? Owner { get; init; }         // ASN / org from RDAP/WHOIS
}

/// <summary>
/// Traces where data from this machine is going.
///
/// HARD BOUNDARY — TRACE, NEVER HACK. This component only:
///   • lists outbound connections owned by local processes (read-only),
///   • resolves remote endpoints via public DNS/RDAP/geo lookups.
/// It must NEVER: connect to, probe, scan, or send anything to a discovered
/// server; capture other parties' traffic; or attempt any access to a remote
/// host. It observes the local machine's own connections — nothing more.
/// </summary>
public interface IDataFlowTracer
{
    /// <summary>Snapshot the local machine's current outbound connections.</summary>
    Task<IReadOnlyList<NetworkFlow>> SnapshotAsync(CancellationToken ct = default);
}
