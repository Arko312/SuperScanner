namespace SuperScanner.Core.Tracing;

/// <summary>
/// The default <see cref="IDataFlowTracer"/>: snapshots the local machine's
/// outbound connections via an OS-specific <see cref="IConnectionLister"/>, then
/// optionally enriches each with read-only host/country/owner lookups.
///
/// TRACE, never HACK — see <see cref="IDataFlowTracer"/>. This class observes the
/// local connection table and queries public registries; it never contacts a
/// discovered server.
/// </summary>
public sealed class ActiveConnectionTracer(IConnectionLister lister, IFlowEnricher? enricher = null) : IDataFlowTracer
{
    public static ActiveConnectionTracer Create(IFlowEnricher? enricher = null) =>
        new(ConnectionListerFactory.Create(), enricher);

    public async Task<IReadOnlyList<NetworkFlow>> SnapshotAsync(CancellationToken ct = default)
    {
        var flows = await lister.ListAsync(ct).ConfigureAwait(false);
        if (enricher is null || flows.Count == 0)
            return flows;

        // Enrich concurrently; the enricher caches per-IP so duplicate endpoints
        // only cost one lookup.
        var tasks = flows.Select(f => enricher.EnrichAsync(f, ct));
        return await Task.WhenAll(tasks).ConfigureAwait(false);
    }
}
