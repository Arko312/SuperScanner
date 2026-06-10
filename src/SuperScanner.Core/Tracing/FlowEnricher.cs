using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace SuperScanner.Core.Tracing;

/// <summary>Adds descriptive metadata (host name, country, owner) to a flow. Read-only.</summary>
public interface IFlowEnricher
{
    Task<NetworkFlow> EnrichAsync(NetworkFlow flow, CancellationToken ct = default);
}

/// <summary>No enrichment — returns the flow unchanged. Used when the user opts out of external lookups.</summary>
public sealed class NullFlowEnricher : IFlowEnricher
{
    public Task<NetworkFlow> EnrichAsync(NetworkFlow flow, CancellationToken ct = default) =>
        Task.FromResult(flow);
}

/// <summary>
/// Enriches a flow's remote endpoint using public, read-only lookups:
///   • reverse DNS (PTR) for the host name,
///   • RDAP (rdap.org) for the registered country and owning organization.
///
/// These queries go to public DNS resolvers and the RDAP registry — NOT to the
/// discovered server itself. The traced host is never contacted. Results are
/// cached per-IP. Private/loopback addresses are skipped.
/// </summary>
public sealed class RdapFlowEnricher(HttpClient http) : IFlowEnricher
{
    private readonly ConcurrentDictionary<string, Task<string?>> _dnsCache = new();
    private readonly ConcurrentDictionary<string, Task<(string? Country, string? Owner)>> _rdapCache = new();

    public async Task<NetworkFlow> EnrichAsync(NetworkFlow flow, CancellationToken ct = default)
    {
        if (!IPAddress.TryParse(flow.RemoteAddress, out var ip) || IsPrivate(ip))
            return flow;

        var hostTask = _dnsCache.GetOrAdd(flow.RemoteAddress, addr => ReverseDnsAsync(addr));
        var rdapTask = _rdapCache.GetOrAdd(flow.RemoteAddress, addr => RdapAsync(addr, ct));

        string? host = await hostTask.ConfigureAwait(false);
        var (country, owner) = await rdapTask.ConfigureAwait(false);

        return flow with { RemoteHost = host, Country = country, Owner = owner };
    }

    private static async Task<string?> ReverseDnsAsync(string ip)
    {
        try
        {
            if (!IPAddress.TryParse(ip, out var addr)) return null;
            var lookup = Dns.GetHostEntryAsync(addr);
            var done = await Task.WhenAny(lookup, Task.Delay(3000)).ConfigureAwait(false);
            return done == lookup && lookup.IsCompletedSuccessfully ? lookup.Result.HostName : null;
        }
        catch
        {
            return null;
        }
    }

    private async Task<(string? Country, string? Owner)> RdapAsync(string ip, CancellationToken ct)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(5));

            using var resp = await http.GetAsync($"https://rdap.org/ip/{ip}", cts.Token).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode) return (null, null);

            await using var stream = await resp.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: cts.Token).ConfigureAwait(false);

            string? country = doc.RootElement.TryGetProperty("country", out var c) ? c.GetString() : null;
            string? owner = ExtractOwner(doc.RootElement) ?? (doc.RootElement.TryGetProperty("name", out var n) ? n.GetString() : null);
            return (country, owner);
        }
        catch
        {
            return (null, null);
        }
    }

    /// <summary>Pulls the org name out of the first entity's vCard "fn" field, if present.</summary>
    private static string? ExtractOwner(JsonElement root)
    {
        if (!root.TryGetProperty("entities", out var entities) || entities.ValueKind != JsonValueKind.Array)
            return null;

        foreach (var entity in entities.EnumerateArray())
        {
            if (!entity.TryGetProperty("vcardArray", out var vcard)
                || vcard.ValueKind != JsonValueKind.Array || vcard.GetArrayLength() < 2)
                continue;

            foreach (var field in vcard[1].EnumerateArray())
            {
                if (field.ValueKind == JsonValueKind.Array && field.GetArrayLength() >= 4
                    && field[0].GetString() == "fn")
                {
                    var name = field[3].GetString();
                    if (!string.IsNullOrWhiteSpace(name)) return name;
                }
            }
        }
        return null;
    }

    private static bool IsPrivate(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254); // link-local
        }
        // IPv6 unique-local (fc00::/7) and link-local (fe80::/10)
        var bytes = ip.GetAddressBytes();
        return (bytes[0] & 0xFE) == 0xFC || (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80);
    }
}
