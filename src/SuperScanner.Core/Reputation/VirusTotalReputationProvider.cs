using System.Text.Json;

namespace SuperScanner.Core.Reputation;

/// <summary>
/// VirusTotal v3 reputation lookup by SHA-256 (GET /api/v3/files/{hash}). Sends
/// only the hash — never file contents. Self-throttles to stay within the API's
/// rate limit (the free tier allows ~4 requests/minute), so lookups are serialized
/// and spaced out.
/// </summary>
public sealed class VirusTotalReputationProvider : IReputationProvider
{
    private readonly HttpClient _http;
    private readonly string _apiKey;
    private readonly TimeSpan _minInterval;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private DateTime _lastCallUtc = DateTime.MinValue;

    public VirusTotalReputationProvider(HttpClient http, string apiKey, int requestsPerMinute = 4)
    {
        _http = http;
        _apiKey = apiKey;
        _minInterval = TimeSpan.FromSeconds(60.0 / Math.Max(1, requestsPerMinute));
    }

    public bool IsConfigured => true;

    public async Task<ReputationResult?> LookupAsync(string sha256, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // Space requests apart to respect the rate limit.
            var wait = _minInterval - (DateTime.UtcNow - _lastCallUtc);
            if (wait > TimeSpan.Zero) await Task.Delay(wait, ct).ConfigureAwait(false);

            using var request = new HttpRequestMessage(HttpMethod.Get,
                $"https://www.virustotal.com/api/v3/files/{sha256}");
            request.Headers.Add("x-apikey", _apiKey);

            using var response = await _http.SendAsync(request, ct).ConfigureAwait(false);
            _lastCallUtc = DateTime.UtcNow;

            if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
                return new ReputationResult { Sha256 = sha256, Found = false };
            if (!response.IsSuccessStatusCode)
                return null; // 401 invalid key, 429 rate limited, etc. — treat as "unknown".

            await using var stream = await response.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
            using var doc = await JsonDocument.ParseAsync(stream, cancellationToken: ct).ConfigureAwait(false);

            var stats = doc.RootElement
                .GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
            int Stat(string name) => stats.TryGetProperty(name, out var v) ? v.GetInt32() : 0;

            return new ReputationResult
            {
                Sha256 = sha256,
                Found = true,
                Malicious = Stat("malicious"),
                Suspicious = Stat("suspicious"),
                Harmless = Stat("harmless"),
                Undetected = Stat("undetected"),
                Permalink = $"https://www.virustotal.com/gui/file/{sha256}",
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }
        finally
        {
            _gate.Release();
        }
    }
}
