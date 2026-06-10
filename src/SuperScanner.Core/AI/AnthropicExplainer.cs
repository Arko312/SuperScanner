using System.Text;
using System.Text.Json;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.AI;

/// <summary>
/// Talks to the Anthropic Messages API (Claude). Uses the documented wire format:
/// POST {endpoint}/v1/messages with the x-api-key and anthropic-version headers.
/// Default model is claude-opus-4-8 if none is configured.
///
/// (This is a dependency-free HTTP client so the Core stays provider-neutral and
/// offline-buildable. If you prefer, swap this for the official `Anthropic` NuGet SDK.)
/// </summary>
public sealed class AnthropicExplainer(ExplainerConfig config, HttpClient http) : IThreatExplainer
{
    private const string DefaultEndpoint = "https://api.anthropic.com";
    private const string DefaultModel = "claude-opus-4-8";
    private const string AnthropicVersion = "2023-06-01";

    public async Task<string> ExplainAsync(ScanFinding finding, CancellationToken ct = default)
    {
        var (text, base64) = config.IncludeFileContents
            ? PromptBuilder.ReadContents(finding, config.MaxUploadBytes)
            : (null, null);

        var body = new
        {
            model = string.IsNullOrWhiteSpace(config.Model) ? DefaultModel : config.Model,
            max_tokens = 1024,
            system = PromptBuilder.SystemPrompt,
            messages = new object[]
            {
                new { role = "user", content = PromptBuilder.BuildUserPrompt(finding, text, base64) },
            },
        };

        var baseUrl = string.IsNullOrWhiteSpace(config.Endpoint) ? DefaultEndpoint : config.Endpoint.TrimEnd('/');
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/v1/messages")
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"),
        };

        var key = config.ResolveApiKey();
        if (string.IsNullOrEmpty(key))
            return "[AI error] No API key found. Set the environment variable named in ApiKeyEnvVar (e.g. ANTHROPIC_API_KEY).";

        request.Headers.Add("x-api-key", key);
        request.Headers.Add("anthropic-version", AnthropicVersion);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(config.TimeoutSeconds));

        using var response = await http.SendAsync(request, cts.Token).ConfigureAwait(false);
        var payload = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            return $"[AI error {(int)response.StatusCode}] {Truncate(payload, 500)}";

        using var doc = JsonDocument.Parse(payload);
        var sb = new StringBuilder();
        foreach (var block in doc.RootElement.GetProperty("content").EnumerateArray())
        {
            if (block.TryGetProperty("type", out var t) && t.GetString() == "text"
                && block.TryGetProperty("text", out var txt))
            {
                sb.Append(txt.GetString());
            }
        }

        var result = sb.ToString().Trim();
        return result.Length > 0 ? result : "[AI returned an empty response]";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
