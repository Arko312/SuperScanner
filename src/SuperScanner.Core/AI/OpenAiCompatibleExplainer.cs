using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.AI;

/// <summary>
/// Talks to any OpenAI-compatible <c>/chat/completions</c> endpoint. This covers a
/// huge range of backends with no provider-specific code: OpenAI, Azure OpenAI,
/// OpenRouter, Groq, Together, and local servers like Ollama and LM Studio.
/// </summary>
public sealed class OpenAiCompatibleExplainer(ExplainerConfig config, HttpClient http) : IThreatExplainer
{
    public async Task<string> ExplainAsync(ScanFinding finding, CancellationToken ct = default)
    {
        var (text, base64) = config.IncludeFileContents
            ? PromptBuilder.ReadContents(finding, config.MaxUploadBytes)
            : (null, null);

        var body = new
        {
            model = config.Model,
            max_tokens = 1024,
            messages = new object[]
            {
                new { role = "system", content = PromptBuilder.SystemPrompt },
                new { role = "user", content = PromptBuilder.BuildUserPrompt(finding, text, base64) },
            },
        };

        var url = $"{config.Endpoint.TrimEnd('/')}/chat/completions";
        using var request = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json"),
        };

        var key = config.ResolveApiKey();
        if (!string.IsNullOrEmpty(key))
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", key);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(config.TimeoutSeconds));

        using var response = await http.SendAsync(request, cts.Token).ConfigureAwait(false);
        var payload = await response.Content.ReadAsStringAsync(cts.Token).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
            return $"[AI error {(int)response.StatusCode}] {Truncate(payload, 500)}";

        using var doc = JsonDocument.Parse(payload);
        var content = doc.RootElement
            .GetProperty("choices")[0]
            .GetProperty("message")
            .GetProperty("content")
            .GetString();

        return content?.Trim() ?? "[AI returned an empty response]";
    }

    private static string Truncate(string s, int max) => s.Length <= max ? s : s[..max] + "…";
}
