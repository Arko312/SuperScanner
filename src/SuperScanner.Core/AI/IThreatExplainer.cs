using SuperScanner.Core.Classification;

namespace SuperScanner.Core.AI;

/// <summary>
/// Produces a plain-language explanation of what a flagged file appears to do.
/// Invoked only for severe findings, and only after the user consents to the
/// upload. Implementations are provider-agnostic and selected at runtime by
/// <see cref="ExplainerFactory"/> — see <see cref="OpenAiCompatibleExplainer"/>,
/// <see cref="AnthropicExplainer"/>, and <see cref="CliExplainer"/>.
/// </summary>
public interface IThreatExplainer
{
    Task<string> ExplainAsync(ScanFinding finding, CancellationToken ct = default);
}

/// <summary>Used when no AI provider is configured. Returns the heuristic reasoning only.</summary>
public sealed class NullThreatExplainer : IThreatExplainer
{
    public Task<string> ExplainAsync(ScanFinding finding, CancellationToken ct = default) =>
        Task.FromResult(
            "[AI disabled] No provider configured. Configure one via superscanner.ai.json or " +
            "SUPERSCANNER_AI_* env vars (OpenAI-compatible, Anthropic, or any CLI).");
}
