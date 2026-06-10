namespace SuperScanner.Core.AI;

/// <summary>
/// Builds the right <see cref="IThreatExplainer"/> for the user's chosen provider.
/// This is the single place that maps configuration → implementation; nothing
/// else in the app needs to know which backend is in use.
/// </summary>
public static class ExplainerFactory
{
    public static IThreatExplainer Create(ExplainerConfig config, HttpClient? http = null)
    {
        return config.Provider switch
        {
            AiProvider.OpenAiCompatible => new OpenAiCompatibleExplainer(config, http ?? Shared),
            AiProvider.Anthropic => new AnthropicExplainer(config, http ?? Shared),
            AiProvider.Cli => new CliExplainer(config),
            _ => new NullThreatExplainer(),
        };
    }

    private static readonly HttpClient Shared = new();
}
