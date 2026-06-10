using System.Text.Json;
using System.Text.Json.Serialization;

namespace SuperScanner.Core.AI;

/// <summary>Which backend produces AI explanations. Chosen by the user — no provider is hardcoded.</summary>
public enum AiProvider
{
    None,             // no AI; heuristics only
    OpenAiCompatible, // any /v1/chat/completions endpoint: OpenAI, Ollama, LM Studio, OpenRouter, Groq, Together...
    Anthropic,        // Anthropic Messages API (Claude)
    Cli,              // shell out to any command: claude, ollama, llm, a local script...
}

/// <summary>
/// User-supplied configuration for the AI explainer. Provider-agnostic: pick a
/// provider and fill in the fields it needs. API keys are read from an
/// environment variable (named here) — never stored in this object or on disk.
/// </summary>
public sealed class ExplainerConfig
{
    [JsonConverter(typeof(JsonStringEnumConverter))]
    public AiProvider Provider { get; init; } = AiProvider.None;

    /// <summary>Base URL. OpenAI-compatible: e.g. http://localhost:11434/v1 (Ollama) or https://api.openai.com/v1. Anthropic: defaults to https://api.anthropic.com.</summary>
    public string Endpoint { get; init; } = "";

    /// <summary>Model identifier, e.g. "gpt-4o", "llama3", "claude-opus-4-8".</summary>
    public string Model { get; init; } = "";

    /// <summary>Name of the environment variable holding the API key (e.g. "OPENAI_API_KEY", "ANTHROPIC_API_KEY"). The key itself is never persisted here.</summary>
    public string ApiKeyEnvVar { get; init; } = "";

    /// <summary>CLI provider: the executable to run (e.g. "claude", "ollama").</summary>
    public string CliCommand { get; init; } = "";

    /// <summary>CLI provider: arguments (e.g. ["-p"] for claude, ["run", "llama3"] for ollama). The prompt is piped to stdin.</summary>
    public IReadOnlyList<string> CliArgs { get; init; } = [];

    /// <summary>Whether to include the file's bytes in the prompt (the user opted into full contents). Off = metadata only.</summary>
    public bool IncludeFileContents { get; init; } = true;

    /// <summary>Hard cap on how many bytes of a file are sent, to bound cost and exposure.</summary>
    public long MaxUploadBytes { get; init; } = 256 * 1024;

    public int TimeoutSeconds { get; init; } = 90;

    /// <summary>Resolves the API key from the named environment variable at call time.</summary>
    public string? ResolveApiKey() =>
        string.IsNullOrEmpty(ApiKeyEnvVar) ? null : Environment.GetEnvironmentVariable(ApiKeyEnvVar);

    /// <summary>
    /// Loads config from a JSON file if present, otherwise from SUPERSCANNER_AI_* environment
    /// variables, otherwise returns a disabled (None) config.
    /// </summary>
    public static ExplainerConfig Load(string? jsonPath)
    {
        if (jsonPath is not null && File.Exists(jsonPath))
        {
            var json = File.ReadAllText(jsonPath);
            return JsonSerializer.Deserialize<ExplainerConfig>(json, JsonOptions) ?? new ExplainerConfig();
        }
        return FromEnvironment();
    }

    private static ExplainerConfig FromEnvironment()
    {
        string? provider = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_PROVIDER");
        if (string.IsNullOrWhiteSpace(provider))
            return new ExplainerConfig();

        if (!Enum.TryParse<AiProvider>(provider, ignoreCase: true, out var kind))
            kind = AiProvider.None;

        string? args = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_CLI_ARGS");
        return new ExplainerConfig
        {
            Provider = kind,
            Endpoint = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_ENDPOINT") ?? "",
            Model = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_MODEL") ?? "",
            ApiKeyEnvVar = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_API_KEY_ENV") ?? "",
            CliCommand = Environment.GetEnvironmentVariable("SUPERSCANNER_AI_CLI_COMMAND") ?? "",
            CliArgs = string.IsNullOrWhiteSpace(args)
                ? []
                : args.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
        };
    }

    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };
}
