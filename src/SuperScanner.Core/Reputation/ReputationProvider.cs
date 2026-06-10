namespace SuperScanner.Core.Reputation;

/// <summary>Third-party reputation for a file hash. Provider-agnostic.</summary>
public sealed record ReputationResult
{
    public required string Sha256 { get; init; }

    /// <summary>True if the hash is known to the reputation service at all.</summary>
    public bool Found { get; init; }

    public int Malicious { get; init; }
    public int Suspicious { get; init; }
    public int Harmless { get; init; }
    public int Undetected { get; init; }

    public int EngineCount => Malicious + Suspicious + Harmless + Undetected;

    /// <summary>Any engine flagged it malicious or suspicious.</summary>
    public bool IsMalicious => Malicious > 0 || Suspicious > 0;

    public string? Permalink { get; init; }
}

/// <summary>
/// Looks up a file's reputation by SHA-256. Only the hash is sent to the service —
/// never file contents. Implementations no-op (return null) when not configured.
/// </summary>
public interface IReputationProvider
{
    bool IsConfigured { get; }
    Task<ReputationResult?> LookupAsync(string sha256, CancellationToken ct = default);
}

/// <summary>Used when no reputation service is configured.</summary>
public sealed class NullReputationProvider : IReputationProvider
{
    public bool IsConfigured => false;
    public Task<ReputationResult?> LookupAsync(string sha256, CancellationToken ct = default) =>
        Task.FromResult<ReputationResult?>(null);
}

/// <summary>
/// Builds a reputation provider from configuration. Currently VirusTotal, keyed by
/// the VIRUSTOTAL_API_KEY (or SUPERSCANNER_VT_API_KEY) environment variable.
/// </summary>
public static class ReputationProviderFactory
{
    public static IReputationProvider Create(HttpClient? http = null)
    {
        var key = Environment.GetEnvironmentVariable("VIRUSTOTAL_API_KEY")
                  ?? Environment.GetEnvironmentVariable("SUPERSCANNER_VT_API_KEY");

        return string.IsNullOrWhiteSpace(key)
            ? new NullReputationProvider()
            : new VirusTotalReputationProvider(http ?? new HttpClient(), key);
    }
}
