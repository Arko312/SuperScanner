using System.Security.Cryptography;

namespace SuperScanner.Core.Analysis;

/// <summary>
/// Computes the FULL-file SHA-256 (the real digest, not the sampled one
/// <see cref="FileAnalyzer"/> produces for speed). Used for reputation lookups,
/// where the whole-file hash is required to match VirusTotal's index.
/// </summary>
public static class FileHash
{
    public static async Task<string?> Sha256Async(string path, CancellationToken ct = default)
    {
        try
        {
            await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite,
                bufferSize: 1 << 20, useAsync: true);
            byte[] hash = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
            return Convert.ToHexStringLower(hash);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }
}
