using System.Security.Cryptography;

namespace SuperScanner.Core.Analysis;

/// <summary>
/// Gathers objective facts about a file: SHA-256, Shannon entropy, executable
/// format, and printable strings. Fully cross-platform — relies only on byte
/// content, never on OS-specific APIs.
///
/// Performance: reads at most <see cref="SampleBytes"/> ONCE per file and derives
/// everything (hash, entropy, strings, format) from that single buffer. It does
/// NOT read entire files — full-file hashing of every file is what made the first
/// version unusably slow on large trees, and the classifier doesn't need it.
/// </summary>
public sealed class FileAnalyzer(ISignatureVerifier? signatureVerifier = null)
{
    private const int StringMinLength = 5;
    private const int MaxStrings = 256;

    /// <summary>Bytes read from the start of each file. Plenty for entropy/strings/format heuristics.</summary>
    private const int SampleBytes = 1 * 1024 * 1024; // 1 MiB

    private readonly ISignatureVerifier _signatureVerifier = signatureVerifier ?? SignatureVerifierFactory.Create();
    private readonly IAlternateDataStreamReader _adsReader = AlternateDataStreamReaderFactory.Create();

    public async Task<FileAnalysis> AnalyzeAsync(string path, CancellationToken ct = default)
    {
        try
        {
            long size = new FileInfo(path).Length;
            int sampleLen = (int)Math.Min(size, SampleBytes);
            byte[] sample = sampleLen > 0
                ? await ReadPrefixAsync(path, sampleLen, ct).ConfigureAwait(false)
                : [];

            var format = DetectFormat(sample);

            // Verify the signature/trust of native executables: PE on Windows
            // (Authenticode), ELF on Linux (package ownership), Mach-O on macOS (codesign).
            var signature = SignatureStatus.Unknown;
            string? signer = null;
            if (format is ExecutableFormat.PE or ExecutableFormat.ELF or ExecutableFormat.MachO)
            {
                ct.ThrowIfCancellationRequested(); // don't start a slow verify after Stop
                (signature, signer) = _signatureVerifier.Verify(path);
            }

            return new FileAnalysis
            {
                Path = path,
                Size = size,
                Sha256 = Convert.ToHexStringLower(SHA256.HashData(sample)),
                HashIsPartial = size > sample.Length,
                Format = format,
                Entropy = ShannonEntropy(sample),
                Strings = ExtractStrings(sample),
                Signature = signature,
                Signer = signer,
                AlternateStreams = _adsReader.List(path),
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new FileAnalysis { Path = path, Error = ex.Message };
        }
    }

    private static async Task<byte[]> ReadPrefixAsync(string path, int count, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite,
            bufferSize: 1 << 16, useAsync: true);
        var buffer = new byte[count];
        int read = await fs.ReadAtLeastAsync(buffer, count, throwOnEndOfStream: false, ct).ConfigureAwait(false);
        return read == count ? buffer : buffer[..read];
    }

    internal static ExecutableFormat DetectFormat(ReadOnlySpan<byte> b)
    {
        if (b.Length >= 2 && b[0] == 0x4D && b[1] == 0x5A) return ExecutableFormat.PE;   // "MZ"
        if (b.Length >= 4 && b[0] == 0x7F && b[1] == (byte)'E' && b[2] == (byte)'L' && b[3] == (byte)'F')
            return ExecutableFormat.ELF;
        if (b.Length >= 4)
        {
            uint magic = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
            if (magic is 0xFEEDFACE or 0xFEEDFACF or 0xCEFAEDFE or 0xCFFAEDFE or 0xCAFEBABE or 0xBEBAFECA)
                return ExecutableFormat.MachO;
        }
        if (b.Length >= 2 && b[0] == (byte)'#' && b[1] == (byte)'!') return ExecutableFormat.Script;
        return ExecutableFormat.None;
    }

    internal static double ShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> freq = stackalloc int[256];
        foreach (byte v in data) freq[v]++;

        double entropy = 0;
        double len = data.Length;
        foreach (int count in freq)
        {
            if (count == 0) continue;
            double p = count / len;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    internal static List<string> ExtractStrings(ReadOnlySpan<byte> data)
    {
        var result = new List<string>();
        var current = new List<byte>(64);

        foreach (byte b in data)
        {
            bool printable = b is >= 0x20 and <= 0x7E;
            if (printable)
            {
                current.Add(b);
            }
            else
            {
                if (current.Count >= StringMinLength)
                {
                    result.Add(System.Text.Encoding.ASCII.GetString(current.ToArray()));
                    if (result.Count >= MaxStrings) break;
                }
                current.Clear();
            }
        }
        if (current.Count >= StringMinLength && result.Count < MaxStrings)
            result.Add(System.Text.Encoding.ASCII.GetString(current.ToArray()));

        return result;
    }
}
