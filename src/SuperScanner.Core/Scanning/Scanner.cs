using System.Runtime.CompilerServices;
using System.Threading.Channels;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Consent;

namespace SuperScanner.Core.Scanning;

/// <summary>
/// Orchestrates a scan: enforces consent, walks the tree (pruning excluded
/// directories), analyzes files in parallel, and classifies them. Findings are
/// streamed as they are produced so a UI can render progress live, and the whole
/// scan is cancellable.
/// </summary>
public sealed class Scanner(ConsentManager consent, FileAnalyzer analyzer, IClassifier classifier)
{
    /// <summary>Raised (from worker threads) as each finding is produced.</summary>
    public event Action<ScanFinding>? FindingProduced;

    public async IAsyncEnumerable<ScanFinding> ScanAsync(
        ScanOptions options,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        // The gate: no enumeration, no reads, until consent is confirmed.
        consent.EnsureAllowed(options.RequiredConsent);

        var channel = Channel.CreateBounded<ScanFinding>(new BoundedChannelOptions(2048)
        {
            FullMode = BoundedChannelFullMode.Wait,
            SingleReader = true,
        });

        // Producer: walk + analyze in parallel, write findings into the channel.
        var producer = Task.Run(async () =>
        {
            try
            {
                var parallelOptions = new ParallelOptions
                {
                    MaxDegreeOfParallelism = Math.Max(1, options.MaxConcurrency),
                    CancellationToken = ct,
                };

                await Parallel.ForEachAsync(EnumerateFilesSafe(options.RootPath, options), parallelOptions,
                    async (path, token) =>
                    {
                        var finding = await AnalyzeOneAsync(path, options, token).ConfigureAwait(false);
                        FindingProduced?.Invoke(finding);
                        await channel.Writer.WriteAsync(finding, token).ConfigureAwait(false);
                    }).ConfigureAwait(false);
            }
            finally
            {
                channel.Writer.Complete();
            }
        }, ct);

        await foreach (var finding in channel.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            yield return finding;

        // Surface cancellation / unexpected producer faults to the caller.
        await producer.ConfigureAwait(false);
    }

    private async Task<ScanFinding> AnalyzeOneAsync(string path, ScanOptions options, CancellationToken ct)
    {
        FileAnalysis analysis;
        try
        {
            long size = new FileInfo(path).Length;
            if (size > options.MaxFileSize)
            {
                analysis = new FileAnalysis
                {
                    Path = path,
                    Size = size,
                    Error = $"Skipped deep analysis: exceeds {options.MaxFileSize} bytes",
                };
            }
            else
            {
                analysis = await analyzer.AnalyzeAsync(path, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            analysis = new FileAnalysis { Path = path, Error = ex.Message };
        }

        return classifier.Classify(analysis);
    }

    /// <summary>
    /// Manual recursive walk so we can PRUNE excluded directories and reparse
    /// points (the built-in EnumerateFiles can't skip subtrees mid-walk).
    /// Inaccessible directories are skipped rather than aborting the scan.
    /// </summary>
    private static IEnumerable<string> EnumerateFilesSafe(string root, ScanOptions options)
    {
        var stack = new Stack<string>();
        stack.Push(root);

        while (stack.Count > 0)
        {
            string dir = stack.Pop();

            string[] subdirs;
            try { subdirs = Directory.GetDirectories(dir); }
            catch { subdirs = []; }

            foreach (var sub in subdirs)
            {
                var name = Path.GetFileName(sub);
                if (options.ExcludedDirNames.Contains(name)) continue;

                if (!options.FollowSymlinks)
                {
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }
                }
                stack.Push(sub);
            }

            string[] files;
            try { files = Directory.GetFiles(dir); }
            catch { continue; }

            foreach (var file in files)
                yield return file;
        }
    }
}
