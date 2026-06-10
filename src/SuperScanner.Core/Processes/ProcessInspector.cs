using System.Diagnostics;
using System.Runtime.CompilerServices;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.Processes;

/// <summary>
/// Inspects running processes: classifies each one's on-disk image, flags
/// unsigned/untrusted loaded modules (a code-injection hint), and — when enabled
/// — scans the process's live memory for malicious indicators. Read-only.
/// </summary>
public sealed class ProcessInspector(
    FileAnalyzer analyzer,
    IClassifier classifier,
    ISignatureVerifier verifier,
    IProcessMemoryScanner memoryScanner)
{
    // Caches keyed by file path — the same image (svchost, chrome) backs many
    // processes, and modules like ntdll load into nearly all of them. Without this,
    // inspection does tens of thousands of redundant signature verifications.
    private readonly Dictionary<string, (SignatureStatus Status, string? Signer)> _sigCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (Severity Severity, List<string> Reasons, SignatureStatus Sig, string? Signer)> _imageCache = new(StringComparer.OrdinalIgnoreCase);

    public async IAsyncEnumerable<ProcessFinding> InspectAsync(
        bool scanMemory,
        [EnumeratorCancellation] CancellationToken ct = default)
    {
        foreach (var proc in Process.GetProcesses())
        {
            ct.ThrowIfCancellationRequested();

            ProcessFinding finding;
            try
            {
                finding = await InspectOneAsync(proc, scanMemory, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                proc.Dispose();
                throw;
            }
            catch (Exception ex)
            {
                finding = new ProcessFinding { Pid = TryId(proc), Name = TryName(proc), Error = ex.Message };
            }

            proc.Dispose();
            yield return finding;
        }
    }

    private async Task<ProcessFinding> InspectOneAsync(Process proc, bool scanMemory, CancellationToken ct)
    {
        int pid = proc.Id;
        string name = proc.ProcessName;
        string? imagePath = null;
        string? error = null;

        try { imagePath = proc.MainModule?.FileName; }
        catch (Exception ex) { error = $"image path unavailable ({ex.GetType().Name} — may need admin)"; }

        var imageReasons = new List<string>();
        var signature = SignatureStatus.Unknown;
        string? signer = null;
        var severity = Severity.Clean;

        if (imagePath is not null)
        {
            if (!_imageCache.TryGetValue(imagePath, out var img))
            {
                var analysis = await analyzer.AnalyzeAsync(imagePath, ct).ConfigureAwait(false);
                var finding = classifier.Classify(analysis);
                img = (finding.Severity, finding.Reasons.ToList(), analysis.Signature, analysis.Signer);
                _imageCache[imagePath] = img;
            }
            imageReasons.AddRange(img.Reasons);
            signature = img.Sig;
            signer = img.Signer;
            severity = img.Severity;
        }

        // Loaded modules: the injection signal is an unsigned/bad module loaded from
        // OUTSIDE the app's own folder and outside system dirs (e.g. a DLL dropped in
        // %TEMP% and loaded into a process). A program's own bundled native modules
        // (.node, .pyd, app DLLs) are unsigned-but-normal, so we skip the app's own
        // tree and the system dirs — which also avoids verifying thousands of shared
        // system DLLs, keeping this fast.
        string? imageDir = imagePath is not null ? Path.GetDirectoryName(imagePath) : null;
        var suspiciousModules = new List<string>();
        try
        {
            foreach (ProcessModule module in proc.Modules)
            {
                ct.ThrowIfCancellationRequested();
                var mp = module.FileName;
                if (string.IsNullOrEmpty(mp)) continue;
                if (InSystemDir(mp) || UnderDir(mp, imageDir)) continue;

                if (!_sigCache.TryGetValue(mp, out var sig))
                {
                    sig = verifier.Verify(mp);
                    _sigCache[mp] = sig;
                }
                if (sig.Status == SignatureStatus.SignedUntrusted)
                    suspiciousModules.Add($"{Path.GetFileName(mp)} (invalid signature)");
                else if (sig.Status == SignatureStatus.Unsigned)
                    suspiciousModules.Add($"{Path.GetFileName(mp)} (unsigned, from {Path.GetDirectoryName(mp)})");

                if (suspiciousModules.Count >= 20) break;
            }
        }
        catch { /* modules often unavailable without admin / on bitness mismatch */ }

        var memoryMatches = new List<string>();
        if (scanMemory)
        {
            var mem = memoryScanner.Scan(pid, ct);
            if (mem.RwxRegions > 0)
            {
                memoryMatches.Add(
                    $"Executable + writable private memory: {mem.RwxRegions} region(s), {FormatBytes(mem.RwxBytes)} " +
                    "— not backed by any file; possible injected/unpacked code (note: some JIT engines also do this)");
            }
            if (mem.Error is not null && mem.RwxRegions == 0 && error is null)
                error = mem.Error;
        }

        if (suspiciousModules.Count > 0) severity = Max(severity, Severity.Medium);
        // RWX private memory is a real injection signal but JIT engines (browsers,
        // .NET, Java) can produce it legitimately — so flag High only for processes
        // that aren't trusted-signed; Medium for trusted ones.
        if (memoryMatches.Count > 0)
            severity = Max(severity, signature == SignatureStatus.Trusted ? Severity.Medium : Severity.High);

        return new ProcessFinding
        {
            Pid = pid,
            Name = name,
            ImagePath = imagePath,
            ImageSignature = signature,
            Signer = signer,
            ImageReasons = imageReasons,
            SuspiciousModules = suspiciousModules,
            MemoryMatches = memoryMatches,
            Severity = severity,
            Error = error,
        };
    }

    private static Severity Max(Severity a, Severity b) => (Severity)Math.Max((int)a, (int)b);

    private static string FormatBytes(long bytes) => bytes switch
    {
        >= 1 << 20 => $"{bytes / (1 << 20)} MB",
        >= 1 << 10 => $"{bytes / (1 << 10)} KB",
        _ => $"{bytes} B",
    };

    private static bool InSystemDir(string path)
    {
        var p = path.Replace('\\', '/').ToLowerInvariant();
        return p.Contains("/windows/") || p.Contains("/program files")
            || p.StartsWith("/usr/") || p.StartsWith("/lib/") || p.StartsWith("/lib64/")
            || p.StartsWith("/bin/") || p.StartsWith("/sbin/") || p.StartsWith("/system/");
    }

    private static bool UnderDir(string path, string? dir)
    {
        if (string.IsNullOrEmpty(dir)) return false;
        var d = dir.Replace('\\', '/').ToLowerInvariant().TrimEnd('/');
        var p = path.Replace('\\', '/').ToLowerInvariant();
        return p.StartsWith(d + "/", StringComparison.Ordinal);
    }

    private static int TryId(Process p) { try { return p.Id; } catch { return -1; } }
    private static string TryName(Process p) { try { return p.ProcessName; } catch { return "(unknown)"; } }
}
