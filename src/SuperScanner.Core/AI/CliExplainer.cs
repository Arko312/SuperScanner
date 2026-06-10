using System.Diagnostics;
using System.Text;
using SuperScanner.Core.Classification;

namespace SuperScanner.Core.AI;

/// <summary>
/// Runs any command-line tool as the AI backend. The combined system+user prompt
/// is piped to the command's stdin and the response is read from stdout. Works
/// with any CLI that follows that convention, e.g.:
///   • claude     args: ["-p"]            (Claude Code, reads prompt from stdin)
///   • ollama     args: ["run", "llama3"]
///   • llm        args: []                (simonw/llm)
///   • a custom script of your own
/// No provider lock-in — whatever the user has installed.
/// </summary>
public sealed class CliExplainer(ExplainerConfig config) : IThreatExplainer
{
    public async Task<string> ExplainAsync(ScanFinding finding, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(config.CliCommand))
            return "[AI error] No CLI command configured (set CliCommand).";

        var (text, base64) = config.IncludeFileContents
            ? PromptBuilder.ReadContents(finding, config.MaxUploadBytes)
            : (null, null);

        string prompt = PromptBuilder.SystemPrompt + "\n\n" +
                        PromptBuilder.BuildUserPrompt(finding, text, base64);

        var psi = new ProcessStartInfo
        {
            FileName = config.CliCommand,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var arg in config.CliArgs)
            psi.ArgumentList.Add(arg);

        using var process = new Process { StartInfo = psi };
        try
        {
            process.Start();
        }
        catch (Exception ex)
        {
            return $"[AI error] Failed to launch '{config.CliCommand}': {ex.Message}";
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(config.TimeoutSeconds));

        await process.StandardInput.WriteAsync(prompt.AsMemory(), cts.Token).ConfigureAwait(false);
        process.StandardInput.Close();

        var stdoutTask = process.StandardOutput.ReadToEndAsync(cts.Token);
        var stderrTask = process.StandardError.ReadToEndAsync(cts.Token);

        try
        {
            await process.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { /* best effort */ }
            return $"[AI error] '{config.CliCommand}' timed out after {config.TimeoutSeconds}s.";
        }

        string stdout = (await stdoutTask.ConfigureAwait(false)).Trim();
        if (stdout.Length > 0) return stdout;

        string stderr = (await stderrTask.ConfigureAwait(false)).Trim();
        return stderr.Length > 0 ? $"[AI error] {stderr}" : "[AI returned no output]";
    }
}
