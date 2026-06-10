using System.Runtime.Versioning;
using SuperScanner.Core.Parsing;

namespace SuperScanner.Core.Processes;

/// <summary>
/// Linux memory inspection via /proc/&lt;pid&gt;/maps (metadata only — does not read
/// memory contents). Flags executable memory regions that are PRIVATE and NOT
/// backed by a file on disk (anonymous), especially writable+executable ones —
/// the Linux equivalent of injected/unpacked code. Reading another process's maps
/// requires root (or matching uid + permissive ptrace_scope). Read-only.
/// </summary>
[SupportedOSPlatform("linux")]
public sealed class LinuxProcessMemoryScanner : IProcessMemoryScanner
{
    public MemoryScanResult Scan(int pid, CancellationToken ct = default)
    {
        var mapsPath = $"/proc/{pid}/maps";
        if (!File.Exists(mapsPath))
            return new MemoryScanResult { Error = "process not found or /proc unavailable" };

        try
        {
            int rwx = 0, exec = 0;
            long rwxBytes = 0, execBytes = 0;

            foreach (var line in File.ReadLines(mapsPath))
            {
                if (ct.IsCancellationRequested) break;

                var region = MapsParser.Parse(line);
                if (region is not { } r || !MapsParser.IsAnonymousExecutable(r)) continue;

                // Executable + private + not file-backed = anonymous executable code.
                exec++;
                execBytes += r.Size;
                if (r.Writable)
                {
                    rwx++;
                    rwxBytes += r.Size;
                }
            }

            return new MemoryScanResult
            {
                RwxRegions = rwx,
                RwxBytes = rwxBytes,
                ExecutablePrivateRegions = exec,
                ExecutablePrivateBytes = execBytes,
            };
        }
        catch (UnauthorizedAccessException)
        {
            return new MemoryScanResult { Error = "permission denied (run as root to inspect this process)" };
        }
        catch (Exception ex)
        {
            return new MemoryScanResult { Error = ex.Message };
        }
    }
}
