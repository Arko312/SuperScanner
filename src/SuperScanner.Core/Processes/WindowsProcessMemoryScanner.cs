using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SuperScanner.Core.Processes;

/// <summary>
/// Region-based memory inspection. Walks a process's address space with
/// VirtualQueryEx (metadata only — does NOT read memory contents) and counts
/// committed PRIVATE (non-file-backed) regions that are executable, especially
/// those that are also writable (RWX) — the classic signature of injected
/// shellcode or code unpacked at runtime. Read-only and cancellation-aware.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsProcessMemoryScanner : IProcessMemoryScanner
{
    public MemoryScanResult Scan(int pid, CancellationToken ct = default)
    {
        IntPtr handle = OpenProcess(PROCESS_QUERY_INFORMATION, false, pid);
        if (handle == IntPtr.Zero)
            return new MemoryScanResult { Error = "access denied (run as admin to inspect this process)" };

        try
        {
            int rwxRegions = 0, execRegions = 0;
            long rwxBytes = 0, execBytes = 0;
            ulong address = 0;
            int infoSize = Marshal.SizeOf<MemoryBasicInformation>();

            while (VirtualQueryEx(handle, (IntPtr)address, out var mbi, (uint)infoSize) != 0)
            {
                if (ct.IsCancellationRequested) break;

                ulong regionSize = (ulong)mbi.RegionSize;
                if (regionSize == 0) break;

                bool committed = mbi.State == MEM_COMMIT;
                bool isPrivate = mbi.Type == MEM_PRIVATE;            // not backed by a mapped image/file
                bool executable = (mbi.Protect & EXECUTE_ANY) != 0
                                  && (mbi.Protect & PAGE_GUARD) == 0;
                bool writableExec = (mbi.Protect & EXECUTE_WRITABLE) != 0;

                if (committed && isPrivate && executable)
                {
                    execRegions++;
                    execBytes += (long)regionSize;
                    if (writableExec)
                    {
                        rwxRegions++;
                        rwxBytes += (long)regionSize;
                    }
                }

                ulong next = address + regionSize;
                if (next <= address) break; // overflow / end of address space
                address = next;
            }

            return new MemoryScanResult
            {
                RwxRegions = rwxRegions,
                RwxBytes = rwxBytes,
                ExecutablePrivateRegions = execRegions,
                ExecutablePrivateBytes = execBytes,
            };
        }
        catch (Exception ex)
        {
            return new MemoryScanResult { Error = ex.Message };
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint PAGE_GUARD = 0x100;
    private const uint EXECUTE_ANY = 0x10 | 0x20 | 0x40 | 0x80;  // EXECUTE, EXECUTE_READ, EXECUTE_READWRITE, EXECUTE_WRITECOPY
    private const uint EXECUTE_WRITABLE = 0x40 | 0x80;            // EXECUTE_READWRITE, EXECUTE_WRITECOPY

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr handle, IntPtr address,
        out MemoryBasicInformation buffer, uint length);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public ulong BaseAddress;
        public ulong AllocationBase;
        public uint AllocationProtect;
        public uint Alignment1;
        public ulong RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
        public uint Alignment2;
    }
}
