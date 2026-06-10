using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SuperScanner.Core.Analysis;

/// <summary>Enumerates NTFS alternate data streams via FindFirstStreamW. Read-only.</summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsAlternateDataStreamReader : IAlternateDataStreamReader
{
    public IReadOnlyList<AdsInfo> List(string path)
    {
        IntPtr handle = FindFirstStreamW(path, StreamInfoStandard, out var data, 0);
        if (handle == InvalidHandle)
            return [];

        var streams = new List<AdsInfo>();
        try
        {
            do
            {
                // cStreamName looks like "::$DATA" (default) or ":Name:$DATA" (alternate).
                var parts = data.cStreamName.Split(':');
                if (parts.Length < 2) continue;
                var name = parts[1];

                if (name.Length == 0) continue;                       // default stream
                if (name.Equals("Zone.Identifier", StringComparison.OrdinalIgnoreCase)) continue; // benign MOTW

                streams.Add(new AdsInfo(name, data.StreamSize));
            }
            while (FindNextStreamW(handle, out data));
        }
        finally
        {
            FindClose(handle);
        }
        return streams;
    }

    private const int StreamInfoStandard = 0;
    private static readonly IntPtr InvalidHandle = new(-1);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string fileName, int infoLevel,
        out Win32FindStreamData data, uint flags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextStreamW(IntPtr handle, out Win32FindStreamData data);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr handle);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Win32FindStreamData
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] // MAX_PATH + 36
        public string cStreamName;
    }
}
