using System.Globalization;

namespace SuperScanner.Core.Parsing;

/// <summary>
/// Pure parser for /proc/&lt;pid&gt;/maps lines. Platform-agnostic and side-effect-free
/// so it can be unit-tested anywhere.
/// </summary>
public static class MapsParser
{
    public readonly record struct MapsRegion(bool Executable, bool Writable, bool Private, bool FileBacked, long Size);

    /// <summary>Parses one maps line; returns null for blank/malformed lines.</summary>
    public static MapsRegion? Parse(string line)
    {
        if (string.IsNullOrWhiteSpace(line)) return null;

        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 5) return null;

        var perms = parts[1];
        if (perms.Length < 4) return null;

        bool executable = perms[2] == 'x';
        bool writable = perms[1] == 'w';
        bool isPrivate = perms[3] == 'p';

        string? pathname = parts.Length >= 6 ? parts[5] : null;
        bool fileBacked = pathname is not null && pathname.StartsWith('/');

        return new MapsRegion(executable, writable, isPrivate, fileBacked, RegionSize(parts[0]));
    }

    /// <summary>True if the region is the injection signal: executable, private, not file-backed.</summary>
    public static bool IsAnonymousExecutable(MapsRegion r) => r.Executable && r.Private && !r.FileBacked;

    public static long RegionSize(string range)
    {
        int dash = range.IndexOf('-');
        if (dash < 0) return 0;
        if (ulong.TryParse(range.AsSpan(0, dash), NumberStyles.HexNumber, null, out var start)
            && ulong.TryParse(range.AsSpan(dash + 1), NumberStyles.HexNumber, null, out var end)
            && end > start)
            return (long)(end - start);
        return 0;
    }
}
