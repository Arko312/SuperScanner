namespace SuperScanner.Core.Analysis;

/// <summary>A named NTFS alternate data stream attached to a file (hidden data).</summary>
public sealed record AdsInfo(string Name, long Size);

/// <summary>
/// Lists a file's NTFS alternate data streams — a classic spot to hide payloads
/// "behind" an innocent-looking file. The benign mark-of-the-web stream
/// (Zone.Identifier) is filtered out by implementations.
/// </summary>
public interface IAlternateDataStreamReader
{
    IReadOnlyList<AdsInfo> List(string path);
}

/// <summary>No-op for non-NTFS / non-Windows systems.</summary>
public sealed class NullAlternateDataStreamReader : IAlternateDataStreamReader
{
    public IReadOnlyList<AdsInfo> List(string path) => [];
}

public static class AlternateDataStreamReaderFactory
{
    public static IAlternateDataStreamReader Create() =>
        OperatingSystem.IsWindows() ? new WindowsAlternateDataStreamReader() : new NullAlternateDataStreamReader();
}
