using System.ComponentModel;
using System.Windows.Media;
using SuperScanner.Core.Behavior;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Persistence;
using SuperScanner.Core.Processes;
using SuperScanner.Core.Reputation;
using SuperScanner.Core.Tracing;

namespace SuperScanner.Wpf;

/// <summary>Display model for one scan finding. Explanation (AI) and Reputation
/// (VirusTotal) are filled in by post-scan passes, so they raise notifications;
/// a malicious reputation escalates the badge.</summary>
public sealed class FindingVm : INotifyPropertyChanged
{
    public string Path { get; init; } = "";
    public string Detail { get; init; } = "";
    public Severity Severity { get; init; }

    private string _severityText = "";
    public string SeverityText
    {
        get => _severityText;
        private set { _severityText = value; OnChanged(nameof(SeverityText)); }
    }

    private Brush _severityBrush = Brushes.Gray;
    public Brush SeverityBrush
    {
        get => _severityBrush;
        private set { _severityBrush = value; OnChanged(nameof(SeverityBrush)); }
    }

    private string _explanation = "";
    public string Explanation
    {
        get => _explanation;
        set
        {
            if (_explanation == value) return;
            _explanation = value;
            OnChanged(nameof(Explanation));
            OnChanged(nameof(HasExplanation));
        }
    }
    public bool HasExplanation => _explanation.Length > 0;

    private string _reputation = "";
    public string Reputation
    {
        get => _reputation;
        private set
        {
            if (_reputation == value) return;
            _reputation = value;
            OnChanged(nameof(Reputation));
            OnChanged(nameof(HasReputation));
        }
    }
    public bool HasReputation => _reputation.Length > 0;

    public event PropertyChangedEventHandler? PropertyChanged;
    private void OnChanged(string name) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));

    public static FindingVm From(ScanFinding f)
    {
        var vm = new FindingVm
        {
            Path = f.Path,
            Detail = $"score {f.Score}  ·  " + string.Join("  •  ", f.Reasons),
            Severity = f.Severity,
        };
        vm.SeverityText = f.Severity.ToString().ToUpperInvariant();
        vm.SeverityBrush = BrushFor(f.Severity);
        return vm;
    }

    /// <summary>Applies a VirusTotal result: annotates, and escalates the badge to
    /// MALICIOUS if any engine flagged it.</summary>
    public void ApplyReputation(ReputationResult? rep)
    {
        if (rep is null) { Reputation = "VirusTotal: no data (unknown / rate-limited / error)"; return; }
        if (!rep.Found) { Reputation = "VirusTotal: not in database"; return; }
        if (rep.IsMalicious)
        {
            Reputation = $"⚠ VirusTotal: {rep.Malicious} malicious / {rep.Suspicious} suspicious of {rep.EngineCount} engines";
            SeverityText = "MALICIOUS";
            SeverityBrush = ColorBrush(0xB0, 0x00, 0x20);
        }
        else
        {
            Reputation = $"VirusTotal: clean (0/{rep.EngineCount} engines)";
        }
    }

    private static Brush BrushFor(Severity s) => s switch
    {
        Severity.Critical => ColorBrush(0xB0, 0x00, 0x20),
        Severity.High => ColorBrush(0xE6, 0x51, 0x00),
        Severity.Medium => ColorBrush(0xF9, 0xA8, 0x25),
        Severity.Low => ColorBrush(0x5C, 0x6B, 0xC0),
        _ => ColorBrush(0x2E, 0x7D, 0x32),
    };

    private static Brush ColorBrush(byte r, byte g, byte b)
    {
        var brush = new SolidColorBrush(Color.FromRgb(r, g, b));
        brush.Freeze();
        return brush;
    }
}

/// <summary>Display model for one inspected running process.</summary>
public sealed class ProcessVm
{
    public string SeverityText { get; init; } = "";
    public Brush SeverityBrush { get; init; } = Brushes.Gray;
    public string Title { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool HasDetail => Detail.Length > 0;

    public static ProcessVm From(ProcessFinding p)
    {
        var lines = new List<string>();
        lines.AddRange(p.ImageReasons.Where(r => r != "No suspicious indicators detected"));
        lines.AddRange(p.SuspiciousModules.Select(m => "module: " + m));
        lines.AddRange(p.MemoryMatches.Select(m => "memory: " + m));

        var color = p.Severity switch
        {
            Severity.Critical => Color.FromRgb(0xB0, 0x00, 0x20),
            Severity.High => Color.FromRgb(0xE6, 0x51, 0x00),
            Severity.Medium => Color.FromRgb(0xF9, 0xA8, 0x25),
            Severity.Low => Color.FromRgb(0x5C, 0x6B, 0xC0),
            _ => Color.FromRgb(0x2E, 0x7D, 0x32),
        };
        var brush = new SolidColorBrush(color);
        brush.Freeze();

        return new ProcessVm
        {
            SeverityText = p.Severity.ToString().ToUpperInvariant(),
            SeverityBrush = brush,
            Title = $"{p.Name} (pid {p.Pid})   {p.ImagePath}",
            Detail = string.Join("\n", lines),
        };
    }
}

/// <summary>Display model for one live-behavior finding.</summary>
public sealed class BehaviorVm
{
    public string SeverityText { get; init; } = "";
    public Brush SeverityBrush { get; init; } = Brushes.Gray;
    public string Title { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool HasDetail => Detail.Length > 0;

    public static BehaviorVm From(BehaviorFinding b)
    {
        var color = b.Severity switch
        {
            Severity.Critical => Color.FromRgb(0xB0, 0x00, 0x20),
            Severity.High => Color.FromRgb(0xE6, 0x51, 0x00),
            Severity.Medium => Color.FromRgb(0xF9, 0xA8, 0x25),
            Severity.Low => Color.FromRgb(0x5C, 0x6B, 0xC0),
            _ => Color.FromRgb(0x2E, 0x7D, 0x32),
        };
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return new BehaviorVm
        {
            SeverityText = b.Severity.ToString().ToUpperInvariant(),
            SeverityBrush = brush,
            Title = $"{b.ProcessName} (pid {b.Pid})",
            Detail = string.Join("\n", b.Reasons),
        };
    }
}

/// <summary>Display model for one autorun / persistence entry.</summary>
public sealed class AutorunVm
{
    public string SeverityText { get; init; } = "";
    public Brush SeverityBrush { get; init; } = Brushes.Gray;
    public string Title { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool HasDetail => Detail.Length > 0;

    public static AutorunVm From(PersistenceEntry e)
    {
        var lines = new List<string> { "command: " + e.Command };
        lines.AddRange(e.Reasons);

        var color = e.Severity switch
        {
            Severity.Critical => Color.FromRgb(0xB0, 0x00, 0x20),
            Severity.High => Color.FromRgb(0xE6, 0x51, 0x00),
            Severity.Medium => Color.FromRgb(0xF9, 0xA8, 0x25),
            Severity.Low => Color.FromRgb(0x5C, 0x6B, 0xC0),
            _ => Color.FromRgb(0x2E, 0x7D, 0x32),
        };
        var brush = new SolidColorBrush(color);
        brush.Freeze();

        return new AutorunVm
        {
            SeverityText = e.Severity.ToString().ToUpperInvariant(),
            SeverityBrush = brush,
            Title = $"{e.Source}: {e.Name}",
            Detail = string.Join("\n", lines),
        };
    }
}

/// <summary>Display model for one outbound connection in the Connections list.</summary>
public sealed class FlowVm
{
    public string Line { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool HasDetail => Detail.Length > 0;

    public static FlowVm From(NetworkFlow f, bool enriched)
    {
        string proc = f.ProcessName ?? $"pid {f.ProcessId}";
        string detail = "";
        if (enriched)
        {
            var parts = new List<string>();
            if (f.RemoteHost is not null) parts.Add(f.RemoteHost);
            if (f.Country is not null) parts.Add($"country={f.Country}");
            if (f.Owner is not null) parts.Add($"owner={f.Owner}");
            detail = string.Join("  ·  ", parts);
        }
        return new FlowVm { Line = $"{proc}   →   {f.RemoteAddress}:{f.RemotePort}", Detail = detail };
    }
}
