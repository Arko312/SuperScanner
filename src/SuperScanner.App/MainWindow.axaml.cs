using System.Collections.ObjectModel;
using System.Net.Http;
using System.Threading;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using SuperScanner.Core.AI;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Behavior;
using SuperScanner.Core.Consent;
using SuperScanner.Core.Persistence;
using SuperScanner.Core.Processes;
using SuperScanner.Core.Reputation;
using SuperScanner.Core.Scanning;
using SuperScanner.Core.Tracing;

namespace SuperScanner.App;

public partial class MainWindow : Window
{
    private readonly ObservableCollection<FindingVm> _findings = [];
    private readonly ObservableCollection<FlowVm> _connections = [];
    private readonly ObservableCollection<ProcessVm> _processes = [];
    private readonly ObservableCollection<AutorunVm> _autoruns = [];
    private readonly ObservableCollection<BehaviorVm> _behaviors = [];
    private CancellationTokenSource? _cts;

    public MainWindow()
    {
        InitializeComponent();
        FindingsList.ItemsSource = _findings;
        ConnectionsList.ItemsSource = _connections;
        ProcessesList.ItemsSource = _processes;
        AutorunsList.ItemsSource = _autoruns;
        BehaviorList.ItemsSource = _behaviors;
        ScanButton.Click += OnScan;
        StopButton.Click += OnStop;
        BrowseButton.Click += OnBrowse;
        PathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    private async void OnBrowse(object? sender, RoutedEventArgs e)
    {
        var folders = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Choose a folder to scan",
            AllowMultiple = false,
        });
        if (folders.Count > 0)
            PathBox.Text = folders[0].TryGetLocalPath() ?? folders[0].Path.LocalPath;
    }

    private void OnStop(object? sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        StatusText.Text = "Stopping…";
    }

    private async void OnScan(object? sender, RoutedEventArgs e)
    {
        var path = PathBox.Text?.Trim();
        if (string.IsNullOrEmpty(path) || !Directory.Exists(path))
        {
            StatusText.Text = "Folder not found.";
            return;
        }

        _cts = new CancellationTokenSource();
        ScanButton.IsEnabled = false;
        StopButton.IsEnabled = true;
        BrowseButton.IsEnabled = false;
        Progress.IsIndeterminate = true;
        Progress.IsVisible = true;
        _findings.Clear();
        _connections.Clear();
        _processes.Clear();
        _autoruns.Clear();
        _behaviors.Clear();

        bool fullDisk = FullDiskCheck.IsChecked == true;
        bool trace = TraceCheck.IsChecked == true;
        bool enrich = EnrichCheck.IsChecked == true;
        bool ai = AiCheck.IsChecked == true;
        bool vt = VtCheck.IsChecked == true;
        bool procs = ProcCheck.IsChecked == true || ProcMemCheck.IsChecked == true;
        bool procMem = ProcMemCheck.IsChecked == true;
        bool autoruns = AutorunCheck.IsChecked == true;
        bool monitor = MonitorCheck.IsChecked == true;

        try { await RunAsync(path, fullDisk, trace, enrich, ai, vt, procs, procMem, autoruns, monitor, _cts.Token); }
        catch (OperationCanceledException) { StatusText.Text = "Stopped."; }
        catch (Exception ex) { StatusText.Text = "Error: " + ex.Message; }
        finally
        {
            ScanButton.IsEnabled = true;
            StopButton.IsEnabled = false;
            BrowseButton.IsEnabled = true;
            Progress.IsIndeterminate = false;
            Progress.IsVisible = false;
            _cts.Dispose();
            _cts = null;
        }
    }

    private async Task RunAsync(string path, bool fullDisk, bool trace, bool enrich, bool ai, bool vt, bool procs, bool procMem, bool autoruns, bool monitor, CancellationToken ct)
    {
        var consent = new ConsentManager();
        var level = fullDisk ? ConsentLevel.FullDisk : ConsentLevel.UserFiles;
        consent.Grant(level);

        var scanner = new Scanner(consent, new FileAnalyzer(), new HeuristicClassifier());
        var options = new ScanOptions { RootPath = path, RequiredConsent = level };

        int scanned = 0;
        var notable = new List<(ScanFinding Finding, FindingVm Vm)>();
        bool cancelled = false;

        try
        {
            await Task.Run(async () =>
            {
                await foreach (var f in scanner.ScanAsync(options, ct))
                {
                    int s = ++scanned;
                    if (f.Severity >= Severity.Medium)
                    {
                        var vm = FindingVm.From(f);
                        notable.Add((f, vm));
                        await Dispatcher.UIThread.InvokeAsync(() => _findings.Add(vm));
                    }
                    if (s % 250 == 0)
                    {
                        int sc = s, fl = notable.Count;
                        await Dispatcher.UIThread.InvokeAsync(() =>
                            StatusText.Text = $"Scanning… {sc:n0} files, {fl} flagged");
                    }
                }
            }, ct);
        }
        catch (OperationCanceledException)
        {
            cancelled = true;
        }

        StatusText.Text = cancelled
            ? $"Stopped. Scanned {scanned:n0} files — {notable.Count} flagged (Medium+)."
            : $"Done. Scanned {scanned:n0} files — {notable.Count} flagged (Medium+).";

        if (vt && !cancelled && notable.Count > 0)
        {
            var provider = ReputationProviderFactory.Create();
            if (!provider.IsConfigured)
            {
                StatusText.Text += "  (VirusTotal needs the VIRUSTOTAL_API_KEY env var.)";
            }
            else
            {
                int done = 0, malicious = 0;
                foreach (var (finding, vm) in notable)
                {
                    if (ct.IsCancellationRequested) break;
                    StatusText.Text = $"VirusTotal lookup {++done}/{notable.Count} (rate-limited)…";
                    var sha = await FileHash.Sha256Async(finding.Path, ct);
                    var rep = sha is null ? null : await provider.LookupAsync(sha, ct);
                    vm.ApplyReputation(rep);
                    if (rep?.IsMalicious == true) malicious++;
                }
                StatusText.Text = $"VirusTotal: {malicious} malicious of {done} checked.";
            }
        }

        if (ai && !cancelled)
        {
            var severe = notable.Where(n => n.Finding.Severity >= Severity.High).ToList();
            if (severe.Count > 0)
            {
                var cfg = ExplainerConfig.Load(File.Exists("superscanner.ai.json") ? "superscanner.ai.json" : null);
                if (cfg.Provider == AiProvider.None)
                {
                    StatusText.Text += "  (AI requested, but no provider configured.)";
                }
                else
                {
                    var explainer = ExplainerFactory.Create(cfg);
                    int done = 0;
                    foreach (var (finding, vm) in severe)
                    {
                        if (ct.IsCancellationRequested) break;
                        try { vm.Explanation = await explainer.ExplainAsync(finding, ct); }
                        catch (Exception ex) { vm.Explanation = "[AI error] " + ex.Message; }
                        StatusText.Text = $"AI explaining severe findings… {++done}/{severe.Count}";
                    }
                }
            }
        }

        if (trace && !ct.IsCancellationRequested)
        {
            IFlowEnricher? enricher = enrich ? new RdapFlowEnricher(new HttpClient()) : null;
            var tracer = ActiveConnectionTracer.Create(enricher);
            var flows = await tracer.SnapshotAsync(ct);
            foreach (var flow in flows.OrderBy(x => x.ProcessName))
                _connections.Add(FlowVm.From(flow, enrich));
            StatusText.Text += $"   {flows.Count} outbound connections.";
        }

        if (procs && !ct.IsCancellationRequested)
        {
            var inspector = new ProcessInspector(
                new FileAnalyzer(), new HeuristicClassifier(),
                SignatureVerifierFactory.Create(), ProcessMemoryScannerFactory.Create());

            int total = 0, flaggedProcs = 0;
            await Task.Run(async () =>
            {
                await foreach (var pf in inspector.InspectAsync(procMem, ct))
                {
                    total++;
                    if (pf.Severity >= Severity.Medium)
                    {
                        flaggedProcs++;
                        var vm = ProcessVm.From(pf);
                        await Dispatcher.UIThread.InvokeAsync(() => _processes.Add(vm));
                    }
                    if (total % 25 == 0)
                    {
                        int t = total, fl = flaggedProcs;
                        await Dispatcher.UIThread.InvokeAsync(() =>
                            StatusText.Text = $"Inspecting processes… {t} checked, {fl} notable");
                    }
                }
            }, ct);
            StatusText.Text += $"   {total} processes, {flaggedProcs} notable.";
        }

        if (autoruns && !ct.IsCancellationRequested)
        {
            var persistence = PersistenceScannerFactory.Create();
            if (!persistence.IsSupported)
            {
                StatusText.Text += "   (Autoruns audit not supported on this OS.)";
            }
            else
            {
                var entries = await Task.Run(() => persistence.ScanAsync(ct), ct);
                int flaggedAuto = 0;
                foreach (var e in entries.Where(e => e.Severity >= Severity.Medium)
                                         .OrderByDescending(e => e.Severity))
                {
                    flaggedAuto++;
                    _autoruns.Add(AutorunVm.From(e));
                }
                StatusText.Text += $"   {entries.Count} autoruns, {flaggedAuto} notable.";
            }
        }

        if (monitor && !ct.IsCancellationRequested)
        {
            var mon = BehaviorMonitorFactory.Create();
            if (!mon.IsSupported)
            {
                StatusText.Text += "   (Behavior monitor needs Windows + running as administrator.)";
            }
            else
            {
                StatusText.Text = "Watching live behaviour for 8s…";
                var behaviors = await mon.MonitorAsync(TimeSpan.FromSeconds(8), ct);
                int flaggedBeh = 0;
                foreach (var b in behaviors.Where(b => b.Severity >= Severity.Medium)
                                           .OrderByDescending(b => b.Severity))
                {
                    flaggedBeh++;
                    _behaviors.Add(BehaviorVm.From(b));
                }
                StatusText.Text += $"   behaviour: {behaviors.Count} active processes, {flaggedBeh} notable.";
            }
        }
    }
}
