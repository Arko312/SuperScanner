using System.Collections.ObjectModel;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Windows;
using Microsoft.Win32;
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

namespace SuperScanner.Wpf;

public partial class MainWindow : Window
{
    public ObservableCollection<FindingVm> Findings { get; } = [];
    public ObservableCollection<FlowVm> Connections { get; } = [];
    public ObservableCollection<ProcessVm> Processes { get; } = [];
    public ObservableCollection<AutorunVm> Autoruns { get; } = [];
    public ObservableCollection<BehaviorVm> Behaviors { get; } = [];

    private CancellationTokenSource? _cts;

    public MainWindow()
    {
        InitializeComponent();
        FindingsList.ItemsSource = Findings;
        ConnectionsList.ItemsSource = Connections;
        ProcessesList.ItemsSource = Processes;
        AutorunsList.ItemsSource = Autoruns;
        BehaviorList.ItemsSource = Behaviors;
        PathBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    private void Browse_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Choose a folder to scan" };
        if (dialog.ShowDialog() == true)
            PathBox.Text = dialog.FolderName;
    }

    private void Stop_Click(object sender, RoutedEventArgs e)
    {
        _cts?.Cancel();
        StatusText.Text = "Stopping…";
    }

    private async void Scan_Click(object sender, RoutedEventArgs e)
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
        Progress.Visibility = Visibility.Visible;
        Findings.Clear();
        Connections.Clear();
        Processes.Clear();
        Autoruns.Clear();
        Behaviors.Clear();

        bool fullDisk = FullDiskCheck.IsChecked == true;
        bool trace = TraceCheck.IsChecked == true;
        bool enrich = EnrichCheck.IsChecked == true;
        bool ai = AiCheck.IsChecked == true;
        bool vt = VtCheck.IsChecked == true;
        bool procs = ProcCheck.IsChecked == true || ProcMemCheck.IsChecked == true;
        bool procMem = ProcMemCheck.IsChecked == true;
        bool autoruns = AutorunCheck.IsChecked == true;
        bool monitor = MonitorCheck.IsChecked == true;

        try
        {
            await RunAsync(path, fullDisk, trace, enrich, ai, vt, procs, procMem, autoruns, monitor, _cts.Token);
        }
        catch (OperationCanceledException)
        {
            StatusText.Text = "Stopped.";
        }
        catch (Exception ex)
        {
            StatusText.Text = "Error: " + ex.Message;
        }
        finally
        {
            ScanButton.IsEnabled = true;
            StopButton.IsEnabled = false;
            BrowseButton.IsEnabled = true;
            Progress.IsIndeterminate = false;
            Progress.Visibility = Visibility.Collapsed;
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

        // Heavy work runs on worker threads inside the scanner; we just consume
        // findings and marshal UI updates. Adding flagged items live as they arrive.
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
                        await Dispatcher.InvokeAsync(() => Findings.Add(vm));
                    }
                    if (s % 250 == 0)
                    {
                        int sc = s, fl = notable.Count;
                        await Dispatcher.InvokeAsync(() =>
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

        // VirusTotal reputation pass (hash only; rate-limited). Updates each card.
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

        // AI explanation pass (High/Critical only), filling each card in place.
        if (ai && !cancelled)
        {
            var severe = notable.Where(n => n.Finding.Severity >= Severity.High).ToList();
            if (severe.Count > 0)
            {
                var cfgPath = File.Exists("superscanner.ai.json") ? "superscanner.ai.json" : null;
                var cfg = ExplainerConfig.Load(cfgPath);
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

        // Optional data-flow trace (read-only).
        if (trace && !ct.IsCancellationRequested)
        {
            IFlowEnricher? enricher = enrich ? new RdapFlowEnricher(new HttpClient()) : null;
            var tracer = ActiveConnectionTracer.Create(enricher);
            var flows = await tracer.SnapshotAsync(ct);
            foreach (var flow in flows.OrderBy(x => x.ProcessName))
                Connections.Add(FlowVm.From(flow, enrich));
            StatusText.Text += $"   {flows.Count} outbound connections.";
        }

        // Optional running-process inspection (read-only; RAM scan needs admin).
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
                        await Dispatcher.InvokeAsync(() => Processes.Add(vm));
                    }
                    if (total % 25 == 0)
                    {
                        int t = total, fl = flaggedProcs;
                        await Dispatcher.InvokeAsync(() =>
                            StatusText.Text = $"Inspecting processes… {t} checked, {fl} notable");
                    }
                }
            }, ct);
            StatusText.Text += $"   {total} processes, {flaggedProcs} notable.";
        }

        // Optional autoruns / persistence audit (read-only).
        if (autoruns && !ct.IsCancellationRequested)
        {
            var scanner2 = PersistenceScannerFactory.Create();
            if (!scanner2.IsSupported)
            {
                StatusText.Text += "   (Autoruns audit not supported on this OS.)";
            }
            else
            {
                var entries = await Task.Run(() => scanner2.ScanAsync(ct), ct);
                int flaggedAuto = 0;
                foreach (var e in entries.Where(e => e.Severity >= Severity.Medium)
                                         .OrderByDescending(e => e.Severity))
                {
                    flaggedAuto++;
                    Autoruns.Add(AutorunVm.From(e));
                }
                StatusText.Text += $"   {entries.Count} autoruns, {flaggedAuto} notable.";
            }
        }

        // Optional live behavior monitor (ETW; needs admin).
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
                    Behaviors.Add(BehaviorVm.From(b));
                }
                StatusText.Text += $"   behaviour: {behaviors.Count} active processes, {flaggedBeh} notable.";
            }
        }
    }
}
