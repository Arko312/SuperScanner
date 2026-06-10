using SuperScanner.Core.AI;
using SuperScanner.Core.Analysis;
using SuperScanner.Core.Behavior;
using SuperScanner.Core.Classification;
using SuperScanner.Core.Consent;
using SuperScanner.Core.Persistence;
using SuperScanner.Core.Processes;
using SuperScanner.Core.Reputation;
using SuperScanner.Core.Scanning;
using SuperScanner.Core.Tracing;

// ── SuperScanner CLI ──────────────────────────────────────────────────────────
// Cross-platform (Windows / macOS / Linux) file scanner. Consent-gated:
// nothing is read until the user explicitly agrees.

string? root = null;
bool wantFullDisk = false;
bool autoYes = false;
bool allowAiUpload = false;
string? aiConfigPath = null;
bool wantTrace = false;
bool traceEnrich = false;
bool wantReputation = false;
bool wantProcesses = false;
bool scanProcMemory = false;
bool wantAutoruns = false;
bool wantMonitor = false;
int monitorSeconds = 8;

for (int i = 0; i < args.Length; i++)
{
    var arg = args[i];
    switch (arg)
    {
        case "--full-disk": wantFullDisk = true; break;
        case "--yes" or "-y": autoYes = true; break;
        case "--allow-ai-upload": allowAiUpload = true; break;
        case "--ai-config": aiConfigPath = i + 1 < args.Length ? args[++i] : null; break;
        case "--trace": wantTrace = true; break;
        case "--trace-enrich": wantTrace = true; traceEnrich = true; break;
        case "--reputation" or "--vt": wantReputation = true; break;
        case "--processes": wantProcesses = true; break;
        case "--process-memory": wantProcesses = true; scanProcMemory = true; break;
        case "--autoruns" or "--persistence": wantAutoruns = true; break;
        case "--monitor":
            wantMonitor = true;
            if (i + 1 < args.Length && int.TryParse(args[i + 1], out var secs) && secs > 0) { monitorSeconds = secs; i++; }
            break;
        case "--help" or "-h": PrintHelp(); return 0;
        default:
            if (!arg.StartsWith('-')) root ??= arg;
            break;
    }
}

root ??= Directory.GetCurrentDirectory();
root = Path.GetFullPath(root);

Console.WriteLine("SuperScanner — cross-platform file scanner (TRACE, never HACK)");
Console.WriteLine(new string('─', 64));

if (!Directory.Exists(root))
{
    Console.Error.WriteLine($"Error: directory not found: {root}");
    return 1;
}

var requiredLevel = wantFullDisk ? ConsentLevel.FullDisk : ConsentLevel.UserFiles;

// ── Consent disclosure ────────────────────────────────────────────────────────
Console.WriteLine();
Console.WriteLine("This scan will:");
Console.WriteLine($"  • Read files recursively under: {root}");
Console.WriteLine("  • Compute hashes, entropy, and extract strings for analysis");
Console.WriteLine("  • Classify each file by threat severity (local heuristics only)");
Console.WriteLine();
Console.WriteLine("This scan will NOT:");
Console.WriteLine("  • Send anything off this machine (AI upload is a separate, explicit step)");
Console.WriteLine("  • Modify, quarantine, or delete any file");
Console.WriteLine();
Console.WriteLine($"Requested permission level: {requiredLevel}"
    + (requiredLevel == ConsentLevel.FullDisk ? " (needs admin/root to read system files)" : ""));
Console.WriteLine();

if (!autoYes && !Confirm("Grant permission and start the scan?"))
{
    Console.WriteLine("Consent declined. Nothing was scanned.");
    return 0;
}

var consent = new ConsentManager();
consent.Grant(requiredLevel);

// ── Wire up the engine ──────────────────────────────────────────────────────-─
var scanner = new Scanner(consent, new FileAnalyzer(), new HeuristicClassifier());

// AI explainer: provider chosen by the user via config file or SUPERSCANNER_AI_* env vars.
aiConfigPath ??= File.Exists("superscanner.ai.json") ? "superscanner.ai.json" : null;
var aiConfig = ExplainerConfig.Load(aiConfigPath);
IThreatExplainer explainer = ExplainerFactory.Create(aiConfig);

bool aiEnabled = aiConfig.Provider != AiProvider.None;
if (aiEnabled)
    Console.WriteLine($"AI explainer: {aiConfig.Provider}"
        + (aiConfig.Model.Length > 0 ? $" ({aiConfig.Model})" : ""));

var findings = new List<ScanFinding>();
int scanned = 0;

var options = new ScanOptions { RootPath = root, RequiredConsent = requiredLevel };

Console.WriteLine();
try
{
    await foreach (var finding in scanner.ScanAsync(options))
    {
        findings.Add(finding);
        if (++scanned % 200 == 0)
            Console.Write($"\r  scanned {scanned} files...");
    }
}
catch (ConsentDeniedException ex)
{
    Console.Error.WriteLine($"\nBlocked by consent gate: {ex.Message}");
    return 1;
}

Console.Write($"\r  scanned {scanned} files.        \n");

// ── Report ──────────────────────────────────────────────────────────────────-─
Console.WriteLine();
Console.WriteLine("Severity summary:");
foreach (Severity sev in Enum.GetValues<Severity>().Reverse())
{
    int count = findings.Count(f => f.Severity == sev);
    Console.WriteLine($"  {sev,-9} {count}");
}

var notable = findings
    .Where(f => f.Severity >= Severity.Medium)
    .OrderByDescending(f => f.Score)
    .Take(25)
    .ToList();

if (notable.Count > 0)
{
    // Sending file contents to an AI provider leaves this machine — a separate,
    // explicit decision from the local scan consent. Decide once, up front.
    bool hasSevere = notable.Any(f => f.Severity >= Severity.High);
    bool doAi = false;
    if (aiEnabled && hasSevere)
    {
        if (allowAiUpload)
        {
            doAi = true;
        }
        else if (!autoYes) // never auto-upload in non-interactive (--yes) runs
        {
            Console.WriteLine();
            string what = aiConfig.IncludeFileContents ? "file contents and metadata" : "file metadata";
            doAi = Confirm($"Send {what} of High/Critical findings to '{aiConfig.Provider}' for AI analysis?");
        }
    }

    // VirusTotal reputation pass (hash-only; rate-limited). Looks up each notable
    // finding's full SHA-256 and records the verdict for display below.
    var reputation = new Dictionary<string, ReputationResult?>();
    if (wantReputation)
    {
        var provider = ReputationProviderFactory.Create();
        if (!provider.IsConfigured)
        {
            Console.WriteLine();
            Console.WriteLine("  VirusTotal requested but no API key — set VIRUSTOTAL_API_KEY. Skipping.");
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine($"  Looking up {notable.Count} hashes on VirusTotal (rate-limited; hashes only)…");
            foreach (var f in notable)
            {
                var sha = await FileHash.Sha256Async(f.Path);
                reputation[f.Path] = sha is null ? null : await provider.LookupAsync(sha);
            }
        }
    }

    Console.WriteLine();
    Console.WriteLine($"Top {notable.Count} findings worth a look:");
    foreach (var f in notable)
    {
        Console.WriteLine();
        Console.WriteLine($"  [{f.Severity}] score {f.Score} — {f.Path}");
        foreach (var reason in f.Reasons)
            Console.WriteLine($"      - {reason}");

        if (reputation.TryGetValue(f.Path, out var rep))
            Console.WriteLine("      " + DescribeReputation(rep));

        if (doAi && f.Severity >= Severity.High)
        {
            string explanation = await explainer.ExplainAsync(f);
            Console.WriteLine($"      AI: {explanation}");
        }
    }
}
else
{
    Console.WriteLine();
    Console.WriteLine("No findings at Medium severity or above.");
}

// ── Data-flow trace (TRACE, never HACK) ─────────────────────────────────────-─
if (wantTrace)
{
    Console.WriteLine();
    Console.WriteLine("Outbound connection trace (this machine's own connections, read-only):");
    if (traceEnrich)
        Console.WriteLine("  Enrichment ON — querying public DNS/RDAP about remote IPs (not the servers themselves).");

    IFlowEnricher? enricher = traceEnrich ? new RdapFlowEnricher(new HttpClient()) : null;
    var tracer = ActiveConnectionTracer.Create(enricher);

    IReadOnlyList<NetworkFlow> flows;
    try
    {
        flows = await tracer.SnapshotAsync();
    }
    catch (Exception ex)
    {
        Console.Error.WriteLine($"  Trace unavailable: {ex.Message}");
        return 0;
    }

    if (flows.Count == 0)
    {
        Console.WriteLine("  No active outbound connections found.");
    }
    else
    {
        foreach (var flow in flows.OrderBy(f => f.ProcessName))
        {
            string proc = flow.ProcessName ?? $"pid {flow.ProcessId}";
            Console.WriteLine($"  {proc} → {flow.RemoteAddress}:{flow.RemotePort}");
            if (traceEnrich)
            {
                var details = new List<string>();
                if (flow.RemoteHost is not null) details.Add(flow.RemoteHost);
                if (flow.Country is not null) details.Add($"country={flow.Country}");
                if (flow.Owner is not null) details.Add($"owner={flow.Owner}");
                if (details.Count > 0)
                    Console.WriteLine($"      {string.Join(" · ", details)}");
            }
        }
    }
}

// ── Running-process inspection (read-only) ──────────────────────────────────-─
if (wantProcesses)
{
    Console.WriteLine();
    Console.WriteLine("Running processes (read-only inspection):");
    if (scanProcMemory)
        Console.WriteLine("  Memory scan ON — reading process RAM for indicators (needs admin for most processes).");

    var inspector = new ProcessInspector(
        new FileAnalyzer(),
        new HeuristicClassifier(),
        SignatureVerifierFactory.Create(),
        ProcessMemoryScannerFactory.Create());

    var procFindings = new List<ProcessFinding>();
    await foreach (var pf in inspector.InspectAsync(scanProcMemory))
        procFindings.Add(pf);

    int notReadable = procFindings.Count(p => p.ImagePath is null);
    var notableProcs = procFindings
        .Where(p => p.Severity >= Severity.Medium)
        .OrderByDescending(p => p.Severity)
        .ToList();

    Console.WriteLine($"  {procFindings.Count} processes · {notableProcs.Count} notable · "
        + $"{notReadable} not fully readable (run as admin for more).");

    foreach (var p in notableProcs)
    {
        Console.WriteLine();
        Console.WriteLine($"  [{p.Severity}] {p.Name} (pid {p.Pid})  {p.ImagePath}");
        foreach (var r in p.ImageReasons.Where(r => r != "No suspicious indicators detected"))
            Console.WriteLine($"      - {r}");
        foreach (var m in p.SuspiciousModules)
            Console.WriteLine($"      - injected/unsigned module: {m}");
        foreach (var mm in p.MemoryMatches)
            Console.WriteLine($"      - {mm}");
    }
}

// ── Autoruns / persistence audit (read-only) ────────────────────────────────-─
if (wantAutoruns)
{
    Console.WriteLine();
    Console.WriteLine("Autoruns / persistence audit (read-only):");
    var persistence = PersistenceScannerFactory.Create();
    if (!persistence.IsSupported)
    {
        Console.WriteLine("  Not supported on this OS.");
    }
    else
    {
        var entries = await persistence.ScanAsync();
        var notableEntries = entries
            .Where(e => e.Severity >= Severity.Medium)
            .OrderByDescending(e => e.Severity)
            .ToList();

        Console.WriteLine($"  {entries.Count} autorun entries · {notableEntries.Count} notable.");
        foreach (var e in notableEntries)
        {
            Console.WriteLine();
            Console.WriteLine($"  [{e.Severity}] {e.Source}: {e.Name}");
            Console.WriteLine($"      command: {e.Command}");
            foreach (var r in e.Reasons)
                Console.WriteLine($"      - {r}");
        }
    }
}

// ── Live behavior monitor (ETW; read-only) ──────────────────────────────────-─
if (wantMonitor)
{
    Console.WriteLine();
    Console.WriteLine($"Live behavior monitor — watching for {monitorSeconds}s (read-only):");
    var monitor = BehaviorMonitorFactory.Create();
    if (!monitor.IsSupported)
    {
        Console.WriteLine("  Not available — needs Windows + an elevated (Administrator) terminal.");
    }
    else
    {
        Console.WriteLine("  Observing file/process/network activity across the system…");
        IReadOnlyList<BehaviorFinding> behaviors;
        try
        {
            behaviors = await monitor.MonitorAsync(TimeSpan.FromSeconds(monitorSeconds));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"  Monitor error: {ex.Message}");
            return 0;
        }

        var notableBehaviors = behaviors
            .Where(b => b.Severity >= Severity.Medium)
            .OrderByDescending(b => b.Severity)
            .ToList();

        Console.WriteLine($"  {behaviors.Count} active processes · {notableBehaviors.Count} notable.");
        foreach (var b in notableBehaviors)
        {
            Console.WriteLine();
            Console.WriteLine($"  [{b.Severity}] {b.ProcessName} (pid {b.Pid})");
            foreach (var r in b.Reasons)
                Console.WriteLine($"      - {r}");
        }
    }
}

return 0;

// ── helpers ─────────────────────────────────────────────────────────────────-─
static bool Confirm(string prompt)
{
    Console.Write($"{prompt} [y/N] ");
    string? answer = Console.ReadLine();
    return answer?.Trim().ToLowerInvariant() is "y" or "yes";
}

static string DescribeReputation(ReputationResult? rep)
{
    if (rep is null) return "VirusTotal: no data (unknown hash, rate-limited, or error)";
    if (!rep.Found) return "VirusTotal: not in database";
    if (rep.IsMalicious)
        return $"VirusTotal: ⚠ MALICIOUS — {rep.Malicious} malicious / {rep.Suspicious} suspicious of "
             + $"{rep.EngineCount} engines   {rep.Permalink}";
    return $"VirusTotal: clean (0/{rep.EngineCount} engines)";
}

static void PrintHelp()
{
    Console.WriteLine("""
        SuperScanner — cross-platform, consent-gated file scanner.

        Usage:
          superscanner [path] [options]

        Arguments:
          path            Directory to scan (default: current directory)

        Options:
          --full-disk        Request full-disk (admin/root) consent level
          -y, --yes          Skip the interactive consent prompt (grant automatically)
          --ai-config <path> Path to an AI provider config JSON (default: superscanner.ai.json)
          --allow-ai-upload  Pre-approve sending severe findings to the configured AI provider
          --trace            After scanning, list this machine's outbound connections per process
          --trace-enrich     Also resolve remote IPs (reverse-DNS + RDAP country/owner, read-only)
          --reputation, --vt Look up notable findings' SHA-256 on VirusTotal (hash only; rate-limited).
                             Needs the VIRUSTOTAL_API_KEY environment variable (free key works).
          --processes        Inspect running processes: classify each image, flag unsigned/injected
                             modules (read-only).
          --process-memory   Also scan each process's RAM for malicious indicators (needs admin).
          --autoruns         Audit persistence: Run keys, Winlogon, startup folders, scheduled tasks.
          --monitor [secs]   Watch live behaviour (ETW) for N seconds; flags ransomware-style
                             mass file changes, beaconing, process floods (needs admin; default 8s).
          -h, --help         Show this help

        AI explainer (provider-agnostic — pick any of these):
          Configure via superscanner.ai.json or SUPERSCANNER_AI_* env vars.
            Provider = OpenAiCompatible | Anthropic | Cli | None
          Examples:
            • OpenAI-compatible (incl. Ollama/LM Studio): Endpoint + Model + ApiKeyEnvVar
            • Anthropic (Claude):                          Model + ApiKeyEnvVar
            • CLI (claude / ollama / llm / your script):   CliCommand + CliArgs
          Sending data to a provider is always a separate, explicit consent step.

        Boundary: this tool TRACES and reports. It never modifies files,
        and never contacts or probes any remote server it discovers.
        """);
}
