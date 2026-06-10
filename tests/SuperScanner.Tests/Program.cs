using SuperScanner.Core.Parsing;

// Zero-dependency test runner (the test-framework NuGet packages can't restore in
// this environment, so we use a tiny assertion harness that runs as a console app).

int passed = 0, failed = 0;
var failures = new List<string>();

void Check(string name, bool cond)
{
    if (cond) { passed++; }
    else { failed++; failures.Add(name); }
}

void Eq<T>(string name, T expected, T actual) =>
    Check($"{name} — expected [{expected}], got [{actual}]", EqualityComparer<T>.Default.Equals(expected, actual));

// ── MapsParser (/proc/pid/maps) ──────────────────────────────────────────────
{
    // Anonymous RWX region (injected/unpacked code signal)
    var rwx = MapsParser.Parse("7f3c1a2b4000-7f3c1a2b5000 rwxp 00000000 00:00 0 ");
    Check("maps: rwx anon parsed", rwx is not null);
    Check("maps: rwx is anon-exec", rwx is { } a1 && MapsParser.IsAnonymousExecutable(a1));
    Check("maps: rwx writable", rwx is { Writable: true });
    Eq("maps: rwx size", 0x1000L, rwx!.Value.Size);

    // File-backed executable (normal code — NOT a signal)
    var rx = MapsParser.Parse("5555aaaa0000-5555aaaa1000 r-xp 00000000 08:01 131 /usr/bin/bash");
    Check("maps: file-backed parsed", rx is not null);
    Check("maps: file-backed is fileBacked", rx is { FileBacked: true });
    Check("maps: file-backed NOT anon-exec", rx is { } a2 && !MapsParser.IsAnonymousExecutable(a2));

    // Anonymous RX (JIT — exec but not writable; counted exec, not rwx)
    var anonRx = MapsParser.Parse("7f0000000000-7f0000004000 r-xp 00000000 00:00 0 ");
    Check("maps: anon rx is anon-exec", anonRx is { } a3 && MapsParser.IsAnonymousExecutable(a3));
    Check("maps: anon rx not writable", anonRx is { Writable: false });

    // Non-executable heap → not a signal
    var heap = MapsParser.Parse("5555bbbb0000-5555bbbb8000 rw-p 00000000 00:00 0 [heap]");
    Check("maps: heap not anon-exec", heap is { } a4 && !MapsParser.IsAnonymousExecutable(a4));

    // Malformed / blank
    Check("maps: blank is null", MapsParser.Parse("") is null);
    Check("maps: short is null", MapsParser.Parse("garbage line") is null);

    Eq("maps: region size hex", 0x2000L, MapsParser.RegionSize("1000-3000"));
}

// ── Cron parsing ─────────────────────────────────────────────────────────────
{
    Check("cron: comment not entry", !AutorunParsing.IsCronEntry("# a comment"));
    Check("cron: blank not entry", !AutorunParsing.IsCronEntry("   "));
    Check("cron: env not entry", !AutorunParsing.IsCronEntry("PATH=/usr/bin:/bin"));
    Check("cron: real entry", AutorunParsing.IsCronEntry("17 * * * * root run-parts /etc/cron.hourly"));
    Check("cron: @reboot entry", AutorunParsing.IsCronEntry("@reboot root /opt/app/start.sh"));

    // System table (/etc/crontab): 5 schedule + user + command
    Eq("cron: system command", "/opt/app/run --daily",
        AutorunParsing.CronCommand("0 2 * * * root /opt/app/run --daily", systemTable: true));
    // @reboot on system table: skip @field + user
    Eq("cron: system @reboot command", "/opt/app/start.sh",
        AutorunParsing.CronCommand("@reboot root /opt/app/start.sh", systemTable: true));
    // User spool crontab: 5 schedule + command (no user)
    Eq("cron: user command", "/home/u/script.sh",
        AutorunParsing.CronCommand("0 2 * * * /home/u/script.sh", systemTable: false));
    Eq("cron: user @daily command", "/home/u/x.sh",
        AutorunParsing.CronCommand("@daily /home/u/x.sh", systemTable: false));
}

// ── INI / systemd unit / .desktop ────────────────────────────────────────────
{
    string[] unit =
    [
        "[Service]",
        "ExecStartPre=/usr/bin/prep",
        "ExecStart=/usr/bin/myservice --flag",
        "ExecStop=/usr/bin/stop",
    ];
    // Must match ExecStart exactly, not ExecStartPre
    Eq("ini: ExecStart exact", "/usr/bin/myservice --flag", AutorunParsing.IniFirstValue(unit, "ExecStart"));

    string[] desktop = ["[Desktop Entry]", "TryExec=/usr/bin/foo", "Exec=foo %U", "Name=Foo"];
    Eq("ini: Exec not TryExec", "foo %U", AutorunParsing.IniFirstValue(desktop, "Exec"));

    Check("ini: missing key null", AutorunParsing.IniFirstValue(unit, "Nonexistent") is null);
}

// ── Linux command token ──────────────────────────────────────────────────────
{
    Eq("token: absolute", "/usr/bin/foo", AutorunParsing.LinuxCommandToken("/usr/bin/foo --arg"));
    Eq("token: systemd dash prefix", "/usr/bin/foo", AutorunParsing.LinuxCommandToken("-/usr/bin/foo"));
    Eq("token: systemd at+plus prefix", "/bin/sh", AutorunParsing.LinuxCommandToken("@+/bin/sh -c x"));
    Eq("token: quoted", "/opt/my app/run", AutorunParsing.LinuxCommandToken("\"/opt/my app/run\" --x"));
    Eq("token: bare name", "bash", AutorunParsing.LinuxCommandToken("bash -lc whoami"));
    Check("token: empty null", AutorunParsing.LinuxCommandToken("   ") is null);
}

// ── Windows command path ─────────────────────────────────────────────────────
{
    Eq("win: quoted with args", @"C:\Program Files\App\app.exe",
        AutorunParsing.WindowsExtractPath("\"C:\\Program Files\\App\\app.exe\" -background"));
    Eq("win: unquoted with spaces up to ext", @"C:\Program Files\App\app.exe",
        AutorunParsing.WindowsExtractPath(@"C:\Program Files\App\app.exe /silent"));
    Eq("win: rundll dll", @"C:\Windows\System32\shell32.dll",
        AutorunParsing.WindowsExtractPath(@"C:\Windows\System32\shell32.dll,Control_RunDLL"));
}

// ── Windows reg query parsing ────────────────────────────────────────────────
{
    string regOutput =
        "\r\nHKEY_CURRENT_USER\\...\\Run\r\n" +
        "    OneDrive    REG_SZ    \"C:\\Users\\x\\OneDrive.exe\" /background\r\n" +
        "    Empty    REG_SZ    (value not set)\r\n" +
        "    Steam    REG_SZ    C:\\Steam\\steam.exe -silent\r\n";
    var entries = AutorunParsing.ParseRegQuery(regOutput).ToList();
    Eq("reg: entry count (skips not-set)", 2, entries.Count);
    Eq("reg: first name", "OneDrive", entries[0].Name);
    Check("reg: first value", entries[0].Value.Contains("OneDrive.exe"));
}

// ── CSV parsing (schtasks) ───────────────────────────────────────────────────
{
    var cols = AutorunParsing.SplitCsv("\"My Task\",\"Ready\",\"C:\\a b\\run.exe -x\"");
    Eq("csv: field count", 3, cols.Count);
    Eq("csv: quoted with comma-free spaces", "My Task", cols[0]);
    Eq("csv: path field", "C:\\a b\\run.exe -x", cols[2]);

    var embedded = AutorunParsing.SplitCsv("\"a,b\",c");
    Eq("csv: embedded comma in quotes", "a,b", embedded[0]);
    Eq("csv: second field", "c", embedded[1]);
}

// ── macOS plist parsing ──────────────────────────────────────────────────────
{
    string progArgs =
        "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>" +
        "<key>Label</key><string>com.example.agent</string>" +
        "<key>ProgramArguments</key><array><string>/usr/local/bin/agent</string><string>--run</string></array>" +
        "<key>RunAtLoad</key><true/>" +
        "</dict></plist>";
    Eq("plist: ProgramArguments first", "/usr/local/bin/agent", PlistParser.ExtractProgram(progArgs));

    string program =
        "<plist version=\"1.0\"><dict>" +
        "<key>Label</key><string>x</string>" +
        "<key>Program</key><string>/opt/tool/run</string>" +
        "</dict></plist>";
    Eq("plist: Program key", "/opt/tool/run", PlistParser.ExtractProgram(program));

    string none =
        "<plist version=\"1.0\"><dict><key>Label</key><string>x</string></dict></plist>";
    Check("plist: no program → null", PlistParser.ExtractProgram(none) is null);

    Check("plist: garbage → null", PlistParser.ExtractProgram("not xml at all") is null);
}

// ── report ───────────────────────────────────────────────────────────────────
Console.WriteLine($"\nSuperScanner parser tests: {passed} passed, {failed} failed.");
foreach (var f in failures) Console.WriteLine($"  FAIL: {f}");
return failed == 0 ? 0 : 1;
