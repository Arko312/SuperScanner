# SuperScanner

A consent-gated, **read-only** desktop security scanner and data-flow tracer for
Windows, Linux, and macOS. It inspects files and running processes, classifies
what it finds by severity, and shows you where your machine's own outbound
connections are going — so you can *see* what's on your system and what it's
talking to.

> **SuperScanner only observes. It never attacks.**
> It reads your own files, your own processes, and your own machine's outbound
> connection table, and it queries public lookup services (DNS, RDAP, and —
> optionally — VirusTotal) *about* IPs and file hashes. It does **not** connect to,
> probe, scan, exploit, "hack back," or send anything to any server it discovers.
> **TRACE, never HACK.** This boundary is intentional and is reflected throughout
> the source — please read it.

---

## ⚠️ Important: what this is and is not

- **No guarantees.** SuperScanner is a heuristic inspection tool. It **cannot and
  does not promise to find all malware, spyware, or ransomware**, and a "Clean"
  result does **not** mean a system is safe. Sophisticated threats (kernel
  rootkits, firmware implants, novel/zero-day malware) can evade any user-mode
  scanner, including this one.
- **Indicators, not verdicts.** Severity ratings (Low → Critical) are *signals
  worth reviewing*, not confirmations. Legitimate software regularly trips
  heuristics (packed installers, unsigned helper tools, JIT memory, etc.).
- **Not a replacement for antivirus/EDR.** Treat it as an inspection and
  transparency tool, not as protection.
- **No warranty.** See the [License](#license). Use at your own risk, only on
  systems you own or are explicitly authorized to inspect.

If you are relying on this for anything important, **verify findings independently**
and read the code to understand exactly what each check does.

---

## Features

All scanning is **consent-gated** (nothing runs until you ask) and **read-only**
(it never modifies, quarantines, or deletes anything).

- **File scan** — walks a directory tree (including hidden and system files),
  computing each file's SHA-256, entropy, executable format (PE/ELF/Mach-O),
  printable strings, and an explainable heuristic severity score.
- **Code-signature / trust check** — Windows Authenticode + catalog signatures,
  Linux package ownership (dpkg), macOS `codesign`. Trusted-signed binaries are
  treated accordingly to reduce false positives.
- **NTFS Alternate Data Stream** detection (Windows) — surfaces data hidden in a
  file's alternate streams.
- **Running-process inspection** — classifies each process's on-disk image and
  flags modules loaded from outside the application's own directory.
- **Memory inspection** — looks for executable+writable private memory regions not
  backed by a file (a possible code-injection signal). Windows + Linux; macOS is
  restricted by SIP.
- **Autoruns / persistence audit** — Run keys, Winlogon, startup folders, and
  scheduled tasks (Windows); systemd/cron/XDG-autostart (Linux); launchd/cron
  (macOS).
- **Live behavior monitor** (Windows, ETW, admin) — observes real-time file,
  process, and network activity and flags patterns like mass file modification.
- **Data-flow trace** — lists this machine's outbound connections per process and
  can optionally resolve each remote IP's host/country/owner via public DNS/RDAP.
- **Optional integrations** — VirusTotal hash-reputation lookups (hash only, never
  file contents) and provider-agnostic AI explanations (OpenAI-compatible,
  Anthropic, or any local CLI). Both are **off by default** and require explicit
  opt-in.

### Platform coverage

Some deep checks are OS-specific. **Windows is the most exercised target.** The
Linux and macOS implementations are present and the parsing logic is unit-tested,
but the OS-specific filesystem integration has **not been extensively validated on
real Linux/macOS hardware** — review and test before relying on it there.

| Capability            | Windows | Linux | macOS |
|-----------------------|:------:|:-----:|:-----:|
| File scan + classify  |   ✅   |  ✅   |  ✅   |
| Signature / trust     |   ✅   |  ✅ (dpkg) | ✅ (codesign) |
| Alternate data streams|   ✅   |  n/a  |  n/a  |
| Process + memory      |   ✅   |  ✅ (`/proc`) | ⚠️ limited (SIP) |
| Autoruns              |   ✅   |  ✅   |  ✅   |
| Behavior monitor (ETW)|   ✅   |  —    |  —    |
| Connection trace      |   ✅   |  ✅   |  ✅   |

---

## Requirements

- [.NET SDK 10.0+](https://dotnet.microsoft.com/download)
- Some checks need elevation: full-disk scanning, process-memory inspection, and
  the behavior monitor require **Administrator (Windows)** or **root (Linux/macOS)**.

## Build

```bash
dotnet build SuperScanner.slnx
```

## Usage — CLI

```bash
dotnet run --project src/SuperScanner.Cli -- <path> [options]
```

| Option | Description |
|--------|-------------|
| `<path>` | Directory to scan (defaults to current directory) |
| `--full-disk` | Request full-disk consent (needs admin/root for protected files) |
| `-y, --yes` | Skip the interactive consent prompt |
| `--trace` | List this machine's outbound connections per process |
| `--trace-enrich` | Also resolve remote IPs via reverse-DNS + RDAP (read-only) |
| `--processes` | Inspect running processes; flag injected/unsigned modules |
| `--process-memory` | Also inspect process memory for injection signals (admin) |
| `--autoruns` | Audit persistence locations |
| `--monitor [secs]` | Watch live behavior via ETW for N seconds (Windows, admin) |
| `--reputation`, `--vt` | Look up findings' SHA-256 on VirusTotal (needs `VIRUSTOTAL_API_KEY`) |
| `--ai-config <path>` / `--allow-ai-upload` | Enable AI explanations of severe findings |
| `-h, --help` | Full help |

## Usage — Desktop GUI

Two front ends share the same engine:

- **Avalonia** (cross-platform): `dotnet run --project src/SuperScanner.App`
- **WPF** (Windows-only): `dotnet run --project src/SuperScanner.Wpf`

The GUI has tabs for Findings, Connections, Processes, Autoruns, and Behavior, with
checkboxes for each capability. On Windows, `build-launcher.cmd` publishes the WPF
app and creates a double-click shortcut.

## Optional integrations

**VirusTotal** — set `VIRUSTOTAL_API_KEY` (a free key works) and pass `--reputation`
(CLI) or tick the box (GUI). Only file **hashes** are sent — never file contents.
Subject to VirusTotal's API rate limits and [terms](https://www.virustotal.com/).

**AI explanations** — configure a provider via `superscanner.ai.json` (see
`superscanner.ai.example.json`). With your chosen provider, severe findings can be
explained in plain language. AI is off unless configured, and sending data to a
provider is a separate, explicit opt-in. API keys are read from environment
variables and are never stored by SuperScanner.

---

## How it works

A shared cross-platform `Core` library does the work; the CLI and the two GUIs are
thin front ends over it.

```
src/
├── SuperScanner.Core/   # engine: consent, scanning, analysis, classification,
│                        #         tracing, processes, persistence, behavior, AI,
│                        #         reputation, and pure parsers
├── SuperScanner.Cli/    # cross-platform command line
├── SuperScanner.Wpf/    # Windows desktop GUI (WPF)
└── SuperScanner.App/    # cross-platform desktop GUI (Avalonia)
tests/
└── SuperScanner.Tests/  # unit tests for the pure parsing logic
```

OS-specific behavior (signatures, memory, autoruns, ADS, ETW) lives behind
interfaces with per-OS implementations selected at runtime; on an unsupported OS a
capability simply reports that it's unavailable rather than guessing.

## Tests

The parsing logic (proc-maps, cron, systemd units, plists, registry/CSV) is covered
by a small zero-dependency test runner:

```bash
dotnet run --project tests/SuperScanner.Tests
```

---

## Limitations & known gaps

- Detection is heuristic and signature/reputation-assisted; it has **false
  positives and false negatives** by design and makes no completeness claim.
- It runs in **user mode** and cannot see kernel-mode rootkits, firmware, or
  anything that hides below the OS APIs it relies on.
- Linux/macOS OS-integration code is implemented and the parsers are unit-tested,
  but it has not been broadly validated on real hardware — **review before use**.
- Trust checks prove provenance (signed / package-owned), **not integrity** against
  tampering in all cases.
- macOS process-memory inspection is constrained by System Integrity Protection.

Contributions that improve coverage, accuracy, or platform validation are welcome.

## Security & responsible use

SuperScanner is intended for **defensive** use on systems you own or are authorized
to inspect. It is deliberately observational: it does not, and should not be
modified to, attack, exploit, or otherwise interfere with any third party or remote
host. If you find a security issue in SuperScanner itself, please open an issue or
contact the maintainers rather than disclosing it publicly first.

## Contributing

Issues and pull requests are welcome. Please keep the **read-only, trace-not-hack**
design intact — changes that add offensive/attack capability will not be accepted.

## License

Released under the [MIT License](LICENSE). It is provided **"as is", without
warranty of any kind**; the authors and contributors are not liable for any claim,
damages, or other liability arising from its use.
