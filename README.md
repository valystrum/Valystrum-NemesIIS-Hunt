# Valystrum NemesIIS Hunt

Read-only PowerShell hunt script for **CVE-2026-142748 ("NemesIIS")**, the pre-authentication
remote code execution vulnerability in classic ASP.NET on the .NET Framework, reachable through IIS.

The script checks a Windows IIS server for signs of exploitation, persistence, data exfiltration
and stolen ASP.NET machine keys, using indicators published by Field Effect, Rapid7, Huntress, Sophos, Acronis, Bitdefender, N-able, Microsoft, HoneyLabs, Hudson Rock, Elastic, Lupovis, Cynet, Arctic Wolf, Beazley, SentinelOne, ReversingLabs, ReliaQuest, Seqrite, ThreatLocker, Forescout, Guardz and others
(December 9–28, 2026; the full list is in [docs/SOURCES.md](docs/SOURCES.md)). It changes nothing on the server. Its only output is a CSV report (and, with `-Json` or `-JsonLines`, a JSON or JSON Lines report beside it) and a one-line summary on standard output.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/valystrum/Valystrum-NemesIIS-Hunt/badge)](https://scorecard.dev/viewer/?uri=github.com/valystrum/Valystrum-NemesIIS-Hunt)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Open source under the MIT License. Contributions are welcome, especially new indicators:
see [CONTRIBUTING.md](CONTRIBUTING.md).

---

## About the vulnerability

| | |
|---|---|
| CVE | CVE-2026-142748 ("NemesIIS") |
| Severity | CVSS 9.8, CWE-94 (code injection) |
| Affected | Classic ASP.NET on .NET Framework 3.5 and 4.6.2–4.8.1, via IIS (Windows Server 2012–2025, Windows 10/11). Also IIS-hosted products such as Exchange, SharePoint, WSUS, RD Web Access. |
| Not affected | .NET 5+ / .NET Core / ASP.NET Core |
| Fixed | .NET Framework security updates, December 8, 2026 |
| Exploited | Yes. CISA KEV since December 9, 2026. Mass exploitation reported from December 9. |

A single unauthenticated HTTP request can run code as the IIS application pool identity
(`w3wp.exe`). Observed follow-on activity includes web shells, IIS module backdoors, ASP.NET machine-key theft,
credential and cloud-token harvesting, Cobalt Strike, the TDGate RAT, cryptominers and
ransomware (360 reports Weaxor encrypting a compromised server; Sophos found Weaxor samples on 22 servers,
and Unit 42 saw a Mallox attempt blocked).

**Patching does not remove an attacker who is already in, and does not invalidate stolen
machine keys.** Patch, then hunt.

### Related IIS bugs from the same patch cycle

| CVE | What | Fix | Status (MSRC) | What the script does |
|---|---|---|---|---|
| CVE-2026-105519 | IIS path-equivalence bypass of access rules; needs ASP.NET Forms authentication or URL based authorization | Separate out-of-band Windows update, December 10 | Exploited | Compares the Windows revision with the fixed one and reports Medium if the fix is missing; on Server 2025 and Windows 11 24H2 to 26H2 it tells the normal update and the hotpatch apart |
| CVE-2026-145705 ("IIS2Bleed") | HTTP.sys memory read over HTTP/2 or HTTP/3 that can leak `web.config`, including an explicit machine key | December Windows cumulative update (also in the December 10 update) | Exploited: MSRC reports "reliable evidence of exploitation" since 2026-12-16, and CISA added it to the KEV catalog that day. A public proof of concept exists for the leak | Says in the patch step when the Windows revision lacks this fix, and reports the request pattern Elastic describes as an attempt (`NEM-HTTP-009`). No IPs or hashes are published |

## What it checks

| Step | Area | Examples |
|---|---|---|
| 1 | Patch status | `System.Web.dll` build against Microsoft's fixed builds, fix KBs, pending restart, Windows Server 2012 (no fix), Windows revision against the CVE-2026-105519 and IIS2Bleed fixes |
| 2 | Windows services | New services (7045/4697), services running from Temp/ProgramData, fake `svchost.exe`, `dllhost.exe` and `fontdrvhost.exe`, service names of a NemesIIS operator (`zc<14+ digits>`), unsigned binaries, hash matches |
| 3 | Persistence | `WinComponent` / `WinUpdate` / `WinWatchdog` / `MicrosoftEdgeUpdateTask<hex>` / `c2pytmp` / `c2sys` / `SysSh2` / `XMRIGM` tasks, the NemesIIS Autohunt worm's tasks (`WinDefUpd`, `WinDefUpdBoot`), the `chp` and `upjob` tasks (Medium), the Sorry ransomware task `\Microsoft\Windows\DeviceHealth\D<10 hex>` (also in events 4698 and 106), Run keys (incl. app pool hives; `WinComponent`, `WinHealthMonitor`, `GoogleUpdeter`), Startup folders, an Edge update task that starts another program, a task or Run value that starts a fake `dllhost.exe` or `fontdrvhost.exe`, the MyDaemon miner's service, task, Run value and Startup shortcut (`NEM-PERSIST-002`), start options that keep backup programs from running (`NEM-RANSOM-004`), new accounts (`svc_iis*`, `nmsadm`, `svc32`; `WsUsUpd` and `svcprobe1` Medium), members added to a domain admin group, DSHBackdoor's settings key, screen saver and logon script, `AppInit_DLLs` entries, Defender exclusions, Defender detections since `-Since` (from Defender's event log when the Defender cmdlets cannot be used) |
| 4 | Dropped files | `winsvc.exe`, `svc.exe`, `gp.exe`, `p.ps1`, `s.b64`, `o_<4-6 chars>.txt`, `kh_of<id>`, `win.exe` directly in a Temp folder, `nemes_ews`, `svchost2.exe`, `ncl.b64`, `n<12 hex>.txt`, `nem_probe.txt`, `client_console.exe`, `PotatoRun.exe`, `WebGrease.Ext.dll`, the Autohunt worm's `sihosts.exe`, `iis.exe` and `dllhost.exe`, Weaxor `.wxx` and `.rox` and other ransomware files (`.sorry`, `.tmpab`, `.tmpac`, `.nmss`), payload chunks (`cve.exe_<n>.b64`), machine-key and potato tool names (`machinekey-*.ps1`, `york-potato.bin`), `SvcTelemetry.dll`, copies of registry hives, … in Temp, SystemTemp, ProgramData, `C:\Users\Public`; Sorry ransomware staging (`C:\ProgramData\DeviceHealth_<10 hex>`, `SystemTemp\nemesis_url`); `C:\ProgramData\windows-check-tools.exe`; a RAT's `nem-rat-staging-<32 hex>` folder and side-loading drops in `C:\Users\Public` and `C:\ProgramData`; a miner agent's `C:\ProgramData\MinerMonitor` folder; the genuine `zoom.exe` that loads an attacker's DLL, in a Temp folder; Weaxor `svchost.<random>.exe` in System32 (`NEM-RANSOM-001`) |
| 5 | Web shells | `w<8 hex>.aspx`, `_vti_<6 hex>.aspx`, `svc_<6>.aspx`, `lib_<random>.aspx`, `default_<4 letters>.ashx`, `*.q7x`, `nx.aspx`, `z1.aspx` to `z9.aspx`, `zz_probe.txt`, `Core_v<digits>.aspx`, `fm_<hex>.aspx`, `sso-status.aspx`, new `iisstart.aspx`, `cache.aspx` and `NMSPLANT*.txt`, Exchange key-theft pages `GetMachineKey.aspx` and `aspnet_owa_auth.aspx`, the write test's `w.tmp` (Medium), copies of registry hives in a web root (High), command output `nms<hex>.txt`, `sh.aspx` (rated with Office Web Apps roots and `srv.exe`, `NEM-ARTEX-003`), new/changed web files containing command-execution or key-reading code (`MachineKeySection`) or a web shell's reply fields (`x64proc=` and `x64os=`, `NEM-SHELL-001`), in every IIS site path; IIS configuration that hides requests or loads extra code: logging switched off, a handler for image files, an ISAPI filter outside Windows, an unsigned or third-party module, the `FmMod` module, the NemMod backdoor assembly, an extension other than `.aspx` mapped to ASP.NET pages (`NEM-IIS-001`); app pools that store an account or run as LocalSystem |
| 6 | IIS / HTTPERR logs | One structured streaming pass over each W3C and HTTPERR log: attacker IPs, Unicode quotes in the URL path (decoded/encoded/`?` form, and `%u0022` / `%uff0c`), WinSxS and `aspnet_webadmin` paths, `...` segments, probe paths and PoC markers, long URLs, VB source and cookieless URLs, plus the behavioural `NEM-HTTP-*` rules and, where a site logs them, the exploit and implant headers (sent by a client `NEM-HTTP-011`, in the server's reply `NEM-HTTP-008`), a command in the `c` query parameter, IIS2Bleed attempts (a short-name 404, then a 206 with Win32 status 998, and, where a site logs the `Range` header, the range requests: `NEM-HTTP-009`), the NEMGUARD check a compromised server sends to itself (`NEM-HTTP-012`), replies with HTTP status 888 (`NEM-HTTP-010`), and the CVE-2026-105519 request shape, a `..` segment before and after the `?` (`NEM-HTTP-013`). Reads HTTPERR from the folder the registry names (and warns when HTTPERR logging is off), and `.gz` logs and the `.log` files inside a `.zip` in memory. Behind a load balancer, takes the client address from a logged `X-Forwarded-For` field. Can run offline over collected logs with `-LogPath` |
| 7 | Event logs | Commands spawned by `w3wp.exe` (including `MSBuild.exe`) and by compilers (4688, Sysmon), PowerShell script blocks (4104), file and registry audit (4663: carrier read then compile `NEM-AUDIT-001`, compiler writes `NEM-AUDIT-002`, ASP.NET key registry reads `NEM-AUDIT-003`), cleared event logs and Defender switched off (`NEM-RANSOM-003`), SQL Server starting a shell or switching on `xp_cmdshell` (`NEM-SQL-001`), IIS configuration events (29, 50) and IIS modules that failed to load (2282) (`NEM-IIS-002`). Host rules: AD discovery section labels (`NEM-AD-001`), ARTEX execution markers (`NEM-ARTEX-001`), the `w3wp.exe` -> `vbc.exe` -> `App_Web` -> command chain (`NEM-ARTEX-002`), RAT markers (`NEM-RAT-001`), tool markers that one vendor each reported (`NEM-CMD-001`), exploit check markers in a command the web server started (`NEM-CMD-002`), ASP.NET events 1309 and 1310 whose text carries the exploit's code (`NEM-APP-001`), and `w3wp.exe` loading the WScript.Shell library `wshom.ocx` where Sysmon logs image loads (`NEM-LOAD-001`) |
| 8 | Live state | Children of `w3wp.exe` (a shell, a known tool or `notepad.exe` High), Windows program names that run from another folder, the Autohunt worm's process names, the `System.Web` build each worker has loaded, odd modules in `w3wp.exe`, connections to IoC IPs, DNS cache, hosts file |
| 9 | Exfiltration & stolen keys | Key dump files, AD discovery output files (`o`, `e`), harvesting commands (incl. `set \| findstr` for cloud and AI keys, searches for wallet secrets, Vault searches, domain shares, the Azure Arc identity endpoint, potato tools: `NEM-ARTEX-004`; shadow copy deletion and service, log and defence tampering: `NEM-RANSOM-002`; IIS logging switched off, IIS module or GAC installs, app pool passwords read out, IIS logs deleted: `NEM-IIS-003`), machine keys to rotate (also the .NET 2.0 keys, the 32-bit view and the keys in loaded app pool profiles), ViewState forgery (1316, one row per source address), ysoserial.net gadget types named in ASP.NET events 1316 and 1309 (`NEM-VS-001`), the ASP.NET traversal error (1309), data returned to attacker IPs, staged files, outbound connections, BITS, exploit code, a carrier page renamed to `defauIt.aspx` in WinSxS, the exploit's breakout in generated VB source (also the Sorry loader's and a machine-key stealer's variants) or `.compiled` records or compiled page assemblies (`App_Web_*.dll`, named by what the code does) (`NEM-CACHE-001`) or web-shell reply fields left in `Temporary ASP.NET Files` or a site's own compile folder, compatibility overrides that disable the fix, settings that undo Microsoft's interim workaround (legacy path handling, an old or missing `targetFramework`, line pragmas, a Defender exclusion on the compile folder); related suspicious requests correlated into sequences (`NEM-CORR-001`) |

The full indicator list is in [docs/IOCS.md](docs/IOCS.md). **Where every indicator comes from, how it was
checked, and where the sources disagree is in [docs/SOURCES.md](docs/SOURCES.md).**

## Requirements

- Windows Server 2012 R2 or later (or Windows 10/11) with IIS
- Windows PowerShell 5.1 or PowerShell 7, **64-bit** (started from 32-bit Windows PowerShell, the script restarts itself in 64-bit)
- Run **as Administrator** (Security log, other users' profiles, HKLM)

Optional, but strongly improves coverage if it was enabled **before** the attack:
process creation auditing with command line (4688), Sysmon, PowerShell script block logging (4104),
IIS `sc-bytes` logging field, the IIS configuration log (`Microsoft-IIS-Configuration/Operational`, off by default), Windows Firewall logging, and file and registry auditing (4663) on the
WinSxS folder, `Temporary ASP.NET Files` and `HKLM\SOFTWARE\Microsoft\ASP.NET`. Leave HTTPERR logging
on (the default): many exploit attempts are only logged there. Keep the `sc-win32-status` field in the IIS log (also on by
default): the IIS2Bleed check needs it. A custom field for the `Range` request header lets it also see IIS2Bleed range
requests.

## Download and verify

Download `Valystrum-NemesIIS-Hunt.ps1` and `SHA256SUMS` from the
[latest release](https://github.com/valystrum/Valystrum-NemesIIS-Hunt/releases/latest). Releases from 1.3.0 on are
immutable: once published, their files and tag cannot be changed. From 2.6.0 on, a release workflow builds them from the tagged commit
after the tests pass, and signs a build provenance attestation for the script.

Check the hash (no extra tools):

```powershell
$expected = ((Get-Content .\SHA256SUMS) -split '\s+')[0]
(Get-FileHash .\Valystrum-NemesIIS-Hunt.ps1 -Algorithm SHA256).Hash -eq $expected   # True
```

With the GitHub CLI, check that the release is immutable, that the file is the release asset, and where it was built:

```powershell
gh release verify v2.6.0 --repo valystrum/Valystrum-NemesIIS-Hunt
gh release verify-asset v2.6.0 .\Valystrum-NemesIIS-Hunt.ps1 --repo valystrum/Valystrum-NemesIIS-Hunt
gh attestation verify .\Valystrum-NemesIIS-Hunt.ps1 --repo valystrum/Valystrum-NemesIIS-Hunt --signer-workflow valystrum/Valystrum-NemesIIS-Hunt/.github/workflows/release.yml
```

For a server without internet access, download the attestation and the trusted root on a connected machine, copy them
with the script, and verify offline:

```powershell
gh attestation download .\Valystrum-NemesIIS-Hunt.ps1 --repo valystrum/Valystrum-NemesIIS-Hunt   # writes sha256-<digest>.jsonl
gh attestation trusted-root > trusted_root.jsonl
gh attestation verify .\Valystrum-NemesIIS-Hunt.ps1 --repo valystrum/Valystrum-NemesIIS-Hunt --bundle .\sha256-<digest>.jsonl --custom-trusted-root .\trusted_root.jsonl
```

Online verification checks more: with `--bundle`, `gh` cannot tell whether the repository has since been renamed or its
name taken over. The hashes and attestations are for the release file; a copy from a git checkout can differ in line endings.

## Why security tools may flag this script

To recognise an attack, the script carries the attacker's own strings as search patterns: pieces of the NemesIIS exploit,
web shell names, and commands that switch off protection, clear event logs or dump credentials. Antivirus and EDR
products can flag it in three ways:

- **Hash match.** Feeds that collect exploit code for a CVE can list a file that only contains such patterns. The alert
  then names the SHA-256 of `Valystrum-NemesIIS-Hunt.ps1` as its triggering indicator, with a label such as "Defense
  Evasion" or "exploit kit" that comes from the list entry, not from anything the script did. This has happened to a
  release file.
- **Script text.** PowerShell passes each script to the antivirus before running it (AMSI), and the antivirus can match
  the attacker strings.
- **Behaviour.** Started from 32-bit PowerShell, the script runs again in 64-bit PowerShell. Up to 2.9.0 it passed
  that command encoded (`-EncodedCommand`), which behaviour rules flag; from 2.9.1 on it passes readable text. Run it in
  64-bit PowerShell and this step does not happen (in Intune: "Run script in 64-bit PowerShell host" set to Yes).

What to do:

1. Check that the file is a release: its SHA-256 must match `SHA256SUMS` and `gh attestation verify` must pass (see
   [Download and verify](#download-and-verify)). Do not allow a copy that fails either check.
2. Find out where the detection comes from. A custom indicator in your own console shows who added it: remove it or set
   it to allow. A listing from the vendor's own intelligence needs a false-positive report to that vendor, through your
   console or support portal.
3. Allow the file by its SHA-256, not by path or folder. Each release has its own hash.
4. [Open an issue](../../issues) with the product and the detection name, so others can find it.

The script does not hide or encode its patterns to get past antivirus: that would make it harder to review, and code
that hides from security tools is what it hunts for.

## Usage

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
.\src\Valystrum-NemesIIS-Hunt.ps1
```

Options:

```powershell
# Hunt from an earlier date and write the report to C:\IR
.\src\Valystrum-NemesIIS-Hunt.ps1 -Since '2026-12-01' -OutDir C:\IR

# Analyse logs collected from another server, on a workstation without IIS (also writes JSON)
.\src\Valystrum-NemesIIS-Hunt.ps1 -LogPath C:\Collected\web01-logs -OnlyIisLogs -Json -OutDir C:\IR

# From a fleet tool with a 10-minute limit: exit code, JSON Lines and a time budget
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Valystrum-NemesIIS-Hunt.ps1 -ExitCode -JsonLines -MaxMinutes 8
```

Offline mode (`-LogPath` with `-OnlyIisLogs`) runs the same parser, normalization and `NEM-HTTP-*`
rules over collected W3C and HTTPERR logs, performs no host inspection and makes no network
connections (unless `-CheckUpdate` is added). Paths are traversed with bounded depth, reparse points are skipped and network/remote
paths are flagged.

| Parameter | Default | Meaning |
|---|---|---|
| `-Since` | `2026-12-08` | Start of the hunt window, in local time (IIS log times are UTC and are converted before comparing). For a wider look use `2026-12-04`: ESET saw scanning through a shared relay network from that date. Scanning is not exploitation |
| `-OutDir` | current folder | Where the CSV (and optional JSON or JSON Lines) report is written |
| `-ExitCode` | off | Set the exit code for RMM tools (see below) |
| `-PrivateIocFile` | none | Local JSON file with your own SHA-256 indicators, `{"sha256": ["<64 hex>", ...]}` |
| `-CorrelationMinutes` | `15` | Window for grouping related suspicious requests from one IP (NEM-CORR-001) |
| `-Json` | off | Also write a JSON report next to the CSV |
| `-LogPath` | none | One or more folders of previously collected IIS/HTTPERR logs to analyse (offline; IIS not required). `.log`, `.gz` and `.zip` files are read |
| `-OnlyIisLogs` | off | Run only the log-detection engine; skip all host inspection. Without `-LogPath` it still reads the IIS config, only to find each site's log folder |
| `-JsonLines` | off | Also write the findings as JSON Lines (`.jsonl`) next to the CSV, ending with a summary line |
| `-ExcludeRule` | none | Rule IDs to leave out of the report and the exit code, for example `NEM-HTTP-005` (see [Fleet tools](#fleet-tools)) |
| `-MaxMinutes` | `0` (no limit) | Run-time budget in minutes (1-1440) for tools that stop a script after a fixed time (see [Fleet tools](#fleet-tools)) |
| `-CheckUpdate` | off | Ask GitHub whether a newer release exists. The only network connection the script makes (see [Is this the latest version?](#is-this-the-latest-version)) |
| `-SummaryOnly` | off | Print only the one-line JSON summary on standard output (no console report, no warnings); the reports are written as usual |
| `-RemediationsExitCode` | off | Exit code 1 when `-ExitCode` would give 1 to 4, else 0, for Intune Remediations (see [Fleet tools](#fleet-tools)) |

To run it on several servers:

```powershell
$servers = 'web01','web02'
Invoke-Command -ComputerName $servers -FilePath .\src\Valystrum-NemesIIS-Hunt.ps1 -ArgumentList '2026-12-08','C:\Windows\Temp'
```

For Intune, ConfigMgr, Defender Live Response, Velociraptor, N-able, Azure Arc and long remoting runs, see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## Output

Findings are printed in colour and saved to
`Valystrum-NemesIIS-Hunt_<SERVER>_<yyyyMMdd-HHmmss>.csv`. The first five columns
(`Severity, Check, Detail, Host, Tool`) are unchanged for existing consumers; after them come
`EvidenceType, Confidence, RuleId, TimestampUTC, SourceFile, SourceLineNumber, SourceIP, HttpMethod,
HttpStatus, MatchedIndicators, CorrelationId, RecommendedAction`. `EvidenceType` separates exposure
from an exploitation attempt from post-exploitation activity, and `Confidence` (Low/Moderate/High)
rates the strength of the evidence, not the probability of compromise. For a log read from inside a `.zip`,
`SourceFile` is `<archive>.zip|<entry>`. `-Json` writes the same rows
as a `.json` file beside the CSV. The detail and matched-indicator fields are **redacted on export**
(machine keys, passwords, tokens including Vault tokens and `*_TOKEN=` variables, `net use` passwords,
cookies, ViewState become a short hash reference), while the
console keeps the operator's raw view; the CSV formula-injection guard covers every text column. The rule
behind each `NEM-*` finding is documented in
[docs/IOCS.md](docs/IOCS.md#behavioural-detection-rules-engineering-heuristics).

Every row also says which run it came from, in six columns after `RecommendedAction`: `ToolVersion, RunId,
RunStartUTC, RunEndUTC, HuntSinceUTC, CatalogueAsOf`. Times are UTC (`2026-12-12T09:07:30Z`), `RunId` is a new GUID for
each run, and `CatalogueAsOf` is the date the built-in indicator lists were last checked against their sources. The
columns come last, so existing consumers keep working, and rows from many servers and runs can be merged. `-JsonLines`
writes the same rows as JSON Lines (`.jsonl`: UTF-8 without BOM, one object per line with `RecordType` `Finding`), followed
by one `Summary` line that also lists the coverage gaps.

| Severity | Meaning | Action |
|---|---|---|
| **High** | Evidence the server or host wrote itself: a file, a process, a reply header, generated exploit code, a published hash, this server connecting to a listed address | Investigate urgently as a likely compromise (high-urgency, not proof) |
| **Medium** | An exploitation attempt, or something suspicious to review. What a client sends (the URL, headers, its address, text ASP.NET copies into an event) is never High on its own, and a status code never proves success | Review manually |
| **Info** | Context (versions, folders scanned, keys present) | None |

An attempt is not a compromise, and an unknown is not clean. When attempts reached the server while it ran the
unpatched code, or when the patch time is not known (`-OnlyIisLogs`, no install date, no restart seen, a log line
without a time), the report adds "Attempt outcome unknown" (Medium): requests do not show whether an attempt worked, so
look at the host findings before calling the server clean. When the fix was installed and the server restarted before
the first attempt, and no finding says the fix may be off (a compatibility override, an old `System.Web.dll` in
`w3wp.exe`), the attempts met patched code: an Info row "Attempt outcome" says so, and the attempt rows (log patterns,
`NEM-HTTP` request rules, per-client rows, correlated sequences, 1316, 1309, ASP.NET events with exploit code, the 4663
carrier read and inbound firewall lines) become Info. Scanner probes alone then do not flag a patched server. Host
evidence keeps its rating, and so do `NEM-HTTP-009` and `NEM-HTTP-013`: the HTTP.sys and IIS bugs the .NET fix does not
close.

Patch and configuration findings (a missing update, an old `System.Web.dll` in a running `w3wp.exe`, a compatibility override, a setting that undoes Microsoft's interim workaround) are shown as High or Medium in the CSV but counted as **Exposure** in the summary: they mean the server is vulnerable, not that it was attacked. The "compromised" message needs a real indicator. A telemetry-coverage section reports, for each evidence source (IIS W3C and HTTPERR logs, IIS request logging, 4688/Sysmon/4104/4663 events, the IIS configuration log, Defender history, Temporary ASP.NET Files, IIS config and registry), one of seven states - Not configured, Not available, Access denied, Read failed, Incomplete, No relevant events, or Successfully inspected - so a source with zero matching events is distinguished from one that could not be read. `Incomplete` is a source that was read but does not reach back to `-Since`: an event log whose oldest event is later (overwritten or cleared; a large update can fill a 20 MB Security log in minutes), or an IIS log folder that starts more than a day later with no older file. Sources that could not be inspected in full are summarised as coverage gaps.

### Private indicators

`-PrivateIocFile C:\IR\private.json` adds your own SHA-256 hashes to the built-in ones. The file must be local (no share, no URL), at most 1 MB, and every entry must be 64 hex characters. A bad file stops the run, so a typo cannot give a false all-clear. The hashes are checked on the same files as the built-in ones (service binaries, dropped files, temp and shared folders, generated ASP.NET files), not on the whole disk. Keep the file out of this repository.

### Is this the latest version?

Indicators change quickly, and an old copy misses the new ones. Two checks help:

- Without any network access, the report has an Info row (and the console a yellow line at the end) when the built-in
  indicator lists were last checked more than 14 days ago. That date is the `CatalogueAsOf` column.
- `-CheckUpdate` asks GitHub for the latest release (`api.github.com/repos/valystrum/Valystrum-NemesIIS-Hunt/releases/latest`)
  and reports whether this copy is up to date, older or newer, with a link to the releases page. It is off by default and
  it is the only network connection the script makes: the request carries a User-Agent with the script's version, and
  GitHub sees the server's IP address. When GitHub cannot be reached (no internet, a proxy or a firewall) the report says
  it could not check. The result is never a finding that changes the exit code. GitHub allows 60 requests an hour from
  one IP address without a login, so on many servers behind one address, check from one machine instead. The summary
  line's `latestVersion` holds the latest release found.

### Exit codes for RMM tools

Add `-ExitCode` and run the script with `powershell.exe -File` (not `Invoke-Command -FilePath`, which drops the code):

| Code | Meaning |
|---|---|
| 0 | No indicators in what could be read, not exposed, everything could be read. Not proof of a clean server. Attempts that met patched code are Info and do not count |
| 1 | Medium findings, which include exploitation attempts: review (the summary's `attemptsOnly` and `outcomeUnknown` say more) |
| 2 | High indicators: evidence the host wrote itself. Investigate urgently as a likely compromise (not proof) |
| 3 | No indicators, but something could not be read or does not reach back to `-Since` (see the coverage gaps), or the run was cut short by `-MaxMinutes` |
| 4 | No indicators, but exposed: unpatched, or a setting that can disable the fix or undo Microsoft's workaround |

An indicator outranks exposure, and exposure outranks a coverage gap. Findings left out with `-ExcludeRule` do not count. Without `-ExitCode` the exit code is unchanged.

A coverage gap (exit code 3) is one of: the run was not elevated, it ran in 32-bit PowerShell and could not restart in
64-bit, `-MaxMinutes` cut it short, there were no process-creation (4688) events in the
window (process auditing is then off), no IIS log file was read, HTTPERR logging or IIS request logging is switched off,
the IIS log does not record the client address or the URL (`c-ip`, `cs-uri-stem`, `cs-uri-query`), or a source that
exists could not be read (access denied, a read error, a log file or archive that could not be opened or was cut off at
the record limit, a log file without a `#Fields:` line), or a source does not reach back to `-Since` (`Incomplete`, also
for Sysmon and the other optional sources). Logging switched off is also a Medium finding, so the exit code is then 1. A source that a
healthy server may simply not have - Sysmon, Defender history when another antivirus is installed, HTTPERR files, an
empty compile cache - is listed as `Not available` in the coverage table and does not change the exit code. No 4663
events at all is listed as `Not configured` (file and registry auditing is not set up, which is common) and does not
change the exit code either; neither does the IIS configuration log, which is off by default.

The report never contains secret values, only which kind of secret was found and where.

### Fleet tools

For Intune, ConfigMgr, Defender Live Response, Velociraptor and RMM tools:

- **Summary line.** The last line the script writes to standard output is one line of JSON, at most 1,000 characters:

  ```json
  {"verdict":"Medium","exitCode":1,"high":0,"medium":2,"exposure":0,"gaps":1,"partial":false,"attempts":14,"attemptsOnly":true,"outcomeUnknown":false,"mode":"host","excludedRules":[],"host":"WEB01","version":"2.14.0","latestVersion":null,"runId":"...","report":"C:\\IR\\Valystrum-NemesIIS-Hunt_WEB01_20261212-090730.csv"}
  ```

  `verdict` is `High`, `Medium`, `Exposure`, `CoverageGap` or `NoIndicators`, and `exitCode` is the code `-ExitCode` gives,
  also when it is not used. `attempts` counts the log requests rated as exploitation attempts; `attemptsOnly` is true
  when every High and Medium finding (exposure aside) is an attempt; `outcomeUnknown` is true when attempts reached the
  server while it ran the unpatched code or when that is not known. `attempts` above 0 with `outcomeUnknown` false and no
  High or Medium means the attempts met patched code. `mode` is `host`, or `logsOnly` with
  `-OnlyIisLogs`. `partial` is also true when the output cap dropped findings. Tools keep only part of a script's output (Intune Remediations 2,048 characters, ConfigMgr Run
  Scripts 4 KB, N-able 1,000 characters, of which it shows 255). Their documentation does not say which part, so check
  what yours shows. The summary is also the last line of the `-JsonLines` file. With `-SummaryOnly` it is the only line:
  no console report and no warnings, so nothing else competes for the space.
- **Script size.** Intune platform scripts must be under 200 KB and N-able takes at most 65,535 characters; this script is
  larger. Package it as an Intune Win32 app, or put it on the servers and run it with a short launcher
  ([docs/DEPLOYMENT.md](docs/DEPLOYMENT.md); for N-able, `tools/Invoke-NableHunt.ps1`).
- **64-bit.** Intune runs platform scripts in 32-bit PowerShell unless "Run script in 64-bit PowerShell host" is set to
  Yes. 32-bit PowerShell on 64-bit Windows sees a redirected System32 and registry, so the script starts the same hunt
  again in 64-bit PowerShell, with the same parameters and working folder, and passes its exit code on. If it cannot (for
  example when it was not started from a file, or a parameter value holds a double quote), it runs on with a warning and
  a coverage gap.
- **Time limits.** Defender Live Response stops a script after 10 minutes through the API (30 minutes for `run` in the
  portal), Velociraptor after 600 seconds by default, Intune platform scripts after 30 minutes and ConfigMgr Run Scripts
  after one hour. With `-MaxMinutes` the script skips the steps it has no
  time left for and still writes its report (30 seconds are kept back for that). A step that has started runs to its end,
  except the IIS log pass and the file walks, which stop part-way, so set it a little under the limit: `-MaxMinutes 8` for
  10 minutes. Skipped and stopped steps are coverage gaps (exit code 3 when nothing else was found), the summary says
  `"partial":true`, and the console prints `PARTIAL RUN`.
- **Known noise.** `-ExcludeRule NEM-HTTP-005` leaves one rule's findings out of the report, the counts and the exit code.
  An Info row per rule says how many findings it left out and how many were High, and the console warns when a High
  finding was left out.
- **Intune Remediations** treat only exit code 1 as "issue detected". `-RemediationsExitCode` gives 1 for every code from
  1 to 4 and 0 otherwise; the summary line keeps the detailed `exitCode`.
- **Merging.** `tools/Merge-HuntReports.ps1 -Path <folder> -OutDir <folder>` merges the reports of many servers into
  `NemesIIS-Fleet-Findings.csv` and `NemesIIS-Fleet-Hosts.csv` (a row per report with the verdict, the counts, the script
  version and `OldCopy` for a server that ran an older copy or older indicator lists).

### Indicators for other tools

`tools/Export-Iocs.ps1 -OutDir <folder>` exports the IP, domain and SHA-256 indicators of `data/indicators.json`
(not the behavioural ones, not Retired or expired records):

- `NemesIIS-Defender-<type>-NNN.csv`: Microsoft Defender for Endpoint custom indicators, one file per type and at most
  500 rows per file, as the portal imports them (Settings > Endpoints > Indicators > Import). The action is Audit (an
  alert, no block); `-Action Block` blocks (BlockAndRemediate for file hashes). Outside Microsoft Edge, IP and domain
  indicators need network protection in block mode, and a tenant holds at most 15,000 indicators.
- `NemesIIS-STIX21.json`: a STIX 2.1 bundle with one indicator per record, the CVE and the source in
  `external_references`, and IDs that stay the same on every export, so a threat intelligence platform updates
  its objects instead of adding copies.
- `NemesIIS-IPv4.txt`, `NemesIIS-Domains.txt`, `NemesIIS-SHA256.txt`: one value per line.

Scanner IPs on shared cloud and mobile ranges are Low confidence and expire; block them with care.

## If there are High findings

1. **Isolate** the server. Preserve IIS and HTTPERR logs (HTTPERR may be in the folder `ErrorLoggingDir`
   names; keep old `.gz` and `.zip` logs too), `C:\Windows\Temp`, `Temporary ASP.NET Files`, any compile
   folder a site sets with `<compilation tempDirectory>`, and suspicious files **before** changing anything.
   Do not clear the compile cache first: an empty cache proves nothing.
2. **Patch**: install the December 2026 .NET Framework update *and* the Windows update of December 10
   or later. Only that Windows update fixes CVE-2026-105519; the one of December 8 does not. Both fix the
   related HTTP.sys bug CVE-2026-145705 ("IIS2Bleed"), which can leak `web.config` including an explicit
   machine key. Restart the server. Check that every .NET Framework package of December is installed: on one server
   that missed one, exploit requests kept compiling code for hours after two restarts (Sophos).
3. **Rotate** all ASP.NET machine keys (`web.config`, root `web.config`, `machine.config`, and the auto-generated
   keys: `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys` and `2.0.50727.0\AutoGenKeys`, both also under
   `WOW6432Node`, and the `AutoGenKey` values in an app pool identity's own profile,
   `HKU\<SID>\Software\Microsoft\ASP.NET\<version>`), connection strings and service-account passwords. Invalidate
   existing sessions. A pool recreated with the same name gets the same SID and keeps its old auto-generated key, and
   servers cloned from one image made after the keys were generated share them (Dalili).
4. **Remove** web shells, planted IIS modules and dropped files only after steps 2 and 3. One operator
   checked its shells every few minutes and put back any that were gone (Hudson Rock). The NemesIIS Autohunt worm
   downloads itself again through its scheduled tasks `WinDefUpd` and `WinDefUpdBoot`: remove those first.
   When the evidence is saved and the server is patched, stop IIS and delete the sites' folders in
   `Temporary ASP.NET Files`: a compiled exploit page left there runs again on the same request, also after a
   restart of the web service, and leaves no compiler trace (AhnLab, in its own test setup).
5. **Investigate** credential use and lateral movement. If the server ran in AWS, Azure or GCP,
   review the instance role / managed identity activity in the cloud audit logs.
6. **Rebuild** from a known-good image if activity went beyond discovery commands.

## Limitations

- No High findings is **not** proof the server is clean. Some evidence only exists if
  auditing was enabled beforehand, and code running inside `w3wp.exe` can read configuration and
  keys without starting a process.
- Indicators change quickly. IPs, domains and hashes are kept in `data/indicators.json` with their source, dates
  and review state; `tools/Test-IocFreshness.ps1` lists the ones due for review (it never removes one) and
  `tools/Sync-Iocs.ps1 -Write` regenerates the blocks at the top of the script. The script itself never reads
  the catalogue and makes no network connection unless `-CheckUpdate` is given.
- A single IP or domain match is reported at Moderate confidence: addresses change hands and hosting is shared.
  Requests, error events and rejected ViewState from a listed address are attempts (Medium); this server connecting to
  one is High, and a live connection only when its process is a finding too.
  A hash match confirms the file (`ConfirmedArtifact`), not which vulnerability brought it.
- The indicators from the 360 report (Weaxor and Sorry ransomware cases) are third-party and were not independently
  verified. Its three scanner IPs on cloud and mobile ranges are Low confidence with an expiry date and report Medium / Low
  on their own. 360 saw mostly HTTP 500 responses on a compromised host: a 500 does not mean an attempt failed.
- The two hosts from a community post on Reddit's r/threatintel (2026-12-14) are cited by public urlscan.io scans that show
  them serving the files the post names; the post itself was not independently verified, and its file names (`recon.ps1`,
  `l4.status`, `miner.log`, `defauIt.aspx` and others) report Medium. The `Chrome-2.exe` hash comes from a security
  researcher's abuse report that does not mention NemesIIS; HoneyLabs saw NemesIIS attackers fetch the same file.
- The HoneyLabs indicators come from its own honeypots. 68 of its 96 addresses only sent exploit or marker checks, mostly
  from DigitalOcean and Google Cloud: they are Low confidence with an expiry date and report Medium / Low on their own.
- Fixed builds and KBs come from Microsoft's MSRC update guide. Windows Server 2012 / 2012 R2 have
  no fix; the script reports them as unpatchable.
- Defender detection history is only as complete as Defender's own retention. It comes from the Defender cmdlets, or from Defender's event log (1116, 1117) when the cmdlets cannot be used; both need an elevated session for the full list. A detection since `-Since` is High when Microsoft gave its name to this campaign or to IIS backdoors and web shells, or when its file is under `inetpub`, `wwwroot` or `Temporary ASP.NET Files` or Defender saw it in `w3wp.exe` (`NEM-AV-001`; a web root in another folder is not recognised there). CVE-2026-105519 names are Medium, and so are other detections, whether or not they relate to NemesIIS.
- File-name matches are reported by name alone. For the generic name `install.ps1`, a file that is old or validly signed (for example a hardware vendor's installer) is Medium, and the finding names the signer. An unsigned file created or changed inside the window is High. A signature only says who signed the file, so still check the content before acting.
- Commands that look like harvesting (config reads, secret searches, archiving, uploads, domain discovery, cloud metadata) are matched on every command on the host, so backup, monitoring and admin scripts match too. They are High only when `w3wp.exe` started them, otherwise Medium; machine-key, credential-dumping and potato privilege-escalation commands are always High. Domain discovery (`whoami /groups`, `net user /domain`, ...), domain share access, Vault searches, the Azure Arc endpoint and the `set /a` execution check are Info unless `w3wp.exe` started them: running them is never on its own a sign of compromise. WMI process creation, `netsh winhttp show proxy`, `robocopy /L /BYTES` and `fsutil file createnew` are Medium from any parent, because one operator started its payload through WMI rather than from `w3wp.exe`.
- `NEM-ARTEX-002` links the compiler, the `App_Web` assembly and the command by parent process id and time, so the link is inferred, not proven. It needs process-creation events with command lines (4688 with command-line logging, or Sysmon); the `App_Web` stage comes from file times, because image-load events are not read for it. Without command lines in 4688 events the coverage table reports `Not configured`.
- The `X-Cmd`, `X-P`, `X-Marker`, `X-NT`, `X-C`, `X-F`, `X-S` and `X-Implant-Token` headers are only visible when a site logs them as custom fields, which is rare. Add them in IIS logging (as request headers, and `X-Marker`, `X-NT` and `X-NemesIIS` also as response headers) to see the next attempt. A header a client sent is an attempt (`NEM-HTTP-011`, Medium); only a header in the server's reply is High (`NEM-HTTP-008`). IIS 8.5 and later log a custom field under the name you give it, so the script takes the side from `applicationHost.config`; with `-LogPath` that file is not read and such a field counts as sent by the client. The coverage table then says `Not configured`: no finding is not a clean result. The `X-Bot-Secret` header is sent by the RAT to its server, so it can only show up in command lines and script blocks on this host, not in IIS logs.
- The ARTEX markers and the `ARTEX-P5-` and `ARTEX-FLEET-` strings are reported as execution markers, never as attribution: they can be imitated.
- The tool skips its own PowerShell script blocks (4104) by comparing them with its own source. Blocks left by another version of the tool cannot be verified that way: they are counted in one Info line, not rated. A script that imitates the tool's marker words ends up in that line too, so review it if the tool was not run in that period.
- ASP.NET Application events (1309, 1310) show attempts that failed. In a public lab test (Patzke, SigmaHQ) only the
  rejected attempt wrote 1309, and a successful exploit left no Application event, so no such event does not show that
  nothing ran.
- Memory-only implants (for example a module injected into `w3wp.exe`) leave little for a script to
  find. The loaded-module and `Temporary ASP.NET Files` checks are best-effort.
- The 4663 rules (`NEM-AUDIT-*`) need file and registry auditing (SACLs) on WinSxS, `Temporary ASP.NET Files` and the
  ASP.NET key registry, set before the attack. Most servers have none; the coverage table then says `Not configured`.
  The compile cache can be cleared (by a redeploy, an administrator or the attacker), so an empty cache proves nothing.
- ViewState failures (1316) that all fall within 24 hours after the machine key last changed in a config file are Info.
  24 hours stands in for Elastic's "expected session lifetime", and a rotation of only the auto-generated keys (in the
  registry) is not seen.
- `NEM-VS-001` needs the gadget's type name in the text of an ASP.NET event. A forged ViewState that runs without an
  error, or a gadget the list does not name, leaves no such event. The lines where ASP.NET copies the request (address,
  Referer, path, User-Agent, ViewState, URL) are ignored, and the finding is Medium: an exception message can still quote
  client text, so read the event before rotating keys on this alone.
- The patch time comes from the Setup log (the servicing record of the fix KB, to the second): the fix counts as active
  from the later of its Installed time and the last restart, and only if that restart came after the install began.
  Earlier restarts are not used, as a time written right after a start can be off when the clock was wrong. Without a
  Setup record only the install day is known (Windows writes it as the UTC day), and only a last restart on a later day,
  in local time and in UTC, counts. So a server restarted again
  after the fix, a fix that is not in the installed-update list, or a restart still pending leave earlier attempts
  "outcome unknown": never patched too early.
- Behind a load balancer or reverse proxy, `c-ip` is the proxy. Log `X-Forwarded-For` as a custom field (IIS 8.5 and
  later) and the script takes the client from it when `c-ip` is a private address: the right-most public address, as the
  entries to its left can be forged. With a public `c-ip` the header is ignored, and a CDN in front of the balancer shows
  up as the client.
- The workaround checks (legacy path handling, `targetFramework`, line pragmas, the Defender exclusion) are exposure, not
  indicators: Medium while the .NET fix is missing or its state is unknown, Info once it is installed. A switch set in the
  application's start-up code is not seen. .NET 2.0 to 3.5 applications cannot turn legacy path handling off.
- `NEM-HTTP-009` (IIS2Bleed) needs the `sc-win32-status` field. It flags an attempt: it cannot tell whether memory was
  returned, and it does not check the protocol (HTTP/2 or HTTP/3), which the W3C log does not record by default.
- IIS configuration events (29, 50) need the `Microsoft-IIS-Configuration/Operational` log, which is off by default
  (`wevtutil sl Microsoft-IIS-Configuration/Operational /e:true`); event 50 does not say what changed. Third-party
  managed modules are Info unless their config file changed in the window: compare them with your own list.
- Coverage states are classified from Windows error text, which is English-matched: on a localised
  Windows a denied event-log read may show as `Read failed` rather than `Access denied`. The failure
  is still recorded, never hidden. In `-OnlyIisLogs` mode the host sources are reported as
  `Not available` by design, so exit code 3 (coverage gaps) is expected there.
- Behavioural `NEM-HTTP-*` and `NEM-CORR-001` findings are engineering heuristics, not vendor
  signatures: they flag an exploitation *attempt* for review, not a confirmed compromise. Tune or
  disable a rule if a specific application trips it (`-ExcludeRule`, after checking it on that server).
- `-MaxMinutes` is a best effort. A step that has started is not interrupted (reading the event logs of a busy server can
  take minutes); only the IIS log pass and the Temp, web-root and compile-cache walks stop part-way, and listing a very
  large Temp folder is not interrupted either. A partial run is a coverage gap, never a clean result.

## Repository layout

```
src/Valystrum-NemesIIS-Hunt.ps1   the hunt script
tests/Hunt.Tests.ps1              Pester tests (parsing, regexes, IIS log analysis, host rules)
tests/Tools.Tests.ps1             Pester tests for the tools
data/indicators.json              IOC catalogue (development only; the script does not read it)
tools/Sync-Iocs.ps1               validates the catalogue, checks or regenerates the script's IoC blocks
tools/Test-IocFreshness.ps1       lists indicators due for review (24 h / 72 h / 7 days by category, or past `expires`)
tools/Export-Iocs.ps1             exports indicators for Defender (CSV), STIX 2.1 and plain lists
tools/Merge-HuntReports.ps1       merges the reports of many servers, with a row per report
tools/Invoke-NableHunt.ps1        N-able launcher for a copy of the script on the server
tools/New-ReleaseNotes.ps1        release notes from CHANGELOG.md (used by the release workflow)
docs/IOCS.md                      indicators of compromise with sources
docs/SOURCES.md                   every source, how it was checked, where sources disagree
docs/DEPLOYMENT.md                running the hunt with Intune, ConfigMgr, Live Response, N-able and others
.github/workflows/ci.yml          PSScriptAnalyzer and InjectionHunter, catalogue sync check, Pester on Windows Server 2022 and 2025
.github/workflows/release.yml     tests a vX.Y.Z tag, then drafts the release with SHA256SUMS and an attestation
.github/workflows/scorecard.yml   OpenSSF Scorecard
.github/dependabot.yml            updates the SHA-pinned actions
CONTRIBUTING.md  CODE_OF_CONDUCT.md  CHANGELOG.md  SECURITY.md  CITATION.cff  LICENSE
.github/ISSUE_TEMPLATE/           bug report, false positive, new IoC, feature request
.github/pull_request_template.md
```

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Invoke-ScriptAnalyzer -Path .\src -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester .\tests -Output Detailed
```

CI also runs the InjectionHunter 1.0.0 rules and fails on Windows PowerShell 5.1 compatibility problems and on a short
list of security rules; see `.github/workflows/ci.yml`.

## Contributing

New indicators, detections and bug fixes are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
first: every new IoC needs a public source, and pull requests must keep the script read-only.
Report vulnerabilities in this tool privately, as described in [SECURITY.md](SECURITY.md).

## Sources

- Field Effect: [Mass exploitation of NemesIIS (CVE-2026-142748) against IIS servers](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748)
- Rapid7: [NemesIIS (CVE-2026-142748): Critical Unauthenticated RCE in Microsoft .NET Framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)
- Tenable: [CVE-2026-142748 (NemesIIS) FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework)
- Help Net Security: [Microsoft fixes NemesIIS](https://www.helpnetsecurity.com/2026/12/09/nemesiis-cve-2026-142748-december-2026-patch-tuesday/)
- Microsoft Security Update Guide: CVE-2026-142748
- CISA Known Exploited Vulnerabilities Catalog: CVE-2026-142748

The full list of sources, and how each one was checked, is in [docs/SOURCES.md](docs/SOURCES.md).

## License

Copyright (c) 2026 Valystrum and contributors. Released under the [MIT License](LICENSE).

Indicators in this repository come from public reporting by the vendors listed under Sources.
The software comes with no warranty: no findings does not guarantee a system is clean.
