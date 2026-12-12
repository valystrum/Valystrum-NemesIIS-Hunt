# Valystrum NemesIIS Hunt

Read-only PowerShell hunt script for **CVE-2026-142748 ("NemesIIS")**, the pre-authentication
remote code execution vulnerability in classic ASP.NET on the .NET Framework, reachable through IIS.

The script checks a Windows IIS server for signs of exploitation, persistence, data exfiltration
and stolen ASP.NET machine keys, using indicators published by Field Effect, Rapid7, Huntress, Sophos, Acronis, Bitdefender, N-able, Microsoft, HoneyLabs, Hudson Rock, Elastic, Lupovis, Cynet, Arctic Wolf and others
(December 9–12, 2026; the full list is in [docs/SOURCES.md](docs/SOURCES.md)). It changes nothing on the server. Its only output is a CSV report (and, with `-Json`, a JSON report beside it).

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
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
| CVE-2026-105519 | IIS path-equivalence bypass of access rules; needs ASP.NET Forms authentication with path-based rules | Separate out-of-band Windows update, December 10 | Exploited | Compares the Windows revision with the fixed one and reports Medium if it is lower |
| CVE-2026-145705 ("IIS2Bleed") | HTTP.sys memory read over HTTP/2 or HTTP/3 that can leak `web.config`, including an explicit machine key | December Windows cumulative update (also in the December 10 update) | Not exploited; a public proof of concept exists for the leak | Says so in the patch step. No detection yet: Talos, Unit 42, Wiz and Elastic describe request patterns, but no IPs or hashes |

## What it checks

| Step | Area | Examples |
|---|---|---|
| 1 | Patch status | `System.Web.dll` build against Microsoft's fixed builds, fix KBs, pending restart, Windows Server 2012 (no fix), Windows revision against the CVE-2026-105519 fix |
| 2 | Windows services | New services (7045/4697), services running from Temp/ProgramData, fake `svchost.exe`, unsigned binaries, hash matches |
| 3 | Persistence | `WinComponent` / `WinUpdate` / `WinWatchdog` / `MicrosoftEdgeUpdateTask<hex>` tasks, Run keys (incl. app pool hives; `WinComponent`, `WinHealthMonitor`), Startup folders, new accounts (`svc_iis*`), Defender exclusions, Defender detections since `-Since` |
| 4 | Dropped files | `winsvc.exe`, `svc.exe`, `gp.exe`, `p.ps1`, `s.b64`, `o_xxxxxx.txt`, `n<12 hex>.txt`, `nem_probe.txt`, `client_console.exe`, `PotatoRun.exe`, `WebGrease.Ext.dll`, Weaxor `.wxx` and other ransomware files (`.sorry`, `.tmpab`), … in Temp, ProgramData, `C:\Users\Public`; Weaxor `svchost.<random>.exe` in System32 (`NEM-RANSOM-001`) |
| 5 | Web shells | `w<8 hex>.aspx`, `_vti_<6 hex>.aspx`, `svc_<6>.aspx`, `zz_probe.txt`, `sh.aspx` (rated with Office Web Apps roots and `srv.exe`, `NEM-ARTEX-003`), new/changed web files containing command-execution code or a web shell's reply fields (`x64proc=` and `x64os=`, `NEM-SHELL-001`), in every IIS site path; new native IIS modules |
| 6 | IIS / HTTPERR logs | One structured streaming pass over each W3C and HTTPERR log: attacker IPs, Unicode quotes in the URL path (decoded/encoded/`?` form), WinSxS and `aspnet_webadmin` paths, `...` segments, probe paths and PoC markers, long URLs, VB source and cookieless URLs, plus the behavioural `NEM-HTTP-*` rules and, where a site logs them, the exploit and implant headers (`NEM-HTTP-008`), and a command in the `c` query parameter. Reads HTTPERR from the folder the registry names (and warns when HTTPERR logging is off), and `.gz` logs and the `.log` files inside a `.zip` in memory. Can run offline over collected logs with `-LogPath` |
| 7 | Event logs | Commands spawned by `w3wp.exe` and by compilers (4688, Sysmon), PowerShell script blocks (4104), file and registry audit (4663: carrier read then compile `NEM-AUDIT-001`, compiler writes `NEM-AUDIT-002`, ASP.NET key registry reads `NEM-AUDIT-003`), cleared event logs and Defender switched off (`NEM-RANSOM-003`), SQL Server starting a shell or switching on `xp_cmdshell` (`NEM-SQL-001`). Host rules: AD discovery section labels (`NEM-AD-001`), ARTEX execution markers (`NEM-ARTEX-001`), the `w3wp.exe` -> `vbc.exe` -> `App_Web` -> command chain (`NEM-ARTEX-002`), RAT markers (`NEM-RAT-001`) |
| 8 | Live state | Children of `w3wp.exe`, the `System.Web` build each worker has loaded, odd modules in `w3wp.exe`, connections to IoC IPs, DNS cache, hosts file |
| 9 | Exfiltration & stolen keys | Key dump files, AD discovery output files (`o`, `e`), harvesting commands (incl. Vault searches, domain shares, the Azure Arc identity endpoint, potato tools: `NEM-ARTEX-004`; shadow copy deletion and service, log and defence tampering: `NEM-RANSOM-002`), machine keys to rotate, ViewState forgery (1316, one row per source address), the ASP.NET traversal error (1309), data returned to attacker IPs, staged files, outbound connections, BITS, exploit code, the exploit's breakout in generated VB source or `.compiled` records (`NEM-CACHE-001`) or web-shell reply fields left in `Temporary ASP.NET Files` or a site's own compile folder, compatibility overrides that disable the fix; related suspicious requests correlated into sequences (`NEM-CORR-001`) |

The full indicator list is in [docs/IOCS.md](docs/IOCS.md). **Where every indicator comes from, how it was
checked, and where the sources disagree is in [docs/SOURCES.md](docs/SOURCES.md).**

## Requirements

- Windows Server 2012 R2 or later (or Windows 10/11) with IIS
- Windows PowerShell 5.1 or PowerShell 7, **64-bit**
- Run **as Administrator** (Security log, other users' profiles, HKLM)

Optional, but strongly improves coverage if it was enabled **before** the attack:
process creation auditing with command line (4688), Sysmon, PowerShell script block logging (4104),
IIS `sc-bytes` logging field, Windows Firewall logging.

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
```

Offline mode (`-LogPath` with `-OnlyIisLogs`) runs the same parser, normalization and `NEM-HTTP-*`
rules over collected W3C and HTTPERR logs, performs no host inspection and makes no network
connections. Paths are traversed with bounded depth, reparse points are skipped and network/remote
paths are flagged.

| Parameter | Default | Meaning |
|---|---|---|
| `-Since` | `2026-12-08` | Start of the hunt window, in local time (IIS log times are UTC and are converted before comparing) |
| `-OutDir` | current folder | Where the CSV (and optional JSON) report is written |
| `-ExitCode` | off | Set the exit code for RMM tools (see below) |
| `-PrivateIocFile` | none | Local JSON file with your own SHA-256 indicators, `{"sha256": ["<64 hex>", ...]}` |
| `-CorrelationMinutes` | `15` | Window for grouping related suspicious requests from one IP (NEM-CORR-001) |
| `-Json` | off | Also write a JSON report next to the CSV |
| `-LogPath` | none | One or more folders of previously collected IIS/HTTPERR logs to analyse (offline; IIS not required). `.log`, `.gz` and `.zip` files are read |
| `-OnlyIisLogs` | off | Run only the log-detection engine; skip all host inspection. Without `-LogPath` it still reads the IIS config, only to find each site's log folder |

To run it on several servers:

```powershell
$servers = 'web01','web02'
Invoke-Command -ComputerName $servers -FilePath .\src\Valystrum-NemesIIS-Hunt.ps1 -ArgumentList '2026-12-08','C:\Windows\Temp'
```

## Output

Findings are printed in colour and saved to
`Valystrum-NemesIIS-Hunt_<SERVER>_<yyyyMMdd-HHmmss>.csv`. The first five columns
(`Severity, Check, Detail, Host, Tool`) are unchanged for existing consumers; after them come
`EvidenceType, Confidence, RuleId, TimestampUTC, SourceFile, SourceLineNumber, SourceIP, HttpMethod,
HttpStatus, MatchedIndicators, CorrelationId, RecommendedAction`. `EvidenceType` separates exposure
from an exploitation attempt from post-exploitation activity, and `Confidence` (Low/Moderate/High)
rates the strength of the evidence, not the probability of compromise. `-Json` writes the same rows
as a `.json` file beside the CSV. The detail and matched-indicator fields are **redacted on export**
(machine keys, passwords, tokens including Vault tokens and `*_TOKEN=` variables, `net use` passwords,
cookies, ViewState become a short hash reference), while the
console keeps the operator's raw view; the CSV formula-injection guard covers every text column. The rule
behind each `NEM-*` finding is documented in
[docs/IOCS.md](docs/IOCS.md#behavioural-detection-rules-engineering-heuristics).

| Severity | Meaning | Action |
|---|---|---|
| **High** | Matches a published indicator or a strong artifact | Investigate urgently as a likely compromise (high-urgency, not proof) |
| **Medium** | Suspicious, not a known indicator | Review manually |
| **Info** | Context (versions, folders scanned, keys present) | None |

Patch and configuration findings (a missing update, an old `System.Web.dll` in a running `w3wp.exe`, a compatibility override) are shown as High or Medium in the CSV but counted as **Exposure** in the summary: they mean the server is vulnerable, not that it was attacked. The "compromised" message needs a real indicator. A telemetry-coverage section reports, for each evidence source (IIS W3C and HTTPERR logs, 4688/Sysmon/4104/4663 events, Defender history, Temporary ASP.NET Files, IIS config and registry), one of six states - Not configured, Not available, Access denied, Read failed, No relevant events, or Successfully inspected - so a source with zero matching events is distinguished from one that could not be read. Sources that could not be inspected are summarised as coverage gaps.

### Private indicators

`-PrivateIocFile C:\IR\private.json` adds your own SHA-256 hashes to the built-in ones. The file must be local (no share, no URL), at most 1 MB, and every entry must be 64 hex characters. A bad file stops the run, so a typo cannot give a false all-clear. The hashes are checked on the same files as the built-in ones (service binaries, dropped files, temp and shared folders, generated ASP.NET files), not on the whole disk. Keep the file out of this repository.

### Exit codes for RMM tools

Add `-ExitCode` and run the script with `powershell.exe -File` (not `Invoke-Command -FilePath`, which drops the code):

| Code | Meaning |
|---|---|
| 0 | No indicators, not exposed, everything could be read |
| 1 | Medium indicators: review |
| 2 | High indicators: investigate urgently as a likely compromise (not proof) |
| 3 | No indicators, but something could not be read (see the coverage gaps) |
| 4 | No indicators, but exposed: unpatched, or a setting that can disable the fix |

An indicator outranks exposure, and exposure outranks a coverage gap. Without `-ExitCode` the exit code is unchanged.

A coverage gap (exit code 3) is one of: the run was not elevated, there were no process-creation (4688) events in the
window (process auditing is then off), no IIS log file was read, or a source that exists could not be read (access
denied, a read error, a log file that could not be opened or was cut off at the record limit). A source that a healthy
server may simply not have - Sysmon, Defender history when another antivirus is installed, HTTPERR files - is listed as
`Not available` in the coverage table and does not change the exit code.

The report never contains secret values, only which kind of secret was found and where.

## If there are High findings

1. **Isolate** the server. Preserve IIS and HTTPERR logs, `C:\Windows\Temp`,
   `Temporary ASP.NET Files` and suspicious files **before** changing anything.
2. **Patch**: install the December 2026 .NET Framework update *and* the December Windows
   cumulative update (fixes the related HTTP.sys bug CVE-2026-145705, "IIS2Bleed", which can leak
   `web.config` including an explicit machine key). Restart.
3. **Rotate** all ASP.NET machine keys (`web.config`, root `web.config`, `machine.config`, and
   `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys`), connection strings and
   service-account passwords. Invalidate existing sessions.
4. **Remove** web shells, planted IIS modules and dropped files only after steps 2 and 3. One operator
   checked its shells every few minutes and put back any that were gone (Hudson Rock).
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
  the catalogue and makes no network connection.
- A single IP or domain match is reported at Moderate confidence: addresses change hands and hosting is shared.
  A hash match confirms the file (`ConfirmedArtifact`), not which vulnerability brought it.
- The indicators from the 360 report (Weaxor and Sorry ransomware cases) are third-party and were not independently
  verified. Its three scanner IPs on cloud and mobile ranges are Low confidence with an expiry date and report Medium / Low
  on their own. 360 saw mostly HTTP 500 responses on a compromised host: a 500 does not mean an attempt failed.
- The HoneyLabs indicators come from its own honeypots. 57 of its 70 addresses only sent exploit or marker checks, mostly
  from DigitalOcean and Google Cloud: they are Low confidence with an expiry date and report Medium / Low on their own.
- Fixed builds and KBs come from Microsoft's MSRC update guide. Windows Server 2012 / 2012 R2 have
  no fix; the script reports them as unpatchable.
- Defender detection history is only as complete as Defender's own retention, and it needs the Defender cmdlets (and an elevated session for the full list). A detection since `-Since` is High when Microsoft gave its name to this campaign or to IIS backdoors and web shells (`NEM-AV-001`), Medium for CVE-2026-105519 names, and Medium otherwise, whether or not it relates to NemesIIS.
- File-name matches are reported by name alone. For the generic name `install.ps1`, a file that is old or validly signed (for example Lenovo's installer) is Medium, and the finding names the signer. An unsigned file created or changed inside the window is High. A signature only says who signed the file, so still check the content before acting.
- Commands that look like harvesting (config reads, secret searches, archiving, uploads, domain discovery, cloud metadata) are matched on every command on the host, so backup, monitoring and admin scripts match too. They are High only when `w3wp.exe` started them, otherwise Medium; machine-key, credential-dumping and potato privilege-escalation commands are always High. Domain discovery (`whoami /groups`, `net user /domain`, ...), domain share access, Vault searches, the Azure Arc endpoint and the `set /a` execution check are Info unless `w3wp.exe` started them: running them is never on its own a sign of compromise. WMI process creation, `netsh winhttp show proxy`, `robocopy /L /BYTES` and `fsutil file createnew` are Medium from any parent, because one operator started its payload through WMI rather than from `w3wp.exe`.
- `NEM-ARTEX-002` links the compiler, the `App_Web` assembly and the command by parent process id and time, so the link is inferred, not proven. It needs process-creation events with command lines (4688 with command-line logging, or Sysmon); the `App_Web` stage comes from file times, because image-load events are not read. Without command lines in 4688 events the coverage table reports `Not configured`.
- The `X-Cmd`, `X-P`, `X-Marker`, `X-NT`, `X-C`, `X-F`, `X-S` and `X-Implant-Token` headers are only visible when a site logs them as custom fields, which is rare. Add them in IIS logging (as request headers, and `X-Marker`, `X-NT` and `X-NemesIIS` also as response headers) to see the next attempt. The coverage table then says `Not configured`: no finding is not a clean result. The `X-Bot-Secret` header is sent by the RAT to its server, so it can only show up in command lines and script blocks on this host, not in IIS logs.
- The ARTEX markers and the `ARTEX-P5-` and `ARTEX-FLEET-` strings are reported as execution markers, never as attribution: they can be imitated.
- The tool skips its own PowerShell script blocks (4104) by comparing them with its own source. Blocks left by another version of the tool cannot be verified that way: they are counted in one Info line, not rated. A script that imitates the tool's marker words ends up in that line too, so review it if the tool was not run in that period.
- Memory-only implants (for example a module injected into `w3wp.exe`) leave little for a script to
  find. The loaded-module and `Temporary ASP.NET Files` checks are best-effort.
- The 4663 rules (`NEM-AUDIT-*`) need file and registry auditing (SACLs) on WinSxS, `Temporary ASP.NET Files` and the
  ASP.NET key registry, set before the attack. Most servers have none; the coverage table then says `Not configured`.
  The compile cache is cleared on recycle or redeploy, so an empty cache proves nothing.
- ViewState failures (1316) that all fall within 24 hours after the machine key last changed in a config file are Info.
  24 hours stands in for Elastic's "expected session lifetime", and a rotation of only the auto-generated keys (in the
  registry) is not seen.
- Coverage states are classified from Windows error text, which is English-matched: on a localised
  Windows a denied event-log read may show as `Read failed` rather than `Access denied`. The failure
  is still recorded, never hidden. In `-OnlyIisLogs` mode the host sources are reported as
  `Not available` by design, so exit code 3 (coverage gaps) is expected there.
- Behavioural `NEM-HTTP-*` and `NEM-CORR-001` findings are engineering heuristics, not vendor
  signatures: they flag an exploitation *attempt* for review, not a confirmed compromise. Tune or
  disable a rule if a specific application trips it.

## Repository layout

```
src/Valystrum-NemesIIS-Hunt.ps1   the hunt script
tests/Hunt.Tests.ps1              Pester tests (parsing, regexes, IIS log analysis, host rules)
tests/Tools.Tests.ps1             Pester tests for the catalogue tools
data/indicators.json              IOC catalogue (development only; the script does not read it)
tools/Sync-Iocs.ps1               validates the catalogue, checks or regenerates the script's IoC blocks
tools/Test-IocFreshness.ps1       lists indicators due for review (24 h / 72 h / 7 days by category, or past `expires`)
docs/IOCS.md                      indicators of compromise with sources
docs/SOURCES.md                   every source, how it was checked, where sources disagree
.github/workflows/ci.yml          PSScriptAnalyzer, catalogue sync check, Pester on Windows
CONTRIBUTING.md  CODE_OF_CONDUCT.md  CHANGELOG.md  SECURITY.md  LICENSE
.github/ISSUE_TEMPLATE/           bug report, new IoC, feature request
.github/pull_request_template.md
```

## Development

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
Invoke-ScriptAnalyzer -Path .\src -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester .\tests -Output Detailed
```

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

## License

Copyright (c) 2026 Valystrum and contributors. Released under the [MIT License](LICENSE).

Indicators in this repository come from public reporting by the vendors listed under Sources.
The software comes with no warranty: no findings does not guarantee a system is clean.
