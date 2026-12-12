# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.4.0] - 2026-12-12

### Added
- Exploit structure in the ASP.NET compile cache (`NEM-CACHE-001`, High), from Huntress's YARA rule and Elastic's `.compiled` hunt:
  - Generated `.vb` source with the published breakout: the WinSxS `aspnet_webadmin` carrier path, `Shared Sub New` writing the response, a U+2028 line break, a curly quote and at least two of the statements that repair the code (`#If P=0`, `Sub R(__ctrl)`, `#Const P=1`, `#EndIf`). Read as UTF-8 and as UTF-16.
  - `.compiled` page records whose `virtualPath` closes the VB directive (a quote, a comma, a line number and a bracket) and then breaks the line. The finding names the API the injected code calls: the HTTP response, `Environment.MachineName`, `Dns.GetHostName` or `Process.Start`.
  - A site's own compile folder (`<compilation tempDirectory="...">` in `machine.config` or a `web.config`) is searched as well.
- File and registry auditing rules (event 4663, needs SACLs), from Huntress's Sigma rules:
  - `NEM-AUDIT-001` (High): `w3wp.exe` reads the carrier page and, within 10 seconds in the same logon session, `w3wp.exe` or `vbc.exe` writes generated code to `Temporary ASP.NET Files`.
  - `NEM-AUDIT-002` (Medium, one summary): compiler writes to `Temporary ASP.NET Files` (`App_Web_*.dll`, `.vb`, `.cmdline`, `.rsp`). A normal first compile writes these too.
  - `NEM-AUDIT-003` (Medium): `reg.exe` or PowerShell reads the ASP.NET key registry (query a value or enumerate subkeys).
- HTTPERR: the folder is read from `ErrorLoggingDir` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, and `EnableErrorLogging = 0` is reported (Medium) and shown as `Not configured` in the coverage table. OffSeq found 12 of 19 exploit attempts only in HTTPERR.
- Compressed logs: `.gz` logs and the `.log` files inside a `.zip` are read in memory, in host mode and with `-LogPath`. An archive that cannot be opened is a coverage gap.

### Changed
- ViewState failures (Application 1316) are reported once per source address, with the count and the first and last time (at most 50 rows). Failures that all fall within 24 hours after the machine key last changed in a config file are Info: Elastic expects some right after a planned rotation. Later or repeated failures stay Medium, and a listed IP stays High.
- Coverage table: no 4663 events at all is shown as `Not configured` (file auditing is probably not set up) instead of `No relevant events`, and the row is optional, because most servers do not audit these paths. `Temporary ASP.NET Files` counts compiled page records and assemblies, and says when the cache is empty: a cleared cache proves nothing.

## [2.3.1] - 2026-12-12

### Added
- Arctic Wolf is now a first-hand source (its report was read in full on 2026-12-12; on 2026-12-11 it could not be read).
  - 3 IPs: two exploit sources that sent PowerShell-downloader requests (`211.167.38.218`, `211.167.38.226`) and the TdAgent stage 1 host `130.94.37.220`.
  - 5 SHA-256: the TdAgent backdoor `nw2.exe`, two PowerShell loaders, a test beacon and a file it drops in Temp.
  - The TdAgent backdoor on the host: scheduled tasks `WinNetCacheSvc` and `WinNetCacheSvcBoot` and Run value `WinNetCacheSvc` (High); `nwt.exe` in Temp, `C:\Windows\Temp`, `C:\ProgramData` and `C:\Users\Public`; `tdup_trace.log` and `.X<6 hex>-u` files in Temp; `nw2.exe`, `nwt.exe` and `7d7f94ffc8.ps1` in command lines.
  - Web shells `resp1a2b3.aspx` and `nms_k7p.aspx` by exact name (High), as files in a web root and as requests in the IIS log. `ant.aspx` is Medium: Arctic Wolf calls it a reported shell, and the name is short.
  - IIS log checks: the probe paths `nemesiis-probe.aspx`, `NonexistantProbe.aspx.js`, `Probe.ashx` and `iisstart.htm.js` (Medium), and the public PoC markers `X-VulTriggered` and `hackedhacked` in the URL (High).
  - `NEM-HTTP-008` reads the `X-VulTriggered`, `X-Proof`, `X-Whoami` and `X-Out` headers when a site logs them. `X-Rid` is left out: applications use that name for request ids.
  - Files ending `.sorry` or `.tmpab` (ransomware in a second-wave case) count like Weaxor's `.wxx` (`NEM-RANSOM-001`).

### Changed
- IIS log checks, after a community log query was compared with the script and with Arctic Wolf's detection notes:
  - VB source in the URL also matches any `HttpContext.Current` and a bare `__ctrl`.
  - The VB directive check matches `#If`, `#Const`, `#End If` and `#ExternalSource` (also as `%23`), not only `#If P=0` and `#Const P=1`. It stays Medium.
  - The `/:",1)` prefix also matches a VB type suffix on the number, such as `,1S)`.
  - The WinSxS check matches any `.aspx`, `.ashx` or `.asmx` page under `WinSxS`, and any path with `aspnet_webadmin`.
  - A `...` segment followed by a backslash (`\` or `%5c`) counts like one followed by `/`.

## [2.3.0] - 2026-12-12

### Added
- Indicators from first-hand reports by Elastic Security Labs, Lupovis, Acronis TRU ("NemesIIS 48 hours in") and Cynet, each checked against the page on 2026-12-12.
  - 8 IPs: two Elastic payload hosts; `149.104.111.81`, which Elastic and Kaseya now list as a loader host; and from Acronis TRU an exploit source, the C2 of the `nms` stealer, two netsrv miner hosts and a WDSEnum C2.
  - 22 SHA-256: 8 from Elastic, 9 from Lupovis (7 from an operator's exposed server, 2 from the WinHost crew), 4 from Acronis TRU (`wx.exe`, the `avkiller` package, two dropped drivers) and `grs.exe` from Cynet.
  - 6 hosts by exact name: the Lupovis operator panel, two Elastic hosts on an IPFS gateway and a CDN (`docushare.b-cdn.net` is Moderate: the name matches a commercial product), `localaiphotoshop.com` (Elastic), an Alibaba OSS bucket (Acronis TRU) and `downlsrv.com` (Kaseya and the Sophos CSV, Moderate).
- The `nms` / `nc.ps1` cloud-credential stealer (Acronis TRU, Kaseya, Sophos): its relays `relay.coral-86.eu.org`, `nemesis-relay.coral-86-2.workers.dev` and `nemesis-relay.infraestrutura-dab.workers.dev` (exact hosts; `workers.dev` and `eu.org` are never listed), the strings `nemesis_part_`, `NEM_C2`, `nms-6f2a91c4`, `nemesis_collect` and `ps_7194d050`, and its files in Temp.
- Names: scheduled tasks `WinHostUpdate`, `WinHostBoot` (Elastic), `ZV7HqjIjz5`, `ZV7HqjIjz5Svc` (Acronis TRU), `npp_<digits>` and `npp_<digits>m` (Lupovis), and `WindowsTask` (Elastic; Medium, a plain name); Run values `WinHost` (Elastic) and `suFvKXWtWck` (Acronis TRU); web shells `settings_prod_*.aspx` (Elastic), `nxw3b.aspx` (Cynet), `inject_memshell.aspx` (Kaseya) and `win_upd.aspx` (Sophos telemetry), as files in a web root and as requests in the IIS log.
- Markers: `ARTEX-FLEET-` status lines (Cynet; `NEM-ARTEX-001`, not attribution), `NMSXMARK` (Kaseya), `__NEM_` (Huntress), `__NO_WEBCONFIG__` (Elastic); machine keys read with `WebConfigurationManager.GetSection("system.web/machineKey")` (Huntress); the `iis-scan/1.0` User-Agent (Lupovis; `NEM-HTTP-007`, Info / Low).
- Files: `C:\inetpub\temp\lsass.dmp`, `C:\ProgramData\MSAgent\npp.nzp`, `C:\tempXLINK` (Lupovis) and `C:\ProgramData\WinHost\agent.exe` (Elastic).
- Command checks that do not need `w3wp.exe` as the parent (Lupovis saw an operator start its payload through WMI): WMI process creation, `netsh winhttp show proxy`, `robocopy ... /L ... /BYTES` share sizing and `fsutil file createnew` (Lupovis, Elastic; Medium, High from `w3wp.exe`). The `set /a <4 digits>+<4 digits>` execution check (Huntress) is Info, High from `w3wp.exe`.

### Changed
- Docs: a host an attacker made on a shared service is listed by its exact name, never the service's domain. The `npp_<digits>` tasks Field Effect cited from others now come from Lupovis, which saw them itself. README and SOURCES.md no longer say every Defender detection is Medium (`NEM-AV-001` rates some High since 2.2.2).

## [2.2.2] - 2026-12-12

### Fixed
- Rapid7 corrected one of its exploitation-source IPs on 2026-12-11: `67.220.7.79` is now `67.220.72.79` in the catalogue, the script and IOCS.md.
- `%u201c`-style quotes and line separators in a URL now also count for the behavioural rules (`NEM-HTTP-*`). Before, only the raw log pattern saw them.

### Added
- Unicode quotes and line separators written as mojibake (UTF-8 read as Windows-1252, such as `â€œ`), in the URL path and in the behavioural rules (OffSeq).
- `NEM-AV-001`: Defender detections are labelled when Microsoft named them for this campaign (`Exploit:Script/IISNemes.*` and two SharePoint behaviours: High), for CVE-2026-105519 (`IISMemLeak`, `IISLeak`: Medium) or for IIS module backdoors and web shells (`SuspIISModule`, `OWAStealer`, `SuspGacInstall`, `GodZillaMod`, `Godzela`, `WebShellTerminal`: High). Other detections stay Medium.

### Changed
- Docs: IIS2Bleed request patterns are now described by Talos, Unit 42, Wiz and Elastic (the script has no IIS2Bleed detection yet); MSRC revision notes for both CVEs, the CISA KEV `forensicTriage` flag, the CISA alert, the MSRC out-of-band blog, and the Weaxor (Sophos) and blocked Mallox (Unit 42) reports.

## [2.2.1] - 2026-12-12

### Added
- `NEM-SHELL-001` (Hudson Rock): a web file new or changed in the window, or a compiled file in `Temporary ASP.NET Files`, that contains both `x64proc=` and `x64os=` (High / Moderate). These are reply fields of a web shell that one operator placed under `/owa/auth` and `/Citrix/StoreWeb`.
- README: a response step to remove web shells only after patching and rotating the keys. The same operator checked its shells every few minutes and put back any that were gone.

## [2.2.0] - 2026-12-12

### Added
- Indicators and checks from the 360 report on the Weaxor (a Mallox rebrand) and Sorry ransomware cases. Third-party, not independently verified: the WeChat page could not be read automatically, so the values come from a summary of it.
  - Seven IPs. The three scanners on cloud and mobile ranges (47.94.191.186, 47.76.167.113, 111.55.75.72) are Low confidence with an expiry date and report Medium / Low on their own.
  - The `nemesiis-exec` User-Agent (`NEM-HTTP-007`), and the `X-P`, `X-Marker` and `X-NT` headers next to `X-Cmd` when a site logs them as custom fields (`NEM-HTTP-008`).
  - Probe leftovers `n<12 hex>.txt` in Temp folders.
  - `NEM-RANSOM-001`: a fake `svchost.<random>.exe` in System32 or SysWOW64, and `.wxx` files in Temp folders and web roots.
  - `NEM-RANSOM-002`: shadow copy and backup deletion (High from any parent) and database service stop, log clearing, Defender switched off and the High performance power plan (High from `w3wp.exe`, Medium otherwise).
  - `NEM-RANSOM-003`: cleared event logs (System 104, Security 1102; High when two or more logs are cleared within 10 minutes) and Defender protection switched off (5001, 5010, 5012).
  - `NEM-SQL-001`: SQL Server starting a shell (`xp_cmdshell`), and `xp_cmdshell`, OLE automation or CLR switched on (Application 15457).
- Indicators and checks from the HoneyLabs honeypot report (first-hand; 10,980 exploit requests from 100 addresses up to 2026-12-12 12:15 UTC), checked against the page and its CSV export.
  - 70 IPs. 13 hosted a payload or C2 or ran commands after the exploit (Moderate); 57 only sent exploit or marker checks, mostly from DigitalOcean and Google Cloud (Low, expiry 2027-01-10, Medium / Low on their own).
  - Domains `aic2.fuckapt.com` (dropper host), `mine.c3pool.com` and `pool.supportxmr.com` (pools of a dropped XMRig) and `files.catbox.moe` (public file host: Medium / Low on its own).
  - SHA-256 of the XMRig dropped as `C:\Windows\Temp\svchost.exe` and of `WebGrease.Ext.dll`, an HTTP-module backdoor.
  - User-Agents `nemesiis-go`, `nemesiis-cve-2026-142748-poc`, `nemesiis-9619` and `Sploitus.agency/1.0` (`NEM-HTTP-007`), and the `X-C`, `X-F`, `X-S`, `X-Implant-Token` and `X-NemesIIS` headers when logged as custom fields (`NEM-HTTP-008`).
  - Temp files `client_console.exe`, `PotatoRun.exe(.b64)`, `nem_probe.txt`, `nn.txt`, `nms<digits>.txt`, `WebGrease.Ext.dll`; command markers `echo NMS-<12 hex>`, `echo RCEM:` and the miner's wallet; any `*potato*.exe` counts as a privilege-escalation tool (`NEM-ARTEX-004`).
  - Compiled exploit code with the split marker `NEMESIIS-R` + `CE:`, `SPLOITUS-RCE:` or `_useLegacyPathHandling`; `AppContextSwitches` reflection in a logged URL; a command in the `c` query parameter (Medium).
  - Application 1309 "Cannot use a leading .. to exit above the top directory" (one summary: Medium / Low, High when a listed IP sent it).
- Catalogue: an optional `expires` date (`tools/Test-IocFreshness.ps1` reports the record for review from that date on, whatever its category) and the `user_agent` type.

### Changed
- Command lines are matched after removing quotes and carets, which `cmd.exe` drops: `c"e""r""t""u""t""i""l"` and `c^e^r^t^u^t^i^l` were missed. Services, tasks, Run values and processes now use the same check as the event logs.
- U+0085 (a Visual Basic line end) and the `%u2028`, `%u2029`, `%uff02` and `%u0085` forms count as exploit characters; `..` followed by a space before the slash counts as traversal.
- `NEM-HTTP-007` matches any `nemesis-` or `nemesiis-` tool name, which also covers Rapid7's `NemesIIS-Killworld-Go/1.0` spelling.

## [2.1.2] - 2026-12-12

### Added
- Indicators from rows added to the Bitdefender CSV (87.118.88.159, 132.243.166.7, neme.excellentboy.xyz, exoticamart OSS bucket, SHA-256 of `Chrome-111.exe` and `v.exe`) and the Huntress CSV (C2 193.239.166.54 and 194.36.178.241, SHA-256 of `nms_stage.exe` and `1.ps1`). Catalogue now 252 records.

## [2.1.1] - 2026-12-12

### Fixed
- A long command line could stall the hunt. Several command patterns (the new Vault search, and the older config-file, stored-secret, upload, machine-key and `certutil` patterns) had an unbounded gap that backtracked over every repeated word: a 32,000-character command line of `dir dir dir ...` took 17 seconds per event, and minutes for longer input. The gaps are now bounded, and a test runs every pattern on such input.
- Secrets in harvested commands reached the CSV and JSON. Vault tokens (`hvs.`), `VAULT_TOKEN=` style variables, quoted keys such as `'x-bot-secret'='...'` and `net use` passwords (after the share or after `/user:`) are now redacted on export like other secrets.
- A command naming `publish.aspx`, `refresh.aspx` or `my-sh.aspx` counted as "`sh.aspx` named" and raised the `NEM-ARTEX-003` rating. Only the file name `sh.aspx` itself counts now.
- Services, scheduled tasks, Run values and running processes did not check the ARTEX marker (`artex-<number>`), the N-able RAT GUID or `X-Bot-Secret`; only event-log command lines did.
- When more than 20000 process events or `App_Web` assemblies were collected, the compile-and-execute chain check (`NEM-ARTEX-002`) silently compared only those. The report now says so.
- `tools/Sync-Iocs.ps1` accepted a catalogue in which every IP or every domain was retired. The generated empty list made the script's indicator pattern an empty group, which matches every command and log line. It also accepted values with a trailing newline, which never match. Both are now rejected.
- `tools/Test-IocFreshness.ps1 -Update` could mark the next record instead of the due one when a record listed `review_status` before `id`.
- The catalogue mapped `X-Bot-Secret` to `NEM-HTTP-008`, which only reads the `X-Cmd` header; it is now `NEM-RAT-001`.

## [2.1.0] - 2026-12-12

### Added
- Field Effect update 9 (2026-12-11 23:20 UTC), rule `NEM-AD-001`: the Active Directory discovery command run from `w3wp.exe` labels its output sections `~~D~~`, `~~DNS~~`, `~~W~~`, `~~DA~~`, `~~U~~`, `~~C~~`, `~~END~~`. Two or more labels in a process command line (4688, Sysmon), a script block (4104) or an `o` / `e` output file in Temp are High, with High confidence only under `w3wp.exe`. One label next to a discovery command is Medium. From an output file only the labels are reported, never the content.
- Microsoft ARTEX guidance (2026-12-11): `NEM-ARTEX-001` execution markers (`artex-<number>`, and the existing `ARTEX-P5-`), never used as attribution; `NEM-ARTEX-002` the `w3wp.exe` -> `vbc.exe` -> `App_Web_*.dll` -> command chain, linked by parent process id and time, with each stage reported as observed, not observed or not observable; `NEM-ARTEX-003` `sh.aspx` in a web root, rated by how many of "new in the window", "Office Web Apps web root" and "`srv.exe` seen" agree; `NEM-ARTEX-004` Vault and connection-string searches, `IPC` / `NETLOGON` / `SYSVOL` access, the local Azure Arc identity endpoint and potato privilege-escalation tools.
- N-able first-hand indicators: exploitation sources 64.176.59.221 and 23.94.252.94, the implant's host proxy2.plexmex1bcd.tech and its repeated-connection target 68.164.5.179, the `svhost.exe` loader and unpacked RAT hashes, the RAT owner GUID and `X-Bot-Secret` header (`NEM-RAT-001`), the `WinHealthMonitor` Run value, and the `X-Cmd` request header when a site logs it as a custom field (`NEM-HTTP-008`). 43.163.227.71 was already listed. The coverage table says when the header is not logged, so its absence is not read as clean.
- IOC catalogue `data/indicators.json` (242 records: value, type, source, first seen, last verified, confidence, attribution, review state, rule id). `tools/Sync-Iocs.ps1` validates it (types, dates, https source URLs, duplicates, hash format, defanged values) and checks or regenerates the marked indicator blocks in the script; CI runs the check. `tools/Test-IocFreshness.ps1` lists indicators past their review interval (24 h exploitation sources and tunnel hosts, 72 h payload / C2 IPs, 7 days other domains; hashes and behaviour event-driven) and can mark them `NeedsReview`. It never removes an indicator. The script stays one self-contained file and never reads the catalogue.
- Coverage: process-creation auditing without command lines is now reported as `Not configured`, because every command-line check is blind then.
- Tests for every new rule (positive and negative), the catalogue tools, the exact report column order, hash matches (exact and one byte off), and static checks that the script calls no network or host-changing command and that the new regexes finish on hostile input.

### Changed
- Evidence types: `ConfirmedCompromiseEvidence` is renamed `ConfirmedArtifact` (no finding used it before) and is now used for hash matches (`NEM-HASH-001`): the file is a known malicious file, which does not show which vulnerability brought it.
- Network indicators (`NEM-NET-001`): connections, DNS, hosts-file and firewall-log matches keep their severity but are reported at Moderate confidence; a match only on `filebin.net` is Medium / Low.
- Domain discovery, domain share access, Vault searches and the Azure Arc endpoint started by anything other than `w3wp.exe` are Info (domain discovery was Medium). Started by `w3wp.exe` they stay High. Potato tools are always High.
- Run-key indicator names report with Moderate confidence (`NEM-PERSIST-001`).

## [2.0.0] - 2026-12-12

### Added
- Evidence model: every finding carries `EvidenceType` (Exposure, ExploitationAttempt, PotentialExecutionArtifact, PostExploitationActivity, Persistence, PotentialDataExfiltration, ConfirmedCompromiseEvidence, CoverageGap, Context) and `Confidence` (Low/Moderate/High), appended to the CSV after the existing five columns. Severity (High/Medium/Info) is unchanged. Exposure counting now uses the explicit `EvidenceType` property, with the check-name list as a fallback.
- Structured IIS log engine: a streaming W3C Extended Log Format parser (columns mapped by `#Fields:`, any field order, repeated headers, missing columns, Unicode, any line ending) and a separate HTTP.sys HTTPERR parser, producing one normalized request record per line.
- Bounded, non-destructive request normalization: percent-decoding with capped depth, double-encoding, encoded slash/backslash/hash/space, Unicode quotes and line separators, traversal, cookieless elements and repeated separators, keeping both the raw and decoded forms.
- Behavioural rules `NEM-HTTP-001`..`007` (VB.NET compilation injection, HTTP response manipulation, calculated-output check, cookieless traversal, suspicious ASP.NET target variation, dynamic response-marker header, community-observed scanner User-Agent). Each matches a *combination* of request features, reports an exploitation attempt (never confirmed execution), and runs its regexes under a 2-second timeout. Documented in `docs/IOCS.md`.
- Event correlation `NEM-CORR-001`: related suspicious requests from one client IP within a window (`-CorrelationMinutes`, default 15) are grouped into a sequence with first/last time, request count, distinct patterns, HTTP-status distribution and evidence references. Overlapping host-process telemetry is noted as timing only, never causation.
- Offline log analysis: `-LogPath` analyses previously collected IIS/HTTPERR logs (IIS not required); `-OnlyIisLogs` runs only the log-detection engine and skips host inspection. Both make no network connections and reuse the same rules. File traversal is bounded (depth and count caps), skips reparse points and flags network/remote paths.
- Structured, redacted reporting: the CSV gains `RuleId, TimestampUTC, SourceFile, SourceLineNumber, SourceIP, HttpMethod, HttpStatus, MatchedIndicators, CorrelationId, RecommendedAction` after the original five columns. `-Json` writes the same rows as JSON. Secrets (machine keys, passwords, tokens, ViewState, cookies) are redacted to a short hash reference on export; the console keeps the raw operator view. The spreadsheet formula guard covers every text column, because the method, client IP and file name come from a log line just like the detail text.
- Telemetry coverage section: each evidence source is reported as Not configured, Not available, Access denied, Read failed, No relevant events or Successfully inspected, so a source with zero events is distinct from one that could not be read. Exit code 3 keeps its 1.x meaning (not elevated, no process-creation events in the window, no IIS log file read) and now also covers a source that exists but could not be read: access denied, a read error, or a log file that could not be opened or was cut off at the record limit. A source that a healthy server may simply not have (Sysmon, Defender history with another antivirus, HTTPERR files) is shown as `Not available` and does not change the exit code.
- Output cap: once 20000 findings exist, further Medium/Info findings are suppressed (High is always kept) so a runaway log cannot produce unbounded output.
- Tests for the parser, normalization, behavioural rules (positive and negative), correlation, redaction/reporting, offline traversal, coverage states and the output cap, plus end-to-end runs of the whole script in offline mode (exit code and CSV content).

### Changed
- Correctness: an HTTP 200 in IIS logs no longer raises severity. Attacker-IP / exploit requests are reported as Medium (an exploitation attempt), not as confirmed "data returned to attacker". Wording that asserted compromise from an attempt ("treat the server as compromised", "assume these secrets were stolen") is replaced with evidence-based language that separates an urgent High finding from verified compromise.
- Log scanning: the previous double scan (section 6 `Select-String` plus a second pass in section 9) is replaced by a single structured pass. A cheap per-line pre-check skips lines that no check can match, so ordinary traffic is not parsed: about 6,600 lines per second on plain traffic and about 2,000 when one line in ten carries a percent-encoded query (Windows PowerShell 5.1, laptop). Each behavioural rule lists at most 200 hits and counts the rest in one line; the rules never stop running, so scanner noise cannot hide a later hit.
- Log reading: the `-Since` window is applied to every parsed log line, converted from local time to the UTC that IIS logs use. The log that IIS is writing right now is opened with shared access, so today's traffic is read. A log file that cannot be read in full is reported as a coverage gap, never as inspected.
- `-OnlyIisLogs` without `-LogPath` reads `applicationHost.config` to find each site's log folder, so custom log folders are scanned.
- Speed on busy servers: each event log is read once and each web root is walked once (both were read up to three times), and the harvest check keeps only the commands that matched instead of every command line.
- The version number is defined once in the script (`$ScriptVersion`); a test keeps the header, the banner and this changelog in step.
- Docs: the README documents the new parameters, report columns, redaction, offline mode and coverage states; `docs/IOCS.md` adds the behavioural-rule reference and separates indicators into vendor-validated, community-observed and engineering-heuristic tiers; `docs/SOURCES.md` records that two community-observed scanner User-Agents are now used at Info/Low confidence. The README also lists the sources, the CVE-2026-105519 patch check and the two related IIS bugs, and adds limitations for Defender history and name-only file matches. CONTRIBUTING explains `$ExposureChecks`.

### Fixed
- False High on ordinary traffic: curly quotes in a query string (a search for text pasted from a word processor) no longer match. The Unicode-quote pattern is tied to the URL path, where the exploit puts them; in a query string they remain one input to `NEM-HTTP-001`.
- False High on patched servers: `w3wp.exe` starting `csc.exe` is normal ASP.NET page compilation (for example right after the fix replaces `System.Web.dll`) and is now Info. `vbc.exe`, the compiler the exploit uses, stays Medium.
- False High from routine administration: the harvest-command patterns (config reads, secret searches, archiving, uploads, domain discovery, cloud metadata) ran against every command on the host. They are now High only when `w3wp.exe` started the command and Medium otherwise. Machine-key and credential-dumping commands stay High.
- False High by file name: a file that only matches the generic name `install.ps1` is now Medium when it is old or validly signed (for example a vendor installer; the finding names the signer). An unsigned file created or changed inside the window stays High.
- False High on the next run: the tool reported its own PowerShell script blocks (4104) and the command that started it. Its own code is now recognised by content, its own name is ignored when matching indicator text, and indicator words were moved out of the rule blocks.
- A script could hide from the 4104 check by carrying the words `Add-Finding` or the tool's marker. Such blocks are no longer skipped silently: this version's code is verified by content, and blocks that only carry the marker words (an earlier version of the tool, or an imitation) are counted in one Info line.
- The attacker-IP summary showed first and last request times in file order; it now shows the earliest and the latest.
- A staged file was matched anywhere in the request path (`dump.zip` also matched `/backup-dump.zip`); it is now matched on the last path segment.

## [1.3.0] - 2026-12-11

### Added
- `-PrivateIocFile`: your own SHA-256 indicators from a local JSON file (`{"sha256": [...]}`), checked on the same files as the built-in hashes. Local path only, 1 MB limit, every entry validated; a bad file stops the run. Idea from PR #4.

## [1.2.0] - 2026-12-11

### Added
- Defender detection history: any Defender detection since `-Since` is reported as Medium (threat name, time, whether the action succeeded, up to three paths). Threat names are not matched. Read through `Get-MpThreatDetection`; it needs the Defender cmdlets and, for full history, an elevated session. Idea from PR #4.
- `-ExitCode` switch for RMM tools: 0 clean, 1 Medium indicators, 2 High indicators, 3 coverage gaps only, 4 exposed only. The exit code is unchanged without the switch. Idea from PR #4.
- Tests for the exit codes.

### Fixed
- The Pester test that checks the exposure check names failed under PowerShell 7 (its data was not available during test discovery). The script itself was not affected.

## [1.1.7] - 2026-12-11

### Changed
- Exposure is no longer reported as compromise. Patch findings, an old `System.Web.dll` in a running `w3wp.exe` and compatibility overrides are counted as "Exposure"; the "treat the server as compromised" message now needs a real indicator. An exposed server gets its own message: patch, restart, and rotate machine keys if it was reachable since 2026-12-08.
- The summary lists coverage gaps (not elevated, no 4688 events, no Sysmon log, no IIS log files read) and no longer prints a green all-clear when something could not be read.
- The CSV `Detail` column is prefixed with a quote when it starts with `=`, `+`, `-` or `@`, so Excel does not run log or command text as a formula.
- Tests for the counts, the exposure check names and the CSV guard.

## [1.1.6] - 2026-12-11

### Added
- IoC: 85 more payload / staging host IPs and 5 SHA-256 hashes from rows the Sophos IoC CSV gained after 2026-12-10 (Sophos telemetry).
- IoC: staging server `198.211.100.122` and the SHA-256 of 8 tools and the web shell dropper found on it (SOCRadar).
- IoC from Field Effect update 8: `C:\inetpub\wwwroot\default_jsbg.ashx` and its SHA-256, the decimal-address download `//3024601841`.
- Medium IIS log pattern for `#If+P=0` / `#Const+P=1` in request paths (Field Effect update 8, one vendor).

## [1.1.5] - 2026-12-11

### Changed
- IIS2Bleed (CVE-2026-145705): when the Windows revision passes the CVE-2026-105519 check, the report now says the same update includes the IIS2Bleed fix (every build MSRC lists for it; not Server 2016, which has no row). The Info line now says the bug leaks `web.config` including an explicit machine key, and that patching does not invalidate keys that already leaked.
- A test keeps the CVE-2026-105519 revisions at or above MSRC's CVE-2026-145705 revisions.

## [1.1.4] - 2026-12-11

### Added
- IoC: 10 IPs and 3 SHA-256 hashes from the Bitdefender IoC CSV (Bitdefender telemetry): stager, beacon and payload hosts, the `nvm.exe` dropper, the `file.exe` loader and a Mallox-labelled ransomware sample.
- Dropped-file check for `C:\ProgramData\WinHost\winhost.exe` and `C:\Users\Public\nvm.exe`; command-line marker `MARKEROK`.
- Medium finding for a file named `svchost.<x>.exe` in `C:\Windows\System32` (name pattern of the ransomware Bitdefender saw).
- Test that the IP list has no duplicates.

## [1.1.3] - 2026-12-11

### Added
- Patch check for the related IIS bug CVE-2026-105519 (separate out-of-band Windows update, MSRC revision 1, exploited): reports Medium when the Windows revision (UBR) is below the fixed build.
- Temp-file check and key-dump scan also cover `nem_<8 hex>.txt` output files (Sophos, Table 1).

## [1.1.2] - 2026-12-11

### Added
- IoC: four exploitation source IPs from Rapid7's 2026-12-11 update (`91.224.92.155`, `211.167.49.15`, `104.248.167.239`, `64.227.29.56`).
- IoC: 33 payload / staging host IPs and one SHA-256 (`winhost.exe`) from the Sophos X-Ops IoC CSV (Sophos telemetry).

## [1.1.1] - 2026-12-11

### Added
- IoC: exploit source `23.166.88.6` from Field Effect update 7 (2026-12-10 17:34 UTC).

## [1.1.0] - 2026-12-10

### Added
- `docs/SOURCES.md`: every source, how it is trusted and checked, and where sources disagree.
- Patch check by file build: `System.Web.dll` is compared with the fixed builds from Microsoft's
  MSRC table (4.7.4152, 4.8.4813, 4.8.9366 and the .NET 3.5 builds), instead of relying on
  `Get-HotFix`. The client Windows KBs (Win10 21H2/22H2, Win11 23H2-26H2) were added.
- Pending-restart check, check of the `System.Web` build loaded in each running `w3wp.exe`, and a
  High finding for Windows Server 2012 / 2012 R2, which have no fix.
- IoCs from the Huntress IOC CSV and the Acronis TRU advisory: 20 hashes, 13 hosts, 4 domains.
- IIS log patterns for the exploit as IIS may log it: decoded, `%`-encoded or `?`-substituted Unicode
  quotes and line separators, `/:”,1)`, VB source in the URL, `o_xxxxxx.txt` read-backs, 250+
  character URL stems, three or more dots.
- Machine-key discovery commands: `appcmd`, `aspnet_regiis`, `GetApplicationConfig`, `AutoGenKeyV4`.
- Web shell names `_vti_<6 hex>.aspx` and `svc_<6>.aspx`; the `MicrosoftEdgeUpdateTask<4 hex>` task
  and Startup scripts; `netsvc`, `b.bat`, `pwsh.exe`, `m15.dll` and other dropped files.
- Checks for Defender exclusions, `svc_iis*` accounts, additions to Administrators / Remote Desktop
  Users (4732), new native IIS modules, odd modules loaded in `w3wp.exe`, and a compiler starting a shell.
- Scan of `Temporary ASP.NET Files` for the public PoC's generated code.
- Report of compatibility overrides that can switch off the fix's protections (TrustedSec).
- Tests for the new build maps, byte scan and patterns.

### Fixed
- `SMSvcHost.exe` (and any file name ending in `svchost.exe`) was reported as a fake `svchost.exe`.
- A server that already has the fix no longer gets a High finding only because `Get-HotFix` does not list the KB.
- Two tests failed on Windows PowerShell 5.1 or a non-English locale.

## [1.0.0] - 2026-12-10

### Added
- Initial release of Valystrum NemesIIS Hunt for CVE-2026-142748.
- Step 1: patch status (.NET Framework version, December 2026 fix KBs, `System.Web.dll` build).
- Step 2: Windows services (7045/4697, suspicious image paths, fake `svchost.exe`, signatures, hashes).
- Step 3: persistence (IoC scheduled tasks, Run keys incl. app pool hives, Startup folder, new accounts).
- Step 4: dropped files and SHA-256 hash matching.
- Step 5: web shell detection in every IIS site path.
- Step 6: IIS and HTTPERR log patterns and attacker IPs.
- Step 7: event logs (4688, Sysmon 1/3/22, PowerShell 4104, 4663).
- Step 8: live processes, network connections, DNS cache, hosts file.
- Step 9: data exfiltration and stolen machine keys/secrets.
- CSV report; secret values are never written to it.
- IoCs from Field Effect, Rapid7 and Tenable reporting of December 9–10, 2026.
- Released as open source under the MIT License, with contribution guidelines, code of conduct,
  security policy, issue and pull request templates.
