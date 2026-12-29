# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.14.0] - 2026-12-30

A fix for the registry audit check, ASP.NET error events that carry the exploit's code, the CVE-2026-105519 request
shape, and new first-hand reports from Field Effect, HoneyLabs, ReversingLabs, Seqrite, ThreatLocker, Guardz, Forescout
and Sophos. Every new value was checked again against its source before it was added.

### Fixed
- `NEM-AUDIT-003` never matched. It looked for the file access codes `%%4416` and `%%4419` in registry 4663 events, but
  registry events write `%%4432` (Query key value) and `%%4435` (Enumerate sub-keys) (Huntress, Hayabusa). It now uses
  the registry codes, and also sees a read of a pool identity's own key under `HKEY_USERS`.
- The ViewState (1316), traversal error (1309) and gadget rows took the next line's label (`User:`) as the client
  address when an event's address was empty. They now say it is unknown, and read the address from the event data when
  the message is translated.

### Changed
- The breakout checks in compiled page records, page assembly strings and IIS logs also accept a VB hex or octal number
  (`&HF`, `&amp;HF`, `%26HF`) where they expected digits (Dalili).
- A `+` that stands for a space in a logged path counts as a space in the traversal checks and in `NEM-HTTP-001`
  (`/..+/`, `Shared+Sub+New`) (Patzke, SigmaHQ). `NEM-HTTP-001` also knows `popout.aspx` as a page to compile (HoneyLabs).
- The IIS2Bleed short-name step also matches an encoded tilde (`%7e1`, `%u007e1`) (SigmaHQ).
- Command output files `o_<4 to 6 characters>.txt`; before, only 6 (Guardz).
- `MachineKeySection` counts as machine-key access in command lines and in new web files (Guardz).
- The auto-generated key inventory also lists the .NET 2.0 keys, the 32-bit registry view and the keys in loaded user
  profiles. The rotation advice names them, and says that a pool recreated with the same name keeps its SID and its old
  key (Dalili).
- `NEM-CMD-001` also finds `reg query` of the ASP.NET key (Huntress) and `daemon.exe --config config.json` (ThreatLocker).
- The ASP.NET traversal error (1309) says that a successful exploit left no Application event in a public lab test
  (Patzke), so a missing event does not show that nothing ran.
- `143.198.171[.]155`, `64.225.113[.]131`, `77.239.124[.]139` and `68.164.5[.]179` are High: a second vendor gives the
  same role. `85.11.167[.]176` is Moderate and no longer expires (Field Effect: its payload ran a command).
  `43.133.180[.]96` expires on 2027-01-29 instead of 2027-01-10, as it was still sending on 2026-12-29 (HoneyLabs).
  18 other records name a new source or role.

### Added
- 33 indicators, 829 in all, from Field Effect, HoneyLabs, ReversingLabs, Seqrite, ThreatLocker, Guardz, Forescout and
  Sophos. 12 of them are Low with an expiry date: addresses that only sent a probe or a request that failed to compile,
  and cloud hosts.
- `NEM-APP-001` (Medium): an ASP.NET 1309 or 1310 event whose text carries the exploit's code. A 1310 event means the
  request reached the page compiler. The check matches characters, not English words, so translated events match too
  (Patzke, Hayabusa, Seqrite).
- `NEM-HTTP-013` (Medium): the CVE-2026-105519 request shape, a `..` segment right before and right after the `?`
  (Microsoft, Dalili). It points to the Windows patch row and does not count as a NemesIIS attempt.
- `NEM-CMD-002` (Medium): exploit check markers in a command that the web server started: `WRITE_OK`, `nemes_ews`,
  `ZCANARY` and `dnslog.cn`, and Microsoft's `HELLO_`, `MARKER_` and `echo "===` together with a URL (HoneyLabs, Guardz,
  Cynet, Microsoft).
- `NEM-PERSIST-002` (Medium): the MyDaemon miner's persistence: the `MyDaemon` service, a task described as
  "Background agent." that runs `watchdog.cmd`, a Run value that starts `watchdog.cmd`, and `MyDaemon-Agent.lnk` in a
  Startup folder (ThreatLocker, OffSec).
- `NEM-LOAD-001` (Medium): `w3wp.exe` loaded `wshom.ocx`, the WScript.Shell library, where Sysmon logs image loads
  (ThreatLocker, Patzke). Low confidence when classic ASP is installed, as old applications use it too.
- Medium file names: `win.exe` directly in a Temp folder (Field Effect, HoneyLabs); `nemes_ews`, `svchost2.exe`,
  `ncl.b64` and `poc_nemesiis_rce.txt` in Temp folders (Guardz, Cynet, watchTowr); `GetMachineKey.aspx`,
  `aspnet_owa_auth.aspx` (Guardz) and `w.tmp` (HoneyLabs) in web roots.

## [2.13.0] - 2026-12-18

Compiled exploit pages, the NEMGUARD guard, IIS2Bleed range requests and new first-hand reports from SentinelOne,
ReversingLabs, Threatray, OffSec, N-able, Lupovis and ReliaQuest. Every new or changed value was compared with a saved copy of its
source page.

### Changed
- `NEM-CACHE-001` also reads compiled page assemblies (`App_Web_*.dll`) in `Temporary ASP.NET Files`. ReversingLabs found
  the injected VB code in the class name of 24,657 such DLLs, more than 99% of them exploitation; SentinelOne describes the
  same. The finding names what the code does (Sorry ransomware delivery, command execution, output read-back, secret
  theft or a probe), and is High only when the page was compiled while the server ran the unpatched code.
- Any page under WinSxS now counts as the carrier in generated VB source: attackers also target `logon.aspx` and
  `console.aspx` (ReversingLabs).
- `89.117.1[.]18` is High (SentinelOne: it served a script that was run; before Low, as a probe). `197.255.224[.]29` and
  `132.243.175[.]158` are High (SentinelOne gives the same role as WithSecure).
- The hash of the genuine `zoom.exe` that attackers use for side-loading is High only in a Temp folder; elsewhere it is
  Medium, as it is probably the real program (N-able).
- The VB directive check in IIS logs also finds `#End ExternalSource` (Defensium).
- IIS log rule findings show how long the request took, where the log has `time-taken`.
- A command line or script block that matches both a High indicator and a weaker host rule is reported as the High
  indicator row, which names the rule. Before, that row took the weaker rule's id and confidence.

### Added
- 106 indicators, 796 in all, from SentinelOne, Threatray, Lupovis, OffSec, HoneyLabs and Arctic Wolf. 23 of them are Low
  with an expiry date: addresses that only sent a probe, cloud hosts, and a probably compromised relay.
- `NEM-HTTP-012` (High): the NEMGUARD check that a compromised server sends to itself with the User-Agent
  `nemesiis-local-guard` (OffSec, SentinelOne).
- `NEM-HTTP-009`, where a site logs the `Range` header: two open-ended byte ranges answered 206 (Elastic, Lupovis), the
  over-read range of an attackers' toolkit and the `iis2bleed-audit` User-Agent (Lupovis). Medium.
- A copy of a registry hive (a file that starts with `regf`) new in a web root: High. Created in the window in a Temp
  folder, `C:\ProgramData` or `C:\Users\Public`: Medium (SentinelOne, Lupovis).
- `NEM-CMD-001` (Medium): tool markers that one vendor each reported, in command lines and script blocks (`ARTEX-AVK-`,
  `NEMB1`, `MASSDEPLOY2`, `NMSRV12`, `c2.ashx?op=getbuild`, `Temporary_Listen_Addresses`).
- DSHBackdoor's settings key, and a screen saver or logon script that starts it (Threatray): Medium. `AppInit_DLLs`
  entries (Lupovis): Medium when the DLL is in a Temp folder, `C:\ProgramData` or `C:\Users\Public`, otherwise Info.
- The NemMod backdoor assembly in a web root or the compile cache (`NEM-IIS-001`, Arctic Wolf), and its headers `X-Nem`,
  `X-K` and `X-Q`.
- Medium, one source each: SentinelOne's file, folder and web shell names, side-loading drops, the `upjob` task and the
  `WsUsUpd` account; Lupovis's tool names, the `chp` task, the `svcprobe1` account, probe paths and implant reply
  headers; a member added to a domain admin group (4728, 4756).
- Harvest checks (ReliaQuest): the environment printed with `set` and filtered with `findstr` for cloud and AI provider
  keys, and a file search for wallet secrets (`metamask`, `mnemonic`, `seed phrase`). High when `w3wp.exe` started the
  command, Medium otherwise. The folder `C:\ProgramData\MinerMonitor` of a miner-management agent: Medium. Five listed
  indicators have ReliaQuest as a second source.

## [2.12.0] - 2026-12-17

The NemesIIS Autohunt worm, IIS2Bleed as an exploited bug, and eight new first-hand sources. Every new value was checked
twice against its source page.

### Changed
- IIS2Bleed (CVE-2026-145705) is exploited: Microsoft says so since 2026-12-16 and CISA added it to the KEV catalog that
  day. Step 1 now says when the Windows revision lacks this fix, and the documents no longer say that it is not exploited.
- The worm's hosts and its program `sihosts.exe` are High (Microsoft, Beazley; before from ESET at Moderate). The address
  `186.190.215[.]154` is High (SecurityHQ saw it run `whoami`), and `48.102.239[.]2` now has a role (Firestorm Cyber).

### Added
- 43 indicators, 690 in all, from Microsoft, Huntress, Field Effect, HoneyLabs, ReversingLabs, Guardz, Defensium, Firestorm
  Cyber and SecurityHQ. 18 of them are Low with an expiry date: cloud hosts, or addresses that only sent the exploit check.
- High: the worm's tasks `WinDefUpd` and `WinDefUpdBoot`; `sihosts.exe` and `iisadmin.exe.exe` as running programs; the
  worm's file names in a Temp folder; a service, task, Run value or running program that uses `dllhost.exe` or
  `fontdrvhost.exe` outside the Windows system folders; the Defender names of the worm and its loader.
- `NEM-RANSOM-004` (Medium): a start option in the registry that keeps a program from starting, as the Weaxor ransomware
  set for backup programs (Sophos, Field Effect).
- Medium, one source each: the loader's `HourlyUpdate` task and its two install folders (Beazley); the iis2shell backdoor's
  file and task `fontdrvhost` (Fortgale); FleetAgent tasks and Run values with a random suffix, and the request paths
  `/__nm_<hex>_<hex>.aspz` and `/ClientWebServic/` (Field Effect); `i.bat` (Guardz); `biont_status.log` and
  `hwa_status.log` (Acronis); the folder `C:\Windows\Temp\nm` (Firestorm Cyber); `iis.exe`, `iisadmin.exe` and `dll.exe` as
  running programs (Microsoft).
- README, response steps: remove the worm's tasks first, check that every December .NET package is installed (Sophos), and
  delete the compile cache after the evidence is saved and the server is patched (AhnLab).

## [2.11.1] - 2026-12-16

Huntress's update 9 of 2026-12-15 (21:30 UTC), read in full.

### Added
- 3 indicators, 647 in all: `gupdateonline[.]com`, the C2 of the OneDriveSyncCore PowerShell backdoor, and the SHA-256
  of `datacheck.js` and `mrmcoreR.dll` from a possible, not confirmed Pikabot case.
- Medium, one source: the task `UpdateIntegrity`, and `datacheck.js`, `mcbuilder.exe` or `mrmcoreR.dll` in a Temp
  folder. The last two names also belong to real Windows files in System32, which are not reported.

### Changed
- Help text: Huntress dates the first exploitation it saw to 2026-12-08. The default window already starts that day.

## [2.11.0] - 2026-12-15

New first-hand sources, and checks from their reports. Every new value was checked twice against its source page.

### Changed
- `w3wp.exe` starting `notepad.exe` is High, as a process event and as a running child (was Medium): ThreatDown saw such
  a `notepad.exe` start the Weaxor encryptor, next to Sophos's injected stager.
- `103.96.1[.]40` is listed from ThreatDown, which saw it first-hand (High; before from 360 only), and `45.39.198[.]18`
  is High (Sophos, WithSecure). Other records carry the roles WithSecure, eSentire, Cynet and HoneyLabs state.

### Added
- 28 indicators, 644 in all: WithSecure (seven payload hosts, three host names), eSentire (a machine-key thief, the
  EtherSnake C2 `plexmex1bcd[.]tech` and five SHA-256), ESET (four C2 hosts and the SHA-256 of the NemesIIS Autohunt
  worm), JPCERT/CC (two addresses), LevelBlue (three SHA-256) and `186.190.215[.]154` (eSentire, F6).
- The local account `svc32` (Bitdefender, WithSecure): High.
- Medium, one vendor each: the tasks `MyTaska` and `WHDL_ps_wget` (WithSecure), `WinSvcCacheUpdate` (Zscaler) and
  `IISCacheMaintenance` (Wiz); `C:\ProgramData\wmca-<8 hex>` with `nm-dog.bat` (Zscaler); `CSFalconService.exe`
  in a Temp folder (Wiz); the output file `n<7-8 digits>.txt` (eSentire); `conhoz.exe`, `upsupx3.exe` and
  `cap.run-<hex>.ps1` in Windows Temp (WithSecure).
- Medium, a heuristic: an Edge update task (`MicrosoftEdgeUpdateTaskMachineCore` / `MachineUA`) that does not start
  `MicrosoftEdgeUpdate.exe`.
- docs/SOURCES.md: the new sources, what was left out and why, and that Datadog and Microsoft disagree on whether the
  out-of-band update also fixes CVE-2026-142748 (the script follows Microsoft).

## [2.10.1] - 2026-12-15

The patch step could call an unpatched server fixed. If you ran an earlier version on Windows Server 2025 or on
Windows 11 24H2, 25H2 or 26H2, run this one again.

### Fixed
- CVE-2026-105519 on Windows Server 2025 and Windows 11 24H2, 25H2 and 26H2: these have two fixed builds, the normal
  update of December 10 (26100.34034; Windows 11 .10251) and a lower one for hotpatching (26100.33922; .10187). The
  script used the lower one for every host, so a server on the normal December 8 update (26100.34029; .10248), which
  does not have this fix, was reported as "at or above the fix", and a run without other findings ended with exit
  code 0 (or 3 with a coverage gap) instead of 4. The row now says that the December 8 update is there and the December 10 one is missing.
- NemesIIS itself on Windows 11 26H2: the fixed .NET 4.8.1 `System.Web.dll` there is 4.8.10011.0, not the 4.8.9366.0 of
  every other 4.8.1 system, so the unfixed October build 4.8.10008.0 was reported as fixed.
- CVE-2026-105519 needs ASP.NET Forms authentication or URL based authorization (MSRC since 2026-12-12), not Forms
  authentication only. The README's patch step names the December 10 Windows update.
- docs: MSRC lists 20 product rows, not 21, and no December fix for Windows 11 23H2 is published.

## [2.10.0] - 2026-12-15

Trustworthy verdicts. A user on Reddit pointed out that scanner probes in the IIS logs made a server look compromised.
A test confirmed it: on a fresh, unattacked Windows Server 2025 with IIS, 2.9.2 gave verdict High three times
(unpatched, restart pending, patched), from two ordinary requests: a PDF whose name has typographic quotes, and a search
for `HttpContext.Current`. The rule is now: High only for evidence the server or host wrote itself; what a client sends
(the URL, headers, its address, text ASP.NET copies into an event) is never High on its own; a status code never proves
success; and what is unknown is reported as unknown, never as clean.

The exit code a server returns can change: some 2 become 1 (attempts only) or 0 (attempts that met patched code), and
some 0 become 3 (a log that does not reach back to `-Since`). There are no new exit codes; the summary line has new fields.

### Changed
- IIS and HTTPERR log patterns are all Medium (`ExploitationAttempt`), with one Medium row per pattern and the first
  lines as Info rows. They are matched on the URL only (the address pattern on the client, proxy and `X-Forwarded-For`
  addresses, `NemesIIS` on the User-Agent), never on the Referer: a listed address in a query string or a Referer is no
  longer taken for the client.
- `NEM-HTTP-003` (calculated-output check) is Medium: the request asks for a sum, only the reply would show it.
- `NEM-HTTP-008` is only a header in the server's reply (`sc(...)`, or a custom field whose `sourceType` in
  `applicationHost.config` is `ResponseHeader`). A request header, or a field whose side is not known, is the new
  `NEM-HTTP-011` (Medium). The request headers in `data/indicators.json` now name `NEM-HTTP-011`.
- A staged file served over HTTP is Medium, and High only for an archive or dump served to an address that also sent
  exploit requests (rated after the whole log pass, so the order of the lines does not matter).
- The per-client summary says whether the address is on the indicator list.
- A correlated sequence (`NEM-CORR-001`) takes the evidence type of its most severe request.
- 1316 (ViewState rejected) and 1309 (traversal error) from a listed address are Medium, marked as listed. The 1316 text
  no longer says the key was wrong: the event does not show whether the machine-key check was reached.
- `NEM-VS-001` ignores the lines where ASP.NET copies the request (address, Referer, path, User-Agent, ViewState, URL)
  and is Medium / Low: a gadget name in a User-Agent made 2.9.2 report a deserialized ViewState.
- The 4663 carrier read alone is Medium. `NEM-AUDIT-001` and a `.compiled` breakout record (`NEM-CACHE-001`) are High
  only when the server ran the unpatched code at that time; otherwise Medium, saying the outcome is unknown or that the
  fix was active.
- Web shell names: the generic patterns (`w<8 hex>`, `svc_<6>`, `settings_prod_*`, `win_upd`) are High only when the
  file also holds command-execution code (`svc_status.aspx` is an ordinary name); the specific names stay High.
- Windows Firewall log: read with its own `#Fields:` line, inside the window, in local time. This server connecting to a
  listed address is High (also when dropped); a listed address connecting in, or a log without a direction, is Medium.
  2.9.2 reported any line with a listed address, of any date, as High.
- Sysmon 3, the hosts file (comment lines skipped) and live connections use the same rating as other network matches
  (a scanner address on shared hosting alone is Medium / Low). A live connection is High only when its process is a
  finding too.
- Patch step: a `System.Web.dll` below the fixed build while a restart is pending says the update is not active yet,
  instead of "missing".
- `desktop.ini` in a Startup folder is not reported.
- The console no longer says "No published IoC matched" next to Medium findings, which can now be listed addresses.

### Added
- "Attempt outcome unknown" (Medium): attempts reached the server while it ran the unpatched code, or when the patch time
  is not known (`-OnlyIisLogs`, no install date, no restart seen, a log line without a time). The fix counts as active
  from the later of its Installed time in the Setup log (to the second) and the last restart; without a Setup record,
  from a last restart on a later day than the install. Rows left out with `-ExcludeRule` are not counted as attempts.
- The patch step shows the exact install time from the Setup log, or says that Windows records the date after the restart.
- Attempts that met patched code are Info. When the fix was installed and the server restarted before the first attempt,
  and no finding says the fix may be off, an Info row "Attempt outcome" says so and the attempt rows (log patterns,
  `NEM-HTTP` request rules, per-client rows, correlated sequences, 1316, 1309, the 4663 carrier read, inbound firewall
  lines) become Info. A patched server that only saw probes now exits 0 (or 3 with a coverage gap). Host evidence keeps
  its rating, and so does `NEM-HTTP-009` (HTTP.sys, not closed by the .NET fix).
- Summary fields `attempts`, `attemptsOnly`, `outcomeUnknown` and `mode` (`host` or `logsOnly`), after `partial`.
  `partial` is also true when the output cap dropped findings. `tools/Merge-HuntReports.ps1` adds them as columns
  ("unknown" for an older summary).
- Coverage state `Incomplete`, a gap also for optional sources: an event log whose oldest event is after `-Since`
  (overwritten or cleared; in that test a Windows update wrote 19,761 events 4907 and pushed the setup events out of a 20 MB
  Security log), and an IIS log folder that starts more than a day after `-Since` with no older file. New rows for the
  Security, System and Application logs, and `IIS log retention`.
- Coverage row `IIS log fields` when a log does not record `c-ip`, `cs-uri-stem` or `cs-uri-query`; a log file whose
  lines come before any `#Fields:` line is reported as not read. The IIS W3C row gives the number of records and the
  first and last time.
- An Info note when Windows was installed inside the window: setup creates services, accounts and startup files.
- Host checks from the reports of 2026-12-13 and 2026-12-14, each checked against its source page:
  - Command lines (High): `KH-END` and the output files `%TEMP%\kh_of<id>` and `kh_ef<id>` (Field Effect: a variant
    that no longer writes `NEMESIIS-END`), the `NEMGUARD-` markers of a guard a crew leaves behind (HoneyLabs,
    Lupovis), and `iisexpress_worker.exe`, XMRig under a new name (Unit 42).
  - A running `notepad.exe` started by `w3wp.exe` is Medium (Sophos found a stager injected into one). As a process
    event it was already Medium.
  - The local account `nmsadm` (Unit 42) is High, like `svc_iis*`; the row is now called "Local attacker account (IoC)".
  - Weaxor's `.rox` extension and `C:\bootmgr.rox` (Sophos).
  - `defauIt.aspx` in a WinSxS `aspnet_webadmin` folder (Medium): Unit 42 saw a crew rename the carrier page so that
    other attackers' requests fail.
  - `preStartInitList.web` changed in the window in `Temporary ASP.NET Files` (Info): Unit 42 saw an attacker DLL listed
    there, but ASP.NET also writes the file for ordinary sites.
- `NEMESIISEND`, Sophos's spelling of the marker, is matched next to `NEMESISEND` (Tenrion618) in logs and compiled files.
- 88 indicators from a source pass on 2026-12-15, 616 in all, each value checked a second time against its source
  page: Sophos MDR's two ransomware cases and the Sophos CSV of 2026-12-14, Field Effect's update 10, HoneyLabs,
  Lupovis's NEMGUARD post, and four new sources (watchTowr, Infrawatch, Zero Networks, SANS ISC). Hosts that only
  probed, and cloud hosts used once, are Low with a review date (51 addresses): on their own they report Medium / Low,
  never High. Left out: Darktrace's new values (no role, and Darktrace now calls its list investigative context rather
  than evidence), Tor exit nodes, address ranges, public services and a DNS sinkhole (see docs/SOURCES.md).

### Fixed
- Patch step: Windows records an update's install date (`Get-HotFix` `InstalledOn`) as the UTC day, and the script read
  it as a local day. Since 1.1.0, an update installed in the evening on a server west of UTC gave a false High "installed
  after the last boot". The 2.10.0 outcome check could also call later attempts unpatched, or, east of UTC and without a
  Setup log record, count a restart just before the install as the fix being active. Every comparison with that day now
  holds whichever day Windows wrote, and the patch step shows it as a date only. Found in the lab, on Pacific time.
- Docs: IIS2Bleed is no longer described as unused. Lupovis (2026-12-14) reports one crew using it against internal IIS
  servers after the patch, with the result not known; MSRC still says it is not exploited. `X-ATOUXL` changes name on
  every run (Unit 42), so it finds one run only. The MSRC blog lists KB5143587 and KB5143588 as the hotpatch packages
  for CVE-2026-105519 (the script compares builds, so detection did not change). The reason for leaving out
  `2.57.122[.]12` is updated: Darktrace now lists `2.57.122[.]129` too, and calls its list investigative context.

## [2.9.2] - 2026-12-14

Indicators from a post on Reddit's r/threatintel about one affected organisation. The post is not independently
verified, so its two new hosts are cited by the public urlscan.io scans that show them serving the files it names (see
docs/SOURCES.md). Most of the post was already covered: its IPs, `proxy2.plexmex1bcd.tech` and the `alphaprod` S3 bucket
were listed from Huntress, N-able and HoneyLabs (which also saw the post's port 6477 on 77.239.124.139), and
`w6a0f1658.aspx` matches the `w<8 hex>.aspx` web shell name. 3 new indicators, 528 in all. Left out: five Cloudflare and
AWS addresses in the post (shared hosting), the random names PowerShell leaves when it compiles C# (`t2fx0gtl.*`), the
generic `m.cs`, `n.txt`, `o7eae` and `key.aspx`, and a SHA-256 for `Chrome-2.exe` given in a reply, which no public
source has.

### Added
- `kargotakibi.org`, which served the `defauIt.aspx` web shell as `keyy.txt`, and `59281edf.gosite-exo-hu.pages.dev`,
  which served the `l4.ps1` miner loader (Moderate; by its exact name, `pages.dev` itself is not listed).
- The SHA-256 of `Chrome-2.exe` from the `alphaprod` S3 bucket (Moderate), from a security researcher's abuse report to
  MoneroOcean. HoneyLabs saw NemesIIS attackers fetch that file.
- `Chrome-<n>.exe` in Temp folders (High): the miner loader name that Bitdefender (`Chrome-111.exe`) and HoneyLabs
  (`Chrome-2.exe`) reported.
- `APP_POOL_CONFIG` together with `physicalPath` in command and script text: a web shell dropper looking for the web root,
  the PowerShell form of the `findstr physicalPath` search that is already matched.
- Medium, one source: `recon.ps1`, `recon.ps1.b64`, `l4.status`, `l4.lock`, `miner.version` and `miner.log` in Temp
  folders, and "Lookalike page name" for a page in a web root named `default.aspx` with a capital I in place of the l
  (`defauIt.aspx`), whatever its age.

## [2.9.1] - 2026-12-14

A user reported that an EDR product blocked the 2.9.0 release file as "Defense Evasion". The alert matched the file's
SHA-256 on an indicator list; this release explains such detections and removes one behaviour that security tools
commonly flag.

### Changed
- Started from 32-bit PowerShell, the script starts itself again in 64-bit PowerShell with the command as readable text
  (`-Command`) instead of base64 (`-EncodedCommand`), so process logs and security tools show what runs. If a parameter
  value holds a double quote, it gives the 32-bit warning instead of restarting.

### Added
- README section "Why security tools may flag this script": hash matches, script text and the restart, how to check the
  file, where to look for the source of a detection, and how to report it.

## [2.9.0] - 2026-12-13

An eleventh source pass (2026-12-13) and a search for sources outside the United States: new reports from Datadog,
Darktrace, Blumira, HarfangLab (France) and Divert, five Lupovis posts, SOCRadar's write-up of a global campaign, the
NCSC-FI warning (Finland) and the HoneyLabs entries of 13 December (see docs/SOURCES.md). 77 new indicators, 525 in all.

### Added
- Exploit code in the ASP.NET compile cache (Lupovis): `NEM-CACHE-001` also finds the Sorry ransomware loader and a SharePoint machine-key stealer in generated VB source. They rename the repair statements (`#If n=0`, `Sub P(__ctrl)`), break lines inside expressions with U+2028, compile RD Web Access pages (`tsportalwebpart`, `tsportalwebfeed`) as well as the Web Site Administration Tool, and the stealer compiles C# from the request with `CompileAssemblyFromSource`. The 4663 carrier read (`NEM-AUDIT-001`) now counts any `.aspx` under WinSxS. In IIS logs, `CSharpCodeProvider` and `CompileAssemblyFromSource` in the URL are reported as "VB source in the URL" (High).
- Lupovis (posts of 2026-12-10 to 2026-12-13):
  - 9 IPs (Moderate): the Sorry loader's senders and its `hello.png` payload host, two hosts that ran the `nc.ps1` cloud-credential stealer, the Nxploited operator, a machine-key stealer, a host that ran `whoami`, the pentest crew's exfiltration server and another crew's upload host.
  - 16 SHA-256 (High): `nc.ps1` and 15 of the pentest crew's own builds. Public tools (chisel, SharpEfsPotato, SweetPotato, Rubeus, mimikatz, mimilove, rsocks) are left out.
  - `NEM-HTTP-008` reads the reply headers `X-NxD` (Nxploited) and `X-NMSX` (the pentest crew) when a site logs them. `X-Nemesis-Token`, which `nc.ps1` sends to its relay, is matched in command and script text: it never reaches IIS logs.
  - Medium, one vendor each: the crew's SYSTEM tasks (`ScanNet`, `CredHunt`, `UL2`, `POST2`, `CRED3` to `CRED6`, `W1`, `WPUT`, `FIX1`, `SCAN1`, `UPLOAD1`); `ps64.exe`, `up2.ps1`, `cred1.ps1` to `cred6.ps1` and `collect2.ps1` in Temp; the shell names `nx.aspx`, `nx.php`, `Nxploited.aspx`, `Nxploited.php`, `z1.aspx` to `z9.aspx` and `payload.aspx`. `R:socks` (a chisel reverse SOCKS proxy) in command lines.
- Datadog Security Labs (2026-12-11): 8 SHA-256 (the EtherHiding implant, a Go implant, a miner installer, a coin-miner installer, a Meterpreter DLL; a public ASP web shell at Moderate), 3 C2 IPs and 2 domains; the Run value `GoogleUpdeter` (High); `C:\ProgramData\windows-check-tools.exe` (Medium); `svchost.exe --supervise` in command lines.
- SOCRadar, global campaign (2026-12-12): 8 SHA-256 of loaders and payloads; the task `SysSh2` (High); services named `zc` and 14 or more digits (Medium); the Temp files `cs_sync.exe`, `zcs.exe`, `recon2.bat`, `deliver.out`, `srv.bin`, `zcj_sam.hiv` and `zcj_sys.hiv` (Medium); `cache_y3rso1.aspx` (Medium); the loader's request headers `X-K`, `X-Op`, `X-Exe`, `X-Args` and `X-Dst` (`NEM-HTTP-008`).
- HarfangLab (France, its customers' telemetry, 2026-12-11): 7 SHA-256 (the `win_upd.aspx` web shell, `credscan6.ps1`, `p-19.ps1`, an XMRig installer, the nmdl downloader, the hcons-agent launcher; a second `nc.ps1` version from a file analysis platform at Moderate), 1 IP and 2 hosts; `==SITES==`, `##SYSINFO##`, `credscan<n>.ps1` and `dllhostx.exe` in command lines; `nms<hex>.txt` command output in a web root (High) and requests that read it back. The Temp and command-line checks for `nms<digits>.txt` now take hex names too.
- Divert (2026-12-11, from an operator's exposed controller; only values that land on victim hosts): the SHA-256 of the NMS1 ransomware `r.ps1` and the miner's `mine.cmd`, files ending `.nmss` (`NEM-RANSOM-001`), the task `XMRIGM` (High), the miner copies `svcst2.exe`, `lsass3.exe` and `winlg5.exe` in command lines, and `authshieldmax.com`, the service of a Notepad++ plugin agent.
- HoneyLabs (entries up to 2026-12-13 15:39 UTC): 4 hosts that ran code or served payloads and `28ky.co`, which serves `ins.txt` run as `%TEMP%\int.ps1` (Moderate); 3 hosts that only sent the exploit check (Low, with an expiry date). The stager path check takes any `/Swagger/<word>/ver2/` (HoneyLabs saw `DoFor` and `Recite`).
- Darktrace (2026-12-11): an IP whose role is not stated (Moderate). Blumira (2026-12-10): a PowerShell payload host (High).
- NCSC-FI (warning 2026-2): a plain quote or a full-width comma written as `%u0022` or `%uff0c` in the URL path is a new IIS log pattern (Medium: one source).

### Changed
- The 360 article (WeChat) was read in the original. All 11 of its records are in it and carry `last_verified` 2026-12-13.

## [2.8.0] - 2026-12-13

A new source pass (2026-12-13): every source was read again, and reports from Unit 42, Symantec and Field Effect were
added (see docs/SOURCES.md). 44 new indicators, 448 in all.

### Added
- Sorry ransomware delivered through NemesIIS (Huntress update 8 and Unit 42, both 2026-12-12):
  - 2 IPs: `198.211.104.54` (the encryptor's C2 and the payload host; Unit 42 also saw it send the exploit) and the exploit source `168.144.137.247`.
  - 4 SHA-256: `payload.dat`, `project.xml`, the decrypted `FileEncryptor20.dll` (it runs in memory) and the `README.md` ransom note.
  - On the host: the work folder `C:\ProgramData\DeviceHealth_<10 hex>`, `DeviceHealth_marker_<10 hex>.txt` and `C:\Windows\SystemTemp\nemesis_url` (High); `C:\Windows\Temp\H_<6 hex>` (Unit 42 only, Medium); `nemesis_url-main_<PID>.txt` in Temp; files ending `.tmpac`; `DeviceHealth_<10 hex>`, `nemesis_url` and `FileEncryptor20` in command lines.
  - The scheduled task `\Microsoft\Windows\DeviceHealth\D<10 hex>` is High, also in events 4698 and 106: the task deletes itself after it runs, so the events can be the only trace.
  - `w3wp.exe` starting `MSBuild.exe` is High. Unit 42: this pair has no legitimate use on an IIS or Exchange server.
  - `NEM-HTTP-008` reads the `X-ATOUXL` header (it carries the loader's payload URL) when a site logs it.
- Acronis TRU: 4 exploit sources from one victim's IIS log (High).
- `NEM-HTTP-010`: a reply with HTTP status 888 is Medium. Acronis TRU saw a scanner's successful probe return 888 with `X-Marker: hackedhacked`. IIS has no such status, so code injected into the page set it.
- Field Effect ("NemesIIS: How the campaign evolved"): the SHA-256 of the `w<8 hex>.aspx` command web shell; `lib_<random>.aspx` in a web root (Medium); `lib_<random>.b64` and the chunk files `svchost.exe_<n>.b64` in Temp. `146.19.49.222`, which only sent an `X-Marker` probe that got a 404, is Low with an expiry date.
- Symantec Threat Hunter Team (update 2026-12-10):
  - 7 SHA-256: 4 loaders and stagers (High) and 3 files Symantec calls suspicious without naming their role (Moderate). 2 IPs: the payload host `89.180.86.231` (High) and a "secondary IP" (Moderate).
  - The c2py implant: scheduled tasks `c2pytmp` and `c2sys` (High), `pythonw.exe` in a 32-hex folder under `C:\ProgramData\Microsoft\Windows\Caches` (Medium), `c2py_install` in command lines.
  - The NemesIIS-VBS stager: `-Detachneng` in command lines, `C:\Windows\Temp\b.ps1`, `C:\Users\Public\b.tmp` and `b.ps1`, and the chunk files `cve.exe_<n>.b64` and `GodPotato.exe_<n>.b64` in Temp.
- SOCRadar (update 2026-12-12): the SHA-256 of the operator's PrintSpoofer and CoercedPotato builds. Medium, one vendor each: `C:\ProgramData\svcd\svcd.exe`, `C:\ProgramData\svcnet.exe` (a modified chisel), the task `\Microsoft\Network\svcn`, an IIS module named `FmMod`, a file extension other than `.aspx` mapped to ASP.NET pages (SOCRadar saw `.q7x`), and `.q7x` files in a web root.
- HoneyLabs (live timeline up to 2026-12-13 07:14 UTC): 9 exploit sources that ran code and 2 stager hosts (Moderate), the attacker's S3 bucket `alphaprod.s3.amazonaws.com`, 8 cloud hosts that only sent the exploit check (Low, with an expiry date), `default_<4 letters>.ashx` web shells (Medium; Field Effect saw `default_jsbg.ashx`, HoneyLabs `default_ojps.ashx`), and `echo NEMESIS_OK` in command lines.

### Changed
- `129.226.91.205` and `38.102.85.181` are credited to Huntress, which observed both, and are High. They were listed as other researchers' finds that Field Effect cited.
- `last_verified` is 2026-12-13 for the 382 records found again in their sources. The other 22 keep their date: the 360 report could not be read again, and 10 HoneyLabs records and one SOCRadar IP were not on the pages read today (the HoneyLabs address table shows 50 addresses; SOCRadar moved its IP list to its paid platform).
- The single-vendor web shell names (Medium) are now `ant.aspx`, `lib_<random>.aspx`, `default_<4 letters>.ashx` and `*.q7x`. The IIS log pattern for them is called "Reported web shell request (single vendor)".
- Dropped files: section 4 also walks `C:\Windows\SystemTemp`, the temp folder that SYSTEM processes use on newer Windows.

## [2.7.0] - 2026-12-13

Ideas from the community detection packs on the Sploitus list for CVE-2026-142748 (see docs/SOURCES.md). No new indicator values.

### Added
- `NEM-VS-001`: an ASP.NET 1316 or 1309 event that names a ysoserial.net gadget type (`TextFormattingRunProperties`, `ActivitySurrogateSelector`, or `ObjectDataProvider` next to ViewState or its formatters) is High / Moderate. ViewState that passed the machine-key check was deserialized, so the sender probably has the key. The first 20 events are listed.
- App pools that run as LocalSystem, by their own `identityType` or the one in `applicationPoolDefaults`: Medium exposure. Code run through the exploit in such a pool has SYSTEM rights at once.
- PoC markers that only community detection packs report: `@NEM@` (also `%40NEM%40`), `__nem_` and `NEMESISEND`, Medium in a logged request and Medium / Low in a compiled file in `Temporary ASP.NET Files`. They were not checked against the exploit code.
- `X-Forwarded-For`: when a site logs the header as a custom field and `c-ip` is a private address, the client is the right-most public address in it. The per-IP summary, `SourceIP`, `NEM-CORR-001` and `NEM-HTTP-009` then use the client, and the summary names the proxy. A public `c-ip` is kept, because anyone can send the header.

### Changed
- `NEM-AV-001`: a Defender detection whose file is under `inetpub`, `wwwroot` or `Temporary ASP.NET Files`, or that Defender saw in `w3wp.exe`, is High whatever its name. A name Microsoft rated keeps its rating.
- When the Defender cmdlets cannot be used (another antivirus, not elevated), the detection history is read from Defender's event log (1116, 1117), and the coverage table says so.

## [2.6.0] - 2026-12-12

### Added
- `-SummaryOnly`: standard output holds only the one-line JSON summary (no console report, no warnings); the reports are written as usual. It also applies to the 64-bit restart, and it leaves the settings of the calling PowerShell session alone.
- `-RemediationsExitCode`: exit code 1 when `-ExitCode` would give 1 to 4, else 0, for Intune Remediations, which treat only 1 as "issue detected". The summary line keeps the detailed `exitCode`, and the 64-bit restart passes the code on.
- `tools/Export-Iocs.ps1`: exports the IP, domain and SHA-256 indicators (not behavioural, Retired or expired records) as Microsoft Defender for Endpoint import files (one per type, at most 500 rows each, action Audit unless `-Action Block`), as a STIX 2.1 bundle (IDs that stay the same on every export, UTC timestamps, the CVE and the source in `external_references`) and as plain lists.
- `tools/Merge-HuntReports.ps1`: merges the reports of many servers into one findings file and a table with a row per report: verdict, exit code, counts, gaps, script version, `CatalogueAsOf`, and `OldCopy` for a server that ran an older copy or older indicator lists. Text that a spreadsheet would run as a formula stays inert.
- `tools/Invoke-NableHunt.ps1`: an N-able launcher that runs a copy of the script on the server (N-able takes scripts of at most 65,535 characters) and returns the hunt's codes 1 to 4 as 1001 to 1004 (N-able reserves 1 to 999).
- `docs/DEPLOYMENT.md`: running the hunt as an Intune Win32 app (the script is over the 200 KB limit of Intune platform scripts), with Intune Remediations, ConfigMgr Run Scripts, Defender Live Response, Velociraptor, N-able, Azure Arc Run Command and disconnected PowerShell remoting sessions, and merging the reports.
- Release workflow: a `vX.Y.Z` tag runs the catalogue check and the tests on the tagged commit, then drafts the release with the script, `SHA256SUMS`, a build provenance attestation and the notes from this changelog. A maintainer checks and publishes the draft; published releases are immutable. The README explains how to verify a download, also on a server without internet access.
- OpenSSF Scorecard workflow and badge, `CITATION.cff`, Dependabot updates for the GitHub Actions, and a false-positive issue form that asks for the RuleId, Confidence and EvidenceType of the row.

### Changed
- CI: the actions are pinned to commit SHAs. PSScriptAnalyzer checks Windows PowerShell 5.1 compatibility (syntax, and commands against the Windows Server 2016 and 2019 profiles) and runs the InjectionHunter 1.0.0 rules; the build fails on those, on errors and on a short list of security rules. The tests run on Windows Server 2022 and 2025 in PowerShell 7 and Windows PowerShell 5.1, and include end-to-end runs of the script on a sample IIS log. A test keeps every PowerShell file ASCII.
- `SECURITY.md`: a direct link for reporting a vulnerability privately, and how disclosure works.
- README: Defender Live Response stops a script after 10 minutes through the API and after 30 minutes for `run` in the portal.

## [2.5.0] - 2026-12-12

### Added
- Run columns in every CSV and JSON row, after the existing ones: `ToolVersion`, `RunId` (a new GUID per run), `RunStartUTC`, `RunEndUTC`, `HuntSinceUTC` (UTC, ISO 8601 with `Z`) and `CatalogueAsOf` (the newest `last_verified` date in `data/indicators.json`). Rows from many servers and runs can be merged and told apart.
- A one-line JSON summary as the last line of standard output: `verdict`, `exitCode` (the code `-ExitCode` gives, also when it is not used), `high`, `medium`, `exposure`, `gaps`, `partial`, `excludedRules`, `host`, `version`, `latestVersion` (with `-CheckUpdate`), `runId` and `report` (the CSV path). It stays within 1,000 characters (N-able accepts 1,000 characters of output, Intune Remediations 2,048, ConfigMgr Run Scripts 4 KB): a long rule list is shortened first, then the start of the report path.
- `-JsonLines`: the findings as JSON Lines (`.jsonl` next to the CSV; UTF-8 without BOM, LF line ends), one finding per line with `RecordType` `Finding`, then one `Summary` line with the summary fields and the list of coverage gaps.
- `-ExcludeRule`: leaves the findings of a known-noisy rule out of the report, the counts and the exit code. Each excluded rule gets an Info row with how many findings it left out and how many were High, the console warns when High findings were left out, and the coverage table lists the excluded rules. Rule IDs are checked (`NEM-<AREA>-<3 digits>`).
- `-MaxMinutes`: a run-time budget for tools that stop a script after a fixed time (Defender Live Response 10 minutes, Velociraptor 600 seconds by default, Intune 30 minutes, ConfigMgr Run Scripts one hour). 30 seconds are kept back for the report. A step that would start after the budget is used up is skipped; the IIS log pass and the Temp, web-root and compile-cache walks stop part-way. Skipped and stopped steps, and the sources they read, are coverage gaps: the exit code is 3 when nothing else was found, the summary says `"partial":true` and the console prints `PARTIAL RUN`.
- `-CheckUpdate`: asks GitHub's releases API for the latest release and reports whether this copy is up to date, older or newer (an Info row; the exit code never changes). It is off by default and is the only network connection the script makes. When GitHub cannot be reached, the report says it could not check.
- Without any network access, an Info row (and a console line) when the built-in indicator lists were last checked more than 14 days ago, unless `-CheckUpdate` just showed that no newer release exists.
- 32-bit PowerShell on 64-bit Windows (Intune runs platform scripts in a 32-bit host unless told otherwise) now starts the same hunt again in 64-bit PowerShell, with the same parameters and working folder, and passes its exit code on. When that is not possible (no script file, or a command line that would be too long), the run goes on in 32-bit with a warning and a coverage gap.

### Changed
- `tools/Sync-Iocs.ps1` also writes `$CatalogueAsOf` into the script, and check mode (and so CI) fails when it is not the newest `last_verified` date in the catalogue.

## [2.4.1] - 2026-12-12

### Added
- Microsoft's interim workaround (Security blog 2026-12-11, step 4c) as exposure checks. They are Medium while the .NET fix is missing or its state is unknown and Info once it is installed, and they count as Exposure, never as an indicator:
  - `Switch.System.IO.UseLegacyPathHandling=true` in `<AppContextSwitchOverrides>` (`web.config`, `machine.config`, `aspnet.config`), in an `AppContext.SetSwitch:` app setting (Microsoft also writes it `Switch.System.[IO]...`), or under `HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext` (and `WOW6432Node`).
  - `<httpRuntime targetFramework>` below 4.6.2, unless the switch is set to false. Application roots without it get one Info summary. A `targetFramework` on `<compilation>` does not count.
  - `urlLinePragmas="true"` on `<compilation>`, and `.aspx`, `.ascx` and `.master` pages whose directive sets `LinePragmas="true"` (the first 40 lines of each page are read).
  - A Defender exclusion that covers `Temporary ASP.NET Files` or a site's own compile folder (wildcards and environment variables are expanded).
- IIS configuration that hides requests or loads extra code (`NEM-IIS-001`; SigmaHQ, Elastic and Microsoft's 2022 posts on IIS modules), in `applicationHost.config` and every `web.config`:
  - `httpLogging dontLog="true"`, and `logFile enabled="false"` on a site or in `siteDefaults`: Medium, High when the file changed in the window. The coverage table then shows `IIS request logging` as `Not configured`.
  - A handler for image or static files (`*.png`, `*.jpg`, `*.css`, `*.js` and others) that runs code, and an ISAPI filter outside Windows: Medium.
  - A managed module whose type is not `System.*` or `Microsoft.*`: Info, Medium when the file changed in the window.
  - App pools that run as a named account: one Info row each with the pool and the account, never the password (Field Effect advises rotating these passwords; Elastic has a rule for reading them out).
- IIS configuration events (`NEM-IIS-002`): `Microsoft-IIS-Configuration/Operational` event 29 for HTTP logging switched off (High), a module added that is not built in (Medium) or a module removed (Info), one Info count of event 50, and Application 2282 from IIS (a module that failed to load; Splunk) once per DLL (Medium / Low). The log is off by default; it is a new optional row in the coverage table.
- IIS tampering commands (`NEM-IIS-003`) in 4688, Sysmon and 4104 text (SigmaHQ, Elastic, Microsoft 2022): HTTP logging switched off with `appcmd` or `Set-WebConfigurationProperty` (always High); an IIS module or GAC install (`appcmd add|install module`, `New-WebGlobalModule`, `gacutil /i`, `System.EnterpriseServices.Internal.Publish`); app pool passwords or connection strings read out (`appcmd list ... /text:*`, `/text:` with `password`, `processModel` or `userName`, `/config`, `aspnet_regiis -pdf connectionStrings`); IIS or HTTPERR logs deleted. The last three are High when `w3wp.exe` started them, Medium otherwise.
- IIS2Bleed (CVE-2026-145705) attempts (`NEM-HTTP-009`, Elastic): a short-name request (such as `/WEB~1.CON`) answered 404 with Win32 status 0, and a 206 answer with Win32 status 998 from the same client within 30 seconds before or after. One row per client, Medium / Low, `ExploitationAttempt`. It does not show that data leaked, and it needs the `sc-win32-status` log field (on by default).

### Changed
- A native IIS module is also reported when it is not validly signed (Windows' own modules are catalog-signed, which counts as signed). The finding now carries `NEM-IIS-001`.
- Docs: SOURCES.md no longer says the Huntress Sigma and YARA gists were not read (they were read for 2.4.0). Legacy path handling now follows Microsoft's workaround instead of being left out.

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
- Log scanning: the previous double scan (section 6 `Select-String` plus a second pass in section 9) is replaced by a single structured pass. A cheap per-line pre-check skips lines that no check can match, so ordinary traffic is not parsed: about 6,600 lines per second on plain traffic and about 2,000 when one line in ten carries a percent-encoded query (Windows PowerShell 5.1). Each behavioural rule lists at most 200 hits and counts the rest in one line; the rules never stop running, so scanner noise cannot hide a later hit.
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
