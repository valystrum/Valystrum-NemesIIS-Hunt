# Sources and how they are checked

This page lists every source behind the indicators and checks in this repository, how each
one is used, and the rules for trusting it. Nothing here was taken from memory or from a
single summary: each page or file was downloaded and compared with the script.

**Last verified: 2026-12-12 (fourth pass, release 2.3.1):** Arctic Wolf's report (2026-12-09, updated 2026-12-11) was read in full; on 2026-12-11 it could not be read. It is now a first-hand source: Arctic Wolf saw the exploitation in its own telemetry and analysed the TdAgent backdoor itself. Its five SHA-256 were compared character by character with the page.

**Last verified: 2026-12-12 (third pass, release 2.3.0):** four first-hand reports were added after a fresh read of each page: Elastic Security Labs, Lupovis, Acronis TRU's "48 hours in" post and Cynet, plus Kaseya's 2026-12-11 update. Every SHA-256 taken from them was compared character by character with the page, and the relays and `149.104.111[.]81` with the Sophos CSV.

**Last verified: 2026-12-12 (second pass):** MSRC revision data, the KEV entry, the Huntress, Sophos and Bitdefender CSVs and the vendor pages were re-read. New: Bitdefender CSV rows (two payload IPs, two domains, two SHA-256) and Huntress CSV rows (two C2 IPs, two SHA-256); Field Effect is still at update 9, MSRC rows are unchanged (20 rows; no Win11 23H2 row).

**Last verified: 2026-12-12** for the three sources added in this round: Field Effect update 9 (2026-12-11 23:20 UTC), the Microsoft Security blog on ARTEX (2026-12-11) and N-able MDR (2026-12-09, updated 2026-12-11). Each page was read in full on 2026-12-12; the indicators they add are below and in [IOCS.md](IOCS.md). The other sources were last checked on 2026-12-11:

**Last verified: 2026-12-11** (indicators as shipped in version 2.0.0, no indicator changes since 1.1.6; Sophos CSV rows added after 2026-12-10, Field Effect update 8 and SOCRadar added; MSRC revision 2.1, the CISA KEV entry and the CVE-2026-145705 and CVE-2026-105519 data rechecked; Bitdefender and Rapid7 checked earlier the same day). The 2.0.0 detection-engineering upgrade (behavioural `NEM-HTTP-*` rules, `NEM-CORR-001` correlation, offline log analysis, structured/redacted reporting and per-source coverage states) adds detection logic and two community-observed scanner User-Agents, but no new vendor-validated indicators. Indicators change quickly. Check the vendor
pages below for newer ones, and see [CONTRIBUTING.md](../CONTRIBUTING.md) to add them.

## Trust rules

1. **Patch data comes from Microsoft only.** KB numbers and fixed builds are from the MSRC
   update guide, not from vendor blogs. Where a vendor blog disagrees with MSRC, MSRC wins.
2. **IPs, domains and hashes come only from first-hand vendor lists**: reports from a vendor
   that saw the activity or ran the malware. Every entry in
   [IOCS.md](IOCS.md) names its source. The one exception is the 360 report below, added on request from a
   summary and marked as not independently verified.
3. **Behaviour checks need a vendor that observed or reproduced them.** A check backed by one
   vendor only is reported as **Medium**, not High.
4. **Not used:** honeypot or scanner address lists, unvalidated lists the vendor itself calls
   short-lived, and domains of researchers or legitimate services (for example `watchtowr.com`
   is in Huntress's CSV, but it would only cause false positives). A host that an attacker made on a shared
   service (a `workers.dev` relay, an OSS bucket, an IPFS gateway host) is listed by its exact name; the
   service's own domain never is.
5. **Disagreements stay visible.** They are listed below, not smoothed over.
6. **Behaviour heuristics are labelled as such.** The `NEM-HTTP-*` and `NEM-CORR-001` rules are the
   project's own detection logic, built from publicly reported behaviour, not vendor signatures.
   They report an exploitation *attempt*, never confirmed compromise. Where a rule leans on a
   community-observed, unvalidated artifact (the scanner User-Agents), it runs at **Info / Low
   confidence** and is never used for attribution. Rule purposes, limits and false positives are in
   [IOCS.md](IOCS.md#behavioural-detection-rules-engineering-heuristics).

## Primary source

| Source | Used for |
|---|---|
| [Microsoft MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) (read through the update guide API, revision 2.1 of 2026-12-09) | CVSS 9.8, CWE-94, **Exploited: Yes** since 2026-12-09, the full list of fix KBs and fixed `System.Web.dll` builds (21 product rows), that .NET 5+ / .NET Core are not affected, that Windows Server 2012 / 2012 R2 have no listed fix, and that Microsoft lists no workaround |

## First-hand vendor sources (indicators)

| Source | Used for |
|---|---|
| [Field Effect: Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) (2026-12-09, updated 2026-12-11, update 9 at 23:20 UTC) | Update 9: the AD discovery command and its `~~D~~` ... `~~END~~` section labels, output to `%TEMP%\o` and `%TEMP%\e` (described in prose, not as one literal command). Original hashes, IPs, domains, command lines, web shell names, persistence; update 8: the `default_jsbg.ashx` web shell and its hash, the decimal-IP payload download, the `#If+P=0` / `#Const+P=1` request-path strings; guidance that IIS logs can show Unicode as `?`, drop cookieless segments and record spaces as `+`; the warning that an installed update still runs the old `System.Web.dll` until restart |
| [Rapid7: NemesIIS technical analysis](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/) (2026-12-09, updated 2026-12-11) | Exploitation source IPs (20 after the 2026-12-11 update, which also corrected `67.220.7[.]79` to `67.220.72[.]79`; fixed in 2.2.2), Cobalt Strike C2 and loader hash, Cobalt Strike URIs, the machine-key command lines |
| [Huntress: Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) (updated 2026-12-10) and its [IOC CSV on GitHub](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) | Miner, loader and web shell hosts and hashes; `_vti_<6hex>.aspx` web shells; `MicrosoftEdgeUpdateTask<4hex>` persistence; machine-key discovery commands; the in-memory `m15.dll` module; generated-source markers of the public PoC |
| [Sophos X-Ops: NemesIIS exploitation targets ASP.NET machine keys](https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys) (2026-12-09, updated 2026-12-10) and its [IoC CSV](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) | 33 payload / staging host IPs marked "From Sophos telemetry" and one SHA-256 (`winhost.exe`), read from the original CSV (about 150 rows); on 2026-12-11 19:00 UTC the CSV had 476 rows, and 85 more telemetry IPs and 5 more telemetry SHA-256 hashes were added from the new rows. The CSV is mostly SHA-1 hashes and URLs, so only the IPs and the one SHA-256 are used |
| [Bitdefender: Technical Advisory on NemesIIS](https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748) (2026-12-09, updated 2026-12-10) and its [IoC CSV](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv) (76 rows, last changed 2026-12-10 23:22 UTC) | 10 stager, payload and source IPs, 3 SHA-256 (Mallox sample, `nvm.exe`, `file.exe`), dropped-file paths, `MARKEROK`. Bitdefender's own telemetry; the Mallox label is a detection name on a sample it did not analyze |
| [Acronis TRU: NemesIIS campaign advisory (PDF)](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42) and [blog](https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/) (2026-12-10) | Extra hashes and C2/payload hosts, the hidden `svc_iis*` administrator, Defender exclusions for `C:\ProgramData\netsvc`, the second-wave and password-stealer indicators |

| [SOCRadar: U.S. Government Hit by NemesIIS](https://socradar.io/blog/us-government-exploitation-nemesiis-cve-2026-142748/) (2026-12-11) | One staging and payload server it examined (198.211.100[.]122) and the SHA-256 of the privilege-escalation tools and the web shell dropper found on it. The exploit scripts, the other eight addresses "flagged by AI Threat Radar" and the host paths with random numbers were left out (see below) |
| [N-able: NemesIIS, what we are seeing in the wild](https://www.n-able.com/blog/nemesiis-what-were-seeing-in-the-wild-what-we-did-and-are-doing-about-it) (2026-12-09, updated 2026-12-11; "what N-able MDR directly observed") | Exploitation sources 64.176.59[.]221 and 23.94.252[.]94; the Python implant's host proxy2.plexmex1bcd[.]tech and its repeated-connection target 68.164.5[.]179 (role not stated, so Moderate confidence); the `svhost.exe` loader and unpacked RAT hashes; the RAT owner GUID, `X-Bot-Secret` header and `bots/*` endpoints; the `X-Cmd` request header; the `WinHealthMonitor` Run value. 43.163.227[.]71:443 (beacon) was already listed from Sophos. The four public Ethereum RPC endpoints it names are real services and are not used (trust rule 4). N-able: "treat them as hunting leads, not a blocklist" |
| [Microsoft Security: Critical ASP.NET and IIS vulnerabilities](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) (2026-12-11) | Behaviour only, no IPs, domains or hashes: the ARTEX agentic framework and its `artex-<number>` execution marker (example `cmd /c echo artex-7421`), the `w3wp.exe` -> `vbc.exe` -> `App_Web_*.dll` -> command chain, `srv.exe` writing `sh.aspx` under an Office Web Apps web root, Vault and connection-string searches, `IPC` / `NETLOGON` / `SYSVOL` access, local Azure Arc identity endpoint probes, PrintSpoofer and GodPotato. The page gives no port for the Arc endpoint; the script uses the documented local endpoint `localhost:40342`. Its KQL queries were not read verbatim and are not used |
| [HoneyLabs: NemesIIS (CVE-2026-142748) runs code on IIS from one request](https://honeylabs.net/blog/nemesiis-cve-2026-142748-iis-aspnet) (2026-12-08, live timeline, last entry 2026-12-12 12:15 UTC) and its CSV export of senders | Its own honeypots: 70 sender, payload and C2 IPs (13 that ran commands or hosted payloads; 57 that only sent checks, Low with an expiry date), four domains, two SHA-256, tool User-Agents, the `X-C`, `X-F`, `X-S`, `X-Implant-Token` and `X-NemesIIS` headers, probe and output file names, the quoted certutil form and `AppContextSwitches` reflection. Read from the page and the CSV on 2026-12-12. The JSON export was blocked by Microsoft Defender (`Exploit:Python/CVE-2026-142748.HA!MTB`) because it holds payloads, and was not used. Two of its addresses were already listed from other vendors (87.118.88[.]159, BD; 149.104.111[.]71, SO). The Application 1309 text is quoted from a public IOC set the page cites |
| [Hudson Rock (infostealers.com): Inside a second NemesIIS attack operation](https://www.infostealers.com/article/inside-a-second-nemesiis-attack-operation-527-compromised-hosts-across-273-organizations/) (2026-12-12) | The operator's own exposed workspace: the reply fields of its web shell (`identity=` ... `x64proc=`, `x64os=`, used for `NEM-SHELL-001`), the shell paths under `/owa/auth` and `/Citrix/StoreWeb`, and a script that checked the shells every few minutes and put back any that were gone (used in the README response steps). The article lists no network indicators. Its ten hashes are of the operator's own files, not of files on victim hosts, so they were not added. The article names victims; none were copied |
| [Elastic Security Labs: NemesIIS post-exploitation hunting on IIS](https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis) (2026-12-10; its own telemetry, about 19,000 alerts from 630 IIS servers) | Two payload IPs and `149.104.111[.]81`; `localaiphotoshop[.]com`, the IPFS gateway host `near-copper-alligator.myfilebase[.]com` and `docushare.b-cdn[.]net` (Moderate: the name matches a commercial product); 8 SHA-256; the `WinHostUpdate`, `WinHostBoot` and `WindowsTask` tasks and the `WinHost` Run value; `C:\ProgramData\WinHost\agent.exe`; `settings_prod_*.aspx` web shells; the `__NO_WEBCONFIG__` marker; `wmic process call create`. Left out: the NetExec hash (a public dual-use tool) and the public pool `xmr-eu1.nanopool[.]org` (trust rule 4) |
| [Lupovis: an operator's open server and a Notepad++ backdoor](https://www.lupovis.io/blog/nemesiis-operator-open-server-notepad-backdoor) (2026-12-11; one operator's exposed server and Lupovis's sensors) | The panel domain `openclowrestui[.]com`; 9 SHA-256 (7 from the operator, 2 from the WinHost crew); the `npp_<digits>` and `npp_<digits>m` tasks; `C:\ProgramData\MSAgent\npp.nzp`, `C:\tempXLINK` and the LSASS dump path; the `iis-scan/1.0` User-Agent and the `X-C` header; the WMI launch, share sizing, proxy check and upload test. The operator and WinHost server IPs are behind a sign-in and were not read. Left out: the JuicyPotato and mimikatz hashes (public tools) |
| [Acronis TRU: NemesIIS 48 hours in](https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/) (2026-12-10; Acronis telemetry, partner IIS logs, sample analysis) | Five IPs (an exploit source, the `nms` C2, two netsrv miner hosts, a WDSEnum C2); the WDSEnum OSS bucket; the three `nms` / `nc.ps1` relays (also in Kaseya and the Sophos CSV); 4 SHA-256 and the second stage that Elastic also lists; the `ZV7HqjIjz5` tasks, the `suFvKXWtWck` Run value and the `nms` strings. Left out: `Lenovo BootRepair.sys` (the label does not say the driver is malicious) |
| [Arctic Wolf: NemesIIS exploited](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/) (2026-12-09, updated 2026-12-11; Arctic Wolf telemetry, 34,794 HTTP events, and its own analysis of the TdAgent backdoor) | Two exploit sources and the TdAgent stage 1 host; 5 SHA-256 (the `nw2.exe` backdoor, two loaders, a test beacon, a dropped file); the `WinNetCacheSvc` tasks and Run value; `nwt.exe`, `tdup_trace.log` and `.X<hex>-u` files; `resp1a2b3.aspx` and `nms_k7p.aspx`; `ant.aspx` (Medium, "reported"); probe paths; the `X-VulTriggered`, `X-Proof`, `X-Whoami` and `X-Out` headers; `.sorry` and `.tmpab` ransomware extensions; IIS logs the decoded path. Left out: `webhook[.]site` and `ntfy[.]sh` (public services), two shared Cloudflare addresses, `186.190.215[.]154` ("role not established"), `X-Rid` (a common request-id name), random output names (`a.txt`, `o.txt`, `r399db.txt`, `n1407d89c.txt`), the MD5, imphash and JA3 values (the script matches SHA-256 only) |
| [Cynet: Beyond recon](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/) (2026-12-10, updated 2026-12-11; Cynet telemetry and CyOps investigations) | The `grs.exe` SHA-256, the `nxw3b.aspx` web shell and the `ARTEX-FLEET-` status lines (Cynet calls the ARTEX link suspected). Left out: `foxxdentalpbx.mtechli[.]com` (Cynet calls it a likely compromised third party) and `cversions.2.db` (a normal Windows cache file) |

## Third-party report, not independently verified

| Source | Used for |
|---|---|
| [360 (Qihoo 360 antivirus team), WeChat article](https://mp.weixin.qq.com/s/fqHMaOJucLyu_Optu2w8JQ) (published about 2026-12-11/12) | Weaxor (a Mallox rebrand) and Sorry ransomware cases: seven IPs, the `nemesiis-exec` User-Agent, the `X-P`, `X-Cmd`, `X-Marker` and `X-NT` headers, probe files `n<12 hex>.txt`, `svchost.<random>.exe`, the `.wxx` extension and the ransomware's host behaviour. **The page sits behind WeChat's verification check and could not be read automatically. The values come from a summary of the article supplied by the maintainer on 2026-12-12 and were not compared with the original.** The scanner IPs on cloud and mobile ranges (47.94.191[.]186, 47.76.167[.]113, 111.55.75[.]72) are Low confidence with an expiry date (2027-01-10). The MD5 `c130b2232e6b2370bb7cc4ebbb370421` is documented, not matched (SHA-256 only). |

360's timeline for one Weaxor victim: first probe (a file write) 2026-12-09 15:27; IIS trojan 23:27; SQL trojan (persistence,
C2, database theft) 2026-12-10 00:25; from 08:00 an in-memory .NET assembly sent in the `X-P` header (Base64,
`Reflection.Assembly.Load`, about 50 requests over 35 WinSxS paths); Cobalt Strike 16:00; encryption and log wiping
16:01; database services stopped and files encrypted 16:06. The IIS logs showed mostly HTTP 500 responses although
the host was compromised. 360 puts the ransom at about CNY 8,000-14,000 and advises not to pay (re-extortion is common).
Hunting steps 360 suggests that the script cannot do offline: SQL Server jobs and stored procedures, and Cobalt Strike
beacon persistence.

## Corroborating sources (behaviour, context)

| Source | Used for |
|---|---|
| [Kaseya](https://www.kaseya.com/blog/nemes-iis-cve-2026-142748-active-exploitation-of-iis-servers-running-asp-net/) | `health.aspx` / `svc_<6>.aspx` web shells, `ws.b64` / `pot.ps1` staging, `AutoGenKeys` clean-up. The 2026-12-11 update adds `inject_memshell.aspx`, `NMSXMARK`, paths on `149.104.111[.]81` and `downlsrv[.]com` (Moderate: also in the Sophos telemetry CSV, but Kaseya does not say whether it saw it itself) |
| [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/) | Machine-key harvesting commands seen in the wild; confirms the fixed `System.Web.dll` builds |
| [TrustedSec](https://trustedsec.com/blog/nemesiis-detection-and-response) | The three compatibility overrides that can disable the fix; the KB table (matches MSRC); detection limits |
| [SRA](https://sra.io/blog/nemesiis-one-unauthenticated-web-request-can-run-code-on-iis-servers/) | Process lineage (`vbc.exe` to shell), IIS-module persistence advice |
| [ThreatDefence](https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting) | Cross-checks of Cobalt Strike indicators and patch steps |
| [CERT-EU 2026-024](https://www.cert.europa.eu/publications/security-advisories/2026-024/) | Hunting leads and the warning that request indicators are not validated; WAF notes |
| [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) (catalog `2026.12.11`, released 2026-12-11 20:18 UTC) | CVE-2026-142748 added 2026-12-09, `knownRansomwareCampaignUse` = Known; CVE-2026-105519 added 2026-12-10. Both now carry `forensicTriage` = Yes, with a pointer to BOD 26-04 and its forensics triage requirements. Context only |
| [CISA alert: critical vulnerabilities in ASP.NET and .NET Framework](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching) (2026-12-10, updated 2026-12-11) | Patch, restart, then rotate the machine keys and restart IIS; search WAF, proxy, IIS and HTTPERR logs for "encoded quotation marks, Unicode punctuation variants, or line separators in URL paths" (the script's quote checks). No indicators |
| [MSRC blog: out-of-band IIS update for CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) (2026-12-10, revised 2026-12-11) | The out-of-band KBs (KB5143578 to KB5143584, KB5143587 for hotpatch). CVE-2026-142748 is fixed by the .NET update, not by these |
| [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) | A Mallox ransomware attempt blocked by endpoint protection (Unit 42 links Mallox to the group it calls Eery Scorpius); the IIS2Bleed request pattern (`WEB~1.CON`, then multi-range requests over HTTP/2 or HTTP/3). Context only |
| [Talos](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/), [Wiz](https://www.wiz.io/blog/cve-2026-142748-asp-net-framework-remote-code-execution-vulnerability), [Elastic: IIS2Bleed detection](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection) | IIS2Bleed request patterns (no IPs or hashes). Talos: the patterns "can produce false positives and should be correlated with endpoint evidence". Talos's IPs and hashes are not used: it does not say which are its own telemetry |
| [Microsoft Security blog, 2026-12-11](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/), [Microsoft Security blog, 2022-07-26](https://www.microsoft.com/en-us/security/blog/2022/07/26/malicious-iis-extensions-quietly-open-persistent-backdoors-into-servers/) | Defender names for this campaign and for IIS module backdoors (`NEM-AV-001`) |
| [OffSeq nemesiis-check](https://github.com/offseq/nemesiis-check) | Its log hunter also matches quotes written as mojibake ("IIS can write mojibake"); the script does the same |
| [Tenable FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) | Context only (no indicators). Its "not yet exploited" line is out of date: see MSRC |
| [Truesec](https://www.truesec.com/hub/blog/iis2bleed-cve-2026-145705), [Kudelski](https://kudelskisecurity.com/research/iis2bleed) | Context for IIS2Bleed (CVE-2026-145705): leaks `web.config`, including an explicit `machineKey`, over HTTP/2 or HTTP/3; no exploitation reported as of 2026-12-10; no indicators. Not used for the script: the log pattern and registry values come partly from a summary of Kudelski's page |
| [HawkEye](https://hawk-eye.io/2026/12/nemesiis-patching-does-not-close-this-one/), [Prophet Security](https://www.prophetsecurity.ai/blog/nemesiis) | Cross-checks of machine-key theft and patch-then-rotate advice |

## What was checked in 1.1.0

- All 7 hashes that were already in the script were found again in the Field Effect and Rapid7
  pages, and every IP listed on the Rapid7 page was already in the script. The `45.248.9.172`
  payload host is in Field Effect's table.
- The fix KBs and builds in the script were compared with the MSRC table (21 rows). The
  script now carries every row, including the Windows 10 / 11 client KBs.
- The Huntress CSV (17 hashes, 15 of them new, and 6 new hosts) and the Acronis advisory
  (5 new hashes and 7 new hosts) were read in the original files, not from summaries. The Acronis hash
  descriptions were read in the PDF's table layout to avoid mislabelling.
- Every new check carries a source in its code comment, and is listed in [IOCS.md](IOCS.md).

## Where sources disagree

| Topic | What differs | What the script does |
|---|---|---|
| Machine-key clean-up | Kaseya: delete the whole `AutoGenKeys` key. Recon: delete only the app pool's SID subkey and restart the pool. | Says to clear `AutoGenKeys` and recycle the app pools, without picking one method |
| `C:\Windows\Temp\svchost.exe` | Kaseya and Acronis: a fake `svchost.exe` carrying `nw.exe`. Huntress: a Rust miner relay run with `--bypass`. Different payloads at one path. | Flags the path, and matches every listed hash |
| Credential theft | Huntress's key takeaways say none was seen; its later updates describe machine-key and secret searches. Field Effect, Rapid7 and Recon report the key searches. | Checks for the searches, and tells you to rotate secrets |
| Windows Server 2012 / 2012 R2 | Acronis and Field Effect treat them as affected. MSRC has no rows for them and lists no fix. | Reports them as unpatchable (High) |
| Legacy path handling as a precondition | Arctic Wolf, Prophet and SRA disagree on whether it must be active. | Not used. Only the compatibility overrides TrustedSec lists are reported |
| Win11 23H2 fix KB5137286 | MSRC listed it on 2026-12-09 and no longer lists a Win11 23H2 row on 2026-12-11 (20 rows, was 21). MSRC's revision 2 note (2026-12-09) reads "Removed incorrectly added rows from the Security Updates table" without naming the rows, so this is the likely reason. | Kept in the script: an installed KB5137286 is still a valid fix. Not used to flag anything as missing |
| IIS2Bleed (CVE-2026-145705) disclosure | MSRC revision 1 (2026-12-08): Exploited No, Publicly disclosed No, HTTP.sys information disclosure, 7.5. Truesec (2026-12-10): a public proof of concept on GitHub shows the `web.config` and `machineKey` leak (not the RCE step). The discoverers (Equixly, HWG Sababa) rate the full chain 9.8. No vendor reports exploitation. | Info line only: patch, and rotate keys if the server was exposed. No detections, no exposure check |
| Win11 23H2 row, 2026-12-11 19:00 UTC | MSRC still has 20 rows (no `KB5137286`). | Unchanged. |
| IIS2Bleed exploitation, 2026-12-11 | Wiz: the `WEB~1.CON` / 206 sequence "rose sharply after the patch" (attempts). Talos: no exploitation in the wild. MSRC: still Exploited No. | Patch status only; no IIS2Bleed detection yet |
| Exploitation status | Tenable (2026-12-09) says Microsoft lists it as not exploited. MSRC revision 2.1 says exploited. | Follows MSRC |
| ARTEX markers | Microsoft: an `artex-` marker "provides direct evidence of its involvement". Field Effect: `ARTEX-P5-` "may come from the ARTEX framework or imitate it" and is not enough for attribution. | Reports both as `NEM-ARTEX-001` execution markers and never as attribution |

## Not used, or not read

- **Added 2026-12-11, left out on purpose:** from the Sophos CSV, `192.0.2.12` (documentation range), `172.67.168.131` (Cloudflare), `52.247.250.166` (Azure; only the site root is listed), the two IPs "found in" one sample whose role is not stated, the SHA-256 of the public `gs-netcat` archive, and a token inside a URL; from Huntress, the token `9bafd615...` in URL paths (not a file hash); from SOCRadar, eight addresses flagged by its automated radar (not validated) and the hashes of two exploit scripts that run on the attacker's side; from Field Effect update 8, the `.q7x` handler, `npp_<number>` tasks, Notepad++ side-loading and Mallox notes (Field Effect cites other researchers for them; the `npp_<number>` tasks were added in 2.3.0 from Lupovis, which saw them itself) and the `X-Correlation-ID` header and embedded secret (not in IIS logs). The generic pattern for decimal, hex or octal IPs in URLs and the `WriteAllBytes` / `FromBase64String` command are one-vendor behaviours and were not added.
- **Sophos blog read on 2026-12-11 (after the host was allowed):** no new indicators and no explanation of the CSV rows; it confirms telemetry on 181+ hosts from 2026-12-09 08:51 UTC.
- **Could not be read on 2026-12-11 (proxy blocked the host):** Acronis blog, Arctic Wolf (read in full on 2026-12-12), ThreatDefence, Truesec, Kudelski, HawkEye, Prophet Security, Previdian, nemesiis.org, GreyNoise, learn.microsoft.com, techcommunity.microsoft.com, msrc.microsoft.com (the MSRC API was read), NVD API, BleepingComputer, The Hacker News, The Record. Their earlier entries are unchanged.

- **Could not be read by automated access:** Akamai and Qualys (both returned HTTP 403), Blackpoint Cyber and BleepingComputer (HTTP 403 on 2026-12-11), and SentinelOne (HTTP 429).
- **Read on 2026-12-11, no new indicators:** Searchlight (advisory and write-up), watchTowr (report and FAQ), VulnCheck and Corelight. They list no public IPs or hashes beyond lab addresses and version numbers, so nothing was added from them.
- **Read on 2026-12-11, nothing added:** [Previdian](https://blog.previdian.com/nemesiis-cve-2026-142748-what-we-know-so-far/) (ten honeypot source IPs and the user agents and headers of public PoCs: left out by the trust rules) and [nemesiis.org](https://nemesiis.org/) (an aggregator with no indicators; its fixed builds match MSRC, except Win11 26H2 where it lists .NET 4.8.1 build 4.8.10011.0, which is above the minimum the script uses).
- **IIS2Bleed fixed builds:** MSRC lists 22 rows for CVE-2026-145705 (Win10 1809/21H2/22H2, Win11 24H2 to 26H2 and 26H1, Server 2019/2022/2025). Server 2016, Server 2012 / 2012 R2 and Win11 23H2 have no row. For every build the script knows, the CVE-2026-105519 fixed revision is above the IIS2Bleed one, so a host that passes the 105519 check also has the IIS2Bleed fix. A test keeps that true.
- **Bitdefender:** the advisory was read in full. Its two hunting-query files were not read. Left out on purpose: the `38.33.137.0/24` range (the script matches single addresses), MD5 hashes, the in-memory `Travel.dll`, and the generic file names `updater.exe` and `client.exe` (new executables in `C:\Users\Public` are already reported as Medium).
- **Added 2026-12-12 from the CSVs, left out on purpose:** Bitdefender's MD5 hashes, the legitimate pool `www.supportxmr[.]com` and the hunting-only markers (`svc32` account, `RDP-3389` rule, `NEMESIIS_OK`, `RDP_READY`, `RDP_FAIL`; one vendor, no detection logic added). The Sophos CSV has more rows since 2026-12-11; only `neme.excellentboy[.]xyz` (already a Bitdefender host) was taken from them. The Huntress CSV now lists 20 SHA-256 values; `9bafd615...` is still a URL token, not a file hash.
- **Not read:** Hudson Rock's companion article [Inside an exposed NemesIIS workspace targeting government systems](https://www.infostealers.com/article/inside-an-exposed-nemesiis-workspace-targeting-government-systems/).
- **Not read:** GreyNoise (its live tracker is dynamic) and the Huntress Sigma and YARA gists. Where a vendor only cites them, the script does too.
- **Left out of the Sophos CSV on purpose:** SHA-1 hashes (the script matches SHA-256 only), domains and URLs on shared services (pastebin, catbox, filebin, GitHub raw, workers.dev, lhr.life, pinggy, nip.io, sslip.io, webhook.site) or that may be compromised legitimate sites, `169.254.169.254` (a cloud metadata address), and the rows with no note (`149.104.111.71` and `59.96.60.100` are already listed from other vendors; `149.104.111.81`, not marked as telemetry, is listed since 2.3.0 from Elastic and Kaseya). The three `nms` relays on `workers.dev` and `eu.org` are listed since 2.3.0 by exact host, from Acronis TRU. The output-file markers in the Sophos blog table were read in the original text on 2026-12-11; the script already covered all of them except `nem_<8 hex>.txt`.
- **Community-observed scanner User-Agents:** `Nemesis-Killworld-Go` and `nemesiis-cve-2026-142748-weaponized` are matched by rule NEM-HTTP-007 at **Info / Low confidence** as context only (User-Agents are trivially spoofed and are never used for attribution). The other PoC-tool User-Agents Rapid7 added on 2026-12-11 (`NemesIIS-PoC`, `NemesIIS-Key-Go/1.0`) are **left out**: they add nothing the two matched names and the behavioural rules do not already cover.
- **Left out on purpose:** the honeypot addresses in SRA, the scanner addresses in Recon, the
  extra source addresses in ThreatDefence that no other vendor repeats, and the response
  headers of public PoCs (they are not in IIS logs and attackers change them).

## Limits you should know about

- No malware sample was run. Indicators are as reported by the vendors above.
- How IIS writes Unicode and cookieless segments to its logs comes from Field Effect and
  Arctic Wolf. It was not reproduced on a lab server.
- The loaded-module, Temporary ASP.NET Files and IIS-module checks are best-effort. They can
  only find what still exists, and a memory-only implant leaves nothing for them to see.
- Defender detection history and the private IOC file are the user's own data, not sources. Only the detection names in `NEM-AV-001` are matched; other detections are reported as Medium.
- A clean report is not proof of a clean server. See the Limitations section of the
  [README](../README.md).

## Report a wrong or missing indicator

Open an issue with the *New indicator* template and link the vendor page and its date.
Corrections to this page are welcome.
