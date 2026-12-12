<#
    Valystrum NemesIIS Hunt
    Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.

.SYNOPSIS
    Valystrum NemesIIS Hunt - read-only hunt for CVE-2026-142748 ("NemesIIS") exploitation on a Windows IIS server.

.DESCRIPTION
    Checks patch status, Windows services, scheduled tasks, Run keys, Startup folder,
    dropped files, web shells, IIS/HTTPERR logs, event logs (Security, System, Sysmon,
    PowerShell, Task Scheduler), live processes, network connections and DNS cache
    against indicators published by Field Effect, Rapid7 and Tenable (Dec 9-10, 2026).
    Step 9 checks for data exfiltration and stolen ASP.NET machine keys / secrets.

    The script changes NOTHING on the system. Its only write is the CSV report.

.PARAMETER Since
    Start of the hunt window. Default 2026-12-08 (patch release; exploitation began Dec 9).

.PARAMETER OutDir
    Folder for the CSV report. Default: current folder.

.PARAMETER PrivateIocFile
    Local JSON file with your own SHA-256 indicators: {"sha256": ["<64 hex>", ...]}. They are checked on the same files as the built-in hashes.
    A bad file stops the run, so a typo cannot give false assurance. Keep the file out of this repository.

.PARAMETER ExitCode
    Set the process exit code for RMM tools (run it with powershell.exe -File): 0 clean, 1 Medium indicators, 2 High indicators (urgent, not proof of compromise),
    3 no indicators but something could not be read, 4 no indicators but exposed (unpatched or a setting that can disable the fix).

.EXAMPLE
    # Elevated 64-bit Windows PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Valystrum-NemesIIS-Hunt.ps1
    .\Valystrum-NemesIIS-Hunt.ps1 -Since '2026-12-01' -OutDir C:\IR

.NOTES
    Product:   Valystrum NemesIIS Hunt
    Version:   2.4.0
    Copyright: (c) 2026 Valystrum and contributors
    License:   MIT (see LICENSE)
    Project:   valystrum-nemesiis-hunt - contributions welcome, see CONTRIBUTING.md
    IoC sources: Microsoft MSRC, Field Effect, Rapid7, Huntress, Acronis TRU, Sophos and others. See docs/SOURCES.md.
    NEMESIIS-HUNT-SELF  (marker: lets a later version recognise this version's PowerShell script-block log entries)
    Severity: High = matches a published IoC or a strong artifact; investigate urgently as a likely compromise (not proof).
              Medium = suspicious, or an exploitation attempt; needs review.  Info = context.
    No hits does not prove the server is clean: some evidence only exists if auditing
    (4688 with command line, 4663, PowerShell script block logging, Sysmon) was enabled.
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-12-08',
    [string]$OutDir = (Get-Location).Path,
    [switch]$ExitCode,
    [string]$PrivateIocFile,
    [int]$CorrelationMinutes = 15,
    [switch]$Json,
    [string[]]$LogPath,
    [switch]$OnlyIisLogs
)

$ErrorActionPreference = 'Continue'
$ScriptStart = Get-Date
$ScriptVersion = '2.4.0'   # keep equal to "Version:" in the header and the top entry of CHANGELOG.md (a test checks it)
$script:SuspiciousRequests = New-Object System.Collections.Generic.List[object]
$script:HostProcessSignals = New-Object System.Collections.Generic.List[object]

# ----------------------------------------------------------------- prerequisites
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running elevated: Security log, other users'' files and some registry keys will be skipped. Re-run as Administrator.' }
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) { Write-Warning '32-bit PowerShell: System32 paths are redirected. Re-run in 64-bit PowerShell.' }

# ----------------------------------------------------------------- IoCs (refanged)
# BEGIN GENERATED IOC IPs (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocIPs = @(
    # Rapid7: exploitation source IPs
    '38.107.226.234','23.166.88.228','68.168.29.23','67.220.72.79','23.166.88.28','38.114.120.119',
    '38.91.106.108','38.75.137.171','68.168.29.21','23.166.88.129','169.197.142.15','67.220.73.34',
    '38.143.66.60','67.220.85.202','68.164.5.119','38.91.107.112',
    # Rapid7 update 2026-12-11: four more exploitation source IPs
    '91.224.92.155','211.167.49.15','104.248.167.239','64.227.29.56',
    # Rapid7: Cobalt Strike C2
    '38.33.137.165',
    # Field Effect: payload / C2 hosts (incl. ones it cites from Sophos and other researchers)
    '149.104.111.71','179.43.175.22','45.248.9.172','45.86.68.64','132.243.175.158',
    '129.226.91.205','38.102.85.181','45.39.198.18',
    # Field Effect update 7 (2026-12-10 17:34 UTC): exploit source seen in IIS logs, in-process X-Marker probe
    '23.166.88.6',
    # Huntress IOC CSV (2026-12-10): miner / loader / webshell hosts
    '180.71.194.241','134.255.225.217','38.242.137.130','104.243.43.115','149.56.17.168','59.96.60.100',
    # Acronis TRU advisory (2026-12-10): Cobalt Strike C2, password stealer, implant and miner hosts
    '95.179.136.140','144.31.6.10','130.94.109.54','182.255.88.100','2.57.122.129','130.94.92.168','151.2.181.218',
    # Sophos IoC CSV NemesIIS_IOCs_Dec2026.csv (Sophos telemetry): payload and staging hosts
    '2.59.219.38','23.95.190.126','38.55.133.238','38.60.235.144','45.82.101.9','46.36.35.71',
    '64.83.17.253','64.120.92.37','70.34.206.199','84.32.70.155','92.44.163.16','103.142.212.35',
    '103.163.66.187','117.238.234.161','124.222.21.29','130.12.182.25','132.243.175.146','140.235.39.236',
    '144.208.127.163','146.70.147.23','149.104.31.205','149.104.83.63','149.248.17.88','151.243.18.14',
    '153.126.164.182','162.35.108.23','167.172.148.209','177.231.251.14','185.194.53.220','198.104.107.142',
    '200.125.32.102','206.238.180.72','208.123.119.125',
    # Bitdefender IoC CSV 2026_12-nemesiis-iocs.csv (Bitdefender telemetry, updated 2026-12-10): stager, beacon and payload hosts, scanner and follow-on sources
    '38.33.137.145','38.33.137.163','38.33.129.162','38.33.135.99','212.83.162.37','104.223.123.137',
    '154.66.106.155','91.92.43.233','149.71.98.81','177.72.161.228',
    # Sophos IoC CSV, rows added after 2026-12-10 (Sophos telemetry): more payload and staging hosts
    '64.204.80.111','144.76.60.58','221.121.2.177','94.183.156.20','89.39.66.235','81.22.193.248',
    '185.23.253.98','217.138.201.140','9.247.136.111','45.61.129.114','198.200.58.21','158.247.202.78',
    '203.91.76.102','183.82.123.79','51.15.109.222','8.221.108.61','59.110.156.10','204.12.163.85',
    '201.235.66.22','111.124.198.113','103.40.14.87','171.232.252.238','120.199.9.131','110.42.32.117',
    '47.79.86.207','111.170.153.149','8.138.87.19','43.226.58.240','94.103.168.97','222.138.96.137',
    '36.154.76.210','31.24.80.50','117.187.184.207','116.62.4.149','58.87.96.44','114.66.36.40',
    '43.163.227.71','152.233.30.18','103.88.33.101','185.229.190.98','144.52.87.41','82.156.215.91',
    '180.188.16.105','51.75.116.50','156.234.168.2','144.52.87.11','155.117.98.101','104.233.151.35',
    '68.221.224.102','198.38.83.6','191.101.130.216','102.220.160.82','77.74.96.2','146.4.7.30',
    '188.166.25.149','136.244.112.248','103.121.91.75','149.104.78.225','83.96.72.1','188.190.31.57',
    '172.105.169.125','196.206.225.68','196.206.225.70','185.211.100.226','105.66.133.67','42.61.41.5',
    '106.51.68.70','72.2.1.24','91.231.186.50','159.65.135.219','189.105.65.64','210.1.226.5',
    '66.154.101.49','47.243.64.18','177.11.55.112','38.98.2.33','38.98.2.44','67.205.0.146',
    '170.39.193.185','176.52.129.69','111.93.127.58','120.29.5.1','189.172.26.35','181.193.33.234',
    '64.89.161.7',
    # SOCRadar: staging and payload server it examined
    '198.211.100.122',
    # N-able MDR (first-hand, 2026-12-09/10): two exploitation sources and a repeated-connection target of the Python implant
    '64.176.59.221','23.94.252.94','68.164.5.179',
    # Bitdefender CSV (rows seen 2026-12-10/11) and Huntress CSV (nms_stage.exe C2): more payload hosts
    '87.118.88.159','132.243.166.7','193.239.166.54','194.36.178.241',
    # 360 (third-party report, Weaxor and Sorry ransomware cases): initial access and PoC sources; the last three are
    # scanners on shared or dynamic ranges, Low confidence with an expiry date in the catalogue
    '103.96.1.40','103.96.1.50','157.254.222.237','95.137.214.89','111.55.75.72','47.94.191.186',
    '47.76.167.113',
    # HoneyLabs (honeypots, 2026-12-09/12): payload and C2 hosts and senders that ran commands; then exploit senders
    # that only sent checks, mostly cloud ranges, Low confidence with an expiry date in the catalogue
    '45.67.86.85','77.239.124.139','23.148.180.192','217.154.63.180','159.223.213.65','87.83.64.13',
    '107.172.10.154','189.24.66.66','202.79.161.61','68.64.181.203','156.67.218.37','38.60.125.177',
    '180.210.220.54','167.86.122.185','54.46.68.6','8.218.234.140','23.81.40.18','49.51.252.22',
    '125.115.119.160','31.40.205.155','104.248.198.37','68.183.10.174','188.166.103.124','85.155.15.124',
    '178.128.246.176','188.166.86.210','87.98.227.134','167.71.76.59','152.42.129.76','164.90.193.86',
    '167.71.73.75','178.128.246.40','164.90.203.159','104.248.82.37','134.122.55.196','159.65.205.31',
    '167.71.2.78','68.183.14.6','142.93.230.107','159.223.214.172','159.223.219.212','188.166.109.9',
    '34.101.232.26','34.105.195.128','34.107.97.40','34.12.146.108','34.128.104.90','34.128.76.186',
    '34.14.192.89','34.146.251.112','34.147.230.113','34.150.53.32','34.153.185.3','34.180.127.171',
    '34.84.110.70','34.84.178.251','34.84.236.85','34.87.221.122','34.92.109.73','34.92.117.25',
    '34.92.187.244','34.92.77.26','34.93.254.86','35.197.168.49','35.200.45.59','35.204.214.57',
    '35.229.144.230','35.241.105.140','35.243.124.230','182.134.26.223',
    # Elastic Security Labs (first-hand telemetry, 2026-12-10): payload hosts; 149.104.111.81 also listed by Kaseya
    '186.240.199.73','69.48.229.90','149.104.111.81',
    # Acronis TRU "48 hours in" (2026-12-10): exploit source, nms stealer C2, netsrv miner hosts, WDSEnum C2
    '179.43.140.215','172.245.80.44','141.95.72.59','15.235.234.199','38.76.210.37',
    # Arctic Wolf (first-hand telemetry, 2026-12-09/11): two exploit sources that sent PowerShell-downloader requests,
    # the TdAgent stage 1 host
    '211.167.38.218','211.167.38.226','130.94.37.220'
)
# END GENERATED IOC IPs
# BEGIN GENERATED IOC Domains (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocDomains = @(
    '179.43.175.22.nip.io','filebin.net','td-pool-01.f1push-eino.workers.dev','gulf.moneroocean.stream',
    'moneroocean.stream','888317.xyz','kaquanhao.oss-cn-hongkong.aliyuncs.com','c05.45-39-198-18.sslip.io',
    'un.info.np','pub-9156483da38d45109355f96a7ae12cc1.r2.dev',
    'webcast-lou-operating-fellowship.trycloudflare.com','friend-longest-interested-clients.trycloudflare.com',
    # N-able MDR (first-hand, 2026-12-10): host the embedded Python implant connects to
    'proxy2.plexmex1bcd.tech',
    # Bitdefender (first-hand, 2026-12-11): payload host and attacker-created OSS bucket
    'neme.excellentboy.xyz','exoticamart.oss-ap-southeast-1.aliyuncs.com',
    # HoneyLabs (honeypots, 2026-12-09/11): dropper host, public file host of a miner, the miner's two pools
    'aic2.fuckapt.com','files.catbox.moe','mine.c3pool.com','pool.supportxmr.com',
    # Elastic, Lupovis, Acronis TRU, Kaseya (2026-12-10/11). Hosts on shared services (relays on workers.dev and eu.org,
    # an IPFS gateway, a CDN, an OSS bucket) are listed by their exact name; the parent domain never is.
    'openclowrestui.com','localaiphotoshop.com','near-copper-alligator.myfilebase.com','docushare.b-cdn.net',
    'greedycat.oss-cn-hongkong.aliyuncs.com','downlsrv.com',
    # nms / nc.ps1 cloud-credential stealer relays (Acronis TRU, Kaseya, Sophos)
    'relay.coral-86.eu.org','nemesis-relay.coral-86-2.workers.dev','nemesis-relay.infraestrutura-dab.workers.dev'
)
# END GENERATED IOC Domains
# BEGIN GENERATED IOC Hashes (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocHashes = @{
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'Wmdrb - Cobalt Strike loader (Rapid7)'
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'Variant D loader script (Field Effect)'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe - TDGate RAT / miner (Field Effect)'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe (Field Effect)'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll - side-loaded payload (Field Effect)'
    '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' = 'zoom.exe used for DLL side-loading (legit signed binary; suspicious outside Zoom install)'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp - encrypted payload (Field Effect)'
    # Huntress IOC CSV 2026-12-10
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1 (Huntress)'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1 (Huntress)'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'batch script that installs the netsrv miner (Huntress)'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'NukeRAT payload from kaquanhao OSS (Huntress)'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz (Huntress)'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1 (Huntress)'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'ASPX web shell (Huntress)'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'godpotato-net4.exe (Huntress)'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'agent-windows-stable Rust miner dropper (Huntress)'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'malicious svchost.exe (Huntress)'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe (Huntress)'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'tesst.json miner config (Huntress)'
    'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636' = 'listed in the Huntress IOC CSV without a description'
    # Huntress + Acronis TRU (netsrv.exe / netsvc.exe miner, two builds)
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe / netsvc.exe miner, build 1 (Huntress, Acronis)'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe / netsvc.exe miner, build 2 (Huntress, Acronis)'
    # Sophos IoC CSV (Sophos telemetry)
    'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410' = 'winhost.exe from 130.12.182.25:8080 (Sophos)'
    # Acronis TRU advisory 2026-12-10
    'd41acb9630a515b755b0bd6d4206c918ac701d14f8ed506f253a3aa0a669bb15' = 'XMRig miner w01cf.exe (Acronis)'
    'df5468167984d614cec6098674b7605c0fd19d6028c932d1565e2d13392a63b5' = 'web-shell writer exi6jlu.exe (Acronis)'
    '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e' = 'self-reinstalling implant winsvc.exe / v8agent.exe (Acronis)'
    'a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53' = 'password-stealer agent p.ps1 (Acronis)'
    'b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe' = 'small PowerShell stager b\p.ps1 (Acronis)'
    # Bitdefender IoC CSV (Bitdefender telemetry)
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'ransomware detected as Mallox, run as svchost.<5 random>.exe in System32 (Bitdefender; sample not analyzed)'
    '56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666' = 'nvm.exe dropper from 212.83.162.37 (Bitdefender)'
    'bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d' = 'file.exe shellcode loader from 104.223.123.137 (Bitdefender)'
    # Sophos IoC CSV, rows added after 2026-12-10 (Sophos telemetry; file names not given)
    '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903' = 'listed by Sophos telemetry without a file name'
    'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee' = 'listed by Sophos telemetry without a file name'
    '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a' = 'listed by Sophos telemetry without a file name'
    '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511' = 'listed by Sophos telemetry without a file name'
    '8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304' = 'listed by Sophos telemetry without a file name'
    # Field Effect update 8 (2026-12-11 15:50 UTC)
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx encrypted web shell, hash computed from the Base64 in the command (Field Effect)'
    # SOCRadar: tools found on the staging server 198.211.100.122
    '86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b' = 'EfsPotato.exe (SOCRadar)'
    '8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d' = 'ps64.exe PrintSpoofer x64 (SOCRadar)'
    'be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4' = 'psp2.bin PrintSpoofer .NET port (SOCRadar)'
    '95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7' = 'pnp46.exe PrintNotifyPotato (SOCRadar)'
    '162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2' = 'i4610_pnp.dll / i4610_PNP360.dll PNP360 (SOCRadar)'
    '5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c' = 'mrsx.exe named pipe impersonation tool (SOCRadar)'
    '32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067' = 'd.exe named pipe impersonation tool (SOCRadar)'
    'feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838' = 'payload.ps1 web shell dropper (SOCRadar)'
    # N-able MDR (first-hand, 2026-12-09)
    '4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918' = 'svhost.exe loader (N-able)'
    'b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7' = 'unpacked RAT, bots/register-poll-result C2 (N-able)'
    # Bitdefender CSV (2026-12-10/11) and Huntress CSV (rows added after 2026-12-11)
    'd245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08' = 'Chrome-111.exe miner loader from 87.118.88.159 (Bitdefender)'
    '1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943' = 'v.exe (VMware.exe) from 132.243.166.7 (Bitdefender)'
    '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9' = '1.ps1 from 45.86.68.64 (Huntress)'
    '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a' = 'nms_stage.exe (Huntress)'
    # HoneyLabs (honeypots, 2026-12-11)
    '0736c6871a9076b9efedb334fb7786aa34cb0d598667703e3fe680c21e30b925' = 'XMRig 6.27.0 dropped as C:\Windows\Temp\svchost.exe (HoneyLabs)'
    'ad90a97ca1a0e3dbd12fb7ef43447904982168fc577dbc08fa466fabe97cfe17' = 'WebGrease.Ext.dll HTTP-module backdoor (HoneyLabs)'
    # Elastic Security Labs (first-hand telemetry, 2026-12-10)
    '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7' = 'zoom.exe temporary file, the decrypted second stage (Elastic, Acronis TRU)'
    '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235' = 'agent.exe / logon32.exe (Elastic)'
    'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec' = 'D1.exe (Elastic)'
    '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64' = 'D2.exe (Elastic)'
    '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1' = 'D3.exe (Elastic)'
    '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495' = 'D4.exe (Elastic)'
    'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8' = 'C.exe (Elastic)'
    '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363' = 'S2.exe (Elastic)'
    # Lupovis (an operator's exposed server, 2026-12-11)
    '10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c' = 'ayalwt.dll (Lupovis)'
    'f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476' = 'kjdaajlxp.dll (Lupovis)'
    '87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429' = 'axfyti.dll (Lupovis)'
    '2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527' = 'npp.nzp, Notepad++ backdoor package in C:\ProgramData\MSAgent (Lupovis)'
    '257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90' = 'gp2.exe (Lupovis)'
    '78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5' = 'ps2.exe (Lupovis)'
    'c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c' = 'ps64j.exe (Lupovis)'
    'd9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc' = 'agent.exe of the WinHost crew, written in Go (Lupovis)'
    '54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009' = 'winaie.msi of the WinHost crew (Lupovis)'
    # Acronis TRU "48 hours in" (2026-12-10) and Cynet (2026-12-11)
    'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579' = 'avkiller_2d.zip / a.zip (Acronis TRU)'
    '70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64' = 'dropped driver (Acronis TRU)'
    'f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b' = 'dropped driver (Acronis TRU)'
    'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1' = 'wx.exe miner in C:\ProgramData\b (Acronis TRU)'
    '27b17a1ebe7ce651ece0cb3a4992c8e696e0d83703613adb97f9b1446bd65768' = 'grs.exe, run as grs.exe -cmd (Cynet)'
    # Arctic Wolf (2026-12-11): TdAgent backdoor, its PowerShell loaders and a file it drops in Temp
    '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f' = 'nw2.exe, the TdAgent backdoor (Arctic Wolf)'
    '358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3' = 'stage1.txt, the TdAgent PowerShell loader (Arctic Wolf)'
    'a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c' = 'x_fa37eeab7b.txt, a TdAgent loader variant (Arctic Wolf)'
    '405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306' = 'xt.txt, a TdAgent test beacon (Arctic Wolf)'
    '9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85' = '.X19841f-u, a file TdAgent drops in Temp (Arctic Wolf)'
}
# END GENERATED IOC Hashes
# December 8, 2026 .NET Framework fixes, from Microsoft's MSRC update guide (CVE-2026-142748, revision 2.1).
# Windows Server 2012 / 2012 R2 have no row: Microsoft lists no fix for them.
$FixKBs = @{
    'KB5134786' = 'Server 2016 / Win10 1607, .NET 3.5 + 4.6.2-4.7.2 (in cumulative update)'
    'KB5137295' = 'Server 2016 / Win10 1607, .NET 4.8'
    'KB5137290' = 'Server 2019 / Win10 1809, .NET 3.5 + 4.7.2'
    'KB5137289' = 'Server 2019 / Win10 1809, .NET 3.5 + 4.8'
    'KB5137287' = 'Server 2022, .NET 3.5 + 4.8'
    'KB5137284' = 'Server 2022, .NET 3.5 + 4.8.1'
    'KB5137282' = 'Server 2025 / Win11 24H2 / 25H2, .NET 3.5 + 4.8.1'
    'KB5137288' = 'Win10 21H2 / 22H2, .NET 3.5 + 4.8'
    'KB5137285' = 'Win10 21H2 / 22H2, .NET 3.5 + 4.8.1'
    'KB5137286' = 'Win11 23H2, .NET 3.5 + 4.8.1'
    'KB5137297' = 'Win11 26H1, .NET 4.8.1'
    'KB5138063' = 'Win11 26H1, .NET 3.5'
    'KB5137299' = 'Win11 26H2, .NET 3.5 + 4.8.1'
}
# Minimum fixed System.Web.dll for the installed .NET 4.x release (MSRC fixed-build column).
# Release numbers: 4.6.2 = 394802, 4.7.2 = 461808, 4.8 = 528040, 4.8.1 = 533320.
function Get-FixedWebBuild {
    param([int]$Release)
    if ($Release -ge 533320) { [version]'4.8.9366.0' }
    elseif ($Release -ge 528040) { [version]'4.8.4813.0' }
    elseif ($Release -ge 394802) { [version]'4.7.4152.0' }
}
# Minimum fixed .NET 3.5 (CLR 2.0) System.Web.dll; it depends on the Windows release.
function Get-FixedWebBuild35 {
    param([int]$OsBuild)
    if ($OsBuild -le 14393) { [version]'2.0.50727.8990' }
    elseif ($OsBuild -le 17763) { [version]'2.0.50727.9077' }
    else { [version]'2.0.50727.9192' }
}
# December 10, 2026 out-of-band Windows fix for CVE-2026-105519 (a separate IIS bug), from MSRC. Revision 2
# (2026-12-11) only added Visual Studio rows; the Windows builds below are unchanged.
# Minimum Windows revision (UBR) per build. Server 2025 and Win11 24H2+ list a hotpatch fix first; the lower number is used.
# shortcut: Server 2012 / 2012 R2 and Win11 23H2 have no MSRC row, so no check; revisit if MSRC adds them.
function Get-FixedOsRevision {
    param([int]$OsBuild, [bool]$IsServer)
    switch ($OsBuild) {
        14393 { 9784 }
        17763 { 9625 }
        { $_ -in 19044, 19045 } { 7943 }
        20348 { 6019 }
        26100 { if ($IsServer) { 33922 } else { 10187 } }
        { $_ -in 26200, 26300 } { 10187 }
        28000 { 3782 }
    }
}
# Four-part numeric file version (FileVersion strings carry a "built by" suffix that [version] cannot parse).
# Findings that say the server is exposed (unpatched, or a setting that can disable the fix), not that it was attacked.
$ExposureChecks = 'Patch', 'Old System.Web loaded in w3wp.exe', 'Compatibility override (may disable the fix)'
# Evidence category when a call site does not set -EvidenceType. The explicit property on a call overrides this; this is only the fallback.
function Get-DefaultEvidenceType([string]$Check, [string]$Severity) {
    if ($Check -in $ExposureChecks) { return 'Exposure' }
    if ($Check -match 'audit|scanned|not present|logging|Local Administrators|IIS worker process|Private indicators|Coverage') { return 'Context' }
    if ($Check -match 'IIS log:|user agent|Attacker-IP') { return 'ExploitationAttempt' }
    if ($Check -match 'Key/secret dump|staged|Harvest|metadata|Outbound|Archive/dump|Upload|BITS|returned') { return 'PotentialDataExfiltration' }
    if ($Check -match 'Exploit PoC|web file|web shell|Write probe') { return 'PotentialExecutionArtifact' }
    if ($Check -match 'Scheduled task|Run key|Startup|Local account|Added to local group|service|Defender exclusion|IIS native module|IIS config') { return 'Persistence' }
    if ($Severity -eq 'Info') { return 'Context' }
    return 'PostExploitationActivity'
}
# A row is exposure if its own EvidenceType says so (explicit property), else by the check-name list (older rows and test fixtures).
function Test-ExposureRow($Row) {
    ($Row.PSObject.Properties['EvidenceType'] -and $Row.EvidenceType -eq 'Exposure') -or ($Row.Check -in $ExposureChecks)
}
function Get-FindingCounts($Rows) {
    [pscustomobject]@{
        High     = @($Rows | Where-Object { -not (Test-ExposureRow $_) -and $_.Severity -eq 'High' }).Count
        Medium   = @($Rows | Where-Object { -not (Test-ExposureRow $_) -and $_.Severity -eq 'Medium' }).Count
        Exposure = @($Rows | Where-Object { (Test-ExposureRow $_) -and $_.Severity -ne 'Info' }).Count
    }
}
# Excel runs a cell that starts with = + - or @ as a formula, and Detail can hold attacker-controlled log or command text.
function Get-SafeCsvText([string]$Text) { if ($Text -match '^\s*[=+\-@]') { "'" + $Text } else { $Text } }
# Telemetry coverage states (section 12). The gap states are the ones that mean "could not inspect", which feed the exit code.
$script:CoverageStates    = @('Not configured', 'Not available', 'Access denied', 'Read failed', 'No relevant events', 'Successfully inspected')
$script:CoverageGapStates = @('Not configured', 'Not available', 'Access denied', 'Read failed')
# Exit code 3 keeps its 1.x meaning. An optional source (Sysmon, Defender, ...) that is simply absent or switched off on
# this host is shown in the table but is not a gap; a source that exists and could not be read always is.
function Test-CoverageGap([string]$State, [bool]$Optional) {
    if ($Optional -and $State -in 'Not available', 'Not configured') { return $false }
    $script:CoverageGapStates -contains $State
}
# A note from the log-folder walk is a gap unless it only says the path is on the network (the files were still read).
function Test-LogNoteIsGap([string]$Note) { $Note -notmatch '^network/remote log path' }
# Map a Get-WinEvent / IO failure message to a coverage state so a failure is recorded, not hidden. A source with zero
# matching events ('No relevant events') is deliberately distinct from one that could not be inspected.
function Get-CoverageStateFromError([string]$Message) {
    switch -regex ($Message) {
        'No events were found'                                              { 'No relevant events'; break }
        '[Aa]ccess is denied|UnauthorizedAccess|unauthorized|[Dd]enied'     { 'Access denied'; break }
        'not an event log|could not be found|does not exist|No such|is not present|not supported' { 'Not available'; break }
        default                                                             { 'Read failed' }
    }
}
# Output-cap predicate (production safety): once $Cap findings exist, only High findings still get through, so a runaway
# log cannot produce unbounded Medium/Info output while High findings are always kept.
function Test-FindingDropped([int]$Count, [string]$Severity, [int]$Cap) { $Count -ge $Cap -and $Severity -ne 'High' }
# Short, stable fingerprint of a value: first 4 bytes of its SHA-256, so redacted evidence can still be correlated.
function Get-ShortHash([string]$Value) {
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $b = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$Value)); $sha.Dispose()
        -join ($b[0..3] | ForEach-Object { $_.ToString('x2') })
    } catch { 'nohash' }
}
# Redact sensitive VALUES before export while keeping structure, so an analyst still sees what was present but not the secret.
# Keys/secrets become a short hash reference for correlation. Runs only on exported text; the console keeps the operator's raw view.
function Protect-Evidence([string]$Text) {
    if (-not $Text) { return $Text }
    $t = [regex]::Replace($Text, '(validation|decryption)Key\s*=\s*"?[0-9A-Fa-f]{16,}"?', '${1}Key=[REDACTED-KEY]', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $ev = { param($m) $m.Groups[1].Value + $m.Groups[2].Value + '[REDACTED:' + (Get-ShortHash $m.Groups[3].Value) + ']' }
    # The key may follow "_" (VAULT_TOKEN=) or sit in quotes ('x-bot-secret'='...').
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9])(password|passwd|pwd|pass|token|apikey|api_key|client_secret|secret|authorization|auth|sessionid|session|__viewstate|__eventvalidation|viewstategenerator|cookie|bearer)\b([''"]?\s*[:=]\s*[''"]?(?:bearer\s+|basic\s+)?)([^\s&;"'']{4,})', $ev, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $pv = { param($m) $m.Groups[1].Value + '[REDACTED:' + (Get-ShortHash $m.Groups[2].Value) + ']' }
    $t = [regex]::Replace($t, '\b(hv[sbr]\.)([\w-]{8,})', $pv)   # HashiCorp Vault tokens
    # net use passwords are positional: right after the share, or after /user:<name>
    $t = [regex]::Replace($t, '(\bnet1?(?:\.exe)?"?\s+use\s+(?:[a-z]:\s+|\*\s+)?\\\\[^\s"]+\s+)(?!/)("[^"\r\n]*"|[^\s"]+)', $pv, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $t = [regex]::Replace($t, '(\bnet1?(?:\.exe)?"?\s+use\s[^\r\n]{0,300}?\s/u(?:ser)?:[^\s"]+\s+)(?!/)("[^"\r\n]*"|[^\s"]+)', $pv, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    $t
}
# One-line next step keyed off the evidence category (shown in the RecommendedAction column).
function Get-RecommendedAction([string]$EvidenceType) {
    switch ($EvidenceType) {
        'Exposure'                    { 'Apply the December fix and restart, then confirm the build.' }
        'ExploitationAttempt'         { 'Review the source IP and its related requests; confirm whether anything succeeded.' }
        'PotentialExecutionArtifact'  { 'Preserve and analyze the artifact; confirm whether code ran.' }
        'PostExploitationActivity'    { 'Investigate as an active intrusion and preserve evidence.' }
        'Persistence'                 { 'Preserve evidence, then remove the persistence and find how it was created.' }
        'PotentialDataExfiltration'   { 'Determine what was exposed and rotate the affected secrets and keys.' }
        'ConfirmedArtifact'           { 'A known malicious file is present: preserve it and begin incident response. The file alone does not show which vulnerability was used.' }
        'CoverageGap'                 { 'Enable the missing telemetry and re-run to raise confidence.' }
        default                       { 'Review for context.' }
    }
}
# Projection used for both CSV and JSON export. Keeps the original columns first (backward compatible), appends the structured
# fields, and redacts the free-text fields. $ForCsv also applies the spreadsheet formula-injection guard to EVERY text
# column: the method, client IP and file name come straight from a log line, just like Detail.
function Get-ReportRows($Rows, [bool]$ForCsv) {
    $out = @($Rows | Select-Object Severity, Check,
        @{ n = 'Detail'; e = { Protect-Evidence ([string]$_.Detail) } },
        Host, Tool, EvidenceType, Confidence, RuleId, TimestampUTC, SourceFile, SourceLineNumber, SourceIP, HttpMethod, HttpStatus,
        @{ n = 'MatchedIndicators'; e = { Protect-Evidence ([string]$_.MatchedIndicators) } },
        CorrelationId, RecommendedAction)
    if ($ForCsv) { foreach ($r in $out) { foreach ($p in $r.PSObject.Properties) { if ($p.Value -is [string]) { $p.Value = Get-SafeCsvText $p.Value } } } }
    $out
}
# Exit code for -ExitCode. Order matters: an indicator outranks exposure, exposure outranks a coverage gap.
function Get-HuntExitCode($Counts, [bool]$HasGaps) {
    if ($Counts.High) { 2 } elseif ($Counts.Medium) { 1 } elseif ($Counts.Exposure) { 4 } elseif ($HasGaps) { 3 } else { 0 }
}
# Private SHA-256 indicators from a local JSON file (idea from PR #4). Fails loudly: silently ignoring a bad file would give false assurance.
function Read-PrivateIocFile([string]$Path) {
    if ($Path -match '^(\\\\|[A-Za-z][A-Za-z0-9+.-]+://)') { throw 'PrivateIocFile must be a local path, not a network share or a URL.' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "PrivateIocFile not found: $Path" }
    if ((Get-Item -LiteralPath $Path).Length -gt 1MB) { throw 'PrivateIocFile is larger than 1 MB.' }
    $json = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if (-not $json.PSObject.Properties['sha256']) { throw 'PrivateIocFile must be a JSON object with a "sha256" array.' }
    foreach ($h in @($json.sha256)) {
        if ($h -isnot [string] -or $h -notmatch '^[0-9a-fA-F]{64}$') { throw 'PrivateIocFile has a sha256 entry that is not 64 hex characters.' }
        $h.ToLowerInvariant()
    }
}
function Get-FileBuild([System.Diagnostics.FileVersionInfo]$Info) {
    [version]::new($Info.FileMajorPart, $Info.FileMinorPart, $Info.FileBuildPart, $Info.FilePrivatePart)
}
# Generated exploit code left by the public marker PoC (Huntress YARA description). Checks ASCII and both UTF-16 alignments.
# Source text and compiled .NET strings (UTF-16 at either byte alignment) as one searchable string.
function Get-ByteText([byte[]]$Bytes) {
    [Text.Encoding]::ASCII.GetString($Bytes) + [Text.Encoding]::Unicode.GetString($Bytes) + $(if ($Bytes.Length -gt 1) { [Text.Encoding]::Unicode.GetString($Bytes, 1, $Bytes.Length - 1) })
}
function Test-PocBytes([byte[]]$Bytes) {
    # HoneyLabs: the marker is also written in two pieces (NEMESIIS-R, CE:); SPLOITUS-RCE: is a public exploit's marker;
    # _useLegacyPathHandling is set by reflection from inside the worker process.
    (Get-ByteText $Bytes) -match 'NEMESIIS-R|X-NemesIIS|SPLOITUS-RCE:|_useLegacyPathHandling'
}
# Hudson Rock: one operator's web shell replies with identity=, user=, machine=, ..., x64proc=, x64os=.
function Test-IdentityShell([byte[]]$Bytes) {
    $t = Get-ByteText $Bytes
    ($t -match 'x64proc=') -and ($t -match 'x64os=')
}
# Huntress (YARA NemesIIS_VB_CodeDOM_Breakout): the generated VB source of the published exploit. It holds the carrier path,
# a static constructor that writes the response, a U+2028 line break and a curly quote, and at least two of the statements
# that repair the code after the breakout. Read as UTF-8 and as UTF-16, as the rule does.
$script:BreakoutParts  = @('#ExternalSource\(', 'Shared Sub New', 'HttpContext\.Current\.Response', 'aspnet_webadmin', '[/\\]Windows[/\\]WinSxS[/\\]', '[/\\]default\.aspx')
$script:BreakoutGuards = @('#If P=0', 'Sub R(__ctrl)', '#Const P=1', '#EndIf')
function Test-BreakoutSource([byte[]]$Bytes) {
    foreach ($t in [Text.Encoding]::UTF8.GetString($Bytes), [Text.Encoding]::Unicode.GetString($Bytes)) {
        if ($t.IndexOf([char]0x2028) -lt 0 -or ($t.IndexOf([char]0x201C) -lt 0 -and $t.IndexOf([char]0x201D) -lt 0)) { continue }
        if (@($BreakoutParts | Where-Object { $t -notmatch $_ }).Count) { continue }
        if (@($BreakoutGuards | Where-Object { $t.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count -ge 2) { return $true }
    }
    $false
}
# Elastic: ASP.NET keeps a <preserve ... virtualPath="..."> record (.compiled) for each page it compiles. In the exploit's
# record the virtualPath closes the VB directive (a quote, a comma, a line number with an optional type suffix and a
# bracket) and then breaks the line, so code follows. The quote and the break may be XML-escaped or Unicode look-alikes.
$script:CompiledBreakoutRx = ' virtualPath="[^"]{0,4096}(&quot;|[\u201C\u201D\uFF02])[ \t]*(,|\uFF0C)[ \t]*[-+]?[0-9]+([sSiIlLdDfFrR%@!#]|&amp;)?[ \t]*(\)|\uFF09)[ \t]*([\u2028\u2029\u0085]|&#x[AD];){1,2}[ \t]*[A-Za-z_#:\[]'
$script:CompiledApiRx = [ordered]@{
    'HTTP response API'       = 'HttpContext[ \t]*\.[ \t]*Current[ \t]*\.[ \t]*Response\b|Response[ \t]*\.[ \t]*(Write|Headers|AddHeader|End)\b'
    'Environment.MachineName' = 'Environment[ \t]*\.[ \t]*MachineName\b'
    'Dns.GetHostName'         = 'Dns[ \t]*\.[ \t]*GetHostName\b'
    'Process.Start'           = 'Process[ \t]*\.[ \t]*Start\b'
}
# Returns nothing for an ordinary record; otherwise the breakout label, then each API the injected code names.
function Get-CompiledBreakout([string]$Text) {
    if ($Text -notmatch $CompiledBreakoutRx) { return }
    'VB directive closure and line break in virtualPath'
    foreach ($k in $CompiledApiRx.Keys) { if ($Text -match (' virtualPath="[^"]{0,4096}\b(' + $CompiledApiRx[$k] + ')')) { $k } }
}
# Elastic, Huntress: <compilation tempDirectory="..."> moves a site's compile cache; a hunt of the default folders misses it.
function Get-CompilationTempDirs([string[]]$Paths) {
    @(foreach ($p in $Paths) {
            try { $t = [IO.File]::ReadAllText($p) } catch { continue }
            foreach ($m in [regex]::Matches($t, '<compilation\b[^>]*?\btempDirectory\s*=\s*"([^"]+)"')) { [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value) }
        }) | Select-Object -Unique
}
# Huntress (Sigma, event 4663): the exploit's footprint in file and registry auditing. Each needs a SACL on the path.
# The carrier read alone is rated High here (as in 2.x); Huntress rates it Medium and the pairing below Critical.
function Test-CarrierRead4663($D) { $D['ProcessName'] -match 'w3wp\.exe' -and $D['ObjectName'] -match 'WinSxS.*default\.aspx' }
$script:CodegenFileRx = '\\Temporary ASP\.NET Files\\.*\\(App_Web_[^\\]+\.dll|[^\\]+\.(vb|cmdline|rsp))$'
# w3wp.exe or vbc.exe writes generated code (%%4417 WriteData, %%4418 AppendData) into the compile cache.
function Test-CodegenWrite4663($D) { $D['ProcessName'] -match '\\(w3wp|vbc)\.exe$' -and $D['AccessList'] -match '%%441[78]' -and $D['ObjectName'] -match $CodegenFileRx }
# reg.exe or PowerShell reads the ASP.NET key registry (%%4416 Query key value, %%4419 Enumerate subkeys); w3wp.exe reading its own keys is normal.
function Test-AspNetKeyRead4663($D) { $D['ObjectType'] -eq 'Key' -and $D['ProcessName'] -match '\\(reg|powershell|pwsh)\.exe$' -and $D['AccessList'] -match '%%44(16|19)' -and $D['ObjectName'] -match '\\Microsoft\\ASP\.NET\\' }
# Huntress correlation: a carrier read, then a compiler write in the same logon session within 10 seconds. One pair per read.
function Find-CarrierThenCompile($Reads, $Writes, [int]$Seconds = 10) {
    foreach ($r in $Reads) {
        foreach ($w in $Writes) {
            $gap = ($w.Time - $r.Time).TotalSeconds
            if ($w.LogonId -eq $r.LogonId -and $gap -ge 0 -and $gap -le $Seconds) { [pscustomobject]@{ Read = $r; Write = $w }; break }
        }
    }
}
# Microsoft Learn: HTTP.sys writes HTTPERR logs to an HTTPERR subfolder of ErrorLoggingDir (HTTP\Parameters), default
# %SystemRoot%\System32\LogFiles. [IO.Path]::Combine, not Join-Path: Join-Path fails on a drive this machine lacks.
function Get-HttpErrDir([string]$Dir) {
    if (-not $Dir) { $Dir = "$env:windir\System32\LogFiles" }
    [IO.Path]::Combine([Environment]::ExpandEnvironmentVariables($Dir), 'HTTPERR')
}
# Elastic: expect some 1316 failures right after a planned key rotation; investigate failures that go on beyond that.
# shortcut: 24 hours stands in for Elastic's "expected session lifetime" (no number given); make it a parameter if sites need another value.
$script:RotationGraceHours = 24
# One row per source address. $KeyChangedAt: when the machineKey last changed, or $null when that is not known.
function Group-ViewStateFailures($Failures, $KeyChangedAt) {
    foreach ($g in @($Failures | Group-Object Ip)) {
        $t = @($g.Group | ForEach-Object { $_.Time } | Sort-Object)
        $afterKey = [bool]($KeyChangedAt -and $t[0] -ge $KeyChangedAt -and $t[-1] -le ([datetime]$KeyChangedAt).AddHours($RotationGraceHours))
        $sev = if ($g.Name -match "^$IpRegex$") { 'High' } elseif ($afterKey) { 'Info' } else { 'Medium' }
        [pscustomobject]@{ Ip = $g.Name; Count = $t.Count; First = $t[0]; Last = $t[-1]; Severity = $sev; AfterKeyChange = $afterKey }
    }
}

# --- Bounded, reparse-safe filesystem traversal (production safety; also used by -LogPath offline mode) ---
$script:MaxScanDepth    = 12       # directory levels; stops runaway deep trees
$script:MaxFilesPerRoot = 50000    # files per root; stops unexpectedly huge directories
# True for UNC and network-mapped paths. Pure path classification; no filesystem access, so it is safe to call on bad input.
function Test-RemotePath([string]$Path) {
    if ($Path -match '^(\\\\|//)') { return $true }
    try { $r = [IO.Path]::GetPathRoot($Path); if ($r) { return ((New-Object System.IO.DriveInfo $r).DriveType -eq [IO.DriveType]::Network) } } catch { return $false }
    $false
}
# Enumerate files under $Root without following reparse points (junction/symlink loops), bounded by depth and count.
# Returns the matching files plus notes for anything skipped, so a scan limit becomes recorded coverage, not silence.
function Get-BoundedFiles {
    param([string]$Root, [string[]]$Include, [int]$MaxDepth = $script:MaxScanDepth, [int]$MaxFiles = $script:MaxFilesPerRoot)
    $files = New-Object System.Collections.Generic.List[object]
    $notes = New-Object System.Collections.Generic.List[string]
    if ($Root -and (Test-Path -LiteralPath $Root)) {
        $stack = New-Object System.Collections.Generic.Stack[object]
        $stack.Push([pscustomobject]@{ Path = $Root; Depth = 0 })
        while ($stack.Count -and $files.Count -lt $MaxFiles) {
            $node = $stack.Pop()
            try { $children = @(Get-ChildItem -LiteralPath $node.Path -Force -ErrorAction Stop) }
            catch { $notes.Add("access denied: $($node.Path)"); continue }
            foreach ($c in $children) {
                if ($c.PSIsContainer) {
                    if (($c.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq [IO.FileAttributes]::ReparsePoint) { $notes.Add("skipped reparse point: $($c.FullName)"); continue }
                    if ($node.Depth -ge $MaxDepth) { $notes.Add("depth cap ($MaxDepth): $($c.FullName)"); continue }
                    $stack.Push([pscustomobject]@{ Path = $c.FullName; Depth = $node.Depth + 1 })
                } elseif (-not $Include -or $c.Extension -in $Include) {
                    $files.Add($c)
                    if ($files.Count -ge $MaxFiles) { $notes.Add("file cap ($MaxFiles) reached under $Root"); break }
                }
            }
        }
    }
    [pscustomobject]@{ Files = $files; Notes = $notes }
}

$IpRegex     = '(?<![\d.])(' + (($IocIPs | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\d.])'
$DomainRegex = '(' + (($IocDomains | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')'

# Command-line / script content seen in exploitation (Field Effect, Rapid7, Sophos via Field Effect)
$CmdRegex = @(
    'NEMESIIS', 'ENDNMSS', 'echo RCEM?:', 'ARTEX-P5-', 'AutoGenKeys', 'c:"?machineKey', 'zz_probe',
    'set /p=', 'certutil(\.exe)?["]?\s+.{0,400}-(decode|urlcache)', 'DownloadString', 'iex\s*\(\s*irm',
    '-f\s*\[char\]47', 'findstr\s+/i\s+"?physicalPath', '@@[0-9a-fA-F]{10}:\d+:[BE]@@',
    'echo HG[0-9a-fA-F]{8}', 'echo NMT\d', 'hdbnljaf', 'filebin', '169\.254\.169\.254',
    'metadata\.google\.internal', 'wlan show profiles', 'avkiller', 'winsvc\.exe', 'svchost\.exe"?\s+--(bypass|nosb)',
    'AGHelper', 'nm-helper', 'v8agent', 'Swagger/(Display|Define)/ver2', 'AWS_ACCESS_KEY_ID', 'DATABASE_URL',
    'EdgeComponentStaging', 'ProgramData\\netsvc', 'set /a \d{6,}-1', 'MARKEROK',
    '//3024601841[:/]',
    # HoneyLabs: recon marker, probe and output files, payload names, the miner's Monero wallet
    'echo NMS-[0-9a-fA-F]{12}', 'nem_probe', 'nms\d{4,}\.txt', 'client_console\.exe', 'WebGrease\.Ext\.dll',
    '88Qy822SRP82GzmPnGFga8D3sCKm4JkZnFAst46UEeaDaWDhdxQA8mp3G2Z3J2AU5yZmuPR6o4reBDDc2XghR6SASRve2s9',
    # Acronis TRU, Kaseya, Sophos: the nms / nc.ps1 cloud-credential stealer (output parts, C2 variable, build tag, loader)
    'nemesis_part_', 'NEM_C2', 'nms-6f2a91c4', 'nemesis_collect', 'ps_7194d050',
    # Tool markers: NMSXMARK (Kaseya), __NEM_ (Huntress), __NO_WEBCONFIG__ (Elastic)
    'NMSXMARK', '__NEM_', '__NO_WEBCONFIG__',
    # Arctic Wolf: the TdAgent loader downloads nw2.exe and saves it as nwt.exe; the second-wave ransomware script
    'nw2\.exe', 'nwt\.exe', '7d7f94ffc8\.ps1'
) -join '|'
# Machine-key theft (Field Effect, Rapid7, Huntress): file search, registry, appcmd / aspnet_regiis, in-process reflection,
# WebConfigurationManager.GetSection("system.web/machineKey") (Huntress)
$MachineKeyRx = 'AutoGenKey|c:"?machineKey|findstr.{0,400}machineKey|appcmd(\.exe)?["]?\s+list\s+config\s+.{0,400}machineKey|aspnet_regiis(\.exe)?["]?\s+-pdf?\s+.{0,400}machineKey|GetApplicationConfig|ValidationKeyInternal|DecryptionKeyInternal|s_autogenKeys|GetSection\([^)]{0,10}system\.web/machineKey'
# Unicode quotes and line separators used by the exploit, as IIS may log them: decoded, %-encoded, %u-encoded,
# or replaced by "?" (Field Effect: IIS logs can replace Unicode characters with "?"). The exploit puts them in the URL
# PATH, so the match is tied to a path token (starts with "/", stops at "?"). The same characters in a query string are
# ordinary traffic (a search for text pasted from Word) and are left to the behavioural rules as one signal among others.
# U+0085 (NEL) also ends a Visual Basic line; HoneyLabs' log search includes it and the %u forms.
# The same characters as mojibake: their UTF-8 bytes read as Windows-1252, as a log pipeline can leave them (OffSeq).
$MojibakeQuotes   = @((-join [char[]](0xE2, 0x20AC, 0x153)), (-join [char[]](0xE2, 0x20AC, 0x9D)), (-join [char[]](0xEF, 0xBC, 0x201A)))
$MojibakeLineSeps = @((-join [char[]](0xE2, 0x20AC, 0xA8)), (-join [char[]](0xE2, 0x20AC, 0xA9)), (-join [char[]](0xC2, 0x2026)))
# The /:",1) prefix also comes with a VB type suffix on the number (,1S) or ,12L)), as a community IIS-log query shows.
$QuoteRx = '(?<=\s)/[^\s?]*(?:%e2%80%9[cd]|%ef%bc%82|%e2%80%a[89]|%c2%85|%u(?:201[cd]|ff02|202[89]|0085)|' + ((@($MojibakeQuotes) + @($MojibakeLineSeps) | ForEach-Object { [regex]::Escape($_) }) -join '|') + '|[' + (([char[]](0x201C, 0x201D, 0xFF02, 0x2028, 0x2029, 0x85)) -join '') + '])|\s/:\S{0,3},\d+(?:U?[SIL]|[%&])?\)'
$CmdRegex = "$CmdRegex|$MachineKeyRx|$IpRegex|$DomainRegex"
$SelfRx = 'NemesIIS-Hunt|Hunt-NemesIIS'   # this script's own file name; never report it
# IoC test for command and script text. The tool's own name is taken out first: its name contains "NemesIIS", so the
# command that starts it would otherwise match. Text that holds a real indicator still matches on the rest.
# cmd.exe drops quotes and carets, so c"e""r""t"... and c^e^r^t... still run certutil (HoneyLabs saw the quoted form):
# both are removed before the match.
function Test-CmdIoc([string]$Text) { (($Text -replace $SelfRx, '') -replace '["^]', '') -match $CmdRegex }

# --- This tool's own PowerShell script blocks (4104). The current version is recognised by content: a block is ours
# only if its text is found inside this script. Marker words are not trusted for that, because any script can carry them.
function Get-SquashedText([string]$Text) { ($Text -replace '\s+', ' ').Trim() }
function Test-SelfScriptBlock([string]$Text, [string]$SelfSquashed) {
    $t = Get-SquashedText $Text
    $t.Length -ge 40 -and $SelfSquashed.Contains($t)   # 40+: a short fragment (one word, one path) proves nothing
}

# --- Severity helpers for the host checks (kept here so they are unit-tested).
# Programs that are suspicious when the web server process starts them.
$ShellChild = '\\(cmd|powershell|pwsh|whoami|certutil|findstr|reg|curl|net|net1|ipconfig|systeminfo|tasklist|hostname|netsh|schtasks|bitsadmin|mshta|rundll32|wmic|nltest|arp|ping|ver|cscript|wscript|netstat|route|appcmd|aspnet_regiis)\.exe$'
$CompilerShell = '\\(vbc|csc)\.exe$'   # a compiler that starts a shell is not normal on a web server (SRA)
# A child of w3wp.exe: High for a shell/recon tool or IoC text. csc.exe is Info, because every C# site compiles pages
# (for example after the fix replaces System.Web.dll). vbc.exe stays Medium: it is the compiler the exploit itself uses.
function Get-WebChildSeverity([string]$Image, [string]$CommandLine) {
    if ((Test-CmdIoc $CommandLine) -or $Image -match $ShellChild) { 'High' } elseif ($Image -match '\\csc\.exe$') { 'Info' } else { 'Medium' }
}
# Commands that harvest keys, config or credentials (section 9b; matched on 4688, Sysmon 1 and PowerShell 4104 text).
$Harvest = [ordered]@{
    'ASP.NET machine keys'       = $MachineKeyRx
    'IIS/.NET config files'      = '(type|copy|more|Get-Content|findstr).{0,400}(applicationHost|administration|redirection)\.config|metabase\.xml|(type|copy|Get-Content).{0,400}\\(machine|web|aspnet)\.config'
    'Stored secrets search'      = 'findstr\s+/si.{0,400}(password|secret|connectionString|api_?key|token)'
    'Cloud instance credentials' = '169\.254\.169\.254|metadata\.google\.internal|latest/api/token|(?<!:40342)/metadata/identity'
    'Wi-Fi profiles'             = 'wlan\s+show\s+profile'
    'Winlogon / env secrets'     = 'CurrentVersion\\Winlogon|Get-ChildItem\s+env:|\[Environment\]::GetEnvironmentVariables'
    'Domain discovery'           = 'net1?(\.exe)?"?\s+(user|group|view)\s+.{0,400}/domain|nltest|whoami(\.exe)?"?\s+/groups.{0,400}domain admins'
    # Microsoft (2026-12-11, ARTEX intrusions): Vault references, domain shares, the local Azure Arc identity endpoint and
    # potato privilege-escalation tools. Behaviour that Microsoft described, not attribution (NEM-ARTEX-004).
    'Secret store search (Vault)' = '(findstr|select-string|\bsls\b|get-childitem|\bgci\b|\bdir\b|\bwhere\b)[^|&;]{0,200}?(hashicorp|vault_(token|addr)|\bhvs\.|\.vault-token)|\bvault(\.exe)?\s+(read|kv|login|token)\b'
    'Domain share access'        = '\\\\[^\\\s"'']+\\(ipc\$|netlogon|sysvol)(?![\w$])'
    'Azure Arc identity endpoint' = '(localhost|127\.0\.0\.1)(:|%3a)40342\b|\bIDENTITY_ENDPOINT\b|\bIMDS_ENDPOINT\b'
    'Privilege escalation tools' = 'printspoofer|godpotato|efspotato|printnotifypotato|juicypotato|sweetpotato|roguepotato|potato[\w-]*\.exe'
    # 360 (Weaxor): before and after encrypting, shadow copies and restore points are deleted and free space is wiped,
    # database services are stopped, event logs cleared, protection switched off and the power plan set to High
    # performance (NEM-RANSOM-002). Admins stop services and clear logs too: that category is High only from w3wp.exe.
    'Shadow copy / backup deletion' = 'vssadmin(\.exe)?"?\s+(delete\s+shadows|resize\s+shadowstorage)|shadowcopy\s+delete|win32_shadowcopy.{0,200}\.delete\(|wbadmin(\.exe)?"?\s+delete\s+(catalog|systemstatebackup|backup)|bcdedit(\.exe)?"?.{0,100}recoveryenabled\s+no|cipher(\.exe)?"?\s+/w:|Disable-ComputerRestore'
    'Service / log / defence tampering' = '\b(net1?|sc)(\.exe)?"?\s+(stop|config)\s+"?(mssql|sqlserveragent|sqlagent|sqlwriter|sqlbrowser|mysql|oracle|postgresql|mongodb|redis|windefend|wdnissvc|sense)|taskkill(\.exe)?.{0,100}(sqlservr|sqlagent|mysqld|oracle|postgres|mongod|redis-server|msmpeng)|wevtutil(\.exe)?"?\s+(cl|clear-log)\s|Clear-EventLog|Set-MpPreference.{0,200}-Disable(RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ScriptScanning|IntrusionPreventionSystem|BlockAtFirstSeen)|powercfg(\.exe)?"?\s+[/-](s|setactive)\s+(8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c|scheme_min)'
    'Credential dumping'         = 'lsass|procdump|comsvcs(\.dll)?.{0,400}MiniDump|sekurlsa|reg(\.exe)?\s+save\s+.{0,400}\\(sam|security|system)\b|ntds\.dit'
    'Archiving / staging'        = 'Compress-Archive|\b7z(a)?(\.exe)?\s+a\b|rar(\.exe)?\s+a\b|makecab|tar(\.exe)?\s+-?c'
    'Upload out'                 = 'UploadFile|UploadString|UploadData|Invoke-WebRequest.{0,400}-Method\s+(Post|Put)|Invoke-RestMethod.{0,400}-Method\s+(Post|Put)|curl(\.exe)?.{0,400}\s(-T|--upload-file|-F|--data|-d)\s'
    # Huntress: the exploit checks that it runs by adding two four-digit numbers. Any batch file can do that, so it is
    # context unless the web server process ran it.
    'Execution check (set /a)'   = 'set\s+/a\s+"?\d{4}\s*\+\s*\d{4}(?!\d)'
    # Lupovis: an operator started its payload through WMI (parent WmiPrvSE.exe, not w3wp.exe), sized file shares with
    # robocopy /L /BYTES, read the proxy setting and made a 40 MB file to time uploads. Elastic: wmic process call create.
    'Remote execution and egress checks' = 'wmic(\.exe)?"?\s+(/node:\S+\s+)?process\s+call\s+create|wmiclass.{0,20}Win32_Process.{0,20}\.Create\(|netsh(\.exe)?"?\s+winhttp\s+show\s+proxy|robocopy(\.exe)?\b.{0,400}\s/L\b.{0,400}/BYTES|fsutil(\.exe)?"?\s+file\s+createnew'
}
# These patterns run on every command on the host, so backup, monitoring and admin scripts match them too. High only when
# the web server process started the command, or for the two categories that are never routine.
$HarvestAlwaysHigh = @('ASP.NET machine keys', 'Credential dumping', 'Privilege escalation tools', 'Shadow copy / backup deletion')
# Everyday administration when a person runs it: only context unless the web server process started it. Running
# whoami or net user is never on its own a sign of compromise.
$HarvestContextOnly = @('Domain discovery', 'Domain share access', 'Secret store search (Vault)', 'Azure Arc identity endpoint', 'Execution check (set /a)')
function Get-HarvestSeverity([string]$Category, [bool]$FromWebProcess) {
    if ($FromWebProcess -or $Category -in $HarvestAlwaysHigh) { 'High' } elseif ($Category -in $HarvestContextOnly) { 'Info' } else { 'Medium' }
}
$HarvestRuleIds = @{
    'Secret store search (Vault)' = 'NEM-ARTEX-004'; 'Domain share access' = 'NEM-ARTEX-004'
    'Azure Arc identity endpoint' = 'NEM-ARTEX-004'; 'Privilege escalation tools' = 'NEM-ARTEX-004'
    'Shadow copy / backup deletion' = 'NEM-RANSOM-002'; 'Service / log / defence tampering' = 'NEM-RANSOM-002'
}
# NEM-AV-001: Microsoft Defender names for this campaign (Microsoft Security blog, 2026-12-11) and for IIS module
# backdoors and web shells (Microsoft, 2022-07-26; Splunk "IIS Components"). The class names are not NemesIIS attribution.
function Get-DefenderNameRating([string]$Name) {
    if ($Name -match '^(Exploit:Script/IISNemes|Behavior:Win32/(SuspSharePointInstance|SharePointLoadShell))\b') { return @{ Sev = 'High'; Label = 'NemesIIS exploit, CVE-2026-142748' } }
    if ($Name -match '^Exploit:(Win32/IISMemLeak|Script/IISLeak)\b') { return @{ Sev = 'Medium'; Label = 'IIS memory-leak exploit, CVE-2026-105519' } }
    if ($Name -match '^(Backdoor:MSIL/(SuspIISModule|OWAStealer)|Behavior:Win32/SuspGacInstall)\b') { return @{ Sev = 'High'; Label = 'IIS module backdoor' } }
    if ($Name -match '^(Backdoor:MSIL/(GodZillaMod|Godzela)|Trojan:Win32/WebShellTerminal)\b') { return @{ Sev = 'High'; Label = 'web shell' } }
    @{ Sev = 'Medium'; Label = '' }
}
# NEM-RANSOM-003: an event log cleared (System 104, Security 1102). Admins clear a log now and then; several different
# logs cleared within ten minutes is what 360 saw Weaxor do right after encrypting.
function Get-LogClearSeverity($Clears) {
    $c = @($Clears | Sort-Object Time)
    for ($i = 0; $i -lt $c.Count; $i++) {
        for ($j = $i + 1; $j -lt $c.Count -and ($c[$j].Time - $c[$i].Time).TotalMinutes -le 10; $j++) {
            if ($c[$j].Log -ne $c[$i].Log) { return 'High' }
        }
    }
    'Medium'
}
# NEM-SQL-001 (360: Weaxor also planted a SQL trojan for persistence, C2 and database theft). SQL Server starting a shell is
# xp_cmdshell (or an OLE / CLR procedure) running a command; switching those options on is the step before.
function Test-SqlShellChild([string]$Parent, [string]$Image) {
    $Parent -match '\\sqlservr\.exe$' -and $Image -match '\\(cmd|powershell|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|curl)\.exe$'
}
# HoneyLabs, citing a public IOC set: the exploit's traversal makes ASP.NET log Application 1309 with this exception.
# The text is the English .NET message; a localized .NET shows it translated and is not matched.
function Test-LeadingDotDotError([string]$Message) { $Message -match 'Cannot use a leading \.\. to exit above the top directory' }
function Test-SqlRiskyOption([string]$Text) {
    $Text -match "'(xp_cmdshell|Ole Automation Procedures|clr enabled|external scripts enabled)'\s+changed from 0 to 1"
}
# File names dropped in Temp folders (section 4). n<12 hex>.txt: write-probe leftovers in the 360 cases. nwt.exe,
# tdup_trace.log and .X<6 hex>-u: the TdAgent backdoor (Arctic Wolf).
$TempNameRegex = '^(o_[A-Za-z0-9]{6}\.txt|KB\d+\.tmp|s\.b64|p\.ps1|svc\.exe|svchost\.exe|gp\.exe|iis2\.exe|nm-helper\.exe|winsvc\.exe|cve\.exe|nw\.exe|install\.ps1|zz_probe\.txt|nmx_[0-9a-fA-F]{8}\.txt|nem_[0-9a-fA-F]{8}\.txt|n[0-9a-fA-F]{12}\.txt|nem_probe\.txt|nn\.txt|nms\d{4,}\.txt|client_console\.exe|PotatoRun\.exe(\.b64)?|WebGrease\.Ext\.dll|hdbnljaf.*|o|e|WINMM\.dll|zoom\.exe|config_oegzvp\.tmp|avkiller.*\.zip|a\.zip|b\.bat|b\.dat|netsrv\.exe|netsvc\.exe|m15\.dll|install-1\.bat|nemesis_part_\d+\.txt|nemesis_collect\.ps1|ps_7194d050\.dat|nwt\.exe|tdup_trace\.log|\.X[0-9a-fA-F]{6}-u)$'
# Web shell names, for files in web roots and requests in the IIS log: w<8 hex> (Field Effect), _vti_<6 hex> (Huntress, in
# aspnet_client / system_web / Config / App_Start), svc_<6> (Kaseya), settings_prod_* (Elastic), nxw3b (Cynet),
# inject_memshell (Kaseya), win_upd (Sophos telemetry), resp1a2b3 and nms_k7p (Arctic Wolf: ASPX files exploit payloads
# tried to write; matched by exact name).
$WebShellNames = 'w[0-9a-f]{8}|_vti_[0-9a-f]{6}|svc_[0-9a-z]{6}|settings_prod_[\w.-]+|nxw3b|inject_memshell|win_upd|resp1a2b3|nms_k7p'
$WebShellNameRx = "^($WebShellNames)\.aspx$"   # used with -match: case does not matter
# Arctic Wolf lists ant.aspx in the web root as a reported AntSword-compatible shell: one vendor and a short name, so Medium.
$ReportedShellNames = 'ant'
$ReportedShellNameRx = "^($ReportedShellNames)\.aspx$"
# 360 (Weaxor, a Mallox rebrand): the ransomware runs as System32\svchost.<random>.exe (svchost.Wbrqd.exe in the case 360
# described) and encrypted files end in .wxx (NEM-RANSOM-001). Arctic Wolf: in a second-wave case the ransomware renamed
# files to .sorry and .tmpab.
$script:FakeSvchostRx = '^svchost\.[A-Za-z0-9]{3,12}\.exe$'
$script:RansomExtRx = '\.(wxx|sorry|tmpab)$'
# File names that attackers used but that are also common for legitimate installers. On an old or validly signed file
# the name alone is Medium. Published hashes are checked on the file either way.
$GenericIocNames = @('install.ps1')
function Get-IocFileSeverity([string]$Name, [bool]$Recent, [bool]$Signed) {
    if ($Name -in $GenericIocNames -and (-not $Recent -or $Signed)) { 'Medium' } else { 'High' }
}
# Signer of a validly signed file that carries a generic IoC name (a vendor installer); nothing for any other file.
function Get-GenericNameSigner($File) {
    if ($File.Name -notin $GenericIocNames) { return }
    $sig = Get-AuthenticodeSignature -LiteralPath $File.FullName -ErrorAction SilentlyContinue
    if ($sig -and $sig.Status -eq 'Valid') { $sig.SignerCertificate.GetNameInfo('SimpleName', $false) }
}
# A file whose SHA-256 is a published indicator. That confirms the file, not which vulnerability brought it (NEM-HASH-001).
function Test-FileIoc([string]$Path, [string]$Context) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    try {
        $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        if ($IocHashes.ContainsKey($h)) { Add-Finding 'Hash match' 'High' "$Context $Path = $($IocHashes[$h])" -EvidenceType ConfirmedArtifact -Confidence High -RuleId 'NEM-HASH-001' }
    } catch { return }   # unreadable (locked, access denied): the caller's coverage notes cover it
}
# Run-key value names that are indicators (Acronis: WinComponent; N-able: WinHealthMonitor under the user Run key;
# Elastic: WinHost, pointing to C:\ProgramData\WinHost\winhost.exe; Acronis TRU: suFvKXWtWck; Arctic Wolf: WinNetCacheSvc
# under the user Run key, the TdAgent backdoor).
$RunKeyIocNames = @('WinComponent', 'WinHealthMonitor', 'WinHost', 'suFvKXWtWck', 'WinNetCacheSvc')
# Scheduled-task names that are indicators: WinComponent, WinUpdate, WinWatchdog (Field Effect, Acronis TRU),
# MicrosoftEdgeUpdateTask<4 hex> (Huntress; the real ones end in MachineCore / MachineUA / User...), WinHostUpdate and
# WinHostBoot (Elastic), ZV7HqjIjz5 and ZV7HqjIjz5Svc (Acronis TRU), npp_<digits> at start-up and npp_<digits>m every
# five minutes (Lupovis), WinNetCacheSvc every ten minutes and WinNetCacheSvcBoot at start-up (Arctic Wolf, TdAgent).
# Elastic's WindowsTask is a plain name other software could use: Medium.
function Get-IocTaskSeverity([string]$Name) {
    if ($Name -in 'WinComponent', 'WinUpdate', 'WinWatchdog', 'WinHostUpdate', 'WinHostBoot', 'ZV7HqjIjz5', 'ZV7HqjIjz5Svc',
        'WinNetCacheSvc', 'WinNetCacheSvcBoot' -or
        $Name -match '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|npp_\d+m?)$') { 'High' }
    elseif ($Name -eq 'WindowsTask') { 'Medium' }
}

# --- Host command rules. The marker words live in these variables, not in the function bodies, so the tool's own 4104
# log entries never match (see Test-SelfScriptBlock).
# Field Effect update 9 (2026-12-11 23:20 UTC): AD discovery run from w3wp.exe labels each output section with a word
# between two tildes on each side (D, DNS, W, DA, U, C, END). Field Effect: the labels do not occur in normal admin commands.
$script:AdMarkerRx = '~~(DNS|DA|D|W|U|C|END)~~'
$script:AdDiscoveryRx = 'whoami(\.exe)?"?\s+/groups|net1?(\.exe)?"?\s+(user|group)\s+.*/domain|%USER(DNS)?DOMAIN%|\bhostname\b'
# Microsoft (2026-12-11): ARTEX writes its name and an intent number into the commands it runs (artex-<number>). Field
# Effect's ARTEX-P5- status strings "may come from the ARTEX framework or imitate it". Cynet's ARTEX-FLEET- status lines
# (ARTEX-FLEET-DL, -PROC, -NET, -ERR ...) it calls a suspected link. None of them is attribution on its own.
$script:ArtexMarkerRx = '(?<![\w-])artex-(\d{2,6}(?![\w-])|p5-|fleet-)'
# N-able (first-hand): the unpacked RAT's owner GUID and its C2 authentication header.
$script:RatGuid = '63ea7e71-dffd-4f44-9e4f-198188f7e4ff'
$script:RatMarkerRx = [regex]::Escape($RatGuid) + '|x-bot-secret'
# Services, tasks, Run values and running processes are matched only with $CmdRegex: give them these markers too.
$CmdRegex = "$CmdRegex|$ArtexMarkerRx|$RatMarkerRx"
# A command that names the file sh.aspx itself, not publish.aspx or my-sh.aspx (NEM-ARTEX-003 "srv.exe seen" signal)
$script:ShAspxRefRx = '(?<![\w.-])sh\.aspx\b'
function Get-AdMarkers([string]$Text) {
    $seen = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($Text, $AdMarkerRx, 'IgnoreCase')) {
        $l = $m.Groups[1].Value.ToUpperInvariant(); if (-not $seen.Contains($l)) { $seen.Add($l) }
    }
    $seen.ToArray()
}
# Labels in an attacker output file (o, e). Only the labels are returned, never the content: it can hold harvested secrets.
function Get-AdMarkersFromFile([string]$Path, [int]$MaxBytes = 1MB) {
    $fs = $null
    try {
        $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $buf = New-Object byte[] ([math]::Min([long]$MaxBytes, $fs.Length))
        $n = $fs.Read($buf, 0, $buf.Length)
        Get-AdMarkers ([Text.Encoding]::Default.GetString($buf, 0, $n).Replace([string][char]0, ''))   # cmd writes ANSI; drop UTF-16 zeros
    } catch { return } finally { if ($fs) { $fs.Dispose() } }
}
function New-RuleMatch([string]$Id, [string]$Title, [string]$Severity, [string]$Confidence, $Indicators) {
    [pscustomobject]@{ RuleId = $Id; Title = $Title; Severity = $Severity; Confidence = $Confidence; EvidenceType = 'PostExploitationActivity'; MatchedIndicators = @($Indicators) }
}
# The most specific host rule a command line or script block matches, or nothing. $FromWebProcess raises the confidence:
# the same text under w3wp.exe is far more telling than in an administrator's console.
function Get-CommandRuleMatch([string]$Text, [bool]$FromWebProcess) {
    if (-not $Text) { return }
    $webConf = if ($FromWebProcess) { 'High' } else { 'Moderate' }
    $rat = @([regex]::Matches($Text, $RatMarkerRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    if ($rat.Count) { return New-RuleMatch 'NEM-RAT-001' 'RAT command-and-control marker (N-able)' 'High' $(if ($rat -contains $RatGuid) { 'High' } else { 'Moderate' }) $rat }
    $artex = @([regex]::Matches($Text, $ArtexMarkerRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    if ($artex.Count) { return New-RuleMatch 'NEM-ARTEX-001' 'ARTEX-style execution marker (not attribution)' 'High' $webConf $artex }
    $labels = @(Get-AdMarkers $Text)
    if ($labels.Count -ge 2) { return New-RuleMatch 'NEM-AD-001' 'Domain discovery with section labels (Field Effect update 9)' 'High' $webConf @($labels | ForEach-Object { "~~$_~~" }) }
    if ($labels.Count -eq 1 -and $Text -match $AdDiscoveryRx) {
        return New-RuleMatch 'NEM-AD-001' 'Domain discovery with a section label (Field Effect update 9)' 'Medium' $(if ($FromWebProcess) { 'Moderate' } else { 'Low' }) @("~~$($labels[0])~~")
    }
}
function Get-HigherSeverity([string]$A, [string]$B) { 'High', 'Medium', 'Info' | Where-Object { $_ -in $A, $B } | Select-Object -First 1 }

# --- NEM-ARTEX-002: w3wp.exe -> vbc.exe -> App_Web_*.dll -> command. Microsoft lists this chain as the host footprint of
# CVE-2026-142748 (its ARTEX case saw the command about one second after the compiler). The links between the stages are
# inferred from parent process id and time; a missing stage is reported, not required, except the command itself:
# a compile alone is ordinary page compilation.
function ConvertTo-ProcessId([string]$Value) {
    $v = "$Value".Trim()
    if ($v -match '^0x[0-9a-fA-F]+$') { return [Convert]::ToInt64($v.Substring(2), 16) }
    if ($v -match '^\d+$') { return [long]$v }
    $null
}
function Get-CompileExecChains($Events, $AppWebFiles, [int]$WindowSeconds = 120, [bool]$AppWebObservable) {
    $ev = @($Events | Where-Object { $_ })
    $dlls = @($AppWebFiles | Where-Object { $_ })
    foreach ($c in @($ev | Where-Object { $_.Image -match '\\vbc\.exe$' -and $_.ParentImage -match '\\w3wp\.exe$' })) {
        $lo = $c.Time; $hi = $c.Time.AddSeconds($WindowSeconds)
        $cmd = $ev | Where-Object {
            $_.Time -ge $lo -and $_.Time -le $hi -and $_.Image -match $ShellChild -and (
                ($_.ParentImage -match '\\w3wp\.exe$' -and $null -ne $c.ParentPid -and $_.ParentPid -eq $c.ParentPid) -or
                ($_.ParentImage -match '\\vbc\.exe$' -and ($null -eq $c.Pid -or $_.ParentPid -eq $c.Pid)))
        } | Sort-Object Time | Select-Object -First 1
        if (-not $cmd) { continue }
        $dll = $dlls | Where-Object { [math]::Abs(($_.LastWriteTime - $c.Time).TotalSeconds) -le $WindowSeconds } |
            Sort-Object { [math]::Abs(($_.LastWriteTime - $c.Time).TotalSeconds) } | Select-Object -First 1
        $state = if ($dll) { 'observed' } elseif ($AppWebObservable) { 'not observed' } else { 'not observable' }
        [pscustomobject]@{ W3wpPid = $c.ParentPid; Compile = $c; Dll = $dll; DllState = $state; Command = $cmd }
    }
}

# --- NEM-ARTEX-003: Microsoft saw srv.exe try to write sh.aspx under an Office Web Apps web root. Both names are generic,
# so each alone is weak; the rating counts how many of the three signals agree.
function Test-OfficeWebAppsPath([string]$Path) { $Path -match '\\(Microsoft )?Office Web Apps\\|\\OfficeWebApps\\' }
function Get-ShAspxRating([bool]$Recent, [bool]$OfficeWebApps, [bool]$SrvSeen) {
    $score = [int]$Recent + [int]$OfficeWebApps + [int]$SrvSeen
    $r = switch ($score) { 0 { 'Medium', 'Low' } 1 { 'Medium', 'Moderate' } 2 { 'High', 'Moderate' } default { 'High', 'High' } }
    [pscustomobject]@{ Severity = $r[0]; Confidence = $r[1] }
}

# --- NEM-NET-001: a single network match is not corroborated (addresses change hands, services are shared), so it keeps
# its severity with Moderate confidence. A match only on a public file-sharing service is Medium / Low.
$SharedServiceDomains = @('filebin.net', 'files.catbox.moe')
# Scanner IPs on shared or dynamic infrastructure (cloud, hosting, mobile carrier), from 360 and HoneyLabs: the catalogue
# marks them Low with an expiry date. Alone they are Medium / Low like a file-sharing service. A test keeps this list
# equal to the catalogue.
$SharedInfraIPs = @(
    '47.94.191.186','47.76.167.113','111.55.75.72',
    '167.86.122.185','54.46.68.6','8.218.234.140','23.81.40.18','49.51.252.22','125.115.119.160',
    '31.40.205.155','104.248.198.37','68.183.10.174','188.166.103.124','85.155.15.124','178.128.246.176',
    '188.166.86.210','87.98.227.134','167.71.76.59','152.42.129.76','164.90.193.86','167.71.73.75',
    '178.128.246.40','164.90.203.159','104.248.82.37','134.122.55.196','159.65.205.31','167.71.2.78',
    '68.183.14.6','142.93.230.107','159.223.214.172','159.223.219.212','188.166.109.9','34.101.232.26',
    '34.105.195.128','34.107.97.40','34.12.146.108','34.128.104.90','34.128.76.186','34.14.192.89',
    '34.146.251.112','34.147.230.113','34.150.53.32','34.153.185.3','34.180.127.171','34.84.110.70',
    '34.84.178.251','34.84.236.85','34.87.221.122','34.92.109.73','34.92.117.25','34.92.187.244',
    '34.92.77.26','34.93.254.86','35.197.168.49','35.200.45.59','35.204.214.57','35.229.144.230',
    '35.241.105.140','35.243.124.230','182.134.26.223'
)
function Get-NetIocRating([string]$Text) {
    $specific = $false
    foreach ($m in [regex]::Matches($Text, $IpRegex)) { if ($SharedInfraIPs -notcontains $m.Value) { $specific = $true; break } }
    if (-not $specific) {
        foreach ($m in [regex]::Matches($Text, $DomainRegex, 'IgnoreCase')) { if ($SharedServiceDomains -notcontains $m.Value.ToLowerInvariant()) { $specific = $true; break } }
    }
    if ($specific) { [pscustomobject]@{ Severity = 'High'; Confidence = 'Moderate' } } else { [pscustomobject]@{ Severity = 'Medium'; Confidence = 'Low' } }
}

# Process-creation auditing can be on while command lines are not recorded; then every command-line check is blind.
function Get-ProcessAuditState([int]$Events, [int]$WithCommandLine) {
    if ($Events -eq 0) { return [pscustomobject]@{ State = 'Not configured'; Detail = '0 process-creation events in the window: process auditing is probably off' } }
    if ($WithCommandLine -eq 0) { return [pscustomobject]@{ State = 'Not configured'; Detail = "$Events process-creation event(s), none with a command line: turn on 'Include command line in process creation events'" } }
    [pscustomobject]@{ State = 'Successfully inspected'; Detail = "$Events event(s), $WithCommandLine with a command line" }
}

# Paths where legitimate services/tasks rarely live
$SuspPath = '\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\ProgramData\\[^\\]+\.exe|\\ProgramData\\(netsvc|\.k-)|EdgeComponentStaging|\\Users\\Public\\|\\inetpub\\|winsvc\.exe|nm-helper|\\gp\.exe|\\svc\.exe|iis2\.exe|AGHelper|powershell(\.exe)?["]?\s+.*-(enc|e |encodedcommand|w hidden|windowstyle hidden)|certutil|mshta|-EncodedCommand'

# ----------------------------------------------------------------- IIS / HTTPERR log parsing (structured, streaming)
# One normalized record per request line. Each file is read once with a StreamReader (bounded memory, any line ending).
# #Fields: maps columns by name, so field order and optional columns do not matter; a repeated #Fields: rebuilds the map.
# Missing columns and "-" placeholders become ''. $Since is applied to the parsed UTC timestamp when present.
# Does NOT assume response bodies or arbitrary response headers are logged.
function Get-W3CValue($Fields, $Tokens, [string]$Name) {
    if ($Fields.ContainsKey($Name)) {
        $i = $Fields[$Name]
        if ($i -lt $Tokens.Count) { $x = $Tokens[$i]; if ($x -eq '-') { return '' } else { return $x } }
    }
    ''
}
function ConvertTo-W3CTimestamp([string]$Date, [string]$Time) {
    if (-not $Date -or -not $Time) { return $null }
    $ts = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse(($Date + 'T' + $Time + 'Z'), [cultureinfo]::InvariantCulture, $styles, [ref]$ts)) { return $ts }
    $null
}
# Files that were not read in full (could not be opened, failed half-way, or hit the record limit). The caller turns
# these into a coverage gap, so an unread log is never reported as inspected.
$script:LogReadIssues = New-Object System.Collections.Generic.List[string]
# Every #Fields: column name seen in this run, so the coverage table can say whether a custom header was logged at all.
$script:LogFieldsSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
# N-able: an X-Cmd request header carries commands to the implant. 360 (Weaxor and Sorry cases): X-P carries a Base64 .NET
# assembly that is loaded in memory, X-Cmd a command for the PoC, and the injected code writes X-Marker or X-NT into the
# response. Standard IIS logs record none of them; they are only visible when the site logs them as custom fields
# (IIS 8.5+ enhanced logging, or advanced logging as cs(...) for a request header and sc(...) for a response header).
# HoneyLabs: X-C runs a command, X-F names a file to read back, X-S: k7d2x triggers the WebGrease.Ext.dll module, X-Implant-Token
# carries a dropper token, X-NemesIIS marks the reply. X-Token (a public exploit) is left out: applications use that name.
# Arctic Wolf: X-VulTriggered marks the reply of a key-theft payload, X-Proof, X-Whoami and X-Out carry output. X-Rid (a
# request id) is left out for the same reason as X-Token.
$script:ImplantHeaderFields = @('x-cmd', 'cs(x-cmd)', 'x-p', 'cs(x-p)', 'x-marker', 'cs(x-marker)', 'sc(x-marker)', 'x-nt', 'cs(x-nt)', 'sc(x-nt)',
    'x-c', 'cs(x-c)', 'x-f', 'cs(x-f)', 'x-s', 'cs(x-s)', 'x-implant-token', 'cs(x-implant-token)', 'x-nemesiis', 'sc(x-nemesiis)',
    'x-vultriggered', 'sc(x-vultriggered)', 'x-proof', 'sc(x-proof)', 'x-whoami', 'sc(x-whoami)', 'x-out', 'sc(x-out)')
function Get-ImplantHeaderValue($Fields, $Values) {
    foreach ($n in $ImplantHeaderFields) { $x = Get-W3CValue $Fields $Values $n; if ($x) { return $x } }
    ''
}
# State of the implant-header check for the coverage table: logging that field is rare, and its absence proves nothing.
function Get-ImplantHeaderCoverage([bool]$W3cRead) {
    if (-not $W3cRead) { return 'Not available' }
    foreach ($n in $ImplantHeaderFields) { if ($LogFieldsSeen.Contains($n)) { return 'Successfully inspected' } }
    'Not configured'
}
# Shared streaming core: yields whatever $Project returns for each data line. $MaxRecords bounds the work on huge files.
# $Prefilter (optional, from Get-LogPrefilter) drops lines that no check can match before the costly per-record work.
function Invoke-W3CStream {
    param([string]$Path, [datetime]$Since, [scriptblock]$Project, [int]$MaxRecords = 1000000, $Prefilter)
    $reader = $null; $stream = $null; $zip = $null
    $sinceUtc = $Since.ToUniversalTime()   # log timestamps are UTC, -Since is local time: compare like with like
    try {
        # shortcut: a decompressed line is read whole, as in a plain log, so an archive with one huge line costs memory; cap the line length if that is seen.
        if ($Path -match '^(.+\.zip)\|(.+)$') {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($Matches[1])
            $stream = $zip.GetEntry($Matches[2]).Open()
        } else {
            # FileShare.ReadWrite: IIS keeps today's log open for writing, and that is the file that matters most.
            $stream = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
            if ($Path -like '*.gz') { $stream = [System.IO.Compression.GZipStream]::new($stream, [System.IO.Compression.CompressionMode]::Decompress) }
        }
        $reader = [System.IO.StreamReader]::new($stream)
        $fields = $null; $urlIdx = @(); $hdrIdx = @(); $ln = 0; $emitted = 0
        while ($null -ne ($line = $reader.ReadLine())) {
            $ln++
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.Length -ge 8 -and $line.Substring(0, 8) -eq '#Fields:') {
                    $names = $line.Substring(8).Trim() -split '\s+'
                    $fields = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i }
                    $urlIdx = @('cs-uri-stem', 'cs-uri-query', 'cs-uri' | Where-Object { $fields.ContainsKey($_) } | ForEach-Object { $fields[$_] })
                    $hdrIdx = @($ImplantHeaderFields | Where-Object { $fields.ContainsKey($_) } | ForEach-Object { $fields[$_] })
                    foreach ($n in $names) { [void]$LogFieldsSeen.Add($n) }
                }
                continue
            }
            if (-not $fields) { continue }   # data before any #Fields:, cannot map by name
            if ($emitted -ge $MaxRecords) {
                $script:LogReadIssues.Add("$(Split-Path $Path -Leaf): stopped at the limit of $MaxRecords records, the rest of the file was not read")
                break
            }
            $tokens = $line -split '\s+'
            if ($Prefilter) {
                $url = ''; foreach ($i in $urlIdx) { if ($i -lt $tokens.Count) { $url += $tokens[$i] + '?' } }
                $keep = $Prefilter.Url.IsMatch($url)
                if (-not $keep -and $null -ne $Prefilter.Names) { $keep = Test-StagedRequest $Prefilter.Names $url }
                if (-not $keep) { foreach ($rx in $Prefilter.Line) { if ($rx.IsMatch($line)) { $keep = $true; break } } }
                if (-not $keep) { foreach ($i in $hdrIdx) { if ($i -lt $tokens.Count -and $tokens[$i] -ne '-') { $keep = $true; break } } }
                if (-not $keep) { continue }
            }
            $rec = & $Project $fields $tokens $ln $line
            if ($null -ne $rec) {
                if ($rec.TimestampUtc -and $rec.TimestampUtc -lt $sinceUtc) { continue }
                $rec; $emitted++
            }
        }
    } catch { $script:LogReadIssues.Add("$(Split-Path $Path -Leaf): could not be read ($($_.Exception.GetBaseException().Message))") }
    finally { if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }; if ($zip) { $zip.Dispose() } }
}
# IIS W3C access log -> normalized request records.
function ConvertFrom-W3CLogFile {
    param([string]$Path, [datetime]$Since = [datetime]::MinValue, [int]$MaxRecords = 1000000, $Prefilter)
    Invoke-W3CStream $Path $Since {
        param($f, $v, $ln, $line)
        [pscustomobject]@{
            TimestampUtc  = ConvertTo-W3CTimestamp (Get-W3CValue $f $v 'date') (Get-W3CValue $f $v 'time')
            SiteId        = Get-W3CValue $f $v 's-sitename'
            ServerIp      = Get-W3CValue $f $v 's-ip'
            ClientIp      = Get-W3CValue $f $v 'c-ip'
            HttpMethod    = Get-W3CValue $f $v 'cs-method'
            HostHeader    = Get-W3CValue $f $v 'cs-host'
            UriStem       = Get-W3CValue $f $v 'cs-uri-stem'
            UriQuery      = Get-W3CValue $f $v 'cs-uri-query'
            UserAgent     = Get-W3CValue $f $v 'cs(User-Agent)'
            HttpStatus    = Get-W3CValue $f $v 'sc-status'
            HttpSubstatus = Get-W3CValue $f $v 'sc-substatus'
            Win32Status   = Get-W3CValue $f $v 'sc-win32-status'
            BytesSent     = Get-W3CValue $f $v 'sc-bytes'
            DurationMs    = Get-W3CValue $f $v 'time-taken'
            ImplantHeader = Get-ImplantHeaderValue $f $v
            SourceFile    = $Path
            LineNumber    = $ln
            RawLine       = $line
        }
    } $MaxRecords $Prefilter
}
# HTTP.sys HTTPERR log -> records. Separate shape: one cs-uri (no stem/query split), plus s-reason / s-queuename.
# These requests may be rejected by HTTP.sys before they ever reach IIS or ASP.NET; do not treat them as W3C hits.
function ConvertFrom-HttpErrLogFile {
    param([string]$Path, [datetime]$Since = [datetime]::MinValue, [int]$MaxRecords = 1000000, $Prefilter)
    Invoke-W3CStream $Path $Since {
        param($f, $v, $ln, $line)
        [pscustomobject]@{
            TimestampUtc = ConvertTo-W3CTimestamp (Get-W3CValue $f $v 'date') (Get-W3CValue $f $v 'time')
            ClientIp     = Get-W3CValue $f $v 'c-ip'
            ServerIp     = Get-W3CValue $f $v 's-ip'
            HttpMethod   = Get-W3CValue $f $v 'cs-method'
            Uri          = Get-W3CValue $f $v 'cs-uri'
            HttpVersion  = Get-W3CValue $f $v 'cs-version'
            HttpStatus   = Get-W3CValue $f $v 'sc-status'
            Reason       = Get-W3CValue $f $v 's-reason'
            Queue        = Get-W3CValue $f $v 's-queuename'
            SourceFile   = $Path
            LineNumber   = $ln
            RawLine      = $line
        }
    } $MaxRecords $Prefilter
}
# OffSeq: older logs are often compressed. A .gz log and the .log entries of a .zip are read in memory, never unpacked to disk.
$script:LogExtensions = @('.log', '.gz', '.zip')
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
# A .zip becomes one item per .log entry, named "<zip>|<entry>" so Invoke-W3CStream can open it. Other files pass through.
function Expand-LogArchive($File) {
    if ($File.Extension -ne '.zip') { return $File }
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($File.FullName)
        foreach ($e in $zip.Entries) {
            if ($e.Name -like '*.log') { [pscustomobject]@{ Name = $e.Name; FullName = "$($File.FullName)|$($e.FullName)"; LastWriteTime = $e.LastWriteTime.LocalDateTime } }
        }
    } catch { $script:LogReadIssues.Add("$($File.Name): archive could not be opened ($($_.Exception.GetBaseException().Message))") }
    finally { if ($zip) { $zip.Dispose() } }
}

# ----------------------------------------------------------------- request normalization (bounded, non-destructive)
# Turn a raw URI stem/query into decoded forms plus structural feature flags the behavioural rules correlate on.
# Both the original and the decoded text are kept. Input length and decode depth are bounded; content is never executed.
$script:UrlMaxLen = 8192          # analyse at most this many characters of the stem and of the query
$script:UrlMaxDecodeDepth = 3     # stop after this many percent-decode passes (bounds double/triple encoding)

# Repeatedly percent-decode until stable or MaxDepth is reached. Malformed escapes are left as-is (never throws).
# Returns the final text, the number of passes, and every intermediate step (so encoded tokens are visible at any depth).
function Expand-PercentEncoding([string]$Text, [int]$MaxDepth) {
    if ($null -eq $Text) { $Text = '' }
    $steps = New-Object System.Collections.Generic.List[string]
    $steps.Add($Text)
    $cur = $Text; $depth = 0
    while ($depth -lt $MaxDepth) {
        $next = $null
        try { $next = [uri]::UnescapeDataString($cur) } catch { break }
        if ($next -eq $cur) { break }
        $cur = $next; $steps.Add($cur); $depth++
    }
    [pscustomobject]@{ Text = $cur; Depth = $depth; Steps = $steps }
}

function Get-UrlFeatures([string]$Stem, [string]$Query) {
    if ($null -eq $Stem)  { $Stem = '' }
    if ($null -eq $Query) { $Query = '' }
    if ($Stem.Length  -gt $UrlMaxLen) { $Stem  = $Stem.Substring(0, $UrlMaxLen) }
    if ($Query.Length -gt $UrlMaxLen) { $Query = $Query.Substring(0, $UrlMaxLen) }

    $ds = Expand-PercentEncoding $Stem  $UrlMaxDecodeDepth
    $dq = Expand-PercentEncoding $Query $UrlMaxDecodeDepth
    $decStem = $ds.Text; $decQuery = $dq.Text
    $decBoth = $decStem + '?' + $decQuery
    $maxDepth = [math]::Max($ds.Depth, $dq.Depth)
    # Every decode step, lower-cased: lets us see an encoded token (%5c, %2f, ...) at whatever depth it appears.
    $allLower = ((@($ds.Steps) + @($dq.Steps)) -join ' ').ToLowerInvariant()

    # Unicode characters to look for in the DECODED text, built from code points so the source stays ASCII.
    $uQuoteL = [char]0x201C; $uQuoteR = [char]0x201D; $uFull = [char]0xFF02
    $uLine = [char]0x2028;  $uPara = [char]0x2029;  $uNel = [char]0x85

    [pscustomobject]@{
        StemRaw              = $Stem
        QueryRaw             = $Query
        StemDecoded          = $decStem
        QueryDecoded         = $decQuery
        DecodedLower         = $decBoth.ToLowerInvariant()
        DecodeDepth          = $maxDepth
        DoubleEncoded        = ($maxDepth -ge 2)
        HasEncodedBackslash  = ($allLower -match '%5c')
        HasEncodedSlash      = ($allLower -match '%2f')
        HasEncodedHash       = ($allLower -match '%23')
        HasEncodedSpace      = ($allLower -match '%20') -or $Query.Contains('+')
        # %uXXXX is left as is by the decoder, so it is matched in the encoded steps; mojibake in the decoded text.
        HasUnicodeQuote      = $decBoth.Contains($uQuoteL) -or $decBoth.Contains($uQuoteR) -or $decBoth.Contains($uFull) -or ($allLower -match '%u(?:201[cd]|ff02)') -or @($MojibakeQuotes | Where-Object { $decBoth.Contains($_) }).Count -gt 0
        HasUnicodeLineSep    = $decBoth.Contains($uLine) -or $decBoth.Contains($uPara) -or $decBoth.Contains($uNel) -or ($allLower -match '%u(?:202[89]|0085)') -or @($MojibakeLineSeps | Where-Object { $decBoth.Contains($_) }).Count -gt 0
        HasTraversal         = ($decBoth -match '\.\.[ \t]*[\\/]')   # ..%20/ too (a GitHub PoC, HoneyLabs)
        HasRepeatedTraversal = ([regex]::Matches($decBoth, '\.\.[ \t]*[\\/]').Count -ge 2)
        HasCookieless        = ($Stem -match '\([A-Za-z]\(')
        HasRepeatedSep       = ($allLower -match '(?:[\\/]|%2f|%5c){4,}')
    }
}

# ----------------------------------------------------------------- behavioural NemesIIS rules (NEM-HTTP-*)
# Each rule looks for a COMBINATION of indicators in a normalized request, never a single generic keyword, so ordinary
# ASP.NET traffic does not trip them. Rules return matched-indicator labels; they never claim successful execution.
# HTTP status is deliberately NOT an indicator (an attempt is not a compromise). Regex runs under a time budget.
# Each rule's Test receives one context object: .Record (the parsed request) and .Features (Get-UrlFeatures output).
$script:RxTimeout = [timespan]::FromSeconds(2)
function Test-RxTimed([string]$Text, [string]$Pattern) {
    if (-not $Text) { return $false }
    try { return [regex]::IsMatch($Text, $Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase, $RxTimeout) }
    catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { return $false }  # pathological input: fail closed
}
# Response-object tokens (literal, lower-case) counted by NEM-HTTP-002.
$script:RespTokens = @('httpcontext.current.response', 'response.headers', 'response.write', 'response.flush',
    'response.end', 'response.addheader', 'response.appendheader', 'response.clear')
# Indicator-like words live in these variables, not inside the rule script blocks. Windows logs each rule block as its
# own PowerShell event (4104), and a block that holds such a word would be reported by the next hunt as attacker code.
$script:RespContextRx = 'response\.write|response\.addheader|response\.appendheader|x-nemesiis|x-marker'   # NEM-HTTP-003
# NEM-HTTP-007 tool names: Nemesis-Killworld-Go and NemesIIS-Killworld-Go/1.0, nemesiis-cve-2026-142748-weaponized
# (community, Rapid7), nemesiis-exec (360), nemesiis-go, nemesiis-cve-2026-142748-poc, nemesiis-9619, Sploitus.agency/1.0
# (HoneyLabs), iis-scan/1.0 (Lupovis, the WinHost crew's scanner). Most NemesIIS tools name themselves nemesis- or nemesiis-.
$script:ScannerUaRx = '\bnemesii?s-|sploitus\.agency|\biis-scan/'

$script:NemRules = @(
    @{ Id = 'NEM-HTTP-001'; Title = 'VB.NET compilation injection'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $f = $c.Features; $d = $f.DecodedLower; $ind = @()
           if (Test-RxTimed $d '#if\b|#const\b|#externalsource')                          { $ind += 'vb-conditional-compile' }
           if (Test-RxTimed $d 'shared\s+sub\s+new|\bsub\s+new\b')                          { $ind += 'shared-sub-new' }
           if ($f.HasUnicodeLineSep -or $f.HasUnicodeQuote)                                 { $ind += 'unicode-control' }
           if (Test-RxTimed $d 'winsxs|temporary asp\.net files|app_code|/default\.aspx|/logon\.aspx') { $ind += 'aspnet-compile-path' }
           if ($f.HasTraversal -or $f.HasCookieless -or $f.DoubleEncoded)                   { $ind += 'evasion-structure' }
           $anchored = ($ind -contains 'vb-conditional-compile') -or ($ind -contains 'shared-sub-new')
           if ($anchored -and $ind.Count -ge 2) { $ind } else { @() }
       } }
    @{ Id = 'NEM-HTTP-002'; Title = 'HTTP response manipulation'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $ind = @(); foreach ($t in $RespTokens) { if ($c.Features.DecodedLower.Contains($t)) { $ind += $t } }
           if ($ind.Count -ge 2) { $ind } else { @() }   # >=2 distinct response calls; one alone is ordinary app code
       } }
    @{ Id = 'NEM-HTTP-003'; Title = 'Calculated-output execution check'; Severity = 'High'; EvidenceType = 'ExploitationAttempt'; Confidence = 'High'
       Test = {
           param($c)
           $d = $c.Features.DecodedLower
           $ctx = Test-RxTimed $d $RespContextRx
           $arith = Test-RxTimed $d '\d{3,}\s*[-+*]\s*\d+'   # big arithmetic written to the response; value not evaluated
           if ($ctx -and $arith) { @('response-context', 'calculated-output') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-004'; Title = 'Cookieless traversal'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $f = $c.Features
           if ($f.HasCookieless -and ($f.HasTraversal -or $f.HasRepeatedTraversal -or $f.HasEncodedBackslash -or $f.HasEncodedSlash -or $f.HasRepeatedSep)) {
               @('cookieless', 'encoded-traversal')
           } else { @() }
       } }
    @{ Id = 'NEM-HTTP-005'; Title = 'Suspicious ASP.NET target variation'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $f = $c.Features; $d = $f.DecodedLower; $ind = @()
           if (Test-RxTimed $d 'winsxs')                                                    { $ind += 'winsxs' }
           if (Test-RxTimed $d '\bx86\b|amd64|wow64')                                        { $ind += 'arch-variant' }
           if (Test-RxTimed $d '/default\.aspx|/logon\.aspx|\.ashx|\.asmx|app_code|temporary asp\.net files') { $ind += 'aspnet-target' }
           if ($f.HasRepeatedSep -or $f.HasRepeatedTraversal)                               { $ind += 'repeated-separators' }
           if (Test-RxTimed $d 'public\s+class|imports\s+system|\bsub\s+new\b|<%@|<%=')      { $ind += 'vb-source' }
           if ($ind.Count -ge 3) { $ind } else { @() }   # combination of >=3 keeps normal apps quiet
       } }
    @{ Id = 'NEM-HTTP-006'; Title = 'Dynamic response-marker header'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $d = $c.Features.DecodedLower
           $hdr = Test-RxTimed $d 'response\.(addheader|appendheader|headers)'
           $marker = Test-RxTimed $d 'x-[a-z0-9][a-z0-9-]{1,30}'   # a custom response marker header, any value (not hardcoded)
           if ($hdr -and $marker) { @('response-header-set', 'custom-marker-header') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-007'; Title = 'Community-reported scanner User-Agent'; Severity = 'Info'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Low'
       Test = {
           param($c)
           $ua = ''
           if ($c.Record.PSObject.Properties['UserAgent']) { $ua = ([string]$c.Record.UserAgent).ToLowerInvariant().Replace('+', ' ') }
           # Community-observed only; User-Agents are trivially spoofed, so Low confidence and never used for attribution.
           if (Test-RxTimed $ua $ScannerUaRx) { @('scanner-user-agent') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-008'; Title = 'Exploit or implant header logged (N-able, 360, HoneyLabs)'; Severity = 'High'; EvidenceType = 'PostExploitationActivity'; Confidence = 'Moderate'
       Test = {
           param($c)
           # Only when the site logs that request header as a custom field; any value counts, it is never shown.
           $h = ''
           if ($c.Record.PSObject.Properties['ImplantHeader']) { $h = [string]$c.Record.ImplantHeader }
           if ($h) { @('implant-header') } else { @() }
       } }
)

# Run every rule over one normalized request record; emit a match object per rule that fires.
function Invoke-NemRules($Record) {
    $stem  = if ($Record.PSObject.Properties['UriStem'])  { [string]$Record.UriStem }  else { '' }
    $query = if ($Record.PSObject.Properties['UriQuery']) { [string]$Record.UriQuery } else { '' }
    $c = [pscustomobject]@{ Record = $Record; Features = (Get-UrlFeatures $stem $query) }
    foreach ($rule in $NemRules) {
        $ind = & $rule.Test $c
        if ($ind -and @($ind).Count -gt 0) {
            [pscustomobject]@{
                RuleId            = $rule.Id
                Title             = $rule.Title
                Severity          = $rule.Severity
                EvidenceType      = $rule.EvidenceType
                Confidence        = $rule.Confidence
                MatchedIndicators = @($ind)
            }
        }
    }
}

# ----------------------------------------------------------------- log scan (single structured pass over IIS/HTTPERR)
# Raw-line patterns reported in section 6 (name -> severity + regex). Severities are preserved from the original design.
$script:LogPatterns = [ordered]@{
    'Attacker IP (IoC)'                  = @{ Sev = 'High';   Rx = $IpRegex }
    'Unicode quotes / line separators'   = @{ Sev = 'High';   Rx = $QuoteRx }
    'WinSxS or aspnet_webadmin path (public PoC)' = @{ Sev = 'High'; Rx = 'winsxs.*\.as[hmp]x|aspnet_webadmin' }
    'Web shell request'                  = @{ Sev = 'High';   Rx = "/($WebShellNames)\.aspx" }
    'AntSword shell request ant.aspx (single vendor)' = @{ Sev = 'Medium'; Rx = "/($ReportedShellNames)\.aspx" }
    'Public PoC marker in the URL'       = @{ Sev = 'High';   Rx = 'x-vultriggered|hackedhacked' }   # Arctic Wolf; the first write-up's marker
    'Exploit probe path (Arctic Wolf)'   = @{ Sev = 'Medium'; Rx = '/(nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|Probe\.ashx|iisstart\.htm\.js)' }
    'VB source in the URL'               = @{ Sev = 'High';   Rx = 'Shared(\+|%20|\s)Sub(\+|%20|\s)New|HttpContext\.Current|__ctrl\b|AppContextSwitches|_useLegacyPathHandling' }
    'VB conditional compile in the URL' = @{ Sev = 'Medium'; Rx = '(#|%23)(If|Const|End(\+|%20)?If|ExternalSource)(?![a-z])' }
    'Command output read-back o_xxxxxx.txt' = @{ Sev = 'High'; Rx = '/o_[a-z0-9]{6}\.txt' }
    'Command in parameter c'             = @{ Sev = 'Medium'; Rx = '(?<=[\s&])c=(cmd|whoami|powershell|pwsh|certutil|ipconfig|systeminfo|tasklist|netstat|hostname)(\.exe)?(\+|%20|&|\s|$)' }   # HoneyLabs
    'NemesIIS tool user agent'           = @{ Sev = 'Medium'; Rx = 'nemesiis' }
    '"..." path segment (3+ dots)'       = @{ Sev = 'Medium'; Rx = '(/|%2f)\.{3,}(/|%2f|\\|%5c|\s)' }
    'URL stem of 250+ characters'        = @{ Sev = 'Medium'; Rx = '(?<=\s)/\S{249,}(?=\s)' }
    'Very long repeated character'       = @{ Sev = 'Medium'; Rx = '([^\s])\1{150,}' }
    'Cookieless session segment (S(..))' = @{ Sev = 'Medium'; Rx = '/\((S|A|F|X)\([^)\s]*\)\)' }
}
# Exploit-shape regex used to pull attacker-request lines into the per-IP summary (section 9). Built from the patterns
# above, so every line it matches also passes the pre-check below.
$script:ExploitRx = ('Unicode quotes / line separators', 'WinSxS or aspnet_webadmin path (public PoC)', 'Web shell request', 'Public PoC marker in the URL' | ForEach-Object { $LogPatterns[$_].Rx }) -join '|'

# Pre-check for the log pass (speed). Building a record and running every rule costs about a millisecond per line, so
# the pass first asks one cheap question: can ANY check match this line? .Url is tested on the URL fields only and
# covers everything the NEM-HTTP rules can fire on: each of them needs a percent-escape, a structural character or one
# of these words (the tests run every rule sample through it). .Line holds the raw-line patterns and the scanner
# User-Agents, compiled once. .Names is the set of staged file names (a set, not a regex: there can be thousands).
$script:RxOpt = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled'
$script:RuleUrlRx = [regex]::new('[%(#<\\]|\.\.|/{4,}|[^\x00-\x7F]|response|winsxs|x86|amd64|wow64|x-nemesiis|x-marker', $RxOpt)
$script:LogPatternRx = [ordered]@{}
foreach ($name in $LogPatterns.Keys) { $LogPatternRx[$name] = [regex]::new($LogPatterns[$name].Rx, $RxOpt) }
$script:PrefilterLineRx = [regex[]](@($LogPatternRx.Values) + [regex]::new($ScannerUaRx, $RxOpt))
function Get-LogPrefilter([string[]]$StagedNames) {
    $names = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($n in $StagedNames) { if ($n) { [void]$names.Add($n) } }
    if (-not $names.Count) { $names = $null }   # assigned, not $(if ...): a subexpression would unroll the set into a plain array
    [pscustomobject]@{ Url = $RuleUrlRx; Line = $PrefilterLineRx; Names = $names }
}
# True when the request path ends in one of the staged file names. IIS logs a space in the path as "+".
function Test-StagedRequest($Names, [string]$Url) {
    $q = $Url.IndexOf('?'); if ($q -ge 0) { $Url = $Url.Substring(0, $q) }
    $leaf = $Url.Substring($Url.LastIndexOf('/') + 1)
    [bool]($leaf -and ($Names.Contains($leaf) -or $Names.Contains($leaf.Replace('+', ' '))))
}

# One pass over every log file: each file is read once, then every line that passes the pre-check feeds the raw-line
# patterns, the attacker-IP summary, the staged-file read-back check and the behavioural NEM-HTTP rules. Emits findings
# through Add-Finding and collects one enriched record per suspicious request (for correlation). $Staged is the web-root
# file list from the caller. Each rule lists at most $MaxRuleFindings hits and counts the rest; the rules never stop running.
function Invoke-IisLogScan {
    param([object[]]$Files, [datetime]$Since, [object[]]$Staged, [int]$MaxRuleFindings = 200, [int]$MaxSuspicious = 50000)
    $pre = Get-LogPrefilter @($Staged | Where-Object { $_ } | ForEach-Object { [string]$_.Name })
    $patCount = @{}; $patHits = @{}; $stats = @{}; $noBytes = $false; $ruleHits = @{}; $ruleMeta = @{}; $notCorrelated = 0
    $suspicious = New-Object System.Collections.Generic.List[object]
    foreach ($lf in $Files) {
        $isErr = ($lf.Name -like 'httperr*')
        $records = if ($isErr) { ConvertFrom-HttpErrLogFile $lf.FullName $Since -Prefilter $pre } else { ConvertFrom-W3CLogFile $lf.FullName $Since -Prefilter $pre }
        foreach ($rec in $records) {
            $raw = [string]$rec.RawLine
            $ts = if ($rec.TimestampUtc) { $rec.TimestampUtc.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            $hitPat = New-Object System.Collections.Generic.List[string]
            $hitRule = New-Object System.Collections.Generic.List[string]
            $hitSev = New-Object System.Collections.Generic.List[string]
            # (a) raw-line patterns (section 6): count per pattern, keep the first five lines
            foreach ($name in $LogPatternRx.Keys) {
                if ($LogPatternRx[$name].IsMatch($raw)) {
                    if (-not $patCount.ContainsKey($name)) { $patCount[$name] = 0; $patHits[$name] = New-Object System.Collections.Generic.List[string] }
                    $patCount[$name]++
                    if ($patHits[$name].Count -lt 5) {
                        $ln = $raw; if ($ln.Length -gt 400) { $ln = $ln.Substring(0, 400) + '...' }
                        $patHits[$name].Add("$(Split-Path $rec.SourceFile -Leaf):$($rec.LineNumber) $ln")
                    }
                }
            }
            # normalized fields (W3C and HTTPERR differ)
            if ($isErr) {
                $ip = [string]$rec.ClientIp; $stem = ([string]$rec.Uri -split '\?', 2)[0]
                $query = if ([string]$rec.Uri -match '\?') { ([string]$rec.Uri -split '\?', 2)[1] } else { '' }
                $status = [string]$rec.HttpStatus; $bytes = 0; $site = ''
                $ruleRec = [pscustomobject]@{ UriStem = $stem; UriQuery = $query; UserAgent = ''; HttpStatus = $status }
            } else {
                $ip = [string]$rec.ClientIp; $stem = [string]$rec.UriStem; $status = [string]$rec.HttpStatus
                $bytes = 0; [void][long]::TryParse([string]$rec.BytesSent, [ref]$bytes)
                if ([string]$rec.BytesSent -eq '') { $noBytes = $true }
                $site = [string]$rec.SiteId; $ruleRec = $rec
            }
            # (b) staged-file read-back (section 9e)
            if ($null -ne $pre.Names -and $status -eq '200' -and (Test-StagedRequest $pre.Names $stem)) {
                Add-Finding 'Possible staged-file download' 'High' "$ip GET $stem (HTTP 200, $bytes bytes) $ts. A staged file was served over HTTP; confirm whether it held sensitive data." -EvidenceType PotentialDataExfiltration -Extra @{ SourceIP = $ip; SourceFile = (Split-Path $rec.SourceFile -Leaf); SourceLineNumber = $rec.LineNumber; HttpMethod = [string]$rec.HttpMethod; HttpStatus = $status; TimestampUTC = $ts }
                $hitPat.Add('staged-download'); $hitSev.Add('High')
            }
            # (c) attacker-IP / exploit-request summary (section 9)
            if (($ip -match "^$IpRegex$") -or ($raw -match $ExploitRx)) {
                if (-not $stats.ContainsKey($ip)) { $stats[$ip] = [pscustomobject]@{ IP = $ip; Requests = 0; Bytes = 0; OK = 0; First = ''; Last = ''; Uris = @{} } }
                $sx = $stats[$ip]; $sx.Requests++; $sx.Bytes += $bytes; if ($status -eq '200') { $sx.OK++ }
                # earliest and latest by value: files are read in folder order, not in time order
                if ($ts) {
                    if (-not $sx.First -or [string]::CompareOrdinal($ts, $sx.First) -lt 0) { $sx.First = $ts }
                    if ([string]::CompareOrdinal($ts, $sx.Last) -gt 0) { $sx.Last = $ts }
                }
                if ($sx.Uris.Count -lt 5) { $sx.Uris[$stem] = $true }
                $hitPat.Add('attacker-request'); $hitSev.Add('Medium')
            }
            # (d) behavioural rules: always evaluated. A rule that fires a lot (scanner noise) must not switch off the others.
            foreach ($m in Invoke-NemRules $ruleRec) {
                $hitPat.Add($m.RuleId); $hitRule.Add($m.RuleId); $hitSev.Add($m.Severity)
                $ruleHits[$m.RuleId] = 1 + [int]$ruleHits[$m.RuleId]; $ruleMeta[$m.RuleId] = $m
                if ($ruleHits[$m.RuleId] -gt $MaxRuleFindings) { continue }   # counted, reported as one summary line below
                $snip = $stem; if ($query) { $snip += '?' + $query }
                if ($snip.Length -gt 300) { $snip = $snip.Substring(0, 300) + '...' }
                Add-Finding ("IIS rule {0}: {1}" -f $m.RuleId, $m.Title) $m.Severity ("{0} {1} HTTP {2} [{3}] {4}:{5} {6}" -f $ts, $ip, $status, ($m.MatchedIndicators -join ','), (Split-Path $rec.SourceFile -Leaf), $rec.LineNumber, $snip) -EvidenceType $m.EvidenceType -Confidence $m.Confidence -RuleId $m.RuleId -Extra @{ SourceIP = $ip; SourceFile = (Split-Path $rec.SourceFile -Leaf); SourceLineNumber = $rec.LineNumber; HttpMethod = [string]$rec.HttpMethod; HttpStatus = $status; MatchedIndicators = $m.MatchedIndicators; TimestampUTC = $ts }
            }
            # one enriched suspicious record per request, for correlation (bounded: a flood must not exhaust memory)
            if ($hitPat.Count -gt 0) {
                if ($suspicious.Count -ge $MaxSuspicious) { $notCorrelated++; continue }
                $sev = 'High', 'Medium', 'Info' | Where-Object { $hitSev -contains $_ } | Select-Object -First 1
                if (-not $sev) { $sev = 'Info' }
                $suspicious.Add([pscustomobject]@{
                        TimestampUtc = $rec.TimestampUtc; ClientIp = $ip; SiteId = $site; UriStem = $stem
                        HttpStatus = $status; SourceFile = $rec.SourceFile; LineNumber = $rec.LineNumber
                        Patterns = @($hitPat); RuleIds = @($hitRule); Severity = $sev
                    })
            }
        }
    }
    foreach ($id in ($ruleHits.Keys | Sort-Object)) {
        $more = $ruleHits[$id] - $MaxRuleFindings
        if ($more -gt 0) {
            $m = $ruleMeta[$id]
            Add-Finding ("IIS rule {0}: {1}" -f $id, $m.Title) $m.Severity "$more more matching request(s) not listed (the report lists the first $MaxRuleFindings per rule)." -EvidenceType $m.EvidenceType -Confidence $m.Confidence -RuleId $id
        }
    }
    if ($notCorrelated) { Add-Finding 'Request correlation' 'Info' "Correlation used the first $MaxSuspicious suspicious requests; $notCorrelated more were left out of the correlation step only." }
    foreach ($name in $LogPatterns.Keys) {
        if (-not $patCount.ContainsKey($name)) { continue }
        Add-Finding "IIS log: $name" $LogPatterns[$name].Sev "$($patCount[$name]) line(s). First hits:"
        foreach ($h in $patHits[$name]) { Add-Finding "IIS log: $name" $LogPatterns[$name].Sev $h }
    }
    foreach ($s in $stats.Values | Sort-Object Bytes -Descending) {
        Add-Finding 'Attacker-IP / exploit requests in IIS logs' 'Medium' ("{0}: {1} request(s), {2} with HTTP 200, {3:N0} bytes in responses, {4} -> {5}, URIs: {6}. A 200 shows a response was sent, not that code ran." -f $s.IP, $s.Requests, $s.OK, $s.Bytes, $s.First, $s.Last, ($s.Uris.Keys -join ' ')) -EvidenceType ExploitationAttempt -Extra @{ SourceIP = $s.IP }
    }
    if ($noBytes) { Add-Finding 'IIS logging' 'Info' 'sc-bytes is not logged on some sites, so response sizes are unknown. Enable "Bytes Sent (sc-bytes)" in IIS Logging fields.' }
    $script:SuspiciousRequests = $suspicious
    , $suspicious
}

# ----------------------------------------------------------------- correlation (NEM-CORR-001, deterministic)
# Group suspicious requests by site + client IP, then split each group into clusters no more than $WindowMinutes apart.
# A cluster of two or more requests is reported as one related sequence. Close timing is correlation, never proof of cause.
function Publish-Correlation($Cluster, $ProcessSignals, $WindowMinutes) {
    $c = [object[]]$Cluster   # not @($Cluster): the unary array operator throws on List[object] in Windows PowerShell 5.1
    if ($c.Count -lt 2) { return }
    $ft = @($c | ForEach-Object { $_.TimestampUtc } | Where-Object { $_ } | Sort-Object)
    $first = if ($ft) { $ft[0].ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } else { 'unknown' }
    $last = if ($ft) { $ft[-1].ToString('yyyy-MM-dd HH:mm:ss') + 'Z' } else { 'unknown' }
    $patterns = @($c | ForEach-Object { $_.Patterns } | Where-Object { $_ } | Sort-Object -Unique)
    $rules = @($c | ForEach-Object { $_.RuleIds } | Where-Object { $_ } | Sort-Object -Unique)
    $statusDist = (@($c | Group-Object HttpStatus | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" })) -join ','
    $refs = (@($c | ForEach-Object { "$(Split-Path $_.SourceFile -Leaf):$($_.LineNumber)" } | Select-Object -Unique -First 5)) -join ' '
    $sev = 'High', 'Medium', 'Info' | Where-Object { @($c.Severity) -contains $_ } | Select-Object -First 1
    if (-not $sev) { $sev = 'Medium' }
    $conf = if ($rules.Count -ge 2) { 'High' } else { 'Moderate' }
    $telem = ''
    if ($ProcessSignals -and $ft) {
        $lo = $ft[0].AddMinutes(-$WindowMinutes); $hi = $ft[-1].AddMinutes($WindowMinutes)
        $near = @($ProcessSignals | Where-Object { $_.TimeUtc -and $_.TimeUtc -ge $lo -and $_.TimeUtc -le $hi })
        if ($near.Count) { $telem = ' Host process activity in the same window: ' + ((@($near | ForEach-Object { $_.Image } | Sort-Object -Unique)) -join ', ') + ' (timing overlap only; not proof this request caused it).' }
    }
    $sitePart = if ($c[0].SiteId) { " (site $($c[0].SiteId))" } else { '' }
    Add-Finding 'Related exploitation sequence' $sev ("NEM-CORR-001: {0}{1} made {2} suspicious request(s) {3} -> {4}. Patterns: {5}. HTTP status: {6}. Evidence: {7}.{8} Correlated by client IP within a {9}-minute window; timing is not proof of causation, and in-process execution can leave no child process." -f $c[0].ClientIp, $sitePart, $c.Count, $first, $last, ($patterns -join ','), $statusDist, $refs, $telem, $WindowMinutes) -EvidenceType ExploitationAttempt -Confidence $conf -RuleId 'NEM-CORR-001' -Extra @{ CorrelationId = ('CORR-' + (Get-ShortHash ("$($c[0].ClientIp)|$first"))); SourceIP = $c[0].ClientIp }
}
function Invoke-RequestCorrelation {
    param([object[]]$Records, [int]$WindowMinutes = 15, [object[]]$ProcessSignals)
    $recs = @($Records | Where-Object { $_ })
    if ($recs.Count -eq 0) { return }
    $win = [timespan]::FromMinutes($WindowMinutes)
    $groups = @{}
    foreach ($r in $recs) {
        $key = "$($r.SiteId)|$($r.ClientIp)"
        if (-not $groups.ContainsKey($key)) { $groups[$key] = New-Object System.Collections.Generic.List[object] }
        $groups[$key].Add($r)
    }
    foreach ($key in $groups.Keys) {
        $items = @($groups[$key] | Sort-Object @{ Expression = { if ($_.TimestampUtc) { $_.TimestampUtc } else { [datetime]::MinValue } } }, LineNumber)
        $cluster = New-Object System.Collections.Generic.List[object]
        $prev = $null
        foreach ($it in $items) {
            if ($cluster.Count -gt 0 -and $it.TimestampUtc -and $prev -and (($it.TimestampUtc - $prev) -gt $win)) {
                Publish-Correlation $cluster $ProcessSignals $WindowMinutes
                $cluster = New-Object System.Collections.Generic.List[object]
            }
            $cluster.Add($it); if ($it.TimestampUtc) { $prev = $it.TimestampUtc }
        }
        Publish-Correlation $cluster $ProcessSignals $WindowMinutes
    }
}

# ----------------------------------------------------------------- helpers
$script:MaxFindings = 20000       # output cap backstop; normal runs produce a few hundred findings
$script:FindingsTruncated = $false
$Findings = New-Object System.Collections.Generic.List[object]
function Add-Finding {
    param(
        [string]$Check,
        [ValidateSet('High','Medium','Info')][string]$Severity,
        [string]$Detail,
        [ValidateSet('Exposure','ExploitationAttempt','PotentialExecutionArtifact','PostExploitationActivity','Persistence','PotentialDataExfiltration','ConfirmedArtifact','CoverageGap','Context')][string]$EvidenceType,
        [ValidateSet('Low','Moderate','High')][string]$Confidence,
        [string]$RuleId,
        [hashtable]$Extra
    )
    if (Test-FindingDropped $Findings.Count $Severity $script:MaxFindings) {
        if (-not $script:FindingsTruncated) { $script:FindingsTruncated = $true; Write-Host "  [Info] Output cap reached ($script:MaxFindings findings); further non-High findings are suppressed." -ForegroundColor DarkYellow }
        return
    }
    if (-not $EvidenceType) { $EvidenceType = Get-DefaultEvidenceType $Check $Severity }
    if (-not $Confidence) { $Confidence = @{ High = 'High'; Medium = 'Moderate'; Info = 'Low' }[$Severity] }
    $x = if ($Extra) { $Extra } else { @{} }
    $reco = if ($x.ContainsKey('RecommendedAction')) { [string]$x['RecommendedAction'] } else { Get-RecommendedAction $EvidenceType }
    $mi = if ($x.ContainsKey('MatchedIndicators')) { (@($x['MatchedIndicators']) -join ',') } else { '' }
    $Findings.Add([pscustomobject]@{
            Severity = $Severity; Check = $Check; Detail = $Detail; EvidenceType = $EvidenceType; Confidence = $Confidence; RuleId = $RuleId
            TimestampUTC = [string]$x['TimestampUTC']; SourceFile = [string]$x['SourceFile']; SourceLineNumber = [string]$x['SourceLineNumber']
            SourceIP = [string]$x['SourceIP']; HttpMethod = [string]$x['HttpMethod']; HttpStatus = [string]$x['HttpStatus']
            MatchedIndicators = $mi; CorrelationId = [string]$x['CorrelationId']; RecommendedAction = $reco
            Host = $env:COMPUTERNAME; Tool = 'Valystrum NemesIIS Hunt'
        })
    $color = @{ High = 'Red'; Medium = 'Yellow'; Info = 'Gray' }[$Severity]
    Write-Host ("  [{0}] {1}: {2}" -f $Severity, $Check, $Detail) -ForegroundColor $color
}
function Write-Section([string]$Title) { Write-Host "`n=== $Title ===" -ForegroundColor Cyan }

# --- Telemetry coverage (section 12): record what could and could not be inspected, one distinct state per source.
$script:Coverage = [ordered]@{}
# -Optional marks a source that many healthy servers do not have (Sysmon, Defender, ...): see Test-CoverageGap.
function Set-Coverage([string]$Source, [string]$State, [string]$Detail = '', [switch]$Optional) {
    if ($script:CoverageStates -notcontains $State) { $State = 'Read failed' }
    $script:Coverage[$Source] = [pscustomobject]@{ Source = $Source; State = $State; Detail = $Detail; Gap = (Test-CoverageGap $State ([bool]$Optional)) }
}
# Probe one event log cheaply (list it, then peek a single in-window event) and classify it without reading the whole log.
function Get-LogState([string]$LogName, [int[]]$Ids) {
    try { $info = Get-WinEvent -ListLog $LogName -ErrorAction Stop }
    catch { return [pscustomobject]@{ State = (Get-CoverageStateFromError $_.Exception.Message); Detail = $LogName } }
    if (-not $info.IsEnabled) { return [pscustomobject]@{ State = 'Not configured'; Detail = 'log disabled' } }
    $fh = @{ LogName = $LogName; StartTime = $Since }; if ($Ids) { $fh['Id'] = $Ids }
    try { $peek = @(Get-WinEvent -FilterHashtable $fh -MaxEvents 1 -ErrorAction Stop) }
    catch { return [pscustomobject]@{ State = (Get-CoverageStateFromError $_.Exception.Message); Detail = '' } }
    if ($peek.Count) { [pscustomobject]@{ State = 'Successfully inspected'; Detail = '' } }
    else { [pscustomobject]@{ State = 'No relevant events'; Detail = '' } }
}

# Safe Get-WinEvent: never passes a null StartTime, never throws on "no events" / missing log.
function Get-Evt {
    param([string]$LogName, [int[]]$Id, [datetime]$EndTime)
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Id) { $filter['Id'] = $Id }
    if ($EndTime) { $filter['EndTime'] = $EndTime }
    try { Get-WinEvent -FilterHashtable $filter -ErrorAction Stop }
    catch {
        $m = $_.Exception.Message
        if ($m -match 'No events were found') { return }
        if ($m -match 'There is not an event log|could not be found|does not exist') { Write-Host "  (log not present: $LogName)" -ForegroundColor DarkGray; return }
        Write-Host "  (could not read $LogName $($Id -join ','): $m)" -ForegroundColor DarkGray
    }
}
# Event fields by name (works on every OS version, no Properties[n] index guessing)
function Get-EvtData($Evt) {
    $d = @{}
    try { foreach ($n in ([xml]$Evt.ToXml()).Event.EventData.Data) { if ($n.Name) { $d[$n.Name] = [string]$n.'#text' } } } catch {}
    $d
}
function Get-ExePath([string]$CommandLine) {
    if (-not $CommandLine) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
    if ($c.StartsWith('"')) { return $c.Split('"')[1] }
    if ($c -match '^(.+?\.(exe|dll|bat|cmd|ps1))') { return $Matches[1] }
    return $null
}

Write-Host "Valystrum NemesIIS Hunt v$ScriptVersion - Copyright (c) 2026 Valystrum and contributors - MIT License" -ForegroundColor Cyan
Write-Host "NemesIIS (CVE-2026-142748) hunt on $env:COMPUTERNAME - window $($Since.ToString('yyyy-MM-dd')) to now" -ForegroundColor Cyan
if ($PrivateIocFile) {
    $privateHashes = @(Read-PrivateIocFile $PrivateIocFile)
    foreach ($h in $privateHashes) { $IocHashes[$h] = 'private indicator' }
    Add-Finding 'Private indicators' 'Info' "$($privateHashes.Count) private SHA-256 indicator(s) loaded from $(Split-Path -Leaf $PrivateIocFile)"
}

if (-not $OnlyIisLogs) {   # sections 1-8 are host inspection; -OnlyIisLogs analyses collected logs only
# ================================================================= 1. Patch status
Write-Section '1. Patch status'
$os = Get-CimInstance Win32_OperatingSystem
Add-Finding 'Patch' 'Info' "OS: $($os.Caption) build $($os.BuildNumber)"
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) { Add-Finding 'Patch' 'Info' ".NET Framework 4.x: version $($ndp.Version), release $($ndp.Release)" }
if ($os.Caption -match 'Server 2012') {
    Add-Finding 'Patch' 'High' "$($os.Caption): Microsoft lists no fix for Windows Server 2012 / 2012 R2. Isolate it from untrusted networks and migrate (Field Effect, Acronis)."
}
# CVE-2026-105519 is a separate IIS bug with its own out-of-band Windows update (MSRC: exploited; needs Forms authentication with path-based access rules).
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$needUbr = Get-FixedOsRevision ([int]$os.BuildNumber) ($os.ProductType -ne 1)
if ($needUbr -and $null -ne $ubr) {
    if ([int]$ubr -ge $needUbr) { Add-Finding 'Patch' 'Info' "Windows $($os.BuildNumber).$ubr is at or above the CVE-2026-105519 fix ($($os.BuildNumber).$needUbr).$(if ([int]$os.BuildNumber -ne 14393) { ' That update also includes the CVE-2026-145705 (IIS2Bleed) fix.' })" }
    else { Add-Finding 'Patch' 'Medium' "Windows $($os.BuildNumber).$ubr is BELOW the CVE-2026-105519 fix ($($os.BuildNumber).$needUbr): install the December 10 out-of-band Windows update. This is a separate IIS bug, exploitable when an app uses Forms authentication with path-based access rules." }
}
# The file build is authoritative. Some fix KBs never show in the installed-update list (Field Effect).
$buildOk = $null
foreach ($fw in 'Framework64', 'Framework') {
    foreach ($ver in 'v4.0.30319', 'v2.0.50727') {
        $sw = "$env:windir\Microsoft.NET\$fw\$ver\System.Web.dll"
        if (-not (Test-Path -LiteralPath $sw)) { continue }
        $have = Get-FileBuild (Get-Item -LiteralPath $sw).VersionInfo
        $need = if ($ver -eq 'v2.0.50727') { Get-FixedWebBuild35 ([int]$os.BuildNumber) } elseif ($ndp.Release) { Get-FixedWebBuild ([int]$ndp.Release) }
        if (-not $need) { Add-Finding 'Patch' 'Info' "$fw $ver System.Web.dll $have (no fixed build known for this release)"; continue }
        if ($have -ge $need) { Add-Finding 'Patch' 'Info' "$fw $ver System.Web.dll $have is at or above the fixed build $need"; if ($null -eq $buildOk) { $buildOk = $true } }
        else { Add-Finding 'Patch' 'High' "$fw $ver System.Web.dll $have is BELOW the fixed build ${need}: the December 2026 .NET update is missing"; $buildOk = $false }
    }
}
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$installedFix = @($hotfixes | Where-Object { $FixKBs.ContainsKey($_.HotFixID) })
if ($installedFix.Count) {
    foreach ($h in $installedFix) { Add-Finding 'Patch' 'Info' "Fix installed: $($h.HotFixID) ($($FixKBs[$h.HotFixID])) on $($h.InstalledOn)" }
} else {
    $recent = ($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since } | ForEach-Object { $_.HotFixID }) -join ', '
    $sev = if ($buildOk -eq $true) { 'Info' } else { 'Medium' }
    Add-Finding 'Patch' $sev "No Dec-2026 .NET fix KB found in the installed-update list ($($FixKBs.Keys -join ', ')). Updates installed since $($Since.ToString('yyyy-MM-dd')): [$recent]. The System.Web.dll build above decides."
}
# An installed update does nothing until the restart: the old System.Web.dll stays loaded (Field Effect, Acronis, Huntress).
$pending = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
             'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') | Where-Object { Test-Path -LiteralPath $_ }
$afterBoot = @($installedFix | Where-Object { $_.InstalledOn -and $_.InstalledOn -gt $os.LastBootUpTime.Date })
if ($afterBoot) { Add-Finding 'Patch' 'High' "Fix $($afterBoot.HotFixID -join ', ') was installed after the last boot ($($os.LastBootUpTime)). The old System.Web.dll is still running: restart the server." }
elseif ($pending) { Add-Finding 'Patch' 'Medium' 'A restart is pending. If it belongs to the .NET update, the old System.Web.dll is still running: restart the server.' }
Add-Finding 'Patch' 'Info' "Last boot: $($os.LastBootUpTime). Compare it with the update install time."
Add-Finding 'Patch' 'Info' 'Also install the December Windows cumulative update (fixes the related HTTP.sys bug CVE-2026-145705 "IIS2Bleed", which can leak web.config including an explicit machineKey). Patching does not invalidate keys that already leaked: rotate them if the server was reachable over HTTP/2 or HTTP/3 before the update.'

# ================================================================= 2. Windows services
Write-Section '2. Windows services'
foreach ($e in Get-Evt -LogName 'System' -Id 7045) {
    $d = Get-EvtData $e
    $sev = if ("$($d['ImagePath'])" -match $SuspPath -or (Test-CmdIoc "$($d['ImagePath'])")) { 'High' } else { 'Medium' }
    Add-Finding 'New service (7045)' $sev ("{0} | {1} | {2} | start={3} | account={4}" -f $e.TimeCreated, $d['ServiceName'], $d['ImagePath'], $d['StartType'], $d['AccountName'])
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4697) {
    $d = Get-EvtData $e
    Add-Finding 'New service (4697)' 'Medium' ("{0} | {1} | {2} | by {3}" -f $e.TimeCreated, $d['ServiceName'], $d['ServiceFileName'], $d['SubjectUserName'])
}
foreach ($s in Get-CimInstance Win32_Service -ErrorAction SilentlyContinue) {
    $pn = [string]$s.PathName
    if (-not $pn) { continue }
    $fakeSvchost = ($pn -match '(\\|^"?)svchost\.exe') -and ($pn -notmatch '\\(System32|SysWOW64)\\svchost\.exe')   # anchored: SMSvcHost.exe is legitimate
    if ($fakeSvchost -or $pn -match $SuspPath -or (Test-CmdIoc $pn)) {
        Add-Finding 'Suspicious service' 'High' "$($s.Name) [$($s.State)/$($s.StartMode) as $($s.StartName)]: $pn"
    }
    $exe = Get-ExePath $pn
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
        if ($sig -and $sig.Status -ne 'Valid') { Add-Finding 'Unsigned service binary' 'Medium' "$($s.Name): $exe (signature: $($sig.Status))" }
        Test-FileIoc $exe "service $($s.Name):"
    }
}

# ================================================================= 3. Scheduled tasks, Run keys, Startup
Write-Section '3. Persistence: scheduled tasks, Run keys, Startup folder'
foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $acts = (@($t.Actions) | ForEach-Object { ("{0} {1}" -f $_.Execute, $_.Arguments).Trim() }) -join ' ; '
    $taskSev = Get-IocTaskSeverity $t.TaskName
    if ($taskSev) {
        Add-Finding 'Scheduled task (IoC name)' $taskSev "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts"
    } elseif ($acts -and ($acts -match $SuspPath -or (Test-CmdIoc $acts))) {
        Add-Finding 'Suspicious scheduled task' 'Medium' "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts"
    }
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4698) {
    $d = Get-EvtData $e
    Add-Finding 'Task created (4698)' 'Medium' ("{0} | {1} | by {2}" -f $e.TimeCreated, $d['TaskName'], $d['SubjectUserName'])
}
foreach ($e in Get-Evt -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id 106) {
    $d = Get-EvtData $e
    Add-Finding 'Task registered (106)' 'Info' ("{0} | {1} | by {2}" -f $e.TimeCreated, $d['TaskName'], $d['UserContext'])
}

$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
             'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
             'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
# Every loaded user hive, incl. app-pool identities (only loaded while that app pool runs)
foreach ($u in Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue) {
    if ($u.PSChildName -notmatch '_Classes$') {
        $runKeys += "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "Registry::HKEY_USERS\$($u.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
}
$psProps = 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider'
foreach ($k in $runKeys) {
    if (-not (Test-Path -LiteralPath $k)) { continue }
    $item = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $item) { continue }
    foreach ($p in $item.PSObject.Properties) {
        if ($psProps -contains $p.Name) { continue }
        $v = [string]$p.Value
        if ($p.Name -in $RunKeyIocNames) { Add-Finding 'Run key (IoC name)' 'High' "$k : $($p.Name) = $v" -Confidence Moderate -RuleId 'NEM-PERSIST-001' }
        elseif ($v -match $SuspPath -or (Test-CmdIoc $v)) { Add-Finding 'Suspicious Run key' 'Medium' "$k : $($p.Name) = $v" }
    }
}
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
    @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
foreach ($startup in $startupDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $startup -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -in 'WinComponent.lnk', 'MicrosoftEdgeUpdate.cmd' -or $f.Name -match '^[0-9a-f]{8}_svc\.cmd$') { Add-Finding 'Startup item (IoC)' 'High' "$($f.FullName) ($($f.LastWriteTime))" }
        elseif ($f.LastWriteTime -ge $Since) { Add-Finding 'New Startup item' 'Medium' "$($f.FullName) ($($f.LastWriteTime))" }
    }
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4720) {
    $d = Get-EvtData $e
    $sev = if ($d['TargetUserName'] -match '^svc_iis') { 'High' } else { 'Medium' }   # Acronis: hidden admin created via GodPotato
    Add-Finding 'Local account created (4720)' $sev ("{0} | {1} | by {2}" -f $e.TimeCreated, $d['TargetUserName'], $d['SubjectUserName'])
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4732) {
    $d = Get-EvtData $e
    if ($d['TargetUserName'] -in 'Administrators', 'Remote Desktop Users') {
        Add-Finding 'Added to local group (4732)' 'Medium' ("{0} | {1} -> {2} | by {3}" -f $e.TimeCreated, $d['MemberName'], $d['TargetUserName'], $d['SubjectUserName'])
    }
}
try { foreach ($u in Get-LocalUser -Name 'svc_iis*' -ErrorAction Stop) { Add-Finding 'Local account svc_iis* (IoC)' 'High' "$($u.Name) enabled=$($u.Enabled) last logon $($u.LastLogon)" } } catch {}
try { foreach ($m in Get-LocalGroupMember -Group Administrators -ErrorAction Stop) { Add-Finding 'Local Administrators' 'Info' "$($m.Name) ($($m.ObjectClass))" } } catch {}

# Defender exclusions: attackers exclude their own folder before downloading the payload (Acronis)
$DefExclRx = 'netsvc|ProgramData\\pwsh\.exe|ProgramData\\\.k-|EdgeComponentStaging|\\Windows\\Temp|\\Users\\Public|\\AppData\\Local\\Temp'
try {
    $mp = Get-MpPreference -ErrorAction Stop
    foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
        if (-not $x -or $x -match '^N/A') { continue }   # "N/A: Must be an administrator" when not elevated
        $sev = if ($x -match $DefExclRx) { 'High' } else { 'Info' }
        Add-Finding 'Defender exclusion' $sev "$x$(if ($sev -eq 'Info') { ' (review: was it added by you?)' })"
    }
} catch {}
# Defender detection history (idea from PR #4). Any detection since $Since on a web server deserves a look (Medium);
# names Microsoft gave this campaign and IIS backdoors are labelled and rated by Get-DefenderNameRating (NEM-AV-001).
# shortcut: the Defender event log (1116) is not read when the cmdlets fail (another antivirus, not elevated); add it if people ask.
try {
    $detections = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
    $threats = @(Get-MpThreat -ErrorAction SilentlyContinue)
    foreach ($d in $detections) {
        $threatName = ($threats | Where-Object ThreatID -eq $d.ThreatID | Select-Object -First 1).ThreatName
        $r = Get-DefenderNameRating $threatName
        $detail = "$($d.InitialDetectionTime): $threatName$(if ($r.Label) { " ($($r.Label))" }) (action succeeded: $($d.ActionSuccess)) $((@($d.Resources) | Select-Object -First 3) -join '; ')"
        if ($r.Label) { Add-Finding 'Defender detection' $r.Sev $detail -Confidence Moderate -RuleId 'NEM-AV-001' }
        else { Add-Finding 'Defender detection' $r.Sev $detail }
    }
    Add-Finding 'Defender detection' 'Info' "$($detections.Count) Defender detection(s) since $($Since.ToString('yyyy-MM-dd')). Defender keeps a limited history."
} catch { Add-Finding 'Defender detection' 'Info' 'Defender detection history could not be read (not elevated, or another antivirus is in use).' }
# NEM-RANSOM-003 (360: Weaxor clears the event logs and tampers with protection). Only the event-log service's own events.
$clears = foreach ($e in @(Get-Evt -LogName 'System' -Id 104) + @(Get-Evt -LogName 'Security' -Id 1102)) {
    if ($e.ProviderName -ne 'Microsoft-Windows-Eventlog') { continue }
    $x = $null; try { $x = ([xml]$e.ToXml()).Event.UserData.LogFileCleared } catch { $x = $null }   # no name details; the clear still counts
    $log = if ($e.Id -eq 1102) { 'Security' } elseif ($x -and $x.Channel) { [string]$x.Channel } else { 'unknown' }
    $who = if ($x) { ("$($x.SubjectDomainName)\$($x.SubjectUserName)").Trim('\') } else { '' }
    [pscustomobject]@{ Time = $e.TimeCreated; Log = $log; User = $who }
}
$clears = @($clears)
if ($clears.Count) {
    $list = ($clears | Sort-Object Time | Select-Object -First 20 | ForEach-Object { "$($_.Time) $($_.Log)$(if ($_.User) { " by $($_.User)" })" }) -join '; '
    Add-Finding 'Event log cleared' (Get-LogClearSeverity $clears) "$($clears.Count) log clear(s): $list" -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-RANSOM-003'
}
foreach ($e in Get-Evt -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id 5001, 5010, 5012) {
    Add-Finding 'Defender protection switched off' 'Medium' "$($e.TimeCreated) event $($e.Id): $(([string]$e.Message -split "`n")[0])" -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-RANSOM-003'
}

# ================================================================= 4. Dropped files
Write-Section '4. Dropped files and hashes'
$fixedPaths = @(
    "$env:ProgramData\winsvc.exe", "$env:SystemDrive\Users\Public\AGHelper_x64.exe",
    "$env:windir\Temp\svc.exe", "$env:windir\Temp\p.ps1", "$env:windir\Temp\s.b64", "$env:windir\Temp\gp.exe",
    "$env:windir\Temp\svchost.exe", "$env:windir\Temp\iis2.exe", "$env:windir\Temp\nm-helper.exe",
    "$env:windir\Temp\winsvc.exe", "$env:windir\Temp\cve.exe", "$env:windir\Temp\install.ps1",
    # Huntress, Acronis, Kaseya
    "$env:ProgramData\netsvc", "$env:ProgramData\b.bat", "$env:ProgramData\pwsh.exe", "$env:ProgramData\b\p.ps1",
    "$env:windir\Temp\b.dat", "$env:SystemDrive\Users\Public\ws.b64", "$env:SystemDrive\Users\Public\pot.ps1",
    # Bitdefender
    "$env:ProgramData\WinHost\winhost.exe", "$env:SystemDrive\Users\Public\nvm.exe",
    # Elastic: the WinHost agent. Lupovis: an LSASS dump, the Notepad++ backdoor package, a command-output folder
    "$env:ProgramData\WinHost\agent.exe", "$env:SystemDrive\inetpub\temp\lsass.dmp", "$env:ProgramData\MSAgent\npp.nzp",
    "$env:SystemDrive\tempXLINK",
    # Arctic Wolf: where the TdAgent loader puts nwt.exe when %TEMP% fails
    "$env:windir\Temp\nwt.exe", "$env:ProgramData\nwt.exe", "$env:SystemDrive\Users\Public\nwt.exe",
    # Field Effect update 8 (attempted write; not established that it was created)
    "$env:SystemDrive\inetpub\wwwroot\default_jsbg.ashx"
)
foreach ($p in $fixedPaths) {
    if (Test-Path -LiteralPath $p) {
        $fi = Get-Item -LiteralPath $p -Force
        $signer = Get-GenericNameSigner $fi
        Add-Finding 'IoC file present' (Get-IocFileSeverity $fi.Name ($fi.LastWriteTime -ge $Since -or $fi.CreationTime -ge $Since) ([bool]$signer)) "$p ($($fi.LastWriteTime))$(if ($signer) { ", validly signed by $signer" })"
        Test-FileIoc $p 'IoC path'
    }
}
# Bitdefender: ransomware seen as svchost.<5 random>.exe in System32 (sample not analyzed, so the name pattern is Medium)
foreach ($f in Get-ChildItem -LiteralPath "$env:windir\System32" -Filter 'svchost.*.exe' -File -Force -ErrorAction SilentlyContinue) {
    Add-Finding 'Odd svchost file name in System32' 'Medium' "$($f.FullName) (created $($f.CreationTime))"
    Test-FileIoc $f.FullName 'System32'
}
$tempDirs = @("$env:windir\Temp")
$tempDirs += @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Local\Temp" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$tempDirs += @(Get-Item -Path "$env:windir\ServiceProfiles\*\AppData\Local\Temp" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$tempDirs = $tempDirs | Where-Object { $_ } | Select-Object -Unique
# 360: Weaxor runs from a fake svchost.<random>.exe next to the real one (NEM-RANSOM-001)
foreach ($sd in "$env:windir\System32", "$env:windir\SysWOW64") {
    foreach ($f in Get-ChildItem -LiteralPath $sd -Filter 'svchost.*.exe' -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -notmatch $FakeSvchostRx) { continue }
        Add-Finding 'Fake svchost binary' 'High' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))" -EvidenceType PotentialExecutionArtifact -Confidence Moderate -RuleId 'NEM-RANSOM-001'
        Test-FileIoc $f.FullName 'system folder'
    }
}
$ransomFiles = New-Object System.Collections.Generic.List[string]   # *.wxx, *.sorry, *.tmpab in Temp and web roots, reported after section 5
foreach ($td in $tempDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $td -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -match $RansomExtRx) { $ransomFiles.Add($f.FullName) }
        $recent = ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
        if ($f.Name -match $TempNameRegex -and ($recent -or $f.Extension -in '.exe', '.dll', '.ps1', '.b64')) {
            $signer = Get-GenericNameSigner $f
            Add-Finding 'Suspicious temp file' (Get-IocFileSeverity $f.Name $recent ([bool]$signer)) "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))$(if ($signer) { ", validly signed by $signer" })"
        }
        if ($recent -and $f.Extension -in '.exe', '.dll', '.ps1', '.tmp', '.zip', '.bat', '' -and $f.Length -lt 100MB) { Test-FileIoc $f.FullName 'temp' }
    }
}
foreach ($d in "$env:ProgramData", "$env:SystemDrive\Users\Public") {
    foreach ($f in Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Extension -in '.exe', '.dll', '.ps1', '.bat' -and ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)) {
            Add-Finding 'New executable in shared folder' 'Medium' "$($f.FullName) ($($f.CreationTime))"
            Test-FileIoc $f.FullName 'shared folder'
        }
    }
}

}   # end host-inspection sections 1-4

# ================================================================= 5. Web roots / web shells
if (-not $OnlyIisLogs) { Write-Section '5. Web roots and web shells' }
$ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
$webRoots = New-Object System.Collections.Generic.List[string]
$logDirs = New-Object System.Collections.Generic.List[string]
$webRoots.Add("$env:SystemDrive\inetpub\wwwroot")
$webRoots.Add("$env:ProgramFiles\Windows Server\Bin\WebApps\Site")
$logDirs.Add("$env:SystemDrive\inetpub\logs\LogFiles")
$logDirs.Add("$env:windir\System32\LogFiles\HTTPERR")
# HTTP.sys can write HTTPERR elsewhere (ErrorLoggingDir) or not at all (EnableErrorLogging = 0) (Microsoft Learn).
$httpPar = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
if ($httpPar -and $httpPar.PSObject.Properties['ErrorLoggingDir']) {
    $hd = Get-HttpErrDir ([string]$httpPar.ErrorLoggingDir)
    if ($logDirs -notcontains $hd) { $logDirs.Add($hd) }
}
$httpErrOff = [bool]($httpPar -and $httpPar.PSObject.Properties['EnableErrorLogging'] -and $httpPar.EnableErrorLogging -eq 0)
# The IIS config is read in every mode: it says where each site writes its logs, so custom log folders are not missed.
$cfg = $null; $cfgError = ''
if (Test-Path -LiteralPath $ahc) {
    try {
        $cfg = [xml](Get-Content -LiteralPath $ahc -Raw -ErrorAction Stop)
        foreach ($lf in $cfg.SelectNodes('//sites//logFile')) { if ($lf.directory) { $logDirs.Add([Environment]::ExpandEnvironmentVariables($lf.directory)) } }
    } catch { $cfg = $null; $cfgError = $_.Exception.Message }
}
# Collected during the single web-root walk below: staged-data candidates (sections 6 and 9e) and web.config files (9c).
$stageExt = '.zip', '.7z', '.rar', '.gz', '.cab', '.txt', '.bak', '.sql', '.csv', '.xml', '.json', '.dat', '.tmp', '.config'
$staged = New-Object System.Collections.Generic.List[object]
$webConfigs = New-Object System.Collections.Generic.List[string]
$shAspx = New-Object System.Collections.Generic.List[object]   # NEM-ARTEX-003, rated after the event logs (srv.exe)
if (-not $OnlyIisLogs) {   # IIS config inspection + web-shell scan are host inspection
if ($cfg) {
    foreach ($vd in $cfg.SelectNodes('//virtualDirectory')) { if ($vd.physicalPath) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) } }
    # IIS-module persistence (Field Effect, SRA): native modules outside Windows / Program Files, or a config changed in the window
    foreach ($gm in $cfg.SelectNodes('//globalModules/add')) {
        $img = [Environment]::ExpandEnvironmentVariables([string]$gm.image)
        if ($img -and $img -notmatch ('^' + [regex]::Escape($env:SystemDrive) + '\\(Windows|Program Files)')) { Add-Finding 'IIS native module' 'Medium' "$($gm.name): $img" }
    }
    if ((Get-Item -LiteralPath $ahc).LastWriteTime -ge $Since) { Add-Finding 'IIS config changed' 'Medium' "$ahc modified $((Get-Item -LiteralPath $ahc).LastWriteTime): review new modules, handlers and machineKey entries" }
    $mk = (Select-String -LiteralPath $ahc -Pattern 'machineKey' -SimpleMatch -ErrorAction SilentlyContinue | Measure-Object).Count
    if ($mk) { Add-Finding 'machineKey in applicationHost.config' 'Info' 'Explicit machine keys defined: rotate them if this server shows any High finding.' }
} elseif ($cfgError) {
    Add-Finding 'IIS config' 'Info' "Could not parse $ahc : $cfgError"
} else {
    Add-Finding 'IIS config' 'Info' "$ahc not found (IIS not installed, or 32-bit PowerShell)."
}
$webRoots = $webRoots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
foreach ($r in $webRoots) { Add-Finding 'Web root scanned' 'Info' $r }
foreach ($r in $webRoots) {
    foreach ($f in Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -match $RansomExtRx) { $ransomFiles.Add($f.FullName) }
        if ($f.Name -eq 'web.config') { $webConfigs.Add($f.FullName) }
        if ($f.Name -eq 'sh.aspx') { $shAspx.Add($f) }
        elseif ($f.CreationTime -ge $Since -and $f.Extension -in $stageExt) { $staged.Add($f) }
        if ($f.Name -eq 'zz_probe.txt') { Add-Finding 'Write probe file' 'High' $f.FullName; continue }
        if ($f.Extension -notin '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.config', '.dll', '.cshtml') { continue }
        $new = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        if ($f.Name -match $WebShellNameRx) { Add-Finding 'Web shell name pattern' 'High' "$($f.FullName) (created $($f.CreationTime))"; continue }
        if ($f.Name -match $ReportedShellNameRx) { Add-Finding 'Web shell name (single vendor)' 'Medium' "$($f.FullName) (created $($f.CreationTime)). Arctic Wolf lists ant.aspx as a reported AntSword-compatible shell." }
        if ($new) {
            $shell = $false
            if ($f.Extension -ne '.config' -and $f.Length -lt 5MB) { try { $shell = Test-IdentityShell ([IO.File]::ReadAllBytes($f.FullName)) } catch { $shell = $false } }
            if ($shell) { Add-Finding 'Web shell reply fields' 'High' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime)). Contains x64proc= and x64os=, the reply of a web shell Hudson Rock found under /owa/auth and /Citrix/StoreWeb." -EvidenceType PotentialExecutionArtifact -Confidence Moderate -RuleId 'NEM-SHELL-001'; continue }
            $sev = 'Medium'
            if ($f.Extension -in '.aspx', '.ashx', '.asmx' -and $f.Length -lt 1MB) {
                if (Select-String -LiteralPath $f.FullName -Pattern 'ProcessStartInfo|Process\.Start|FromBase64String|Request\[\s*"p"\s*\]|Request\.(Form|QueryString)\[\s*"p"' -Quiet -ErrorAction SilentlyContinue) { $sev = 'High' }
            }
            Add-Finding 'New/changed web file' $sev "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))"
        }
    }
}

}   # end host-inspection section 5

# ================================================================= 6. IIS + HTTPERR logs
Write-Section '6. IIS and HTTPERR logs'
# Log source: offline collected logs (-LogPath) or this host's IIS log directories. -LogPath skips the LastWriteTime
# pre-filter so previously collected logs (write time = when they were copied) are still parsed in full; the parser
# always applies the -Since window to each parsed timestamp.
$logNotes = New-Object System.Collections.Generic.List[string]
if ($LogPath) {
    $logDirs = @()
    foreach ($p in $LogPath) {
        if (-not (Test-Path -LiteralPath $p)) { $logNotes.Add("log path not found: $p"); continue }
        if (Test-RemotePath $p) { $logNotes.Add("network/remote log path (reads may be slow; the share may change during analysis): $p") }
        $logDirs += $p
    }
} else {
    $logDirs = $logDirs | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    if ($cfgError) { $logNotes.Add("IIS config not readable ($cfgError): only the default log folders were scanned") }
}
$logFiles = @()
foreach ($ld in $logDirs) {
    $scan = Get-BoundedFiles $ld $LogExtensions
    foreach ($n in $scan.Notes) { $logNotes.Add($n) }
    $logFiles += @($scan.Files | ForEach-Object { Expand-LogArchive $_ } | Where-Object { $LogPath -or $_.LastWriteTime -ge $Since })
}
Add-Finding 'Logs scanned' 'Info' "$($logFiles.Count) log file(s) in: $($logDirs -join '; ')"
$herrOff = $httpErrOff -and -not $LogPath
if ($herrOff) { Add-Finding 'HTTPERR logging switched off' 'Medium' 'EnableErrorLogging is 0 under HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters: HTTP.sys writes no HTTPERR log, so requests it rejects before IIS are not recorded. OffSeq found 12 of 19 exploit attempts only in HTTPERR.' }
if ($logNotes.Count) { Add-Finding 'Log traversal notes' 'Info' ($logNotes -join '; ') }
# One structured pass over all logs: raw-line patterns, attacker-IP summary, staged read-back and NEM-HTTP rules.
# $staged (host mode only) comes from the web-root walk in section 5, so the pass can spot HTTP read-back of those files.
if ($logFiles.Count) { [void](Invoke-IisLogScan -Files $logFiles -Since $Since -Staged $staged) }

if (-not $OnlyIisLogs) {   # event-log + live-state host inspection
# ================================================================= 7. Event logs: process creation, PowerShell, file audit
Write-Section '7. Event logs (4688, Sysmon, PowerShell, 4663)'
# Each event log is read once. While it is read, three things are collected for section 9: harvest-command hits (9b),
# outbound connections and cloud-metadata access (9e). A command line is kept only if it matched a harvest pattern.
$harvestHits = @{}
function Add-HarvestHit([datetime]$Time, [string]$Src, [string]$Text, [bool]$Web) {
    if (-not $Text) { return }
    foreach ($cat in $Harvest.Keys) {
        if ($Text -match $Harvest[$cat]) {
            if (-not $harvestHits.ContainsKey($cat)) { $harvestHits[$cat] = New-Object System.Collections.Generic.List[object] }
            $harvestHits[$cat].Add([pscustomobject]@{ Time = $Time; Src = $Src; Text = $Text; Web = $Web })
        }
    }
}
$Private = '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|0\.0\.0\.0|::1$|fe80:|fc|fd)'
$outbound = @{}
$metadataHits = New-Object System.Collections.Generic.List[string]
# Children of w3wp.exe and of the compilers, kept for the compile-and-execute chain (NEM-ARTEX-002). Bounded.
$procEvents = New-Object System.Collections.Generic.List[object]
$srvSeen = $false   # srv.exe ran, or a command named sh.aspx (NEM-ARTEX-003)
# One finding per process event: the generic web-child / IoC check and the specific host rules (NEM-AD-001,
# NEM-ARTEX-001, NEM-RAT-001) are merged, keeping the higher severity and the rule's id and confidence.
function Add-ProcessFinding([string]$Src, [datetime]$Time, [string]$Parent, [string]$Image, [string]$Cl, $ParentPid, $ProcessId) {
    $web = ($Parent -match '\\w3wp\.exe$')
    Add-HarvestHit $Time $Src $Cl $web
    if (Test-SqlShellChild $Parent $Image) {
        Add-Finding "SQL Server started a process ($Src)" 'High' ("{0} | parent={1} | {2} | {3}" -f $Time, $Parent, $Image, $Cl) -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-SQL-001'
        $HostProcessSignals.Add([pscustomobject]@{ TimeUtc = $Time.ToUniversalTime(); Image = $Image; Source = $Src })
    }
    if ($Image -match '\\srv\.exe$' -or $Cl -match $ShAspxRefRx) { $script:srvSeen = $true }
    if (($web -or $Parent -match $CompilerShell -or $Image -match $CompilerShell) -and $procEvents.Count -lt 20000) {
        $procEvents.Add([pscustomobject]@{ Time = $Time; Image = $Image; ParentImage = $Parent; ParentPid = (ConvertTo-ProcessId $ParentPid); Pid = (ConvertTo-ProcessId $ProcessId); CommandLine = $Cl; Source = $Src })
    }
    $rule = Get-CommandRuleMatch $Cl $web
    $base = if ($web -or (Test-CmdIoc $Cl)) { Get-WebChildSeverity $Image $Cl } else { $null }
    $line = "{0} | parent={1} | {2} | {3}" -f $Time, $Parent, $Image, $Cl
    if ($rule) {
        Add-Finding "Process ($Src)" (Get-HigherSeverity $base $rule.Severity) "$line [$($rule.RuleId) $($rule.Title): $($rule.MatchedIndicators -join ',')]" -EvidenceType $rule.EvidenceType -Confidence $rule.Confidence -RuleId $rule.RuleId -Extra @{ MatchedIndicators = $rule.MatchedIndicators }
    } elseif ($base) {
        Add-Finding "Process ($Src)" $base $line
    } elseif ($Parent -match $CompilerShell -and $Image -match '\\(cmd|powershell|pwsh)\.exe$') {
        Add-Finding "Compiler started a shell ($Src)" 'Medium' $line
        return
    } else { return }
    $HostProcessSignals.Add([pscustomobject]@{ TimeUtc = $Time.ToUniversalTime(); Image = $Image; Source = $Src })
}
$n4688 = 0; $n4688Cl = 0
foreach ($e in Get-Evt -LogName 'Security' -Id 4688) {
    $n4688++
    $d = Get-EvtData $e
    $cl = [string]$d['CommandLine']
    if ($cl) { $n4688Cl++ }
    if ($cl -match $SelfRx) { continue }
    Add-ProcessFinding '4688' $e.TimeCreated ([string]$d['ParentProcessName']) ([string]$d['NewProcessName']) $cl $d['ProcessId'] $d['NewProcessId']
}
Add-Finding 'Process audit' 'Info' "$n4688 process-creation (4688) events since $($Since.ToString('yyyy-MM-dd')). 0 = process auditing is off; enable it with command-line logging."

foreach ($e in Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 1, 3, 22) {
    $d = Get-EvtData $e
    switch ($e.Id) {
        1 {
            if ($d['CommandLine'] -match $SelfRx) { continue }
            Add-ProcessFinding 'Sysmon' $e.TimeCreated ([string]$d['ParentImage']) ([string]$d['Image']) ([string]$d['CommandLine']) $d['ParentProcessId'] $d['ProcessId']
        }
        3 {
            $img = [string]$d['Image']; $dst = [string]$d['DestinationIp']
            if ($dst -match "^$IpRegex$") { Add-Finding 'Sysmon network to IoC IP' 'High' ("{0} | {1} -> {2}:{3}" -f $e.TimeCreated, $img, $dst, $d['DestinationPort']) -Confidence Moderate -RuleId 'NEM-NET-001' }
            # Outbound connections from IIS and the tools attackers launch from it; reported in section 9e.
            if ($img -match '\\(w3wp|powershell|pwsh|cmd|certutil|curl|bitsadmin|svchost|winsvc|zoom|rundll32|regsvr32|mshta)\.exe$' -and -not ($img -match '\\svchost\.exe$' -and $img -match '\\(System32|SysWOW64)\\')) {
                if ($dst -eq '169.254.169.254') { $metadataHits.Add("$($e.TimeCreated) $img -> 169.254.169.254 (instance credentials may be stolen; review cloud audit logs)") }
                elseif ($dst -notmatch $Private) { $k = "$img -> $($dst):$($d['DestinationPort'])"; if (-not $outbound.ContainsKey($k)) { $outbound[$k] = $e.TimeCreated } }
            }
        }
        22 { if ($d['QueryName'] -match $DomainRegex) { $nr = Get-NetIocRating ([string]$d['QueryName']); Add-Finding 'Sysmon DNS to IoC domain' $nr.Severity ("{0} | {1} -> {2}" -f $e.TimeCreated, $d['Image'], $d['QueryName']) -Confidence $nr.Confidence -RuleId 'NEM-NET-001' } }
    }
}

# PowerShell script block logging. This version's own blocks are recognised by content and skipped. Blocks of an earlier
# version cannot be verified that way: they are recognised by the old marker words and COUNTED in one Info line instead
# of being skipped, because a foreign script can carry the same words.
$selfText = Get-SquashedText ([string]$MyInvocation.MyCommand.ScriptBlock)
$psEvents = @(Get-Evt -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 -EndTime $ScriptStart)
$legacyIds = @{}
foreach ($e in $psEvents) { $d = Get-EvtData $e; if ($d['ScriptBlockText'] -match 'NEMESIIS-HUNT-SELF|Add-Finding') { $legacyIds[[string]$d['ScriptBlockId']] = $true } }
$legacyTimes = New-Object System.Collections.Generic.List[datetime]
foreach ($e in $psEvents) {
    $d = Get-EvtData $e
    $t = [string]$d['ScriptBlockText']
    if (Test-SelfScriptBlock $t $selfText) { continue }
    $ioc = ((Test-CmdIoc $t) -or $t -match 'Net\.WebClient.*DownloadString|IEX\s*\(')
    if ($legacyIds.ContainsKey([string]$d['ScriptBlockId'])) { if ($ioc) { $legacyTimes.Add($e.TimeCreated) }; continue }
    Add-HarvestHit $e.TimeCreated '4104' $t $false
    $rule = Get-CommandRuleMatch $t $false   # a script block has no parent process: never the web-process confidence
    if ($ioc -or $rule) {
        $snip = $t; if ($snip.Length -gt 400) { $snip = $snip.Substring(0, 400) + '...' }
        $line = "{0} | {1}" -f $e.TimeCreated, ($snip -replace '\s+', ' ')
        if ($rule) { Add-Finding 'PowerShell script block (4104)' (Get-HigherSeverity $(if ($ioc) { 'High' }) $rule.Severity) "$line [$($rule.RuleId): $($rule.MatchedIndicators -join ',')]" -EvidenceType $rule.EvidenceType -Confidence $rule.Confidence -RuleId $rule.RuleId -Extra @{ MatchedIndicators = $rule.MatchedIndicators } }
        else { Add-Finding 'PowerShell script block (4104)' 'High' $line }
    }
}
if ($legacyTimes.Count) {
    $lt = @($legacyTimes | Sort-Object)
    Add-Finding 'PowerShell script block (4104)' 'Info' "$($lt.Count) script block(s) between $($lt[0]) and $($lt[-1]) carry this tool's marker words but are not this version's code. Expected if another version of the tool ran in that period; they were not rated. A foreign script can carry the same words, so review them if the tool was not run then."
}

# 4663 (Huntress): w3wp.exe reads the carrier page, then the compiler writes the generated code; reg.exe or PowerShell reads
# the ASP.NET key registry. All of these need auditing (SACLs) on the paths, which most servers do not have.
$carrierReads = New-Object System.Collections.Generic.List[object]
$codegenWrites = New-Object System.Collections.Generic.List[object]
$keyReads = New-Object System.Collections.Generic.List[object]
foreach ($e in Get-Evt -LogName 'Security' -Id 4663) {
    $d = Get-EvtData $e
    $rec = [pscustomobject]@{ Time = $e.TimeCreated; LogonId = $d['SubjectLogonId']; Object = $d['ObjectName']; Process = $d['ProcessName'] }
    if (Test-CarrierRead4663 $d) {
        Add-Finding 'w3wp read WinSxS default.aspx (4663)' 'High' ("{0} | {1}" -f $e.TimeCreated, $d['ObjectName'])
        $carrierReads.Add($rec)
    } elseif (Test-CodegenWrite4663 $d) { if ($codegenWrites.Count -lt 20000) { $codegenWrites.Add($rec) } }
    elseif (Test-AspNetKeyRead4663 $d) { $keyReads.Add($rec) }
}
foreach ($p in Find-CarrierThenCompile $carrierReads $codegenWrites) {
    Add-Finding 'Carrier read, then compile (4663)' 'High' "$($p.Read.Time) w3wp.exe read $($p.Read.Object), then $(Split-Path $p.Write.Process -Leaf) wrote $($p.Write.Object) at $($p.Write.Time), same logon session $($p.Read.LogonId)" -EvidenceType ExploitationAttempt -Confidence High -RuleId 'NEM-AUDIT-001'
}
if ($codegenWrites.Count) {
    $cw = @($codegenWrites | Sort-Object Time)
    Add-Finding 'ASP.NET compiler writes (4663)' 'Medium' "$($cw.Count) write(s) to Temporary ASP.NET Files by w3wp.exe or vbc.exe, $($cw[0].Time) to $($cw[-1].Time), for example $(($cw | Select-Object -First 3 | ForEach-Object { $_.Object }) -join '; '). A normal first compile after a deploy or recycle writes these too: compare the times with the requests in section 6." -EvidenceType PotentialExecutionArtifact -Confidence Low -RuleId 'NEM-AUDIT-002'
}
foreach ($k in $keyReads | Select-Object -First 50) {
    Add-Finding 'ASP.NET key registry read (4663)' 'Medium' "$($k.Time) $(Split-Path $k.Process -Leaf) read $($k.Object)" -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-AUDIT-003'
}

# ================================================================= 8. Live state
Write-Section '8. Live processes, connections, DNS cache'
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$w3 = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' })
$w3Ids = @($w3 | ForEach-Object { $_.ProcessId })
foreach ($p in $procs) {
    $path = [string]$p.ExecutablePath; $cl = [string]$p.CommandLine
    if ($p.ProcessId -eq $PID -or $cl -match $SelfRx) { continue }
    if ($w3Ids -contains $p.ParentProcessId) {
        $sev = if ($p.Name -match '^(cmd|powershell|pwsh|whoami|certutil|curl|reg|findstr|net|net1|ipconfig)\.exe$' -or (Test-CmdIoc $cl)) { 'High' } else { 'Info' }
        Add-Finding 'Child of w3wp.exe (running)' $sev "PID $($p.ProcessId) $($p.Name): $cl"
    }
    if ($p.Name -eq 'svchost.exe' -and $path -and $path -notmatch '\\(System32|SysWOW64)\\svchost\.exe$') { Add-Finding 'Fake svchost.exe (running)' 'High' "PID $($p.ProcessId): $path $cl" }
    if ($p.Name -eq 'zoom.exe' -and $path -match '\\Temp\\') { Add-Finding 'zoom.exe from Temp (side-loading)' 'High' "PID $($p.ProcessId): $path" }
    if ($path -match '\\Windows\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.exe$' -or (Test-CmdIoc $cl)) { Add-Finding 'Process from suspicious path' 'High' "PID $($p.ProcessId) $($p.Name): $path $cl" }
}
foreach ($w in $w3) {
    $pool = if ("$($w.CommandLine)" -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '?' }
    Add-Finding 'IIS worker process' 'Info' "PID $($w.ProcessId) app pool '$pool'"
    # Loaded modules: the pool may still run the pre-patch System.Web.dll after an update (Field Effect), and injected
    # IIS modules load from odd places (Huntress m15.dll). Needs an elevated 64-bit shell. Lab-validate before trusting.
    try {
        foreach ($m in (Get-Process -Id $w.ProcessId -ErrorAction Stop).Modules) {
            if ($m.ModuleName -match '^System\.Web(\.ni)?\.dll$' -and $ndp.Release) {
                $have = Get-FileBuild $m.FileVersionInfo
                $need = if ($have.Major -eq 2) { Get-FixedWebBuild35 ([int]$os.BuildNumber) } else { Get-FixedWebBuild ([int]$ndp.Release) }
                if ($need -and $have -lt $need) { Add-Finding 'Old System.Web loaded in w3wp.exe' 'High' "PID $($w.ProcessId) pool '$pool' runs $($m.ModuleName) $have (fixed: $need). Restart the server." }
            }
            if ($m.FileName -match '\\Windows\\Temp\\|\\Users\\Public\\|\\AppData\\Local\\Temp\\|\\ProgramData\\[^\\]+\.dll$') {
                Add-Finding 'w3wp.exe module from a suspicious path' 'Medium' "PID $($w.ProcessId) pool '$pool': $($m.FileName)"
            }
        }
    } catch { Write-Host "  (could not read modules of w3wp PID $($w.ProcessId): $($_.Exception.Message))" -ForegroundColor DarkGray }
}
try {
    foreach ($c in Get-NetTCPConnection -ErrorAction Stop) {
        if ($c.RemoteAddress -match "^$IpRegex$") {
            $pn = ($procs | Where-Object { $_.ProcessId -eq $c.OwningProcess } | Select-Object -First 1).Name
            Add-Finding 'Connection to IoC IP (live)' 'High' "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) [$($c.State)] PID $($c.OwningProcess) $pn" -Confidence Moderate -RuleId 'NEM-NET-001'
        }
    }
} catch { Add-Finding 'Network' 'Info' "Get-NetTCPConnection unavailable: $($_.Exception.Message)" }
try {
    foreach ($r in Get-DnsClientCache -ErrorAction Stop) {
        if ("$($r.Entry) $($r.Data)" -match $DomainRegex -or "$($r.Data)" -match "^$IpRegex$") { $nr = Get-NetIocRating "$($r.Entry) $($r.Data)"; Add-Finding 'DNS cache IoC' $nr.Severity "$($r.Entry) -> $($r.Data)" -Confidence $nr.Confidence -RuleId 'NEM-NET-001' }
    }
} catch {}
$hosts = "$env:windir\System32\drivers\etc\hosts"
if (Select-String -LiteralPath $hosts -Pattern "$IpRegex|$DomainRegex" -Quiet -ErrorAction SilentlyContinue) { Add-Finding 'hosts file IoC' 'High' $hosts -Confidence Moderate -RuleId 'NEM-NET-001' }

}   # end host-inspection sections 7-8

# ================================================================= 9. Data exfiltration and stolen keys
# Read-only. Never writes key values to the report, only which kind of secret was found where.
Write-Section '9. Data exfiltration and stolen keys'

if (-not $OnlyIisLogs) {   # 9a-9f are host inspection; 9g correlation (below) runs in every mode

if ($ransomFiles.Count) {
    Add-Finding 'Encrypted files (ransomware extension)' 'High' "$($ransomFiles.Count) file(s) with a ransomware extension (.wxx Weaxor, .sorry or .tmpab) in Temp or web roots, for example $(($ransomFiles | Select-Object -First 3) -join '; ')" -EvidenceType PostExploitationActivity -Confidence High -RuleId 'NEM-RANSOM-001'
}
# --- 9a. Attacker output files that contain keys / config / secrets (Rapid7: these were read back by the attacker)
$KeyRx = 'validationKey|decryptionKey|machineKey|AutoGenKey|connectionString|password|AWS_SECRET_ACCESS_KEY|@@[0-9a-fA-F]{10}:\d+:B@@|NEMESIIS\w*0[0-3]|S-1-5-82-'
foreach ($td in $tempDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $td -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -notmatch '^(o_[A-Za-z0-9]{6}\.txt|o|e|KB\d+\.tmp|nmx_[0-9a-fA-F]{8}\.txt|nem_[0-9a-fA-F]{8}\.txt|hdbnljaf.*)$') { continue }
        $m = @(Select-String -LiteralPath $f.FullName -Pattern $KeyRx -AllMatches -ErrorAction SilentlyContinue)
        if ($m.Count) {
            $what = ($m | ForEach-Object { $_.Matches } | ForEach-Object { $_.Value } | Select-Object -Unique) -join ', '
            Add-Finding 'Key/secret dump file' 'High' "$($f.FullName) ($($f.LastWriteTime)) contains [$what]. An attacker output file holding secret-like strings: treat those secrets as potentially exposed and rotate them. The file existing does not by itself prove the attacker retrieved its contents." -EvidenceType PotentialDataExfiltration -Confidence Moderate
        }
        # Field Effect update 9: the AD discovery command writes its labelled output to o and errors to e (NEM-AD-001).
        $labels = @(Get-AdMarkersFromFile $f.FullName)
        if ($labels.Count -ge 2) {
            Add-Finding 'Domain discovery output file' 'High' "$($f.FullName) ($($f.LastWriteTime)) holds the section labels $(($labels | ForEach-Object { "~~$_~~" }) -join ' '). Domain discovery output (accounts, groups, computers); the content is not shown here." -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-AD-001' -Extra @{ MatchedIndicators = @($labels | ForEach-Object { "~~$_~~" }) }
        }
    }
}

# --- 9b. Commands that harvested keys, config or credentials (4688, Sysmon 1, PowerShell 4104).
# The hits were collected while the event logs were read in section 7 (the patterns are $Harvest, near the top).
foreach ($cat in $Harvest.Keys) {
    if (-not $harvestHits.ContainsKey($cat)) { continue }
    $hits = @($harvestHits[$cat] | Sort-Object Time)
    $sev = Get-HarvestSeverity $cat ([bool]@($hits | Where-Object { $_.Web }).Count)
    $note = if ($sev -eq 'High') { '' } else { ' Not started by the web server process: check whether this is routine administration.' }
    $rid = [string]$HarvestRuleIds[$cat]
    if ($rid -eq 'NEM-ARTEX-004') { $note += ' Behaviour Microsoft described in ARTEX intrusions; not attribution.' }
    elseif ($rid -eq 'NEM-RANSOM-002') { $note += ' Ransomware preparation that 360 described for Weaxor; not attribution.' }
    Add-Finding "Harvest: $cat" $sev "$($hits.Count) command(s). First seen $($hits[0].Time).$note" -RuleId $rid
    foreach ($h in $hits | Select-Object -First 5) {
        $t = $h.Text -replace '\s+', ' '; if ($t.Length -gt 300) { $t = $t.Substring(0, 300) + '...' }
        Add-Finding "Harvest: $cat" $sev "$($h.Time) [$($h.Src)] $t" -RuleId $rid
    }
}

# --- 9c. Keys that exist on this server (= what must be rotated if anything above is High)
$cfgFiles = @()
foreach ($fw in 'Framework', 'Framework64') { foreach ($v in 'v2.0.50727', 'v4.0.30319') {
    $cfgFiles += "$env:windir\Microsoft.NET\$fw\$v\Config\machine.config", "$env:windir\Microsoft.NET\$fw\$v\Config\web.config", "$env:windir\Microsoft.NET\$fw\$v\aspnet.config" } }
$cfgFiles += $webConfigs.ToArray()   # collected during the single web-root walk in section 5
# shortcut: the key change is taken as the newest write to a config file with an explicit machineKey; a rotation of only the
# auto-generated keys (registry) is not seen, so its 1316 failures stay Medium. Read the AutoGenKeys write time if that matters.
$keyChangedAt = $null
foreach ($c in ($cfgFiles | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $c)) { continue }
    # Compatibility overrides that can switch off the December fix's protections (TrustedSec): an enabled one needs a look
    $ov = @(Select-String -LiteralPath $c -Pattern 'DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck' -ErrorAction SilentlyContinue)
    foreach ($o in $ov) { Add-Finding 'Compatibility override (may disable the fix)' 'Medium' "$c line $($o.LineNumber): $($o.Line.Trim())" }
    if (Select-String -LiteralPath $c -Pattern '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}' -Quiet -ErrorAction SilentlyContinue) {
        $f = Get-Item -LiteralPath $c
        if (-not $keyChangedAt -or $f.LastWriteTime -gt $keyChangedAt) { $keyChangedAt = $f.LastWriteTime }
        $sev = if ($f.LastWriteTime -ge $Since) { 'High' } else { 'Medium' }   # changed in window = attacker may have planted own key
        Add-Finding 'Explicit machineKey' $sev "$c (modified $($f.LastWriteTime)) - rotate if server is compromised"
    }
}
$agk = 'HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys'
if (Test-Path $agk) {
    $sids = @(Get-ChildItem $agk -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName })
    Add-Finding 'Auto-generated machine keys' 'Info' "$($sids.Count) identity key set(s) under $agk ($($sids -join ', ')) - regenerate if compromised"
}

# --- 9d. Signs that stolen keys are being USED (forged ViewState / auth cookies). One finding per source address.
$vsFails = @(foreach ($e in Get-Evt -LogName 'Application' -Id 1316) {
        if ($e.Message -match 'ViewState|4009') {
            [pscustomobject]@{ Ip = $(if ($e.Message -match 'User host address:\s*(\S+)') { $Matches[1] } else { '?' }); Time = $e.TimeCreated }
        }
    })
$vsRows = @(Group-ViewStateFailures $vsFails $keyChangedAt | Sort-Object @{ e = { @{ High = 0; Medium = 1; Info = 2 }[$_.Severity] } }, @{ e = 'Count'; Descending = $true })
foreach ($g in $vsRows | Select-Object -First 50) {
    $note = if ($g.Severity -eq 'Info') { "; all within $RotationGraceHours h after the machineKey change at $keyChangedAt, as expected after a rotation" } else { '' }
    Add-Finding 'ViewState verification failed (1316)' $g.Severity "$($g.Count) failure(s) from $($g.Ip), $($g.First) to $($g.Last) (forged-ViewState attempts with a wrong or old key$note)" -RuleId $(if ($g.Severity -eq 'High') { 'NEM-NET-001' } else { '' })
}
if ($vsRows.Count -gt 50) { Add-Finding 'ViewState verification failed (1316)' 'Info' "$($vsRows.Count - 50) more source address(es) not listed" }

# Application 1309 "Cannot use a leading .. to exit above the top directory": the exploit's traversal reached ASP.NET
# (HoneyLabs, citing a public IOC set). Generic scanners can cause it too, so one summary; High when a listed IP sent it.
$dotdot = @(Get-Evt -LogName 'Application' -Id 1309 | Where-Object { Test-LeadingDotDotError $_.Message } | Sort-Object TimeCreated)
if ($dotdot.Count) {
    $ips = @($dotdot | ForEach-Object { if ($_.Message -match 'User host address:\s*(\S+)') { $Matches[1] } } | Select-Object -Unique)
    $listed = @($ips | Where-Object { $_ -match "^$IpRegex$" })
    $sev = if ($listed.Count) { 'High' } else { 'Medium' }
    Add-Finding 'ASP.NET traversal error (1309)' $sev "$($dotdot.Count) event(s), $($dotdot[0].TimeCreated) to $($dotdot[-1].TimeCreated), from $(if ($ips.Count) { ($ips | Select-Object -First 10) -join ', ' } else { 'unknown' })" -EvidenceType ExploitationAttempt -Confidence $(if ($listed.Count) { 'Moderate' } else { 'Low' }) -RuleId $(if ($listed.Count) { 'NEM-NET-001' } else { '' })
}

# NEM-SQL-001: xp_cmdshell, OLE automation or CLR switched on (Application 15457, any SQL Server instance). The message
# text is SQL Server's own; the event fields are added in case the message cannot be rendered.
foreach ($e in Get-Evt -LogName 'Application' -Id 15457) {
    $p = @($e.Properties | ForEach-Object { [string]$_.Value })
    $t = [string]$e.Message
    if ($p.Count -ge 3) { $t += " | Configuration option '$($p[0])' changed from $($p[1]) to $($p[2])" }
    if (Test-SqlRiskyOption $t) { Add-Finding 'SQL Server option switched on' 'Medium' "$($e.TimeCreated) [$($e.ProviderName)] $(($t -split "`n")[0])" -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-SQL-001' }
}

# --- 9e. Evidence of data leaving the server
# Staged data in web roots (copied there to download over HTTP). $staged was collected during the web-root walk in section 5.
foreach ($s in $staged) { Add-Finding 'Possible staged data in web root' 'Medium' "$($s.FullName) ($([math]::Round($s.Length/1KB)) KB, created $($s.CreationTime))" }
# Archives / large dumps in Temp
foreach ($td in $tempDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $td -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue) {
        if ($f.CreationTime -ge $Since -and ($f.Extension -in '.zip', '.7z', '.rar', '.cab', '.dmp' -or $f.Length -gt 50MB)) {
            Add-Finding 'Archive/dump in Temp' 'Medium' "$($f.FullName) ($([math]::Round($f.Length/1MB,1)) MB, created $($f.CreationTime))"
        }
    }
}

# Attacker-IP summary, staged-file read-back, sc-bytes coverage and NEM-HTTP rules are produced by the single
# structured log pass in section 6 (Invoke-IisLogScan), so the logs are not scanned again here.

# Outbound connections from IIS and the tools attackers launch from it (Sysmon 3), collected in section 7.
foreach ($m in $metadataHits) { Add-Finding 'Cloud metadata access' 'High' $m }
foreach ($k in $outbound.Keys) { Add-Finding 'Outbound from IIS/attacker tool (Sysmon)' 'Medium' "$k first $($outbound[$k])" }

# Windows Firewall log (only if logging allowed connections is on)
$fwLog = "$env:windir\System32\LogFiles\Firewall\pfirewall.log"
if (Test-Path -LiteralPath $fwLog) {
    $fwHits = @(Select-String -LiteralPath $fwLog -Pattern $IpRegex -ErrorAction SilentlyContinue)
    if ($fwHits.Count) { Add-Finding 'Firewall log: attacker IP' 'High' "$($fwHits.Count) line(s), e.g. $($fwHits[0].Line)" -Confidence Moderate -RuleId 'NEM-NET-001' }
} else { Add-Finding 'Firewall log' 'Info' 'pfirewall.log not found: check perimeter firewall/proxy logs for IIS-server traffic to the IoC IPs, filebin.net and large uploads.' }

# BITS transfer jobs (download/upload channel)
try {
    foreach ($b in Get-BitsTransfer -AllUsers -ErrorAction Stop) {
        Add-Finding 'BITS job' 'Medium' "$($b.DisplayName) owner=$($b.OwnerAccount) type=$($b.TransferType) state=$($b.JobState) $(($b.FileList | ForEach-Object { $_.RemoteName }) -join ' ')"
    }
} catch {}

# --- 9f. Generated exploit code left in Temporary ASP.NET Files (public marker PoC; Huntress YARA; Elastic .compiled hunt),
# including a site's own compile folder (<compilation tempDirectory>). Only finds files that still exist, and an attacker can
# change the markers; a cleared or recycled cache proves nothing.
$appWeb = New-Object System.Collections.Generic.List[object]   # App_Web_*.dll written in the window (NEM-ARTEX-002)
$aspTmp = @(foreach ($fw in 'Framework64', 'Framework') { foreach ($v in 'v4.0.30319', 'v2.0.50727') { "$env:windir\Microsoft.NET\$fw\$v\Temporary ASP.NET Files" } }) + @(Get-CompilationTempDirs $cfgFiles)
$aspTmp = @($aspTmp | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
$appWebObservable = [bool]$aspTmp.Count
$cacheFiles = 0   # compiled page records and assemblies of any age, for the coverage table
foreach ($tmp in $aspTmp) {
    foreach ($f in Get-ChildItem -LiteralPath $tmp -Recurse -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Extension -eq '.compiled' -or $f.Name -like 'App_Web_*.dll') { $cacheFiles++ }
        if ($f.Extension -notin '.dll', '.vb', '.cs', '.compiled' -or $f.LastWriteTime -lt $Since -or $f.Length -gt 5MB) { continue }
        if ($f.Name -like 'App_Web_*.dll' -and $appWeb.Count -lt 20000) { $appWeb.Add($f) }
        try {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            if ($f.Extension -eq '.compiled') {
                $hit = @(Get-CompiledBreakout ([Text.Encoding]::UTF8.GetString($bytes)))
                if ($hit.Count) { Add-Finding 'Exploit breakout in a compiled page record' 'High' "$($f.FullName) ($($f.LastWriteTime)): $($hit -join ', ')" -EvidenceType PotentialExecutionArtifact -Confidence High -RuleId 'NEM-CACHE-001' }
                continue
            }
            if ($f.Extension -eq '.vb' -and (Test-BreakoutSource $bytes)) { Add-Finding 'Exploit breakout in generated VB source' 'High' "$($f.FullName) ($($f.LastWriteTime)): carrier path, U+2028 line break, curly quote and repair statements" -EvidenceType PotentialExecutionArtifact -Confidence High -RuleId 'NEM-CACHE-001' }
            if (Test-PocBytes $bytes) { Add-Finding 'Exploit PoC code in Temporary ASP.NET Files' 'High' "$($f.FullName) ($($f.LastWriteTime))" }
            if (Test-IdentityShell $bytes) { Add-Finding 'Web shell reply fields (compiled)' 'High' "$($f.FullName) ($($f.LastWriteTime)). Contains x64proc= and x64os=, the reply of a web shell Hudson Rock found on Exchange and Citrix hosts." -EvidenceType PotentialExecutionArtifact -Confidence Moderate -RuleId 'NEM-SHELL-001' }
        } catch {}
    }
}

# --- 9h. Compile-and-execute chain (NEM-ARTEX-002), from the process events of section 7 and the assemblies above.
if ($procEvents.Count -ge 20000 -or $appWeb.Count -ge 20000) {
    Add-Finding 'Compile-and-execute chain' 'Info' "Only 20000 process events ($($procEvents.Count) kept) and 20000 App_Web assemblies ($($appWeb.Count) kept) are compared; a chain outside them can be missed. Run again with a narrower -Since around the suspected period." -EvidenceType CoverageGap
}
foreach ($ch in Get-CompileExecChains $procEvents $appWeb 120 $appWebObservable) {
    $dllPart = switch ($ch.DllState) {
        'observed'     { "App_Web assembly $(Split-Path -Leaf $ch.Dll.FullName) written $($ch.Dll.LastWriteTime) [observed, file time]" }
        'not observed' { 'no App_Web assembly written near that time [not observed]' }
        default        { 'App_Web assembly [not observable: no Temporary ASP.NET Files folder]' }
    }
    Add-Finding 'Compile-and-execute chain' 'High' ("w3wp.exe (PID {0}) started vbc.exe at {1} [observed, {2}]; {3}; then {4} at {5} [observed, {6}]: {7}. The links are inferred from parent process id and time (within 120 s), not proven. This is the compile-and-execute footprint Microsoft describes for CVE-2026-142748 in its ARTEX analysis; it is not attribution." -f $ch.W3wpPid, $ch.Compile.Time, $ch.Compile.Source, $dllPart, (Split-Path -Leaf $ch.Command.Image), $ch.Command.Time, $ch.Command.Source, $ch.Command.CommandLine) -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-ARTEX-002'
}
# --- 9i. sh.aspx web-shell placement (NEM-ARTEX-003). The name is generic: rated by how many signals agree.
foreach ($f in $shAspx) {
    $recent = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
    $owa = Test-OfficeWebAppsPath $f.FullName
    $r = Get-ShAspxRating $recent $owa $srvSeen
    Add-Finding 'sh.aspx in a web root' $r.Severity ("{0} (created {1}, modified {2}). New in the window: {3}; Office Web Apps web root: {4}; srv.exe or a sh.aspx command seen: {5}. Microsoft saw srv.exe try to write sh.aspx under an Office Web Apps web root; the file name alone is common." -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $recent, $owa, $srvSeen) -EvidenceType PotentialExecutionArtifact -Confidence $r.Confidence -RuleId 'NEM-ARTEX-003'
}

}   # end host-inspection sections 9a-9i

# --- 9g. Correlate related suspicious requests into sequences (NEM-CORR-001). The individual findings above are kept.
Invoke-RequestCorrelation -Records $SuspiciousRequests -WindowMinutes $CorrelationMinutes -ProcessSignals $HostProcessSignals

Add-Finding 'Keys/exfil note' 'Info' 'Code running inside w3wp.exe can read web.config and keys without starting a process, so no 9b hits does not prove keys are safe. On any server with a High finding: patch and restart first, then rotate all machine keys (explicit + AutoGenKeys), connection strings and service passwords, and invalidate sessions.'

# ================================================================= Telemetry coverage (section 12)
Write-Section 'Telemetry coverage'
# IIS W3C and HTTPERR come from the single log pass above; a source with 0 in-window events is not the same as one not read.
$w3cFiles  = @($logFiles | Where-Object { $_.Name -notlike 'httperr*' })
$herrFiles = @($logFiles | Where-Object { $_.Name -like 'httperr*' })
# As in 1.x, reading no log file at all is a gap. HTTPERR being absent on its own is normal.
Set-Coverage 'IIS W3C logs' $(if ($w3cFiles.Count) { 'Successfully inspected' } elseif ($logFiles.Count) { 'No relevant events' } else { 'Not available' }) "$($w3cFiles.Count) file(s) in window"
if ($herrOff -and -not $herrFiles.Count) { Set-Coverage 'HTTPERR logs' 'Not configured' 'HTTP.sys error logging is switched off (EnableErrorLogging = 0)' }
else { Set-Coverage 'HTTPERR logs' $(if ($herrFiles.Count) { 'Successfully inspected' } else { 'Not available' }) "$($herrFiles.Count) file(s) in window" -Optional }
# NEM-HTTP-008 needs X-Cmd, X-P, X-Marker or X-NT as a custom log field. Rarely logged; not logged means not checked, not clean.
if ($w3cFiles.Count) { Set-Coverage 'IIS exploit headers (X-Cmd, X-P, X-Marker, X-NT, X-C, X-F, X-S, X-Implant-Token, X-NemesIIS)' (Get-ImplantHeaderCoverage $true) 'custom log fields; when they are not logged, these headers cannot be seen' -Optional }
$gapNotes = @($logNotes | Where-Object { Test-LogNoteIsGap $_ })
if ($gapNotes.Count) { Set-Coverage 'Log traversal' 'Read failed' ($gapNotes -join '; ') }
if ($script:LogReadIssues.Count) { Set-Coverage 'IIS log reading' 'Read failed' "$($script:LogReadIssues.Count) file(s) not read in full: $(($script:LogReadIssues | Select-Object -First 5) -join '; ')" }
if ($OnlyIisLogs) {
    foreach ($src in 'Security 4688 process events', 'Sysmon process telemetry', 'PowerShell 4104 logs', 'File auditing (4663)', 'Defender detection history', 'Temporary ASP.NET Files', 'IIS configuration', 'Registry (patch state, keys)') {
        Set-Coverage $src 'Not available' 'skipped in -OnlyIisLogs mode'
    }
} else {
    # As in 1.x, no process-creation event in the window is a gap: process auditing is then (almost certainly) off.
    # 0 events, or events without command lines, both leave the command-line checks blind (Get-ProcessAuditState).
    $s = Get-LogState 'Security' 4688
    if ($s.State -in 'No relevant events', 'Successfully inspected') { $s = Get-ProcessAuditState $n4688 $n4688Cl }
    Set-Coverage 'Security 4688 process events' $s.State $s.Detail
    $s = Get-LogState 'Microsoft-Windows-Sysmon/Operational' @(1, 3);  Set-Coverage 'Sysmon process telemetry' $s.State $s.Detail -Optional
    $s = Get-LogState 'Microsoft-Windows-PowerShell/Operational' 4104; Set-Coverage 'PowerShell 4104 logs' $s.State $s.Detail -Optional
    # No 4663 at all: file and registry auditing is almost certainly not set up, which is common, so the 4663 rules were blind.
    $s = Get-LogState 'Security' 4663
    if ($s.State -eq 'No relevant events') { $s = [pscustomobject]@{ State = 'Not configured'; Detail = 'no 4663 events: file and registry auditing (SACLs) is probably not set up, so the 4663 rules could not run' } }
    Set-Coverage 'File auditing (4663)' $s.State $s.Detail -Optional
    try { [void](Get-MpThreatDetection -ErrorAction Stop); Set-Coverage 'Defender detection history' 'Successfully inspected' }
    catch { Set-Coverage 'Defender detection history' 'Not available' 'Defender cmdlets unavailable (other AV, or not elevated)' -Optional }
    $aspDetail = if ($cacheFiles) { "$($aspTmp.Count) dir(s), $cacheFiles compiled page record(s) and assemblies" } elseif ($aspTmp.Count) { "$($aspTmp.Count) dir(s), cache empty: a cleared cache proves nothing" } else { 'no compile cache folder' }
    Set-Coverage 'Temporary ASP.NET Files' $(if ($cacheFiles) { 'Successfully inspected' } else { 'Not available' }) $aspDetail -Optional
    Set-Coverage 'IIS configuration' $(if ($cfg) { 'Successfully inspected' } elseif ($cfgError) { 'Read failed' } else { 'Not available' }) $(if ($cfgError) { "$ahc : $cfgError" } else { $ahc }) -Optional
    Set-Coverage 'Registry (patch state, keys)' $(if (Test-Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP') { 'Successfully inspected' } else { 'Not available' }) ''
}
foreach ($k in $script:Coverage.Keys) {
    $c = $script:Coverage[$k]
    $col = if ($c.State -eq 'Successfully inspected') { 'Green' } elseif ($c.State -eq 'No relevant events') { 'Gray' } else { 'Yellow' }
    Write-Host ("  {0,-30} {1}{2}" -f $c.Source, $c.State, $(if ($c.Detail) { " - $($c.Detail)" } else { '' })) -ForegroundColor $col
    $et = if ($c.Gap) { 'CoverageGap' } else { 'Context' }
    Add-Finding ("Coverage: {0}" -f $c.Source) 'Info' ("{0}{1}" -f $c.State, $(if ($c.Detail) { " - $($c.Detail)" } else { '' })) -EvidenceType $et
}

# ================================================================= Summary
Write-Section 'Summary'
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$csv = Join-Path $OutDir ("Valystrum-NemesIIS-Hunt_{0}_{1}.csv" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
Get-ReportRows $Findings $true | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
if ($Json) {
    $jsonPath = [IO.Path]::ChangeExtension($csv, '.json')
    Get-ReportRows $Findings $false | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "JSON report: $jsonPath" -ForegroundColor Cyan
}
$cnt = Get-FindingCounts $Findings
$high = $cnt.High; $med = $cnt.Medium
Write-Host ("Indicators - High: {0}   Medium: {1}   Exposure (patch/config): {2}   Report: {3}" -f $high, $med, $cnt.Exposure, $csv) -ForegroundColor Cyan
# Gaps are derived from the coverage table above: a source that should have been readable and was not limits confidence.
$gaps = @()
if (-not $isAdmin) { $gaps += 'not elevated' }
foreach ($c in $script:Coverage.Values) { if ($c.Gap) { $gaps += ("{0} ({1})" -f $c.Source, $c.State) } }
if ($gaps) { Write-Host ('Coverage gaps: ' + ($gaps -join '; ') + '. Findings may be missing; an exit code of 3 reflects limited coverage, not a verdict.') -ForegroundColor Yellow }
if ($high) {
    Write-Host @'
HIGH findings need urgent investigation as a LIKELY compromise (a High finding is high-urgency, not proof):
  1. Isolate it. Preserve IIS + HTTPERR logs, C:\Windows\Temp, Temporary ASP.NET Files and suspicious files BEFORE changing anything.
  2. Install the Dec-2026 .NET Framework update + Windows cumulative update, restart.
  3. Then rotate ASP.NET machine keys (web.config, root web.config, machine.config; clear HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys
     and recycle the app pools so new keys are generated), connection strings and service-account passwords; invalidate sessions.
     Patching does NOT invalidate stolen keys. Rotate on every node of a web farm.
  4. Remove web shells and persistence only after evidence is preserved and steps 2-3 are done (one operator put back
     removed shells within minutes); rebuild if activity went beyond discovery commands.
'@ -ForegroundColor Red
} elseif ($med) {
    Write-Host 'No published IoC matched, but review the Medium findings.' -ForegroundColor Yellow
} elseif ($gaps) {
    Write-Host 'No published IoC matched in what could be read (see the coverage gaps). Not proof of a clean server.' -ForegroundColor Yellow
} else {
    Write-Host 'No IoC matches. Not proof of a clean server if auditing (4688/Sysmon/4104) was off.' -ForegroundColor Green
}
if ($cnt.Exposure) {
    Write-Host @'
EXPOSURE: this server is not fully patched, or a setting can disable the fix. That alone does not mean it was attacked.
  1. Install the Dec-2026 .NET Framework update + Windows cumulative update, then restart.
  2. If it was reachable from untrusted networks since the patch release (2026-12-08), rotate ASP.NET machine keys and secrets afterwards:
     patching does NOT invalidate stolen keys.
'@ -ForegroundColor Yellow
}
if ($ExitCode) { exit (Get-HuntExitCode $cnt ([bool]$gaps)) }
