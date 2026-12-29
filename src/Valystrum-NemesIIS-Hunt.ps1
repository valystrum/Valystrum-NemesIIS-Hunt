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

    The script changes NOTHING on the system. Its only writes are the report files in -OutDir.
    It makes no network connection, unless -CheckUpdate is given.

.PARAMETER Since
    Start of the hunt window. Default 2026-12-08 (patch release, and the first exploitation Huntress saw).

.PARAMETER OutDir
    Folder for the CSV report. Default: current folder.

.PARAMETER PrivateIocFile
    Local JSON file with your own SHA-256 indicators: {"sha256": ["<64 hex>", ...]}. They are checked on the same files as the built-in hashes.
    A bad file stops the run, so a typo cannot give false assurance. Keep the file out of this repository.

.PARAMETER ExitCode
    Set the process exit code for RMM tools (run it with powershell.exe -File): 0 no indicators in what could be read (not proof of a clean
    server), 1 Medium findings (including exploitation attempts: requests and errors that do not show that anything ran), 2 High findings
    (evidence on the host; urgent, not proof of compromise), 3 no indicators but something could not be read (including a run cut short by
    -MaxMinutes, and logs that start after -Since), 4 no indicators but exposed (unpatched or a setting that can disable the fix).
    The summary line's attemptsOnly and outcomeUnknown fields tell attempts apart from other Medium findings. Attempts that
    met patched code (fix installed and server restarted before the first one) are Info and do not count.

.PARAMETER JsonLines
    Also write the findings as JSON Lines (.jsonl next to the CSV): one finding per line, then one summary line.

.PARAMETER ExcludeRule
    Rule IDs to leave out of the report, for example NEM-HTTP-005 when one rule is known noise on this server. The report
    still says how many findings each excluded rule suppressed, and how many of them were High. The exit code ignores them.

.PARAMETER CheckUpdate
    Ask GitHub for the latest release and report whether this copy is up to date. This is the only network connection
    the script makes, and only with this switch: the request carries a User-Agent with the script's version, and GitHub
    sees the server's IP address. When GitHub cannot be reached the report says so; the exit code never changes.

.PARAMETER MaxMinutes
    Run-time budget in minutes for tools that stop a script after a fixed time (0 = no limit). Steps that would start after
    the budget is used up are skipped, and the log and file walks stop part-way; the report is still written, the skipped
    sources are listed as coverage gaps and the summary says partial. A step that has started is not interrupted, except the walks.

.PARAMETER SummaryOnly
    Print only the one-line JSON summary on standard output: no console report and no warnings. For tools that show or
    keep a limited amount of output. The report files are written as usual.

.PARAMETER RemediationsExitCode
    Exit code for an Intune Remediations detection script: 1 when -ExitCode would give 1, 2, 3 or 4, else 0. Remediations
    treats only exit code 1 as "issue detected". The summary line keeps the detailed exitCode.

.EXAMPLE
    # Elevated 64-bit Windows PowerShell:
    Set-ExecutionPolicy -Scope Process Bypass -Force
    .\Valystrum-NemesIIS-Hunt.ps1
    .\Valystrum-NemesIIS-Hunt.ps1 -Since '2026-12-01' -OutDir C:\IR
    # Fleet tool with a 10-minute limit: exit code, JSON Lines, and a budget that leaves time for a step that overruns
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Valystrum-NemesIIS-Hunt.ps1 -ExitCode -JsonLines -MaxMinutes 8
    # Intune Remediations detection: exit 1 when anything was found, and only the summary line as output
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Valystrum-NemesIIS-Hunt.ps1 -RemediationsExitCode -SummaryOnly -JsonLines

.NOTES
    Product:   Valystrum NemesIIS Hunt
    Version:   2.14.0
    Copyright: (c) 2026 Valystrum and contributors
    License:   MIT (see LICENSE)
    Project:   valystrum-nemesiis-hunt - contributions welcome, see CONTRIBUTING.md
    IoC sources: Microsoft MSRC, Field Effect, Rapid7, Huntress, Acronis TRU, Sophos and others. See docs/SOURCES.md.
    NEMESIIS-HUNT-SELF  (marker: lets a later version recognise this version's PowerShell script-block log entries)
    Severity: High = evidence the server or host wrote itself (a file, a process, a connection out, a compiled page) that normal
              operation does not explain; investigate urgently as a likely compromise (not proof). What a client controls (the URL,
              its headers, its address, text ASP.NET copies into an event) is never High on its own, and an HTTP status never proves
              that an exploit worked.
              Medium = suspicious, or an exploitation attempt; needs review.  Info = context.
              Unknown is reported as unknown: attempts on a server that was not patched then, or whose patch time is not known, are
              "outcome unknown", and a log that does not reach back to -Since is a coverage gap.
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
    [switch]$OnlyIisLogs,
    [switch]$JsonLines,
    [ValidatePattern('^NEM-[A-Z0-9]+-\d{3}$')][string[]]$ExcludeRule,
    [ValidateRange(0, 1440)][int]$MaxMinutes = 0,
    [switch]$CheckUpdate,
    [switch]$SummaryOnly,
    [switch]$RemediationsExitCode
)

$ErrorActionPreference = 'Continue'
# -SummaryOnly: no console text, so standard output holds only the summary line. Script scope: the caller's session is not changed.
if ($SummaryOnly) { $PSDefaultParameterValues = @{ 'Write-Host:InformationAction' = 'Ignore' }; $WarningPreference = 'SilentlyContinue' }
$ScriptStart = Get-Date
$ScriptVersion = '2.14.0'   # keep equal to "Version:" in the header and the top entry of CHANGELOG.md (a test checks it)
$script:SuspiciousRequests = New-Object System.Collections.Generic.List[object]
$script:HostProcessSignals = New-Object System.Collections.Generic.List[object]
$script:PatchInfo = $null   # set in step 1; $null (logs only, or the step was skipped) means the patch time is unknown

# ----------------------------------------------------------------- prerequisites
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running elevated: Security log, other users'' files and some registry keys will be skipped. Re-run as Administrator.' }
# 32-bit PowerShell on 64-bit Windows sees a redirected System32 and registry (Intune runs scripts that way unless told
# otherwise), so the hunt starts itself again in 64-bit PowerShell with the same parameters and passes the exit code on.
# The command goes as readable text, so process logs and security tools show what runs.
function Get-RelaunchCommand([string]$ScriptPath, [string]$WorkDir, $Bound) {
    $q = { param($s) "'" + ([string]$s).Replace("'", "''") + "'" }
    $parts = foreach ($k in $Bound.Keys) {
        $v = $Bound[$k]
        if ($v -is [switch] -or $v -is [bool]) { "-${k}:`$$(([bool]$v).ToString().ToLowerInvariant())" }
        elseif ($v -is [datetime]) { "-$k $(& $q $v.ToString('o'))" }
        elseif ($v -is [array]) { "-$k $((@($v) | ForEach-Object { & $q $_ }) -join ',')" }
        elseif ($v -is [int]) { "-$k $($v.ToString([Globalization.CultureInfo]::InvariantCulture))" }
        else { "-$k $(& $q $v)" }
    }
    # Without -ExitCode or -RemediationsExitCode the script sets no code, and $LASTEXITCODE would be that of the last tool it ran.
    $setsCode = [bool]$Bound['ExitCode'] -or [bool]$Bound['RemediationsExitCode']
    $cmd = "Set-Location -LiteralPath $(& $q $WorkDir); & $(& $q $ScriptPath) $($parts -join ' '); exit $(if ($setsCode) { '$LASTEXITCODE' } else { '0' })"
    # Windows PowerShell does not escape a double quote inside a native argument, and 32767 is the command-line limit.
    if ($cmd.IndexOf('"') -lt 0 -and $cmd.Length -lt 30000) { $cmd }
}
$script:Wow64Gap = $false
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) {
    $ps64 = "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe"
    $cmd = if ($PSCommandPath) { Get-RelaunchCommand $PSCommandPath (Get-Location -PSProvider FileSystem).ProviderPath $PSBoundParameters }
    if ($cmd -and (Test-Path -LiteralPath $ps64)) {
        Write-Host '32-bit PowerShell: running the hunt again in 64-bit PowerShell.'
        & $ps64 -NoProfile -NonInteractive -ExecutionPolicy (Get-ExecutionPolicy) -Command $cmd
        exit $LASTEXITCODE
    }
    $script:Wow64Gap = $true
    Write-Warning '32-bit PowerShell: System32 paths and the registry are redirected, and 64-bit PowerShell could not be started. Re-run in 64-bit PowerShell.'
}

# ----------------------------------------------------------------- IoCs (refanged)
# Newest last_verified date in data/indicators.json: the indicator lists below were last checked then (report column CatalogueAsOf).
# BEGIN GENERATED IOC AsOf (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$CatalogueAsOf = '2026-12-29'
# END GENERATED IOC AsOf
# BEGIN GENERATED IOC IPs (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocIPs = @(
    # Rapid7
    '38.107.226.234','23.166.88.228','68.168.29.23','67.220.72.79','23.166.88.28','38.114.120.119',
    '38.91.106.108','38.75.137.171','68.168.29.21','23.166.88.129','169.197.142.15','67.220.73.34',
    '38.143.66.60','67.220.85.202','68.164.5.119','38.91.107.112','91.224.92.155','211.167.49.15',
    '104.248.167.239','64.227.29.56','38.33.137.165',
    # Sophos
    '149.104.111.71','179.43.175.22','45.248.9.172','45.86.68.64','45.39.198.18','2.59.219.38',
    '23.95.190.126','38.55.133.238','38.60.235.144','45.82.101.9','46.36.35.71','64.83.17.253',
    '64.120.92.37','70.34.206.199','84.32.70.155','92.44.163.16','103.142.212.35','103.163.66.187',
    '117.238.234.161','124.222.21.29','130.12.182.25','132.243.175.146','140.235.39.236','144.208.127.163',
    '146.70.147.23','149.104.31.205','149.104.83.63','149.248.17.88','151.243.18.14','153.126.164.182',
    '162.35.108.23','167.172.148.209','177.231.251.14','185.194.53.220','198.104.107.142','200.125.32.102',
    '206.238.180.72','208.123.119.125','64.204.80.111','144.76.60.58','221.121.2.177','94.183.156.20',
    '89.39.66.235','81.22.193.248','185.23.253.98','217.138.201.140','9.247.136.111','45.61.129.114',
    '198.200.58.21','158.247.202.78','203.91.76.102','183.82.123.79','51.15.109.222','8.221.108.61',
    '59.110.156.10','204.12.163.85','201.235.66.22','111.124.198.113','103.40.14.87','171.232.252.238',
    '120.199.9.131','110.42.32.117','47.79.86.207','111.170.153.149','8.138.87.19','43.226.58.240',
    '94.103.168.97','222.138.96.137','36.154.76.210','31.24.80.50','117.187.184.207','116.62.4.149',
    '58.87.96.44','114.66.36.40','43.163.227.71','152.233.30.18','103.88.33.101','185.229.190.98',
    '144.52.87.41','82.156.215.91','180.188.16.105','51.75.116.50','156.234.168.2','144.52.87.11',
    '155.117.98.101','104.233.151.35','68.221.224.102','198.38.83.6','191.101.130.216','102.220.160.82',
    '77.74.96.2','146.4.7.30','188.166.25.149','136.244.112.248','103.121.91.75','149.104.78.225',
    '83.96.72.1','188.190.31.57','172.105.169.125','196.206.225.68','196.206.225.70','185.211.100.226',
    '105.66.133.67','42.61.41.5','106.51.68.70','72.2.1.24','91.231.186.50','159.65.135.219',
    '189.105.65.64','210.1.226.5','66.154.101.49','47.243.64.18','177.11.55.112','38.98.2.33',
    '38.98.2.44','67.205.0.146','170.39.193.185','176.52.129.69','111.93.127.58','120.29.5.1',
    '189.172.26.35','181.193.33.234','64.89.161.7','192.163.172.224','193.143.1.163','64.178.113.197',
    '208.169.82.141','51.158.203.95','165.227.148.134',
    # SentinelOne
    '132.243.175.158','197.255.224.29','89.117.1.18','2.56.122.244','206.187.203.9','209.99.185.133',
    '195.58.140.157','186.123.145.205','3.21.38.11','5.230.251.53','38.60.199.128','79.124.60.210',
    '45.76.236.183','93.152.211.221','46.19.138.202','206.188.197.50','212.129.4.209','194.165.16.156',
    '23.94.28.167','82.41.132.11','54.207.171.49','185.163.204.100','82.158.201.28','164.90.129.155',
    '167.148.181.58','83.229.120.114','38.22.91.171','130.94.16.173','206.238.178.71','66.245.221.62',
    '45.225.135.18','150.251.32.82','160.30.136.196','94.125.102.9','67.53.65.2','109.122.254.250',
    # Huntress
    '129.226.91.205','38.102.85.181','180.71.194.241','134.255.225.217','38.242.137.130','104.243.43.115',
    '149.56.17.168','59.96.60.100','193.239.166.54','194.36.178.241','198.211.104.54','107.150.20.229',
    # Field Effect
    '23.166.88.6','146.19.49.222','156.246.93.111','198.46.87.192','160.30.50.119','45.138.12.6',
    '45.138.12.48','162.243.23.150','167.150.100.93','170.231.239.86','206.189.117.150','176.111.224.22',
    '34.47.245.141','34.84.39.66','168.232.86.184','185.93.68.89','176.120.22.147','64.227.72.63',
    '165.22.200.180','188.166.120.117','178.62.234.98','159.223.230.42','188.166.51.155','178.128.255.164',
    '167.71.66.220','167.99.45.48','178.62.233.225','103.94.227.35','43.133.180.96','118.193.77.16',
    '85.11.167.176','160.119.71.127','91.92.47.16',
    # Acronis
    '95.179.136.140','144.31.6.10','130.94.109.54','182.255.88.100','2.57.122.129','130.94.92.168',
    '151.2.181.218','179.43.140.215','172.245.80.44','141.95.72.59','15.235.234.199','38.76.210.37',
    '45.3.54.103','65.111.26.133','79.133.42.141','5.253.57.10',
    # Bitdefender
    '38.33.137.145','38.33.137.163','38.33.129.162','38.33.135.99','212.83.162.37','104.223.123.137',
    '154.66.106.155','91.92.43.233','149.71.98.81','177.72.161.228','87.118.88.159','132.243.166.7',
    # SOCRadar
    '198.211.100.122',
    # N-able
    '64.176.59.221','23.94.252.94','68.164.5.179',
    # ThreatDown
    '103.96.1.40',
    # 360
    '103.96.1.50','157.254.222.237','111.55.75.72','47.94.191.186','47.76.167.113','95.137.214.89',
    # HoneyLabs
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
    '35.229.144.230','35.241.105.140','35.243.124.230','182.134.26.223','134.122.137.20','137.220.133.186',
    '95.135.181.100','165.154.207.121','172.245.30.53','146.70.117.56','135.148.169.50','150.241.246.7',
    '178.128.255.38','137.220.129.21','137.220.137.164','178.128.254.135','188.166.115.134','178.62.241.102',
    '188.166.49.40','68.183.1.199','142.93.137.231','167.99.218.171','159.223.237.211','179.236.99.85',
    '143.244.55.162','206.119.184.30','208.87.206.121','58.151.88.135','104.248.205.91','206.189.14.15',
    '211.43.12.103','144.172.96.5','188.166.8.16','5.189.159.37','218.255.96.245','164.92.153.42',
    '167.99.41.116','206.189.1.160','209.38.110.126','146.190.229.28','178.128.250.176','188.166.104.135',
    '1.164.244.241','76.13.43.70','182.254.155.85','34.83.119.24','142.93.140.92','134.209.197.145',
    '159.223.230.140','68.183.14.177','159.65.206.19','206.189.11.113','112.114.33.134','104.245.174.100',
    '159.122.90.5','134.209.65.117','209.222.98.192','93.152.221.84','103.47.145.180','185.78.164.20',
    '85.215.224.221','167.71.12.187','134.209.86.66','146.190.29.220','188.166.43.83','159.223.237.18',
    # Elastic
    '186.240.199.73','69.48.229.90','149.104.111.81',
    # Arctic Wolf
    '211.167.38.218','211.167.38.226','130.94.37.220',
    # Unit 42
    '168.144.137.247',
    # Symantec
    '89.180.86.231','107.189.10.95',
    # Lupovis
    '143.198.171.155','64.225.113.131','176.65.149.159','176.65.148.91','45.138.12.45','198.13.159.41',
    '20.127.97.15','51.79.162.49','167.104.103.8','89.40.145.75','54.36.62.45','172.86.118.64',
    '172.86.118.94','216.126.224.95','223.165.4.130','91.213.189.7','106.36.197.238','180.110.204.100',
    '185.53.143.134','74.255.67.50','122.51.176.219','1.15.245.10','89.117.57.244','101.227.51.23',
    '108.181.156.209','109.176.207.25','1.95.6.5','161.97.109.91','156.38.30.38','178.91.94.146',
    '177.69.31.179',
    # Datadog
    '107.149.188.45','113.20.3.196','196.251.102.210',
    # Firestorm Cyber
    '48.102.239.2','195.201.167.201','185.177.72.45','107.174.228.78','165.227.132.173',
    # Blumira
    '92.51.2.85',
    # HarfangLab
    '51.146.240.30',
    # Zero Networks
    '52.128.242.90','216.118.252.34',
    # watchTowr
    '187.15.134.252','194.60.201.40','77.216.191.205','74.208.24.179','134.209.196.5','134.209.214.41',
    '137.184.195.44','138.197.154.169','143.110.248.102','159.65.90.60','159.223.33.120','162.243.114.228',
    '178.62.196.82','178.128.46.165','64.227.158.5','27.130.115.161','143.198.48.159','143.198.150.210',
    '146.190.35.59','64.23.190.1','147.182.206.187','162.33.179.204','42.200.172.254','172.86.84.235',
    # SANS ISC
    '143.246.211.95',
    # WithSecure
    '103.85.20.214','156.229.27.131','143.246.58.21','179.43.183.154','43.165.186.129','211.101.239.28',
    '146.19.69.62',
    # eSentire
    '172.86.85.103',
    # JPCERT/CC
    '95.214.181.14','103.213.248.178',
    # SecurityHQ
    '186.190.215.154','45.136.184.135',
    # Microsoft
    '103.169.206.73','177.104.169.18',
    # Defensium
    '198.23.167.193','75.127.14.90','38.128.66.113','134.199.166.178','143.110.211.245','157.245.157.254',
    '167.71.161.77','206.189.114.17','206.189.171.8',
    # OffSec
    '132.243.219.70','174.142.46.24','82.223.0.171','101.43.48.195','188.166.101.170','142.93.230.41',
    '54.255.159.66','176.123.6.128',
    # ReversingLabs
    '154.217.234.2',
    # Seqrite
    '141.98.11.215','199.247.21.239',
    # Guardz
    '111.77.228.4',
    # Forescout
    '5.180.31.24'
)
# END GENERATED IOC IPs
# BEGIN GENERATED IOC Domains (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocDomains = @(
    # Field Effect
    '179.43.175.22.nip.io','filebin.net','td-pool-01.f1push-eino.workers.dev','gulf.moneroocean.stream','moneroocean.stream','888317.xyz',
    'kaquanhao.oss-cn-hongkong.aliyuncs.com','c05.45-39-198-18.sslip.io','c05.118-193-77-16.sslip.io',
    # Huntress
    'un.info.np','pub-9156483da38d45109355f96a7ae12cc1.r2.dev','gupdateonline.com','parsleymedia.com',
    # Acronis
    'webcast-lou-operating-fellowship.trycloudflare.com','friend-longest-interested-clients.trycloudflare.com','greedycat.oss-cn-hongkong.aliyuncs.com','relay.coral-86.eu.org','nemesis-relay.coral-86-2.workers.dev','nemesis-relay.infraestrutura-dab.workers.dev',
    # N-able
    'proxy2.plexmex1bcd.tech',
    # Bitdefender
    'neme.excellentboy.xyz','exoticamart.oss-ap-southeast-1.aliyuncs.com',
    # HoneyLabs
    'aic2.fuckapt.com','files.catbox.moe','mine.c3pool.com','pool.supportxmr.com','alphaprod.s3.amazonaws.com','28ky.co',
    'crossing-builder-alleged-cornwall.trycloudflare.com','good.kiasoe-loop.net','luky.kiasoe-loop.net','www.kiasoe-loop.net',
    # Lupovis
    'openclowrestui.com',
    # Elastic
    'localaiphotoshop.com','near-copper-alligator.myfilebase.com','docushare.b-cdn.net',
    # Kaseya
    'downlsrv.com',
    # Datadog
    'recorde.nameresolve.online','ssl.aaaaaaaa.cyou',
    # HarfangLab
    'www.ll0c.top','c05.143-246-58-21.sslip.io',
    # Divert
    'authshieldmax.com',
    # urlscan.io
    'kargotakibi.org','59281edf.gosite-exo-hu.pages.dev',
    # WithSecure
    'c2.179.43.183.154.sslip.io','94.183.156.20.sslip.io','sync.microsoftupdateonline.com',
    # eSentire
    'plexmex1bcd.tech',
    # Microsoft
    'i.jiancai008.com','i.zhzy999.net','x.trustx.cc','i.vietnam852.com','site.jiancai008.com',
    # ESET
    'ftp.jiancai008.com',
    # SentinelOne
    'cloudharborr.com','uplservice.com','xuanmom.com','vta823e5r15w085x.cfd','4399.sarl','assets.static-cdn-delivery.org',
    '38-86-78-97.sslip.io','cloud.hello-guitar.com','sendio.si','pool.xmr.pw','ftalr-45-83-220-211.free.pinggy.net','lxegh-23-234-91-217.run.pinggy-free.link',
    'ngylj-23-234-91-217.run.pinggy-free.link','gwwhz-173-249-252-81.free.pinggy.net',
    # Threatray
    'yk.bjgdgn.com','24357.6skw.com','123872.xyz','pub-9f713b44098e49fc88246a955a24dd58.r2.dev',
    # ReversingLabs
    '179-43-183-154.sslip.io','179.43.183.154.nip.io',
    # Forescout
    'ftp2.zhzy999.net','d.zhzy999.net'
)
# END GENERATED IOC Domains
# BEGIN GENERATED IOC Hashes (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)
$IocHashes = @{
    # Rapid7
    '49802358d111c1e28a9919f50cc3e42f146381ec27bf3135c32035866ff3f377' = 'Wmdrb - Cobalt Strike loader (Rapid7)'
    # Field Effect
    '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd' = 'Variant D loader script (Field Effect); the file x from 149.104.111.71 (ThreatLocker)'
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'nw.exe - TDGate RAT / miner (Field Effect)'
    '848b00a1917641c94c516f7df6f76cd15430067227fdcb8dbefb75645c8f2259' = 'cve.exe (Field Effect)'
    '64e12790ce9c2034a88f5ab07bbce5ff7f44a0709e06b908a52df239b0ab8cdb' = 'WINMM.dll - side-loaded payload (Field Effect)'
    '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' = 'zoom.exe, a genuine signed Zoom file that side-loads WINMM.dll from C:\Windows\Temp\W<digits> (Field Effect, N-able: detect it by path, do not block the hash). The script rates a match in a Temp folder High, elsewhere Medium'
    'a976f0d51770b827dc18a34203d5553d09c95834183e8a614b648ce5f8963e01' = 'config_oegzvp.tmp - encrypted payload (Field Effect)'
    '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0' = 'default_jsbg.ashx encrypted web shell, hash computed from the Base64 in the command (Field Effect)'
    '3203fba3bb9aae8e212b10dd67e6b03f1643ca4b27e6d4d16218a8f741ae0f3a' = 'w<eight hex>.aspx command web shell, decoded from s.b64 (Field Effect)'
    # Huntress
    '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0' = 'recovery-stage.ps1 (Huntress)'
    '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96' = 'Administrator_svc.ps1 (Huntress)'
    '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb' = 'batch script that installs the netsrv miner (Huntress)'
    '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257' = 'NukeRAT payload from kaquanhao OSS (Huntress); its C2 is 154.217.234.2 (ReversingLabs)'
    '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9' = 'EfsRuntime.cs.gz (Huntress)'
    '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64' = 'Invoke-ConPtyShell.ps1 (Huntress)'
    '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820' = 'ASPX web shell (Huntress)'
    '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28' = 'godpotato-net4.exe (Huntress)'
    '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b' = 'agent-windows-stable Rust miner dropper (Huntress)'
    'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0' = 'malicious svchost.exe (Huntress)'
    '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe' = 'FinalNimAgent.exe (Huntress)'
    '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3' = 'tesst.json miner config (Huntress)'
    'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636' = 'listed in the Huntress IOC CSV without a description'
    '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2' = 'netsrv.exe / netsvc.exe miner, build 1 (Huntress, Acronis)'
    '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa' = 'netsrv.exe / netsvc.exe miner, build 2 (Huntress, Acronis)'
    '802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9' = '1.ps1 from 45.86.68.64 (Huntress, ReliaQuest)'
    '65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a' = 'nms_stage.exe (Huntress)'
    '651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08' = 'payload.dat: Sorry ransomware package (Variant B) in C:\ProgramData\DeviceHealth_<10 hex> (Huntress, Seqrite)'
    'f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd' = 'project.xml: MSBuild inline task that loads the Sorry encryptor (Huntress)'
    '79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d' = 'FileEncryptor20.dll: decrypted Sorry encryptor (Variant B, C2 198.211.104.54); it runs in memory, so a file with this hash is rare (Huntress, Seqrite)'
    '96464d68a41b787d7499302bf37ccaac511f8c144588e299ca782f26025c6f38' = 'datacheck.js, restarted at logon by the UpdateIntegrity task (Huntress; possible Pikabot, not confirmed)'
    'af80fcd4741a28c7505b0ca378ff8c9eb25dc869031b8b7a45c574271703a063' = 'mrmcoreR.dll, a malicious DLL loaded by a copy of the Windows tool mcbuilder.exe (Huntress; possible Pikabot, not confirmed)'
    # Sophos
    'b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410' = 'winhost.exe from 130.12.182.25:8080 (Sophos)'
    '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903' = 'listed by Sophos telemetry without a file name'
    'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee' = 'listed by Sophos telemetry without a file name'
    '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a' = 'listed by Sophos telemetry without a file name'
    '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511' = 'listed by Sophos telemetry without a file name'
    '8e096c05848226d78dd348d8a8697ac424314fe5428233576eb0cd1a9cb87304' = 'listed by Sophos telemetry without a file name'
    'ce86b976ff582588a6f1e87b7f12c250b8952bb1954309a252cb1c1f0dc41d3b' = 'Miner, a renamed XMRig build (Sophos MDR, incident 1)'
    '5305d8d3ee9aa4b136662a890c3d9b723d5fd35355badb4a32adb7411425cea1' = 'project.xml - MSBuild loader of the .sorry ransomware, one of two variants (Sophos MDR)'
    '942643275489f23eca31386cdc522f5dc50fba562ff2d1a04b374b04ccf0dcea' = 'project.xml - MSBuild loader of the .sorry ransomware, second variant (Sophos MDR)'
    '6b3118e9792775dfac3f7d08a7a073abd19437f4b56fb13da4ba5c4f3f16863f' = 'Listed as Sophos telemetry without a file name or role (Sophos CSV)'
    # Acronis
    'd41acb9630a515b755b0bd6d4206c918ac701d14f8ed506f253a3aa0a669bb15' = 'XMRig miner w01cf.exe (Acronis)'
    'df5468167984d614cec6098674b7605c0fd19d6028c932d1565e2d13392a63b5' = 'web-shell writer exi6jlu.exe (Acronis)'
    '958313a5d79f9746dfc993f86b27f14a5b1afde8828c4ce6b1a250317eb2a93e' = 'self-reinstalling implant winsvc.exe / v8agent.exe (Acronis)'
    'a7692814db37ec6303d619f95f42d0448986cd588cd896613f4cc2111a983e53' = 'password-stealer agent p.ps1 (Acronis)'
    'b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe' = 'small PowerShell stager b\p.ps1 (Acronis)'
    'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579' = 'avkiller_2d.zip / a.zip (Acronis TRU)'
    '70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64' = 'dropped driver (Acronis TRU)'
    'f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b' = 'dropped driver (Acronis TRU)'
    'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1' = 'wx.exe miner in C:\ProgramData\b (Acronis TRU)'
    # Bitdefender
    '0c1abd84493b0f6b8599c643fdfa448c3f48b50035f2df16e09f4d1f803e39b7' = 'Ransomware run as svchost.<5 random>.exe in System32; Cynet confirmed it running (Bitdefender, Cynet, ThreatDown, Sophos)'
    '56813d5b3e613d332cb471b1a777c111a87cb16bfa568a23b639f7bc16b17666' = 'nvm.exe dropper from 212.83.162.37 (Bitdefender)'
    'bfb26c32a47b6ddd438b9073067353a3b7dc8083402e7cb5b2330ff89fde023d' = 'file.exe shellcode loader from 104.223.123.137 (Bitdefender)'
    'd245e274640e14121fed06ae492cae09832a07cf156deb44690796f75e37ba08' = 'Chrome-111.exe miner loader from 87.118.88.159 (Bitdefender)'
    '1124fd548bb00538ffc65f1f4c90bbf61adee6f029abb3190b52a507576fb943' = 'v.exe (VMware.exe) from 132.243.166.7 (Bitdefender)'
    # SOCRadar
    '86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b' = 'EfsPotato.exe (SOCRadar)'
    '8524fbc0d73e711e69d60c64f1f1b7bef35c986705880643dd4d5e17779e586d' = 'ps64.exe PrintSpoofer x64 (SOCRadar)'
    'be02ad3f4d5a213a1e081ed5760cc0f062dc1cd60d259c45cde1b02f3d934bf4' = 'psp2.bin PrintSpoofer .NET port (SOCRadar)'
    '95b115038debcff42c6fe6cf1a89e4072b3e03f360ef62460cffcf7f5f4bdda7' = 'pnp46.exe PrintNotifyPotato (SOCRadar)'
    '162e733b7faacddeb01319ad7a35c05aca5954a2832e1b23aad39ec49f6138b2' = 'i4610_pnp.dll / i4610_PNP360.dll PNP360 (SOCRadar)'
    '5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c' = 'mrsx.exe named pipe impersonation tool (SOCRadar)'
    '32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067' = 'd.exe named pipe impersonation tool (SOCRadar)'
    'feddb10673b1a06b53de61fd871c66f13b199244ad3a58686a4d834674837838' = 'payload.ps1 web shell dropper (SOCRadar)'
    'e899643cefefa49c8f330231789a5372e4a0df767f4d080d00b6fdbe2df5a85f' = 'PrintSpoofer build of the Russian-speaking operator (SOCRadar)'
    '00f186ee65275a66cd079f4e887f557bedee2898cc7efc5840c62f7bd077557c' = 'CoercedPotato build of the Russian-speaking operator (SOCRadar)'
    'f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79' = 'sync_status.exe - in-memory route loader (SOCRadar)'
    '0b197845e99680fea65f703410a63b44dfee66341ca3ee240127f6d6ce27c2dc' = 's5b.dll / nso_s5b.dll - loader with TCP relay (SOCRadar)'
    '768c0cdbdeb30c0a261eabee8286fc673a6852d18ac920bc77b0eba2c54e5075' = 's.dll - loader variant (SOCRadar)'
    '9bbe13477917de0d3dcc1df205f8b0e02dc718c352535782ab0eff4e4cad5364' = 'nso_s2.dll - loader variant (SOCRadar)'
    '9448ecdf33ee8eec45a7f9b77419d33fc26bede73a0e91202767f4968584e6dd' = 'nso_s4.dll - data-export loader variant (SOCRadar)'
    '8f5017d7ef7275b104eb17feb92a83b93ca3fb2288541e4489fa8e03211c12e7' = 'nso_s5.dll - data-export loader variant (SOCRadar)'
    'bc732ce1f66a627dc1f8c65e31e5bb032986694938a312171de3a1594af3246c' = 'cs26.exe - .NET staging binary (SOCRadar)'
    'e6c868b117119c29beb7d369093f8ee9690efacba12a8f666cdc139ca757ef9c' = 'gh/x.bin - .NET payload (SOCRadar)'
    # N-able
    '4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918' = 'svhost.exe loader (N-able)'
    'b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7' = 'unpacked RAT, bots/register-poll-result C2 (N-able)'
    # HoneyLabs
    '0736c6871a9076b9efedb334fb7786aa34cb0d598667703e3fe680c21e30b925' = 'XMRig 6.27.0 with a built-in config, dropped as C:\Windows\Temp\svchost.exe (HoneyLabs honeypot)'
    'ad90a97ca1a0e3dbd12fb7ef43447904982168fc577dbc08fa466fabe97cfe17' = 'WebGrease.Ext.dll: gzip .NET HTTP module that runs parameter c through cmd.exe for requests with X-S: k7d2x (HoneyLabs honeypot)'
    # Elastic
    '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7' = 'zoom.exe temporary file, the decrypted second stage (Elastic, Acronis TRU)'
    '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235' = 'agent.exe / logon32.exe (Elastic)'
    'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec' = 'D1.exe (Elastic)'
    '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64' = 'D2.exe (Elastic)'
    '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1' = 'D3.exe (Elastic)'
    '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495' = 'D4.exe (Elastic)'
    'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8' = 'C.exe (Elastic)'
    '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363' = 'S2.exe (Elastic)'
    # Lupovis
    '10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c' = 'ayalwt.dll (Lupovis)'
    'f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476' = 'kjdaajlxp.dll (Lupovis)'
    '87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429' = 'axfyti.dll (Lupovis)'
    '2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527' = 'npp.nzp, Notepad++ backdoor package in C:\ProgramData\MSAgent (Lupovis)'
    '257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90' = 'gp2.exe (Lupovis)'
    '78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5' = 'ps2.exe (Lupovis)'
    'c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c' = 'ps64j.exe (Lupovis)'
    'd9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc' = 'agent.exe of the WinHost crew, written in Go (Lupovis)'
    '54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009' = 'winaie.msi of the WinHost crew (Lupovis)'
    '473d5386e2b6e22a2d718460dbcb33ae2b58e59864a7d2bec672be3d1f2fd2cf' = 'nc.ps1 cloud-credential stealer served by the relay (Lupovis)'
    '7c62121218dd9b40e1ff00c91ec606d04d2ac5a0e54d8b8d2480afd7027fc1a7' = 'gp2.exe potato build of the pentest crew (Lupovis)'
    '8048bfb0dfc79292a5c5ab2176e1058de4edc64c8f1950611e3b03c008a0b405' = 'ps2.exe potato build of the pentest crew (Lupovis)'
    '6834da55663dc125add9749f8e25320dd639b4e4d4a21d92b5e0b7bf641036d3' = 'ps3.exe potato build of the pentest crew (Lupovis)'
    'c84734bffd52a216f5f057b8d860f215d834e2bedd57385e127f30015cf0e1f2' = 'ps_small.exe potato build of the pentest crew (Lupovis)'
    '32ccaf612205bcedef83c7c8ebe42d81a8b0bac1575cc7e415ee3fad2871eafe' = 'psc64.exe potato build of the pentest crew (Lupovis)'
    '439fe9fdd4348a0ad70a3c796e4628d64650cac33abe83395d28f1dd7b230113' = 'psx.exe potato build of the pentest crew (Lupovis)'
    'f95c4e3b5ad0582200e50de8e26dff96b73ee7cd05f81a3c356a8c98e850b6c6' = 'psx.exe potato build of the pentest crew, second version (Lupovis)'
    '1c79f157538f790db2de6b58aa8dbc0152320bcb344a510bf94b8b2cb80f6f69' = 'psx2.exe potato build of the pentest crew (Lupovis)'
    'fd3e82c1f636ce852fef21534957cb618dc28184383268cc8e233639e1b42263' = 'sp64.exe potato build of the pentest crew (Lupovis)'
    'aec01f4ca72e85a9d78c2e0ad5ef37f0a6f201d9c9dcef265971a890cd41653b' = 'spx.exe potato build of the pentest crew (Lupovis)'
    'ddb79c165a61345d31f83f60bbd0cc427fc07fdd3f97c1f8276aeb8cacec154c' = 'spx2.exe potato build of the pentest crew (Lupovis)'
    'c48cf8d63448ec331dcc896fcb20279cc726eb953e2b3bc5b7e4d22f49202793' = 'a2.exe build of the pentest crew (Lupovis)'
    '8217f4ada53b10e34de0562bdff2f83c3828c93f877700ed98e941a44214f611' = 'hello.exe build of the pentest crew (Lupovis)'
    'ddc99bfaa1b4ab211a6994ed342cd71104caa21a263d1dd2d73fb5f90387e812' = 'hi.exe build of the pentest crew (Lupovis)'
    '5866f75eeba6aece778c04d0517264515d7cdb9c1add0dc5bfd27db1eb1aba06' = 'hx.exe build of the pentest crew (Lupovis)'
    '30d8a30a0a9606cf7b4813eed6ed7f7e031b899718f608194a0a90364caeff8f' = 'Chrome-2.exe - UPX-packed 64-bit build (7,793,746 bytes) from the alphaprod S3 bucket, saved as C:\Windows\Temp\Chrome-2.exe (Lupovis)'
    '671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371' = 'SvcTelemetry.exe of the operator that swept Japanese IIS servers (Lupovis)'
    'df15eebcccfcbc6898bf59a61e46dd3098db33cd06da2ff234457cbb9ddc59b5' = 'SvcTelemetry.dll, a DLL beacon meant for C:\Windows\Temp and AppInit_DLLs, calling back on port 9001 (Lupovis)'
    '43bcbcbbda335064a64603f8ac884c0a603da17c0f9af088afbd420758d5b939' = 'bd.bat: one certutil download line of the same operator (Lupovis)'
    # Cynet
    '27b17a1ebe7ce651ece0cb3a4992c8e696e0d83703613adb97f9b1446bd65768' = 'grs.exe, run as grs.exe -cmd (Cynet)'
    # Arctic Wolf
    '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f' = 'nw2.exe, the TdAgent backdoor (Arctic Wolf)'
    '358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3' = 'stage1.txt, the TdAgent PowerShell loader (Arctic Wolf)'
    'a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c' = 'x_fa37eeab7b.txt, a TdAgent loader variant (Arctic Wolf)'
    '405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306' = 'xt.txt, a TdAgent test beacon (Arctic Wolf)'
    '9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85' = '.X19841f-u, a file TdAgent drops in Temp (Arctic Wolf)'
    '187589387605f7975f2c7bd087e9af4d9599c9e8071cb121c2070b17aa9bd753' = 'ns2.dll, the NemMod ASP.NET backdoor that hooks the IIS request pipeline (Arctic Wolf)'
    # Unit 42
    'c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe' = 'README.md: Sorry ransomware note with a qTox contact ID (Unit 42)'
    # Symantec
    '475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db' = 'p214e94.ps1 PowerShell loader (Symantec, NemesIIS-End campaign)'
    '6cf67cc4f8db8c5d03f74398a2f07d7f83d281b6efe316a3e25459540cda32f5' = 'c2py_watch_4c8e5c05.ps1 c2py implant script (Symantec)'
    'ec17d94799abc46b219f2cbcc46652857d2c5fb95b1434992398752385afdd37' = 'run_support.ps1 c2py implant script (Symantec)'
    '1d40ff787d0c23b70fd2f2c16c1d863b0579a549ef3a02661d1022db64a6155c' = 'b.ps1: x.ps1 PowerShell stager saved as b.dat and renamed (Symantec, NemesIIS-VBS)'
    'eae2c9fb5158fcf58135f32912c6d53cae8ddf8c7022593463630b21a9f82cfe' = 'File Symantec lists as suspicious in the NemesIIS-VBS cluster (role not given)'
    '23b12f9cd7a3250d26bd329e4e3691028abf51f9061d9e6e9fc2cda1c7f73432' = 'File Symantec lists as suspicious in the NemesIIS-VBS cluster (role not given)'
    'dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764' = 'File Symantec lists as suspicious in the NemesIIS-VBS cluster (role not given)'
    # Datadog
    'c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112' = 'msedge.exe / svchost.exe / iis2shell.exe - Polygon EtherHiding C2 implant (Datadog)'
    'ba135902eab767b17147f7b6352febb81ea40b624b1e7d89d82a86cb29a89f25' = 'msedge.exe / fontdrvhost.exe - Polygon EtherHiding C2 implant (Datadog)'
    '3942c2478e7505d4bf14cbd6d7950ae80eca21d4e074137fa564f769993391ec' = 'msedge.exe / fontdrvhost.exe - Polygon EtherHiding C2 implant, another build (Datadog)'
    '304c528554cbe9dc262dd40cd8d1c8aeaa7fcfc748f456ea5dd86f13e7c91dd1' = '1.exe / windows-check-tools.exe - custom Go C2 implant (Datadog)'
    'b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a' = 'install-1.bat - MinerMonitor Node.js agent and XMRig installer (Datadog, ReliaQuest)'
    '1f9c4147e4f47efd381759bed6b84b9d058936a0e2d07846f3264837cc1d5b0f' = 'jer1.exe - WinRAR SFX and NSSM coin-miner installer (Datadog)'
    '66b1bb67e80b9db55f091d56f42c6e4b3c6886e928cb12a9e1f98730756c1c3a' = 'webshell.asp - public ASP command web shell (Datadog)'
    '1f017b6c26ffc10fc4dba80fd1156573d280c58bcb1f618a47a5f5c4b6eee6e2' = 'Meterpreter DLL talking to 196.251.102.210 (Datadog)'
    # HarfangLab
    '4d87be1ef0b2d4e54b5cb54a096c2825f1aac298b149787bb2ca8d8151354a62' = 'win_upd.aspx web shell that hides its output in a PNG (HarfangLab)'
    'a653e72320c11f5f1022c54ec9428fa8003fefbd787ed193da19cee741dc8e92' = 'install.ps1 - XMRig installer (HarfangLab)'
    '0fe8837a782e4bd6aa4e54dc1e257cf24de3d1df1aea082f6f8f0a621792190a' = 'p-19.ps1 - information stealer (HarfangLab)'
    '7fa20980ca4f347dd9eed3c34fd2d42cca60dc609196634d2f9868349d189fef' = 'credscan6.ps1 - credential stealer run in memory (HarfangLab)'
    '52aaa217469abbaa7c3bf1e142bc96b03c54e69a1bc575b5cb80af8e0a3bb9c6' = 'nc.ps1 credential stealer, version with an eu.org relay, from a file analysis platform (HarfangLab)'
    'd7a626dcd4a3ccfc0ab8ed4823d734731ed0578663b25130f65c50d9af6bdddc' = 'svchost.exe - nmdl downloader (HarfangLab)'
    '15b6d510237820ef2dc5ceb250f1889d6064c797460f2b84554fa8d62599aaeb' = 'vmware.exe - hcons-agent launcher (HarfangLab)'
    # Divert
    'fdc48c1d1af08eda61ea3a34151c16d6d15772ea56dbea88567f6201454ec2ad' = 'r.ps1 - NMS1 ransomware that encrypts files to .nmss (Divert)'
    '9a61586b5abb725285689e01c9b068ac8299510fd6cb3307f2634d89ba8cc08e' = 'mine.cmd - miner bootstrap of the same operator (Divert)'
    # MoneroOcean issue 45
    'ecd9d40e1e5c688c10058c0ca0a08cf1e6678084813683032d29e869341c2f51' = 'Chrome-2.exe - Monero mining worm from the alphaprod S3 bucket (security researcher report)'
    # watchTowr
    '62521ed82230a0ea3b995bd11719521e5bf17abb70f67a94d01fb638ab79ed45' = '1hu1.exe - first-stage Gh0st RAT downloader, dropped in the w3wp.exe working directory (watchTowr)'
    '581a0c3368a327af66becd559c2741d7ef92e9c52ace9526b8f2bc8867e9cb7d' = 'Online.dll - Gh0st RAT reflective DLL implant (watchTowr)'
    '43acb92c5b662f95037a3fa7cfe5fb321c4907364e120b6e13e2ed42c024bd21' = 'inst178490.hta - cryptominer dropper from 2.57.122.129:9099 (watchTowr)'
    # Infrawatch
    '1db82169abee385db44f332d5307ddc63a2f00dcc7cd6faeedfc9165daa0e93e' = 'Loader, an earlier build (Infrawatch)'
    '2aaa6cc9984ccb8c67847a985a37d8f76ddb5d77591fe21e94350296bac10519' = 'Payload carried inside the loaders (Infrawatch)'
    'ff8e50436785427fef9aff7c348a7293cbc820a13714d901e057bd7398b555af' = 'tdrv2.exe - test program, purpose not known (Infrawatch)'
    # SANS ISC
    '6b802e0b0f20c74edd7761f99e9f4dab392246ef0e7feaf09744cd5a46c58c32' = 'VMware.exe from 64.204.80.111, saved as v.exe (SANS ISC diary 33602; hash given only as a VirusTotal link)'
    # eSentire
    '02ffab86036c1ba034e8b040f07728a27d2a3e8b554c73f47362a730d8a0cae4' = 'Cobalt Strike beacon, decoded in memory by its loader (eSentire)'
    '648ac4311e9ccd70ebf9f7ee49b857ea410fd75327be6d9807d8119ca3db33f9' = 'Stage 2 PowerShell loader of a Cobalt Strike beacon (eSentire)'
    '96661e3d54e85246176c356549cb31dbcc02e6bfa840d8e2607c5d9885676d6d' = 'WolF web shell (eSentire)'
    '4e6ed73b67a01a3ca438d18f13a9f8c129b2a5a8d96064b3a825bb8a1dbcd467' = 'AntSword eval web shell, ant.aspx (eSentire)'
    'de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728' = 'EtherSnake, a Python backdoor that reads its C2 from a smart contract (eSentire, ReliaQuest)'
    # Microsoft
    '02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41' = 'sihosts.exe, the NemesIIS Autohunt worm (Microsoft, Beazley, Forescout; ESET gives its SHA-1)'
    '3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647' = 'iis.exe / iisadmin.exe.exe, loader of the NemesIIS Autohunt worm (Microsoft, Beazley)'
    '9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83' = 'Loader of the NemesIIS Autohunt worm (Microsoft, Forescout)'
    '31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3' = 'The NemesIIS Autohunt worm, a second build (Microsoft, Forescout)'
    # LevelBlue
    'cbb8f8a2d15268bd0cea5221e2c11994082ea1d2af7845b4dd58c51728bd6e7b' = 'nx.aspx, file name only (LevelBlue SpiderLabs)'
    '209bd3b57a87aa2adcfb17ad2d618c570b4a338c7b1b60176f1bd262425920c5' = 'nx.php, file name only (LevelBlue SpiderLabs)'
    'fa47401fc174698bcd621040c9b183f1abea56e17d5f7d992fec6118339aff00' = 'FujimiHelper.exe, file name only (LevelBlue SpiderLabs)'
    # ReversingLabs
    '82467fa1aa78855efa7a82b6592481c5e249bd8aa6fc5a11a85177f0ddbf4836' = 'PowerShell dropper of a Cobalt Strike beacon (ReversingLabs)'
    '52cd6909d06b3fb07bb8bbde54ec317463051f2c937cc425d7fd12be9ae533c9' = 'PowerShell dropper of a Cobalt Strike beacon (ReversingLabs)'
    '68d7093b581fcbc1e833dc523d016d6618c9e53881e1cd8965bf2e56b171410a' = 'nk_fud_multi4.exe, NukeRAT from 179.43.183.154, saved as C:\Windows\Temp\nkp6.exe on an affected server (ReversingLabs; WithSecure saw the delivery)'
    '9a5e5e58f2e4a3e394ba47acdd167a707c179b06ee6b6a103debb8ce5c217fa8' = 'nk_fud_a.exe, a second NukeRAT build from 179.43.183.154; not seen on a victim (ReversingLabs)'
    # Guardz
    '8c73ad1d52bc67b0fcb4b9a1b1b29ea242ba3fc8efbe3e89230d9e106da33863' = 'install-1.bat from 182.255.88.100, saved as C:\Windows\Temp\i.bat (Guardz)'
    # Defensium
    '3ad0699cb0dfab2bc009ba51e549c9a842c4cefca570274cc91c8c43198b6b23' = 'C# ASPX web shell that answers only to a key in a request header (Defensium)'
    # Threatray
    '02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '09b7d4acf3ca2a053f454da4dffbdbf8274702267618d5e5c7e47df431bd57fe' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '10c7282e532752ef9914d8d6d3ba4b7ad070a1a212914332c0e9c29f71df2392' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '251459d5c4bfc6b27ea7c140fe0a5c89a1169043f1ff8cae59bad1ccc03916bd' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '28d236dab1352e46925c2f4a7fa6898ef7011f8e434807616399417be29a48c9' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '5a4deeaaf20897c1afa4404d9790db4ca57a81580db090bb0618c3b3152034a4' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '662d062a08f454955ae13557bd74e4dab423104757b03ba206097421e0304349' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '7084b5fae414e06cd6f5e04d5793fd84375ae444623d5a3d83ccf2f596905200' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '75e2ed10afc31d1e88dae2d276aedbe667b41a9105611225c346c32bc453c3c5' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '8640260dadb3e5531dbb57033da69cf2c5af7351bfd758b34bbcdf5ffcba8fe3' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '91a28e8c6ebf8ec31e49bb5ce175d81ed1e539dc37b54450f739a551c51b058b' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '9a7a8e86d7a19914ba8d8694416e01a6a51bbdbb8eaa778897bf1a4a632f226f' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '9d7e89002b02d1e235183a0c1956894301475f9094e4e9f65fb56b690d5b31b9' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    'a0c7332672bf798d43c396d311b9bfc239871206ed0f42333b0abe3f91be36bf' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    'bca583bd862502c4840108c6f5e545a124972ec302e9a082ed25cbaf2cb5b6eb' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    'ce1e0d82f14af85fa3a275a0391f77b60ec60aa22ca8cd60b9ab8bb57426ef22' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    'b54101adc58235c3b58330b9be2a54d1be3081586a3e676114142c27282be515' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '6182af5049da253038d9fba57d4c5b9094a6d6c05726bfa34f9badc8331787ef' = 'DSHBackdoor variant, a family deployed through NemesIIS (Threatray)'
    '6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5' = 'TDGate, Windows variant (Threatray)'
    '60db43c2b735e6c9287eb11e2c2127f9873e7868754831e86388af1d76a9ea35' = 'TDGate, Windows variant (Threatray)'
    # Seqrite
    '33e2972836180534766168e6971e8ac2ec098b849bba6fa6de45499e6d86bad0' = 'FileEncryptor20.dll: Sorry ransomware Variant A with its C2 143.198.171.155, same hash in two waves; it runs in memory, so a file with this hash is rare (Seqrite)'
    '9320afe66c18375ed34127874ab1ea7cbaf0e4cd845281da5cb40b515ff05533' = 'payload.dat: Sorry ransomware Variant A package in C:\ProgramData\DeviceHealth_<10 hex>, identical in three folders (Seqrite)'
    # ThreatLocker
    '9916f2460dd65e01a3144dfe4287208d77d4abcd4040acdf697b256146a8253d' = 'bootstrap.ps1, stage 2 of the Millenium RAT and miner chain from 77.239.124.139:6477/v1/bootstrap (ThreatLocker)'
    '6256c955f4f406ec5bdecdcb5f64c10bbb05981e23f58f3956760d8ca3b92938' = 'agent.exe, Millenium RAT v4.6 from 77.239.124.139:6477/v1/agent (ThreatLocker)'
    '7c59fac38d9468e0f6fdc8edbc8225fc47d5904b658be62b8c475cd2ce02950b' = 'report.ps1: sends the last lines of the miner log to /v1/log (ThreatLocker); a small script that may differ per host'
    '3a6b60c17904faeb7c0697f55c1f1bba31a098f7d00993109c943ecdff8d00a5' = 'watchdog.cmd: keeps the XMRig miner daemon.exe running (ThreatLocker); a small script that may differ per host'
    # Forescout
    '8faf7ac5e6e60927a2e5a6e34891bfd57dcb9b09bde1c7f0cfdf1ce09e444d08' = 'App.Core.dll, a managed IIS implant (module App.Core.RequestModule) from an attacker''s open directory, not from a victim (Forescout)'
    '29dc8ce5c77b2aa1ddccdaa76ee17dd3f0d45e4b1aef789a699850d17e791786' = 'Native loader related to the NemesIIS Autohunt worm, from an attacker''s open directory (Forescout)'
}
# END GENERATED IOC Hashes
# December 8, 2026 .NET Framework fixes, from Microsoft's MSRC update guide (CVE-2026-142748, revision 2.2 of 2026-12-23,
# which only made the updates offered to Hyper-V systems; the fixed builds are unchanged).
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
# Release numbers: 4.6.2 = 394802, 4.7.2 = 461808, 4.8 = 528040, 4.8.1 = 533320. Win11 26H2 (build 26300) has its own
# 4.8.1 branch: its October build 4.8.10008.0 is not fixed but is above the 4.8.9366.0 of every other 4.8.1 system.
function Get-FixedWebBuild {
    param([int]$Release, [int]$OsBuild)
    if ($Release -ge 533320) { if ($OsBuild -eq 26300) { [version]'4.8.10011.0' } else { [version]'4.8.9366.0' } }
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
# (2026-12-11) only added Visual Studio rows, revision 2.1 (2026-12-12) only changed the FAQ and revision 2.2 (2026-12-14)
# repeats revision 2; the Windows builds below are unchanged.
# Fixed Windows revisions (UBR) per build. Fix: the normal update. Server 2025 and Win11 24H2 to 26H2 also have a lower
# hotpatch fix (Hotpatch). Dec8 is the normal December 8 update, which is above the hotpatch fix but does not have this
# fix; it is the only normal build between the two (Microsoft's release history, read 2026-12-15).
# Bleed: the lowest revision with the CVE-2026-145705 (IIS2Bleed) fix of December 8, the hotpatch where there is one (MSRC;
# Server 2016 has no row).
# shortcut: Server 2012 / 2012 R2 and Win11 23H2 have no MSRC row, so no check; revisit if MSRC adds them.
function Get-FixedOsRevision {
    param([int]$OsBuild, [bool]$IsServer)
    switch ($OsBuild) {
        14393 { @{ Fix = 9784 } }
        17763 { @{ Fix = 9625; Bleed = 9623 } }
        { $_ -in 19044, 19045 } { @{ Fix = 7943; Bleed = 7940 } }
        20348 { @{ Fix = 6019; Bleed = 6016 } }
        26100 { if ($IsServer) { @{ Fix = 34034; Hotpatch = 33922; Dec8 = 34029; Bleed = 33917 } } else { @{ Fix = 10251; Hotpatch = 10187; Dec8 = 10248; Bleed = 10185 } } }
        { $_ -in 26200, 26300 } { @{ Fix = 10251; Hotpatch = 10187; Dec8 = 10248; Bleed = 10185 } }
        28000 { @{ Fix = 3782; Bleed = 3779 } }
    }
}
# $Need: one row of Get-FixedOsRevision. From Hotpatch up to Dec8 a server is on the hotpatch track and has the fix.
function Test-OsRevisionFixed($Need, [int]$Ubr) {
    [bool]($Ubr -ge $Need.Fix -or ($Need.Hotpatch -and $Ubr -ge $Need.Hotpatch -and $Ubr -lt $Need.Dec8))
}
function Get-OsPatchRow([int]$OsBuild, [int]$Ubr, $Need) {
    $at = "Windows $OsBuild.$Ubr"; $fix = "$OsBuild.$($Need.Fix)"
    if (Test-OsRevisionFixed $Need $Ubr) {
        $s = if ($Ubr -ge $Need.Fix) { "$at is at or above the CVE-2026-105519 fix ($fix)." } else { "$at has the CVE-2026-105519 fix through the December 10 hotpatch ($OsBuild.$($Need.Hotpatch))." }
        if ($Need.Bleed) { $s += ' That update also includes the CVE-2026-145705 (IIS2Bleed) fix.' }
        return [pscustomobject]@{ Severity = 'Info'; Text = $s }
    }
    $s = if ($Need.Hotpatch -and $Ubr -ge $Need.Hotpatch) { "$at has the December 8 update, not the December 10 one with the CVE-2026-105519 fix ($fix): install it." }
         else { "$at is BELOW the CVE-2026-105519 fix ($fix$(if ($Need.Hotpatch) { ", or $OsBuild.$($Need.Hotpatch) with hotpatching" })): install the December 10 out-of-band Windows update." }
    $bleed = if (-not $Need.Bleed) { '' } elseif ($Ubr -ge $Need.Bleed) { ' This build has the CVE-2026-145705 (IIS2Bleed) fix.' }
             else { ' This build also lacks the CVE-2026-145705 (IIS2Bleed) fix of December 8; Microsoft has reliable evidence that this bug is exploited (2026-12-16). The December 10 update fixes both.' }
    [pscustomobject]@{ Severity = 'Medium'; Text = "$s This is a separate IIS bug, exploitable when an app uses ASP.NET Forms authentication or URL based authorization.$bleed" }
}
# Event and log times come as UTC or local; compare dates in local time, as Get-HotFix gives them.
function ConvertTo-LocalTime([datetime]$Time) { if ($Time.Kind -eq [DateTimeKind]::Utc) { $Time.ToLocalTime() } else { $Time } }
# Was the .NET fix active at $Time? $Patch: Known (patch state read on this host), Exposed (the fix is not active now),
# InstalledOn (first install day of a fix update, $null when not listed) and ActiveFrom (Get-FixActiveFrom, $null when not
# known). Anything that cannot be shown is 'Unknown'.
# Get-HotFix's InstalledOn is a day with no time zone, and Windows writes the UTC day: an update installed at 23:10 on
# 14 December, Pacific time, shows 15 December. The local and the UTC day of a moment, earliest first, so that every
# comparison with InstalledOn holds whichever day Windows wrote. $Zone is the server's time zone.
function Get-DayPair([datetime]$Time, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local) {
    $u = if ($Time.Kind -eq [DateTimeKind]::Utc) { $Time } else { try { [TimeZoneInfo]::ConvertTimeToUtc([datetime]::SpecifyKind($Time, 'Unspecified'), $Zone) } catch { $Time.ToUniversalTime() } }
    @($u.Date, [TimeZoneInfo]::ConvertTimeFromUtc($u, $Zone).Date) | Sort-Object
}
function Get-PatchStateAt([datetime]$Time, $Patch, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local) {
    if (-not $Patch -or -not $Patch.Known) { return 'Unknown' }
    if ($Patch.Exposed) { return 'Unpatched' }
    if ($Patch.InstalledOn -and (Get-DayPair $Time $Zone)[1] -lt ([datetime]$Patch.InstalledOn).Date) { return 'Unpatched' }
    if ($Patch.ActiveFrom -and (ConvertTo-LocalTime $Time) -ge (ConvertTo-LocalTime ([datetime]$Patch.ActiveFrom))) { 'Patched' } else { 'Unknown' }
}
# When the .NET fix became active, or $null when that is not known. $Fixes: installed fix updates (HotFixID, InstalledOn,
# which Get-HotFix gives as a date only); $SetupEvents: Kb, State ('Staged' or 'Installed') and Time from the Setup log,
# to the second; $LastBoot: the last start. A fix counts only after a start that came after its install began (its Staged
# record, else its Installed record), and then from the later of its Installed time and the last start: Windows corrects
# the last start time when the clock is set, but a time written seconds after a start can be off. Never patched too early.
function Get-FixActiveFrom($Fixes, $SetupEvents, [datetime]$LastBoot, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local) {
    $from = $null
    foreach ($f in [object[]]$Fixes) {
        $ev = @($SetupEvents | Where-Object { $_.Kb -eq $f.HotFixID })
        $inst = $ev | Where-Object State -eq 'Installed' | ForEach-Object { $_.Time } | Sort-Object | Select-Object -Last 1
        if ($inst) {
            $staged = $ev | Where-Object { $_.State -eq 'Staged' -and $_.Time -le $inst } | ForEach-Object { $_.Time } | Sort-Object | Select-Object -Last 1
            if ($LastBoot -le $(if ($staged) { $staged } else { $inst })) { return }
            $a = if ($inst -gt $LastBoot) { $inst } else { $LastBoot }
        } else {
            # no Setup record (log overwritten): only the day is known, so only a start on a later day, local and UTC, counts
            if (-not $f.InstalledOn -or (Get-DayPair $LastBoot $Zone)[0] -le ([datetime]$f.InstalledOn).Date) { return }
            $a = $LastBoot
        }
        if (-not $from -or $a -gt $from) { $from = $a }
    }
    $from
}
# Fix updates installed on a later day than the last start, local and UTC (see Get-DayPair).
function Get-FixesAfterBoot($Fixes, [datetime]$LastBoot, [TimeZoneInfo]$Zone = [TimeZoneInfo]::Local) {
    $last = (Get-DayPair $LastBoot $Zone)[1]
    @($Fixes | Where-Object { $_.InstalledOn -and ([datetime]$_.InstalledOn).Date -gt $last })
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
# True when there are High or Medium findings and every one of them is an exploitation attempt (requests, errors), so
# nothing found on the host shows that an attempt worked. Exposure rows are not findings here.
function Test-AttemptsOnly($Rows) {
    $f = @($Rows | Where-Object { -not (Test-ExposureRow $_) -and $_.Severity -in 'High', 'Medium' })
    $f.Count -gt 0 -and -not @($f | Where-Object {
            $t = if ($_.PSObject.Properties['EvidenceType'] -and $_.EvidenceType) { $_.EvidenceType } else { Get-DefaultEvidenceType $_.Check $_.Severity }
            $t -ne 'ExploitationAttempt' }).Count
}
# Did the attempts meet patched code? $Times: the known attempt times; $Untimed: attempts without a readable time;
# $Exposed: a finding says the fix may not be in effect now (a compatibility override, for example). Returns $null
# without attempts, else 'Patched', 'Unpatched', 'Exposed' or 'Unknown'. One attempt of unknown time makes it 'Unknown'.
function Get-AttemptOutcomeState($Times, [int]$Untimed, $Patch, [bool]$Exposed) {
    $t = @($Times | Where-Object { $_ } | Sort-Object)
    if (-not $t.Count -and -not $Untimed) { return }
    if ($Untimed) { return 'Unknown' }
    $state = Get-PatchStateAt $t[0] $Patch
    if ($state -eq 'Patched' -and $Exposed) { 'Exposed' } else { $state }
}
# Rows that only show a try (a request, an error event, a carrier read, an inbound connection), all with a time the outcome
# check reads. NEM-HTTP-009 (IIS2Bleed, an HTTP.sys bug) and NEM-HTTP-013 (CVE-2026-105519, an IIS bug) have their own
# Windows fixes, which the .NET fix does not replace; host evidence keeps its rating.
$ProbeChecks = 'IIS log: *', 'IIS rule NEM-HTTP-0*', 'Attacker-IP / exploit requests in IIS logs', 'Related exploitation sequence',
    'ViewState verification failed (1316)', 'ASP.NET traversal error (1309)', 'ASP.NET event with exploit text (*', 'w3wp read WinSxS default.aspx (4663)', 'Firewall log: attacker IP'
$script:OtherCveRules = @('NEM-HTTP-009', 'NEM-HTTP-013')
function Test-ProbeRow($Row) {
    $c = $Row.Check
    $Row.EvidenceType -eq 'ExploitationAttempt' -and -not @($OtherCveRules | Where-Object { $c -like "IIS rule $_*" }).Count -and @($ProbeChecks | Where-Object { $c -like $_ }).Count -gt 0
}
# When the fix was active before the first attempt, these rows go from Medium to Info. Returns how many changed.
function Set-ProbeRowsInfo($Rows) {
    $n = 0
    foreach ($r in [object[]]$Rows) {   # not @($Rows): the unary array operator throws on List[object] in Windows PowerShell 5.1
        if ($r.Severity -ne 'Medium' -or -not (Test-ProbeRow $r)) { continue }
        $r.Severity = 'Info'; $r.Detail = "$($r.Detail) Rated Info: the fix was active before the first attempt."; $n++
    }
    $n
}
# Excel runs a cell that starts with = + - or @ as a formula, and Detail can hold attacker-controlled log or command text.
function Get-SafeCsvText([string]$Text) { if ($Text -match '^\s*[=+\-@]') { "'" + $Text } else { $Text } }
# Telemetry coverage states (section 12). The gap states are the ones that mean "could not inspect", which feed the exit code.
# 'Incomplete': the source was read, but it does not reach back to -Since (a log that was overwritten, or that started later).
$script:CoverageStates    = @('Not configured', 'Not available', 'Access denied', 'Read failed', 'Incomplete', 'No relevant events', 'Successfully inspected')
$script:CoverageGapStates = @('Not configured', 'Not available', 'Access denied', 'Read failed', 'Incomplete')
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
# -ExcludeRule: rule ID -> suppressed findings per severity. A suppressed finding is counted, so the report can say what was left out.
$script:ExcludedRules = @{}
function Test-SuppressedFinding([string]$RuleId, [string]$Severity) {
    if (-not $RuleId -or -not $script:ExcludedRules.ContainsKey($RuleId)) { return $false }
    $script:ExcludedRules[$RuleId][$Severity]++
    $true
}
function Get-ExclusionReport {
    foreach ($k in @($script:ExcludedRules.Keys | Sort-Object)) {
        $c = $script:ExcludedRules[$k]
        [pscustomobject]@{ Rule = $k; High = $c.High; Text = "${k}: $($c.High + $c.Medium + $c.Info) finding(s) suppressed ($($c.High) High, $($c.Medium) Medium, $($c.Info) Info)" }
    }
}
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
# $Run (New-RunInfo) adds the same run values to every row, after the other columns, so rows from many servers can be merged.
function Get-ReportRows($Rows, [bool]$ForCsv, $Run) {
    $out = @($Rows | Select-Object Severity, Check,
        @{ n = 'Detail'; e = { Protect-Evidence ([string]$_.Detail) } },
        Host, Tool, EvidenceType, Confidence, RuleId, TimestampUTC, SourceFile, SourceLineNumber, SourceIP, HttpMethod, HttpStatus,
        @{ n = 'MatchedIndicators'; e = { Protect-Evidence ([string]$_.MatchedIndicators) } },
        CorrelationId, RecommendedAction)
    if ($Run) { foreach ($r in $out) { foreach ($k in $Run.Keys) { $r.PSObject.Properties.Add([psnoteproperty]::new($k, $Run[$k])) } } }
    if ($ForCsv) { foreach ($r in $out) { foreach ($p in $r.PSObject.Properties) { if ($p.Value -is [string]) { $p.Value = Get-SafeCsvText $p.Value } } } }
    $out
}
# Exit code for -ExitCode. Order matters: an indicator outranks exposure, exposure outranks a coverage gap.
function Get-HuntExitCode($Counts, [bool]$HasGaps) {
    if ($Counts.High) { 2 } elseif ($Counts.Medium) { 1 } elseif ($Counts.Exposure) { 4 } elseif ($HasGaps) { 3 } else { 0 }
}
# Intune Remediations runs its remediation script only on exit code 1 ("issue detected"), so every finding code becomes 1.
function Get-ProcessExitCode([int]$Code, [bool]$Remediations) { if ($Remediations) { [int]($Code -ne 0) } else { $Code } }
function ConvertTo-UtcText([datetime]$Time) { $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
function New-RunInfo([string]$Version, [string]$RunId, [datetime]$Start, [datetime]$End, [datetime]$Since, [string]$CatalogueAsOf) {
    [ordered]@{ ToolVersion = $Version; RunId = $RunId; RunStartUTC = (ConvertTo-UtcText $Start); RunEndUTC = (ConvertTo-UtcText $End)
        HuntSinceUTC = (ConvertTo-UtcText $Since); CatalogueAsOf = $CatalogueAsOf }
}
# The run's outcome for fleet tools. exitCode is the code -ExitCode sets, also when it is not used. attempts: requests in the
# IIS and HTTPERR logs rated as exploitation attempts; attemptsOnly: see Test-AttemptsOnly; outcomeUnknown: attempts reached
# a server that was not patched then, or whose patch time is not known; mode: host, or logsOnly (-OnlyIisLogs).
function Get-RunSummary($Counts, $Gaps, [bool]$Partial, $Excluded, $Run, [string]$Report, [string]$LatestVersion,
    [int]$Attempts, [bool]$AttemptsOnly, [bool]$OutcomeUnknown, [string]$Mode = 'host') {
    $code = Get-HuntExitCode $Counts (@($Gaps).Count -gt 0)
    [ordered]@{
        verdict = switch ($code) { 2 { 'High' } 1 { 'Medium' } 4 { 'Exposure' } 3 { 'CoverageGap' } default { 'NoIndicators' } }
        exitCode = $code; high = [int]$Counts.High; medium = [int]$Counts.Medium; exposure = [int]$Counts.Exposure
        gaps = @($Gaps).Count; partial = $Partial
        attempts = $Attempts; attemptsOnly = $AttemptsOnly; outcomeUnknown = $OutcomeUnknown; mode = $Mode
        excludedRules = @($Excluded)
        host = $env:COMPUTERNAME; version = $Run.ToolVersion; latestVersion = $(if ($LatestVersion) { $LatestVersion } else { $null })
        runId = $Run.RunId; report = $Report
    }
}
# One line of JSON within $Max characters (N-able accepts 1,000 characters of output, Intune Remediations 2,048). Verdict and counts come first; when the line
# is too long, the rule list is shortened, then the start of the report path.
function ConvertTo-SummaryLine($Summary, [int]$Max = 1000) {
    $s = [ordered]@{}; foreach ($k in $Summary.Keys) { $s[$k] = $Summary[$k] }
    $rules = @($s.excludedRules); $keep = $rules.Count
    while ($true) {
        $line = ConvertTo-Json -InputObject $s -Compress -Depth 3
        if ($line.Length -le $Max) { return $line }
        if ($keep -gt 0) { $keep--; $s.excludedRules = @(@($rules | Select-Object -First $keep) + "+$($rules.Count - $keep) more"); continue }
        $s.report = '...' + $s.report.Substring([Math]::Min($s.report.Length, $line.Length - $Max + 3))
        return (ConvertTo-Json -InputObject $s -Compress -Depth 3)
    }
}
# JSON Lines (jsonlines.org): UTF-8 without BOM, one object per line, LF, a final newline. The last line is the summary.
function Write-JsonLinesReport([string]$Path, $Rows, $Summary, $GapNames) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($r in $Rows) {
        $o = [ordered]@{ RecordType = 'Finding' }
        foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = $p.Value }
        [void]$sb.Append((ConvertTo-Json -InputObject $o -Compress -Depth 3)).Append("`n")
    }
    $o = [ordered]@{ RecordType = 'Summary' }
    foreach ($k in $Summary.Keys) { $o[$k] = $Summary[$k] }
    $o['coverageGaps'] = @($GapNames)
    [void]$sb.Append((ConvertTo-Json -InputObject $o -Compress -Depth 3)).Append("`n")
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
}
# -CheckUpdate: the latest GitHub release (the most recent one that is not a draft or pre-release). This is the script's
# only network connection. The reply is not trusted: only a tag that parses as a version is used, and the link shown is fixed.
$script:ReleaseApi = 'https://api.github.com/repos/valystrum/Valystrum-NemesIIS-Hunt/releases/latest'
$script:ReleasesUrl = 'https://github.com/valystrum/Valystrum-NemesIIS-Hunt/releases/latest'
function Compare-HuntVersion([string]$Current, [string]$LatestTag) {
    $c = $null; $l = $null
    if (-not [version]::TryParse($Current, [ref]$c) -or -not [version]::TryParse(($LatestTag -replace '^v', ''), [ref]$l)) { return 'Unknown' }
    if ($l -gt $c) { 'UpdateAvailable' } elseif ($l -eq $c) { 'UpToDate' } else { 'Newer' }
}
function Get-LatestRelease([string]$Version, [int]$TimeoutSec = 10) {
    try {
        # Windows PowerShell 5.1 may not offer TLS 1.2 by default, and GitHub requires it.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $r = Invoke-RestMethod -Uri $script:ReleaseApi -Headers @{ 'User-Agent' = "Valystrum-NemesIIS-Hunt/$Version"; Accept = 'application/vnd.github+json' } -TimeoutSec $TimeoutSec -UseBasicParsing -ErrorAction Stop
        [pscustomobject]@{ Tag = [string]$r.tag_name; Error = '' }
    } catch { [pscustomobject]@{ Tag = ''; Error = $_.Exception.GetBaseException().Message } }
}
function Get-VersionCheck([string]$Current, $Release) {
    $state = if ($Release.Error) { 'Unknown' } else { Compare-HuntVersion $Current $Release.Tag }
    $latest = if ($state -ne 'Unknown') { $Release.Tag -replace '^v', '' } else { '' }
    $why = if ($Release.Error) { [string]$Release.Error } else { 'the reply had no version number' }
    if ($why.Length -gt 150) { $why = $why.Substring(0, 150) + '...' }
    $text = switch ($state) {
        'UpdateAvailable' { "Version $latest is available; this is $Current. Get it from $script:ReleasesUrl" }
        'UpToDate'        { "$Current is the latest release." }
        'Newer'           { "$Current is newer than the latest release ($latest)." }
        default           { "Could not check for a newer version ($why). See $script:ReleasesUrl" }
    }
    [pscustomobject]@{ State = $state; Latest = $latest; Text = $text }
}
# Without any network access: how old the built-in indicator lists are ($CatalogueAsOf), -1 when the date is unknown.
function Get-CatalogueAgeDays([string]$AsOf, [datetime]$Now) {
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($AsOf, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) { return -1 }
    [int][Math]::Floor(($Now.Date - $d).TotalDays)
}
# Older than 14 days, unless -CheckUpdate just showed that no newer release exists.
function Test-CatalogueStale([int]$AgeDays, [string]$UpdateState) { $AgeDays -gt 14 -and $UpdateState -notin 'UpToDate', 'Newer' }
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
# PoC markers that only public detection packs report (Medium: not checked against the exploit code): @NEM@ in a request
# and __nem_ in a compiled page (ubais7). NEMESIISEND<4 hex> closes command output (Sophos X-Ops, Table 1 of its live blog;
# Tenrion618 spelled it NEMESISEND, so both spellings match).
$script:CommunityMarkerRx = '@NEM@|%40NEM%40|__nem_|NEMESII?SEND'
function Test-CommunityMarkerBytes([byte[]]$Bytes) {
    if ((Get-ByteText $Bytes) -match $CommunityMarkerRx) { $Matches[0] }
}
# Hudson Rock: one operator's web shell replies with identity=, user=, machine=, ..., x64proc=, x64os=.
function Test-IdentityShell([byte[]]$Bytes) {
    $t = Get-ByteText $Bytes
    ($t -match 'x64proc=') -and ($t -match 'x64os=')
}
# Huntress (YARA NemesIIS_VB_CodeDOM_Breakout): the generated VB source of the published exploit. It holds the carrier path,
# a static constructor that uses the request or response, a U+2028 line break and a curly quote, and at least two of the
# statements that repair the code after the breakout. Read as UTF-8 and as UTF-16, as the rule does. Lupovis: the Sorry
# loader and a SharePoint machine-key stealer rename the repair statements (#If n=0, Sub P(__ctrl)), break lines inside
# expressions with U+2028 (\s matches it), compile pages of RD Web Access (tsportalwebpart, tsportalwebfeed) as well as the
# Web Site Administration Tool, and the stealer compiles C# from the request with CompileAssemblyFromSource. ReversingLabs:
# attackers also target logon.aspx and console.aspx pages in WinSxS, so any page under WinSxS counts as the carrier.
$script:BreakoutParts  = @('#ExternalSource\(', '[/\\]Windows[/\\]WinSxS[/\\]', '[/\\]\w+\.aspx',
    'HttpContext\s*\.\s*Current\s*\.\s*(Response|Request)', 'Shared\s+Sub\s+New|CompileAssemblyFromSource')
$script:BreakoutGuards = @('#If\s+\w+\s*=\s*0', 'Sub\s+\w+\s*\(\s*__ctrl\s*\)', '#Const\s+\w+\s*=\s*1', '#End\s*If')
function Test-BreakoutSource([byte[]]$Bytes) {
    foreach ($t in [Text.Encoding]::UTF8.GetString($Bytes), [Text.Encoding]::Unicode.GetString($Bytes)) {
        if ($t.IndexOf([char]0x2028) -lt 0 -or ($t.IndexOf([char]0x201C) -lt 0 -and $t.IndexOf([char]0x201D) -lt 0)) { continue }
        if (@($BreakoutParts | Where-Object { $t -notmatch $_ }).Count) { continue }
        if (@($BreakoutGuards | Where-Object { $t -match $_ }).Count -ge 2) { return $true }
    }
    $false
}
# Elastic: ASP.NET keeps a <preserve ... virtualPath="..."> record (.compiled) for each page it compiles. In the exploit's
# record the virtualPath closes the VB directive (a quote, a comma, a line number with an optional type suffix and a
# bracket) and then breaks the line, so code follows. The quote and the break may be XML-escaped or Unicode look-alikes.
# The line number can also be a VB hex or octal number (Dalili: ,&HF) in place of ,1)), escaped as &amp;HF in the record.
$script:CompiledBreakoutRx = ' virtualPath="[^"]{0,4096}(&quot;|[\u201C\u201D\uFF02])[ \t]*(,|\uFF0C)[ \t]*([-+]?[0-9]+|&(amp;)?[HhOoBb][0-9A-Fa-f]+)([sSiIlLdDfFrR%@!#]|&amp;)?[ \t]*(\)|\uFF09)[ \t]*([\u2028\u2029\u0085]|&#x[AD];){1,2}[ \t]*[A-Za-z_#:\[]'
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
# The page assembly (App_Web_*.dll) of an exploited page. ReversingLabs (YARA, more than 99% of 24,657 DLLs): ASP.NET copies
# the injected code into the class name, punctuation as underscores, so end_sub_shared_sub_new_ comes before the
# windows_winsxs_ page path, in a file under 1 MB with the page factory FastObjectFactory_app_web_. SentinelOne: the user
# strings keep the page path as it was sent (UTF-16): the directive closure, a U+2028 line break and the code. Returns
# Kind, Form and Code (the start of the code, for the report), or nothing.
$script:AsmFactory = 'FastObjectFactory_app_web_'
$script:AsmCodeStart = 'end_sub_shared_sub_new_'
$script:AsmCarrier = 'windows_winsxs_'
$script:StoredPathBreakRx = '["\u201C\u201D\uFF02][ \t]*[,\uFF0C][ \t]*([-+]?[0-9]+|&(amp;)?[HhOoBb][0-9A-Fa-f]+)[sSiIlLdDfFrR%@!#&]?[ \t]*[)\uFF09][ \t]*[\u2028\u2029\u0085]{1,2}[ \t]*(#|End[ \t]+Sub|Shared[ \t]+Sub)'
# What the code does, tested in this order on the code in lower case with every run of other characters as one _.
# ReversingLabs groups the DLLs the same way; the Sorry delivery is its second YARA rule.
$script:AsmKindRx = [ordered]@{
    'Sorry ransomware delivery'     = 'request_headers_x_[a-z]{6}_.*webclient_downloaddata_.*assembly_load_.*createinstance'
    'command execution'             = 'process_start|processstartinfo|wscript_shell|_run_|_exec_'
    'command output read-back'      = 'writefile|gettemppath|_temp_'
    'secret or configuration theft' = 'machinekey|getenvironmentvariable|web_config|connectionstring|readalltext'
}
function Get-AssemblyBreakout([byte[]]$Bytes) {
    if (-not $Bytes -or $Bytes.Length -lt 64 -or $Bytes.Length -ge 1MB -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return }
    $ascii = [Text.Encoding]::ASCII.GetString($Bytes)
    $code = $null; $form = $null
    $i = $ascii.IndexOf($AsmCodeStart, [StringComparison]::OrdinalIgnoreCase)
    $j = if ($i -ge 0) { $ascii.IndexOf($AsmCarrier, $i, [StringComparison]::OrdinalIgnoreCase) } else { -1 }
    if ($j -gt $i -and $ascii.IndexOf($AsmFactory, [StringComparison]::OrdinalIgnoreCase) -ge 0 -and
        $ascii.IndexOf($AsmCarrier, [StringComparison]::OrdinalIgnoreCase) -gt $i) {
        $s = $i; while ($s -gt 0 -and $ascii[$s - 1] -match '\w') { $s-- }   # the start of the class name
        $code = $ascii.Substring($s, $j - $s); $form = 'class name'
    } else {
        foreach ($t in [Text.Encoding]::Unicode.GetString($Bytes), [Text.Encoding]::Unicode.GetString($Bytes, 1, $Bytes.Length - 1)) {
            if ($t.IndexOf([char]0x2028) -lt 0 -and $t.IndexOf([char]0x2029) -lt 0 -and $t.IndexOf([char]0x85) -lt 0) { continue }
            $m = [regex]::Match($t, $StoredPathBreakRx, 'IgnoreCase')
            if ($m.Success) { $code = $t.Substring($m.Index, [math]::Min(2000, $t.Length - $m.Index)); $form = 'stored page path'; break }
        }
    }
    if (-not $code) { return }
    $flat = '_' + ($code.ToLowerInvariant() -replace '[^a-z0-9]+', '_') + '_'
    $kind = 'probe'
    foreach ($k in $AsmKindRx.Keys) { if ($flat -match $AsmKindRx[$k]) { $kind = $k; break } }
    $shown = if ($form -eq 'class name') { $code.Replace('_', ' ') } else { $code -replace '[^\x20-\x7E]', ' ' }
    $shown = ($shown -replace '\s+', ' ').Trim()
    if ($shown.Length -gt 300) { $shown = $shown.Substring(0, 300) }
    [pscustomobject]@{ Kind = $kind; Form = $form; Code = $shown }
}
# The compile cache keeps the requested path and the code in it, also when the fix stopped that code: High only for a file
# written while the server ran the unpatched code (NEM-CACHE-001, for .compiled records and page assemblies alike).
function Get-CacheBreakoutRating([datetime]$Time, $Patch) {
    $state = Get-PatchStateAt $Time $Patch
    $high = $state -eq 'Unpatched'
    [pscustomobject]@{
        Severity     = $(if ($high) { 'High' } else { 'Medium' })
        EvidenceType = $(if ($high) { 'PotentialExecutionArtifact' } else { 'ExploitationAttempt' })
        Confidence   = $(if ($high) { 'High' } else { 'Moderate' })
        Note         = switch ($state) {
            'Unpatched' { ' Written while the server ran the unpatched code.' }
            'Patched' { ' Written after the fix was active: probably a blocked attempt.' }
            default { ' Whether the fix was active then is not known: the outcome is unknown.' }
        }
    }
}
# A saved registry hive: the file starts with regf, and a hive holds at least its 4 KB header and one 4 KB block.
# SentinelOne (S.hiv, E.hiv), Lupovis (s_sam.txt, s_sec.txt, s_sys.txt in a web root): attackers save the SAM, SECURITY and
# SYSTEM hives to take the password hashes and secrets offline.
function Test-RegistryHiveFile([string]$Path) {
    $fs = $null
    try {
        $fs = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        if ($fs.Length -lt 8KB) { return $false }
        $b = New-Object byte[] 4
        ($fs.Read($b, 0, 4) -eq 4) -and [Text.Encoding]::ASCII.GetString($b) -ceq 'regf'
    } catch { $false } finally { if ($fs) { $fs.Dispose() } }
}
# Arctic Wolf: NemMod (ns2.dll), an ASP.NET module that hooks the IIS request pipeline and takes commands in the X-Nem
# header (or X-K and X-Q). The assembly name is read from the file's metadata; the file is not loaded.
$script:NemModAssemblyName = 'NemMod'
function Test-NemModAssembly([string]$Path) {
    try { [Reflection.AssemblyName]::GetAssemblyName($Path).Name -eq $NemModAssemblyName } catch { $false }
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
# Lupovis: the Sorry loader also compiles RD Web Access pages from WinSxS (Default.aspx, WebFeed.aspx), so any .aspx counts.
function Test-CarrierRead4663($D) { $D['ProcessName'] -match 'w3wp\.exe' -and $D['ObjectName'] -match 'WinSxS.*\.aspx$' }
$script:CodegenFileRx = '\\Temporary ASP\.NET Files\\.*\\(App_Web_[^\\]+\.dll|[^\\]+\.(vb|cmdline|rsp))$'
# w3wp.exe or vbc.exe writes generated code (%%4417 WriteData, %%4418 AppendData) into the compile cache.
function Test-CodegenWrite4663($D) { $D['ProcessName'] -match '\\(w3wp|vbc)\.exe$' -and $D['AccessList'] -match '%%441[78]' -and $D['ObjectName'] -match $CodegenFileRx }
# reg.exe or PowerShell reads the ASP.NET key registry (registry codes %%4432 Query key value, %%4435 Enumerate sub-keys;
# %%4416/%%4419 are the file codes) under HKLM or the pool's own HKU\<SID>; w3wp.exe reading its own keys is normal.
function Test-AspNetKeyRead4663($D) { $D['ObjectType'] -eq 'Key' -and $D['ProcessName'] -match '\\(reg|powershell|pwsh)\.exe$' -and $D['AccessList'] -match '%%44(32|35)' -and $D['ObjectName'] -match '\\Microsoft\\ASP\.NET\\' }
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
# Microsoft (Security blog 2026-12-11, workaround 4c): settings that keep legacy path handling or URL line pragmas on.
# These matter while the .NET fix is missing. A targetFramework on <compilation> does not count, only the one on <httpRuntime>.
$script:NoTargetFrameworkGap = 'no httpRuntime targetFramework'
function Get-WorkaroundGaps([string]$Text, [bool]$AppRoot) {
    # Old (2005) web.config files put a default namespace on <configuration>; without it XPath finds nothing.
    try { $x = [xml]($Text -replace '\sxmlns="[^"]*"', '') } catch { return }
    if (-not $x) { return }
    $legacy = $null   # $true / $false when a config sets the switch, $null when it does not
    foreach ($o in $x.SelectNodes('//runtime/AppContextSwitchOverrides[@value]')) {
        foreach ($kv in ([string]$o.value -split ';')) {
            if ($kv -match '^\s*Switch\.System\.(\[IO\]|IO)\.UseLegacyPathHandling\s*=\s*(true|false)\s*$') { $legacy = $Matches[2] -eq 'true' }
        }
    }
    foreach ($a in $x.SelectNodes('//appSettings/add[@key]')) {
        if ([string]$a.key -match '^\s*AppContext\.SetSwitch:Switch\.System\.(\[IO\]|IO)\.UseLegacyPathHandling\s*$' -and [string]$a.value -match '^\s*(true|false)\s*$') { $legacy = $Matches[1] -eq 'true' }
    }
    if ($legacy -eq $true) { 'Switch.System.IO.UseLegacyPathHandling is true' }
    $tf = @($x.SelectNodes('//system.web/httpRuntime[@targetFramework]') | ForEach-Object { [string]$_.targetFramework })
    foreach ($t in $tf) {
        $v = $null
        if ($legacy -ne $false -and [version]::TryParse($t, [ref]$v) -and $v -lt [version]'4.6.2') { "httpRuntime targetFramework $t is below 4.6.2" }
    }
    if ($AppRoot -and -not $tf.Count -and $legacy -ne $false) { $NoTargetFrameworkGap }
    if ($x.SelectNodes('//system.web/compilation[@urlLinePragmas]') | Where-Object { [string]$_.urlLinePragmas -eq 'true' }) { 'urlLinePragmas is true' }
}
# The same workaround for page files: LinePragmas="true" in an @ Page, @ Control or @ Master directive.
function Test-LinePragmasDirective([string]$Text) { $Text -match '<%@\s*(Page|Control|Master)\b[^%]*\bLinePragmas\s*=\s*["'']?true\b' }
# True when a Defender exclusion path (wildcards and environment variables allowed) covers the folder $Dir.
function Test-ExclusionCovers([string]$Exclusion, [string]$Dir) {
    $e = [Environment]::ExpandEnvironmentVariables($Exclusion).TrimEnd('\')
    [bool]($e -and (($Dir.TrimEnd('\') + '\') -like ($e + '\*')))
}
# NEM-IIS-001: IIS configuration that hides requests or loads extra code (SigmaHQ, Elastic; Microsoft 2022: "a handler for
# image files is suspicious itself"). Reads applicationHost.config or a web.config. $Recent: the file changed in the window.
$script:StaticExtRx = '^\*?\.(png|jpe?g|gif|bmp|ico|svg|webp|tiff?|css|js|txt)$'
function Get-IisConfigTampering([string]$Text, [bool]$Recent) {
    try { $x = [xml]($Text -replace '\sxmlns="[^"]*"', '') } catch { return }
    if (-not $x) { return }
    $where = { param($n) $l = $n.SelectSingleNode('ancestor::location[@path]'); if ($l -and $l.path) { " (location $($l.path))" } }
    foreach ($n in $x.SelectNodes('//system.webServer/httpLogging[@dontLog]')) {
        if ([string]$n.dontLog -eq 'true') { [pscustomobject]@{ Check = 'IIS logging switched off'; Severity = $(if ($Recent) { 'High' } else { 'Medium' }); Detail = "httpLogging dontLog=true$(& $where $n): IIS writes no request log there" } }
    }
    foreach ($n in $x.SelectNodes('//sites/siteDefaults/logFile[@enabled] | //sites/site/logFile[@enabled]')) {
        if ([string]$n.enabled -eq 'false') {
            $site = if ($n.ParentNode.LocalName -eq 'siteDefaults') { 'all sites (siteDefaults)' } else { "site $($n.ParentNode.name)" }
            [pscustomobject]@{ Check = 'IIS site log switched off'; Severity = 'Medium'; Detail = "logFile enabled=false for $site" }
        }
    }
    foreach ($n in $x.SelectNodes('//isapiFilters/filter[@path]')) {
        $img = [Environment]::ExpandEnvironmentVariables([string]$n.path)
        if ($img -notlike "$env:windir\*") { [pscustomobject]@{ Check = 'ISAPI filter outside Windows'; Severity = 'Medium'; Detail = "$($n.name): $img$(& $where $n)" } }
    }
    foreach ($n in $x.SelectNodes('//handlers/add[@path]')) {
        $code = "$($n.type)$($n.scriptProcessor)"
        if (-not $code -and [string]$n.modules -notmatch '^\s*StaticFileModule\b') { $code = [string]$n.modules }
        if ($code -and [string]$n.path -match $StaticExtRx) { [pscustomobject]@{ Check = 'Handler for image or static files'; Severity = 'Medium'; Detail = "$($n.name): $($n.path) -> $code$(& $where $n)" } }
    }
    foreach ($n in $x.SelectNodes('//modules/add | //globalModules/add')) {
        if ("$($n.name) $($n.type) $($n.image)" -match '\bFmMod\b') { [pscustomobject]@{ Check = 'IIS module FmMod (SOCRadar)'; Severity = 'Medium'; Detail = "$($n.name): $($n.type)$($n.image)$(& $where $n); SOCRadar names FmMod a malicious HttpModule" } }
        elseif ($n.HasAttribute('type') -and [string]$n.type -notmatch '^\s*(System|Microsoft)\.') { [pscustomobject]@{ Check = 'IIS managed module (not Microsoft)'; Severity = $(if ($Recent) { 'Medium' } else { 'Info' }); Detail = "$($n.name): $($n.type)$(& $where $n); compare with your known-good list" } }
    }
    # SOCRadar: a web.config change made .q7x an ASP.NET page, so the shells did not end in .aspx.
    foreach ($n in $x.SelectNodes('//handlers/add[@path] | //httpHandlers/add[@path] | //buildProviders/add[@extension]')) {
        $ext = if ($n.HasAttribute('extension')) { [string]$n.extension } else { [string]$n.path }
        if ([string]$n.type -match 'Page(HandlerFactory|BuildProvider)\b' -and $ext -notmatch '^\*?\.aspx$') { [pscustomobject]@{ Check = 'Extension mapped to ASP.NET pages'; Severity = 'Medium'; Detail = "$ext -> $($n.type)$(& $where $n); pages that do not end in .aspx can hide a web shell" } }
    }
}
# ubais7: code run through the exploit in a pool that runs as LocalSystem has SYSTEM rights at once. A pool without its own
# identityType takes the one in applicationPoolDefaults.
function Get-LocalSystemPools($Cfg) {
    $def = [string]$Cfg.SelectSingleNode('//applicationPools/applicationPoolDefaults/processModel').identityType
    foreach ($ap in $Cfg.SelectNodes('//applicationPools/add')) {
        $id = [string]$ap.processModel.identityType
        if (-not $id) { $id = $def }
        if ($id -eq 'LocalSystem') { [string]$ap.name }
    }
}
# NEM-IIS-002: Microsoft-IIS-Configuration/Operational event 29 (SigmaHQ: logging switched off high, module added medium,
# module removed low). The log is off by default. Returns $null for anything else.
$script:IisBuiltinModules = @('AnonymousAuthenticationModule', 'CustomErrorModule', 'DefaultDocumentModule', 'DirectoryListingModule', 'FileCacheModule',
    'HttpCacheModule', 'HttpLoggingModule', 'ProtocolSupportModule', 'RequestFilteringModule', 'StaticCompressionModule', 'StaticFileModule', 'TokenCacheModule', 'UriCacheModule')
function Get-IisConfigEventRating($D) {
    $c = [string]$D['Configuration']; $v = [string]$D['NewValue']
    if ($c -match '/system\.webServer/httpLogging/@dontLog$' -and $v -eq 'true') { return @{ Sev = 'High'; Label = 'HTTP logging switched off' } }
    if ($c -match '/system\.webServer/modules/add' -and $v -and $v -notin $IisBuiltinModules) { return @{ Sev = 'Medium'; Label = 'IIS module added' } }
    if ($c -match '/system\.webServer/modules/remove') { return @{ Sev = 'Info'; Label = 'IIS module removed' } }
}
# NEM-HTTP-009, IIS2Bleed (CVE-2026-145705, an HTTP.sys bug; not NemesIIS). Elastic: a short-name GET that returns 404 with
# Win32 status 0, and a 206 with Win32 status 998 (ERROR_NOACCESS) from the same client within 30 seconds either way.
function Get-Iis2BleedRole($Rec) {
    if ([string]$Rec.HttpStatus -eq '206' -and [string]$Rec.Win32Status -eq '998') { return 'Range' }
    # the tilde also percent-encoded (a SigmaHQ rule, OffSeq's test data: /app/web%7E1.*)
    if ([string]$Rec.HttpStatus -eq '404' -and [string]$Rec.Win32Status -eq '0' -and [string]$Rec.UriStem -match '~\d|%7e\d|%u007e\d' -and [string]$Rec.HttpMethod -in 'GET', '') { return 'Stage' }
}
# One row per client (and server) address: how many 206 responses had a short-name 404 within $Seconds.
function Find-Iis2BleedPairs($Records, [int]$Seconds = 30) {
    foreach ($g in @($Records | Where-Object { $_.TimestampUtc } | Group-Object { "$($_.ClientIp)|$($_.ServerIp)" })) {
        $stage = @($g.Group | Where-Object { (Get-Iis2BleedRole $_) -eq 'Stage' })
        if (-not $stage.Count) { continue }
        $pairs = @(foreach ($r in $g.Group | Where-Object { (Get-Iis2BleedRole $_) -eq 'Range' }) {
                foreach ($st in $stage) { if ([math]::Abs(($r.TimestampUtc - $st.TimestampUtc).TotalSeconds) -le $Seconds) { [pscustomobject]@{ Stage = $st; Range = $r }; break } }
            })
        if ($pairs.Count) { [pscustomobject]@{ ClientIp = $g.Group[0].ClientIp; Count = $pairs.Count; Stage = $pairs[0].Stage; Range = $pairs[0].Range } }
    }
}
# IIS2Bleed in a logged Range header (a custom field; IIS logs a space as +). Lupovis and Elastic: two open-ended byte
# ranges (bytes=<size>-,<n>-) answered 206 read past the file; closed ranges such as bytes=0-64,1000000000-1000000064 are
# another probe. Lupovis: the attackers' toolkit sends bytes=0-15, 999999999- and the user agent iis2bleed-audit/2.0.
$script:BleedOpenRangesRx = '^bytes\s*=\s*\d+\s*-\s*,\s*\d+\s*-\s*(,|$)'
$script:BleedToolkitRangeRx = '^bytes\s*=\s*\d+\s*-\s*\d+\s*,\s*\d{9,}\s*-\s*$'
$script:BleedToolUaRx = 'iis2bleed-audit'
function Get-Iis2BleedSign($Rec) {
    $r = ([string]$Rec.RangeHeader).Replace('+', ' ').Trim()
    if ($r -and [string]$Rec.HttpStatus -eq '206' -and $r -match $BleedOpenRangesRx) { return 'two open-ended byte ranges answered with HTTP 206 (Lupovis, Elastic)' }
    if ($r -match $BleedToolkitRangeRx) { return 'the over-read range of the attackers'' toolkit (Lupovis)' }
    if ([string]$Rec.UserAgent -match $BleedToolUaRx) { 'the user agent of the IIS2Bleed audit tool (Lupovis)' }
}
# Elastic: expect some 1316 failures right after a planned key rotation; investigate failures that go on beyond that.
# shortcut: 24 hours stands in for Elastic's "expected session lifetime" (no number given); make it a parameter if sites need another value.
$script:RotationGraceHours = 24
# One row per source address. $KeyChangedAt: when the machineKey last changed, or $null when that is not known.
# A rejected ViewState is an attempt, also from a listed address: Medium at most. Listed marks an address on the IoC list.
function Group-ViewStateFailures($Failures, $KeyChangedAt) {
    foreach ($g in @($Failures | Group-Object Ip)) {
        $t = @($g.Group | ForEach-Object { $_.Time } | Sort-Object)
        $afterKey = [bool]($KeyChangedAt -and $t[0] -ge $KeyChangedAt -and $t[-1] -le ([datetime]$KeyChangedAt).AddHours($RotationGraceHours))
        $listed = $g.Name -match "^$IpRegex$"
        $sev = if ($listed) { 'Medium' } elseif ($afterKey) { 'Info' } else { 'Medium' }
        [pscustomobject]@{ Ip = $g.Name; Count = $t.Count; First = $t[0]; Last = $t[-1]; Severity = $sev; AfterKeyChange = $afterKey; Listed = $listed }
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

# Command-line / script content seen in exploitation (Field Effect, Rapid7, Sophos via Field Effect). The stagers ask for
# /Swagger/<word>/ver2/ (HoneyLabs: Display, Define, DoFor, Recite). Datadog: svchost.exe --supervise is the EtherHiding
# implant's watchdog mode.
$CmdRegex = @(
    'NEMESIIS', 'ENDNMSS', 'echo RCEM?:', 'ARTEX-P5-', 'AutoGenKeys', 'c:"?machineKey', 'zz_probe',
    'set /p=', 'certutil(\.exe)?["]?\s+.{0,400}-(decode|urlcache)', 'DownloadString', 'iex\s*\(\s*irm',
    '-f\s*\[char\]47', 'findstr\s+/i\s+"?physicalPath', '@@[0-9a-fA-F]{10}:\d+:[BE]@@',
    'echo HG[0-9a-fA-F]{8}', 'echo NMT\d', 'hdbnljaf', 'filebin', '169\.254\.169\.254',
    'metadata\.google\.internal', 'wlan show profiles', 'avkiller', 'winsvc\.exe', 'svchost\.exe"?\s+--(bypass|nosb|supervise)',
    'AGHelper', 'nm-helper', 'v8agent', 'Swagger/\w+/ver2', 'AWS_ACCESS_KEY_ID', 'DATABASE_URL',
    'EdgeComponentStaging', 'ProgramData\\netsvc', 'set /a \d{6,}-1', 'MARKEROK',
    '//3024601841[:/]',
    # HoneyLabs: recon marker, probe and output files, payload names, the miner's Monero wallet
    'echo NMS-[0-9a-fA-F]{12}', 'nem_probe', 'nms[0-9a-fA-F]{4,}\.txt', 'client_console\.exe', 'WebGrease\.Ext\.dll',
    '88Qy822SRP82GzmPnGFga8D3sCKm4JkZnFAst46UEeaDaWDhdxQA8mp3G2Z3J2AU5yZmuPR6o4reBDDc2XghR6SASRve2s9',
    # Acronis TRU, Kaseya, Sophos: the nms / nc.ps1 cloud-credential stealer (output parts, C2 variable, build tag, loader).
    # Lupovis, HarfangLab: X-Nemesis-Token, the header it sends to its relay (outbound, so it is not in IIS logs)
    'nemesis_part_', 'NEM_C2', 'nms-6f2a91c4', 'nemesis_collect', 'ps_7194d050', 'X-Nemesis-Token',
    # Tool markers: NMSXMARK (Kaseya), __NEM_ (Huntress), __NO_WEBCONFIG__ (Elastic)
    'NMSXMARK', '__NEM_', '__NO_WEBCONFIG__',
    # Arctic Wolf: the TdAgent loader downloads nw2.exe and saves it as nwt.exe; the second-wave ransomware script
    'nw2\.exe', 'nwt\.exe', '7d7f94ffc8\.ps1',
    # Huntress, Unit 42: the Sorry ransomware work folder and marker (DeviceHealth_<10 hex>), the loader's staging file and
    # the in-memory encryptor
    'DeviceHealth_(marker_)?[0-9a-fA-F]{10}', 'nemesis_url', 'FileEncryptor20',
    # Symantec: the c2py installer folder and the NemesIIS-VBS stager switch. HoneyLabs: an execution check
    'c2py_install', '-Detachneng', 'echo NEMESIS_OK',
    # Lupovis, SOCRadar: a chisel client opening a reverse SOCKS proxy from the web server
    '\bR:socks',
    # HarfangLab: output delimiters, the credscan<n>.ps1 credential stealer and dllhostx.exe (the cve.exe implant). Divert:
    # the miner copies started by the XMRIGM task
    '==SITES==', '##SYSINFO##', 'credscan\d+\.ps1', 'dllhostx\.exe', 'svcst2\.exe', 'lsass3\.exe', 'winlg5\.exe',
    # A community post on r/threatintel: a web shell dropper reads the app pool config for physicalPath to find the web
    # root, the PowerShell form of the findstr search above
    'APP_POOL_CONFIG.{0,400}physicalPath',
    # Field Effect (14 December): KH-END closes the output of a later variant, in place of NEMESIIS-END. HoneyLabs, Lupovis:
    # the NEMGUARD guard that closes the hole in memory after a break-in (its mutex and markers). Unit 42: the miner renamed
    # iisexpress_worker.exe (IIS Express has no program of that name)
    'KH-END', 'NEMGUARD-', 'iisexpress_worker\.exe',
    # Microsoft, Beazley, ESET: the Autohunt worm (its tasks, program, loader download and report page)
    'WinDefUpd(Boot)?(?!\w)', '(?<!\w)sihosts\.exe', '/sys/iis\.exe', 'iispost\.php'
) -join '|'
# Machine-key theft (Field Effect, Rapid7, Huntress): file search, registry, appcmd / aspnet_regiis, in-process reflection,
# WebConfigurationManager.GetSection("system.web/machineKey") (Huntress)
# and MachineKeySection, the class whose internal key fields the stealers read by reflection (Guardz, HoneyLabs)
$MachineKeyRx = 'AutoGenKey|c:"?machineKey|findstr.{0,400}machineKey|appcmd(\.exe)?["]?\s+list\s+config\s+.{0,400}machineKey|aspnet_regiis(\.exe)?["]?\s+-pdf?\s+.{0,400}machineKey|GetApplicationConfig|ValidationKeyInternal|DecryptionKeyInternal|s_autogenKeys|GetSection\([^)]{0,10}system\.web/machineKey|MachineKeySection'
# Unicode quotes and line separators used by the exploit, as IIS may log them: decoded, %-encoded, %u-encoded,
# or replaced by "?" (Field Effect: IIS logs can replace Unicode characters with "?"). The exploit puts them in the URL
# PATH, so the match is tied to a path token (starts with "/", stops at "?"). The same characters in a query string are
# ordinary traffic (a search for text pasted from Word) and are left to the behavioural rules as one signal among others.
# U+0085 (NEL) also ends a Visual Basic line; HoneyLabs' log search includes it and the %u forms.
# The same characters as mojibake: their UTF-8 bytes read as Windows-1252, as a log pipeline can leave them (OffSeq).
$MojibakeQuotes   = @((-join [char[]](0xE2, 0x20AC, 0x153)), (-join [char[]](0xE2, 0x20AC, 0x9D)), (-join [char[]](0xEF, 0xBC, 0x201A)))
$MojibakeLineSeps = @((-join [char[]](0xE2, 0x20AC, 0xA8)), (-join [char[]](0xE2, 0x20AC, 0xA9)), (-join [char[]](0xC2, 0x2026)))
# The /:",1) prefix also comes with a VB type suffix on the number (,1S) or ,12L)), as a community IIS-log query shows, or
# with a VB hex or octal number (Dalili: ,%26HF)).
$QuoteRx = '(?<=\s)/[^\s?]*(?:%e2%80%9[cd]|%ef%bc%82|%e2%80%a[89]|%c2%85|%u(?:201[cd]|ff02|202[89]|0085)|' + ((@($MojibakeQuotes) + @($MojibakeLineSeps) | ForEach-Object { [regex]::Escape($_) }) -join '|') + '|[' + (([char[]](0x201C, 0x201D, 0xFF02, 0x2028, 0x2029, 0x85)) -join '') + '])|\s/:\S{0,3},(?:\d+|(?:&|%26)[HhOoBb][0-9A-Fa-f]+)(?:U?[SIL]|[%&])?\)'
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
# Programs that are suspicious when the web server process starts them. MSBuild.exe: Unit 42 calls w3wp.exe starting it a
# high-fidelity sign (the Sorry ransomware loader); it has no use on a web server.
$ShellChild = '\\(cmd|powershell|pwsh|whoami|certutil|findstr|reg|curl|net|net1|ipconfig|systeminfo|tasklist|hostname|netsh|schtasks|bitsadmin|mshta|rundll32|wmic|nltest|arp|ping|ver|cscript|wscript|netstat|route|appcmd|aspnet_regiis|msbuild)\.exe$'
$CompilerShell = '\\(vbc|csc)\.exe$'   # a compiler that starts a shell is not normal on a web server (SRA)
# A child of w3wp.exe: High for a shell/recon tool or IoC text. csc.exe is Info, because every C# site compiles pages
# (for example after the fix replaces System.Web.dll). vbc.exe stays Medium: it is the compiler the exploit itself uses.
function Get-WebChildSeverity([string]$Image, [string]$CommandLine) {
    if ((Test-CmdIoc $CommandLine) -or $Image -match $ShellChild -or $Image -match '\\notepad\.exe$') { 'High' } elseif ($Image -match '\\csc\.exe$') { 'Info' } else { 'Medium' }
}
# A child of w3wp.exe that is running now. notepad.exe is High, also in events: Sophos found a stager injected into a
# notepad.exe that w3wp.exe started, and ThreatDown saw such a notepad.exe start the Weaxor encryptor.
function Get-RunningWebChildSeverity([string]$Name, [string]$CommandLine) {
    if ($Name -match '^(cmd|powershell|pwsh|whoami|certutil|curl|reg|findstr|net|net1|ipconfig|notepad)\.exe$' -or (Test-CmdIoc $CommandLine)) { 'High' } else { 'Info' }
}
# Local accounts attackers created: svc_iis* (Acronis, a hidden administrator made with GodPotato), nmsadm (Unit 42, a
# hidden administrator with RDP and a WinRM listener turned on) and svc32 (Bitdefender, WithSecure).
$AttackerAccountRx = '^(svc_iis|(nmsadm|svc32)$)'
# One vendor each, so Medium: WsUsUpd (SentinelOne, a local administrator) and svcprobe1 (Lupovis, a domain account the
# IIS2Bleed operator put in Domain Admins).
$script:AttackerAccountMediumRx = '^(WsUsUpd|svcprobe1)$'
function Get-AttackerAccountSeverity([string]$Name) {
    if ($Name -match $AttackerAccountRx) { 'High' } elseif ($Name -match $AttackerAccountMediumRx) { 'Medium' }
}
# Domain Admins (RID 512), Schema Admins (518) and Enterprise Admins (519), by SID so a translated group name still counts.
function Test-DomainAdminGroup([string]$Sid, [string]$Name) {
    $Sid -match '^S-1-5-21-[\d-]+-(512|518|519)$' -or $Name -in 'Domain Admins', 'Schema Admins', 'Enterprise Admins'
}
# Unit 42: one crew took ownership of the WinSxS carrier folders and renamed default.aspx to defauIt.aspx (a capital I),
# so other attackers' requests fail. Windows never names a file that way. Returns the renamed pages under $WinSxS.
function Get-CarrierLockout([string]$WinSxS) {
    foreach ($d in Get-ChildItem -LiteralPath $WinSxS -Directory -Filter '*aspnet_webadmin*' -Force -ErrorAction SilentlyContinue) {
        $p = Join-Path $d.FullName 'defauIt.aspx'
        if (Test-Path -LiteralPath $p) { $p }
    }
}
# Commands that harvest keys, config or credentials (section 9b; matched on 4688, Sysmon 1 and PowerShell 4104 text).
$Harvest = [ordered]@{
    'ASP.NET machine keys'       = $MachineKeyRx
    'IIS/.NET config files'      = '(type|copy|more|Get-Content|findstr).{0,400}(applicationHost|administration|redirection)\.config|metabase\.xml|(type|copy|Get-Content).{0,400}\\(machine|web|aspnet)\.config'
    'Stored secrets search'      = 'findstr\s+/si.{0,400}(password|secret|connectionString|api_?key|token)'
    'Cloud instance credentials' = '169\.254\.169\.254|metadata\.google\.internal|latest/api/token|(?<!:40342)/metadata/identity'
    'Wi-Fi profiles'             = 'wlan\s+show\s+profile'
    # ReliaQuest: the environment printed with set and filtered with findstr for cloud and AI provider keys, and the web
    # root and user profiles searched for wallet terms (only the three that name wallet secrets; "bitcoin" alone does not).
    'Winlogon / env secrets'     = 'CurrentVersion\\Winlogon|Get-ChildItem\s+env:|\[Environment\]::GetEnvironmentVariables|\bset\s*\|\s*findstr\b[^|&;]{0,200}?(aws_|azure_|api_?key|access_?key|secret|token)'
    'Wallet search'              = '(findstr|select-string|\bsls\b)[^|&;]{0,400}?\b(metamask|mnemonic|seed\s?phrase)'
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
    # SigmaHQ, Elastic, Microsoft (2022): IIS logging switched off, an IIS module or GAC assembly installed, app pool
    # passwords or connection strings read out, IIS logs deleted (NEM-IIS-003). Admins do the last three too.
    'IIS logging switched off'   = 'appcmd(\.exe)?"?\s.{0,400}dontLog"?\s*:\s*"?true\b|Set-WebConfigurationProperty.{0,400}httpLogging.{0,400}dontLog.{0,100}\$?true\b'
    'IIS module or GAC install'  = 'appcmd(\.exe)?"?\s+(add|install)\s+module|New-Web(Global|Managed)Module|gacutil(\.exe)?"?\s+[/-]il?\b|EnterpriseServices\.Internal\.Publish'
    'IIS credential dump'        = 'appcmd(\.exe)?"?\s+list\s+(apppools?|config|sites?|vdirs?)\b.{0,400}(/text:\*(\s|"|$)|/text:\S*(password|processModel|userName)|\s/config\b|connectionstring)|aspnet_regiis(\.exe)?"?\s+-pdf?\s+"?connectionStrings'
    'IIS log deletion'           = '\b(del|erase|rm|rmdir|rd|Remove-Item|ri)\b.{0,400}\\(inetpub\\logs|LogFiles\\(W3SVC\d*|HTTPERR))\\|\\(inetpub\\logs|LogFiles\\(W3SVC\d*|HTTPERR))\\.{0,400}\|\s*(Remove-Item|ri|rm|del)\b'
    'Remote execution and egress checks' = 'wmic(\.exe)?"?\s+(/node:\S+\s+)?process\s+call\s+create|wmiclass.{0,20}Win32_Process.{0,20}\.Create\(|netsh(\.exe)?"?\s+winhttp\s+show\s+proxy|robocopy(\.exe)?\b.{0,400}\s/L\b.{0,400}/BYTES|fsutil(\.exe)?"?\s+file\s+createnew'
}
# These patterns run on every command on the host, so backup, monitoring and admin scripts match them too. High only when
# the web server process started the command, or for the two categories that are never routine.
$HarvestAlwaysHigh = @('ASP.NET machine keys', 'Credential dumping', 'Privilege escalation tools', 'Shadow copy / backup deletion', 'IIS logging switched off')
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
    'IIS logging switched off' = 'NEM-IIS-003'; 'IIS module or GAC install' = 'NEM-IIS-003'; 'IIS credential dump' = 'NEM-IIS-003'; 'IIS log deletion' = 'NEM-IIS-003'
}
# Categories that are not about harvesting (the default evidence type of a "Harvest:" finding is data exfiltration).
$HarvestEvidenceTypes = @{ 'IIS logging switched off' = 'PostExploitationActivity'; 'IIS module or GAC install' = 'Persistence'; 'IIS log deletion' = 'PostExploitationActivity' }
# NEM-AV-001: Microsoft Defender names for this campaign (Microsoft Security blog, 2026-12-11, updated 2026-12-15 with
# the Autohunt worm; of the wide Convagent family only the two names Microsoft lists) and for IIS module
# backdoors and web shells (Microsoft, 2022-07-26; Splunk "IIS Components"). The class names are not NemesIIS attribution.
function Get-DefenderNameRating([string]$Name) {
    if ($Name -match '^Worm:Win32/IISNemes\b|^Trojan:Win64/Convagent\.D[AB]!MTB') { return @{ Sev = 'High'; Label = 'NemesIIS Autohunt worm or its loader, CVE-2026-142748' } }
    if ($Name -match '^Exploit:\w+/IISAuthBypass\b') { return @{ Sev = 'Medium'; Label = 'IIS exploit family from Microsoft''s NemesIIS hunting query' } }
    if ($Name -match '^(Exploit:Script/IISNemes|Behavior:Win32/(SuspSharePointInstance|SharePointLoadShell))\b') { return @{ Sev = 'High'; Label = 'NemesIIS exploit, CVE-2026-142748' } }
    if ($Name -match '^Exploit:(Win32/IISMemLeak|Script/IISLeak)\b') { return @{ Sev = 'Medium'; Label = 'IIS memory-leak exploit, CVE-2026-105519' } }
    if ($Name -match '^(Backdoor:MSIL/(SuspIISModule|OWAStealer)|Behavior:Win32/SuspGacInstall)\b') { return @{ Sev = 'High'; Label = 'IIS module backdoor' } }
    if ($Name -match '^(Backdoor:MSIL/(GodZillaMod|Godzela)|Trojan:Win32/WebShellTerminal)\b') { return @{ Sev = 'High'; Label = 'web shell' } }
    @{ Sev = 'Medium'; Label = '' }
}
# NEM-AV-001 (ubais7): a detection whose file is in a web root or the compile cache, or that Defender saw in the IIS worker
# process, hit the web server itself: High whatever its name. Web roots are matched by folder name (inetpub, wwwroot),
# because the IIS configuration is read later in the run. Only file resources count: a detected command line that merely
# names such a folder is not in the web server. A name Microsoft rated keeps its rating.
$script:DefenderWebRx = '\\inetpub\\|\\wwwroot\\|\\Temporary ASP\.NET Files\\'
function Get-DefenderRating([string]$Name, [string]$Process, [string[]]$Resources) {
    $r = Get-DefenderNameRating $Name
    $inWeb = ($Process -match '(^|\\)w3wp\.exe$') -or @($Resources | Where-Object { $_ -match '^(container)?file:_' -and $_ -match $DefenderWebRx }).Count
    if (-not $r.Label -and $inWeb) { return @{ Sev = 'High'; Label = 'in the web server' } }
    $r
}
# Defender's own event log, read when the Defender cmdlets fail: 1116 (detected) and 1117 (action taken), by detection ID.
function ConvertFrom-DefenderEvents($Events) {
    $acted = @{}
    foreach ($e in @($Events | Where-Object Id -eq 1117)) { $acted[[string]$e.Data['Detection ID']] = $true }
    foreach ($e in @($Events | Where-Object Id -eq 1116)) {
        $p = [string]$e.Data['Process Name']
        [pscustomobject]@{ Time = $e.Time; Name = [string]$e.Data['Threat Name']
            Resources = @(([string]$e.Data['Path']) -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            Process = $(if ($p -ne 'Unknown') { $p } else { '' }); Acted = [bool]$acted[[string]$e.Data['Detection ID']] }
    }
}
# NEM-VS-001 (Salehswt): a ysoserial.net gadget type named in an ASP.NET event. ViewState that passed the machine-key check
# was deserialized and then failed. Applications never name these types; ObjectDataProvider counts only next to ViewState.
# The lines where ASP.NET copies text from the request (address, Referer, path, User-Agent, ViewState, URL) are dropped
# first: a client can put a gadget name there without anything being deserialized.
function Get-GadgetName([string]$Message) {
    $Message = $Message -replace '(?im)^[ \t]*(Client IP|Port|Referer|Path|User-Agent|User agent|ViewState|Request URL|Request path|User host address|User):.*$', ''
    if ($Message -match 'TextFormattingRunProperties|ActivitySurrogateSelector') { return $Matches[0] }
    if ($Message -match 'ObjectDataProvider' -and $Message -match 'ViewState|LosFormatter|ObjectStateFormatter') { 'ObjectDataProvider' }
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
# NEM-APP-001 (Patzke's lab, SigmaHQ PR #6866; Hayabusa; Seqrite saw compile errors from exploit addresses): ASP.NET wrote
# event 1309 (an error) or 1310 (a compile error, code 3007) for a request that carried the exploit's code: a curly quote
# and a comma, or a line separator, next to a VB statement. Matched on the characters, not on English text, so a translated
# event matches too. Returns the VB statements found, or nothing.
$script:AppEventBreakRx = '([\u201C\u201D\uFF02]|%E2%80%9[CD]|%EF%BC%82)[ \t]*([,\uFF0C]|%2C)|[\u2028\u2029\u0085]|%E2%80%A[89]'
$script:AppEventVbRx = '(#|%23)(If|Const|End([ \t]|%20)*(If|ExternalSource)|ExternalSource)(?![A-Za-z])|\bEnd([ \t]|%20)+Sub\b|\bShared([ \t]|%20)+Sub([ \t]|%20)+New\b|HttpContext\.Current\b'
function Get-AspNetEventMarkers([string]$Message) {
    if (-not $Message -or $Message -notmatch $AppEventBreakRx) { return }
    @([regex]::Matches($Message, $AppEventVbRx, 'IgnoreCase') | ForEach-Object { $_.Value } | Select-Object -Unique)
}
# The client address of an ASP.NET event: the English "User host address:" line, else the one event value that is an IP
# address (a translated message has no English label). [ \t]: an empty label must not take the next line's text.
function Get-AspNetEventClientIp($Evt) {
    if ([string]$Evt.Message -match 'User host address:[ \t]*(\S+)') { return $Matches[1] }
    foreach ($p in @($Evt.Properties)) {
        $v = ([string]$p.Value).Trim(); $a = $null
        if ($v -match '^\d{1,3}(\.\d{1,3}){3}$' -or ($v -match '^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*$' -and [ipaddress]::TryParse($v, [ref]$a))) { return $v }
    }
}
# ASP.NET keeps auto-generated machine keys per identity: under AutoGenKeys\<SID> for .NET 4 and .NET 2 (each also in the
# 32-bit view), and in the identity's own profile (HKU\<SID>\Software\Microsoft\ASP.NET\<version>) when its app pool loads
# the profile (Dalili, Hayabusa). Returns where keys are and for which identities (or the value names in a profile).
# Key values are never read. $Roots: the ASP.NET keys under HKLM; $UserHives: the loaded user hives.
function Get-AutoGenKeyStores([string[]]$Roots, [string[]]$UserHives) {
    foreach ($v in '4.0.30319.0', '2.0.50727.0') {
        foreach ($r in $Roots) {
            $p = "$r\$v\AutoGenKeys"
            if (Test-Path -LiteralPath $p) { [pscustomobject]@{ Path = $p; Ids = @(Get-ChildItem -LiteralPath $p -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName }) } }
        }
        foreach ($h in $UserHives) {
            $p = "$h\Software\Microsoft\ASP.NET\$v"
            $names = @((Get-Item -LiteralPath $p -ErrorAction SilentlyContinue).Property | Where-Object { $_ -like 'AutoGenKey*' })
            if ($names.Count) { [pscustomobject]@{ Path = $p; Ids = $names } }
        }
    }
}
# NEM-LOAD-001 (ThreatLocker; Patzke's lab, SigmaHQ PR #6866): w3wp.exe loaded wshom.ocx, the WScript.Shell library that
# exploit pages use to run commands. Old applications use it too; with classic ASP installed that is more likely: Low.
function Get-WshomLoadRating([string]$Image, [bool]$ClassicAsp) {
    if ($Image -notmatch '\\w3wp\.exe$') { return }
    [pscustomobject]@{ Severity = 'Medium'; Confidence = $(if ($ClassicAsp) { 'Low' } else { 'Moderate' }) }
}
# One finding per event ID. $Rows: Id, Time, Ip and Markers of each event that carried exploit text.
function Add-AspNetExploitEventFindings($Rows) {
    foreach ($g in @($Rows | Group-Object Id)) {
        $ev = @($g.Group | Sort-Object Time)
        $ips = @($ev | ForEach-Object { $_.Ip } | Where-Object { $_ } | Select-Object -Unique)
        $listed = @($ips | Where-Object { $_ -match "^$IpRegex$" })
        $what = if ($g.Name -eq '1310') { 'ASP.NET could not compile a page for a request that carried exploit code: the request reached the page compiler, and this compile failed.' }
                else { 'ASP.NET stopped a request that carried exploit code with an error.' }
        Add-Finding "ASP.NET event with exploit text ($($g.Name))" 'Medium' "$($ev.Count) event(s), $($ev[0].Time) to $($ev[-1].Time), from $(if ($ips.Count) { ($ips | Select-Object -First 10) -join ', ' } else { 'unknown' })$(if ($listed.Count) { " (listed: $($listed -join ', '))" }), with $((@($ev | ForEach-Object { $_.Markers }) | Select-Object -Unique | Select-Object -First 5) -join ', '). $what A successful exploit left no Application event in a public lab test (Patzke, SigmaHQ), so no such event does not show that nothing ran." -EvidenceType ExploitationAttempt -Confidence Moderate -RuleId 'NEM-APP-001' -Extra @{ SourceIP = ($ips -join ',') }
    }
}
function Test-SqlRiskyOption([string]$Text) {
    $Text -match "'(xp_cmdshell|Ole Automation Procedures|clr enabled|external scripts enabled)'\s+changed from 0 to 1"
}
# File names dropped in Temp folders (section 4). o_<4 to 6>.txt: command output (Guardz saw 4 to 6 characters, the SigmaHQ
# test data 6). n<12 hex>.txt: write-probe leftovers in the 360 cases. nwt.exe,
# tdup_trace.log and .X<6 hex>-u: the TdAgent backdoor (Arctic Wolf). nemesis_url-main_<PID>.txt: the Sorry loader's staging
# record (Huntress). <name>.exe_<n>.b64: a payload sent in Base64 chunks (Symantec: cve.exe, GodPotato.exe; Field Effect:
# svchost.exe). lib_<random>.b64: the second Field Effect web-shell drop. nms<digits or hex>.txt: command output
# (HoneyLabs, HarfangLab). Chrome-<n>.exe: a miner loader (Bitdefender: Chrome-111.exe; HoneyLabs: Chrome-2.exe in the
# attacker's S3 bucket). kh_of<id> and kh_ef<id>: command output and errors of a later variant (Field Effect). iis.exe,
# iisadmin.exe(.exe), dllhost.exe and sihosts.exe: the Autohunt worm and its loader (Microsoft, Beazley, ESET); no Windows
# program runs from Temp under these names, nor fontdrvhost.exe, a name of the iis2shell backdoor (Datadog, Fortgale).
# zoom.exe and WINMM.dll in Windows\Temp\W<digits>: a genuine Zoom program that loads the attacker's WINMM.dll (Field
# Effect, N-able; N-able: detect it by its folder, not by its hash).
$TempNameRegex = '^(o_[A-Za-z0-9]{4,6}\.txt|KB\d+\.tmp|s\.b64|p\.ps1|svc\.exe|svchost\.exe|gp\.exe|iis2\.exe|nm-helper\.exe|winsvc\.exe|cve\.exe|nw\.exe|install\.ps1|zz_probe\.txt|nmx_[0-9a-fA-F]{8}\.txt|nem_[0-9a-fA-F]{8}\.txt|n[0-9a-fA-F]{12}\.txt|nem_probe\.txt|nn\.txt|nms[0-9a-fA-F]{4,}\.txt|client_console\.exe|Chrome-\d+\.exe|PotatoRun\.exe(\.b64)?|WebGrease\.Ext\.dll|hdbnljaf.*|o|e|WINMM\.dll|zoom\.exe|config_oegzvp\.tmp|avkiller.*\.zip|a\.zip|b\.bat|b\.dat|netsrv\.exe|netsvc\.exe|m15\.dll|install-1\.bat|nemesis_part_\d+\.txt|nemesis_collect\.ps1|ps_7194d050\.dat|nwt\.exe|tdup_trace\.log|\.X[0-9a-fA-F]{6}-u|nemesis_url-main_\d+\.txt|(cve|GodPotato|svchost)\.exe_\d+\.b64|lib_[A-Za-z0-9]+\.b64|kh_[oe]f[0-9A-Za-z]+|iis\.exe|iisadmin\.exe(\.exe)?|sihosts\.exe|dllhost\.exe|fontdrvhost\.exe)$'
# HarfangLab, HoneyLabs: command output written to the web root as nms<digits or hex>.txt, so it can be downloaded.
$WebOutputNameRx = '^nms[0-9a-f]{4,}\.txt$'
# Temp file names that one source reported and that are short or plain, so Medium: SOCRadar's global campaign (cs_sync.exe
# is a chisel client; zcs.exe, recon2.bat, deliver.out, srv.bin, zcj_sam.hiv and zcj_sys.hiv are staging and hive copies),
# the pentest crew Lupovis described (ps64.exe PrintSpoofer, also SOCRadar; up2.ps1, cred1-6.ps1, collect2.ps1) and a
# community post on r/threatintel (recon.ps1 rebuilt from recon.ps1.b64; l4.status, l4.lock, miner.version and miner.log
# left by the l4.ps1 miner loader). Wiz: CSFalconService.exe, a fake of CrowdStrike's sensor, whose real file is under
# Program Files. eSentire: command output in n<7-8 digits>.txt. WithSecure: conhoz.exe, which the MyTaska task starts as
# SYSTEM, upsupx3.exe, which makes that task, and cap.run-<hex>.ps1, a privilege escalation framework (first stage).
# Huntress: datacheck.js, mcbuilder.exe and mrmcoreR.dll (possible Pikabot). The last two are also real files in System32:
# only a copy in a Temp folder counts. Guardz: i.bat, the saved install-1.bat. Acronis TRU: biont_status.log and
# hwa_status.log, written by the tool that loads vulnerable drivers. Microsoft: dll.exe, a name of the worm's loader.
# SentinelOne: machine-key dumpers and their output (machinekey-*.ps1 / .bin, machinekeys.json, get-machinekey.exe),
# potato builds (york-potato.bin, SigmaPotato.bin, deadpotato.bin, GoEfsPotato-admin.exe, PrintNotifyCustom.cs), stage
# markers (*-stage.ok, *-stage.err), rdweb-clean-observe-<12 hex>-<time>.txt, the encrypted RAT bundle
# nem-rat-bundle-<32 hex>.enc, mshlpda32.dll, MicrosoftUpdateDaemon.exe, sv<4 hex>.exe, and command output in
# nms<6 characters>.txt and o<8 hex> (errors: o<8 hex>e). Lupovis: the IIS2Bleed operator's mk.exe, mk.bat and
# mimikatz.exe.b64, ch.exe (chisel) and ar.ps1; the Japan operator's SvcTelemetry.exe and .dll beacons. Threatray:
# PhotoFrame.scr and wscript-host.cmd, which start DSHBackdoor again. Guardz: nemes_ews, the output of the Exchange page
# drop. Cynet: svchost2.exe (a v8agent copy) and ncl.b64. watchTowr: poc_nemesiis_rce.txt, written by a public PoC.
$TempNameMediumRx = '^(cs_sync\.exe|zcs\.exe|recon2\.bat|zcj_(sam|sys)\.hiv|deliver\.out|srv\.bin|ps64\.exe|up2\.ps1|cred[1-6]\.ps1|collect2\.ps1|recon\.ps1(\.b64)?|l4\.(status|lock)|miner\.(version|log)|CSFalconService\.exe|n\d{7,8}\.txt|conhoz\.exe|upsupx3\.exe|cap\.run-[0-9a-f]+\.ps1|datacheck\.js|mcbuilder\.exe|mrmcorer\.dll|i\.bat|(biont|hwa)_status\.log|dll\.exe|' +
    'machinekey-[\w.-]+\.(ps1|bin)|machinekeys\.json|get-machinekey\.exe|york-potato\.bin|SigmaPotato\.bin|deadpotato\.bin|GoEfsPotato-admin\.exe|PrintNotifyCustom\.cs|[\w.-]+-stage\.(ok|err)|' +
    'rdweb-clean-observe-[0-9a-f]{12}-\d+\.txt|nem-rat-bundle-[0-9a-f]{32}\.enc|mshlpda32\.dll|MicrosoftUpdateDaemon\.exe|sv[0-9a-f]{4}\.exe|nms[0-9a-z]{6}\.txt|o[0-9a-f]{8}e?|' +
    'mk\.(exe|bat)|mimikatz\.exe\.b64|ch\.exe|ar\.ps1|SvcTelemetry\.(exe|dll)|PhotoFrame\.scr|wscript-host\.cmd|nemes_ews|svchost2\.exe|ncl\.b64|poc_nemesiis_rce\.txt)$'
# Web shell names, for files in web roots and requests in the IIS log: w<8 hex> (Field Effect), _vti_<6 hex> (Huntress, in
# aspnet_client / system_web / Config / App_Start), svc_<6> (Kaseya), settings_prod_* (Elastic), nxw3b (Cynet),
# inject_memshell (Kaseya), win_upd (Sophos telemetry), resp1a2b3 and nms_k7p (Arctic Wolf: ASPX files exploit payloads
# tried to write; matched by exact name).
$WebShellNames = 'w[0-9a-f]{8}|_vti_[0-9a-f]{6}|svc_[0-9a-z]{6}|settings_prod_[\w.-]+|nxw3b|inject_memshell|win_upd|resp1a2b3|nms_k7p'
$WebShellNameRx = "^($WebShellNames)\.aspx$"   # used with -match: case does not matter
# Generic patterns (w<8 hex>, svc_<6>, settings_prod_*, win_upd) also fit ordinary pages (svc_status.aspx): High only when
# the file holds shell code too, else Medium. The other names are specific to the reports and stay High. $null: no match.
# $New is accepted but not used: a new page is normal on a server that gets deployments. Shell code includes
# MachineKeySection: a page that reads the machine keys (Guardz: GetMachineKey.aspx on Exchange).
$GenericShellNameRx = '^(w[0-9a-f]{8}|svc_[0-9a-z]{6}|settings_prod_[\w.-]+|win_upd)\.aspx$'
$ShellCodeRx = 'ProcessStartInfo|Process\.Start|FromBase64String|Request\[\s*"p"\s*\]|Request\.(Form|QueryString)\[\s*"p"|MachineKeySection'
function Get-ShellNameSeverity([string]$Name, [bool]$New, [bool]$ShellCode) {
    if ($Name -notmatch $WebShellNameRx) { return $null }
    if ($Name -match $GenericShellNameRx -and -not $ShellCode) { 'Medium' } else { 'High' }
}
# Shell names from one vendor each, or short and plain, so Medium: ant.aspx (Arctic Wolf, AntSword-compatible),
# lib_<random>.aspx (Field Effect), default_<4 letters>.ashx (Field Effect default_jsbg, HoneyLabs default_ojps), any
# .q7x page (SOCRadar: a web.config change made .q7x an ASP.NET page, so the shells did not end in .aspx), nx and Nxploited
# (Lupovis: the Nxploited tool's shell names), z1-z9.aspx and payload.aspx (Lupovis: the pentest crew), cache_y3rso1.aspx
# (SOCRadar: a loader route), Core_v<digits>.aspx, fm_<hex>.aspx and sso-status.aspx (SentinelOne).
$ReportedShellNames = 'ant\.aspx|lib_[A-Za-z0-9]+\.aspx|default_[a-z]{4}\.ashx|[\w.-]+\.q7x|nx\.(aspx|php)|Nxploited\.(aspx|php)|z[1-9]\.aspx|payload\.aspx|cache_y3rso1\.aspx|Core_v\d+\.aspx|fm_[0-9a-f]{4,}\.aspx|sso-status\.aspx'
$ReportedShellNameRx = "^($ReportedShellNames)$"
# Web-root file names one vendor reported that are too plain for the request patterns, so files only and Medium, and only
# when the file is new: iisstart.aspx and cache.aspx (SentinelOne; the deploy script keeps the page it replaces as
# <name>.bak-nm), NMSPLANT<random>.txt (Lupovis, the Japan operator's write check) and s_sam.txt, s_sec.txt and s_sys.txt
# (Lupovis: saved hives; a file that really is a hive is rated as one). Guardz: GetMachineKey.aspx and aspnet_owa_auth.aspx,
# written to Exchange's FrontEnd\HttpProxy\owa\auth. HoneyLabs: w.tmp, the write test before WRITE_OK.
$script:WebFileNameMediumRx = '^(iisstart\.aspx|cache\.aspx|[\w.-]+\.bak-nm|NMSPLANT[\w-]+\.txt|s_(sam|sec|sys)\.txt|GetMachineKey\.aspx|aspnet_owa_auth\.aspx|w\.tmp)$'
# A community post on r/threatintel: a web shell saved as defauIt.aspx, a capital I in place of the l, to pass for
# default.aspx. Case matters here (-cmatch, -creplace): a real Default.aspx has no capital I.
function Test-LookalikePageName([string]$Name) { $Name -cmatch 'I' -and ($Name -creplace 'I', 'l') -eq 'default.aspx' }
# 360 (Weaxor, a Mallox rebrand): the ransomware runs as System32\svchost.<random>.exe (svchost.Wbrqd.exe in the case 360
# described) and encrypted files end in .wxx (NEM-RANSOM-001). Arctic Wolf: in a second-wave case the ransomware renamed
# files to .sorry and .tmpab. Huntress, Unit 42: .tmpac for configuration files. Divert: .nmss, the NMS1 ransomware that a
# NemesIIS operator ran (r.ps1).
$script:FakeSvchostRx = '^svchost\.[A-Za-z0-9]{3,12}\.exe$'
$script:RansomExtRx = '\.(wxx|rox|sorry|tmpab|tmpac|nmss)$'   # .rox: Weaxor in Sophos's cases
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
# N-able: this zoom.exe is a genuine signed Zoom file; only a copy in a Temp folder (next to the attacker's WINMM.dll) is the
# attack, so elsewhere its hash is Medium. Every other published hash is High wherever the file is.
$script:PathBoundHashes = @{ '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' = '\\(Windows\\Temp|AppData\\Local\\Temp|Windows\\SystemTemp)\\' }
function Get-HashMatchSeverity([string]$Hash, [string]$Path) {
    if ($PathBoundHashes.ContainsKey($Hash) -and $Path -notmatch $PathBoundHashes[$Hash]) { 'Medium' } else { 'High' }
}
# A file whose SHA-256 is a published indicator. That confirms the file, not which vulnerability brought it (NEM-HASH-001).
function Test-FileIoc([string]$Path, [string]$Context) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    try {
        $h = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        if (-not $IocHashes.ContainsKey($h)) { return }
        if ((Get-HashMatchSeverity $h $Path) -eq 'High') { Add-Finding 'Hash match' 'High' "$Context $Path = $($IocHashes[$h])" -EvidenceType ConfirmedArtifact -Confidence High -RuleId 'NEM-HASH-001' }
        else { Add-Finding 'Hash match' 'Medium' "$Context $Path = $($IocHashes[$h]). A genuine signed file that attackers also use: outside a Temp folder it is probably the real program." -EvidenceType PotentialExecutionArtifact -Confidence Low -RuleId 'NEM-HASH-001' }
    } catch { return }   # unreadable (locked, access denied): the caller's coverage notes cover it
}
# Run-key value names that are indicators (Acronis: WinComponent; N-able: WinHealthMonitor under the user Run key;
# Elastic: WinHost, pointing to C:\ProgramData\WinHost\winhost.exe; Acronis TRU: suFvKXWtWck; Arctic Wolf: WinNetCacheSvc
# under the user Run key, the TdAgent backdoor; Datadog: GoogleUpdeter, the Go implant's start-up entry).
$RunKeyIocNames = @('WinComponent', 'WinHealthMonitor', 'WinHost', 'suFvKXWtWck', 'WinNetCacheSvc', 'GoogleUpdeter')
# Scheduled-task names that are indicators: WinComponent, WinUpdate, WinWatchdog (Field Effect, Acronis TRU),
# MicrosoftEdgeUpdateTask<4 hex> (Huntress; the real ones end in MachineCore / MachineUA / User...), WinHostUpdate and
# WinHostBoot (Elastic), ZV7HqjIjz5 and ZV7HqjIjz5Svc (Acronis TRU), npp_<digits> at start-up and npp_<digits>m every
# five minutes (Lupovis), WinNetCacheSvc every ten minutes and WinNetCacheSvcBoot at start-up (Arctic Wolf, TdAgent).
# c2pytmp and c2sys (Symantec, the c2py implant). \Microsoft\Windows\DeviceHealth\D<10 hex> (Huntress, Unit 42: the Sorry
# ransomware task, deleted after it runs, so events 4698 and 106 may be the only trace). SysSh2 (SOCRadar: SYSTEM
# execution in the global campaign). XMRIGM (Divert: starts the miner every two minutes). Elastic's WindowsTask,
# SOCRadar's \Microsoft\Network\svcn (a chisel client every 15 minutes) and the pentest crew's SYSTEM tasks (Lupovis:
# ScanNet, CredHunt, UL2, POST2, CRED3-CRED6, W1, WPUT, FIX1, SCAN1, UPLOAD1) are plain names other software could use:
# Medium. So are, each from one vendor: MyTaska (WithSecure: starts conhoz.exe as SYSTEM every five minutes, on 28 devices),
# WHDL_ps_wget (WithSecure, a WinHost downloader), WinSvcCacheUpdate (Zscaler, starts nm-dog.bat) and IISCacheMaintenance
# (Wiz, puts the web shell back at start-up); UpdateIntegrity (Huntress, restarts datacheck.js at logon). High: WinDefUpd
# (every 30 minutes) and WinDefUpdBoot (at logon), which the Autohunt worm makes to download its loader again as SYSTEM
# (Microsoft, Beazley). Medium: "<name> HourlyUpdate <program>", the loader's own hourly task (Beazley), and
# \Microsoft\Windows\fontdrvhost, the iis2shell backdoor (Fortgale). Medium, one vendor each: chp (Lupovis: keeps the
# IIS2Bleed operator's chisel tunnel up) and upjob (SentinelOne). $Name is a task name or a full task path.
function Get-IocTaskSeverity([string]$Name) {
    $leaf = $Name.Substring($Name.LastIndexOf('\') + 1)
    if ($leaf -in 'WinComponent', 'WinUpdate', 'WinWatchdog', 'WinHostUpdate', 'WinHostBoot', 'ZV7HqjIjz5', 'ZV7HqjIjz5Svc',
        'WinNetCacheSvc', 'WinNetCacheSvcBoot', 'c2pytmp', 'c2sys', 'SysSh2', 'XMRIGM', 'WinDefUpd', 'WinDefUpdBoot' -or
        $leaf -match '^(MicrosoftEdgeUpdateTask[0-9a-f]{4}|npp_\d+m?)$' -or $Name -match '\\Microsoft\\Windows\\DeviceHealth\\D[0-9a-f]{10}$') { 'High' }
    elseif ($leaf -in 'WindowsTask', 'ScanNet', 'CredHunt', 'UL2', 'POST2', 'CRED3', 'CRED4', 'CRED5', 'CRED6', 'W1', 'WPUT', 'FIX1',
        'SCAN1', 'UPLOAD1', 'MyTaska', 'WHDL_ps_wget', 'WinSvcCacheUpdate', 'IISCacheMaintenance', 'UpdateIntegrity', 'chp', 'upjob' -or
        $Name -match '\\Microsoft\\(Network\\svcn|Windows\\fontdrvhost)$' -or $leaf -match '\S\s+HourlyUpdate\s+\S' -or (Test-FleetAgentName $leaf)) { 'Medium' }
}
# FleetAgent V8: WinUpdate or WinComponent with a random suffix in capitals and digits, as a task (WinUpdateZUJS3) or a Run
# value (WinUpdateE7RH). Field Effect quotes other researchers, so Medium. Case matters: WinUpdateTool is not one of them.
function Test-FleetAgentName([string]$Name) { $Name -cmatch '^Win(Update|Component)[0-9A-Z]{4,5}$' }
# A Windows program name outside the Windows folders; returns its path. dllhost.exe: the Autohunt loader installs itself
# under that name in Microsoft.NET\Framework\v3.5 and in Users\Public\MicrosoftEdgeUpdate (Beazley; Microsoft lists the name).
# fontdrvhost.exe: iis2shell (Datadog, Fortgale). The real files are in System32, SysWOW64 (and the ARM folders) and the
# component store; the Windows folder of a container counts as real too. A name without a folder is not judged.
function Get-FakeSystemExe([string]$Text) {
    $sys = '(System32|SysWOW64|SysArm32|SyChpe32|Sysnative)\\[^\\]+$'
    $real = "\\Windows\\$sys|^%(SystemRoot|windir)%\\$sys|^$([regex]::Escape("$env:windir"))\\$sys|\\WinSxS\\"
    foreach ($m in [regex]::Matches($Text, '(?:[A-Z]:|%\w+%|\\\\)[^"|<>*?&;:]*?\\(dllhost|fontdrvhost)\.exe(?![\w.])', 'IgnoreCase')) {
        if ($m.Value -notmatch $real) { return $m.Value }
    }
}
# Names of the Autohunt worm and its loader as a running program. sihosts.exe (ESET, Microsoft; the Windows file is
# sihost.exe) and the double extension fit nothing else. The other names are short, so Medium.
function Get-WormProcessSeverity([string]$Name) {
    if ($Name -in 'sihosts.exe', 'iisadmin.exe.exe') { 'High' } elseif ($Name -in 'iis.exe', 'iisadmin.exe', 'dll.exe') { 'Medium' }
}
# NEM-RANSOM-004: a start option (Image File Execution Options) that keeps a program from starting. Sophos: Weaxor set
# MinimumStackCommitInBytes for Synology Active Backup, Synology Drive, Baidu Netdisk and Aliyun Drive. Trend Micro (2023,
# another attacker): the value 0x88888888 makes the program crash at start. Windows itself sets 32768 for svchost.exe. No
# vendor gives a limit; 64 MB is ours, far above any real stack. Debugger (Field Effect) has honest uses, so it counts only for a backup or sync program.
function Get-StartBlock([string]$Exe, $Stack, $Debugger) {
    $n = if ($Stack -is [int]) { [long]$Stack -band 0xFFFFFFFFL } elseif ($Stack -is [uint32] -or $Stack -is [long]) { [long]$Stack } else { 0 }   # a DWORD above 2 GB reads as a negative number
    if ($n -ge 64MB) { return "MinimumStackCommitInBytes is $n bytes: the program cannot start" }
    if ($Debugger -and $Exe -match 'backup|synology|baidu|aliyun') { "Debugger is set to '$Debugger', so that program starts instead" }
}
# Engineering heuristic (no vendor signature): the Edge updater's task names with another program behind them. The real
# tasks (MicrosoftEdgeUpdateTaskMachineCore / MachineUA, with or without a GUID) start MicrosoftEdgeUpdate.exe in EdgeUpdate.
function Test-FakeEdgeTask([string]$Name, [string]$Action) {
    [bool]($Name -match '^MicrosoftEdgeUpdateTaskMachine(Core|UA)' -and $Action -and $Action -notmatch '\\Microsoft\\EdgeUpdate\\MicrosoftEdgeUpdate\.exe')
}
# SOCRadar: services named zc and 14 or more digits, made by Impacket-style remote execution in the global campaign.
function Test-OperatorServiceName([string]$Name) { $Name -match '^zc\d{14,}$' }
# NEM-PERSIST-002, the MyDaemon miner (ThreatLocker; OffSec saw the same service): XMRig as the service MyDaemon, and
# watchdog.cmd, which restarts it, from the user Run key, a MyDaemon-Agent.lnk shortcut in the Startup folders and a task
# described "Background agent.". The task name is not published, so the task counts only with both description and action.
$script:MyDaemonStartRx = '(^|[\\"\s])watchdog\.cmd(?![\w.])'
function Test-MyDaemonTask([string]$Description, [string]$Action) { $Description -eq 'Background agent.' -and $Action -match $MyDaemonStartRx }
# Files and folders with a random part in the name, matched on the full path (section 4). Sorry ransomware (Huntress, Unit
# 42): the DeviceHealth_<10 hex> work folder (payload.dat, project.xml, task.xml) and DeviceHealth_marker_<10 hex>.txt in
# ProgramData, and the loader's SystemTemp\nemesis_url folder; Windows\Temp\H_<6 hex> (Unit 42 only: Medium). c2py
# (Symantec): pythonw.exe in a 32-hex folder under ProgramData\Microsoft\Windows\Caches. SOCRadar: the svcd agent and
# svcnet.exe, a modified chisel (one vendor, plain names: Medium). Datadog: the Go implant copies itself to
# ProgramData\windows-check-tools.exe (one vendor: Medium). Zscaler: wmca-<8 hex> with nm-dog.bat, which keeps the miner
# running (one vendor: Medium). Beazley: the two folders where the Autohunt loader installs itself as dllhost.exe.
# Fortgale: the iis2shell copy fontdrvhost.exe. Firestorm Cyber: the folder Temp\nm, made through the web server.
# SentinelOne (one vendor, Medium): the RAT staging folder, the side-loading pairs (a signed program next to the DLL it
# loads), a renamed chisel, the wl.exe drop, a WUHealth script and clever.exe. Lupovis: the IIS2Bleed operator's
# mimikatz output and scripts in ProgramData (a.log is left out: too plain). ReliaQuest: the folder of a miner-management
# agent installed in a December 10 wave (Datadog names the same MinerMonitor agent; the folder is ReliaQuest's only).
# Field Effect and HoneyLabs: exploit commands that download win.exe into the Temp folder of the web server's account and
# start it. A plain name, and neither vendor saw it run on a server, so Medium; only directly in a Temp folder.
$script:DropPathRules = @(
    @{ Rx = '\\ProgramData\\DeviceHealth_(marker_)?[0-9a-f]{10}(\.txt)?(\\|$)'; Sev = 'High'; Note = 'Sorry ransomware staging (Huntress, Unit 42)' }
    @{ Rx = '\\SystemTemp\\nemesis_url(\\|$)'; Sev = 'High'; Note = 'Sorry ransomware loader staging (Unit 42)' }
    @{ Rx = '\\Windows\\Temp\\H_[0-9a-f]{6}$'; Sev = 'Medium'; Note = 'Sorry ransomware loader staging folder (Unit 42 only)' }
    @{ Rx = '\\ProgramData\\Microsoft\\Windows\\Caches\\[0-9a-f]{32}\\pythonw\.exe$'; Sev = 'Medium'; Note = 'c2py implant location (Symantec)' }
    @{ Rx = '\\ProgramData\\(svcd\\svcd|svcnet)\.exe$'; Sev = 'Medium'; Note = 'custom agent or modified chisel (SOCRadar)' }
    @{ Rx = '\\ProgramData\\windows-check-tools\.exe$'; Sev = 'Medium'; Note = 'Go backdoor copy (Datadog)' }
    @{ Rx = '\\ProgramData\\wmca-[0-9a-f]{8}(\\|$)'; Sev = 'Medium'; Note = 'miner guard folder with nm-dog.bat (Zscaler)' }
    @{ Rx = '\\(Microsoft\.NET\\Framework(64)?\\v3\.5|Users\\Public\\MicrosoftEdgeUpdate)\\dllhost\.exe$'; Sev = 'Medium'; Note = 'NemesIIS Autohunt loader location (Beazley); the Windows file is only in System32 and SysWOW64' }
    @{ Rx = '\\(ProgramData|AppData\\Roaming)\\Microsoft\\Windows\\fontdrvhost\.exe$'; Sev = 'Medium'; Note = 'iis2shell backdoor location (Fortgale); the Windows file is only in System32' }
    @{ Rx = '\\Windows\\Temp\\nm$'; Sev = 'Medium'; Note = 'staging folder made through the web server (Firestorm Cyber)' }
    @{ Rx = '\\Windows\\Temp\\nem-rat-staging-[0-9a-f]{32}(\\|$)'; Sev = 'Medium'; Note = 'RAT staging folder (SentinelOne)' }
    @{ Rx = '\\Users\\Public\\(Music\\(AppVShNotify\.exe|sspicli\.dll)|Downloads\\(JRService\.exe|JRTools\.dll)|Libraries\\runtime\.dll)$'; Sev = 'Medium'; Note = 'side-loading drop (SentinelOne)' }
    @{ Rx = '\\ProgramData\\(psl\.exe|libpsl-5\.dll|ag834_chisel\.exe|clever\.exe|w\\(wl\.exe|pc_stage\.log)|Microsoft\\Windows\\Caches\\WUHealth\\layera\.ps1)$'; Sev = 'Medium'; Note = 'attacker tool location (SentinelOne)' }
    @{ Rx = '\\ProgramData\\(mk\.stdout|a\.bat|a\.b64)$'; Sev = 'Medium'; Note = 'credential dump output or script of the IIS2Bleed operator (Lupovis)' }
    @{ Rx = '\\ProgramData\\MinerMonitor(\\|$)'; Sev = 'Medium'; Note = 'miner-management agent folder (ReliaQuest)' }
    @{ Rx = '\\(Windows\\(Temp|SystemTemp)|AppData\\Local\\Temp)\\win\.exe$'; Sev = 'Medium'; Note = 'name of a payload that exploit commands download from 160.119.71.127 into the Temp folder and start (Field Effect, HoneyLabs; neither saw it run on a server). Check the file''s hash and when it was written' }
)
function Get-DropArtifact([string]$Path) { foreach ($r in $DropPathRules) { if ($Path -match $r.Rx) { return $r } } }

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
# NEM-CMD-001, markers one vendor each reported, so Medium and kept out of $CmdRegex: ARTEX-AVK- verification markers in a
# PowerShell script (Field Effect, quoting Blackpoint Cyber; the High ARTEX markers stay above); NEMB1 (the magic of the
# encrypted RAT bundle), MASSDEPLOY2 (the shell deploy script),
# c2.ashx?op=getbuild (the web shell C2) and Temporary_Listen_Addresses (an HttpListener on port 80 that needs no admin URL
# reservation) (SentinelOne); NMSRV12 (Lupovis: the first line the Japan operator's beacon sends). Two steps, also one vendor
# each: reg query of the ASP.NET key, which holds the auto-generated machine keys (Huntress, in a SigmaHQ rule), and the
# miner's start line daemon.exe --config config.json (ThreatLocker: watchdog.cmd keeps it running).
$script:SingleVendorCmdRx = '(?<![\w-])artex-avk-|\bNEMB1\b|\bMASSDEPLOY2\b|\bNMSRV12\b|c2\.ashx\?op=getbuild|Temporary_Listen_Addresses|' +
    '\breg(\.exe)?"?\s+query\s+"?[^"|&]*?\\Microsoft\\ASP\.NET(?![\w.])|\bdaemon\.exe"?\s+--config\s+"?config\.json\b'
# NEM-CMD-002: words an exploit's first commands print or write to check that they ran. Plain words, so only in a command
# the web server process started: WRITE_OK after a write test in the web root (HoneyLabs, Guardz), nemes_ews (Guardz), the
# ZCANARY canary file (Cynet) and a dnslog.cn lookup (Guardz). Microsoft's hunting query adds HELLO_, MARKER_ and echo "===
# printed before a download, so those count only next to a URL.
$script:WebChildMarkerRx = '\bWRITE_OK\b|\bnemes_ews\b|\bZCANARY\b|\bdnslog\.cn\b'
$script:WebChildReconRx = '\bHELLO_|\bMARKER_|\becho\s+"?==='
# Threatray: DSHBackdoor keeps its settings in Software\Microsoft\Windows\CurrentVersion\AppID\Config (Windows keeps AppIDs
# under Software\Classes\AppID, not there) and starts again as the PhotoFrame.scr screen saver or the wscript-host.cmd
# logon script (UserInitMprLogonScript). One vendor: Medium; another logon script is only shown (Info).
$script:DshConfigKey = 'Software\Microsoft\Windows\CurrentVersion\AppID\Config'
$script:DshFileRx = '(^|[\\"])(PhotoFrame\.scr|wscript-host\.cmd)"?$'
function Get-DshValueRating([string]$Value) {
    if (-not $Value) { return }
    if ($Value.Trim() -match $DshFileRx) { 'Medium' } else { 'Info' }
}
# Lupovis: the Japan operator copied SvcTelemetry.dll, a DLL beacon, to C:\Windows\Temp and listed it in AppInit_DLLs, so
# that programs that load user32.dll load it too (Windows does so only when LoadAppInit_DLLs is 1 and Secure Boot is off).
# A DLL from a Temp, ProgramData or Public folder there is Medium whatever those settings are: an attacker can change them.
# Any other value is shown (Info): some old software uses this value.
$script:AppInitDropRx = '\\(Windows\\Temp|AppData\\Local\\Temp|ProgramData|Users\\Public)\\'
function Get-AppInitRating([string]$Value) {
    if (-not $Value -or -not $Value.Trim()) { return }
    if ($Value -match $AppInitDropRx) { 'Medium' } else { 'Info' }
}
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
    $one = @([regex]::Matches($Text, $SingleVendorCmdRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() } | Select-Object -Unique)
    if ($one.Count) { return New-RuleMatch 'NEM-CMD-001' 'Attacker tool marker from one vendor (SentinelOne, Lupovis, Field Effect, Huntress, ThreatLocker)' 'Medium' $(if ($FromWebProcess) { 'Moderate' } else { 'Low' }) $one }
    if (-not $FromWebProcess) { return }
    $check = @([regex]::Matches($Text, $WebChildMarkerRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() })
    if ($Text -match 'https?://') { $check += @([regex]::Matches($Text, $WebChildReconRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() }) }
    $check = @($check | Select-Object -Unique)
    if ($check.Count) { return New-RuleMatch 'NEM-CMD-002' 'Exploit check marker in a command the web server started (HoneyLabs, Guardz, Cynet, Microsoft)' 'Medium' 'Moderate' $check }
}
function Get-HigherSeverity([string]$A, [string]$B) { 'High', 'Medium', 'Info' | Where-Object { $_ -in $A, $B } | Select-Object -First 1 }
# A command can match a host rule and the generic check ($Base) at once. The rule names the row only when it is at least as
# severe; otherwise the generic check keeps its own row, so a High row never carries a weaker rule's id and confidence.
function Select-CommandRule($Rule, [string]$Base) { if ($Rule -and (Get-HigherSeverity $Base $Rule.Severity) -eq $Rule.Severity) { $Rule } }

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
# Scanner IPs on shared or dynamic infrastructure (cloud, hosting, mobile carrier), from 360, HoneyLabs, Field Effect, watchTowr,
# Defensium, Firestorm Cyber, Lupovis, OffSec, Seqrite and Sophos (OffSec: 82.223.0.171 is very probably a compromised server used
# as a relay):
# the catalogue marks them Low with an expiry date. Alone they are Medium / Low like a file-sharing service. A test keeps
# this list equal to the catalogue.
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
    '35.241.105.140','35.243.124.230','182.134.26.223',
    '146.19.49.222','178.128.254.135','188.166.115.134','178.62.241.102','188.166.49.40','68.183.1.199',
    '142.93.137.231','167.99.218.171','159.223.237.211','58.151.88.135','104.248.205.91','206.189.14.15',
    '162.243.23.150','167.150.100.93','170.231.239.86','206.189.117.150','176.111.224.22','34.47.245.141',
    '34.84.39.66','168.232.86.184','185.93.68.89','176.120.22.147','64.227.72.63','165.22.200.180',
    '188.166.120.117','178.62.234.98','159.223.230.42','188.166.51.155','178.128.255.164','167.71.66.220',
    '167.99.45.48','178.62.233.225','103.94.227.35','43.133.180.96','164.92.153.42','167.99.41.116',
    '206.189.1.160','209.38.110.126','146.190.229.28','178.128.250.176','188.166.104.135','1.164.244.241',
    '134.209.196.5','134.209.214.41','137.184.195.44','138.197.154.169','143.110.248.102','159.65.90.60',
    '159.223.33.120','162.243.114.228','178.62.196.82','178.128.46.165','64.227.158.5','27.130.115.161',
    '143.198.48.159','143.198.150.210','146.190.35.59','64.23.190.1','147.182.206.187','162.33.179.204',
    '42.200.172.254','172.86.84.235',
    '34.83.119.24','165.227.132.173','75.127.14.90','38.128.66.113','134.199.166.178','143.110.211.245',
    '157.245.157.254','167.71.161.77','206.189.114.17','206.189.171.8','142.93.140.92','134.209.197.145',
    '159.223.230.140','68.183.14.177','159.65.206.19','206.189.11.113','112.114.33.134',
    '106.36.197.238','180.110.204.100','185.53.143.134','74.255.67.50','122.51.176.219','1.15.245.10',
    '89.117.57.244','101.227.51.23','108.181.156.209','109.176.207.25','1.95.6.5','161.97.109.91',
    '156.38.30.38','178.91.94.146','177.69.31.179','82.223.0.171','101.43.48.195','188.166.101.170',
    '142.93.230.41','54.255.159.66','176.123.6.128','159.122.90.5','134.209.65.117',
    '103.47.145.180','185.78.164.20','85.215.224.221','167.71.12.187','134.209.86.66','146.190.29.220',
    '188.166.43.83','159.223.237.18','141.98.11.215','199.247.21.239','51.158.203.95','165.227.148.134'
)
function Get-NetIocRating([string]$Text) {
    $specific = $false
    foreach ($m in [regex]::Matches($Text, $IpRegex)) { if ($SharedInfraIPs -notcontains $m.Value) { $specific = $true; break } }
    if (-not $specific) {
        foreach ($m in [regex]::Matches($Text, $DomainRegex, 'IgnoreCase')) { if ($SharedServiceDomains -notcontains $m.Value.ToLowerInvariant()) { $specific = $true; break } }
    }
    if ($specific) { [pscustomobject]@{ Severity = 'High'; Confidence = 'Moderate' } } else { [pscustomobject]@{ Severity = 'Medium'; Confidence = 'Low' } }
}
# Windows Firewall log lines with a listed address inside the window. The log time is local (#Time Format: Local); the
# path column gives the direction. Traffic from a listed address to the server is an attempt (Medium); the server sending
# to a listed address is High (Get-NetIocRating), also when the firewall dropped it: the server tried. No path column:
# the direction is not known, Medium.
function Get-FirewallIocHits([string]$Path, [datetime]$Since) {
    $since = ConvertTo-LocalTime $Since
    $f = @{}
    $reader = $null
    try {
        $reader = New-Object IO.StreamReader ((New-Object IO.FileStream ($Path, 'Open', 'Read', 'ReadWrite')))
        while ($null -ne ($line = $reader.ReadLine())) {
            if ($line.StartsWith('#Fields:')) {
                $f = @{}; $i = 0
                foreach ($n in ($line.Substring(8).Trim() -split '\s+')) { $f[$n.ToLowerInvariant()] = $i; $i++ }
                continue
            }
            if ($line.StartsWith('#') -or $line -notmatch $IpRegex -or @('date', 'time', 'src-ip', 'dst-ip', 'action' | Where-Object { -not $f.ContainsKey($_) }).Count) { continue }
            $t = $line -split ' '
            $time = [datetime]::MinValue
            if (-not [datetime]::TryParseExact("$($t[$f['date']]) $($t[$f['time']])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'AssumeLocal', [ref]$time) -or $time -lt $since) { continue }
            $src = $t[$f['src-ip']]; $dst = $t[$f['dst-ip']]
            $dir = if ($f.ContainsKey('path')) { $t[$f['path']] } else { '' }
            $remote = switch ($dir) { 'SEND' { $dst } 'RECEIVE' { $src } default { if ($src -match "^$IpRegex$") { $src } else { $dst } } }
            if ($remote -notmatch "^$IpRegex$") { continue }
            $r = Get-NetIocRating $remote
            $sev = if ($dir -eq 'SEND') { $r.Severity } else { 'Medium' }
            $conf = if ($dir -eq 'SEND') { $r.Confidence } else { 'Low' }
            [pscustomobject]@{ Time = $time; Remote = $remote; Direction = $dir; Action = $t[$f['action']]; Severity = $sev; Confidence = $conf; Line = $line }
        }
    } finally { if ($reader) { $reader.Dispose() } }
}

# Process-creation auditing can be on while command lines are not recorded; then every command-line check is blind.
function Get-ProcessAuditState([int]$Events, [int]$WithCommandLine) {
    if ($Events -eq 0) { return [pscustomobject]@{ State = 'Not configured'; Detail = '0 process-creation events in the window: process auditing is probably off' } }
    if ($WithCommandLine -eq 0) { return [pscustomobject]@{ State = 'Not configured'; Detail = "$Events process-creation event(s), none with a command line: turn on 'Include command line in process creation events'" } }
    [pscustomobject]@{ State = 'Successfully inspected'; Detail = "$Events event(s), $WithCommandLine with a command line" }
}
# An event log read for the window. $Oldest: the oldest event the log still holds ($null when empty or not known). A log
# that starts after -Since was overwritten or cleared: events from before that are gone, so the source is Incomplete.
function Get-EventLogState($Oldest, [bool]$Found, [datetime]$Since) {
    if ($Oldest -and [datetime]$Oldest -gt $Since) {
        return [pscustomobject]@{ State = 'Incomplete'; Detail = "the oldest event is from $(([datetime]$Oldest).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)), after the window start: older events were overwritten or cleared" }
    }
    if ($Found) { [pscustomobject]@{ State = 'Successfully inspected'; Detail = '' } } else { [pscustomobject]@{ State = 'No relevant events'; Detail = '' } }
}

# Paths where legitimate services/tasks rarely live
$SuspPath = '\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\ProgramData\\[^\\]+\.exe|\\ProgramData\\(netsvc|\.k-)|EdgeComponentStaging|\\Users\\Public\\|\\inetpub\\|winsvc\.exe|nm-helper|\\gp\.exe|\\svc\.exe|iis2\.exe|AGHelper|powershell(\.exe)?["]?\s+.*-(enc|e |encodedcommand|w hidden|windowstyle hidden)|certutil|mshta|-EncodedCommand'

# Defender exclusions that fit an attacker's own folders and programs (Acronis). The last part: the Autohunt loader excludes
# its own paths and processes (Microsoft). dllhost.exe in System32 is left out, because some vendors ask for that exclusion.
$DefExclRx = 'netsvc|ProgramData\\pwsh\.exe|ProgramData\\\.k-|EdgeComponentStaging|\\Windows\\Temp|\\Users\\Public|\\AppData\\Local\\Temp|(^|\\)(iis|iisadmin|sihosts)\.exe(\.exe)?$|\\v3\.5\\dllhost\.exe'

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
# -MaxMinutes: $BudgetMs is the run time allowed (0 = no limit). Steps that are over it are skipped or stopped and listed
# in $BudgetSteps, which become coverage gaps. The clock only moves on, so every step after a skipped one is skipped too.
$script:RunClock = [Diagnostics.Stopwatch]::StartNew()
$script:BudgetMs = 0
$script:BudgetSteps = New-Object System.Collections.Generic.List[string]
$script:BudgetCheckLines = 50000   # a log file is checked against the budget every this many lines
function Test-OverBudget([string]$Step) {
    if (-not $script:BudgetMs -or $script:RunClock.ElapsedMilliseconds -lt $script:BudgetMs) { return $false }
    if (-not $script:BudgetSteps.Contains($Step)) { $script:BudgetSteps.Add($Step) }
    $true
}
function Start-Step([string]$Name) {
    if (-not (Test-OverBudget $Name)) { return $true }
    Write-Host "`n=== $($Name): skipped, the -MaxMinutes budget ran out ===" -ForegroundColor Yellow
    $false
}
# Coverage sources that a skipped or stopped step leaves unread, by step number.
$script:BudgetSources = @{ '3' = @('Defender detection history'); '6' = @('IIS W3C logs', 'HTTPERR logs', 'IIS exploit headers')
    '7' = @('Security 4688', 'Sysmon', 'PowerShell 4104', 'IIS configuration log', 'File auditing'); '9' = @('Temporary ASP.NET Files') }
function Get-BudgetCoverageRows($Steps, $Sources) {
    foreach ($st in $Steps) {
        [pscustomobject]@{ Source = "Step $st"; Detail = 'skipped or stopped part-way: the -MaxMinutes budget ran out' }
        foreach ($src in $Sources) {
            foreach ($p in $script:BudgetSources[($st -split '\.', 2)[0]]) {
                if ($src.StartsWith($p)) { [pscustomobject]@{ Source = $src; Detail = "not inspected in full: the -MaxMinutes budget ran out in step $st" }; break }
            }
        }
    }
}
# Files that were not read in full (could not be opened, failed half-way, or hit the record limit). The caller turns
# these into a coverage gap, so an unread log is never reported as inspected.
$script:LogReadIssues = New-Object System.Collections.Generic.List[string]
# Logs that do not record the client address or the URL: read, but blind to most checks (coverage 'IIS log fields').
$script:LogFieldIssues = New-Object System.Collections.Generic.List[string]
# Per file: Records (lines in the window), First and Last (in the window) and Oldest (any line), as UTC text
# 'yyyy-MM-dd HH:mm:ss'. The coverage table shows them, and Get-IisRetentionGaps uses Oldest.
$script:LogFileStats = @{}
# Log folders whose oldest record is more than a day after the window start, with no older log file left: the logs from
# before that were deleted, or logging started later. A day of slack: a quiet site can have no request for hours.
# $Folders: Folder, Oldest (UTC text as in LogFileStats), HasOlderFile.
function Get-IisRetentionGaps($Folders, [datetime]$SinceUtc) {
    $limit = $SinceUtc.AddHours(24).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    foreach ($f in $Folders) {
        if (-not $f.HasOlderFile -and $f.Oldest -and [string]::CompareOrdinal([string]$f.Oldest, $limit) -gt 0) {
            "$($f.Folder): the oldest record is from $($f.Oldest) UTC, more than a day after the window start, and there is no older log file"
        }
    }
}
# Every #Fields: column name seen in this run, so the coverage table can say whether a custom header was logged at all.
$script:LogFieldsSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
# N-able: an X-Cmd request header carries commands to the implant. 360 (Weaxor and Sorry cases): X-P carries a Base64 .NET
# assembly that is loaded in memory, X-Cmd a command for the PoC, and the injected code writes X-Marker or X-NT into the
# response. Standard IIS logs record none of them; they are only visible when the site logs them as custom fields
# (IIS 8.5+ enhanced logging, or advanced logging as cs(...) for a request header and sc(...) for a response header).
# HoneyLabs: X-C runs a command, X-F names a file to read back, X-S: k7d2x triggers the WebGrease.Ext.dll module, X-Implant-Token
# carries a dropper token, X-NemesIIS marks the reply. X-Token (a public exploit) is left out: applications use that name.
# Arctic Wolf: X-VulTriggered marks the reply of a key-theft payload, X-Proof, X-Whoami and X-Out carry output. X-Rid (a
# request id) is left out for the same reason as X-Token. Unit 42: X-ATOUXL carries the Sorry loader's payload URL.
# Lupovis: X-NxD (Nxploited) and X-NMSX (the pentest crew) mark the reply. SOCRadar: X-K (key), X-Op, X-Exe, X-Args and
# X-Dst drive the global campaign's loader; X-Sid is left out (a session id). Arctic Wolf: X-Nem (or X-K and X-Q) carries
# NemMod's commands. SentinelOne: X-C2-Key authenticates to the web shell C2. Lupovis: the Japan operator's implant
# replies in X-Nms-O1 to X-Nms-O11 and X-Nms-F1; X-Nonce and SentinelOne's X-Tok are left out (common names).
$script:ImplantHeaderNames = @('x-cmd', 'x-p', 'x-marker', 'x-nt', 'x-c', 'x-f', 'x-s', 'x-implant-token', 'x-nemesiis',
    'x-vultriggered', 'x-proof', 'x-whoami', 'x-out', 'x-atouxl', 'x-nxd', 'x-nmsx', 'x-k', 'x-op', 'x-exe', 'x-args', 'x-dst',
    'x-nem', 'x-q', 'x-c2-key', 'x-nms-f1') + @(1..11 | ForEach-Object { "x-nms-o$_" })
# Each name as IIS can log it: bare (IIS 8.5+ custom field), cs(...) for a request header, sc(...) for a response header.
$script:ImplantHeaderFields = @($ImplantHeaderNames | ForEach-Object { $_; "cs($_)"; "sc($_)" })
# A header the client sent is client data: an attempt at most (NEM-HTTP-011). Only a header in the server's reply shows
# that code ran (NEM-HTTP-008). IIS 8.5+ logs a custom field under the name the admin chose, without cs() or sc(): only
# applicationHost.config says which side it is. $ConfigLogFields: logFieldName (lower case) -> Header, Side.
$script:ConfigLogFields = @{}
function Get-CustomLogFields($Cfg) {
    $map = @{}
    if (-not $Cfg) { return $map }
    foreach ($a in @($Cfg.SelectNodes('//customFields/add'))) {
        $name = ([string]$a.logFieldName).ToLowerInvariant(); $src = ([string]$a.sourceName).ToLowerInvariant()
        if (-not $name) { continue }
        $side = switch ([string]$a.sourceType) { 'RequestHeader' { 'Request' } 'ResponseHeader' { 'Response' } default { '' } }
        if (-not $side -and $src -match '^http_(.+)$') { $side = 'Request'; $src = $Matches[1].Replace('_', '-') }   # a server variable HTTP_X_CMD is the request header X-Cmd
        if (-not $side) { continue }
        # the same field name with another side on another site: the side is not known
        if ($map.ContainsKey($name) -and $map[$name].Side -ne $side) { $side = '' }
        $map[$name] = [pscustomobject]@{ Header = $src; Side = $side }
    }
    $map
}
# 'Request', 'Response', '' (an implant header whose side is not known) or $null (not an implant header field).
function Get-ImplantFieldSide([string]$Name) {
    $n = $Name.ToLowerInvariant()
    if ($n -match '^(cs|sc)\((.+)\)$') {
        if ($ImplantHeaderNames -notcontains $Matches[2]) { return $null }
        if ($Matches[1] -eq 'sc') { return 'Response' } else { return 'Request' }
    }
    if ($ConfigLogFields.ContainsKey($n)) {
        $c = $ConfigLogFields[$n]
        if ($ImplantHeaderNames -contains $c.Header) { return $c.Side } else { return $null }
    }
    if ($ImplantHeaderNames -contains $n) { return '' }
    $null
}
# The first implant header with a value on this line, a response header first: Value and Side, or $null.
function Get-ImplantHeaderValue($Fields, $Values) {
    foreach ($h in $Fields['#implant']) {
        if ($h.Index -lt $Values.Count -and $Values[$h.Index] -ne '-' -and $Values[$h.Index]) { return [pscustomobject]@{ Value = $Values[$h.Index]; Side = $h.Side } }
    }
    $null
}
# The Range request header, when a site logs it (IIS2Bleed, NEM-HTTP-009): as Range or cs(Range), or under the field
# name applicationHost.config gives it.
function Test-RangeField([string]$Name) {
    $n = $Name.ToLowerInvariant()
    $n -in 'range', 'cs(range)' -or ($ConfigLogFields.ContainsKey($n) -and $ConfigLogFields[$n].Header -eq 'range' -and $ConfigLogFields[$n].Side -eq 'Request')
}
# State of the implant-header check for the coverage table: logging that field is rare, and its absence proves nothing.
function Get-ImplantHeaderCoverage([bool]$W3cRead) {
    if (-not $W3cRead) { return 'Not available' }
    foreach ($n in $LogFieldsSeen) { if ($null -ne (Get-ImplantFieldSide $n)) { return 'Successfully inspected' } }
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
        $fields = $null; $urlIdx = @(); $hdrIdx = @(); $ln = 0; $emitted = 0; $unmapped = 0; $fieldIssue = $false
        $leaf = Split-Path $Path -Leaf
        $sinceText = $sinceUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        $stats = [pscustomobject]@{ Records = 0; First = ''; Last = ''; Oldest = '' }
        $script:LogFileStats[$Path] = $stats
        $di = -1; $ti = -1
        while ($null -ne ($line = $reader.ReadLine())) {
            $ln++
            if ($script:BudgetMs -and $ln % $script:BudgetCheckLines -eq 0 -and (Test-OverBudget '6. IIS and HTTPERR logs')) {
                $script:LogReadIssues.Add("$(Split-Path $Path -Leaf): stopped at line ${ln}: the -MaxMinutes budget ran out")
                break
            }
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.Length -ge 8 -and $line.Substring(0, 8) -eq '#Fields:') {
                    $names = $line.Substring(8).Trim() -split '\s+'
                    $fields = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i }
                    $urlIdx = @('cs-uri-stem', 'cs-uri-query', 'cs-uri' | Where-Object { $fields.ContainsKey($_) } | ForEach-Object { $fields[$_] })
                    $imp = @(for ($i = 0; $i -lt $names.Count; $i++) {
                            $side = Get-ImplantFieldSide $names[$i]
                            if ($null -ne $side) { [pscustomobject]@{ Index = $i; Side = $side } }
                        })
                    $fields['#implant'] = @($imp | Sort-Object { $_.Side -ne 'Response' })   # a response header first
                    $fields['#range'] = -1; for ($i = 0; $i -lt $names.Count; $i++) { if (Test-RangeField $names[$i]) { $fields['#range'] = $i; break } }
                    $hdrIdx = @($imp | ForEach-Object { $_.Index })
                    $di = if ($fields.ContainsKey('date')) { $fields['date'] } else { -1 }
                    $ti = if ($fields.ContainsKey('time')) { $fields['time'] } else { -1 }
                    foreach ($n in $names) { [void]$LogFieldsSeen.Add($n) }
                    $miss = @(if (-not $fields.ContainsKey('c-ip')) { 'c-ip' }
                        if ($fields.ContainsKey('cs-uri-stem')) { if (-not $fields.ContainsKey('cs-uri-query')) { 'cs-uri-query' } }
                        elseif (-not $fields.ContainsKey('cs-uri')) { 'cs-uri-stem'; 'cs-uri-query' })
                    if ($miss.Count -and -not $fieldIssue) {
                        $script:LogFieldIssues.Add("${leaf}: does not record $($miss -join ', '): requests cannot be matched by client address or URL")
                        $fieldIssue = $true
                    }
                }
                continue
            }
            if (-not $fields) { $unmapped++; continue }   # data before any #Fields:, cannot map by name
            $tokens = $line -split '\s+'
            if ($di -ge 0 -and $ti -ge 0 -and $ti -lt $tokens.Count) {
                $ts = $tokens[$di] + ' ' + $tokens[$ti]
                if (-not $stats.Oldest -or [string]::CompareOrdinal($ts, $stats.Oldest) -lt 0) { $stats.Oldest = $ts }
                if ([string]::CompareOrdinal($ts, $sinceText) -ge 0) {
                    $stats.Records++
                    if (-not $stats.First -or [string]::CompareOrdinal($ts, $stats.First) -lt 0) { $stats.First = $ts }
                    if (-not $stats.Last -or [string]::CompareOrdinal($ts, $stats.Last) -gt 0) { $stats.Last = $ts }
                }
            }
            if ($emitted -ge $MaxRecords) {
                $script:LogReadIssues.Add("$(Split-Path $Path -Leaf): stopped at the limit of $MaxRecords records, the rest of the file was not read")
                break
            }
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
        if ($unmapped) { $script:LogReadIssues.Add("${leaf}: $unmapped line(s) before any #Fields: line could not be mapped to fields and were not read") }
    } catch { $script:LogReadIssues.Add("$(Split-Path $Path -Leaf): could not be read ($($_.Exception.GetBaseException().Message))") }
    finally { if ($reader) { $reader.Dispose() } elseif ($stream) { $stream.Dispose() }; if ($zip) { $zip.Dispose() } }
}
# X-Forwarded-For (merabytes, ubais7): behind a load balancer or reverse proxy, c-ip is the proxy. When a site logs the
# header as a custom field and c-ip is a private address, the client is the right-most public address in it: the nearest
# proxy added that one, and entries to its left are whatever the client sent. A public c-ip is kept: anyone can send the header.
$script:XffFields = @('x-forwarded-for', 'cs(x-forwarded-for)')
$script:PrivateIpRx = '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)'
function Get-ForwardedClient([string]$ClientIp, [string]$Forwarded) {
    if (-not $Forwarded -or $ClientIp -notmatch $PrivateIpRx) { return '' }
    $ips = @(foreach ($p in ($Forwarded.Replace('+', ' ') -split ',')) {
            $p = $p.Trim()
            if ($p -match '^\[([0-9a-fA-F:.]+)\](:\d+)?$' -or $p -match '^(\d{1,3}(?:\.\d{1,3}){3}):\d+$') { $p = $Matches[1] }
            $a = $null
            if (($p -match '^\d{1,3}(\.\d{1,3}){3}$' -or $p.Contains(':')) -and [Net.IPAddress]::TryParse($p, [ref]$a)) { $p }
        })
    $pub = @($ips | Where-Object { $_ -notmatch $PrivateIpRx })
    if ($pub.Count) { $pub[-1] } elseif ($ips.Count) { $ips[-1] } else { '' }
}
# IIS W3C access log -> normalized request records.
function ConvertFrom-W3CLogFile {
    param([string]$Path, [datetime]$Since = [datetime]::MinValue, [int]$MaxRecords = 1000000, $Prefilter)
    Invoke-W3CStream $Path $Since {
        param($f, $v, $ln, $line)
        $cip = Get-W3CValue $f $v 'c-ip'
        $xff = ''; foreach ($n in $XffFields) { if (-not $xff) { $xff = Get-W3CValue $f $v $n } }
        $fwd = Get-ForwardedClient $cip $xff
        $imp = Get-ImplantHeaderValue $f $v
        $ri = $f['#range']
        [pscustomobject]@{
            TimestampUtc  = ConvertTo-W3CTimestamp (Get-W3CValue $f $v 'date') (Get-W3CValue $f $v 'time')
            SiteId        = Get-W3CValue $f $v 's-sitename'
            ServerIp      = Get-W3CValue $f $v 's-ip'
            ClientIp      = $(if ($fwd) { $fwd } else { $cip })
            ProxyIp       = $(if ($fwd) { $cip } else { '' })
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
            ImplantHeader = $(if ($imp) { $imp.Value } else { '' })
            ImplantSide   = $(if ($imp) { $imp.Side } else { '' })   # Request, Response, or '' when not known
            RangeHeader   = $(if ($ri -ge 0 -and $ri -lt $v.Count -and $v[$ri] -ne '-') { $v[$ri] } else { '' })
            ForwardedFor  = $xff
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
        HasTraversal         = ($decBoth -match '\.\.[ \t+]*[\\/]')   # ..%20/ too (a GitHub PoC, HoneyLabs), and ..+/ as IIS logs it
        HasRepeatedTraversal = ([regex]::Matches($decBoth, '\.\.[ \t+]*[\\/]').Count -ge 2)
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
# NEM-HTTP-012, NEMGUARD (OffSec, SentinelOne): the guard an attacker leaves after a break-in sends this user agent from the
# server to itself (127.0.0.1, its own addresses, its host name) to check the hole. The client address is written by the
# server; from anywhere else, or through a proxy, the request is only a user agent that anyone can send.
$script:GuardUaRx = 'nemesiis-local-guard'
$script:LoopbackRx = '^(127\.|::1$|::ffff:127\.)'
# NEM-HTTP-013, CVE-2026-105519 (Microsoft's hunting query; Dalili's lab on Server 2022): a ".." segment right before the
# query mark and another right after it. Browsers and curl remove dot segments, so a client built this request by hand.
$script:DotQueryDotRx = '[\\/]\.\.\?[\\/]\.\.'
# IIS logs a space in the path as "+" (Patzke's lab, a SigmaHQ comment).
$script:SharedSubNewRx = 'shared[\s+]+sub[\s+]+new|\bsub[\s+]+new\b'

$script:NemRules = @(
    @{ Id = 'NEM-HTTP-001'; Title = 'VB.NET compilation injection'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $f = $c.Features; $d = $f.DecodedLower; $ind = @()
           if (Test-RxTimed $d '#if\b|#const\b|#externalsource')                          { $ind += 'vb-conditional-compile' }
           if (Test-RxTimed $d $SharedSubNewRx)                                             { $ind += 'shared-sub-new' }
           if ($f.HasUnicodeLineSep -or $f.HasUnicodeQuote)                                 { $ind += 'unicode-control' }
           # popout.aspx: Exchange OWA as the target (HoneyLabs)
           if (Test-RxTimed $d 'winsxs|temporary asp\.net files|app_code|/default\.aspx|/logon\.aspx|/popout\.aspx') { $ind += 'aspnet-compile-path' }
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
    # The request asks the server to write a sum into its reply. Without the reply it shows the attempt, not the result.
    @{ Id = 'NEM-HTTP-003'; Title = 'Calculated-output execution check'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'High'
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
           # Only a header in the server's reply (sc(...), or a ResponseHeader field in applicationHost.config): the server
           # wrote it. Any value counts, it is never shown.
           if ($c.Record.PSObject.Properties['ImplantSide'] -and $c.Record.ImplantHeader -and $c.Record.ImplantSide -eq 'Response') { @('implant-header-in-response') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-011'; Title = 'Implant control header sent by a client'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           # A request header (cs(...)), or a field whose side is not known: the client chose it, so it is an attempt.
           if ($c.Record.PSObject.Properties['ImplantSide'] -and $c.Record.ImplantHeader -and $c.Record.ImplantSide -ne 'Response') { @('implant-header-in-request') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-010'; Title = 'HTTP status 888 (a scanner payload ran, Acronis TRU)'; Severity = 'Medium'; EvidenceType = 'PotentialExecutionArtifact'; Confidence = 'Moderate'
       Test = {
           param($c)
           # IIS has no status 888: injected code set it. Acronis TRU saw it on a scanner's successful probe.
           if ([string]$c.Record.HttpStatus -eq '888') { @('status-888') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-012'; Title = 'NEMGUARD check sent by the server to itself (OffSec, SentinelOne)'; Severity = 'High'; EvidenceType = 'PostExploitationActivity'; Confidence = 'Moderate'
       Test = {
           param($c)
           $r = $c.Record
           if (-not $r.PSObject.Properties['ClientIp'] -or ($r.PSObject.Properties['ProxyIp'] -and $r.ProxyIp)) { return @() }
           $ip = [string]$r.ClientIp
           $self = $ip -and (($ip -match $LoopbackRx) -or ($r.PSObject.Properties['ServerIp'] -and $ip -eq [string]$r.ServerIp))
           if ($self -and (Test-RxTimed ([string]$r.UserAgent) $GuardUaRx)) { @('guard-user-agent', 'sent-from-the-server') } else { @() }
       } }
    @{ Id = 'NEM-HTTP-013'; Title = 'CVE-2026-105519 request shape (Microsoft, Dalili): check the Windows patch row in section 1'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'
       Test = {
           param($c)
           $d = $c.Features.DecodedLower
           if (-not (Test-RxTimed $d $DotQueryDotRx)) { return @() }
           $ind = @('dot-segments-around-query')
           if ($d.Contains('webresource.axd')) { $ind += 'webresource-axd' }
           if (Test-RxTimed $d '\([a-z]\(') { $ind += 'cookieless' }
           $ind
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
# Request patterns reported in section 6 (name -> severity, regex, and the part of the request it is matched on). A
# request is what a client sent, so every pattern is Medium: an attempt, not a compromise. A status code does not change
# that (a 200 shows a reply was sent, not that code ran). On: Ip = the client, proxy and X-Forwarded-For addresses;
# Ua = the User-Agent; default = the URL (" stem query " for W3C, " uri " for HTTPERR), never the Referer or other headers.
$script:LogPatterns = [ordered]@{
    'Attacker IP (IoC)'                  = @{ Sev = 'Medium'; Rx = $IpRegex; On = 'Ip' }
    'Unicode quotes / line separators'   = @{ Sev = 'Medium'; Rx = $QuoteRx }
    'WinSxS or aspnet_webadmin path (public PoC)' = @{ Sev = 'Medium'; Rx = 'winsxs.*\.as[hmp]x|aspnet_webadmin' }
    'Web shell request'                  = @{ Sev = 'Medium'; Rx = "/($WebShellNames)\.aspx" }
    'Reported web shell request (single vendor)' = @{ Sev = 'Medium'; Rx = "/($ReportedShellNames)" }
    'Public PoC marker in the URL'       = @{ Sev = 'Medium'; Rx = 'x-vultriggered|hackedhacked' }   # Arctic Wolf; the first write-up's marker
    'PoC marker from a community pack'   = @{ Sev = 'Medium'; Rx = $CommunityMarkerRx }   # ubais7, Tenrion618
    'Exploit probe path (Arctic Wolf)'   = @{ Sev = 'Medium'; Rx = '/(nemesiis-probe\.aspx|NonexistantProbe\.aspx\.js|Probe\.ashx|iisstart\.htm\.js)' }
    # Field Effect: how the server treats an unmapped extension; the WSUS path as nemesiis-go misspells it
    'Exploit probe path (Field Effect)'  = @{ Sev = 'Medium'; Rx = '/__nm_[0-9a-f]{8}_[0-9a-f]{8}\.aspz|(?<=\s)/ClientWebServic/' }
    # Lupovis: the fingerprint probe before the Sorry exploit, the Japan operator's check (/?nms<4 digits>) and write test
    'Exploit probe path (Lupovis)'       = @{ Sev = 'Medium'; Rx = '/nms_(probe|scheme)_\d{5,6}\.aspx|(?<=\s)/(\s|\?)nms\d{4}(?=\s)|/NMSPLANT[\w-]+\.txt' }
    'VB source in the URL'               = @{ Sev = 'Medium'; Rx = 'Shared(\+|%20|\s)Sub(\+|%20|\s)New|HttpContext\.Current|__ctrl\b|AppContextSwitches|_useLegacyPathHandling|CSharpCodeProvider|CompileAssemblyFromSource' }
    'VB conditional compile in the URL' = @{ Sev = 'Medium'; Rx = '(#|%23)(If|Const|End(\+|%20|\s)?(If|ExternalSource)|ExternalSource)(?![a-z])' }
    'Command output read-back o_xxxxxx.txt' = @{ Sev = 'Medium'; Rx = '/o_[a-z0-9]{4,6}\.txt' }   # 4 to 6 characters (Guardz)
    'Command output read-back nms<hex>.txt' = @{ Sev = 'Medium'; Rx = '/nms[0-9a-f]{4,}\.txt' }   # HarfangLab, HoneyLabs
    # NCSC-FI: a plain quote or a full-width comma %u-encoded in the URL path
    '%u-encoded quote or comma in the URL path (NCSC-FI)' = @{ Sev = 'Medium'; Rx = '(?<=\s)/[^\s?]*%u(0022|ff0c)' }
    'Command in parameter c'             = @{ Sev = 'Medium'; Rx = '(?<=[\s&])c=(cmd|whoami|powershell|pwsh|certutil|ipconfig|systeminfo|tasklist|netstat|hostname)(\.exe)?(\+|%20|&|\s|$)' }   # HoneyLabs
    'NemesIIS tool user agent'           = @{ Sev = 'Medium'; Rx = 'nemesiis'; On = 'Ua' }
    '"..." path segment (3+ dots)'       = @{ Sev = 'Medium'; Rx = '(/|%2f)\.{3,}(/|%2f|\\|%5c|\s)' }
    'URL stem of 250+ characters'        = @{ Sev = 'Medium'; Rx = '(?<=\s)/\S{249,}(?=\s)' }
    'Very long repeated character'       = @{ Sev = 'Medium'; Rx = '([^\s])\1{150,}' }
    'Cookieless session segment (S(..))' = @{ Sev = 'Medium'; Rx = '/\((S|A|F|X)\([^)\s]*\)\)' }
}
# Exploit-shape regex used to pull attacker-request lines into the per-IP summary (section 9), matched on the URL. Built
# from the patterns above, so every line it matches also passes the pre-check below.
$script:ExploitRx = ('Unicode quotes / line separators', 'WinSxS or aspnet_webadmin path (public PoC)', 'Web shell request', 'Public PoC marker in the URL' | ForEach-Object { $LogPatterns[$_].Rx }) -join '|'

# Pre-check for the log pass (speed). Building a record and running every rule costs about a millisecond per line, so
# the pass first asks one cheap question: can ANY check match this line? .Url is tested on the URL fields only and
# covers everything the NEM-HTTP rules can fire on: each of them needs a percent-escape, a structural character or one
# of these words (the tests run every rule sample through it). .Line holds the raw-line patterns and the scanner
# User-Agents, compiled once. .Names is the set of staged file names (a set, not a regex: there can be thousands).
$script:RxOpt = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant, Compiled'
$script:RuleUrlRx = [regex]::new('[%(#<\\]|\.\.|/{4,}|[^\x00-\x7F]|response|winsxs|x86|amd64|wow64|x-nemesiis|x-marker|~\d', $RxOpt)
$script:LogPatternRx = [ordered]@{}
foreach ($name in $LogPatterns.Keys) { $LogPatternRx[$name] = [regex]::new($LogPatterns[$name].Rx, $RxOpt) }
# A 998 token keeps the 206 half of an IIS2Bleed pair (NEM-HTTP-009); the 404 half passes on the ~1 short name in the URL.
# An 888 token keeps a status-888 reply (NEM-HTTP-010). A Range value with a comma, or the IIS2Bleed tool's user agent, keeps
# a range request (NEM-HTTP-009).
$script:PrefilterLineRx = [regex[]](@($LogPatternRx.Values) + [regex]::new($ScannerUaRx, $RxOpt) + [regex]::new('\s(998|888)(\s|$)', $RxOpt) +
    [regex]::new('bytes=\S*,', $RxOpt) + [regex]::new($BleedToolUaRx, $RxOpt))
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
# A staged file of these types served to an exploit sender is High (Invoke-IisLogScan); other staged files are Medium.
$script:StagedArchiveExt = @('.zip', '.7z', '.rar', '.gz', '.cab', '.bak', '.sql', '.dmp')
# Requests rated as attempts in this run, and the earliest of them (UTC): the summary and the outcome check use them.
$script:LogAttempts = 0
$script:FirstAttemptUtc = $null
$script:UntimedAttempts = 0   # attempts in a log line without a readable time: their outcome cannot be known
# The evidence type of one request: the type of its most severe hits, a type other than an attempt first.
function Get-HitEvidenceType($Sevs, $Types, [string]$Severity) {
    $t = @(for ($i = 0; $i -lt $Sevs.Count; $i++) { if ($Sevs[$i] -eq $Severity) { $Types[$i] } })
    $other = @($t | Where-Object { $_ -and $_ -ne 'ExploitationAttempt' })
    if ($other.Count) { $other[0] } else { 'ExploitationAttempt' }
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
    $bleed = New-Object System.Collections.Generic.List[object]   # NEM-HTTP-009 halves, paired after the pass
    $bleedSigns = [ordered]@{}; $bleedSignsMore = 0   # NEM-HTTP-009 range requests: client and sign -> count and first request
    $downloads = New-Object System.Collections.Generic.List[object]   # staged-file downloads, rated after the pass
    $fileNo = 0
    foreach ($lf in $Files) {
        if (Test-OverBudget '6. IIS and HTTPERR logs') { $script:LogReadIssues.Add("$(@($Files).Count - $fileNo) file(s) not read: the -MaxMinutes budget ran out"); break }
        $fileNo++
        $isErr = ($lf.Name -like 'httperr*')
        $records = if ($isErr) { ConvertFrom-HttpErrLogFile $lf.FullName $Since -Prefilter $pre } else { ConvertFrom-W3CLogFile $lf.FullName $Since -Prefilter $pre }
        foreach ($rec in $records) {
            $raw = [string]$rec.RawLine
            $ts = if ($rec.TimestampUtc) { $rec.TimestampUtc.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
            $hitPat = New-Object System.Collections.Generic.List[string]
            $hitRule = New-Object System.Collections.Generic.List[string]
            $hitSev = New-Object System.Collections.Generic.List[string]
            $hitType = New-Object System.Collections.Generic.List[string]
            $attempt = $false
            # what each pattern is matched on: the URL, the addresses, or the User-Agent (never the Referer)
            $urlText = if ($isErr) { " $([string]$rec.Uri) " } else { " $([string]$rec.UriStem) $([string]$rec.UriQuery) " }
            $on = @{ Ip = "$([string]$rec.ClientIp) $([string]$rec.ProxyIp) $([string]$rec.ForwardedFor)"; Ua = [string]$rec.UserAgent }
            # (a) request patterns (section 6): count per pattern, keep the first five lines
            foreach ($name in $LogPatternRx.Keys) {
                $target = if ($LogPatterns[$name].On) { $on[$LogPatterns[$name].On] } else { $urlText }
                if ($target -and $LogPatternRx[$name].IsMatch($target)) {
                    $attempt = $true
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
            if (-not $isErr -and $bleed.Count -lt 20000 -and (Get-Iis2BleedRole $rec)) { $bleed.Add($rec) }
            $sign = if ($isErr) { $null } else { Get-Iis2BleedSign $rec }
            if ($sign) {
                $key = "$ip|$sign"
                if ($bleedSigns.Contains($key)) { $bleedSigns[$key].Count++ }
                elseif ($bleedSigns.Count -lt 200) { $bleedSigns[$key] = [pscustomobject]@{ Ip = $ip; Sign = $sign; Count = 1; Rec = $rec; Ts = $ts } }
                else { $bleedSignsMore++ }
            }
            # (b) staged-file read-back (section 9e): rated after the pass, when every exploit sender is known
            $download = $null
            if ($null -ne $pre.Names -and $status -eq '200' -and (Test-StagedRequest $pre.Names $stem)) {
                $download = [pscustomobject]@{ Ip = $ip; Stem = $stem; Bytes = $bytes; Ts = $ts; File = (Split-Path $rec.SourceFile -Leaf); Line = $rec.LineNumber; Method = [string]$rec.HttpMethod; Record = $null }
                $downloads.Add($download)
                $hitPat.Add('staged-download'); $hitSev.Add('Medium'); $hitType.Add('PotentialDataExfiltration')
            }
            # (c) attacker-IP / exploit-request summary (section 9)
            $listed = $ip -match "^$IpRegex$"
            if ($listed -or ($urlText -match $ExploitRx)) {
                if (-not $stats.ContainsKey($ip)) { $stats[$ip] = [pscustomobject]@{ IP = $ip; Requests = 0; Bytes = 0; OK = 0; First = ''; Last = ''; Uris = @{}; Via = @{}; Listed = $listed } }
                $sx = $stats[$ip]; $sx.Requests++; $sx.Bytes += $bytes; if ($status -eq '200') { $sx.OK++ }
                # earliest and latest by value: files are read in folder order, not in time order
                if ($ts) {
                    if (-not $sx.First -or [string]::CompareOrdinal($ts, $sx.First) -lt 0) { $sx.First = $ts }
                    if ([string]::CompareOrdinal($ts, $sx.Last) -gt 0) { $sx.Last = $ts }
                }
                if ($sx.Uris.Count -lt 5) { $sx.Uris[$stem] = $true }
                if ($rec.ProxyIp) { $sx.Via[[string]$rec.ProxyIp] = $true }
                $hitPat.Add('attacker-request'); $hitSev.Add('Medium'); $hitType.Add('ExploitationAttempt'); $attempt = $true
            }
            # (d) behavioural rules: always evaluated. A rule that fires a lot (scanner noise) must not switch off the others.
            foreach ($m in Invoke-NemRules $ruleRec) {
                $hitPat.Add($m.RuleId); $hitRule.Add($m.RuleId); $hitSev.Add($m.Severity); $hitType.Add($m.EvidenceType)
                # a try at another CVE is not a NemesIIS attempt: the outcome check compares the attempts with the .NET fix
                if ($m.Severity -ne 'Info' -and $m.EvidenceType -eq 'ExploitationAttempt' -and $m.RuleId -notin $OtherCveRules -and -not $script:ExcludedRules.ContainsKey($m.RuleId)) { $attempt = $true }
                $ruleHits[$m.RuleId] = 1 + [int]$ruleHits[$m.RuleId]; $ruleMeta[$m.RuleId] = $m
                if ($ruleHits[$m.RuleId] -gt $MaxRuleFindings) { continue }   # counted, reported as one summary line below
                $snip = $stem; if ($query) { $snip += '?' + $query }
                if ($snip.Length -gt 300) { $snip = $snip.Substring(0, 300) + '...' }
                $took = if (-not $isErr -and [string]$rec.DurationMs) { " in $($rec.DurationMs) ms" } else { '' }   # time-taken: a long one can mean the code ran
                Add-Finding ("IIS rule {0}: {1}" -f $m.RuleId, $m.Title) $m.Severity ("{0} {1} HTTP {2}{3} [{4}] {5}:{6} {7}" -f $ts, $ip, $status, $took, ($m.MatchedIndicators -join ','), (Split-Path $rec.SourceFile -Leaf), $rec.LineNumber, $snip) -EvidenceType $m.EvidenceType -Confidence $m.Confidence -RuleId $m.RuleId -Extra @{ SourceIP = $ip; SourceFile = (Split-Path $rec.SourceFile -Leaf); SourceLineNumber = $rec.LineNumber; HttpMethod = [string]$rec.HttpMethod; HttpStatus = $status; MatchedIndicators = $m.MatchedIndicators; TimestampUTC = $ts }
            }
            # requests rated as attempts: counted for the summary; the earliest one decides whether the outcome is known
            if ($attempt) {
                $script:LogAttempts++
                if (-not $rec.TimestampUtc) { $script:UntimedAttempts++ }
                elseif (-not $script:FirstAttemptUtc -or $rec.TimestampUtc -lt $script:FirstAttemptUtc) { $script:FirstAttemptUtc = $rec.TimestampUtc }
            }
            # one enriched suspicious record per request, for correlation (bounded: a flood must not exhaust memory)
            if ($hitPat.Count -gt 0) {
                if ($suspicious.Count -ge $MaxSuspicious) { $notCorrelated++; continue }
                $sev = 'High', 'Medium', 'Info' | Where-Object { $hitSev -contains $_ } | Select-Object -First 1
                if (-not $sev) { $sev = 'Info' }
                $s = [pscustomobject]@{
                    TimestampUtc = $rec.TimestampUtc; ClientIp = $ip; SiteId = $site; UriStem = $stem
                    HttpStatus = $status; SourceFile = $rec.SourceFile; LineNumber = $rec.LineNumber
                    Patterns = @($hitPat); RuleIds = @($hitRule); Severity = $sev; EvidenceType = (Get-HitEvidenceType $hitSev $hitType $sev)
                }
                $suspicious.Add($s)
                if ($download) { $download.Record = $s }
            }
        }
    }
    # Staged-file downloads. High only for an archive or dump served to an address that also sent exploit requests (or is
    # listed): both the file and the request pattern point at the same client. Anything else is a file being read: Medium.
    $shown = 0
    foreach ($d in @($downloads | Sort-Object { -not ($StagedArchiveExt -contains [IO.Path]::GetExtension($_.Stem).ToLowerInvariant() -and $stats.ContainsKey($_.Ip)) })) {
        $high = ($StagedArchiveExt -contains [IO.Path]::GetExtension($d.Stem).ToLowerInvariant()) -and $stats.ContainsKey($d.Ip)
        if ($high -and $d.Record) { $d.Record.Severity = 'High'; $d.Record.EvidenceType = 'PotentialDataExfiltration' }
        if (-not $high -and $shown -ge 50) { continue }
        $shown++
        $why = if ($high) { 'An archive or dump from the web root was served to an address that also sent exploit requests; confirm what it held.' } else { 'A file from the web root was served over HTTP; check whether it should be public.' }
        Add-Finding 'Possible staged-file download' $(if ($high) { 'High' } else { 'Medium' }) "$($d.Ip) $($d.Method) $($d.Stem) (HTTP 200, $($d.Bytes) bytes) $($d.Ts). $why" -EvidenceType PotentialDataExfiltration -Confidence $(if ($high) { 'Moderate' } else { 'Low' }) -Extra @{ SourceIP = $d.Ip; SourceFile = $d.File; SourceLineNumber = $d.Line; HttpMethod = $d.Method; HttpStatus = '200'; TimestampUTC = $d.Ts }
    }
    if ($downloads.Count -gt $shown) { Add-Finding 'Possible staged-file download' 'Info' "$($downloads.Count - $shown) more download(s) of web-root files not listed (the report lists the first 50 Medium ones)." }
    foreach ($id in ($ruleHits.Keys | Sort-Object)) {
        $more = $ruleHits[$id] - $MaxRuleFindings
        if ($more -gt 0) {
            $m = $ruleMeta[$id]
            Add-Finding ("IIS rule {0}: {1}" -f $id, $m.Title) $m.Severity "$more more matching request(s) not listed (the report lists the first $MaxRuleFindings per rule)." -EvidenceType $m.EvidenceType -Confidence $m.Confidence -RuleId $id
        }
    }
    foreach ($b in Find-Iis2BleedPairs $bleed) {
        $st = $b.Stage; $rg = $b.Range
        Add-Finding 'IIS rule NEM-HTTP-009: IIS2Bleed short-name 404 then 206 range read' 'Medium' ("{0}: {1} response(s) with HTTP 206 and Win32 status 998 within 30 s of a short-name 404, for example {2} 404 {3} and {4} 206 {5} ({6}:{7}). CVE-2026-145705 (HTTP.sys, not NemesIIS), exploited according to Microsoft (2026-12-16); the pattern does not show that data leaked. Install the December Windows update." -f $b.ClientIp, $b.Count, $st.TimestampUtc.ToString('yyyy-MM-dd HH:mm:ss'), $st.UriStem, $rg.TimestampUtc.ToString('yyyy-MM-dd HH:mm:ss'), $rg.UriStem, (Split-Path $rg.SourceFile -Leaf), $rg.LineNumber) -EvidenceType ExploitationAttempt -Confidence Low -RuleId 'NEM-HTTP-009' -Extra @{ SourceIP = [string]$b.ClientIp; SourceFile = [string]$rg.SourceFile; SourceLineNumber = [string]$rg.LineNumber; HttpStatus = '206' }
    }
    if ($bleed.Count -ge 20000) { Add-Finding 'IIS rule NEM-HTTP-009: IIS2Bleed short-name 404 then 206 range read' 'Info' 'Only the first 20000 candidate requests were paired; a pair outside them can be missed.' }
    foreach ($b in @($bleedSigns.Values | Sort-Object Count -Descending)) {
        $r = $b.Rec
        Add-Finding 'IIS rule NEM-HTTP-009: IIS2Bleed range request' 'Medium' ("{0}: {1} request(s) with {2}, for example {3} {4} {5} Range {6} HTTP {7} ({8}:{9}). CVE-2026-145705 (HTTP.sys, not NemesIIS); the request does not show that data leaked. Install the December Windows update." -f $b.Ip, $b.Count, $b.Sign, $b.Ts, [string]$r.HttpMethod, [string]$r.UriStem, $(if ($r.RangeHeader) { $r.RangeHeader } else { 'not logged' }), [string]$r.HttpStatus, (Split-Path $r.SourceFile -Leaf), $r.LineNumber) -EvidenceType ExploitationAttempt -Confidence $(if ($b.Sign -like 'two open-ended*') { 'Moderate' } else { 'Low' }) -RuleId 'NEM-HTTP-009' -Extra @{ SourceIP = [string]$b.Ip; SourceFile = [string]$r.SourceFile; SourceLineNumber = [string]$r.LineNumber; HttpStatus = [string]$r.HttpStatus; TimestampUTC = $b.Ts }
    }
    if ($bleedSignsMore) { Add-Finding 'IIS rule NEM-HTTP-009: IIS2Bleed range request' 'Info' "$bleedSignsMore more range request(s) from other clients not listed (the report lists the first 200 client and sign pairs)." }
    if ($notCorrelated) { Add-Finding 'Request correlation' 'Info' "Correlation used the first $MaxSuspicious suspicious requests; $notCorrelated more were left out of the correlation step only." }
    foreach ($name in $LogPatterns.Keys) {
        if (-not $patCount.ContainsKey($name)) { continue }
        Add-Finding "IIS log: $name" $LogPatterns[$name].Sev "$($patCount[$name]) line(s); a request is an attempt, it does not show that code ran. First hits:" -EvidenceType ExploitationAttempt
        foreach ($h in $patHits[$name]) { Add-Finding "IIS log: $name" 'Info' $h -EvidenceType ExploitationAttempt }
    }
    foreach ($s in $stats.Values | Sort-Object Bytes -Descending) {
        $what = if ($s.Listed) { 'listed address' } else { 'not a listed address; the requests matched exploit patterns' }
        Add-Finding 'Attacker-IP / exploit requests in IIS logs' 'Medium' (("{0} ({7}): {1} request(s), {2} with HTTP 200, {3:N0} bytes in responses, {4} -> {5}, URIs: {6}. A 200 shows a response was sent, not that code ran." -f $s.IP, $s.Requests, $s.OK, $s.Bytes, $s.First, $s.Last, ($s.Uris.Keys -join ' '), $what) + $(if ($s.Via.Count) { " Client address from X-Forwarded-For, through proxy $(@($s.Via.Keys) -join ', ')." })) -EvidenceType ExploitationAttempt -Extra @{ SourceIP = $s.IP }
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
    # the sequence is what its most severe request is: a High download keeps its type, a run of attempts stays an attempt
    $type = Get-HitEvidenceType @($c | ForEach-Object { $_.Severity }) @($c | ForEach-Object { if ($_.PSObject.Properties['EvidenceType']) { $_.EvidenceType } }) $sev
    $conf = if ($rules.Count -ge 2) { 'High' } else { 'Moderate' }
    $telem = ''
    if ($ProcessSignals -and $ft) {
        $lo = $ft[0].AddMinutes(-$WindowMinutes); $hi = $ft[-1].AddMinutes($WindowMinutes)
        $near = @($ProcessSignals | Where-Object { $_.TimeUtc -and $_.TimeUtc -ge $lo -and $_.TimeUtc -le $hi })
        if ($near.Count) { $telem = ' Host process activity in the same window: ' + ((@($near | ForEach-Object { $_.Image } | Sort-Object -Unique)) -join ', ') + ' (timing overlap only; not proof this request caused it).' }
    }
    $sitePart = if ($c[0].SiteId) { " (site $($c[0].SiteId))" } else { '' }
    Add-Finding 'Related exploitation sequence' $sev ("NEM-CORR-001: {0}{1} made {2} suspicious request(s) {3} -> {4}. Patterns: {5}. HTTP status: {6}. Evidence: {7}.{8} Correlated by client IP within a {9}-minute window; timing is not proof of causation, and in-process execution can leave no child process." -f $c[0].ClientIp, $sitePart, $c.Count, $first, $last, ($patterns -join ','), $statusDist, $refs, $telem, $WindowMinutes) -EvidenceType $type -Confidence $conf -RuleId 'NEM-CORR-001' -Extra @{ CorrelationId = ('CORR-' + (Get-ShortHash ("$($c[0].ClientIp)|$first"))); SourceIP = $c[0].ClientIp }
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
    if (Test-SuppressedFinding $RuleId $Severity) { return }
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
    # the oldest event the log still holds: a log that starts after -Since lost the events from before (Get-EventLogState)
    $oldest = $null
    try { $oldest = @(Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop)[0].TimeCreated } catch {}
    Get-EventLogState $oldest ([bool]$peek.Count) $Since
}

# Safe Get-WinEvent: never passes a null StartTime, never throws on "no events" / missing log.
# $Data: event fields that must equal one of the given values (the event log compares them without regard to case).
function Get-Evt {
    param([string]$LogName, [int[]]$Id, [datetime]$EndTime, [hashtable]$Data)
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Id) { $filter['Id'] = $Id }
    if ($EndTime) { $filter['EndTime'] = $EndTime }
    if ($Data) { foreach ($k in $Data.Keys) { $filter[$k] = $Data[$k] } }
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
if ($MaxMinutes) { $script:BudgetMs = [Math]::Max(30, $MaxMinutes * 60 - 30) * 1000 }   # 30 s kept back to write the report
foreach ($r in $ExcludeRule) { $script:ExcludedRules[$r.ToUpperInvariant()] = @{ High = 0; Medium = 0; Info = 0 } }
$versionCheck = $null
if ($CheckUpdate) {
    $versionCheck = Get-VersionCheck $ScriptVersion (Get-LatestRelease $ScriptVersion)
    Add-Finding 'Version check' 'Info' $versionCheck.Text -EvidenceType Context
}
$catalogueAge = Get-CatalogueAgeDays $CatalogueAsOf (Get-Date)
$catalogueStale = Test-CatalogueStale $catalogueAge $versionCheck.State
if ($catalogueStale) { Add-Finding 'Indicator lists out of date' 'Info' "The built-in indicator lists were last checked on $CatalogueAsOf, $catalogueAge days ago: newer indicators may have been published. Check for a newer version: $script:ReleasesUrl" -EvidenceType Context }
if ($PrivateIocFile) {
    $privateHashes = @(Read-PrivateIocFile $PrivateIocFile)
    foreach ($h in $privateHashes) { $IocHashes[$h] = 'private indicator' }
    Add-Finding 'Private indicators' 'Info' "$($privateHashes.Count) private SHA-256 indicator(s) loaded from $(Split-Path -Leaf $PrivateIocFile)"
}

if (-not $OnlyIisLogs) {   # sections 1-8 are host inspection; -OnlyIisLogs analyses collected logs only
# ================================================================= 1. Patch status
if (Start-Step '1. Patch status') {
Write-Section '1. Patch status'
$os = Get-CimInstance Win32_OperatingSystem
Add-Finding 'Patch' 'Info' "OS: $($os.Caption) build $($os.BuildNumber)"
$ndp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
if ($ndp) { Add-Finding 'Patch' 'Info' ".NET Framework 4.x: version $($ndp.Version), release $($ndp.Release)" }
if ($os.Caption -match 'Server 2012') {
    Add-Finding 'Patch' 'High' "$($os.Caption): Microsoft lists no fix for Windows Server 2012 / 2012 R2. Isolate it from untrusted networks and migrate (Field Effect, Acronis)."
}
# CVE-2026-105519 is a separate IIS bug with its own out-of-band Windows update (MSRC: exploited; an app needs ASP.NET Forms
# authentication or URL based authorization).
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
$needUbr = Get-FixedOsRevision ([int]$os.BuildNumber) ($os.ProductType -ne 1)
if ($needUbr -and $null -ne $ubr) { $row = Get-OsPatchRow ([int]$os.BuildNumber) ([int]$ubr) $needUbr; Add-Finding 'Patch' $row.Severity $row.Text }
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$installedFix = @($hotfixes | Where-Object { $FixKBs.ContainsKey($_.HotFixID) })
# An installed update does nothing until the restart: the old System.Web.dll stays loaded (Field Effect, Acronis, Huntress).
# Until then the old file is also still on disk, so a low build with a restart pending is not proof that the update is missing.
$pending = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
             'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') | Where-Object { Test-Path -LiteralPath $_ }
$afterBoot = @(Get-FixesAfterBoot $installedFix $os.LastBootUpTime)
# The file build is authoritative. Some fix KBs never show in the installed-update list (Field Effect).
$buildOk = $null
foreach ($fw in 'Framework64', 'Framework') {
    foreach ($ver in 'v4.0.30319', 'v2.0.50727') {
        $sw = "$env:windir\Microsoft.NET\$fw\$ver\System.Web.dll"
        if (-not (Test-Path -LiteralPath $sw)) { continue }
        $have = Get-FileBuild (Get-Item -LiteralPath $sw).VersionInfo
        $need = if ($ver -eq 'v2.0.50727') { Get-FixedWebBuild35 ([int]$os.BuildNumber) } elseif ($ndp.Release) { Get-FixedWebBuild ([int]$ndp.Release) ([int]$os.BuildNumber) }
        if (-not $need) { Add-Finding 'Patch' 'Info' "$fw $ver System.Web.dll $have (no fixed build known for this release)"; continue }
        if ($have -ge $need) { Add-Finding 'Patch' 'Info' "$fw $ver System.Web.dll $have is at or above the fixed build $need"; if ($null -eq $buildOk) { $buildOk = $true } }
        else {
            $why = if ($pending -or $afterBoot) { 'a restart is pending, so if the December 2026 .NET update is installed it is not active yet. Restart the server and run the hunt again' } else { 'the December 2026 .NET update is missing' }
            Add-Finding 'Patch' 'High' "$fw $ver System.Web.dll $have is BELOW the fixed build ${need}: $why"; $buildOk = $false
        }
    }
}
# Setup log, Servicing event 2: a package state change, to the second. Data: package, state code (5064 Staged, 5112
# Installed), state name, result (0x0 = success), client. The codes, not the names, so any Windows language reads the same.
$fixSetup = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Setup'; ProviderName = 'Microsoft-Windows-Servicing'; Id = 2 } -ErrorAction Stop } catch {}) | ForEach-Object {
    $p = $_.Properties
    if ($p.Count -ge 4 -and $FixKBs.ContainsKey([string]$p[0].Value) -and [string]$p[3].Value -in '0x0', '0') {
        $st = @{ '5064' = 'Staged'; '5112' = 'Installed' }[[string]$p[1].Value]
        if ($st) { [pscustomobject]@{ Kb = [string]$p[0].Value; State = $st; Time = $_.TimeCreated } }
    }
}
if ($installedFix.Count) {
    foreach ($h in $installedFix) {
        $exact = $fixSetup | Where-Object { $_.Kb -eq $h.HotFixID -and $_.State -eq 'Installed' } | ForEach-Object { $_.Time } | Sort-Object | Select-Object -Last 1
        $when = if ($exact) { "on $($exact.ToString('yyyy-MM-dd HH:mm:ss')) (Setup log)" } elseif ($h.InstalledOn) { "on $(([datetime]$h.InstalledOn).ToString('yyyy-MM-dd')) (date only)" } else { 'with no install date yet (Windows records it after the restart)' }
        Add-Finding 'Patch' 'Info' "Fix installed: $($h.HotFixID) ($($FixKBs[$h.HotFixID])) $when"
    }
} else {
    $recent = ($hotfixes | Where-Object { $_.InstalledOn -and $_.InstalledOn -ge $Since } | ForEach-Object { $_.HotFixID }) -join ', '
    $sev = if ($buildOk -eq $true) { 'Info' } else { 'Medium' }
    Add-Finding 'Patch' $sev "No Dec-2026 .NET fix KB found in the installed-update list ($($FixKBs.Keys -join ', ')). Updates installed since $($Since.ToString('yyyy-MM-dd')): [$recent]. The System.Web.dll build above decides."
}
if ($afterBoot) { Add-Finding 'Patch' 'High' "Fix $($afterBoot.HotFixID -join ', ') was installed after the last boot ($($os.LastBootUpTime)). The old System.Web.dll is still running: restart the server." }
elseif ($pending) { Add-Finding 'Patch' 'Medium' 'A restart is pending. If it belongs to the .NET update, the old System.Web.dll is still running: restart the server.' }
Add-Finding 'Patch' 'Info' "Last boot: $($os.LastBootUpTime). Compare it with the update install time."
# When the fix became active, for the outcome of attempts (Get-PatchStateAt): the first install day decides what came
# before the fix; Get-FixActiveFrom decides from when it was active.
$fixDay = @($installedFix | Where-Object { $_.InstalledOn } | ForEach-Object { [datetime]$_.InstalledOn } | Sort-Object | Select-Object -First 1)
$script:PatchInfo = [pscustomobject]@{ Known = ($null -ne $buildOk); Exposed = ($buildOk -eq $false); InstalledOn = $(if ($fixDay.Count) { $fixDay[0] })
    ActiveFrom = $(if ($installedFix.Count) { Get-FixActiveFrom $installedFix $fixSetup $os.LastBootUpTime }) }
# A server set up inside the window: the setup itself creates services, accounts and startup files that are reported below.
if ($os.InstallDate -and $os.InstallDate -ge $Since) { Add-Finding 'Windows install date' 'Info' "Windows was installed on $($os.InstallDate), inside the window: setup activity (new services, accounts, startup files) shows up below. Run again with -Since after that date to leave it out." -EvidenceType Context }
Add-Finding 'Patch' 'Info' 'Also install the December Windows cumulative update. It fixes the related HTTP.sys bug CVE-2026-145705 "IIS2Bleed", which can leak web.config including an explicit machineKey and which Microsoft and CISA list as exploited since 2026-12-16. Patching does not invalidate keys that already leaked: rotate them if the server was reachable over HTTP/2 or HTTP/3 before the update.'
}   # end step 1

# ================================================================= 2. Windows services
if (Start-Step '2. Windows services') {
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
    if ($fakeSvchost -or (Get-FakeSystemExe $pn) -or $pn -match $SuspPath -or (Test-CmdIoc $pn)) {
        Add-Finding 'Suspicious service' 'High' "$($s.Name) [$($s.State)/$($s.StartMode) as $($s.StartName)]: $pn"
    }
    if (Test-OperatorServiceName $s.Name) { Add-Finding 'Service name of a NemesIIS operator (SOCRadar)' 'Medium' "$($s.Name) [$($s.State)/$($s.StartMode)]: $pn" }
    if ($s.Name -eq 'MyDaemon') { Add-Finding 'MyDaemon miner service' 'Medium' "$($s.Name) [$($s.State)/$($s.StartMode) as $($s.StartName)]: $pn. ThreatLocker and OffSec: exploit commands install the XMRig miner as a service of this name." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-PERSIST-002' }
    $exe = Get-ExePath $pn
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
        if ($sig -and $sig.Status -ne 'Valid') { Add-Finding 'Unsigned service binary' 'Medium' "$($s.Name): $exe (signature: $($sig.Status))" }
        Test-FileIoc $exe "service $($s.Name):"
    }
}
}   # end step 2

# ================================================================= 3. Scheduled tasks, Run keys, Startup
if (Start-Step '3. Persistence: scheduled tasks, Run keys, Startup folder') {
Write-Section '3. Persistence: scheduled tasks, Run keys, Startup folder'
foreach ($t in Get-ScheduledTask -ErrorAction SilentlyContinue) {
    $acts = (@($t.Actions) | ForEach-Object { ("{0} {1}" -f $_.Execute, $_.Arguments).Trim() }) -join ' ; '
    $taskSev = Get-IocTaskSeverity "$($t.TaskPath)$($t.TaskName)"
    $fake = Get-FakeSystemExe $acts
    if ($fake) {
        Add-Finding 'Scheduled task starts a fake Windows program' 'High' "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts. The Windows file of that name is not at $fake."
    } elseif ($taskSev) {
        Add-Finding 'Scheduled task (IoC name)' $taskSev "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts"
    } elseif (Test-FakeEdgeTask $t.TaskName $acts) {
        Add-Finding 'Edge update task starts another program' 'Medium' "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts. The real task starts MicrosoftEdgeUpdate.exe in Microsoft\EdgeUpdate."
    } elseif (Test-MyDaemonTask $t.Description $acts) {
        Add-Finding 'MyDaemon miner task' 'Medium' "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts. ThreatLocker: the miner's task, described 'Background agent.', runs watchdog.cmd." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-PERSIST-002'
    } elseif ($acts -and ($acts -match $SuspPath -or (Test-CmdIoc $acts))) {
        Add-Finding 'Suspicious scheduled task' 'Medium' "$($t.TaskPath)$($t.TaskName) [$($t.State)]: $acts"
    }
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4698) {
    $d = Get-EvtData $e
    $ts = Get-IocTaskSeverity ([string]$d['TaskName'])
    Add-Finding 'Task created (4698)' $(if ($ts -eq 'High') { 'High' } else { 'Medium' }) ("{0} | {1} | by {2}{3}" -f $e.TimeCreated, $d['TaskName'], $d['SubjectUserName'], $(if ($ts) { ' | IoC task name' }))
}
foreach ($e in Get-Evt -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id 106) {
    $d = Get-EvtData $e
    $ts = Get-IocTaskSeverity ([string]$d['TaskName'])
    Add-Finding 'Task registered (106)' $(if ($ts) { $ts } else { 'Info' }) ("{0} | {1} | by {2}{3}" -f $e.TimeCreated, $d['TaskName'], $d['UserContext'], $(if ($ts) { ' | IoC task name' }))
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
        elseif (Get-FakeSystemExe $v) { Add-Finding 'Run key starts a fake Windows program' 'High' "$k : $($p.Name) = $v" -Confidence Moderate -RuleId 'NEM-PERSIST-001' }
        elseif (Test-FleetAgentName $p.Name) { Add-Finding 'Run key (IoC name)' 'Medium' "$k : $($p.Name) = $v" -Confidence Moderate -RuleId 'NEM-PERSIST-001' }
        elseif ($v -match $MyDaemonStartRx) { Add-Finding 'Run key starts watchdog.cmd' 'Medium' "$k : $($p.Name) = $v. ThreatLocker: the MyDaemon miner restarts itself through watchdog.cmd from the user Run key." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-PERSIST-002' }
        elseif ($v -match $SuspPath -or (Test-CmdIoc $v)) { Add-Finding 'Suspicious Run key' 'Medium' "$k : $($p.Name) = $v" }
    }
}
$startupDirs = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp") +
    @(Get-Item -Path "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
foreach ($startup in $startupDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $startup -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -in 'WinComponent.lnk', 'MicrosoftEdgeUpdate.cmd' -or $f.Name -match '^[0-9a-f]{8}_svc\.cmd$') { Add-Finding 'Startup item (IoC)' 'High' "$($f.FullName) ($($f.LastWriteTime))" }
        elseif ($f.Name -eq 'MyDaemon-Agent.lnk') { Add-Finding 'MyDaemon miner shortcut' 'Medium' "$($f.FullName) ($($f.LastWriteTime)). ThreatLocker: the miner puts this shortcut to watchdog.cmd in the user and all-users Startup folders." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-PERSIST-002' }
        elseif ($f.LastWriteTime -ge $Since -and $f.Name -ne 'desktop.ini') { Add-Finding 'New Startup item' 'Medium' "$($f.FullName) ($($f.LastWriteTime))" }   # desktop.ini: the folder's own settings file, written when a profile is created
    }
}
# DSHBackdoor (Threatray): its settings key, and the screen saver or logon script that starts it again, in each loaded hive.
$userHives = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($h in @('HKLM:') + $userHives) {
    if (Test-Path -LiteralPath "$h\$DshConfigKey") { Add-Finding 'DSHBackdoor settings key' 'Medium' "$h\$DshConfigKey exists. Threatray: DSHBackdoor keeps its settings here; Windows does not create this key. Check its values." -EvidenceType Persistence -Confidence Moderate }
}
foreach ($h in $userHives) {
    $ss = [string](Get-ItemProperty -LiteralPath "$h\Control Panel\Desktop" -Name 'SCRNSAVE.EXE' -ErrorAction SilentlyContinue).'SCRNSAVE.EXE'
    if ((Get-DshValueRating $ss) -eq 'Medium') { Add-Finding 'Screen saver starts DSHBackdoor' 'Medium' "$h\Control Panel\Desktop : SCRNSAVE.EXE = $ss. Threatray: DSHBackdoor starts again as PhotoFrame.scr." -EvidenceType Persistence -Confidence Moderate }
    $ls = [string](Get-ItemProperty -LiteralPath "$h\Environment" -Name 'UserInitMprLogonScript' -ErrorAction SilentlyContinue).UserInitMprLogonScript
    $lsSev = Get-DshValueRating $ls
    if ($lsSev -eq 'Medium') { Add-Finding 'Logon script starts DSHBackdoor' 'Medium' "$h\Environment : UserInitMprLogonScript = $ls. Threatray: DSHBackdoor starts again through wscript-host.cmd." -EvidenceType Persistence -Confidence Moderate }
    elseif ($lsSev) { Add-Finding 'Logon script' 'Info' "$h\Environment : UserInitMprLogonScript = $ls. Runs at every logon of this user; check that an administrator set it." -EvidenceType Context }
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4720) {
    $d = Get-EvtData $e
    $sev = if ((Get-AttackerAccountSeverity $d['TargetUserName']) -eq 'High') { 'High' } else { 'Medium' }
    Add-Finding 'Local account created (4720)' $sev ("{0} | {1} | by {2}" -f $e.TimeCreated, $d['TargetUserName'], $d['SubjectUserName'])
}
# 4728 / 4756: a member added to Domain Admins, Schema Admins or Enterprise Admins. Only a domain controller logs these
# (Windows Server Essentials runs IIS on one). Lupovis: the IIS2Bleed operator put its own account in Domain Admins.
foreach ($e in Get-Evt -LogName 'Security' -Id 4728, 4756) {
    $d = Get-EvtData $e
    if (-not (Test-DomainAdminGroup ([string]$d['TargetSid']) ([string]$d['TargetUserName']))) { continue }
    $who = if ($d['MemberName'] -and $d['MemberName'] -ne '-') { $d['MemberName'] } else { $d['MemberSid'] }
    Add-Finding "Added to a domain admin group ($($e.Id))" 'Medium' ("{0} | {1} -> {2} | by {3}. Check that an administrator made this change." -f $e.TimeCreated, $who, $d['TargetUserName'], $d['SubjectUserName']) -EvidenceType Persistence -Confidence Low
}
foreach ($e in Get-Evt -LogName 'Security' -Id 4732) {
    $d = Get-EvtData $e
    if ($d['TargetUserName'] -in 'Administrators', 'Remote Desktop Users') {
        Add-Finding 'Added to local group (4732)' 'Medium' ("{0} | {1} -> {2} | by {3}" -f $e.TimeCreated, $d['MemberName'], $d['TargetUserName'], $d['SubjectUserName'])
    }
}
try {
    foreach ($u in @(Get-LocalUser -ErrorAction Stop)) {
        $sev = Get-AttackerAccountSeverity $u.Name
        if ($sev -eq 'High') { Add-Finding 'Local attacker account (IoC)' 'High' "$($u.Name) enabled=$($u.Enabled) last logon $($u.LastLogon). svc_iis* (Acronis) and nmsadm (Unit 42) are hidden administrators made after a break-in; svc32 is an account Bitdefender and WithSecure saw attackers create." }
        elseif ($sev) { Add-Finding 'Local attacker account (single vendor)' 'Medium' "$($u.Name) enabled=$($u.Enabled) last logon $($u.LastLogon). One vendor reported an attacker account of this name (WsUsUpd: SentinelOne; svcprobe1: Lupovis). Check who made it." }
    }
} catch {}
try { foreach ($m in Get-LocalGroupMember -Group Administrators -ErrorAction Stop) { Add-Finding 'Local Administrators' 'Info' "$($m.Name) ($($m.ObjectClass))" } } catch {}

# Defender exclusions: attackers exclude their own folder before downloading the payload (Acronis)
$defExclusions = @()   # also checked against the compile folders in 9f (Microsoft workaround)
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $defExclusions = @($mp.ExclusionPath | Where-Object { $_ -and $_ -notmatch '^N/A' })
    foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
        if (-not $x -or $x -match '^N/A') { continue }   # "N/A: Must be an administrator" when not elevated
        $sev = if ($x -match $DefExclRx) { 'High' } else { 'Info' }
        Add-Finding 'Defender exclusion' $sev "$x$(if ($sev -eq 'Info') { ' (review: was it added by you?)' })"
    }
} catch {}
# Defender detection history (idea from PR #4). Any detection since $Since on a web server deserves a look (Medium);
# Get-DefenderRating labels and rates the names Microsoft gave this campaign, IIS backdoors, and detections in the web
# server itself (NEM-AV-001). When the cmdlets fail (another antivirus, not elevated), Defender's event log is read instead.
$defLog = 'Microsoft-Windows-Windows Defender/Operational'
$defSource = ''; $defRows = @()
try {
    $detections = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })
    $threats = @(Get-MpThreat -ErrorAction SilentlyContinue)
    $defRows = @(foreach ($d in $detections) {
            [pscustomobject]@{ Time = $d.InitialDetectionTime; Name = ($threats | Where-Object ThreatID -eq $d.ThreatID | Select-Object -First 1).ThreatName
                Resources = @($d.Resources); Process = $(if ([string]$d.ProcessName -ne 'Unknown') { [string]$d.ProcessName } else { '' }); Acted = $d.ActionSuccess }
        })
    $defSource = 'cmdlets'
} catch {
    if ((Get-LogState $defLog @(1116, 1117)).State -in 'Successfully inspected', 'No relevant events') {
        $defRows = @(ConvertFrom-DefenderEvents @(Get-Evt -LogName $defLog -Id 1116, 1117 | ForEach-Object { [pscustomobject]@{ Id = $_.Id; Time = $_.TimeCreated; Data = (Get-EvtData $_) } }))
        $defSource = 'event log'
    }
}
foreach ($d in $defRows) {
    $r = Get-DefenderRating $d.Name $d.Process $d.Resources
    $detail = "$($d.Time): $($d.Name)$(if ($r.Label) { " ($($r.Label))" }) (action succeeded: $($d.Acted)) $((@($d.Resources) | Select-Object -First 3) -join '; ')$(if ($d.Process) { " process $($d.Process)" })"
    if ($r.Label) { Add-Finding 'Defender detection' $r.Sev $detail -Confidence Moderate -RuleId 'NEM-AV-001' }
    else { Add-Finding 'Defender detection' $r.Sev $detail }
}
if ($defSource) { Add-Finding 'Defender detection' 'Info' "$($defRows.Count) Defender detection(s) since $($Since.ToString('yyyy-MM-dd'))$(if ($defSource -eq 'event log') { ', read from the Defender event log (1116, 1117) because the Defender cmdlets could not be used' }). Defender keeps a limited history." }
else { Add-Finding 'Defender detection' 'Info' 'Defender detection history could not be read (not elevated, or another antivirus is in use).' }
$startErr = $null
foreach ($k in Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue -ErrorVariable startErr) {
    $why = Get-StartBlock $k.PSChildName $k.GetValue('MinimumStackCommitInBytes') $k.GetValue('Debugger')
    if ($why) { Add-Finding 'Program blocked from starting' 'Medium' "$($k.PSChildName): $why. Sophos saw the Weaxor ransomware stop backup agents this way before it encrypted files. The entry has no date, so it can be older than this campaign." -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-RANSOM-004' }
}
if ($startErr) { Add-Finding 'Program blocked from starting' 'Info' "$(@($startErr).Count) start-option entry(s) could not be read. Security software can protect its own entry." }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $w = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
    if (-not $w -or -not $w.PSObject.Properties['AppInit_DLLs']) { continue }
    $v = [string]$w.AppInit_DLLs
    $sev = Get-AppInitRating $v
    if (-not $sev) { continue }
    $why = if ($sev -eq 'Medium') { ' Lupovis saw an operator list a DLL beacon from C:\Windows\Temp here. Programs that load user32.dll load the listed DLLs when LoadAppInit_DLLs is 1 and Secure Boot is off; an attacker can switch that on.' } else { ' Some older software uses this value; check that it belongs to installed software.' }
    Add-Finding 'AppInit_DLLs entry' $sev "$k : AppInit_DLLs = $v (LoadAppInit_DLLs = $($w.LoadAppInit_DLLs), RequireSignedAppInit_DLLs = $($w.RequireSignedAppInit_DLLs)).$why" -EvidenceType $(if ($sev -eq 'Medium') { 'Persistence' } else { 'Context' }) -Confidence Moderate
    foreach ($dll in $v -split '[,\s]+') { if ($dll) { Test-FileIoc ([Environment]::ExpandEnvironmentVariables($dll)) 'AppInit_DLLs' } }
}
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
}   # end step 3

# ================================================================= 4. Dropped files
if (Start-Step '4. Dropped files and hashes') {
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
    "$env:SystemDrive\inetpub\wwwroot\default_jsbg.ashx",
    # Symantec: the NemesIIS-VBS stager (b.dat renamed to b.ps1, or the b.tmp fallback in Users\Public)
    "$env:windir\Temp\b.ps1", "$env:SystemDrive\Users\Public\b.tmp", "$env:SystemDrive\Users\Public\b.ps1"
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
$tempDirs = @("$env:windir\Temp", "$env:windir\SystemTemp")   # SystemTemp: the temp folder of SYSTEM on newer Windows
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
# Names with a random part (Get-DropArtifact). A folder is reported once and the files in it are hashed.
$dropGlobs = "$env:ProgramData\DeviceHealth_*", "$env:windir\SystemTemp\nemesis_url", "$env:windir\Temp\H_*",
    "$env:ProgramData\Microsoft\Windows\Caches\*\pythonw.exe", "$env:ProgramData\svcd\svcd.exe", "$env:ProgramData\svcnet.exe",
    "$env:ProgramData\windows-check-tools.exe", "$env:ProgramData\wmca-*",
    "$env:windir\Microsoft.NET\Framework*\v3.5\dllhost.exe", "$env:SystemDrive\Users\Public\MicrosoftEdgeUpdate\dllhost.exe",
    "$env:ProgramData\Microsoft\Windows\fontdrvhost.exe", "$env:SystemDrive\Users\*\AppData\Roaming\Microsoft\Windows\fontdrvhost.exe",
    "$env:windir\ServiceProfiles\*\AppData\Roaming\Microsoft\Windows\fontdrvhost.exe", "$env:windir\Temp\nm",
    "$env:windir\Temp\nem-rat-staging-*", "$env:SystemDrive\Users\Public\Music\AppVShNotify.exe", "$env:SystemDrive\Users\Public\Music\sspicli.dll",
    "$env:SystemDrive\Users\Public\Downloads\JRService.exe", "$env:SystemDrive\Users\Public\Downloads\JRTools.dll", "$env:SystemDrive\Users\Public\Libraries\runtime.dll",
    "$env:ProgramData\psl.exe", "$env:ProgramData\libpsl-5.dll", "$env:ProgramData\ag834_chisel.exe", "$env:ProgramData\clever.exe", "$env:ProgramData\w\wl.exe",
    "$env:ProgramData\w\pc_stage.log", "$env:ProgramData\Microsoft\Windows\Caches\WUHealth\layera.ps1", "$env:ProgramData\mk.stdout", "$env:ProgramData\a.bat", "$env:ProgramData\a.b64", "$env:ProgramData\MinerMonitor",
    "$env:windir\Temp\win.exe", "$env:windir\SystemTemp\win.exe", "$env:SystemDrive\Users\*\AppData\Local\Temp\win.exe", "$env:windir\ServiceProfiles\*\AppData\Local\Temp\win.exe"
foreach ($it in Get-Item -Path $dropGlobs -Force -ErrorAction SilentlyContinue) {
    $r = Get-DropArtifact $it.FullName
    if (-not $r) { continue }
    Add-Finding 'Dropped file or folder (name pattern)' $r.Sev "$($it.FullName) (created $($it.CreationTime), modified $($it.LastWriteTime)): $($r.Note)" -EvidenceType PotentialExecutionArtifact -Confidence Moderate
    $files = if ($it.PSIsContainer) { @(Get-ChildItem -LiteralPath $it.FullName -File -Force -ErrorAction SilentlyContinue | Select-Object -First 50) } else { @($it) }
    foreach ($f in $files) { if ($f.Length -lt 100MB) { Test-FileIoc $f.FullName 'drop path' } }
}
$ransomFiles = New-Object System.Collections.Generic.List[string]   # *.wxx, *.rox, *.sorry, *.tmpab, *.tmpac, *.nmss in Temp and web roots, reported after section 5
if (Test-Path -LiteralPath "$env:SystemDrive\bootmgr.rox") { $ransomFiles.Add("$env:SystemDrive\bootmgr.rox") }   # Sophos: Weaxor also encrypts C:\bootmgr
$walked = 0
:temps foreach ($td in $tempDirs) {
    if (Test-OverBudget '4. Dropped files and hashes') { break }
    foreach ($f in Get-ChildItem -LiteralPath $td -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue) {
        if ((++$walked % 500) -eq 0 -and (Test-OverBudget '4. Dropped files and hashes')) { break temps }
        if ($f.Name -match $RansomExtRx) { $ransomFiles.Add($f.FullName) }
        $recent = ($f.LastWriteTime -ge $Since -or $f.CreationTime -ge $Since)
        if ($f.Name -match $TempNameRegex -and ($recent -or $f.Extension -in '.exe', '.dll', '.ps1', '.b64')) {
            $signer = Get-GenericNameSigner $f
            Add-Finding 'Suspicious temp file' (Get-IocFileSeverity $f.Name $recent ([bool]$signer)) "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime))$(if ($signer) { ", validly signed by $signer" })"
        }
        elseif ($recent -and $f.Name -match $TempNameMediumRx) { Add-Finding 'Suspicious temp file (single vendor)' 'Medium' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime)). One source reported this name (SOCRadar, Lupovis, Wiz, eSentire, WithSecure, Huntress, Guardz, Acronis, Microsoft, SentinelOne, Threatray, Cynet, watchTowr or a community post on r/threatintel)." }
        if ($recent -and $f.Length -ge 8KB -and (Test-RegistryHiveFile $f.FullName)) { Add-Finding 'Registry hive copy' 'Medium' "$($f.FullName) (created $($f.CreationTime), $($f.Length) bytes): a saved registry hive. Attackers save the SAM, SECURITY and SYSTEM hives to take password hashes offline (SentinelOne, Lupovis); backup and imaging tools also make copies." -EvidenceType PotentialDataExfiltration -Confidence Low }
        if ($recent -and $f.Extension -in '.exe', '.dll', '.ps1', '.tmp', '.zip', '.bat', '' -and $f.Length -lt 100MB) { Test-FileIoc $f.FullName 'temp' }
    }
}
foreach ($d in "$env:ProgramData", "$env:SystemDrive\Users\Public") {
    foreach ($f in Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue) {
        $recent = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        if ($f.Extension -in '.exe', '.dll', '.ps1', '.bat' -and $recent) {
            Add-Finding 'New executable in shared folder' 'Medium' "$($f.FullName) ($($f.CreationTime))"
            Test-FileIoc $f.FullName 'shared folder'
        }
        elseif ($recent -and $f.Length -ge 8KB -and (Test-RegistryHiveFile $f.FullName)) { Add-Finding 'Registry hive copy' 'Medium' "$($f.FullName) (created $($f.CreationTime), $($f.Length) bytes): a saved registry hive. Attackers save the SAM, SECURITY and SYSTEM hives to take password hashes offline (SentinelOne, Lupovis); backup and imaging tools also make copies." -EvidenceType PotentialDataExfiltration -Confidence Low }
    }
}
}   # end step 4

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
        # which custom log fields are request and which are response headers; collected logs (-LogPath) come from elsewhere
        if (-not $LogPath) { $script:ConfigLogFields = Get-CustomLogFields $cfg }
    } catch { $cfg = $null; $cfgError = $_.Exception.Message }
}
# Collected during the single web-root walk below: staged-data candidates (sections 6 and 9e) and web.config files (9c).
$stageExt = '.zip', '.7z', '.rar', '.gz', '.cab', '.txt', '.bak', '.sql', '.csv', '.xml', '.json', '.dat', '.tmp', '.config'
$staged = New-Object System.Collections.Generic.List[object]
$webConfigs = New-Object System.Collections.Generic.List[string]
$shAspx = New-Object System.Collections.Generic.List[object]   # NEM-ARTEX-003, rated after the event logs (srv.exe)
$logOffNotes = New-Object System.Collections.Generic.List[string]   # IIS logging switched off (coverage)
$linePragmaPages = New-Object System.Collections.Generic.List[string]   # LinePragmas="true" (Microsoft workaround, 9c)
if (-not $OnlyIisLogs -and (Start-Step '5. Web roots and web shells')) {   # IIS config inspection + web-shell scan are host inspection
if ($cfg) {
    foreach ($vd in $cfg.SelectNodes('//virtualDirectory')) { if ($vd.physicalPath) { $webRoots.Add([Environment]::ExpandEnvironmentVariables($vd.physicalPath)) } }
    # IIS-module persistence (Field Effect, SRA): native modules outside Windows / Program Files, or a config changed in the window
    # Unsigned native modules too (SigmaHQ, Microsoft 2022): Windows' own modules are catalog-signed, which counts as signed.
    foreach ($gm in $cfg.SelectNodes('//globalModules/add')) {
        $img = [Environment]::ExpandEnvironmentVariables([string]$gm.image)
        if (-not $img) { continue }
        $why = @()
        if ($img -notmatch ('^' + [regex]::Escape($env:SystemDrive) + '\\(Windows|Program Files)')) { $why += 'outside Windows and Program Files' }
        if ((Test-Path -LiteralPath $img) -and (Get-AuthenticodeSignature -LiteralPath $img -ErrorAction SilentlyContinue).Status -ne 'Valid') { $why += 'not validly signed' }
        if ($why) { Add-Finding 'IIS native module' 'Medium' "$($gm.name): $img ($($why -join ', '))" -RuleId 'NEM-IIS-001' }
    }
    foreach ($t in Get-IisConfigTampering (Get-Content -LiteralPath $ahc -Raw) ((Get-Item -LiteralPath $ahc).LastWriteTime -ge $Since)) {
        Add-Finding $t.Check $t.Severity "$ahc : $($t.Detail)" -EvidenceType $(if ($t.Check -like '*switched off') { 'PostExploitationActivity' } else { 'Persistence' }) -RuleId 'NEM-IIS-001'
        if ($t.Check -like '*switched off') { $logOffNotes.Add($t.Detail) }
    }
    # Field Effect: an app pool that runs as a named account keeps that account's password (encrypted) in this file.
    foreach ($ap in $cfg.SelectNodes('//applicationPools/add[processModel/@userName]')) {
        $u = [string]$ap.processModel.userName
        if ($u) { Add-Finding 'App pool with a stored account' 'Info' "$($ap.name) runs as $u. IIS keeps this account's password (encrypted) in applicationHost.config: change it if this server shows a High finding." }
    }
    $lsPools = @(Get-LocalSystemPools $cfg)
    if ($lsPools.Count) { Add-Finding 'App pool runs as LocalSystem' 'Medium' "$($lsPools -join ', '): code run through the exploit in these pools has SYSTEM rights at once. Use ApplicationPoolIdentity unless the application needs more." -EvidenceType Exposure }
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
$walked = 0
:roots foreach ($r in $webRoots) {
    if (Test-OverBudget '5. Web roots and web shells') { break }
    foreach ($f in Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue) {
        if ((++$walked % 500) -eq 0 -and (Test-OverBudget '5. Web roots and web shells')) { break roots }
        if ($f.Name -match $RansomExtRx) { $ransomFiles.Add($f.FullName) }
        if ($f.Name -eq 'web.config') { $webConfigs.Add($f.FullName) }
        if ($f.Name -eq 'sh.aspx') { $shAspx.Add($f) }
        elseif ($f.CreationTime -ge $Since -and $f.Extension -in $stageExt) { $staged.Add($f) }
        if ($f.Name -eq 'zz_probe.txt') { Add-Finding 'Write probe file' 'High' $f.FullName; continue }
        if ($f.Name -match $WebOutputNameRx) { Add-Finding 'Command output file in web root' 'High' "$($f.FullName) (created $($f.CreationTime)): exploit tools write command output here to download it (HarfangLab, HoneyLabs)"; continue }
        # The directive is at the top of the page: the first 40 lines are enough.
        if ($f.Extension -in '.aspx', '.ascx', '.master' -and $f.Length -lt 5MB -and $linePragmaPages.Count -lt 1000 -and
            (Test-LinePragmasDirective ((Get-Content -LiteralPath $f.FullName -TotalCount 40 -ErrorAction SilentlyContinue) -join "`n"))) { $linePragmaPages.Add($f.FullName) }
        $new = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        # A saved hive in a web root can be downloaded by anyone: the server holds it, and no web application stores one there.
        if ($new -and $f.Length -ge 8KB -and (Test-RegistryHiveFile $f.FullName)) { Add-Finding 'Registry hive copy in a web root' 'High' "$($f.FullName) (created $($f.CreationTime), $($f.Length) bytes): a saved registry hive that can be downloaded over HTTP. Attackers save the SAM, SECURITY and SYSTEM hives to take password hashes and secrets (SentinelOne, Lupovis). Check the IIS log for requests to it." -EvidenceType PotentialDataExfiltration -Confidence Moderate; continue }
        if ($new -and $f.Name -match $WebFileNameMediumRx) { Add-Finding 'Reported file name in a web root (single vendor)' 'Medium' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime)). One vendor reported this name (iisstart.aspx, cache.aspx, *.bak-nm: SentinelOne; NMSPLANT*.txt, s_sam.txt, s_sec.txt, s_sys.txt: Lupovis; GetMachineKey.aspx, aspnet_owa_auth.aspx: Guardz; w.tmp: HoneyLabs). Check its content." -EvidenceType PotentialExecutionArtifact -Confidence Low }
        if ($f.Extension -notin '.aspx', '.ashx', '.asmx', '.asax', '.ascx', '.config', '.dll', '.cshtml', '.q7x') { continue }
        if ($new -and $f.Extension -eq '.dll' -and $f.Length -lt 100MB) {
            Test-FileIoc $f.FullName 'web root'
            if (Test-NemModAssembly $f.FullName) { Add-Finding 'NemMod backdoor assembly (single vendor)' 'Medium' "$($f.FullName) (created $($f.CreationTime)): the assembly is named NemMod, the ASP.NET backdoor Arctic Wolf found as ns2.dll. Check whether web.config loads it as a module." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-IIS-001' }
        }
        if ($f.Name -match $WebShellNameRx) {
            $code = $f.Length -lt 1MB -and [bool](Select-String -LiteralPath $f.FullName -Pattern $ShellCodeRx -Quiet -ErrorAction SilentlyContinue)
            $shellSev = Get-ShellNameSeverity $f.Name $new $code
            Add-Finding 'Web shell name pattern' $shellSev "$($f.FullName) (created $($f.CreationTime))$(if ($shellSev -eq 'Medium') { ': the name fits a generic web shell pattern, and the file holds no shell code. Check its content.' })"
            continue
        }
        if ($f.Name -match $ReportedShellNameRx) { Add-Finding 'Web shell name (single vendor)' 'Medium' "$($f.FullName) (created $($f.CreationTime)). One vendor reported this name (ant.aspx: Arctic Wolf; lib_*.aspx, default_*.ashx: Field Effect, HoneyLabs; *.q7x, cache_y3rso1.aspx: SOCRadar; nx, Nxploited, z1-z9.aspx, payload.aspx: Lupovis; Core_v*.aspx, fm_*.aspx, sso-status.aspx: SentinelOne)." }
        if (Test-LookalikePageName $f.Name) { Add-Finding 'Lookalike page name' 'Medium' "$($f.FullName) (created $($f.CreationTime)): a capital I in place of the l of default.aspx, the name of a web shell in a community post on r/threatintel. Check its content." }
        if ($new) {
            $shell = $false
            if ($f.Extension -ne '.config' -and $f.Length -lt 5MB) { try { $shell = Test-IdentityShell ([IO.File]::ReadAllBytes($f.FullName)) } catch { $shell = $false } }
            if ($shell) { Add-Finding 'Web shell reply fields' 'High' "$($f.FullName) (created $($f.CreationTime), modified $($f.LastWriteTime)). Contains x64proc= and x64os=, the reply of a web shell Hudson Rock found under /owa/auth and /Citrix/StoreWeb." -EvidenceType PotentialExecutionArtifact -Confidence Moderate -RuleId 'NEM-SHELL-001'; continue }
            $sev = 'Medium'
            if ($f.Extension -in '.aspx', '.ashx', '.asmx' -and $f.Length -lt 1MB) {
                if (Select-String -LiteralPath $f.FullName -Pattern $ShellCodeRx -Quiet -ErrorAction SilentlyContinue) { $sev = 'High' }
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
$olderLogFolders = @{}   # folders that still hold a log file from before the window (for the retention check)
foreach ($ld in $logDirs) {
    $scan = Get-BoundedFiles $ld $LogExtensions
    foreach ($n in $scan.Notes) { $logNotes.Add($n) }
    $all = @($scan.Files | ForEach-Object { Expand-LogArchive $_ })
    $logFiles += @($all | Where-Object { $LogPath -or $_.LastWriteTime -ge $Since })
    foreach ($x in $all) { if (-not $LogPath -and $x.LastWriteTime -lt $Since) { $olderLogFolders[(Split-Path ($x.FullName -split '\|')[0] -Parent)] = $true } }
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
if (Start-Step '7. Event logs (4688, Sysmon, PowerShell, 4663)') {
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
# NEM-ARTEX-001, NEM-RAT-001, NEM-CMD-001) are merged: the rule names the row when it is at least as severe
# (Select-CommandRule); otherwise the generic row stays and names the rule.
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
    if (Select-CommandRule $rule $base) {
        Add-Finding "Process ($Src)" $rule.Severity "$line [$($rule.RuleId) $($rule.Title): $($rule.MatchedIndicators -join ',')]" -EvidenceType $rule.EvidenceType -Confidence $rule.Confidence -RuleId $rule.RuleId -Extra @{ MatchedIndicators = $rule.MatchedIndicators }
    } elseif ($base) {
        Add-Finding "Process ($Src)" $base "$line$(if ($rule) { " [also $($rule.RuleId): $($rule.MatchedIndicators -join ',')]" })"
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
            if ($dst -match "^$IpRegex$") { $nr = Get-NetIocRating $dst; Add-Finding 'Sysmon network to IoC IP' $nr.Severity ("{0} | {1} -> {2}:{3}" -f $e.TimeCreated, $img, $dst, $d['DestinationPort']) -Confidence $nr.Confidence -RuleId 'NEM-NET-001' }
            # Outbound connections from IIS and the tools attackers launch from it; reported in section 9e.
            if ($img -match '\\(w3wp|powershell|pwsh|cmd|certutil|curl|bitsadmin|svchost|winsvc|zoom|rundll32|regsvr32|mshta)\.exe$' -and -not ($img -match '\\svchost\.exe$' -and $img -match '\\(System32|SysWOW64)\\')) {
                if ($dst -eq '169.254.169.254') { $metadataHits.Add("$($e.TimeCreated) $img -> 169.254.169.254 (instance credentials may be stolen; review cloud audit logs)") }
                elseif ($dst -notmatch $Private) { $k = "$img -> $($dst):$($d['DestinationPort'])"; if (-not $outbound.ContainsKey($k)) { $outbound[$k] = $e.TimeCreated } }
            }
        }
        22 { if ($d['QueryName'] -match $DomainRegex) { $nr = Get-NetIocRating ([string]$d['QueryName']); Add-Finding 'Sysmon DNS to IoC domain' $nr.Severity ("{0} | {1} -> {2}" -f $e.TimeCreated, $d['Image'], $d['QueryName']) -Confidence $nr.Confidence -RuleId 'NEM-NET-001' } }
    }
}
# Sysmon 7 (image load), where the Sysmon configuration logs it: only the loads of wshom.ocx are read, so this stays fast.
$classicAsp = [bool]($cfg -and @($cfg.SelectNodes('//globalModules/add') | Where-Object { [string]$_.image -match '\\asp\.dll$' }).Count)
$wshLoads = @($(if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) {
        Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 7 -Data @{ ImageLoaded = "$env:windir\System32\wshom.ocx", "$env:windir\SysWOW64\wshom.ocx" } }) |
        ForEach-Object { $d = Get-EvtData $_; if (Get-WshomLoadRating ([string]$d['Image']) $classicAsp) { [pscustomobject]@{ Time = $_.TimeCreated; Image = [string]$d['Image']; Pid = [string]$d['ProcessId'] } } } | Sort-Object Time)
if ($wshLoads.Count) {
    $wr = Get-WshomLoadRating $wshLoads[0].Image $classicAsp
    Add-Finding 'w3wp.exe loaded WScript.Shell (Sysmon 7)' $wr.Severity "$($wshLoads.Count) load(s) of wshom.ocx by the IIS worker process, $($wshLoads[0].Time) to $($wshLoads[-1].Time) (process ids $((@($wshLoads | ForEach-Object Pid) | Select-Object -Unique | Select-Object -First 10) -join ', ')). Exploit pages create WScript.Shell to run commands (ThreatLocker, a public lab test); an application that uses it loads the library too$(if ($classicAsp) { ', and classic ASP is installed here' }). Compare the times with the requests in section 6 and the processes w3wp.exe started." -EvidenceType PotentialExecutionArtifact -Confidence $wr.Confidence -RuleId 'NEM-LOAD-001'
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
        if (Select-CommandRule $rule $(if ($ioc) { 'High' })) { Add-Finding 'PowerShell script block (4104)' $rule.Severity "$line [$($rule.RuleId): $($rule.MatchedIndicators -join ',')]" -EvidenceType $rule.EvidenceType -Confidence $rule.Confidence -RuleId $rule.RuleId -Extra @{ MatchedIndicators = $rule.MatchedIndicators } }
        else { Add-Finding 'PowerShell script block (4104)' 'High' "$line$(if ($rule) { " [also $($rule.RuleId): $($rule.MatchedIndicators -join ',')]" })" }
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
        # w3wp opens the page because a request asked for it: the read alone is the attempt, not its outcome
        Add-Finding 'w3wp read WinSxS default.aspx (4663)' 'Medium' ("{0} | {1}. A request made IIS open this page; on its own that does not show that code ran." -f $e.TimeCreated, $d['ObjectName']) -EvidenceType ExploitationAttempt
        $carrierReads.Add($rec)
    } elseif (Test-CodegenWrite4663 $d) { if ($codegenWrites.Count -lt 20000) { $codegenWrites.Add($rec) } }
    elseif (Test-AspNetKeyRead4663 $d) { $keyReads.Add($rec) }
}
$carrierCompiles = @(Find-CarrierThenCompile $carrierReads $codegenWrites)   # rated after step 8, which can show the server still runs the old code
if ($codegenWrites.Count) {
    $cw = @($codegenWrites | Sort-Object Time)
    Add-Finding 'ASP.NET compiler writes (4663)' 'Medium' "$($cw.Count) write(s) to Temporary ASP.NET Files by w3wp.exe or vbc.exe, $($cw[0].Time) to $($cw[-1].Time), for example $(($cw | Select-Object -First 3 | ForEach-Object { $_.Object }) -join '; '). A normal first compile after a deploy or recycle writes these too: compare the times with the requests in section 6." -EvidenceType PotentialExecutionArtifact -Confidence Low -RuleId 'NEM-AUDIT-002'
}
foreach ($k in $keyReads | Select-Object -First 50) {
    Add-Finding 'ASP.NET key registry read (4663)' 'Medium' "$($k.Time) $(Split-Path $k.Process -Leaf) read $($k.Object)" -EvidenceType PostExploitationActivity -Confidence Moderate -RuleId 'NEM-AUDIT-003'
}

# NEM-IIS-002: IIS configuration changes (Microsoft-IIS-Configuration/Operational 29 and 50; the log is off by default) and
# IIS modules that failed to load (Application 2282; Splunk: these stay until every module failure is resolved).
$iisCommits = 0; $iisEvents = 0
foreach ($e in Get-Evt -LogName 'Microsoft-IIS-Configuration/Operational' -Id 29, 50) {
    if ($e.Id -eq 50) { $iisCommits++; continue }
    $d = Get-EvtData $e
    $r = Get-IisConfigEventRating $d
    if ($r -and $iisEvents++ -lt 50) { Add-Finding "IIS config event: $($r.Label)" $r.Sev "$($e.TimeCreated) $($d['Configuration']) = '$($d['NewValue'])' at $($d['Path'])" -EvidenceType $(if ($r.Label -like '*logging*') { 'PostExploitationActivity' } else { 'Persistence' }) -RuleId 'NEM-IIS-002' }
}
if ($iisCommits) { Add-Finding 'IIS config event: changes committed' 'Info' "$iisCommits IIS configuration change(s) committed in the window (event 50). The event does not say what changed: compare applicationHost.config and web.config with a known-good copy." -RuleId 'NEM-IIS-002' }
$modFail = @(Get-Evt -LogName 'Application' -Id 2282 | Where-Object { $_.ProviderName -match 'IIS|W3SVC' } | ForEach-Object {
        $d = Get-EvtData $_
        $dll = if ($d['ModuleDll']) { $d['ModuleDll'] } elseif ([string]$_.Message -match '([A-Za-z]:\\[^"''\r\n]*?\.dll)') { $Matches[1] } else { '?' }
        [pscustomobject]@{ Dll = $dll; Time = $_.TimeCreated }
    })
foreach ($g in $modFail | Group-Object Dll | Select-Object -First 50) {
    $t = @($g.Group | Sort-Object Time)
    Add-Finding 'IIS module failed to load (2282)' 'Medium' "$($g.Count) event(s) for $($g.Name), $($t[0].Time) to $($t[-1].Time). A module that will not load can be a broken install, or a planted module." -EvidenceType Persistence -Confidence Low -RuleId 'NEM-IIS-002'
}
}   # end step 7

# ================================================================= 8. Live state
if (Start-Step '8. Live processes, connections, DNS cache') {
Write-Section '8. Live processes, connections, DNS cache'
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
$w3 = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' })
$w3Ids = @($w3 | ForEach-Object { $_.ProcessId })
$flaggedPids = @{}   # running processes that are a finding themselves; a connection of theirs to a listed address is High
foreach ($p in $procs) {
    $path = [string]$p.ExecutablePath; $cl = [string]$p.CommandLine
    if ($p.ProcessId -eq $PID -or $cl -match $SelfRx) { continue }
    if ($w3Ids -contains $p.ParentProcessId) {
        $sev = Get-RunningWebChildSeverity $p.Name $cl
        Add-Finding 'Child of w3wp.exe (running)' $sev "PID $($p.ProcessId) $($p.Name): $cl$(if ($p.Name -eq 'notepad.exe') { ' (Sophos: a stager was injected into a notepad.exe that w3wp.exe started; ThreatDown: it started the Weaxor encryptor)' })"
        if ($sev -eq 'High') { $flaggedPids[[int]$p.ProcessId] = $true }
    }
    if ($p.Name -eq 'svchost.exe' -and $path -and $path -notmatch '\\(System32|SysWOW64)\\svchost\.exe$') { Add-Finding 'Fake svchost.exe (running)' 'High' "PID $($p.ProcessId): $path $cl"; $flaggedPids[[int]$p.ProcessId] = $true }
    if (Get-FakeSystemExe $path) { Add-Finding "Fake $($p.Name) (running)" 'High' "PID $($p.ProcessId): $path $cl"; $flaggedPids[[int]$p.ProcessId] = $true }
    $worm = Get-WormProcessSeverity $p.Name
    if ($worm) { Add-Finding 'Process name of the NemesIIS Autohunt worm' $worm "PID $($p.ProcessId) $($p.Name): $path $cl"; if ($worm -eq 'High') { $flaggedPids[[int]$p.ProcessId] = $true } }
    if ($p.Name -eq 'zoom.exe' -and $path -match '\\Temp\\') { Add-Finding 'zoom.exe from Temp (side-loading)' 'High' "PID $($p.ProcessId): $path"; $flaggedPids[[int]$p.ProcessId] = $true }
    if ($path -match '\\Windows\\Temp\\|\\Users\\Public\\|\\ProgramData\\[^\\]+\.exe$' -or (Test-CmdIoc $cl)) { Add-Finding 'Process from suspicious path' 'High' "PID $($p.ProcessId) $($p.Name): $path $cl"; $flaggedPids[[int]$p.ProcessId] = $true }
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
                $need = if ($have.Major -eq 2) { Get-FixedWebBuild35 ([int]$os.BuildNumber) } else { Get-FixedWebBuild ([int]$ndp.Release) ([int]$os.BuildNumber) }
                if ($need -and $have -lt $need) {
                    Add-Finding 'Old System.Web loaded in w3wp.exe' 'High' "PID $($w.ProcessId) pool '$pool' runs $($m.ModuleName) $have (fixed: $need). Restart the server."
                    if ($script:PatchInfo) { $script:PatchInfo.Exposed = $true } else { $script:PatchInfo = [pscustomobject]@{ Known = $true; Exposed = $true; InstalledOn = $null; ActiveFrom = $null } }
                }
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
            # A scanner connecting to the web server also shows here: High only when the process is a finding itself.
            $nr = Get-NetIocRating ([string]$c.RemoteAddress)
            $sev = if ($nr.Severity -eq 'High' -and $flaggedPids.ContainsKey([int]$c.OwningProcess)) { 'High' } else { 'Medium' }
            Add-Finding 'Connection to IoC IP (live)' $sev "$($c.LocalAddress):$($c.LocalPort) -> $($c.RemoteAddress):$($c.RemotePort) [$($c.State)] PID $($c.OwningProcess) $pn" -Confidence $nr.Confidence -RuleId 'NEM-NET-001'
        }
    }
} catch { Add-Finding 'Network' 'Info' "Get-NetTCPConnection unavailable: $($_.Exception.Message)" }
try {
    foreach ($r in Get-DnsClientCache -ErrorAction Stop) {
        if ("$($r.Entry) $($r.Data)" -match $DomainRegex -or "$($r.Data)" -match "^$IpRegex$") { $nr = Get-NetIocRating "$($r.Entry) $($r.Data)"; Add-Finding 'DNS cache IoC' $nr.Severity "$($r.Entry) -> $($r.Data)" -Confidence $nr.Confidence -RuleId 'NEM-NET-001' }
    }
} catch {}
$hosts = "$env:windir\System32\drivers\etc\hosts"
$hostsHits = @(Select-String -LiteralPath $hosts -Pattern "$IpRegex|$DomainRegex" -ErrorAction SilentlyContinue | Where-Object { $_.Line -notmatch '^\s*#' })
if ($hostsHits.Count) {
    $nr = Get-NetIocRating (($hostsHits | ForEach-Object { $_.Line }) -join ' ')
    Add-Finding 'hosts file IoC' $nr.Severity "${hosts}: $(($hostsHits | Select-Object -First 3 | ForEach-Object { "line $($_.LineNumber): $($_.Line.Trim())" }) -join '; ')" -Confidence $nr.Confidence -RuleId 'NEM-NET-001'
}
}   # end step 8

# NEM-AUDIT-001: the carrier page read, then the compiler wrote code, in one logon session. On a server that ran the old
# code then, that is the exploit chain. Patched, or not known: the same events can be a blocked attempt, so Medium.
foreach ($p in $carrierCompiles) {
    $state = Get-PatchStateAt ([datetime]$p.Read.Time) $script:PatchInfo
    $sev = if ($state -eq 'Unpatched') { 'High' } else { 'Medium' }
    $note = if ($state -eq 'Unpatched') { ' The server ran the unpatched code then.' } elseif ($state -eq 'Patched') { ' The fix was active then: probably a blocked attempt.' } else { ' Whether the fix was active then is not known: the outcome is unknown.' }
    Add-Finding 'Carrier read, then compile (4663)' $sev "$($p.Read.Time) w3wp.exe read $($p.Read.Object), then $(Split-Path $p.Write.Process -Leaf) wrote $($p.Write.Object) at $($p.Write.Time), same logon session $($p.Read.LogonId).$note" -EvidenceType $(if ($sev -eq 'High') { 'PotentialExecutionArtifact' } else { 'ExploitationAttempt' }) -Confidence $(if ($sev -eq 'High') { 'High' } else { 'Moderate' }) -RuleId 'NEM-AUDIT-001'
}

}   # end host-inspection sections 7-8

# ================================================================= 9. Data exfiltration and stolen keys
# Read-only. Never writes key values to the report, only which kind of secret was found where.
Write-Section '9. Data exfiltration and stolen keys'

if (-not $OnlyIisLogs -and (Start-Step '9. Data exfiltration and stolen keys')) {   # 9a-9i are host inspection; 9g correlation (below) runs in every mode

if ($ransomFiles.Count) {
    Add-Finding 'Encrypted files (ransomware extension)' 'High' "$($ransomFiles.Count) file(s) with a ransomware extension (.wxx or .rox Weaxor, .sorry or .tmpab Sorry, .nmss NMS1) in Temp or web roots, for example $(($ransomFiles | Select-Object -First 3) -join '; ')" -EvidenceType PostExploitationActivity -Confidence High -RuleId 'NEM-RANSOM-001'
}
# --- 9a. Attacker output files that contain keys / config / secrets (Rapid7: these were read back by the attacker)
$KeyRx = 'validationKey|decryptionKey|machineKey|AutoGenKey|connectionString|password|AWS_SECRET_ACCESS_KEY|@@[0-9a-fA-F]{10}:\d+:B@@|NEMESIIS\w*0[0-3]|S-1-5-82-'
foreach ($td in $tempDirs) {
    foreach ($f in Get-ChildItem -LiteralPath $td -File -Force -ErrorAction SilentlyContinue) {
        if ($f.Name -notmatch '^(o_[A-Za-z0-9]{4,6}\.txt|o|e|kh_[oe]f[0-9A-Za-z]+|KB\d+\.tmp|nmx_[0-9a-fA-F]{8}\.txt|nem_[0-9a-fA-F]{8}\.txt|hdbnljaf.*)$') { continue }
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
    $et = @{}; if ($HarvestEvidenceTypes.ContainsKey($cat)) { $et['EvidenceType'] = $HarvestEvidenceTypes[$cat] }
    Add-Finding "Harvest: $cat" $sev "$($hits.Count) command(s). First seen $($hits[0].Time).$note" -RuleId $rid @et
    foreach ($h in $hits | Select-Object -First 5) {
        $t = $h.Text -replace '\s+', ' '; if ($t.Length -gt 300) { $t = $t.Substring(0, 300) + '...' }
        Add-Finding "Harvest: $cat" $sev "$($h.Time) [$($h.Src)] $t" -RuleId $rid @et
    }
}

# --- 9c. Keys that exist on this server (= what must be rotated if anything above is High)
$cfgFiles = @()
foreach ($fw in 'Framework', 'Framework64') { foreach ($v in 'v2.0.50727', 'v4.0.30319') {
    $cfgFiles += "$env:windir\Microsoft.NET\$fw\$v\Config\machine.config", "$env:windir\Microsoft.NET\$fw\$v\Config\web.config", "$env:windir\Microsoft.NET\$fw\$v\aspnet.config" } }
$cfgFiles += $webConfigs.ToArray()   # collected during the single web-root walk in section 5
# shortcut: the key change is taken as the newest write to a config file with an explicit machineKey; a rotation of only the
# auto-generated keys (registry) is not seen, so its 1316 failures stay Medium. A registry key's write time needs compiled
# native code, which this script does not load; check the AutoGenKeys write time by hand if that matters.
$keyChangedAt = $null
# Microsoft's workaround settings are exposure: Medium while the .NET fix is missing (or its state is unknown), Info after.
$wsev = if ($buildOk -eq $true) { 'Info' } else { 'Medium' }
$wnote = "Microsoft's interim workaround (4c) turns this off; it matters most while the .NET fix is missing."
$noTf = New-Object System.Collections.Generic.List[string]
$appRoots = @($webRoots | ForEach-Object { ([string]$_).TrimEnd('\') })
foreach ($c in ($cfgFiles | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $c)) { continue }
    $ctext = try { [IO.File]::ReadAllText($c) } catch { '' }
    foreach ($g in Get-WorkaroundGaps $ctext ((Split-Path $c -Parent).TrimEnd('\') -in $appRoots)) {
        if ($g -eq $NoTargetFrameworkGap) { $noTf.Add((Split-Path $c -Parent)); continue }
        Add-Finding 'ASP.NET workaround not applied' $wsev "${c}: $g. $wnote" -EvidenceType Exposure
    }
    if ($c -in $webConfigs) {
        foreach ($t in Get-IisConfigTampering $ctext ((Get-Item -LiteralPath $c).LastWriteTime -ge $Since)) {
            Add-Finding $t.Check $t.Severity "$c : $($t.Detail)" -EvidenceType $(if ($t.Check -like '*switched off') { 'PostExploitationActivity' } else { 'Persistence' }) -RuleId 'NEM-IIS-001'
            if ($t.Check -like '*switched off') { $logOffNotes.Add("$c : $($t.Detail)") }
        }
    }
    # Compatibility overrides that can switch off the December fix's protections (TrustedSec): an enabled one needs a look
    $ov = @(Select-String -LiteralPath $c -Pattern 'DoNotSanitizeCodeDomPragmaFileName|UseLegacySuspiciousPhysicalPathCheck' -ErrorAction SilentlyContinue)
    foreach ($o in $ov) { Add-Finding 'Compatibility override (may disable the fix)' 'Medium' "$c line $($o.LineNumber): $($o.Line.Trim())" }
    if (Select-String -LiteralPath $c -Pattern '<machineKey[^>]*(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}' -Quiet -ErrorAction SilentlyContinue) {
        $f = Get-Item -LiteralPath $c
        if (-not $keyChangedAt -or $f.LastWriteTime -gt $keyChangedAt) { $keyChangedAt = $f.LastWriteTime }
        $sev = if ($f.LastWriteTime -ge $Since) { 'High' } else { 'Medium' }   # changed in window: attackers replaced keys with their own (Bitdefender)
        Add-Finding 'Explicit machineKey' $sev "$c (modified $($f.LastWriteTime)) - rotate if server is compromised"
    }
}
if ($noTf.Count) { Add-Finding 'ASP.NET workaround not applied' 'Info' "$($noTf.Count) application root(s) without httpRuntime targetFramework, so legacy path handling stays on unless the switch is set to false: $(($noTf | Select-Object -First 10) -join '; ')" -EvidenceType Exposure }
if ($linePragmaPages.Count) { Add-Finding 'ASP.NET workaround not applied' $wsev "$($linePragmaPages.Count) page(s) set LinePragmas=`"true`", for example $(($linePragmaPages | Select-Object -First 5) -join '; '). $wnote" -EvidenceType Exposure }
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\AppContext', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\AppContext') {
    $v = (Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue).'Switch.System.IO.UseLegacyPathHandling'
    if ([string]$v -eq 'true') { Add-Finding 'ASP.NET workaround not applied' $wsev "${k}: Switch.System.IO.UseLegacyPathHandling is true. $wnote" -EvidenceType Exposure }
}
$aspHives = @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notmatch '_Classes$' } | ForEach-Object { "Registry::HKEY_USERS\$($_.PSChildName)" })
foreach ($s in Get-AutoGenKeyStores @('HKLM:\SOFTWARE\Microsoft\ASP.NET', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET') $aspHives) {
    $what = if ($s.Path -like '*\AutoGenKeys') { "$($s.Ids.Count) identity key set(s) under $($s.Path) ($($s.Ids -join ', '))" } else { "auto-generated keys in a loaded user profile: $($s.Path) ($($s.Ids -join ', '))" }
    Add-Finding 'Auto-generated machine keys' 'Info' "$what - regenerate if compromised"
}

# --- 9d. Signs that stolen keys are being USED (forged ViewState / auth cookies). One finding per source address.
# NEM-VS-001: gadget types in the 1316 and 1309 events, collected in the two passes below (the first 20 are listed).
$gadgetHits = New-Object System.Collections.Generic.List[object]; $gadgetCount = 0
$vsFails = @(foreach ($e in Get-Evt -LogName 'Application' -Id 1316) {
        $g = Get-GadgetName $e.Message
        if ($g) { $gadgetCount++; if ($gadgetHits.Count -lt 20) { $gadgetHits.Add([pscustomobject]@{ Event = $e; Gadget = $g }) } }
        if ($e.Message -match 'ViewState|4009') {
            $ip = Get-AspNetEventClientIp $e
            [pscustomobject]@{ Ip = $(if ($ip) { $ip } else { '?' }); Time = $e.TimeCreated }
        }
    })
$vsRows = @(Group-ViewStateFailures $vsFails $keyChangedAt | Sort-Object @{ e = { @{ High = 0; Medium = 1; Info = 2 }[$_.Severity] } }, @{ e = 'Count'; Descending = $true })
foreach ($g in $vsRows | Select-Object -First 50) {
    $note = if ($g.Severity -eq 'Info') { " All within $RotationGraceHours h after the machineKey change at $keyChangedAt, as expected after a rotation." } else { '' }
    Add-Finding 'ViewState verification failed (1316)' $g.Severity "$($g.Count) failure(s) from $($g.Ip)$(if ($g.Listed) { ' (listed address)' }), $($g.First) to $($g.Last). ASP.NET rejected a ViewState it could not verify or read: a forged ViewState, a page kept open across a key change, or malformed input. The event does not show whether the machine-key check was reached.$note" -EvidenceType ExploitationAttempt -Confidence $(if ($g.Listed) { 'Moderate' } else { 'Low' }) -RuleId $(if ($g.Listed) { 'NEM-NET-001' } else { '' })
}
$vsFirst = @($vsRows | Where-Object { $_.Severity -ne 'Info' } | ForEach-Object { $_.First } | Sort-Object | Select-Object -First 1)   # for the outcome check
if ($vsRows.Count -gt 50) { Add-Finding 'ViewState verification failed (1316)' 'Info' "$($vsRows.Count - 50) more source address(es) not listed" }

# Application 1309 and 1310, read once. NEM-APP-001: an ASP.NET 1309 or 1310 event that carries the exploit's code
# (Get-AspNetEventMarkers). 1309 "Cannot use a leading .. to exit above the top directory": the exploit's traversal reached
# ASP.NET (HoneyLabs, citing a public IOC set). Generic scanners can cause it too, so one summary. An error page is an
# attempt that ASP.NET stopped, also from a listed address: Medium.
$appRows = New-Object System.Collections.Generic.List[object]
$dotdot = @(foreach ($e in Get-Evt -LogName 'Application' -Id 1309, 1310) {
        if ($e.ProviderName -like 'ASP.NET*') {
            $mk = @(Get-AspNetEventMarkers $e.Message)
            if ($mk.Count) { $appRows.Add([pscustomobject]@{ Id = $e.Id; Time = $e.TimeCreated; Ip = (Get-AspNetEventClientIp $e); Markers = $mk }) }
        }
        if ($e.Id -ne 1309) { continue }
        $g = Get-GadgetName $e.Message
        if ($g) { $gadgetCount++; if ($gadgetHits.Count -lt 20) { $gadgetHits.Add([pscustomobject]@{ Event = $e; Gadget = $g }) } }
        if (Test-LeadingDotDotError $e.Message) { $e }
    })
$dotdot = @($dotdot | Sort-Object TimeCreated)
Add-AspNetExploitEventFindings $appRows
$appFirst = @($appRows | ForEach-Object { $_.Time } | Sort-Object | Select-Object -First 1)   # for the outcome check
if ($dotdot.Count) {
    $ips = @($dotdot | ForEach-Object { Get-AspNetEventClientIp $_ } | Where-Object { $_ } | Select-Object -Unique)
    $listed = @($ips | Where-Object { $_ -match "^$IpRegex$" })
    Add-Finding 'ASP.NET traversal error (1309)' 'Medium' "$($dotdot.Count) event(s), $($dotdot[0].TimeCreated) to $($dotdot[-1].TimeCreated), from $(if ($ips.Count) { ($ips | Select-Object -First 10) -join ', ' } else { 'unknown' })$(if ($listed.Count) { " (listed: $($listed -join ', '))" }). ASP.NET refused the path with an error. A successful exploit left no Application event in a public lab test (Patzke, SigmaHQ), so no such event does not show that nothing ran." -EvidenceType ExploitationAttempt -Confidence $(if ($listed.Count) { 'Moderate' } else { 'Low' }) -RuleId $(if ($listed.Count) { 'NEM-NET-001' } else { '' })
}

foreach ($h in $gadgetHits) {
    $ip = "$(Get-AspNetEventClientIp $h.Event)"
    # The request fields are left out (Get-GadgetName), but an exception message can still quote client text (a page
    # name, for example): a name alone does not prove that ASP.NET deserialized anything.
    Add-Finding 'ViewState gadget in an ASP.NET event' 'Medium' "$($h.Event.TimeCreated) event $($h.Event.Id)$(if ($ip) { " from $ip" }) names $($h.Gadget), a ysoserial.net gadget type, outside the request fields. If ASP.NET met this type while it read a ViewState, that ViewState passed the machine-key check and the sender may have this server's machine key. Read the exception in the event: when it names this type as the type being read, rotate the keys." -EvidenceType PotentialExecutionArtifact -Confidence Low -RuleId 'NEM-VS-001' -Extra @{ SourceIP = $ip }
}
if ($gadgetCount -gt $gadgetHits.Count) { Add-Finding 'ViewState gadget in an ASP.NET event' 'Info' "$($gadgetCount - $gadgetHits.Count) more event(s) not listed" -RuleId 'NEM-VS-001' }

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
    $fwHits = @()
    try { $fwHits = @(Get-FirewallIocHits $fwLog $Since) } catch { Add-Finding 'Firewall log' 'Info' "pfirewall.log could not be read: $($_.Exception.Message)" }
    # one row per address and direction; inbound from a listed address is an attempt, this server sending to one is not
    foreach ($g in @($fwHits | Group-Object Remote, Direction | Sort-Object { @{ High = 0; Medium = 1 }[$_.Group[0].Severity] }) | Select-Object -First 50) {
        $h = @($g.Group | Sort-Object Time)
        $dir = switch ($h[0].Direction) { 'SEND' { "this server connected to $($h[0].Remote)" } 'RECEIVE' { "$($h[0].Remote) connected to this server" } default { "traffic with $($h[0].Remote) (the log has no direction column)" } }
        Add-Finding 'Firewall log: attacker IP' $h[0].Severity "$($h.Count) line(s): $dir, $($h[0].Time) to $($h[-1].Time), action $(@($h | ForEach-Object { $_.Action } | Select-Object -Unique) -join '/'). Example: $($h[0].Line)" -EvidenceType $(if ($h[0].Direction -eq 'RECEIVE') { 'ExploitationAttempt' } else { 'PostExploitationActivity' }) -Confidence $h[0].Confidence -RuleId 'NEM-NET-001'
    }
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
foreach ($x in $defExclusions) {
    $hit = @($aspTmp | Where-Object { Test-ExclusionCovers $x $_ })
    if ($hit.Count) { Add-Finding 'Defender exclusion on the compile folder' 'Medium' "$x covers $($hit -join '; '). Microsoft: remove it, so Defender scans the code ASP.NET compiles there." -EvidenceType Exposure }
}
$cacheFiles = 0   # compiled page records and assemblies of any age, for the coverage table
$walked = 0
:aspwalk foreach ($tmp in $aspTmp) {
    if (Test-OverBudget '9. Data exfiltration and stolen keys') { break }
    foreach ($f in Get-ChildItem -LiteralPath $tmp -Recurse -File -Force -ErrorAction SilentlyContinue) {
        if ((++$walked % 500) -eq 0 -and (Test-OverBudget '9. Data exfiltration and stolen keys')) { break aspwalk }
        if ($f.Extension -eq '.compiled' -or $f.Name -like 'App_Web_*.dll') { $cacheFiles++ }
        # Unit 42: a persistence DLL in this cache, listed in preStartInitList.web, loads at every app pool start. ASP.NET also
        # writes the file for ordinary sites, so a change is only a pointer: Info.
        if ($f.Name -eq 'preStartInitList.web' -and $f.LastWriteTime -ge $Since) { Add-Finding 'Start-up assembly list changed (preStartInitList.web)' 'Info' "$($f.FullName) ($($f.LastWriteTime)). Unit 42 saw an attacker DLL in Temporary ASP.NET Files listed in this file, so that it loads at every app pool start; ASP.NET also writes it for ordinary sites. Check that every assembly it names belongs to the application." -EvidenceType Context }
        if ($f.Extension -notin '.dll', '.vb', '.cs', '.compiled' -or $f.LastWriteTime -lt $Since -or $f.Length -gt 5MB) { continue }
        if ($f.Name -like 'App_Web_*.dll' -and $appWeb.Count -lt 20000) { $appWeb.Add($f) }
        try {
            $bytes = [IO.File]::ReadAllBytes($f.FullName)
            if ($f.Extension -eq '.compiled') {
                $hit = @(Get-CompiledBreakout ([Text.Encoding]::UTF8.GetString($bytes)))
                if ($hit.Count) {
                    $rt = Get-CacheBreakoutRating $f.LastWriteTime $script:PatchInfo
                    Add-Finding 'Exploit breakout in a compiled page record' $rt.Severity "$($f.FullName) ($($f.LastWriteTime)): $($hit -join ', ').$($rt.Note)" -EvidenceType $rt.EvidenceType -Confidence $rt.Confidence -RuleId 'NEM-CACHE-001'
                }
                continue
            }
            if ($f.Extension -eq '.dll') {
                $asm = Get-AssemblyBreakout $bytes
                if ($asm) {
                    $rt = Get-CacheBreakoutRating $f.LastWriteTime $script:PatchInfo
                    Add-Finding 'Exploit code in a compiled page assembly' $rt.Severity "$($f.FullName) ($($f.LastWriteTime)): $($asm.Kind), read from the $($asm.Form): $($asm.Code). ReversingLabs: each such assembly holds the code of one exploit request that ASP.NET compiled; a scanner's check looks the same.$($rt.Note)" -EvidenceType $rt.EvidenceType -Confidence $rt.Confidence -RuleId 'NEM-CACHE-001'
                }
                if (Test-NemModAssembly $f.FullName) { Add-Finding 'NemMod backdoor assembly (single vendor)' 'Medium' "$($f.FullName) ($($f.LastWriteTime)): the assembly is named NemMod, the ASP.NET backdoor Arctic Wolf found as ns2.dll; this is the copy ASP.NET made to load it. Find the original in the site's bin folder." -EvidenceType Persistence -Confidence Moderate -RuleId 'NEM-IIS-001' }
            }
            if ($f.Extension -eq '.vb' -and (Test-BreakoutSource $bytes)) { Add-Finding 'Exploit breakout in generated VB source' 'High' "$($f.FullName) ($($f.LastWriteTime)): carrier path, U+2028 line break, curly quote and repair statements" -EvidenceType PotentialExecutionArtifact -Confidence High -RuleId 'NEM-CACHE-001' }
            if (Test-PocBytes $bytes) { Add-Finding 'Exploit PoC code in Temporary ASP.NET Files' 'High' "$($f.FullName) ($($f.LastWriteTime))" }
            else {
                $cm = Test-CommunityMarkerBytes $bytes
                if ($cm) { Add-Finding 'PoC marker from a community pack in Temporary ASP.NET Files' 'Medium' "$($f.FullName) ($($f.LastWriteTime)): $cm. Only public detection packs report this marker: check the file." -EvidenceType PotentialExecutionArtifact -Confidence Low }
            }
            if (Test-IdentityShell $bytes) { Add-Finding 'Web shell reply fields (compiled)' 'High' "$($f.FullName) ($($f.LastWriteTime)). Contains x64proc= and x64os=, the reply of a web shell Hudson Rock found on Exchange and Citrix hosts." -EvidenceType PotentialExecutionArtifact -Confidence Moderate -RuleId 'NEM-SHELL-001' }
        } catch {}
    }
}

foreach ($p in Get-CarrierLockout "$env:windir\WinSxS") { Add-Finding 'Carrier page renamed in WinSxS (defauIt.aspx)' 'Medium' "$p. Unit 42 saw a crew take ownership of the WinSxS carrier folders and rename default.aspx to defauIt.aspx (a capital I) so that other attackers' requests fail. Windows does not do this, but only one source reports it." -EvidenceType PostExploitationActivity -Confidence Moderate }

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

# --- Attempts and their outcome. A request, an error event or a rejected ViewState shows an attempt, not its result. When
# the first attempt met a server that ran the unpatched code, or when that is not known, the outcome is unknown: Medium,
# never "nothing happened". Only when the fix was active before the first attempt are the attempts known to have failed:
# then the attempt rows are rated Info (Set-ProbeRowsInfo), so probes alone do not flag a patched server.
$outcomeUnknown = $false; $probesInfo = 0
$attemptTimes = @(@($script:FirstAttemptUtc) + @($vsFirst) + @($appFirst) + @(if ($dotdot) { $dotdot[0].TimeCreated }) + @($carrierReads | ForEach-Object { $_.Time }) +
    @($fwHits | Where-Object { $_ -and $_.Direction -eq 'RECEIVE' } | ForEach-Object { $_.Time }) |
    Where-Object { $_ } | ForEach-Object { ([datetime]$_).ToUniversalTime() } | Sort-Object)
$exposedNow = [bool]@($Findings | Where-Object { (Test-ExposureRow $_) -and $_.Severity -ne 'Info' }).Count
# only when the report shows an attempt row: rows left out with -ExcludeRule get no outcome row either
$state = if (@($Findings | Where-Object { $_.Severity -ne 'Info' -and (Test-ProbeRow $_) }).Count) { Get-AttemptOutcomeState $attemptTimes $script:UntimedAttempts $script:PatchInfo $exposedNow }
if ($state) {
    $at = if ($attemptTimes.Count) { $attemptTimes[0].ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
    if ($state -eq 'Patched') {
        $probesInfo = Set-ProbeRowsInfo $Findings
        Add-Finding 'Attempt outcome' 'Info' "The first exploitation attempt ($at) came after the fix was installed and the server restarted: the attempts met patched code.$(if ($probesInfo) { " $probesInfo attempt finding(s) above are rated Info for that reason: they show tries against the fixed code, not a compromise." })" -EvidenceType Context
    } else {
        $outcomeUnknown = $true
        $why = if ($OnlyIisLogs) { 'The host was not checked (-OnlyIisLogs): run the hunt on the server itself to see its patch state and host evidence.' }
               elseif ($state -eq 'Unpatched') { 'The server ran the unpatched code then.' }
               elseif ($state -eq 'Exposed') { 'The .NET fix was active then, but a finding in this report says the server may still be exposed (see the Patch findings), and an attempt may have used that.' }
               elseif ($script:UntimedAttempts) { "$($script:UntimedAttempts) attempt(s) are in log lines without a readable time." }
               elseif (-not $script:PatchInfo -or -not $script:PatchInfo.Known) { 'The patch state of this server was not read, so whether the fix was active then is not known.' }
               elseif ($script:PatchInfo.ActiveFrom) { "The fix counts as active from $(([datetime]$script:PatchInfo.ActiveFrom).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)) UTC (the later of its install and the last restart; earlier restarts are not read); the first attempt came before that and may have met the old code." }
               else { 'No restart after the fix install is known (its install time is not recorded, or the restart is still pending), so whether the fix was active then is not known.' }
        Add-Finding 'Attempt outcome unknown' 'Medium' "Exploitation attempts reached this server$(if ($at) { " from $at" }). $why Requests and error events do not show whether an attempt worked: review the host findings in this report before calling the server clean." -EvidenceType ExploitationAttempt -Confidence Moderate
    }
}

Add-Finding 'Keys/exfil note' 'Info' 'Code running inside w3wp.exe can read web.config and keys without starting a process, so no 9b hits does not prove keys are safe. On any server with a High finding: patch and restart first, then rotate all machine keys (explicit, and auto-generated: AutoGenKeys of 4.0.30319.0 and 2.0.50727.0, also under WOW6432Node, and the HKU profile keys of the pool identities), connection strings and service passwords, and invalidate sessions. A pool recreated with the same name gets the same SID and keeps its old auto-generated key (Dalili), and servers cloned from one image made after the keys were generated share them.'

foreach ($x in Get-ExclusionReport) { Add-Finding 'Excluded rule' 'Info' "$($x.Text). Left out of this report with -ExcludeRule." -EvidenceType Context }

# ================================================================= Telemetry coverage (section 12)
Write-Section 'Telemetry coverage'
# IIS W3C and HTTPERR come from the single log pass above; a source with 0 in-window events is not the same as one not read.
$w3cFiles  = @($logFiles | Where-Object { $_.Name -notlike 'httperr*' })
$herrFiles = @($logFiles | Where-Object { $_.Name -like 'httperr*' })
# As in 1.x, reading no log file at all is a gap. HTTPERR being absent on its own is normal.
$w3cStats = @($w3cFiles | ForEach-Object { $script:LogFileStats[$_.FullName] } | Where-Object { $_ })
$w3cSpan = @($w3cStats | ForEach-Object { $_.First; $_.Last } | Where-Object { $_ } | Sort-Object)
$w3cRecs = [int]($w3cStats | Measure-Object Records -Sum).Sum
Set-Coverage 'IIS W3C logs' $(if ($w3cFiles.Count) { 'Successfully inspected' } elseif ($logFiles.Count) { 'No relevant events' } else { 'Not available' }) "$($w3cFiles.Count) file(s) in window, $w3cRecs record(s)$(if ($w3cSpan.Count) { " from $($w3cSpan[0]) to $($w3cSpan[-1]) UTC" })"
# A log folder that starts well after -Since with no older file: the requests from before were not logged or were deleted.
$logFolders = @($logFiles | Group-Object { Split-Path ($_.FullName -split '\|')[0] -Parent } | ForEach-Object {
        $old = @($_.Group | ForEach-Object { $script:LogFileStats[$_.FullName] } | Where-Object { $_ -and $_.Oldest } | ForEach-Object { $_.Oldest } | Sort-Object)
        [pscustomobject]@{ Folder = $_.Name; Oldest = $(if ($old.Count) { $old[0] }); HasOlderFile = [bool]$olderLogFolders[$_.Name] }
    })
$lateLogs = @(Get-IisRetentionGaps $logFolders $Since.ToUniversalTime())
if ($lateLogs.Count) { Set-Coverage 'IIS log retention' 'Incomplete' "$(($lateLogs | Select-Object -First 5) -join '; '): requests from before that cannot be checked" }
if ($script:LogFieldIssues.Count) { Set-Coverage 'IIS log fields' 'Not configured' (($script:LogFieldIssues | Select-Object -First 5) -join '; ') }
if ($herrOff -and -not $herrFiles.Count) { Set-Coverage 'HTTPERR logs' 'Not configured' 'HTTP.sys error logging is switched off (EnableErrorLogging = 0)' }
else { Set-Coverage 'HTTPERR logs' $(if ($herrFiles.Count) { 'Successfully inspected' } else { 'Not available' }) "$($herrFiles.Count) file(s) in window" -Optional }
# NEM-HTTP-008 needs X-Cmd, X-P, X-Marker or X-NT as a custom log field. Rarely logged; not logged means not checked, not clean.
if ($w3cFiles.Count) { Set-Coverage 'IIS exploit headers (X-Cmd, X-P, X-Marker, X-NT, X-C, X-F, X-S, X-Implant-Token, X-NemesIIS)' (Get-ImplantHeaderCoverage $true) 'custom log fields; when they are not logged, these headers cannot be seen' -Optional }
$gapNotes = @($logNotes | Where-Object { Test-LogNoteIsGap $_ })
if ($gapNotes.Count) { Set-Coverage 'Log traversal' 'Read failed' ($gapNotes -join '; ') }
if ($script:LogReadIssues.Count) { Set-Coverage 'IIS log reading' 'Read failed' "$($script:LogReadIssues.Count) file(s) not read in full: $(($script:LogReadIssues | Select-Object -First 5) -join '; ')" }
if ($OnlyIisLogs) {
    foreach ($src in 'Security 4688 process events', 'Sysmon process telemetry', 'PowerShell 4104 logs', 'IIS configuration log (29, 50)', 'File auditing (4663)', 'Defender detection history', 'Temporary ASP.NET Files', 'IIS configuration', 'Registry (patch state, keys)') {
        Set-Coverage $src 'Not available' 'skipped in -OnlyIisLogs mode'
    }
} else {
    # As in 1.x, no process-creation event in the window is a gap: process auditing is then (almost certainly) off.
    # 0 events, or events without command lines, both leave the command-line checks blind (Get-ProcessAuditState).
    # The three logs most checks read: one that starts after -Since (overwritten or cleared) is Incomplete.
    foreach ($ln in 'Security', 'System', 'Application') { $s = Get-LogState $ln; Set-Coverage "$ln log" $s.State $s.Detail }
    $s = Get-LogState 'Security' 4688
    if ($s.State -in 'No relevant events', 'Successfully inspected', 'Incomplete') {
        $a = Get-ProcessAuditState $n4688 $n4688Cl
        if ($s.State -ne 'Incomplete' -or $a.State -ne 'Successfully inspected') { $s = $a }   # auditing off says more than a short log
    }
    Set-Coverage 'Security 4688 process events' $s.State $s.Detail
    $s = Get-LogState 'Microsoft-Windows-Sysmon/Operational' @(1, 3);  Set-Coverage 'Sysmon process telemetry' $s.State $s.Detail -Optional
    $s = Get-LogState 'Microsoft-Windows-PowerShell/Operational' 4104; Set-Coverage 'PowerShell 4104 logs' $s.State $s.Detail -Optional
    $s = Get-LogState 'Microsoft-IIS-Configuration/Operational' @(29, 50)
    Set-Coverage 'IIS configuration log (29, 50)' $s.State $(if ($s.State -eq 'Not configured') { 'off by default; wevtutil sl Microsoft-IIS-Configuration/Operational /e:true turns it on' } else { $s.Detail }) -Optional
    if ($logOffNotes.Count) { Set-Coverage 'IIS request logging' 'Not configured' "switched off: $(($logOffNotes | Select-Object -First 5) -join '; ')" }
    # No 4663 at all: file and registry auditing is almost certainly not set up, which is common, so the 4663 rules were blind.
    $s = Get-LogState 'Security' 4663
    if ($s.State -eq 'No relevant events') { $s = [pscustomobject]@{ State = 'Not configured'; Detail = 'no 4663 events: file and registry auditing (SACLs) is probably not set up, so the 4663 rules could not run' } }
    Set-Coverage 'File auditing (4663)' $s.State $s.Detail -Optional
    if ($defSource -eq 'cmdlets') { Set-Coverage 'Defender detection history' 'Successfully inspected' }
    elseif ($defSource) { Set-Coverage 'Defender detection history' 'Successfully inspected' 'Defender event log (1116, 1117): the Defender cmdlets could not be used' }
    else { Set-Coverage 'Defender detection history' 'Not available' 'Defender cmdlets and event log unavailable (other AV, or not elevated)' -Optional }
    $aspDetail = if ($cacheFiles) { "$($aspTmp.Count) dir(s), $cacheFiles compiled page record(s) and assemblies" } elseif ($aspTmp.Count) { "$($aspTmp.Count) dir(s), cache empty: a cleared cache proves nothing" } else { 'no compile cache folder' }
    Set-Coverage 'Temporary ASP.NET Files' $(if ($cacheFiles) { 'Successfully inspected' } else { 'Not available' }) $aspDetail -Optional
    Set-Coverage 'IIS configuration' $(if ($cfg) { 'Successfully inspected' } elseif ($cfgError) { 'Read failed' } else { 'Not available' }) $(if ($cfgError) { "$ahc : $cfgError" } else { $ahc }) -Optional
    Set-Coverage 'Registry (patch state, keys)' $(if (Test-Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP') { 'Successfully inspected' } else { 'Not available' }) ''
}
if ($script:ExcludedRules.Count) { Set-Coverage 'Excluded rules' 'Not configured' "left out with -ExcludeRule: $(@($script:ExcludedRules.Keys | Sort-Object) -join ', ')" -Optional }
foreach ($b in Get-BudgetCoverageRows $script:BudgetSteps @($script:Coverage.Keys)) { Set-Coverage $b.Source 'Read failed' $b.Detail }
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
$runInfo = New-RunInfo -Version $ScriptVersion -RunId ([guid]::NewGuid().ToString()) -Start $ScriptStart -End (Get-Date) -Since $Since -CatalogueAsOf $CatalogueAsOf
Get-ReportRows $Findings $true $runInfo | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8
if ($Json) {
    $jsonPath = [IO.Path]::ChangeExtension($csv, '.json')
    Get-ReportRows $Findings $false $runInfo | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "JSON report: $jsonPath" -ForegroundColor Cyan
}
$cnt = Get-FindingCounts $Findings
$high = $cnt.High; $med = $cnt.Medium
Write-Host ("Indicators - High: {0}   Medium: {1}   Exposure (patch/config): {2}   Report: {3}" -f $high, $med, $cnt.Exposure, $csv) -ForegroundColor Cyan
# Gaps are derived from the coverage table above: a source that should have been readable and was not limits confidence.
$gaps = @()
if (-not $isAdmin) { $gaps += 'not elevated' }
if ($script:Wow64Gap) { $gaps += '32-bit PowerShell (System32 and the registry are redirected)' }
foreach ($c in $script:Coverage.Values) { if ($c.Gap) { $gaps += ("{0} ({1})" -f $c.Source, $c.State) } }
if ($gaps) { Write-Host ('Coverage gaps: ' + ($gaps -join '; ') + '. Findings may be missing; an exit code of 3 reflects limited coverage, not a verdict.') -ForegroundColor Yellow }
if ($script:BudgetSteps.Count) { Write-Host "PARTIAL RUN: the -MaxMinutes budget ran out. Skipped or stopped part-way: $($script:BudgetSteps -join '; ')." -ForegroundColor Yellow }
$suppressedHigh = @(Get-ExclusionReport | Where-Object { $_.High })
if ($suppressedHigh.Count) { Write-Host "-ExcludeRule suppressed High findings: $(($suppressedHigh | ForEach-Object Text) -join '; ')." -ForegroundColor Yellow }
if ($high) {
    Write-Host @'
HIGH findings need urgent investigation as a LIKELY compromise (a High finding is high-urgency, not proof):
  1. Isolate it. Preserve IIS + HTTPERR logs, C:\Windows\Temp, Temporary ASP.NET Files and suspicious files BEFORE changing anything.
  2. Install the Dec-2026 .NET Framework update + Windows cumulative update, restart.
  3. Then rotate ASP.NET machine keys (web.config, root web.config, machine.config; clear the pool identities' entries, or the
     whole key, under HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys and 2.0.50727.0\AutoGenKeys, also under WOW6432Node,
     and the AutoGenKey values in HKU\<SID>\Software\Microsoft\ASP.NET, then recycle the app pools so new keys are generated; a pool
     recreated with the same name keeps its SID and old key), connection strings and service-account passwords; invalidate sessions.
     Patching does NOT invalidate stolen keys. Rotate on every node of a web farm.
  4. Remove web shells and persistence only after evidence is preserved and steps 2-3 are done (one operator put back
     removed shells within minutes); rebuild if activity went beyond discovery commands.
'@ -ForegroundColor Red
} elseif ($med) {
    $attemptsOnly = Test-AttemptsOnly $Findings
    if ($attemptsOnly -and $OnlyIisLogs) { Write-Host 'Only exploitation attempts were found in the logs. The server itself was not checked (-OnlyIisLogs), so whether one worked is unknown: run the hunt on the server before calling it clean.' -ForegroundColor Yellow }
    elseif ($attemptsOnly -and $outcomeUnknown) { Write-Host 'Only exploitation attempts were found, nothing on the host that shows one worked. Their outcome is unknown (see "Attempt outcome unknown"): review the Medium findings before calling the server clean.' -ForegroundColor Yellow }
    elseif ($attemptsOnly) { Write-Host 'Only exploitation attempts were found, nothing on the host that shows one worked. Review the Medium findings.' -ForegroundColor Yellow }
    else { Write-Host 'No High finding, but review the Medium findings.' -ForegroundColor Yellow }
} elseif ($gaps) {
    Write-Host "$(if ($probesInfo) { 'Only exploitation attempts against the patched code were found (rated Info, see "Attempt outcome"), in what could be read' } else { 'No published IoC matched in what could be read' }) (see the coverage gaps). Not proof of a clean server." -ForegroundColor Yellow
} else {
    Write-Host "$(if ($probesInfo) { 'Only exploitation attempts against the patched code were found (rated Info, see "Attempt outcome").' } else { 'No IoC matches.' }) Not proof of a clean server if auditing (4688/Sysmon/4104) was off." -ForegroundColor Green
}
if ($cnt.Exposure) {
    Write-Host @'
EXPOSURE: this server is not fully patched, or a setting can disable the fix. That alone does not mean it was attacked.
  1. Install the Dec-2026 .NET Framework update + Windows cumulative update, then restart.
  2. If it was reachable from untrusted networks since the patch release (2026-12-08), rotate ASP.NET machine keys and secrets afterwards:
     patching does NOT invalidate stolen keys.
'@ -ForegroundColor Yellow
}
if ($OnlyIisLogs) { Write-Host 'Logs only (-OnlyIisLogs): the host itself was not checked.' -ForegroundColor Yellow }
if ($versionCheck.State -eq 'UpdateAvailable') { Write-Host "A newer version of this script is available: $($versionCheck.Latest). $script:ReleasesUrl" -ForegroundColor Yellow }
elseif ($catalogueStale) { Write-Host "The built-in indicator lists are $catalogueAge days old ($CatalogueAsOf): check for a newer version. $script:ReleasesUrl" -ForegroundColor Yellow }
# partial: the budget ran out, or the output cap dropped findings
$summary = Get-RunSummary -Counts $cnt -Gaps $gaps -Partial ($script:BudgetSteps.Count -gt 0 -or $script:FindingsTruncated) -Excluded @($script:ExcludedRules.Keys | Sort-Object) -Run $runInfo -Report $csv -LatestVersion $versionCheck.Latest `
    -Attempts $script:LogAttempts -AttemptsOnly (Test-AttemptsOnly $Findings) -OutcomeUnknown $outcomeUnknown -Mode $(if ($OnlyIisLogs) { 'logsOnly' } else { 'host' })
if ($JsonLines) {
    $jsonlPath = [IO.Path]::ChangeExtension($csv, '.jsonl')
    Write-JsonLinesReport -Path $jsonlPath -Rows (Get-ReportRows $Findings $false $runInfo) -Summary $summary -GapNames $gaps
    Write-Host "JSON Lines report: $jsonlPath" -ForegroundColor Cyan
}
# Always the last line on standard output, so a tool or a script that reads the output can find it.
Write-Output (ConvertTo-SummaryLine $summary)
if ($ExitCode -or $RemediationsExitCode) { exit (Get-ProcessExitCode $summary.exitCode $RemediationsExitCode) }
