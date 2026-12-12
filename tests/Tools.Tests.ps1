#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }
# Tests for tools/Sync-Iocs.ps1 and tools/Test-IocFreshness.ps1. They use small synthetic copies in TestDrive
# and never write to the real catalogue or the real script (-Write is only run against copies).

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    $script:Sync = Join-Path $script:Root 'tools\Sync-Iocs.ps1'
    $script:Fresh = Join-Path $script:Root 'tools\Test-IocFreshness.ps1'
    $script:HashA = 'a' * 64
    $script:HashB = 'b' * 64
    $script:Fields = 'id', 'value', 'type', 'cve', 'category', 'source_url', 'source_name', 'first_seen', 'last_verified',
        'confidence', 'attribution', 'review_status', 'description', 'rule_id'

    function New-Rec([string]$Id, [string]$Type, [string]$Value, [hashtable]$Over = @{}) {
        $cat = @{ ipv4 = 'payload_c2_ip'; domain = 'c2_domain'; sha256 = 'malware_hash' }[$Type]
        $rule = @{ ipv4 = 'NEM-NET-001'; domain = 'NEM-NET-001'; sha256 = 'NEM-HASH-001' }[$Type]
        $r = [ordered]@{
            id = $Id; value = $Value; type = $Type; cve = 'CVE-2026-142748'; category = $(if ($cat) { $cat } else { 'behavioral_signature' })
            source_url = 'https://vendor.example/blog'; source_name = 'Vendor'; first_seen = '2026-12-01'; last_verified = '2026-12-02'
            confidence = 'High'; attribution = 'unattributed'; review_status = 'Current'; description = "desc $Id"; rule_id = $(if ($rule) { $rule } else { 'NEM-PERSIST-001' })
        }
        foreach ($k in $Over.Keys) { $r[$k] = $Over[$k] }
        $r
    }

    # 2-space indent, one field per line: the layout of data/indicators.json
    function Write-Catalogue([string]$Path, $Records) {
        $recs = @($Records | ForEach-Object {
                $r = $_
                $lines = @($r.Keys | ForEach-Object { '    "' + $_ + '": "' + ([string]$r[$_]).Replace('\', '\\').Replace('"', '\"').Replace("`n", '\n') + '"' })
                "  {`n" + ($lines -join ",`n") + "`n  }"
            })
        [IO.File]::WriteAllText($Path, ("[`n" + ($recs -join ",`n") + "`n]`n"), (New-Object Text.UTF8Encoding($false)))
    }

    function BaseRecords {
        @(
            (New-Rec 'IOC-0001' 'ipv4' '192.0.2.1'),
            (New-Rec 'IOC-0002' 'ipv4' '192.0.2.2'),
            (New-Rec 'IOC-0003' 'domain' 'c2.example.com'),
            (New-Rec 'IOC-0004' 'sha256' $script:HashA -Over @{ description = "it's a loader" }),
            (New-Rec 'IOC-0005' 'sha256' $script:HashB),
            (New-Rec 'IOC-0006' 'registry_value' 'WinHealthMonitor')
        )
    }

    function New-ScriptText([string[]]$Ips, [string[]]$Domains, [string[]]$Hashes, [string]$Nl = "`n") {
        $ipLines = ($Ips | ForEach-Object { "    '$_'" }) -join ",$Nl"
        $domLines = ($Domains | ForEach-Object { "    '$_'" }) -join ",$Nl"
        $hashLines = ($Hashes | ForEach-Object { "    '$_' = 'some description'" }) -join $Nl
        (@(
            '# header',
            '$before = 1',
            '# BEGIN GENERATED IOC IPs (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)',
            '$IocIPs = @(', $ipLines, ')',
            '# END GENERATED IOC IPs',
            '# BEGIN GENERATED IOC Domains (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)',
            '$IocDomains = @(', $domLines, ')',
            '# END GENERATED IOC Domains',
            '# BEGIN GENERATED IOC Hashes (tools/Sync-Iocs.ps1 -Write; edit data/indicators.json, not this block)',
            '$IocHashes = @{', $hashLines, '}',
            '# END GENERATED IOC Hashes',
            '$after = ''winhealthmonitor is checked here''',
            ''
        ) -join $Nl)
    }

    function BaseScript([string]$Nl = "`n") { New-ScriptText @('192.0.2.1', '192.0.2.2') @('c2.example.com') @($script:HashA, $script:HashB) $Nl }

    # Writes a catalogue and a script into a fresh TestDrive folder and returns their paths
    function New-World($Records = (BaseRecords), [string]$ScriptText = (BaseScript)) {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        [void](New-Item -ItemType Directory -Path $dir)
        $w = [pscustomobject]@{ Cat = Join-Path $dir 'indicators.json'; Scr = Join-Path $dir 'hunt.ps1' }
        Write-Catalogue $w.Cat $Records
        [IO.File]::WriteAllText($w.Scr, $ScriptText, (New-Object Text.UTF8Encoding($false)))
        $w
    }

    function Invoke-Sync($World, [switch]$Write) {
        $global:LASTEXITCODE = $null
        if ($Write) { $out = & $script:Sync -Catalogue $World.Cat -Script $World.Scr -Write } else { $out = & $script:Sync -Catalogue $World.Cat -Script $World.Scr }
        [pscustomobject]@{ Exit = $LASTEXITCODE; Text = (@($out) -join "`n") }
    }

    function Get-ScriptValues([string]$Path, [string]$Var) {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $a = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq $Var }, $true)[0]
        @($a.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value })
    }
}

Describe 'Sync-Iocs: validation' {
    It 'accepts the synthetic base catalogue' {
        $r = Invoke-Sync (New-World)
        $r.Exit | Should -Be 0
        $r.Text | Should -Match 'in sync'
    }

    It 'accepts an optional expires date and a user_agent record' {
        $recs = BaseRecords | ForEach-Object { if ($_.id -eq 'IOC-0001') { $_['expires'] = '2027-01-10' }; $_ }
        $recs = @($recs) + (New-Rec 'IOC-0060' 'user_agent' 'winhealthmonitor')
        $r = Invoke-Sync (New-World -Records $recs)
        $r.Exit | Should -Be 0 -Because $r.Text
    }

    It 'rejects <Name>' -ForEach @(
        @{ Name = 'a missing field'; Message = "missing field\(s\): rule_id"; Mutate = { param($r) $r.Remove('rule_id') } }
        @{ Name = 'an extra field'; Message = 'unexpected field\(s\): note'; Mutate = { param($r) $r['note'] = 'x' } }
        @{ Name = 'an unknown type'; Message = "unknown type 'url'"; Mutate = { param($r) $r.type = 'url' } }
        @{ Name = 'an unknown category'; Message = "unknown category 'other'"; Mutate = { param($r) $r.category = 'other' } }
        @{ Name = 'an unknown confidence'; Message = "unknown confidence 'Certain'"; Mutate = { param($r) $r.confidence = 'Certain' } }
        @{ Name = 'an unknown review_status'; Message = "unknown review_status 'Stale'"; Mutate = { param($r) $r.review_status = 'Stale' } }
        @{ Name = 'a first_seen that is not YYYY-MM-DD'; Message = 'first_seen .* not a valid'; Mutate = { param($r) $r.first_seen = '12/01/2026' } }
        @{ Name = 'a calendar-invalid last_verified'; Message = 'last_verified .* not a valid'; Mutate = { param($r) $r.last_verified = '2026-02-30' } }
        @{ Name = 'a bad date (month 13)'; Message = 'first_seen .* not a valid'; Mutate = { param($r) $r.first_seen = '2026-13-01' } }
        @{ Name = 'last_verified before first_seen'; Message = 'before first_seen'; Mutate = { param($r) $r.last_verified = '2026-11-30' } }
        @{ Name = 'an http:// source_url'; Message = 'not an absolute https URL'; Mutate = { param($r) $r.source_url = 'http://vendor.example/blog' } }
        @{ Name = 'a relative source_url'; Message = 'not an absolute https URL'; Mutate = { param($r) $r.source_url = 'blog/post' } }
        @{ Name = 'a duplicate id'; Message = "duplicate id 'IOC-0001'"; Mutate = { param($r) $r.id = 'IOC-0001' } }
        @{ Name = 'a duplicate value after case folding'; Message = 'duplicate domain'; Mutate = { param($r) $r.type = 'domain'; $r.value = 'C2.Example.com'; $r.category = 'c2_domain' } }
        @{ Name = 'an IPv4 with an octet above 255'; Message = 'not a valid dotted-quad'; Mutate = { param($r) $r.value = '256.1.1.1' } }
        @{ Name = 'an IPv4 with three octets'; Message = 'not a valid dotted-quad'; Mutate = { param($r) $r.value = '1.2.3' } }
        @{ Name = 'a SHA-256 that is too short'; Message = 'not a SHA-256'; Mutate = { param($r) $r.type = 'sha256'; $r.value = 'a' * 63 } }
        @{ Name = 'a SHA-256 that is too long'; Message = 'not a SHA-256'; Mutate = { param($r) $r.type = 'sha256'; $r.value = 'a' * 65 } }
        @{ Name = 'a non-hex SHA-256'; Message = 'not a SHA-256'; Mutate = { param($r) $r.type = 'sha256'; $r.value = ('a' * 63) + 'g' } }
        @{ Name = 'an upper-case SHA-256'; Message = 'must be stored in lowercase'; Mutate = { param($r) $r.type = 'sha256'; $r.value = 'C' * 64 } }
        @{ Name = 'an invalid hostname'; Message = 'not a valid hostname'; Mutate = { param($r) $r.type = 'domain'; $r.value = 'bad_name.example.com' } }
        @{ Name = 'a single-label hostname'; Message = 'not a valid hostname'; Mutate = { param($r) $r.type = 'domain'; $r.value = 'localhost' } }
        @{ Name = 'a defanged IPv4'; Message = 'is defanged'; Mutate = { param($r) $r.value = '203[.]0[.]113[.]9' } }
        @{ Name = 'a defanged domain'; Message = 'is defanged'; Mutate = { param($r) $r.type = 'domain'; $r.value = 'evil[.]example.com' } }
        @{ Name = 'a hxxp value of another type'; Message = 'is defanged'; Mutate = { param($r) $r.type = 'url_path'; $r.value = 'hxxp://x/y' } }
        @{ Name = 'an IPv4 with a trailing newline'; Message = 'leading or trailing white space'; Mutate = { param($r) $r.value = "203.0.113.9`n" } }
        @{ Name = 'a domain with a trailing newline'; Message = 'leading or trailing white space'; Mutate = { param($r) $r.type = 'domain'; $r.value = "evil.example.com`n"; $r.category = 'c2_domain' } }
        @{ Name = 'a SHA-256 with a trailing newline'; Message = 'leading or trailing white space'; Mutate = { param($r) $r.type = 'sha256'; $r.value = ('c' * 64) + "`n" } }
        @{ Name = 'an id with a trailing space'; Message = 'leading or trailing white space'; Mutate = { param($r) $r.id = 'IOC-0099 ' } }
        @{ Name = 'an expires that is not a date'; Message = 'expires .* not a valid'; Mutate = { param($r) $r['expires'] = 'soon' } }
        @{ Name = 'an expires before first_seen'; Message = 'expires .* before first_seen'; Mutate = { param($r) $r['expires'] = '2026-11-01' } }
    ) {
        $bad = New-Rec 'IOC-0099' 'ipv4' '203.0.113.9'
        & $Mutate $bad
        $world = New-World -Records ((BaseRecords) + $bad)
        $r = Invoke-Sync $world
        $r.Exit | Should -Be 1
        $r.Text | Should -Match $Message
    }

    It 'reports one line per problem, with the record id' {
        $a = New-Rec 'IOC-0098' 'ipv4' '203.0.113.8' -Over @{ type = 'nope' }
        $b = New-Rec 'IOC-0099' 'ipv4' '203.0.113.9' -Over @{ confidence = 'Certain' }
        $r = Invoke-Sync (New-World -Records ((BaseRecords) + $a + $b))
        $r.Exit | Should -Be 1
        $r.Text | Should -Match 'IOC-0098.*unknown type'
        $r.Text | Should -Match 'IOC-0099.*unknown confidence'
    }

    It 'exits 1 for a catalogue that is not valid JSON' {
        $world = New-World
        [IO.File]::WriteAllText($world.Cat, '[ { oops')
        (Invoke-Sync $world).Exit | Should -Be 1
    }
}

Describe 'Sync-Iocs: check mode' {
    It 'reports a <Type> that is only in the catalogue' -ForEach @(
        @{ Type = 'ipv4'; Value = '192.0.2.77' }
        @{ Type = 'domain'; Value = 'extra.example.com' }
        @{ Type = 'sha256'; Value = ('c' * 64) }
    ) {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' $Type $Value))
        $r = Invoke-Sync $world
        $r.Exit | Should -Be 1
        $r.Text | Should -Match ([regex]::Escape("'$Value' is in the catalogue but not in"))
    }

    It 'reports a <Type> that is only in the script' -ForEach @(
        @{ Type = 'ipv4'; Id = 'IOC-0002'; Value = '192.0.2.2' }
        @{ Type = 'domain'; Id = 'IOC-0003'; Value = 'c2.example.com' }
        @{ Type = 'sha256'; Id = 'IOC-0005'; Value = ('b' * 64) }
    ) {
        # a second domain on both sides, so removing c2.example.com does not leave the domain list empty
        $recs = @((BaseRecords) | Where-Object id -ne $Id) + (New-Rec 'IOC-0051' 'domain' 'keep.example.com')
        $scr = New-ScriptText @('192.0.2.1', '192.0.2.2') @('c2.example.com', 'keep.example.com') @($script:HashA, $script:HashB)
        $world = New-World -Records $recs -ScriptText $scr
        $r = Invoke-Sync $world
        $r.Exit | Should -Be 1
        $r.Text | Should -Match ([regex]::Escape("'$Value' is in") + '.*of the script but not in the catalogue')
    }

    It 'leaves a Retired indicator out of the script' {
        $recs = (BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50' -Over @{ review_status = 'Retired' })
        (Invoke-Sync (New-World -Records $recs)).Exit | Should -Be 0
    }

    It 'flags a Retired indicator that is still in the script' {
        $recs = (BaseRecords) | ForEach-Object { if ($_.id -eq 'IOC-0002') { $_.review_status = 'Retired' }; $_ }
        $r = Invoke-Sync (New-World -Records $recs)
        $r.Exit | Should -Be 1
        $r.Text | Should -Match 'or is Retired there'
    }

    It 'keeps a <Status> indicator in the script' -ForEach @(
        @{ Status = 'Historical' }, @{ Status = 'NeedsReview' }, @{ Status = 'Disputed' }
    ) {
        $recs = (BaseRecords) | ForEach-Object { if ($_.id -eq 'IOC-0002') { $_.review_status = $Status }; $_ }
        (Invoke-Sync (New-World -Records $recs)).Exit | Should -Be 0
        # ... and one that is missing from the script is still a difference
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50' -Over @{ review_status = $Status }))
        (Invoke-Sync $world).Exit | Should -Be 1
    }

    It 'requires a non-synchronised value to occur in the script text, ignoring case' {
        (Invoke-Sync (New-World)).Exit | Should -Be 0   # the base script holds 'winhealthmonitor' for 'WinHealthMonitor'
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0051' 'http_header' 'X-Cmd'))
        $r = Invoke-Sync $world
        $r.Exit | Should -Be 1
        $r.Text | Should -Match "http_header 'X-Cmd'.*does not occur in the script"
    }

    It 'does not require a Retired non-synchronised value in the script' {
        $recs = (BaseRecords) + (New-Rec 'IOC-0051' 'http_header' 'X-Cmd' -Over @{ review_status = 'Retired' })
        (Invoke-Sync (New-World -Records $recs)).Exit | Should -Be 0
    }

    It 'fails when the script has no marker-free literal to read' {
        $world = New-World -ScriptText '$x = 1'
        (Invoke-Sync $world).Exit | Should -Be 1
    }
}

Describe 'Sync-Iocs: -Write' {
    It 'adds a missing indicator, drops a Retired one, keeps Historical, and then passes check mode' {
        $recs = (BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50' -Over @{ review_status = 'Historical'; source_name = 'Other Vendor' }) +
        (New-Rec 'IOC-0051' 'domain' 'new.example.com') + (New-Rec 'IOC-0052' 'sha256' ('d' * 64) -Over @{ description = "it's new" }) |
            ForEach-Object { if ($_.id -eq 'IOC-0002') { $_.review_status = 'Retired' }; $_ }
        $world = New-World -Records $recs
        (Invoke-Sync $world).Exit | Should -Be 1

        $w = Invoke-Sync $world -Write
        $w.Exit | Should -Be 0

        $ips = Get-ScriptValues $world.Scr '$IocIPs'
        $ips | Should -Contain '192.0.2.1'
        $ips | Should -Contain '192.0.2.50'
        $ips | Should -Not -Contain '192.0.2.2'
        Get-ScriptValues $world.Scr '$IocDomains' | Should -Contain 'new.example.com'
        $hashes = Get-ScriptValues $world.Scr '$IocHashes'
        $hashes | Should -Contain ('d' * 64)
        $hashes | Should -Contain "it's new"
        (Get-Content $world.Scr -Raw) | Should -Match '(?m)^    # Other Vendor$'
        (Get-Content $world.Scr -Raw) | Should -Match '(?m)^    # Vendor$'

        $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($world.Scr, [ref]$null, [ref]$errs)
        $errs.Count | Should -Be 0
        (Invoke-Sync $world).Exit | Should -Be 0
    }

    It 'is idempotent: a second run changes nothing' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50'))
        (Invoke-Sync $world -Write).Exit | Should -Be 0
        $first = [IO.File]::ReadAllBytes($world.Scr)
        $again = Invoke-Sync $world -Write
        $again.Exit | Should -Be 0
        $again.Text | Should -Match 'already up to date'
        [IO.File]::ReadAllBytes($world.Scr) | Should -Be $first
    }

    It 'leaves everything outside the marker blocks untouched' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50'))
        (Invoke-Sync $world -Write).Exit | Should -Be 0
        $text = Get-Content $world.Scr -Raw
        $text | Should -Match '(?s)^# header\n\$before = 1\n# BEGIN GENERATED IOC IPs'
        $text | Should -Match "(?s)# END GENERATED IOC Hashes\n\`$after = 'winhealthmonitor is checked here'\n$"
    }

    It 'keeps CRLF line endings' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50')) -ScriptText (BaseScript "`r`n")
        (Invoke-Sync $world -Write).Exit | Should -Be 0
        $text = [IO.File]::ReadAllText($world.Scr)
        $text | Should -Match '192\.0\.2\.50'
        $text | Should -Not -Match '(?<!\r)\n'
        (Invoke-Sync $world -Write).Text | Should -Match 'already up to date'
    }

    It 'keeps LF line endings' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '192.0.2.50'))
        (Invoke-Sync $world -Write).Exit | Should -Be 0
        [IO.File]::ReadAllText($world.Scr) | Should -Not -Match "`r"
    }

    It 'writes ASCII only' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'sha256' ('e' * 64)))
        (Invoke-Sync $world -Write).Exit | Should -Be 0
        @([IO.File]::ReadAllBytes($world.Scr) | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }

    # An empty list makes the script's IoC regex an empty group, which matches every command and every log line.
    It 'refuses a catalogue with no active <Type> indicator' -ForEach @(
        @{ Type = 'domain'; Id = 'IOC-0003' }
        @{ Type = 'ipv4'; Id = @('IOC-0001', 'IOC-0002') }
    ) {
        $recs = BaseRecords | ForEach-Object { if ($_.id -in $Id) { $_.review_status = 'Retired' }; $_ }
        $w = New-World -Records $recs
        $before = [IO.File]::ReadAllText($w.Scr)
        $r = Invoke-Sync $w -Write
        $r.Exit | Should -Be 1
        $r.Text | Should -Match "no active $Type indicator"
        [IO.File]::ReadAllText($w.Scr) | Should -Be $before
        (Invoke-Sync $w).Exit | Should -Be 1
    }

    It 'refuses to write when a marker pair is missing' {
        $world = New-World -ScriptText ((BaseScript) -replace '# (BEGIN|END) GENERATED IOC Domains[^\n]*\n', '')
        $before = [IO.File]::ReadAllBytes($world.Scr)
        (Invoke-Sync $world -Write).Exit | Should -Be 1
        [IO.File]::ReadAllBytes($world.Scr) | Should -Be $before
    }

    It 'does not write when the catalogue is invalid' {
        $world = New-World -Records ((BaseRecords) + (New-Rec 'IOC-0050' 'ipv4' '999.0.0.1'))
        $before = [IO.File]::ReadAllBytes($world.Scr)
        (Invoke-Sync $world -Write).Exit | Should -Be 1
        [IO.File]::ReadAllBytes($world.Scr) | Should -Be $before
    }
}

Describe 'Sync-Iocs: real repository files' {
    It 'check mode exits 0 for data/indicators.json against src/Valystrum-NemesIIS-Hunt.ps1' {
        $global:LASTEXITCODE = $null
        $out = & $script:Sync
        $LASTEXITCODE | Should -Be 0 -Because ((@($out) -join "`n"))
    }
}

Describe 'Test-IocFreshness' {
    BeforeAll {
        function New-FreshWorld([string]$LastVerified = '2026-12-10') {
            $over = @{ last_verified = $LastVerified }
            $recs = @(
                (New-Rec 'IOC-0001' 'ipv4' '192.0.2.1' -Over ($over + @{ category = 'exploitation_source' })),
                (New-Rec 'IOC-0002' 'ipv4' '192.0.2.2' -Over ($over + @{ category = 'payload_c2_ip' })),
                (New-Rec 'IOC-0003' 'domain' 'tunnel.example.com' -Over ($over + @{ category = 'tunnel_subdomain' })),
                (New-Rec 'IOC-0004' 'domain' 'c2.example.com' -Over ($over + @{ category = 'c2_domain' })),
                (New-Rec 'IOC-0005' 'sha256' $script:HashA -Over $over),
                (New-Rec 'IOC-0006' 'http_header' 'X-Cmd' -Over $over)
            )
            New-World -Records $recs
        }
        function Get-Due($World, [datetime]$Now, [hashtable]$Interval = $null, [switch]$Update) {
            $p = @{ Catalogue = $World.Cat; Now = $Now }
            if ($Interval) { $p.Interval = $Interval }
            if ($Update) { $p.Update = $true }
            @(& $script:Fresh @p) | Where-Object { $_ } | ForEach-Object { $_.Id } | Sort-Object
        }
        # last_verified is 2026-12-10 00:00 UTC
    }

    It '<Category> is not due at its limit and due just after it' -ForEach @(
        @{ Category = 'exploitation_source'; Id = 'IOC-0001'; Limit = '2026-12-11T00:00:00' }
        @{ Category = 'payload_c2_ip'; Id = 'IOC-0002'; Limit = '2026-12-13T00:00:00' }
        @{ Category = 'tunnel_subdomain'; Id = 'IOC-0003'; Limit = '2026-12-11T00:00:00' }
        @{ Category = 'c2_domain'; Id = 'IOC-0004'; Limit = '2026-12-17T00:00:00' }
    ) {
        $w = New-FreshWorld
        Get-Due $w ([datetime]$Limit) | Should -Not -Contain $Id
        Get-Due $w ([datetime]$Limit).AddMinutes(1) | Should -Contain $Id
    }

    It 'never lists the event-driven categories, however old' {
        $due = Get-Due (New-FreshWorld '2020-01-01') ([datetime]'2030-01-01')
        $due | Should -Not -Contain 'IOC-0005'   # malware_hash
        $due | Should -Not -Contain 'IOC-0006'   # behavioral_signature
        $due | Should -HaveCount 4
    }

    It 'returns objects with id, value, category and age' {
        $r = @(& $script:Fresh -Catalogue (New-FreshWorld).Cat -Now ([datetime]'2026-12-18'))
        $r.Count | Should -Be 4
        $one = $r | Where-Object Id -eq 'IOC-0001'
        $one.Value | Should -Be '192.0.2.1'
        $one.Category | Should -Be 'exploitation_source'
        $one.Age.TotalDays | Should -Be 8
    }

    It 'exits 0 and lists nothing when nothing is due' {
        $global:LASTEXITCODE = $null
        $r = @(& $script:Fresh -Catalogue (New-FreshWorld).Cat -Now ([datetime]'2026-12-10T12:00:00'))
        $r.Count | Should -Be 0
        $LASTEXITCODE | Should -BeIn @($null, 0)
    }

    It 'honours an -Interval override in hours and as a timespan, also for event-driven categories' {
        $w = New-FreshWorld
        $now = [datetime]'2026-12-11T01:00:00'
        Get-Due $w $now | Should -Contain 'IOC-0001'
        Get-Due $w $now @{ exploitation_source = 48 } | Should -Not -Contain 'IOC-0001'
        Get-Due $w $now @{ exploitation_source = [timespan]::FromDays(3) } | Should -Not -Contain 'IOC-0001'
        Get-Due $w $now @{ malware_hash = 12 } | Should -Contain 'IOC-0005'
        Get-Due $w $now @{ c2_domain = 1 } | Should -Contain 'IOC-0004'
    }

    It 'does not touch records that are not Current' {
        $recs = @('Historical', 'Retired', 'Disputed', 'NeedsReview') | ForEach-Object -Begin { $i = 0 } -Process {
            $i++
            New-Rec ('IOC-000' + $i) 'ipv4' "192.0.2.$i" -Over @{ category = 'exploitation_source'; review_status = $_; last_verified = '2026-01-01' }
        }
        Get-Due (New-World -Records $recs) ([datetime]'2026-12-12') | Should -HaveCount 0
    }

    It 'does not change the file without -Update' {
        $w = New-FreshWorld
        $before = [IO.File]::ReadAllBytes($w.Cat)
        Get-Due $w ([datetime]'2026-12-18') | Should -HaveCount 4
        [IO.File]::ReadAllBytes($w.Cat) | Should -Be $before
    }

    It '-Update changes only review_status of the due records' {
        $w = New-FreshWorld
        $before = [IO.File]::ReadAllText($w.Cat)
        Get-Due $w ([datetime]'2026-12-18') -Update | Should -HaveCount 4
        $after = [IO.File]::ReadAllText($w.Cat)
        $after | Should -Not -Be $before
        $after.Replace('"NeedsReview"', '"Current"') | Should -Be $before   # same layout, same fields, same order
        $bytes = [IO.File]::ReadAllBytes($w.Cat)
        ($bytes[0] -eq 0xEF) | Should -BeFalse   # no BOM
        $status = @{}; (ConvertFrom-Json $after) | ForEach-Object { $status[$_.id] = $_.review_status }
        $status['IOC-0001'] | Should -Be 'NeedsReview'
        $status['IOC-0004'] | Should -Be 'NeedsReview'
        $status['IOC-0005'] | Should -Be 'Current'
        $status['IOC-0006'] | Should -Be 'Current'
        # a second run finds nothing more to do
        Get-Due $w ([datetime]'2026-12-18') -Update | Should -HaveCount 0
        [IO.File]::ReadAllText($w.Cat) | Should -Be $after
    }

    It 'lists a record once its expiry date has passed, whatever its category' {
        $recs = @(
            (New-Rec 'IOC-0001' 'ipv4' '192.0.2.1' -Over @{ category = 'exploitation_source'; last_verified = '2026-12-12'; expires = '2026-12-20' }),
            (New-Rec 'IOC-0005' 'sha256' $script:HashA -Over @{ last_verified = '2026-12-12'; expires = '2026-12-20' })
        )
        $w = New-World -Records $recs
        Get-Due $w ([datetime]'2026-12-12T12:00:00') | Should -HaveCount 0
        Get-Due $w ([datetime]'2026-12-19T23:59:00') | Should -Be 'IOC-0001'   # the 24 h interval, not the expiry
        $r = @(& $script:Fresh -Catalogue $w.Cat -Now ([datetime]'2026-12-20T00:01:00'))
        @($r.Id | Sort-Object) | Should -Be @('IOC-0001', 'IOC-0005')
        ($r | Where-Object Id -eq 'IOC-0005').Reason | Should -Be 'expired'
        Get-Due $w ([datetime]'2026-12-20T00:01:00') -Update | Should -HaveCount 2
        $status = @{}; (ConvertFrom-Json ([IO.File]::ReadAllText($w.Cat))) | ForEach-Object { $status[$_.id] = $_.review_status }
        $status['IOC-0005'] | Should -Be 'NeedsReview'
    }

    It '-Update marks the due record when review_status comes before id' {
        $old = New-Rec 'IOC-0001' 'ipv4' '192.0.2.1' -Over @{ category = 'exploitation_source'; last_verified = '2026-12-01' }
        $first = [ordered]@{ review_status = $old.review_status }
        foreach ($k in $old.Keys) { if ($k -ne 'review_status') { $first[$k] = $old[$k] } }
        $fresh = New-Rec 'IOC-0002' 'ipv4' '192.0.2.2' -Over @{ category = 'exploitation_source'; last_verified = '2026-12-12' }
        $w = New-World -Records @($first, $fresh)
        Get-Due $w ([datetime]'2026-12-12T12:00:00') -Update | Should -Be 'IOC-0001'
        $status = @{}; (ConvertFrom-Json ([IO.File]::ReadAllText($w.Cat))) | ForEach-Object { $status[$_.id] = $_.review_status }
        $status['IOC-0001'] | Should -Be 'NeedsReview'
        $status['IOC-0002'] | Should -Be 'Current'
    }
}
