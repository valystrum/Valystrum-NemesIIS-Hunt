<#
.SYNOPSIS
    Validates data/indicators.json and keeps the indicator literals of the hunt script in step with it.
.DESCRIPTION
    Development-time tool. The production script stays self-contained: it never reads the catalogue.
    Check mode (default) validates the catalogue and compares it with $IocIPs / $IocDomains / $IocHashes
    (read through the PowerShell AST). Records with review_status Retired are left out of the script;
    Historical, NeedsReview and Disputed records stay in. Other record types (command_marker,
    registry_value, http_header, url_path, guid) are only checked for a literal occurrence in the script.
    -Write regenerates the three literals between the "BEGIN/END GENERATED IOC" marker lines.
    Exit code 0 = in sync, 1 = any problem.
#>
[CmdletBinding()]
param(
    [switch]$Write,
    [string]$Catalogue,
    [string]$Script
)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }
if (-not $Script) { $Script = Join-Path $PSScriptRoot '..\src\Valystrum-NemesIIS-Hunt.ps1' }
$Fields = 'id', 'value', 'type', 'cve', 'category', 'source_url', 'source_name', 'first_seen', 'last_verified',
    'confidence', 'attribution', 'review_status', 'description', 'rule_id'
$Optional = @('expires')   # YYYY-MM-DD: from that date on Test-IocFreshness reports the record for review (scanner IPs on shared infrastructure)
$Types = 'ipv4', 'domain', 'sha256', 'command_marker', 'registry_value', 'http_header', 'url_path', 'guid', 'user_agent'
$Categories = 'exploitation_source', 'payload_c2_ip', 'tunnel_subdomain', 'c2_domain', 'malware_hash', 'behavioral_signature'
$Confidences = 'High', 'Moderate', 'Low'
$Statuses = 'Current', 'NeedsReview', 'Historical', 'Disputed', 'Retired'
$Synced = @{ ipv4 = 'IocIPs'; domain = 'IocDomains'; sha256 = 'IocHashes' }
$Octet = '(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'

function Read-Text([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    $bom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    [pscustomobject]@{ Text = (New-Object Text.UTF8Encoding($false)).GetString($bytes, $(if ($bom) { 3 } else { 0 }), $bytes.Length - $(if ($bom) { 3 } else { 0 })); Bom = $bom }
}

# Windows PowerShell 5.1 keeps date strings as text, PowerShell 7 turns them into [datetime].
function ConvertTo-FieldText($v) {
    if ($v -is [datetime]) { if ($v.TimeOfDay.Ticks -eq 0) { return $v.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } return $v.ToString('o') }
    $v
}

function ConvertTo-Date([string]$s) {
    $d = [datetime]::MinValue
    if ($s -match '^\d{4}-\d{2}-\d{2}$' -and [datetime]::TryParseExact($s, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d)) { return $d }
    $null
}

function Test-Catalogue($Records, [string]$Raw) {
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not $Raw.TrimStart().StartsWith('[')) { $problems.Add('catalogue: the JSON document must be an array of records') }
    $ids = @{}; $keys = @{}
    $n = 0
    foreach ($r in $Records) {
        $n++
        $label = "record #$n"
        if ($r -isnot [pscustomobject]) { $problems.Add("$label is not an object"); continue }
        $names = @($r.PSObject.Properties.Name)
        $missing = @($Fields | Where-Object { $_ -notin $names })
        $extra = @($names | Where-Object { $_ -notin $Fields -and $_ -notin $Optional })
        if ($names -contains 'id' -and $r.id) { $label = "$($r.id) (record #$n)" }
        if ($missing) { $problems.Add("${label}: missing field(s): $($missing -join ', ')") }
        if ($extra) { $problems.Add("${label}: unexpected field(s): $($extra -join ', ')") }
        if ($missing) { continue }
        $f = @{}
        foreach ($k in $Fields) {
            $v = ConvertTo-FieldText $r.$k
            if ($v -isnot [string] -or [string]::IsNullOrWhiteSpace($v)) { $problems.Add("${label}: field '$k' must be a non-empty string"); $v = '' }
            elseif ($v -cne $v.Trim()) { $problems.Add("${label}: field '$k' has leading or trailing white space") }   # "$" in the checks below also matches before a final newline
            $f[$k] = $v
        }
        if ($f.id -notmatch '^IOC-\d{4,}$') { $problems.Add("${label}: id '$($f.id)' must look like IOC-0001") }
        elseif ($ids.ContainsKey($f.id)) { $problems.Add("${label}: duplicate id '$($f.id)'") }
        $ids[$f.id] = $true
        if ($f.type -notin $Types) { $problems.Add("${label}: unknown type '$($f.type)'") }
        if ($f.category -notin $Categories) { $problems.Add("${label}: unknown category '$($f.category)'") }
        if ($f.confidence -notin $Confidences) { $problems.Add("${label}: unknown confidence '$($f.confidence)'") }
        if ($f.review_status -notin $Statuses) { $problems.Add("${label}: unknown review_status '$($f.review_status)'") }
        if ($f.cve -notmatch '^CVE-\d{4}-\d{4,}$') { $problems.Add("${label}: cve '$($f.cve)' is not a CVE id") }
        $first = ConvertTo-Date $f.first_seen; $last = ConvertTo-Date $f.last_verified
        if (-not $first) { $problems.Add("${label}: first_seen '$($f.first_seen)' is not a valid YYYY-MM-DD date") }
        if (-not $last) { $problems.Add("${label}: last_verified '$($f.last_verified)' is not a valid YYYY-MM-DD date") }
        if ($first -and $last -and $last -lt $first) { $problems.Add("${label}: last_verified $($f.last_verified) is before first_seen $($f.first_seen)") }
        if ($names -contains 'expires') {
            $exp = ConvertTo-Date (ConvertTo-FieldText $r.expires)
            if (-not $exp) { $problems.Add("${label}: expires '$($r.expires)' is not a valid YYYY-MM-DD date") }
            elseif ($first -and $exp -lt $first) { $problems.Add("${label}: expires $($r.expires) is before first_seen $($f.first_seen)") }
        }
        $uri = $null
        if (-not ([uri]::TryCreate($f.source_url, [UriKind]::Absolute, [ref]$uri) -and $uri.Scheme -eq 'https' -and $uri.Host)) { $problems.Add("${label}: source_url '$($f.source_url)' is not an absolute https URL") }
        # Text that ends up in the ASCII-only script must be one printable ASCII line
        foreach ($k in 'source_name', 'description') { if ($f[$k] -notmatch '^[\x20-\x7E]*$') { $problems.Add("${label}: $k must be printable ASCII on one line") } }
        $v = $f.value
        if ($v -match '\[\.\]|\[:\]|\[at\]|hxxp') { $problems.Add("${label}: value '$v' is defanged; store the real value") }
        switch ($f.type) {
            'ipv4' { if ($v -notmatch "^$Octet(\.$Octet){3}$") { $problems.Add("${label}: '$v' is not a valid dotted-quad IPv4 address") } }
            'sha256' {
                if ($v -notmatch '^[0-9a-fA-F]{64}$') { $problems.Add("${label}: '$v' is not a SHA-256 (exactly 64 hex characters)") }
                elseif ($v -cne $v.ToLowerInvariant()) { $problems.Add("${label}: SHA-256 '$v' must be stored in lowercase") }
            }
            'domain' {
                $label63 = '[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
                if ($v.Length -gt 253 -or $v -notmatch "^($label63\.)+$label63$" -or $v -match '\.\d+$') { $problems.Add("${label}: '$v' is not a valid hostname") }
            }
        }
        $key = $f.type + '|' + $v.ToLowerInvariant()
        if ($keys.ContainsKey($key)) { $problems.Add("${label}: duplicate $($f.type) '$v' (also $($keys[$key]))") } else { $keys[$key] = $f.id }
    }
    # An empty list would make the script's IoC regex an empty group, which matches every command and log line
    foreach ($t in $Synced.Keys) {
        if (-not @($Records | Where-Object { $_.type -eq $t -and $_.review_status -ne 'Retired' }).Count) { $problems.Add("no active $t indicator: the script's `$$($Synced[$t]) list would be empty") }
    }
    , $problems
}

function Get-ScriptIndicators([string]$Text) {
    $errs = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$null, [ref]$errs)
    if ($errs.Count) { throw "the script does not parse: $($errs[0].Message)" }
    $str = { param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }
    $sets = @{}
    foreach ($name in $Synced.Values) {
        $asg = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and $n.Left.VariablePath.UserPath -eq $name }, $true))
        if ($asg.Count -ne 1) { throw "expected exactly one assignment to `$$name in the script, found $($asg.Count)" }
        $items = New-Object System.Collections.Generic.List[string]
        if ($name -eq 'IocHashes') {
            foreach ($kv in $asg[0].Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)[0].KeyValuePairs) { $items.Add($kv.Item1.Value.ToLowerInvariant()) }
        } else {
            foreach ($s in $asg[0].Right.FindAll($str, $true)) { $items.Add($s.Value.ToLowerInvariant()) }
        }
        $sets[$name] = $items
    }
    $sets
}

function Compare-Catalogue($Records, [string]$ScriptText) {
    $problems = New-Object System.Collections.Generic.List[string]
    $live = @($Records | Where-Object { $_.review_status -ne 'Retired' })
    $inScript = Get-ScriptIndicators $ScriptText
    foreach ($type in $Synced.Keys) {
        $name = $Synced[$type]
        $cat = @($live | Where-Object type -eq $type | ForEach-Object { $_.value.ToLowerInvariant() })
        $scr = @($inScript[$name])
        foreach ($v in ($cat | Where-Object { $_ -notin $scr } | Sort-Object)) { $problems.Add("$type '$v' is in the catalogue but not in `$$name of the script") }
        foreach ($v in ($scr | Where-Object { $_ -notin $cat } | Sort-Object -Unique)) { $problems.Add("$type '$v' is in `$$name of the script but not in the catalogue (or is Retired there)") }
    }
    foreach ($r in ($live | Where-Object { -not $Synced.ContainsKey($_.type) })) {
        if ($ScriptText.IndexOf($r.value, [StringComparison]::OrdinalIgnoreCase) -lt 0) { $problems.Add("$($r.type) '$($r.value)' ($($r.id)) does not occur in the script text") }
    }
    , $problems
}

function ConvertTo-Literal([string]$s) { "'" + $s.Replace("'", "''") + "'" }

function New-Block([string]$Type, $Records, [string]$Nl) {
    $lines = New-Object System.Collections.Generic.List[string]
    $name = $Synced[$Type]
    $lines.Add($(if ($Type -eq 'sha256') { "`$$name = @{" } else { "`$$name = @(" }))
    $recs = @($Records | Where-Object { $_.type -eq $Type -and $_.review_status -ne 'Retired' })
    $groups = [ordered]@{}
    foreach ($r in $recs) { if (-not $groups.Contains($r.source_name)) { $groups[$r.source_name] = New-Object System.Collections.Generic.List[object] }; $groups[$r.source_name].Add($r) }
    $body = New-Object System.Collections.Generic.List[object]   # items: @{ Text; Item }
    foreach ($g in $groups.Keys) {
        $body.Add(@{ Text = "    # $g"; Item = $false })
        if ($Type -eq 'sha256') {
            foreach ($r in $groups[$g]) { $body.Add(@{ Text = "    $(ConvertTo-Literal $r.value.ToLowerInvariant()) = $(ConvertTo-Literal $r.description)"; Item = $false }) }
        } else {
            $vals = @($groups[$g] | ForEach-Object { ConvertTo-Literal $_.value })
            for ($i = 0; $i -lt $vals.Count; $i += 6) { $body.Add(@{ Text = '    ' + ($vals[$i..([Math]::Min($i + 5, $vals.Count - 1))] -join ','); Item = $true }) }
        }
    }
    # every chunk of array items ends with a comma except the last one
    $lastItem = -1; for ($i = 0; $i -lt $body.Count; $i++) { if ($body[$i].Item) { $lastItem = $i } }
    for ($i = 0; $i -lt $body.Count; $i++) { $lines.Add($body[$i].Text + $(if ($body[$i].Item -and $i -ne $lastItem) { ',' })) }
    $lines.Add($(if ($Type -eq 'sha256') { '}' } else { ')' }))
    ($lines -join $Nl) + $Nl
}

function Update-Block([string]$Text, [string]$Label, [string]$Block) {
    $begin = [regex]::Matches($Text, "(?m)^# BEGIN GENERATED IOC $Label\b[^\r\n]*\r?\n")
    $end = [regex]::Matches($Text, "(?m)^# END GENERATED IOC $Label\b[^\r\n]*(?=\r?\n|\z)")
    if ($begin.Count -ne 1 -or $end.Count -ne 1 -or $end[0].Index -lt $begin[0].Index) { throw "the script needs exactly one '# BEGIN GENERATED IOC $Label' / '# END GENERATED IOC $Label' marker pair" }
    $start = $begin[0].Index + $begin[0].Length
    $Text.Substring(0, $start) + $Block + $Text.Substring($end[0].Index)
}

function Stop-WithProblems($Problems) {
    foreach ($p in $Problems) { Write-Output "ERROR: $p" }
    Write-Output "Sync-Iocs: $(@($Problems).Count) problem(s)."
    exit 1
}

# ----------------------------------------------------------------- main
try {
    $raw = (Read-Text $Catalogue).Text
    $records = @((ConvertFrom-Json $raw) | ForEach-Object { $_ })  # parentheses: 5.1 emits the array as one object
} catch { Stop-WithProblems @("cannot read the catalogue '$Catalogue': $($_.Exception.Message)") }

$problems = Test-Catalogue $records $raw
if ($problems.Count) { Stop-WithProblems $problems }

try {
    $file = Read-Text $Script
    $text = $file.Text
    $changed = $false
    if ($Write) {
        $nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
        $new = $text
        foreach ($pair in @(@('IPs', 'ipv4'), @('Domains', 'domain'), @('Hashes', 'sha256'))) {
            $new = Update-Block $new $pair[0] (New-Block $pair[1] $records $nl)
        }
        $parseErrors = $null
        [void][System.Management.Automation.Language.Parser]::ParseInput($new, [ref]$null, [ref]$parseErrors)
        if ($parseErrors.Count) { throw "the regenerated script does not parse: $($parseErrors[0].Message)" }
        if ($new -ne $text) {
            [IO.File]::WriteAllText($Script, $new, (New-Object Text.UTF8Encoding($file.Bom)))
            $changed = $true
        }
        $text = $new
    }
    $problems = Compare-Catalogue $records $text
} catch { Stop-WithProblems @($_.Exception.Message) }
if ($problems.Count) { Stop-WithProblems $problems }

$live = @($records | Where-Object { $_.review_status -ne 'Retired' }).Count
$verb = if ($Write) { if ($changed) { 'script updated, ' } else { 'script already up to date, ' } } else { '' }
Write-Output "Sync-Iocs: ${verb}in sync ($($records.Count) catalogue records, $live active, $($records.Count - $live) retired)."
exit 0
