<#
.SYNOPSIS
    Lists catalogue indicators whose last_verified date is older than the review interval of their category.
.DESCRIPTION
    Development-time tool, no network access. The intervals are review thresholds, not expiry: a Current
    record that is due is reported as NeedsReview. Nothing is ever removed or marked benign, and records
    that are not Current (Historical, Retired, Disputed, NeedsReview) are left alone.
    malware_hash and behavioral_signature are event-driven and have no interval.
    A record with an optional expires date (YYYY-MM-DD) is due from that date on, whatever its category.
    -Update writes review_status NeedsReview for the due records back to the catalogue and changes nothing else.
.PARAMETER Interval
    Overrides per category, for example @{ c2_domain = 48 }. A number is hours, a [timespan] is used as is.
#>
[CmdletBinding()]
param(
    [string]$Catalogue,
    [datetime]$Now = [datetime]::UtcNow,
    [hashtable]$Interval,
    [switch]$Update
)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }

$intervals = @{
    exploitation_source = [timespan]::FromHours(24)
    payload_c2_ip       = [timespan]::FromHours(72)
    tunnel_subdomain    = [timespan]::FromHours(24)
    c2_domain           = [timespan]::FromDays(7)
}
if ($Interval) { foreach ($k in @($Interval.Keys)) {
    $v = $Interval[$k]
    if ($v -is [timespan]) { $intervals[$k] = $v } else { $intervals[$k] = [timespan]::FromHours([double]$v) }
} }

# A date-only $Now (Kind Unspecified) is taken as UTC, not local time
$nowUtc = if ($Now.Kind -eq 'Local') { $Now.ToUniversalTime() } else { [datetime]::SpecifyKind($Now, 'Utc') }

$raw = [IO.File]::ReadAllText($Catalogue)
$records = @((ConvertFrom-Json $raw) | ForEach-Object { $_ })   # parentheses: 5.1 emits the array as one object

# PowerShell 7 returns [datetime] for date strings, 5.1 returns the string
function ConvertTo-UtcDay($Value, [string]$Id, [string]$Field) {
    $d = if ($Value -is [datetime]) { $Value } else {
        $parsed = [datetime]::MinValue
        if (-not [datetime]::TryParseExact([string]$Value, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$parsed)) {
            throw "${Id}: $Field '$Value' is not a YYYY-MM-DD date; run tools/Sync-Iocs.ps1 to validate the catalogue"
        }
        $parsed
    }
    [datetime]::new($d.Year, $d.Month, $d.Day, 0, 0, 0, [DateTimeKind]::Utc)
}

$due = foreach ($r in $records) {
    if ($r.review_status -ne 'Current') { continue }
    $expired = $r.PSObject.Properties['expires'] -and $r.expires -and (ConvertTo-UtcDay $r.expires $r.id 'expires') -le $nowUtc
    if (-not $expired -and -not $intervals.ContainsKey($r.category)) { continue }
    $verified = ConvertTo-UtcDay $r.last_verified $r.id 'last_verified'
    $limit = $intervals[$r.category]
    if ($expired -or $verified + $limit -lt $nowUtc) {
        [pscustomobject]@{ Id = $r.id; Value = $r.value; Category = $r.category; LastVerified = $r.last_verified; Age = $nowUtc - $verified; Interval = $limit; Reason = $(if ($expired) { 'expired' } else { 'interval' }) }
    }
}
$due = @($due)

if ($due.Count) {
    Write-Host (($due | Format-Table Id, Value, Category, @{ n = 'AgeDays'; e = { [math]::Round($_.Age.TotalDays, 1) } } -AutoSize | Out-String).TrimEnd())
} else {
    Write-Host 'No indicators are due for review.'
}

if ($Update -and $due.Count) {
    $text = $raw
    foreach ($d in $due) {
        # edit only inside the record's own object, whatever the key order (catalogue strings hold no braces)
        $record = '\{[^{}]*"id"\s*:\s*"' + [regex]::Escape($d.Id) + '"[^{}]*\}'
        $mark = [System.Text.RegularExpressions.MatchEvaluator] { param($m) [regex]::Replace($m.Value, '("review_status"\s*:\s*")Current(")', '${1}NeedsReview${2}') }
        $text = [regex]::Replace($text, $record, $mark, 'None', [timespan]::FromSeconds(5))
    }
    if ($text -ne $raw) { [IO.File]::WriteAllText($Catalogue, $text, (New-Object Text.UTF8Encoding($false))) }
    Write-Host "Marked $($due.Count) record(s) NeedsReview."
}
$due
