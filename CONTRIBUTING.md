# Contributing to Valystrum NemesIIS Hunt

Thanks for helping defenders find NemesIIS (CVE-2026-142748) activity. Contributions of all
kinds are welcome: new indicators, better detections, fewer false positives, docs and tests.

By contributing you agree that your contribution is licensed under the [MIT License](LICENSE)
of this project. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Ground rules

1. **The script stays read-only.** It may read files, logs, the registry and process state, and
   write only its own CSV report. No deletions, no service changes, no network requests to
   attacker infrastructure, no downloads. PRs that change system state will not be merged.
2. **No secrets in the report.** Report *that* a key or password was found and *where*, never the
   value.
3. **Every indicator needs a public source** (see how sources are rated in [docs/SOURCES.md](docs/SOURCES.md)). Link the vendor report, advisory or write-up and
   give its date. No unpublished customer data, no indicators from private incidents unless they
   are cleared for publication.
4. **Windows PowerShell 5.1 compatible.** No PowerShell 7-only syntax (`??`, `?.`, ternary
   `? :`, `-Parallel`). Keep the script **ASCII-only** so 5.1 reads it correctly.
5. **Defang indicators in docs** (`1.2.3[.]4`, `hxxp://`), refang them in the script.

## Adding an indicator

1. IPs, domains and SHA-256 hashes: add a record to `data/indicators.json` (next free `IOC-` id; source URL,
   source name, dates, category, confidence, attribution, `review_status` `Current`, rule id), then run
   `.\tools\Sync-Iocs.ps1 -Write` to regenerate the marked blocks at the top of the script and
   `.\tools\Sync-Iocs.ps1` to check. Do not edit those blocks by hand: CI fails when they differ from the
   catalogue. Command-line or log patterns go in the `$CmdRegex` list or a rule; a catalogue record for them
   (type `command_marker`, `registry_value`, `http_header`, `guid`, `user_agent`) only checks that the value occurs in the script.
2. Add a row to the right table in `docs/IOCS.md` with its context and source.
3. Review: `.\tools\Test-IocFreshness.ps1` lists records past their review interval (exploitation sources and
   tunnel hosts 24 h, payload and C2 IPs 72 h, other domains 7 days; hashes and behaviour only when new
   information arrives). `-Update` marks them `NeedsReview`. After checking a source again, set
   `last_verified` and `review_status`; use `Historical` to keep an old indicator for retrospective hunting, and
   `Retired` only to take one out of the script. A record may carry an optional `expires` date (YYYY-MM-DD), for
   example a scanner IP on a shared cloud or mobile range: from that date on it is listed for review whatever its category.
4. Add a test case in `tests/Hunt.Tests.ps1` if it is a command-line or log pattern, including a
   benign line that must **not** match.
5. Add an entry under `Unreleased` in `CHANGELOG.md`.

## Adding or changing a check

- Use the existing helpers: `Add-Finding` (severity `High` = published IoC, `Medium` = suspicious,
  `Info` = context), `Get-Evt` (safe event-log reads) and `Get-EvtData` (event fields by name).
- A check that says the server is exposed (a missing update, a setting that can disable the fix) rather than attacked belongs in `$ExposureChecks` at the top of the script, so the summary does not call it a compromise. Add its check name there; a test confirms every listed name exists.
- Keep the cost reasonable on large servers: filter by `$Since` before reading file contents.
- Explain in the PR what evidence the check needs (for example "Sysmon event 3 must be enabled").

## Development setup

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force

Invoke-ScriptAnalyzer -Path .\src -Settings .\PSScriptAnalyzerSettings.psd1
Invoke-Pester .\tests -Output Detailed
```

Test the script itself on a Windows IIS lab server before opening the PR, and say in the PR
which Windows and PowerShell versions you ran it on.

## Pull requests

- One topic per PR, with a short description of what and why.
- CI (PSScriptAnalyzer + Pester on PowerShell 7 and 5.1) must pass.
- Update `README.md` when behaviour or output changes.
- Maintainers squash-merge; the PR title becomes the commit message.

## Releases

Maintainers bump the version in the script header and in `$ScriptVersion`, move `Unreleased` in
`CHANGELOG.md` to the new version, and tag `vX.Y.Z`.
