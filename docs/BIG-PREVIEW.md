# BIG production-hardening preview

**Draft: not approved for unattended production execution.** Retains upstream MIT license and copyright. No client-specific data is included.

Changes: Defender history and event checks, separate exposure/indicator/investigation categories, conservative coverage status, private SHA256 indicator file, metadata-only findings by default, CSV and JSON reports, optional RMM exit codes, domain controller notice, and initial fixed-drive/path checks.

Run only on an isolated test server using elevated 64-bit Windows PowerShell and an existing restricted local output directory. Example: ` .\src\Valystrum-NemesIIS-Hunt.ps1 -Since '2026-12-08' -OutDir C:\IR `. Optional `-PrivateIocFile C:\IR\private-iocs.json` accepts a JSON object containing a `sha256` array of 64-character hex strings. Store actual private IOC files outside this public repository. `-IncludeSensitiveDetails` enables raw evidence output; restrict access and do not post results publicly. Even metadata-only output contains host and patch details.

RMM exit codes (only with -RmmExitCode): 0 no indicators, 1 investigation required, 2 compromise indicators, 3 incomplete. Runtime failures may have separate PowerShell exit status. Exposure findings are independent. Until coverage safeguards are validated, the preview explicitly reports incomplete coverage when no higher-priority findings exist.

Remaining release gates: full recursive traversal protection (including reparse points and path races), output-directory ACL validation, resource/time bounds, historical lateral movement and DC-specific investigation coverage, full data leakage review (including errors), independent verification of patch thresholds and IOCs, Defender and event log retention assessment, Windows PowerShell 5.1 and PowerShell 7 end-to-end testing, clean and known-affected lab validation, code signing and release hash. Existing upstream CI tests do not run full host scans. New tests are proposed, not locally executed. Never treat a clean result as proof of absence of compromise.
