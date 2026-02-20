# Event Viewer + Audit Policy Compliance Script (NinjaOne)

`ninja-audit-event-check.ps1` checks Windows event log and audit policy settings, remediates noncompliance safely, and prints machine-readable output for fleet runs.

## Scope

- No arguments required.
- Designed for NinjaOne script actions running as `NT AUTHORITY\SYSTEM`.
- Auto-relaunches in 64-bit PowerShell when launched from a 32-bit host.

## What It Checks

Total checks: `20`

- Event Log (`6` checks)
- `Application Enabled = True`
- `Application MaxSizeKB >= 32768`
- `System Enabled = True`
- `System MaxSizeKB >= 32768`
- `Security Enabled = True`
- `Security MaxSizeKB >= 196608`

- Audit Policy (`14` checks)
- Credential Validation: `Success + Failure`
- Logon: `Success + Failure`
- Logoff: `Success`
- Account Lockout: `Success + Failure`
- Special Logon: `Success`
- User Account Management: `Success + Failure`
- Security Group Management: `Success + Failure`
- Audit Policy Change: `Success + Failure`
- Authentication Policy Change: `Success`
- Authorization Policy Change: `Success`
- Sensitive Privilege Use: `Success + Failure`
- Process Creation: `Success`
- System Integrity: `Success + Failure`
- Security State Change: `Success`

## Remediation Safety Guardrails

- Requires SYSTEM context for remediation (check-only still runs outside SYSTEM).
- Requires 64-bit process for remediation.
- Blocks disabling event logs.
- Blocks shrinking event log max size.
- Blocks disabling audit flags unless explicitly allowed in script config.
- Uses transactional behavior with rollback attempts when enabled.
- Backs up audit policy before audit changes (when configured).
- Uses retry verification after writes to avoid transient read-back issues.

## Output You Should Parse

The first line is the clear topline summary:

- `AUDIT_TOPLINE policies_active_before=<n> policies_remediated=<n> policies_active_now=<n> total_policies=<n> changed_settings=<n>`

Key lines for operations/fleet parsing:

- `AUDIT_CHECK_PRE ...`
- `AUDIT_REMEDIATE ...`
- `AUDIT_CHECK_POST ...`
- `AUDIT_CHANGES ...`
- `AUDIT_CHANGE_DETAIL ... reason=<code> before=<value> after=<value>`
- `AUDIT_ROLLUP ...`
- `AUDIT_FLEET_SUMMARY ...`
- `AUDIT_CHECK_JSON {...}`

## Exact Change Reporting

When remediation makes a change, each item is emitted with:

- `area`
- `item`
- `action`
- `reason`
- `before`
- `after`

Example shape:

- `AUDIT_CHANGE_DETAIL area=EventLog item=Security MaxSizeKB action=SetMaxSizeKB=196608 reason=EVLOG_SIZE_REMEDIATED before=20480 after=196608`

## NinjaOne Usage

1. Create/Update a Script in NinjaOne with the contents of `ninja-audit-event-check.ps1`.
2. Configure execution as `System`.
3. Run it against one device, then at Org/Site/Group scale.
4. Use `AUDIT_TOPLINE`, `AUDIT_FLEET_SUMMARY`, or `AUDIT_CHECK_JSON` in reporting/alert logic.

## Exit Codes

- `0`: compliant, or remediation succeeded to compliant.
- `1`: still noncompliant, or rollback fail-fast condition triggered.

## Troubleshooting

If AuditPolicy fails/parsing looks wrong:

1. Confirm runtime context line shows `is_system=True` and `is_64bit=True`.
2. Confirm `auditpol_path` resolves to `C:\WINDOWS\System32\auditpol.exe`.
3. Verify script version in output (`script_version=2026-02-20.19` or newer).
4. On endpoint, validate directly:
   - `C:\Windows\System32\auditpol.exe /get /subcategory:"Process Creation"`

If pre/post says noncompliant but details are minimal, parse `AUDIT_CHECK_JSON` for full structured fields including counts, guardrails, remediation actions, changes, and rollup.
