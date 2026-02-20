$ErrorActionPreference = 'Stop'
$ScriptVersion = '2026-02-20.19'
$script:AuditPolicyCategoryTextCache = $null

# NinjaOne often launches scripts in a 32-bit host. Relaunch in 64-bit when needed.
$sysNativePowerShell = Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
if ($env:PROCESSOR_ARCHITEW6432 -eq 'AMD64' -and (Test-Path -LiteralPath $sysNativePowerShell)) {
    $scriptPath = $PSCommandPath
    if (-not $scriptPath) {
        $scriptPath = $MyInvocation.MyCommand.Path
    }

    if ($scriptPath) {
        & $sysNativePowerShell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scriptPath
        exit $LASTEXITCODE
    }

    Write-Host 'AUDIT_CHECK_WARNING message=UnableToRelaunch64BitNoScriptPath'
}

# No arguments required.
# Safety-first defaults: remediation is non-destructive and heavily guarded.
$OutputMode = 'Both' # Text | Json | Both
$MaxDetailedFindings = 10
$MaxActionDetails = 10
$AutoRemediate = $true
$StrictReportOnlyMode = $false
$ExitIfStillNonCompliant = $true
$VerificationMaxAttempts = 6
$VerificationRetryDelayMs = 1000

$BaselineProfileId = 'Fusion-Logging-Baseline'
$BaselineProfileVersion = '2026.02.20'

$RequireSystemForRemediation = $true
$RequireAdminForRemediation = $false
$Require64BitForRemediation = $true
$RequireAuditBackupBeforeChanges = $true
$MaxRemediationActions = 64
$TransactionalRemediation = $true
$FailFastOnRollback = $true
$RollbackEventLogsOnFailure = $true
$RollbackAuditPolicyOnFailure = $true

$AllowDisablingEventLogs = $false
$AllowLogSizeDecrease = $false
$AllowDisablingAuditFlags = $false

$MinimumAllowedLogSizeKB = 1024
$MaximumAllowedLogSizeKB = 1048576

$RecommendedEventLogs = @{
    Application = @{
        ShouldBeEnabled      = $true
        MinimumMaximumSizeKB = 32768
    }
    System      = @{
        ShouldBeEnabled      = $true
        MinimumMaximumSizeKB = 32768
    }
    Security    = @{
        ShouldBeEnabled      = $true
        MinimumMaximumSizeKB = 196608
    }
}

$RecommendedAuditSubcategories = @{
    'Credential Validation'        = @('Success', 'Failure')
    'Logon'                        = @('Success', 'Failure')
    'Logoff'                       = @('Success')
    'Account Lockout'              = @('Success', 'Failure')
    'Special Logon'                = @('Success')
    'User Account Management'      = @('Success', 'Failure')
    'Security Group Management'    = @('Success', 'Failure')
    'Audit Policy Change'          = @('Success', 'Failure')
    'Authentication Policy Change' = @('Success')
    'Authorization Policy Change'  = @('Success')
    'Sensitive Privilege Use'      = @('Success', 'Failure')
    'Process Creation'             = @('Success')
    'System Integrity'             = @('Success', 'Failure')
    'Security State Change'        = @('Success')
}

function Get-CondensedText {
    param(
        [string]$Value,
        [int]$MaxLength = 240
    )

    $text = [string]$Value
    if ([string]::IsNullOrWhiteSpace($text)) {
        return ''
    }

    $flat = ($text -replace '\s+', ' ').Trim()
    if ($flat.Length -le $MaxLength) {
        return $flat
    }

    return $flat.Substring(0, $MaxLength - 3) + '...'
}

function Get-ErrorText {
    param(
        $ErrorRecord,
        [int]$MaxLength = 240
    )

    if ($null -eq $ErrorRecord) {
        return 'Unknown error.'
    }

    try {
        if ($ErrorRecord -is [System.Management.Automation.ErrorRecord] -and $null -ne $ErrorRecord.Exception) {
            return Get-CondensedText -Value $ErrorRecord.Exception.ToString() -MaxLength $MaxLength
        }

        if ($null -ne $ErrorRecord.Exception) {
            return Get-CondensedText -Value $ErrorRecord.Exception.ToString() -MaxLength $MaxLength
        }

        return Get-CondensedText -Value ($ErrorRecord | Out-String) -MaxLength $MaxLength
    }
    catch {
        return 'Unknown error (unable to serialize error record).'
    }
}

function Get-TypeNameOrNull {
    param($Value)

    if ($null -eq $Value) {
        return 'null'
    }

    try {
        return $Value.GetType().FullName
    }
    catch {
        return 'unknown'
    }
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$Value)

    $text = [string]$Value
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-BaselineMetadata {
    $parts = [System.Collections.Generic.List[string]]::new()
    [void]$parts.Add("baseline_id=$BaselineProfileId")
    [void]$parts.Add("baseline_version=$BaselineProfileVersion")

    foreach ($logName in @($RecommendedEventLogs.Keys | Sort-Object)) {
        $cfg = $RecommendedEventLogs[$logName]
        [void]$parts.Add("log:$logName:enabled=$([bool]$cfg.ShouldBeEnabled)")
        [void]$parts.Add("log:$logName:minkb=$([int64]$cfg.MinimumMaximumSizeKB)")
    }

    foreach ($subcategory in @($RecommendedAuditSubcategories.Keys | Sort-Object)) {
        $tokens = @($RecommendedAuditSubcategories[$subcategory] | Sort-Object)
        [void]$parts.Add("audit:$subcategory:tokens=$($tokens -join '+')")
    }

    [void]$parts.Add("guardrail:require_system=$RequireSystemForRemediation")
    [void]$parts.Add("guardrail:require_admin=$RequireAdminForRemediation")
    [void]$parts.Add("guardrail:require_64bit=$Require64BitForRemediation")
    [void]$parts.Add("guardrail:max_actions=$MaxRemediationActions")
    [void]$parts.Add("guardrail:transactional=$TransactionalRemediation")
    [void]$parts.Add("guardrail:block_disable_eventlog=$(-not $AllowDisablingEventLogs)")
    [void]$parts.Add("guardrail:block_log_shrink=$(-not $AllowLogSizeDecrease)")
    [void]$parts.Add("guardrail:block_disable_audit=$(-not $AllowDisablingAuditFlags)")

    $raw = $parts -join '|'
    $hash = Get-Sha256Hex -Value $raw
    return [pscustomobject]@{
        Id      = $BaselineProfileId
        Version = $BaselineProfileVersion
        Hash    = $hash
    }
}

function Invoke-WithRetry {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [int]$MaxAttempts = 5,
        [int]$DelayMs = 1000,
        [string]$Operation = 'Operation'
    )

    if ($MaxAttempts -lt 1) {
        $MaxAttempts = 1
    }

    $attempt = 0
    while ($attempt -lt $MaxAttempts) {
        $attempt++
        try {
            return & $ScriptBlock
        }
        catch {
            if ($attempt -ge $MaxAttempts) {
                throw "$Operation failed after $attempt attempts: $(Get-ErrorText -ErrorRecord $_ -MaxLength 600)"
            }

            Start-Sleep -Milliseconds $DelayMs
        }
    }
}

function Get-DefaultReasonCode {
    param(
        [Parameter(Mandatory = $true)][string]$Result,
        [string]$Area = '',
        [string]$Action = ''
    )

    $normalizedArea = ([string]$Area).Trim()
    $normalizedAction = ([string]$Action).Trim()

    switch ($Result) {
        'Success' {
            if ($normalizedArea -eq 'Rollback') {
                return 'ROLLBACK_APPLIED'
            }

            if ($normalizedArea -eq 'EventLog' -or $normalizedArea -eq 'AuditPolicy') {
                return 'CHANGE_APPLIED'
            }

            return 'SUCCESS_UNSPECIFIED'
        }
        'Skipped' {
            switch -Regex ($normalizedAction) {
                '^RequireSystem$' { return 'GUARDRAIL_REQUIRE_SYSTEM' }
                '^RequireAdministrator$' { return 'GUARDRAIL_REQUIRE_ADMIN' }
                '^Require64Bit$' { return 'GUARDRAIL_REQUIRE_64BIT' }
                '^MaxRemediationActions$' { return 'GUARDRAIL_MAX_ACTIONS' }
                '^SkipAuditWhenUnreadable$' { return 'AUDIT_READ_ERROR' }
                '^NoOp$' { return 'NO_CHANGE_NEEDED' }
                '^Block' { return 'GUARDRAIL_BLOCKED_CHANGE' }
                default { return 'SKIP_UNSPECIFIED' }
            }
        }
        'Failed' {
            if ($normalizedArea -eq 'Rollback') {
                return 'ROLLBACK_FAILED'
            }

            if ($normalizedArea -eq 'EventLog') {
                return 'EVLOG_REMEDIATION_FAILED'
            }

            if ($normalizedArea -eq 'AuditPolicy') {
                return 'AUDIT_REMEDIATION_FAILED'
            }

            return 'FAIL_UNSPECIFIED'
        }
        default { return 'INFO_UNSPECIFIED' }
    }
}

function Ensure-PrivilegeHelperType {
    if ('AuditPrivilege.NativeMethods' -as [type]) {
        return
    }

    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

namespace AuditPrivilege {
    public static class NativeMethods {
        [StructLayout(LayoutKind.Sequential)]
        public struct LUID {
            public uint LowPart;
            public int HighPart;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct TOKEN_PRIVILEGES {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x20;
        private const uint TOKEN_QUERY = 0x8;
        private const uint SE_PRIVILEGE_ENABLED = 0x2;

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(IntPtr TokenHandle, bool DisableAllPrivileges, ref TOKEN_PRIVILEGES NewState, uint BufferLength, IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        public static bool EnablePrivilege(string privilegeName, out int win32Error) {
            win32Error = 0;
            IntPtr tokenHandle = IntPtr.Zero;

            try {
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out tokenHandle)) {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }

                LUID luid;
                if (!LookupPrivilegeValue(null, privilegeName, out luid)) {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }

                TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
                tp.PrivilegeCount = 1;
                tp.Luid = luid;
                tp.Attributes = SE_PRIVILEGE_ENABLED;

                if (!AdjustTokenPrivileges(tokenHandle, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) {
                    win32Error = Marshal.GetLastWin32Error();
                    return false;
                }

                win32Error = Marshal.GetLastWin32Error();
                if (win32Error != 0) {
                    return false;
                }

                return true;
            }
            finally {
                if (tokenHandle != IntPtr.Zero) {
                    CloseHandle(tokenHandle);
                }
            }
        }
    }
}
"@
}

function Enable-TokenPrivilege {
    param([Parameter(Mandatory = $true)][string]$PrivilegeName)

    try {
        Ensure-PrivilegeHelperType
        $win32Error = 0
        $enabled = [AuditPrivilege.NativeMethods]::EnablePrivilege($PrivilegeName, [ref]$win32Error)
        if ($enabled) {
            return [pscustomobject]@{
                Name    = $PrivilegeName
                Enabled = $true
                Message = ''
            }
        }

        $message = if ($win32Error -gt 0) {
            (New-Object System.ComponentModel.Win32Exception($win32Error)).Message
        }
        else {
            'Unknown privilege enablement failure.'
        }

        return [pscustomobject]@{
            Name    = $PrivilegeName
            Enabled = $false
            Message = $message
        }
    }
    catch {
        return [pscustomobject]@{
            Name    = $PrivilegeName
            Enabled = $false
            Message = Get-ErrorText -ErrorRecord $_
        }
    }
}

function Ensure-AuditPrivileges {
    $results = [System.Collections.Generic.List[object]]::new()
    $required = @(
        'SeSecurityPrivilege',
        'SeBackupPrivilege',
        'SeRestorePrivilege'
    )

    foreach ($name in $required) {
        $results.Add((Enable-TokenPrivilege -PrivilegeName $name))
    }

    return @($results)
}

function Add-RemediationAction {
    param(
        [Parameter(Mandatory = $true)]$Actions,
        [Parameter(Mandatory = $true)][string]$Area,
        [Parameter(Mandatory = $true)][string]$Item,
        [Parameter(Mandatory = $true)][string]$Action,
        [Parameter(Mandatory = $true)][string]$Result,
        [string]$Detail = '',
        [string]$ReasonCode = '',
        [string]$Before = '',
        [string]$After = ''
    )

    if ([string]::IsNullOrWhiteSpace($ReasonCode)) {
        $ReasonCode = Get-DefaultReasonCode -Result $Result -Area $Area -Action $Action
    }

    $Actions.Add([pscustomobject]@{
            Area       = $Area
            Item       = $Item
            Action     = $Action
            Result     = $Result
            ReasonCode = $ReasonCode
            Before     = [string]$Before
            After      = [string]$After
            Detail     = Get-CondensedText -Value $Detail
        })
}

function Add-Finding {
    param(
        [Parameter(Mandatory = $true)]$Findings,
        [Parameter(Mandatory = $true)][string]$Area,
        [Parameter(Mandatory = $true)][string]$Item,
        [Parameter(Mandatory = $true)]$Current,
        [Parameter(Mandatory = $true)]$Recommended,
        [Parameter(Mandatory = $true)][string]$ReasonCode
    )

    $Findings.Add([pscustomobject]@{
            Area        = [string]$Area
            Item        = [string]$Item
            Current     = [string]$Current
            Recommended = [string]$Recommended
            ReasonCode  = [string]$ReasonCode
        })
}

function Resolve-FirstPropertyName {
    param(
        [Parameter(Mandatory = $true)]$InputObject,
        [Parameter(Mandatory = $true)][string[]]$Candidates
    )

    foreach ($candidate in $Candidates) {
        if ($InputObject.PSObject.Properties.Name -contains $candidate) {
            return $candidate
        }
    }

    return $null
}

function Normalize-AuditSetting {
    param([string]$Setting)

    $normalized = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    if ([string]::IsNullOrWhiteSpace($Setting)) {
        return $normalized
    }

    if ($Setting -match 'Success') {
        [void]$normalized.Add('Success')
    }

    if ($Setting -match 'Failure') {
        [void]$normalized.Add('Failure')
    }

    return $normalized
}

function Test-AuditTokenEnabled {
    param(
        $CurrentValue,
        [Parameter(Mandatory = $true)][string]$Token
    )

    if ([string]::IsNullOrWhiteSpace($Token)) {
        return $false
    }

    if ($null -eq $CurrentValue) {
        return $false
    }

    try {
        if ($CurrentValue -is [System.Collections.Generic.HashSet[string]]) {
            return $CurrentValue.Contains($Token)
        }

        if ($CurrentValue -is [System.Collections.IEnumerable] -and $CurrentValue -isnot [string]) {
            foreach ($item in $CurrentValue) {
                if ([string]$item -eq $Token) {
                    return $true
                }
            }
        }

        return ([string]$CurrentValue -match ("(?i)\b" + [regex]::Escape($Token) + "\b"))
    }
    catch {
        return $false
    }
}

function Try-ParseInt64 {
    param(
        [Parameter(Mandatory = $false)]$Value,
        [Parameter(Mandatory = $true)][ref]$Parsed
    )

    $text = [string]$Value
    $candidate = 0L

    if ([int64]::TryParse($text, [ref]$candidate)) {
        $Parsed.Value = $candidate
        return $true
    }

    if ($text -match '(-?\d+)') {
        if ([int64]::TryParse($matches[1], [ref]$candidate)) {
            $Parsed.Value = $candidate
            return $true
        }
    }

    return $false
}

function Get-AuditPolPath {
    $candidates = @(
        (Join-Path $env:WINDIR 'System32\auditpol.exe'),
        (Join-Path $env:WINDIR 'Sysnative\auditpol.exe'),
        'auditpol.exe'
    )

    foreach ($candidate in $candidates) {
        try {
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
        catch {
            # Continue to next candidate.
        }
    }

    $command = Get-Command auditpol.exe -ErrorAction SilentlyContinue
    if ($command) {
        return $command.Source
    }

    return $null
}

function Invoke-AuditPol {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)

    $auditPolExe = Get-AuditPolPath
    if (-not $auditPolExe) {
        throw 'auditpol.exe was not found in this runtime context.'
    }

    try {
        $raw = & $auditPolExe @Arguments 2>&1
        $exitCode = $LASTEXITCODE
        $output = ''

        if ($null -ne $raw) {
            $lines = @($raw | ForEach-Object { [string]$_ })
            $output = ($lines -join [Environment]::NewLine).Trim()
        }

        return [pscustomobject]@{
            Path     = $auditPolExe
            ExitCode = [int]$exitCode
            Output   = $output
        }
    }
    catch {
        $argsText = @($Arguments | ForEach-Object { [string]$_ }) -join ' '
        throw "Invoke-AuditPol failure path='$auditPolExe' args='$argsText': $(Get-ErrorText -ErrorRecord $_)"
    }
}

function Convert-AuditPolCsvTextToRows {
    param([Parameter(Mandatory = $true)][string]$Text)

    $csvText = (([string]$Text) -replace "`0", '').Trim()
    $lines = @($csvText -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($lines.Count -lt 2) {
        throw "auditpol CSV text had insufficient lines. Raw: $($csvText)"
    }

    # Find the first CSV-like header line (at least 4 commas).
    $headerIndex = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $commaCount = ([regex]::Matches($lines[$i], ',')).Count
        if ($commaCount -ge 4) {
            $headerIndex = $i
            break
        }
    }

    if ($headerIndex -lt 0) {
        throw "auditpol output did not contain a CSV header row. Raw: $($csvText)"
    }

    $csvLines = @($lines[$headerIndex..($lines.Count - 1)] | Where-Object { ([regex]::Matches($_, ',')).Count -ge 4 })
    if ($csvLines.Count -lt 2) {
        throw "auditpol output did not contain CSV data rows after header. Raw: $($csvText)"
    }

    $rows = @($csvLines | ConvertFrom-Csv | Where-Object { $_ -ne $null })
    if ($rows.Count -eq 0) {
        throw 'Unable to parse auditpol CSV output.'
    }

    return $rows
}

function Get-AuditPolicyRows {
    $result = Invoke-AuditPol -Arguments @('/get', '/category:*', '/r')
    if ($result.ExitCode -ne 0) {
        throw "auditpol /get failed (exit $($result.ExitCode)): $($result.Output)"
    }

    if ([string]::IsNullOrWhiteSpace($result.Output)) {
        throw 'auditpol returned no output.'
    }

    return @(Convert-AuditPolCsvTextToRows -Text $result.Output)
}

function Convert-AuditPolicyRowsToMap {
    param([Parameter(Mandatory = $true)]$Rows)

    $rowsArray = @($Rows | Where-Object { $_ -ne $null })
    if ($rowsArray.Count -eq 0) {
        throw 'No audit policy rows were provided.'
    }

    $firstRow = $rowsArray[0]
    if ($null -eq $firstRow) {
        throw 'Audit policy row collection contained a null first row.'
    }

    $propertyNames = @($firstRow.PSObject.Properties.Name | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($propertyNames.Count -eq 0) {
        throw "Audit policy row had no named properties. Row type: $($firstRow.GetType().FullName)"
    }

    $subCategoryProperty = Resolve-FirstPropertyName -InputObject $firstRow -Candidates @('Subcategory')
    $settingProperty = Resolve-FirstPropertyName -InputObject $firstRow -Candidates @('Inclusion Setting', 'Setting')

    if (-not $subCategoryProperty) {
        $subCategoryProperty = @($propertyNames | Where-Object { $_ -match 'Subcategory' } | Select-Object -First 1)[0]
    }

    if (-not $settingProperty) {
        $settingProperty = @($propertyNames | Where-Object { $_ -match 'Inclusion|Setting' } | Select-Object -First 1)[0]
    }

    # Fallback to likely column positions in auditpol /r output.
    if (-not $subCategoryProperty -and $propertyNames.Count -ge 3) {
        $subCategoryProperty = $propertyNames[2]
    }

    if (-not $settingProperty -and $propertyNames.Count -ge 5) {
        $settingProperty = $propertyNames[4]
    }

    if (-not $subCategoryProperty -or -not $settingProperty) {
        throw "Could not find expected columns in auditpol output. Columns found: $($propertyNames -join ', ')"
    }

    $map = @{}
    foreach ($row in $rowsArray) {
        if ($null -eq $row) {
            continue
        }

        $key = [string]$row.$subCategoryProperty
        if ([string]::IsNullOrWhiteSpace($key)) {
            continue
        }

        $map[$key.Trim()] = [string]$row.$settingProperty
    }

    if ($map.Count -eq 0) {
        throw 'Parsed audit policy rows but produced an empty subcategory map.'
    }

    return $map
}

function Get-AuditPolicyRowsForSubcategory {
    param([Parameter(Mandatory = $true)][string]$Subcategory)

    $argVariants = @(
        "/subcategory:$Subcategory",
        "/subcategory:`"$Subcategory`""
    )

    $lastFailure = ''
    foreach ($subcategoryArg in $argVariants) {
        $result = Invoke-AuditPol -Arguments @('/get', $subcategoryArg, '/r')
        if ($result.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($result.Output)) {
            return @(Convert-AuditPolCsvTextToRows -Text $result.Output)
        }

        $lastFailure = "arg=$subcategoryArg exit=$($result.ExitCode) output=$(Get-CondensedText -Value $result.Output)"
    }

    throw "auditpol /get for '$Subcategory' failed across variants. Last failure: $lastFailure"
}

function Get-AuditPolicyMapFromBackupSnapshot {
    $snapshotPath = Join-Path $env:TEMP ("auditpol-snapshot-{0}.csv" -f [Guid]::NewGuid().ToString('N'))

    try {
        $result = Invoke-AuditPol -Arguments @('/backup', "/file:$snapshotPath")
        if ($result.ExitCode -ne 0) {
            throw "auditpol /backup snapshot failed (exit $($result.ExitCode)): $(Get-CondensedText -Value $result.Output)"
        }

        if (-not (Test-Path -LiteralPath $snapshotPath)) {
            throw "auditpol /backup reported success but file was not found: $snapshotPath"
        }

        $raw = Get-Content -LiteralPath $snapshotPath -Raw
        if ([string]::IsNullOrWhiteSpace([string]$raw)) {
            throw "auditpol backup snapshot file was empty: $snapshotPath"
        }

        $rows = @(Convert-AuditPolCsvTextToRows -Text $raw)
        $map = Convert-AuditPolicyRowsToMap -Rows $rows
        if ($map -isnot [System.Collections.IDictionary] -or $map.Count -eq 0) {
            throw "Parsed backup snapshot but map was invalid type/count: type=$(Get-TypeNameOrNull -Value $map)"
        }

        return $map
    }
    finally {
        Remove-Item -LiteralPath $snapshotPath -Force -ErrorAction SilentlyContinue
    }
}

function Get-AuditPolicyMapFromCategoryText {
    $result = Invoke-AuditPol -Arguments @('/get', '/category:*')
    if ($result.ExitCode -ne 0) {
        throw "auditpol /get /category:* failed (exit $($result.ExitCode)): $(Get-CondensedText -Value $result.Output)"
    }

    $text = [string]$result.Output
    if ([string]::IsNullOrWhiteSpace($text)) {
        throw 'auditpol /get /category:* returned no output.'
    }

    $lines = @($text -split "`r?`n")
    $map = @{}
    foreach ($line in $lines) {
        $candidate = [string]$line
        if ([string]::IsNullOrWhiteSpace($candidate)) {
            continue
        }

        $trimmed = $candidate.Trim()
        if ($trimmed -match '^(System audit policy|Category/Subcategory|Machine Name|Policy Target|Current Setting|[-=]+)') {
            continue
        }

        $match = [regex]::Match($trimmed, '^(?<name>.+?)\s{2,}(?<setting>Success and Failure|No Auditing|Success|Failure)\s*$', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (-not $match.Success) {
            continue
        }

        $name = [string]$match.Groups['name'].Value
        $setting = [string]$match.Groups['setting'].Value
        if ([string]::IsNullOrWhiteSpace($name)) {
            continue
        }

        $map[$name.Trim()] = $setting.Trim()
    }

    if ($map.Count -eq 0) {
        throw "auditpol /get /category:* produced no parseable subcategory rows. Raw: $(Get-CondensedText -Value $text)"
    }

    return $map
}

function Clear-AuditPolicyCategoryTextCache {
    [void]($script:AuditPolicyCategoryTextCache = $null)
}

function Get-AuditPolicyCategoryText {
    if (-not [string]::IsNullOrWhiteSpace([string]$script:AuditPolicyCategoryTextCache)) {
        return [string]$script:AuditPolicyCategoryTextCache
    }

    $result = Invoke-AuditPol -Arguments @('/get', '/category:*')
    if ($result.ExitCode -ne 0) {
        throw "auditpol /get /category:* failed (exit $($result.ExitCode)): $(Get-CondensedText -Value $result.Output)"
    }

    $text = [string]$result.Output
    if ([string]::IsNullOrWhiteSpace($text)) {
        throw 'auditpol /get /category:* returned no output.'
    }

    $script:AuditPolicyCategoryTextCache = $text
    return $text
}

function Get-AuditPolicySettingForSubcategoryText {
    param([Parameter(Mandatory = $true)][string]$Subcategory)

    $categoryTextError = ''
    try {
        $categoryText = [string](Get-AuditPolicyCategoryText)
        $escaped = [regex]::Escape([string]$Subcategory)
        $lines = @($categoryText -split "`r?`n")

        foreach ($line in $lines) {
            $trimmed = [string]$line
            if ([string]::IsNullOrWhiteSpace($trimmed)) {
                continue
            }

            if ($trimmed -match ("(?i)^" + $escaped + "\s{2,}(Success and Failure|No Auditing|Success|Failure)\s*$")) {
                return [string]$matches[1]
            }
        }
    }
    catch {
        $categoryTextError = Get-ErrorText -ErrorRecord $_ -MaxLength 1200
    }

    $argVariants = @(
        "/subcategory:$Subcategory",
        "/subcategory:`"$Subcategory`""
    )

    $text = $null
    $lastFailure = ''
    foreach ($subcategoryArg in $argVariants) {
        try {
            $result = Invoke-AuditPol -Arguments @('/get', $subcategoryArg)
            if ($null -eq $result) {
                $lastFailure = "arg=$subcategoryArg result=null"
                continue
            }

            if ($result.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace([string]$result.Output)) {
                $text = [string]$result.Output
                break
            }

            $lastFailure = "arg=$subcategoryArg exit=$($result.ExitCode) output=$(Get-CondensedText -Value $result.Output)"
        }
        catch {
            $lastFailure = "arg=$subcategoryArg invoke_exception=$(Get-ErrorText -ErrorRecord $_ -MaxLength 1200)"
        }
    }

    if ([string]::IsNullOrWhiteSpace([string]$text)) {
        $prefix = if ([string]::IsNullOrWhiteSpace($categoryTextError)) { '' } else { "category_text_error=$categoryTextError " }
        throw "auditpol /get text for '$Subcategory' failed. ${prefix}last_failure=$lastFailure"
    }

    $hasSuccess = ($text -match '(?i)\bSuccess\b')
    $hasFailure = ($text -match '(?i)\bFailure\b')
    if (-not $hasSuccess -and -not $hasFailure) {
        if ($text -match '(?i)\bNo\s+Auditing\b') {
            return 'No Auditing'
        }

        throw "Unable to infer Success/Failure flags from text output for '$Subcategory'. Raw: $(Get-CondensedText -Value $text)"
    }

    $tokens = @()
    if ($hasSuccess) { $tokens += 'Success' }
    if ($hasFailure) { $tokens += 'Failure' }
    return ($tokens -join ' and ')
}

function Get-AuditPolicyMap {
    $errors = [System.Collections.Generic.List[string]]::new()
    $map = @{}

    try {
        $rows = @(Get-AuditPolicyRows)
        $map = Convert-AuditPolicyRowsToMap -Rows $rows
        if ($map -isnot [System.Collections.IDictionary]) {
            throw "Convert-AuditPolicyRowsToMap returned unexpected type '$(Get-TypeNameOrNull -Value $map)'."
        }
    }
    catch {
        $map = @{}
        $errors.Add("bulk_parse: $(Get-ErrorText -ErrorRecord $_)")
    }

    # Secondary fallback: query each required subcategory individually.
    if ($map.Count -lt $RecommendedAuditSubcategories.Count) {
        foreach ($subcategory in $RecommendedAuditSubcategories.Keys) {
            if ($map.ContainsKey($subcategory)) {
                continue
            }

            try {
                $singleRows = @(Get-AuditPolicyRowsForSubcategory -Subcategory $subcategory)
                $singleMap = Convert-AuditPolicyRowsToMap -Rows $singleRows
                if ($singleMap -isnot [System.Collections.IDictionary]) {
                    throw "Per-subcategory parse returned unexpected type '$(Get-TypeNameOrNull -Value $singleMap)'."
                }

                if ($singleMap.ContainsKey($subcategory)) {
                    $map[$subcategory] = $singleMap[$subcategory]
                }
                else {
                    # Try case-insensitive exact-key recovery.
                    $matchedKey = @($singleMap.Keys | Where-Object { $_ -eq $subcategory } | Select-Object -First 1)[0]
                    if (-not [string]::IsNullOrWhiteSpace($matchedKey)) {
                        $map[$subcategory] = $singleMap[$matchedKey]
                    }
                }
            }
            catch {
                $csvError = Get-ErrorText -ErrorRecord $_
                try {
                    $fallbackSetting = Get-AuditPolicySettingForSubcategoryText -Subcategory $subcategory
                    if (-not [string]::IsNullOrWhiteSpace($fallbackSetting)) {
                        $map[$subcategory] = $fallbackSetting
                    }
                    else {
                        $errors.Add("subcategory:$subcategory csv_error=$csvError text_fallback=empty")
                    }
                }
                catch {
                    $errors.Add("subcategory:$subcategory csv_error=$csvError text_fallback_error=$(Get-ErrorText -ErrorRecord $_)")
                }
            }
        }
    }

    if ($null -eq $map -or $map.Count -eq 0) {
        $joined = if ($errors.Count -gt 0) { $errors -join ' | ' } else { 'unknown cause' }
        throw "Unable to build audit policy map. Details: $joined"
    }

    return $map
}

function Get-AuditPolicyMapRobust {
    $errors = [System.Collections.Generic.List[string]]::new()
    $map = @{}

    foreach ($subcategory in $RecommendedAuditSubcategories.Keys) {
        try {
            $setting = Get-AuditPolicySettingForSubcategoryText -Subcategory $subcategory
            if (-not [string]::IsNullOrWhiteSpace($setting)) {
                $map[$subcategory] = $setting
            }
        }
        catch {
            $errors.Add("text:$subcategory $(Get-ErrorText -ErrorRecord $_)")
        }
    }

    if ($map.Count -lt $RecommendedAuditSubcategories.Count) {
        try {
            $csvMap = Get-AuditPolicyMap
            if ($csvMap -is [System.Collections.IDictionary]) {
                foreach ($key in $csvMap.Keys) {
                    if (-not $map.ContainsKey($key)) {
                        $map[$key] = [string]$csvMap[$key]
                    }
                }
            }
            else {
                $errors.Add("csv:unexpected_map_type $(Get-TypeNameOrNull -Value $csvMap)")
            }
        }
        catch {
            $errors.Add("csv:$(Get-ErrorText -ErrorRecord $_)")
        }
    }

    if ($null -eq $map -or $map.Count -eq 0) {
        $joined = if ($errors.Count -gt 0) { $errors -join ' | ' } else { 'unknown cause' }
        throw "Unable to build audit policy map via text/csv. Details: $joined"
    }

    return $map
}

function Test-BaselineGuardrails {
    $messages = [System.Collections.Generic.List[string]]::new()

    foreach ($logName in $RecommendedEventLogs.Keys) {
        $config = $RecommendedEventLogs[$logName]

        if (-not ($config.ContainsKey('ShouldBeEnabled') -and $config.ContainsKey('MinimumMaximumSizeKB'))) {
            $messages.Add("Event log baseline for '$logName' is missing required keys.")
            continue
        }

        $shouldEnable = [bool]$config.ShouldBeEnabled
        if (-not $AllowDisablingEventLogs -and -not $shouldEnable) {
            $messages.Add("Event log baseline for '$logName' requests disabling the log; blocked by guardrail.")
        }

        $minKb = 0L
        if (-not (Try-ParseInt64 -Value $config.MinimumMaximumSizeKB -Parsed ([ref]$minKb))) {
            $messages.Add("Event log baseline for '$logName' has non-numeric MinimumMaximumSizeKB.")
            continue
        }

        if ($minKb -lt $MinimumAllowedLogSizeKB -or $minKb -gt $MaximumAllowedLogSizeKB) {
            $messages.Add("Event log baseline for '$logName' has out-of-range MinimumMaximumSizeKB=$minKb (allowed $MinimumAllowedLogSizeKB-$MaximumAllowedLogSizeKB).")
        }
    }

    foreach ($subcategory in $RecommendedAuditSubcategories.Keys) {
        $tokens = @($RecommendedAuditSubcategories[$subcategory])
        if ($tokens.Count -eq 0) {
            $messages.Add("Audit baseline for '$subcategory' is empty; blocked by guardrail.")
            continue
        }

        foreach ($token in $tokens) {
            if ($token -ne 'Success' -and $token -ne 'Failure') {
                $messages.Add("Audit baseline for '$subcategory' includes unsupported token '$token'.")
            }
        }
    }

    return [pscustomobject]@{
        IsValid  = ($messages.Count -eq 0)
        Messages = @($messages)
    }
}

function Backup-AuditPolicy {
    $timestamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddHHmmss')
    $backupPath = Join-Path $env:WINDIR ("Temp\auditpol-backup-{0}-{1}.csv" -f $env:COMPUTERNAME, $timestamp)
    $result = Invoke-AuditPol -Arguments @('/backup', "/file:$backupPath")

    if ($result.ExitCode -ne 0) {
        return [pscustomobject]@{
            Success = $false
            Path    = $backupPath
            Message = "auditpol /backup failed (exit $($result.ExitCode)): $($result.Output)"
        }
    }

    return [pscustomobject]@{
        Success = $true
        Path    = $backupPath
        Message = ''
    }
}

function Restore-AuditPolicyFromBackup {
    param([Parameter(Mandatory = $true)][string]$BackupPath)

    if ([string]::IsNullOrWhiteSpace($BackupPath)) {
        return [pscustomobject]@{
            Success = $false
            Message = 'No audit backup path was provided for restore.'
        }
    }

    if (-not (Test-Path -LiteralPath $BackupPath)) {
        return [pscustomobject]@{
            Success = $false
            Message = "Audit backup file not found: $BackupPath"
        }
    }

    $result = Invoke-AuditPol -Arguments @('/restore', "/file:$BackupPath")
    if ($result.ExitCode -ne 0) {
        return [pscustomobject]@{
            Success = $false
            Message = "auditpol /restore failed (exit $($result.ExitCode)): $($result.Output)"
        }
    }

    return [pscustomobject]@{
        Success = $true
        Message = ''
    }
}

function Get-EventLogStateSnapshot {
    param([Parameter(Mandatory = $true)][string[]]$LogNames)

    $snapshot = [System.Collections.Generic.List[object]]::new()
    foreach ($name in ($LogNames | Sort-Object -Unique)) {
        if ([string]::IsNullOrWhiteSpace($name)) {
            continue
        }

        try {
            $log = Get-WinEvent -ListLog $name
            $snapshot.Add([pscustomobject]@{
                    LogName   = $name
                    Readable  = $true
                    IsEnabled = [bool]$log.IsEnabled
                    MaxSizeKB = [int64][math]::Round($log.MaximumSizeInBytes / 1KB)
                    Error     = ''
                })
        }
        catch {
            $snapshot.Add([pscustomobject]@{
                    LogName   = $name
                    Readable  = $false
                    IsEnabled = $null
                    MaxSizeKB = $null
                    Error     = Get-ErrorText -ErrorRecord $_
                })
        }
    }

    return @($snapshot)
}

function Restore-EventLogStateSnapshot {
    param(
        [Parameter(Mandatory = $true)]$Snapshot,
        [Parameter(Mandatory = $true)]$Actions
    )

    $allSuccess = $true
    foreach ($state in @($Snapshot)) {
        if (-not $state.Readable) {
            Add-RemediationAction -Actions $Actions -Area 'Rollback' -Item "$($state.LogName)" -Action 'RestoreEventLogState' -Result 'Failed' -ReasonCode 'ROLLBACK_SNAPSHOT_UNREADABLE' -Detail "Snapshot unreadable: $($state.Error)"
            $allSuccess = $false
            continue
        }

        $enabledValue = if ([bool]$state.IsEnabled) { 'true' } else { 'false' }
        $targetBytes = [int64]$state.MaxSizeKB * 1KB

        try {
            $enableOut = & wevtutil.exe sl $state.LogName "/e:$enabledValue" 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw ($enableOut | Out-String).Trim()
            }

            $sizeOut = & wevtutil.exe sl $state.LogName "/ms:$targetBytes" 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw ($sizeOut | Out-String).Trim()
            }

            $verify = Get-WinEvent -ListLog $state.LogName
            $verifyKb = [int64][math]::Round($verify.MaximumSizeInBytes / 1KB)
            if ([bool]$verify.IsEnabled -ne [bool]$state.IsEnabled) {
                throw "Restore verification failed for enabled state. Expected $($state.IsEnabled), found $($verify.IsEnabled)."
            }

            if ($verifyKb -ne [int64]$state.MaxSizeKB) {
                throw "Restore verification failed for MaxSizeKB. Expected $($state.MaxSizeKB), found $verifyKb."
            }

            Add-RemediationAction -Actions $Actions -Area 'Rollback' -Item "$($state.LogName)" -Action "RestoreEventLog enabled=$enabledValue;maxkb=$($state.MaxSizeKB)" -Result 'Success' -ReasonCode 'ROLLBACK_EVENTLOG_RESTORED'
        }
        catch {
            Add-RemediationAction -Actions $Actions -Area 'Rollback' -Item "$($state.LogName)" -Action "RestoreEventLog enabled=$enabledValue;maxkb=$($state.MaxSizeKB)" -Result 'Failed' -ReasonCode 'ROLLBACK_EVENTLOG_FAILED' -Detail (Get-ErrorText -ErrorRecord $_)
            $allSuccess = $false
        }
    }

    return $allSuccess
}

function Test-LoggingCompliance {
    $findings = [System.Collections.Generic.List[object]]::new()
    Clear-AuditPolicyCategoryTextCache

    foreach ($logName in $RecommendedEventLogs.Keys) {
        try {
            $log = Get-WinEvent -ListLog $logName
            $expected = $RecommendedEventLogs[$logName]
            $currentMaxKB = [math]::Round($log.MaximumSizeInBytes / 1KB)

            if ($log.IsEnabled -ne [bool]$expected.ShouldBeEnabled) {
                Add-Finding -Findings $findings -Area 'EventLog' -Item "$logName Enabled" `
                    -Current $log.IsEnabled -Recommended ([bool]$expected.ShouldBeEnabled) -ReasonCode 'EVLOG_ENABLED_MISMATCH'
            }

            if ($currentMaxKB -lt [int64]$expected.MinimumMaximumSizeKB) {
                Add-Finding -Findings $findings -Area 'EventLog' -Item "$logName MaxSizeKB" `
                    -Current $currentMaxKB -Recommended (">= $([int64]$expected.MinimumMaximumSizeKB)") -ReasonCode 'EVLOG_SIZE_BELOW_MIN'
            }
        }
        catch {
            Add-Finding -Findings $findings -Area 'EventLog' -Item $logName `
                -Current 'Unavailable' -Recommended 'Readable by script account' -ReasonCode 'EVLOG_UNREADABLE'
        }
    }

    foreach ($subcategory in $RecommendedAuditSubcategories.Keys) {
        $required = @($RecommendedAuditSubcategories[$subcategory])
        try {
            $currentString = Get-AuditPolicySettingForSubcategoryText -Subcategory $subcategory
            $currentSet = Normalize-AuditSetting -Setting $currentString
            $missing = @()
            foreach ($token in $required) {
                if (-not (Test-AuditTokenEnabled -CurrentValue $currentSet -Token $token)) {
                    $missing += $token
                }
            }

            if ($missing.Count -gt 0) {
                Add-Finding -Findings $findings -Area 'AuditPolicy' -Item $subcategory `
                    -Current $currentString -Recommended ($required -join ' + ') -ReasonCode 'AUDIT_FLAG_MISSING'
            }
        }
        catch {
            $auditError = Get-ErrorText -ErrorRecord $_ -MaxLength 1200
            Add-Finding -Findings $findings -Area 'AuditPolicy' -Item 'auditpol' `
                -Current ("subcategory=$subcategory $auditError") `
                -Recommended 'Validate auditpol output format/parsing and confirm elevated 64-bit context' `
                -ReasonCode 'AUDIT_READ_ERROR'
            break
        }
    }

    return $findings
}

function Invoke-LoggingRemediation {
    param(
        [Parameter(Mandatory = $true)]$CurrentFindings,
        [Parameter(Mandatory = $true)][bool]$IsSystem,
        [Parameter(Mandatory = $true)][bool]$IsAdmin,
        [Parameter(Mandatory = $true)][bool]$Is64BitProcess
    )

    $actions = [System.Collections.Generic.List[object]]::new()
    $rollbackTriggered = $false
    $rollbackSucceeded = $true
    $failureDetected = $false
    $transactionEnabled = [bool]$TransactionalRemediation

    if ($RequireSystemForRemediation -and -not $IsSystem) {
        Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'ExecutionContext' -Action 'RequireSystem' -Result 'Skipped' -ReasonCode 'GUARDRAIL_REQUIRE_SYSTEM' -Detail 'Remediation skipped: not running as SYSTEM.'
        return [pscustomobject]@{
            Actions           = @($actions)
            RollbackTriggered = $rollbackTriggered
            RollbackSucceeded = $rollbackSucceeded
            FailureDetected   = $failureDetected
        }
    }

    if ($RequireAdminForRemediation -and -not $IsSystem -and -not $IsAdmin) {
        Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'ExecutionContext' -Action 'RequireAdministrator' -Result 'Skipped' -ReasonCode 'GUARDRAIL_REQUIRE_ADMIN' -Detail 'Remediation skipped: process token is not Administrator.'
        return [pscustomobject]@{
            Actions           = @($actions)
            RollbackTriggered = $rollbackTriggered
            RollbackSucceeded = $rollbackSucceeded
            FailureDetected   = $failureDetected
        }
    }

    if ($Require64BitForRemediation -and -not $Is64BitProcess) {
        Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'ExecutionContext' -Action 'Require64Bit' -Result 'Skipped' -ReasonCode 'GUARDRAIL_REQUIRE_64BIT' -Detail 'Remediation skipped: not running in a 64-bit process.'
        return [pscustomobject]@{
            Actions           = @($actions)
            RollbackTriggered = $rollbackTriggered
            RollbackSucceeded = $rollbackSucceeded
            FailureDetected   = $failureDetected
        }
    }

    $baselineValidation = Test-BaselineGuardrails
    if (-not $baselineValidation.IsValid) {
        foreach ($message in $baselineValidation.Messages) {
            Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'Baseline' -Action 'ValidateBaseline' -Result 'Skipped' -ReasonCode 'GUARDRAIL_BASELINE_INVALID' -Detail $message
        }
        return [pscustomobject]@{
            Actions           = @($actions)
            RollbackTriggered = $rollbackTriggered
            RollbackSucceeded = $rollbackSucceeded
            FailureDetected   = $failureDetected
        }
    }

    $eventPlans = [System.Collections.Generic.List[object]]::new()
    $auditPlans = [System.Collections.Generic.List[object]]::new()
    $planKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($finding in $CurrentFindings) {
        if ($finding.Area -eq 'EventLog') {
            if ([string]$finding.Current -eq 'Unavailable') {
                Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipUnreadableEventLog' -Result 'Skipped' -ReasonCode 'EVLOG_UNREADABLE' -Detail 'Event log state unreadable; no blind remediation applied.'
                continue
            }

            if ($finding.Item -match '^(.+?)\s+Enabled$') {
                $logName = $matches[1]
                if (-not $RecommendedEventLogs.ContainsKey($logName)) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipUnknownLog' -Result 'Skipped' -ReasonCode 'GUARDRAIL_UNKNOWN_LOG' -Detail 'Event log not in baseline; remediation skipped.'
                    continue
                }

                $desiredEnabled = [bool]$RecommendedEventLogs[$logName].ShouldBeEnabled
                if (-not $AllowDisablingEventLogs -and -not $desiredEnabled) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'BlockDisableLog' -Result 'Skipped' -ReasonCode 'GUARDRAIL_BLOCK_DISABLE_EVENTLOG' -Detail 'Guardrail prevents disabling event logs.'
                    continue
                }

                $key = "EventEnable::$logName"
                if ($planKeys.Add($key)) {
                    $eventPlans.Add([pscustomobject]@{
                            Type          = 'EnabledState'
                            LogName       = $logName
                            DesiredEnabled = $desiredEnabled
                        })
                }

                continue
            }

            if ($finding.Item -match '^(.+?)\s+MaxSizeKB$') {
                $logName = $matches[1]
                if (-not $RecommendedEventLogs.ContainsKey($logName)) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipUnknownLog' -Result 'Skipped' -ReasonCode 'GUARDRAIL_UNKNOWN_LOG' -Detail 'Event log not in baseline; remediation skipped.'
                    continue
                }

                $minKb = 0L
                if (-not (Try-ParseInt64 -Value $RecommendedEventLogs[$logName].MinimumMaximumSizeKB -Parsed ([ref]$minKb))) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipInvalidTargetSize' -Result 'Skipped' -ReasonCode 'GUARDRAIL_INVALID_TARGET_SIZE' -Detail 'Baseline MinimumMaximumSizeKB is not numeric.'
                    continue
                }

                if ($minKb -lt $MinimumAllowedLogSizeKB -or $minKb -gt $MaximumAllowedLogSizeKB) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipOutOfRangeTargetSize' -Result 'Skipped' -ReasonCode 'GUARDRAIL_TARGET_SIZE_OUT_OF_RANGE' -Detail "Target size $minKb KB is outside allowed range $MinimumAllowedLogSizeKB-$MaximumAllowedLogSizeKB KB."
                    continue
                }

                $key = "EventSize::$logName"
                if ($planKeys.Add($key)) {
                    $eventPlans.Add([pscustomobject]@{
                            Type    = 'Size'
                            LogName = $logName
                            MinKB   = $minKb
                        })
                }

                continue
            }

            Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item [string]$finding.Item -Action 'SkipUnsupportedEventFinding' -Result 'Skipped' -ReasonCode 'GUARDRAIL_UNSUPPORTED_FINDING' -Detail 'Unsupported event log finding shape; no remediation applied.'
            continue
        }

        if ($finding.Area -eq 'AuditPolicy') {
            # Planned below in a separate pass.
            continue
        }
    }

    $auditCheckFailure = @($CurrentFindings | Where-Object { $_.Area -eq 'AuditPolicy' -and $_.Item -eq 'auditpol' })
    if ($auditCheckFailure.Count -gt 0) {
        Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'AuditPolicy' -Action 'SkipAuditWhenUnreadable' -Result 'Skipped' -ReasonCode 'AUDIT_READ_ERROR' -Detail 'Audit policy check failed; audit remediation skipped to avoid blind changes.'
    }
    else {
        foreach ($finding in ($CurrentFindings | Where-Object { $_.Area -eq 'AuditPolicy' })) {
            $subcategory = [string]$finding.Item
            if (-not $RecommendedAuditSubcategories.ContainsKey($subcategory)) {
                Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item $subcategory -Action 'SkipUnknownSubcategory' -Result 'Skipped' -ReasonCode 'GUARDRAIL_UNKNOWN_AUDIT_SUBCATEGORY' -Detail 'Audit subcategory not in baseline; remediation skipped.'
                continue
            }

            if ([string]$finding.Current -eq 'Missing') {
                Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item $subcategory -Action 'SkipMissingSubcategory' -Result 'Skipped' -ReasonCode 'AUDIT_SUBCATEGORY_MISSING' -Detail 'Audit subcategory missing on endpoint; remediation skipped.'
                continue
            }

            $required = @($RecommendedAuditSubcategories[$subcategory])
            $currentSet = Normalize-AuditSetting -Setting ([string]$finding.Current)

            $enableSuccess = ($required -contains 'Success') -and (-not (Test-AuditTokenEnabled -CurrentValue $currentSet -Token 'Success'))
            $enableFailure = ($required -contains 'Failure') -and (-not (Test-AuditTokenEnabled -CurrentValue $currentSet -Token 'Failure'))
            $disableSuccess = $AllowDisablingAuditFlags -and (-not ($required -contains 'Success')) -and (Test-AuditTokenEnabled -CurrentValue $currentSet -Token 'Success')
            $disableFailure = $AllowDisablingAuditFlags -and (-not ($required -contains 'Failure')) -and (Test-AuditTokenEnabled -CurrentValue $currentSet -Token 'Failure')

            if ($enableSuccess -or $enableFailure -or $disableSuccess -or $disableFailure) {
                $key = "Audit::$subcategory"
                if ($planKeys.Add($key)) {
                    $auditPlans.Add([pscustomobject]@{
                            Subcategory   = $subcategory
                            CurrentSetting = [string]$finding.Current
                            EnableSuccess = $enableSuccess
                            EnableFailure = $enableFailure
                            DisableSuccess = $disableSuccess
                            DisableFailure = $disableFailure
                        })
                }
            }
        }
    }

    $plannedCount = $eventPlans.Count + $auditPlans.Count
    if ($plannedCount -gt $MaxRemediationActions) {
        Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'Plan' -Action 'MaxRemediationActions' -Result 'Skipped' -ReasonCode 'GUARDRAIL_MAX_ACTIONS' -Detail "Planned remediation count ($plannedCount) exceeds max allowed ($MaxRemediationActions); run aborted."
        return [pscustomobject]@{
            Actions           = @($actions)
            RollbackTriggered = $rollbackTriggered
            RollbackSucceeded = $rollbackSucceeded
            FailureDetected   = $failureDetected
        }
    }

    $eventSnapshot = @()
    $auditBackupPath = $null

    if ($transactionEnabled -and $RollbackEventLogsOnFailure -and $eventPlans.Count -gt 0) {
        $eventLogNames = @($eventPlans | Select-Object -ExpandProperty LogName -Unique)
        $eventSnapshot = @(Get-EventLogStateSnapshot -LogNames $eventLogNames)
        $unreadableSnapshot = @($eventSnapshot | Where-Object { -not $_.Readable })
        if ($unreadableSnapshot.Count -gt 0) {
            foreach ($entry in $unreadableSnapshot) {
                Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item $entry.LogName -Action 'TransactionSnapshotRequired' -Result 'Skipped' -ReasonCode 'GUARDRAIL_ROLLBACK_SNAPSHOT_REQUIRED' -Detail "Could not capture rollback snapshot: $($entry.Error)"
            }

            return [pscustomobject]@{
                Actions           = @($actions)
                RollbackTriggered = $rollbackTriggered
                RollbackSucceeded = $rollbackSucceeded
                FailureDetected   = $failureDetected
            }
        }
    }

    if ($auditPlans.Count -gt 0 -and $RequireAuditBackupBeforeChanges) {
        $backup = Backup-AuditPolicy
        if (-not $backup.Success) {
            Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item 'AuditPolicy' -Action 'BackupBeforeAuditChanges' -Result 'Skipped' -ReasonCode 'GUARDRAIL_AUDIT_BACKUP_FAILED' -Detail $backup.Message
            if ($transactionEnabled) {
                return [pscustomobject]@{
                    Actions           = @($actions)
                    RollbackTriggered = $rollbackTriggered
                    RollbackSucceeded = $rollbackSucceeded
                    FailureDetected   = $failureDetected
                }
            }

            $auditPlans = [System.Collections.Generic.List[object]]::new()
        }
        else {
            $auditBackupPath = $backup.Path
        }
    }

    $stopFurtherChanges = $false
    foreach ($plan in $eventPlans) {
        if ($stopFurtherChanges) {
            break
        }

        if ($plan.Type -eq 'EnabledState') {
            $targetEnabled = [bool]$plan.DesiredEnabled
            $enabledValue = if ($targetEnabled) { 'true' } else { 'false' }
            try {
                $before = Get-WinEvent -ListLog $plan.LogName
                $beforeEnabled = [bool]$before.IsEnabled
                $beforeLabel = if ($beforeEnabled) { 'true' } else { 'false' }

                if ($beforeEnabled -eq $targetEnabled) {
                    Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) Enabled" -Action "SetEnabled=$enabledValue" -Result 'Skipped' -ReasonCode 'NO_CHANGE_NEEDED' -Before $beforeLabel -After $beforeLabel -Detail 'Already at desired enabled state.'
                    continue
                }

                $output = & wevtutil.exe sl $plan.LogName "/e:$enabledValue" 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw ($output | Out-String).Trim()
                }

                $after = Invoke-WithRetry -Operation "Verify event log enabled state for $($plan.LogName)" `
                    -MaxAttempts $VerificationMaxAttempts -DelayMs $VerificationRetryDelayMs -ScriptBlock {
                        $candidate = Get-WinEvent -ListLog $plan.LogName
                        if ([bool]$candidate.IsEnabled -ne $targetEnabled) {
                            throw "Verification pending: expected enabled state '$targetEnabled', found '$([bool]$candidate.IsEnabled)'."
                        }

                        return $candidate
                    }
                $afterEnabled = [bool]$after.IsEnabled
                $afterLabel = if ($afterEnabled) { 'true' } else { 'false' }

                Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) Enabled" -Action "SetEnabled=$enabledValue" -Result 'Success' -ReasonCode 'EVLOG_ENABLED_REMEDIATED' -Before $beforeLabel -After $afterLabel
            }
            catch {
                Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) Enabled" -Action "SetEnabled=$enabledValue" -Result 'Failed' -ReasonCode 'EVLOG_REMEDIATION_FAILED' -Detail (Get-ErrorText -ErrorRecord $_)
                $failureDetected = $true
                if ($transactionEnabled) {
                    $stopFurtherChanges = $true
                }
            }

            continue
        }

        if ($stopFurtherChanges) {
            break
        }

        if ($plan.Type -eq 'Size') {
            try {
                $before = Get-WinEvent -ListLog $plan.LogName
                $beforeKb = [int64][math]::Round($before.MaximumSizeInBytes / 1KB)
                $targetKb = if ($AllowLogSizeDecrease) { [int64]$plan.MinKB } else { [int64][math]::Max($beforeKb, $plan.MinKB) }
                $beforeLabel = [string]$beforeKb

                if ($targetKb -eq $beforeKb) {
                    Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) MaxSizeKB" -Action "SetMaxSizeKB=$targetKb" -Result 'Skipped' -ReasonCode 'NO_CHANGE_NEEDED' -Before $beforeLabel -After $beforeLabel -Detail 'Current size already at desired target.'
                    continue
                }

                if (-not $AllowLogSizeDecrease -and $targetKb -lt $beforeKb) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item "$($plan.LogName) MaxSizeKB" -Action 'BlockLogShrink' -Result 'Skipped' -ReasonCode 'GUARDRAIL_BLOCK_LOG_SHRINK' -Before $beforeLabel -After ([string]$targetKb) -Detail 'Guardrail prevents reducing event log max size.'
                    continue
                }

                if ($targetKb -gt $MaximumAllowedLogSizeKB) {
                    Add-RemediationAction -Actions $actions -Area 'Guardrail' -Item "$($plan.LogName) MaxSizeKB" -Action 'BlockOversizedLogTarget' -Result 'Skipped' -ReasonCode 'GUARDRAIL_TARGET_SIZE_OUT_OF_RANGE' -Before $beforeLabel -After ([string]$targetKb) -Detail "Target size $targetKb KB exceeds max allowed $MaximumAllowedLogSizeKB KB."
                    continue
                }

                $targetBytes = [int64]$targetKb * 1KB
                $output = & wevtutil.exe sl $plan.LogName "/ms:$targetBytes" 2>&1
                if ($LASTEXITCODE -ne 0) {
                    throw ($output | Out-String).Trim()
                }

                $after = Invoke-WithRetry -Operation "Verify event log max size for $($plan.LogName)" `
                    -MaxAttempts $VerificationMaxAttempts -DelayMs $VerificationRetryDelayMs -ScriptBlock {
                        $candidate = Get-WinEvent -ListLog $plan.LogName
                        $candidateKb = [int64][math]::Round($candidate.MaximumSizeInBytes / 1KB)

                        if ($targetKb -gt $beforeKb -and $candidateKb -lt $targetKb) {
                            throw "Verification pending: expected at least $targetKb KB, found $candidateKb KB."
                        }

                        if ($targetKb -lt $beforeKb -and $candidateKb -gt $beforeKb) {
                            throw "Verification pending: expected decrease from $beforeKb KB, found $candidateKb KB."
                        }

                        return $candidate
                    }
                $afterKb = [int64][math]::Round($after.MaximumSizeInBytes / 1KB)

                Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) MaxSizeKB" -Action "SetMaxSizeKB=$targetKb" -Result 'Success' -ReasonCode 'EVLOG_SIZE_REMEDIATED' -Before $beforeLabel -After ([string]$afterKb)
            }
            catch {
                Add-RemediationAction -Actions $actions -Area 'EventLog' -Item "$($plan.LogName) MaxSizeKB" -Action "SetMaxSizeKB=$($plan.MinKB)" -Result 'Failed' -ReasonCode 'EVLOG_REMEDIATION_FAILED' -Detail (Get-ErrorText -ErrorRecord $_)
                $failureDetected = $true
                if ($transactionEnabled) {
                    $stopFurtherChanges = $true
                }
            }

            continue
        }
    }

    foreach ($plan in $auditPlans) {
        if ($stopFurtherChanges) {
            break
        }

        $args = [System.Collections.Generic.List[string]]::new()
        [void]$args.Add('/set')
        [void]$args.Add("/subcategory:$($plan.Subcategory)")

        if ($plan.EnableSuccess) {
            [void]$args.Add('/success:enable')
        }
        elseif ($plan.DisableSuccess) {
            [void]$args.Add('/success:disable')
        }

        if ($plan.EnableFailure) {
            [void]$args.Add('/failure:enable')
        }
        elseif ($plan.DisableFailure) {
            [void]$args.Add('/failure:disable')
        }

        if ($args.Count -le 2) {
            Add-RemediationAction -Actions $actions -Area 'AuditPolicy' -Item $plan.Subcategory -Action 'NoOp' -Result 'Skipped' -ReasonCode 'NO_CHANGE_NEEDED' -Before ([string]$plan.CurrentSetting) -After ([string]$plan.CurrentSetting) -Detail 'No audit flag changes required.'
            continue
        }

        $actionLabelParts = [System.Collections.Generic.List[string]]::new()
        if ($plan.EnableSuccess) { [void]$actionLabelParts.Add('Success=enable') }
        if ($plan.DisableSuccess) { [void]$actionLabelParts.Add('Success=disable') }
        if ($plan.EnableFailure) { [void]$actionLabelParts.Add('Failure=enable') }
        if ($plan.DisableFailure) { [void]$actionLabelParts.Add('Failure=disable') }
        $actionLabel = ($actionLabelParts -join ';')

        try {
            $beforeSetting = [string]$plan.CurrentSetting
            if ([string]::IsNullOrWhiteSpace($beforeSetting)) {
                $beforeSetting = Get-AuditPolicySettingForSubcategoryText -Subcategory $plan.Subcategory
            }

            $setResult = Invoke-AuditPol -Arguments $args
            if ($setResult.ExitCode -ne 0) {
                throw "exit $($setResult.ExitCode): $(Get-CondensedText -Value $setResult.Output)"
            }

            $verifySetting = Invoke-WithRetry -Operation "Verify audit policy for $($plan.Subcategory)" `
                -MaxAttempts $VerificationMaxAttempts -DelayMs $VerificationRetryDelayMs -ScriptBlock {
                    Clear-AuditPolicyCategoryTextCache
                    $candidateSetting = Get-AuditPolicySettingForSubcategoryText -Subcategory $plan.Subcategory
                    $candidateSet = Normalize-AuditSetting -Setting $candidateSetting
                    if ($plan.EnableSuccess -and -not (Test-AuditTokenEnabled -CurrentValue $candidateSet -Token 'Success')) {
                        throw 'Verification pending: Success auditing still not enabled.'
                    }

                    if ($plan.DisableSuccess -and (Test-AuditTokenEnabled -CurrentValue $candidateSet -Token 'Success')) {
                        throw 'Verification pending: Success auditing still not disabled.'
                    }

                    if ($plan.EnableFailure -and -not (Test-AuditTokenEnabled -CurrentValue $candidateSet -Token 'Failure')) {
                        throw 'Verification pending: Failure auditing still not enabled.'
                    }

                    if ($plan.DisableFailure -and (Test-AuditTokenEnabled -CurrentValue $candidateSet -Token 'Failure')) {
                        throw 'Verification pending: Failure auditing still not disabled.'
                    }

                    return [string]$candidateSetting
                }

            Add-RemediationAction -Actions $actions -Area 'AuditPolicy' -Item $plan.Subcategory -Action $actionLabel -Result 'Success' -ReasonCode 'AUDIT_FLAG_REMEDIATED' -Before ([string]$beforeSetting) -After ([string]$verifySetting)
        }
        catch {
            Add-RemediationAction -Actions $actions -Area 'AuditPolicy' -Item $plan.Subcategory -Action $actionLabel -Result 'Failed' -ReasonCode 'AUDIT_REMEDIATION_FAILED' -Before ([string]$plan.CurrentSetting) -Detail (Get-ErrorText -ErrorRecord $_)
            $failureDetected = $true
            if ($transactionEnabled) {
                $stopFurtherChanges = $true
            }
        }
    }

    if ($transactionEnabled -and $failureDetected) {
        $rollbackTriggered = $true
        Add-RemediationAction -Actions $actions -Area 'Rollback' -Item 'Transaction' -Action 'TriggerRollback' -Result 'Failed' -ReasonCode 'ROLLBACK_TRIGGERED' -Detail 'A remediation step failed; starting rollback.'

        if ($RollbackEventLogsOnFailure -and $eventSnapshot.Count -gt 0) {
            $eventRollbackSuccess = Restore-EventLogStateSnapshot -Snapshot $eventSnapshot -Actions $actions
            if (-not $eventRollbackSuccess) {
                $rollbackSucceeded = $false
            }
        }

        if ($RollbackAuditPolicyOnFailure -and -not [string]::IsNullOrWhiteSpace($auditBackupPath)) {
            $auditRestore = Restore-AuditPolicyFromBackup -BackupPath $auditBackupPath
            if ($auditRestore.Success) {
                Add-RemediationAction -Actions $actions -Area 'Rollback' -Item 'AuditPolicy' -Action 'RestoreFromBackup' -Result 'Success' -ReasonCode 'ROLLBACK_AUDIT_RESTORED'
            }
            else {
                Add-RemediationAction -Actions $actions -Area 'Rollback' -Item 'AuditPolicy' -Action 'RestoreFromBackup' -Result 'Failed' -ReasonCode 'ROLLBACK_AUDIT_FAILED' -Detail $auditRestore.Message
                $rollbackSucceeded = $false
            }
        }

        if ($rollbackSucceeded) {
            Add-RemediationAction -Actions $actions -Area 'Rollback' -Item 'Transaction' -Action 'RollbackComplete' -Result 'Success' -ReasonCode 'ROLLBACK_COMPLETED'
        }
        else {
            Add-RemediationAction -Actions $actions -Area 'Rollback' -Item 'Transaction' -Action 'RollbackComplete' -Result 'Failed' -ReasonCode 'ROLLBACK_FAILED' -Detail 'Rollback completed with one or more failures.'
        }
    }

    return [pscustomobject]@{
        Actions           = @($actions)
        RollbackTriggered = $rollbackTriggered
        RollbackSucceeded = $rollbackSucceeded
        FailureDetected   = $failureDetected
    }
}

function Get-ValidatedFindings {
    param($Findings)

    $validated = [System.Collections.Generic.List[object]]::new()
    foreach ($candidate in @($Findings)) {
        if ($null -eq $candidate) {
            continue
        }

        try {
            $areaProp = $candidate.PSObject.Properties['Area']
            $itemProp = $candidate.PSObject.Properties['Item']
            if ($null -eq $areaProp -or $null -eq $itemProp) {
                continue
            }

            $areaValue = [string]$areaProp.Value
            $itemValue = [string]$itemProp.Value
            if ([string]::IsNullOrWhiteSpace($areaValue) -or [string]::IsNullOrWhiteSpace($itemValue)) {
                continue
            }

            $currentValue = ''
            $recommendedValue = ''
            $reasonCodeValue = 'NONCOMPLIANT_UNSPECIFIED'
            if ($candidate.PSObject.Properties['Current']) {
                $currentValue = [string]$candidate.Current
            }

            if ($candidate.PSObject.Properties['Recommended']) {
                $recommendedValue = [string]$candidate.Recommended
            }

            if ($candidate.PSObject.Properties['ReasonCode'] -and -not [string]::IsNullOrWhiteSpace([string]$candidate.ReasonCode)) {
                $reasonCodeValue = [string]$candidate.ReasonCode
            }

            [void]$validated.Add([pscustomobject]@{
                    Area        = $areaValue.Trim()
                    Item        = $itemValue.Trim()
                    Current     = $currentValue
                    Recommended = $recommendedValue
                    ReasonCode  = $reasonCodeValue
                })
        }
        catch {
            continue
        }
    }

    return @($validated)
}

function New-ComplianceResult {
    param(
        [Parameter(Mandatory = $true)]$Findings,
        [Parameter(Mandatory = $true)][int]$TotalChecks,
        [Parameter(Mandatory = $true)][int]$DetailLimit
    )

    if ($DetailLimit -lt 0) {
        $DetailLimit = 0
    }

    $findingsArray = @(Get-ValidatedFindings -Findings $Findings)
    $failedCount = [int](($findingsArray | Measure-Object).Count)

    $areaCounts = @{}
    foreach ($group in ($findingsArray | Group-Object -Property Area)) {
        $areaCounts[$group.Name] = $group.Count
    }

    $detail = @($findingsArray | Sort-Object Area, Item | Select-Object -First $DetailLimit)
    $truncatedCount = [Math]::Max(0, $failedCount - $detail.Count)
    $status = if ($failedCount -eq 0) { 'Compliant' } else { 'NonCompliant' }

    return [pscustomobject]@{
        Status            = $status
        TotalChecks       = $TotalChecks
        FailedChecks      = $failedCount
        PassedChecks      = [Math]::Max(0, $TotalChecks - $failedCount)
        AreaCounts        = $areaCounts
        FindingsShown     = $detail.Count
        FindingsTruncated = $truncatedCount
        Findings          = $detail
    }
}

function New-RemediationResult {
    param(
        [Parameter(Mandatory = $true)]$Actions,
        [Parameter(Mandatory = $true)][int]$DetailLimit,
        [bool]$RollbackTriggered = $false,
        [bool]$RollbackSucceeded = $true,
        [bool]$FailureDetected = $false
    )

    if ($DetailLimit -lt 0) {
        $DetailLimit = 0
    }

    $attempted = @($Actions).Count
    $succeeded = @($Actions | Where-Object { $_.Result -eq 'Success' }).Count
    $failed = @($Actions | Where-Object { $_.Result -eq 'Failed' })
    $skipped = @($Actions | Where-Object { $_.Result -eq 'Skipped' })
    $issues = @($Actions | Where-Object { $_.Result -ne 'Success' })
    $issueDetail = @($issues | Select-Object -First $DetailLimit)
    $issueTruncated = [Math]::Max(0, $issues.Count - $issueDetail.Count)

    return [pscustomobject]@{
        Attempted       = $attempted
        Succeeded       = $succeeded
        Failed          = $failed.Count
        Skipped         = $skipped.Count
        IssuesShown     = $issueDetail.Count
        IssuesTruncated = $issueTruncated
        IssueActions    = $issueDetail
        FailureDetected = $FailureDetected
        RollbackTriggered = $RollbackTriggered
        RollbackSucceeded = $RollbackSucceeded
    }
}

function Write-ComplianceOutput {
    param(
        [Parameter(Mandatory = $true)][string]$Stage,
        [Parameter(Mandatory = $true)]$Result
    )

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    $eventLogCount = if ($Result.AreaCounts.ContainsKey('EventLog')) { $Result.AreaCounts['EventLog'] } else { 0 }
    $auditCount = if ($Result.AreaCounts.ContainsKey('AuditPolicy')) { $Result.AreaCounts['AuditPolicy'] } else { 0 }

    Write-Host ("AUDIT_CHECK_{0} status={1} failed={2} passed={3} total={4} eventlog={5} audit={6} shown={7} truncated={8}" -f `
            $Stage, $Result.Status, $Result.FailedChecks, $Result.PassedChecks, $Result.TotalChecks, `
            $eventLogCount, $auditCount, $Result.FindingsShown, $Result.FindingsTruncated)

    foreach ($finding in $Result.Findings) {
        $reasonCode = if ($finding.PSObject.Properties['ReasonCode']) { [string]$finding.ReasonCode } else { 'NONCOMPLIANT_UNSPECIFIED' }
        Write-Host ("AUDIT_CHECK_{0}_DETAIL area={1} item={2} current={3} recommended={4} reason={5}" -f `
                $Stage, $finding.Area, $finding.Item, $finding.Current, $finding.Recommended, $reasonCode)
    }
}

function Write-RemediationOutput {
    param([Parameter(Mandatory = $true)]$RemediationResult)

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    Write-Host ("AUDIT_REMEDIATE attempted={0} succeeded={1} failed={2} skipped={3} issues_shown={4} issues_truncated={5}" -f `
            $RemediationResult.Attempted, $RemediationResult.Succeeded, $RemediationResult.Failed, $RemediationResult.Skipped, `
            $RemediationResult.IssuesShown, $RemediationResult.IssuesTruncated)
    Write-Host ("AUDIT_REMEDIATE_TRANSACTION failure_detected={0} rollback_triggered={1} rollback_succeeded={2}" -f `
            $RemediationResult.FailureDetected, $RemediationResult.RollbackTriggered, $RemediationResult.RollbackSucceeded)

    foreach ($issue in $RemediationResult.IssueActions) {
        $reasonCode = if ($issue.PSObject.Properties['ReasonCode']) { [string]$issue.ReasonCode } else { 'UNSPECIFIED' }
        $beforeValue = if ($issue.PSObject.Properties['Before']) { [string]$issue.Before } else { '' }
        $afterValue = if ($issue.PSObject.Properties['After']) { [string]$issue.After } else { '' }
        Write-Host ("AUDIT_REMEDIATE_ISSUE result={0} area={1} item={2} action={3} reason={4} before={5} after={6} detail={7}" -f `
                $issue.Result, $issue.Area, $issue.Item, $issue.Action, $reasonCode, $beforeValue, $afterValue, $issue.Detail)
    }
}

function New-ChangeSetResult {
    param(
        [Parameter(Mandatory = $true)]$Actions,
        [Parameter(Mandatory = $true)][int]$DetailLimit
    )

    if ($DetailLimit -lt 0) {
        $DetailLimit = 0
    }

    $changed = @($Actions | Where-Object {
            $_.Result -eq 'Success' -and
            ($_.Area -eq 'EventLog' -or $_.Area -eq 'AuditPolicy') -and
            $_.Action -ne 'NoOp'
        })

    $detail = @($changed | Sort-Object Area, Item, Action | Select-Object -First $DetailLimit)
    $truncated = [Math]::Max(0, $changed.Count - $detail.Count)

    return [pscustomobject]@{
        ChangedCount     = $changed.Count
        ChangedShown     = $detail.Count
        ChangedTruncated = $truncated
        ChangedItems     = $detail
    }
}

function Write-ChangeOutput {
    param([Parameter(Mandatory = $true)]$ChangeSet)

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    Write-Host ("AUDIT_CHANGES changed={0} shown={1} truncated={2}" -f `
            $ChangeSet.ChangedCount, $ChangeSet.ChangedShown, $ChangeSet.ChangedTruncated)

    foreach ($change in $ChangeSet.ChangedItems) {
        $reasonCode = if ($change.PSObject.Properties['ReasonCode']) { [string]$change.ReasonCode } else { 'CHANGE_APPLIED' }
        $beforeValue = if ($change.PSObject.Properties['Before']) { [string]$change.Before } else { '' }
        $afterValue = if ($change.PSObject.Properties['After']) { [string]$change.After } else { '' }
        Write-Host ("AUDIT_CHANGE_DETAIL area={0} item={1} action={2} reason={3} before={4} after={5}" -f `
                $change.Area, $change.Item, $change.Action, $reasonCode, $beforeValue, $afterValue)
    }
}

function Write-RollupOutput {
    param(
        [Parameter(Mandatory = $true)]$PreResult,
        [Parameter(Mandatory = $true)]$RemediationResult,
        [Parameter(Mandatory = $true)]$PostResult,
        [Parameter(Mandatory = $true)]$ChangeSet,
        [Parameter(Mandatory = $true)][int]$FixedChecks
    )

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    $outcome = if ($PostResult.FailedChecks -eq 0 -and (-not $RemediationResult.RollbackTriggered -or $RemediationResult.RollbackSucceeded)) { 'Success' } else { 'Failed' }
    Write-Host ("AUDIT_ROLLUP computer={0} outcome={1} pre_status={2} pre_failed={3} rem_attempted={4} rem_succeeded={5} rem_failed={6} rem_skipped={7} changed={8} post_status={9} post_failed={10} fixed_checks={11} rollback_triggered={12} rollback_succeeded={13}" -f `
            $env:COMPUTERNAME, $outcome, $PreResult.Status, $PreResult.FailedChecks, `
            $RemediationResult.Attempted, $RemediationResult.Succeeded, $RemediationResult.Failed, $RemediationResult.Skipped, `
            $ChangeSet.ChangedCount, $PostResult.Status, $PostResult.FailedChecks, $FixedChecks, `
            $RemediationResult.RollbackTriggered, $RemediationResult.RollbackSucceeded)
}

function Write-FleetSummaryOutput {
    param(
        [Parameter(Mandatory = $true)]$PreResult,
        [Parameter(Mandatory = $true)]$PostResult,
        [Parameter(Mandatory = $true)]$RemediationResult,
        [Parameter(Mandatory = $true)]$ChangeSet,
        [Parameter(Mandatory = $true)][int]$FixedChecks
    )

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    $outcome = if ($PostResult.FailedChecks -eq 0 -and (-not $RemediationResult.RollbackTriggered -or $RemediationResult.RollbackSucceeded)) { 'Success' } else { 'Failed' }
    Write-Host ("AUDIT_FLEET_SUMMARY computer={0} outcome={1} total={2} active_before={3} remediated={4} active_now={5} pre_failed={6} post_failed={7} rem_attempted={8} rem_succeeded={9} rem_failed={10} rem_skipped={11} changed={12}" -f `
            $env:COMPUTERNAME, $outcome, $PreResult.TotalChecks, $PreResult.PassedChecks, $FixedChecks, $PostResult.PassedChecks, `
            $PreResult.FailedChecks, $PostResult.FailedChecks, $RemediationResult.Attempted, $RemediationResult.Succeeded, `
            $RemediationResult.Failed, $RemediationResult.Skipped, $ChangeSet.ChangedCount)
}

function Write-ToplineOutput {
    param(
        [Parameter(Mandatory = $true)]$PreResult,
        [Parameter(Mandatory = $true)]$PostResult,
        [Parameter(Mandatory = $true)][int]$FixedChecks,
        [Parameter(Mandatory = $true)]$ChangeSet
    )

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    Write-Host ("AUDIT_TOPLINE policies_active_before={0} policies_remediated={1} policies_active_now={2} total_policies={3} changed_settings={4}" -f `
            $PreResult.PassedChecks, $FixedChecks, $PostResult.PassedChecks, $PreResult.TotalChecks, $ChangeSet.ChangedCount)
}

function Write-ContextOutput {
    param(
        [Parameter(Mandatory = $true)][string]$Identity,
        [Parameter(Mandatory = $true)][bool]$IsSystem,
        [Parameter(Mandatory = $true)][bool]$IsAdmin,
        [Parameter(Mandatory = $true)][bool]$Is64BitProcess,
        [Parameter(Mandatory = $true)][string]$PowerShellVersion,
        [Parameter(Mandatory = $true)][string]$AuditPolPath,
        [Parameter(Mandatory = $true)]$PrivilegeResults,
        [Parameter(Mandatory = $true)]$BaselineMetadata
    )

    if ($OutputMode -ne 'Text' -and $OutputMode -ne 'Both') {
        return
    }

    Write-Host ("AUDIT_CHECK_CONTEXT computer={0} user={1} is_system={2} is_admin={3} process_arch={4} is_64bit={5} ps_version={6} auditpol_path={7} script_version={8}" -f `
            $env:COMPUTERNAME, $Identity, $IsSystem, $IsAdmin, $env:PROCESSOR_ARCHITECTURE, $Is64BitProcess, $PowerShellVersion, $AuditPolPath, $ScriptVersion)
    Write-Host ("AUDIT_GUARDRAILS require_system={0} require_admin={1} require_64bit={2} max_actions={3} block_disable_eventlog={4} block_log_shrink={5} block_disable_audit={6} transactional={7} failfast_on_rollback={8}" -f `
            $RequireSystemForRemediation, $RequireAdminForRemediation, $Require64BitForRemediation, $MaxRemediationActions, `
            (-not $AllowDisablingEventLogs), (-not $AllowLogSizeDecrease), (-not $AllowDisablingAuditFlags), $TransactionalRemediation, $FailFastOnRollback)
    Write-Host ("AUDIT_BASELINE id={0} version={1} hash={2}" -f `
            $BaselineMetadata.Id, $BaselineMetadata.Version, $BaselineMetadata.Hash)
    Write-Host ("AUDIT_MODE auto_remediate={0} strict_report_only={1}" -f $AutoRemediate, $StrictReportOnlyMode)

    if ($PrivilegeResults.Count -gt 0) {
        $enabled = @($PrivilegeResults | Where-Object { $_.Enabled }).Count
        $failed = @($PrivilegeResults | Where-Object { -not $_.Enabled }).Count
        $details = @($PrivilegeResults | ForEach-Object {
                if ($_.Enabled) {
                    "$($_.Name):Enabled"
                }
                else {
                    "$($_.Name):Failed($(Get-CondensedText -Value $_.Message -MaxLength 80))"
                }
            }) -join ';'
        Write-Host ("AUDIT_PRIVILEGES enabled={0} failed={1} details={2}" -f $enabled, $failed, $details)
    }
}

$totalChecks = ($RecommendedEventLogs.Count * 2) + $RecommendedAuditSubcategories.Count
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
$isSystem = ($identity -eq 'NT AUTHORITY\SYSTEM')
$isAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$is64BitProcess = [Environment]::Is64BitProcess
$psVersion = $PSVersionTable.PSVersion.ToString()
$auditPolPath = Get-AuditPolPath
$baselineMetadata = Get-BaselineMetadata
$privilegeResults = @()

if ($isSystem -or $isAdmin) {
    $privilegeResults = @(Ensure-AuditPrivileges)
}

$preFindings = @(Test-LoggingCompliance)
$preResult = New-ComplianceResult -Findings $preFindings -TotalChecks $totalChecks -DetailLimit $MaxDetailedFindings

$actionBuffer = [System.Collections.Generic.List[object]]::new()
$rollbackTriggered = $false
$rollbackSucceeded = $true
$remediationFailureDetected = $false
if ($preResult.FailedChecks -gt 0) {
    if ($StrictReportOnlyMode) {
        Add-RemediationAction -Actions $actionBuffer -Area 'Guardrail' -Item 'ExecutionMode' -Action 'ReportOnlyMode' -Result 'Skipped' `
            -ReasonCode 'MODE_REPORT_ONLY' -Detail 'Strict report-only mode is enabled; remediation was intentionally skipped.'
    }
    elseif ($AutoRemediate) {
        $remediationExecution = Invoke-LoggingRemediation -CurrentFindings $preFindings -IsSystem $isSystem -IsAdmin $isAdmin -Is64BitProcess $is64BitProcess
        foreach ($action in @($remediationExecution.Actions)) {
            [void]$actionBuffer.Add($action)
        }

        $rollbackTriggered = [bool]$remediationExecution.RollbackTriggered
        $rollbackSucceeded = [bool]$remediationExecution.RollbackSucceeded
        $remediationFailureDetected = [bool]$remediationExecution.FailureDetected
    }
}

$actions = @($actionBuffer)

$remediationResult = New-RemediationResult -Actions $actions -DetailLimit $MaxActionDetails `
    -RollbackTriggered:$rollbackTriggered -RollbackSucceeded:$rollbackSucceeded -FailureDetected:$remediationFailureDetected

$postFindings = @(Test-LoggingCompliance)
$postResult = New-ComplianceResult -Findings $postFindings -TotalChecks $totalChecks -DetailLimit $MaxDetailedFindings

$fixedChecks = [Math]::Max(0, ([int]$preResult.FailedChecks) - ([int]$postResult.FailedChecks))
$changeSet = New-ChangeSetResult -Actions $actions -DetailLimit $MaxActionDetails

if ($OutputMode -eq 'Text' -or $OutputMode -eq 'Both') {
    Write-ToplineOutput -PreResult $preResult -PostResult $postResult -FixedChecks $fixedChecks -ChangeSet $changeSet
    Write-ContextOutput -Identity $identity -IsSystem:$isSystem -IsAdmin:$isAdmin -Is64BitProcess:$is64BitProcess `
        -PowerShellVersion $psVersion -AuditPolPath $auditPolPath -PrivilegeResults $privilegeResults -BaselineMetadata $baselineMetadata
    Write-ComplianceOutput -Stage 'PRE' -Result $preResult
    Write-RemediationOutput -RemediationResult $remediationResult
    Write-ComplianceOutput -Stage 'POST' -Result $postResult
    Write-ChangeOutput -ChangeSet $changeSet
    Write-Host ("AUDIT_REMEDIATE_RESULT fixed_checks={0} remaining_noncompliant={1}" -f `
            $fixedChecks, $postResult.FailedChecks)
    Write-RollupOutput -PreResult $preResult -RemediationResult $remediationResult -PostResult $postResult -ChangeSet $changeSet -FixedChecks $fixedChecks
    Write-FleetSummaryOutput -PreResult $preResult -PostResult $postResult -RemediationResult $remediationResult -ChangeSet $changeSet -FixedChecks $fixedChecks
}

if ($OutputMode -eq 'Json' -or $OutputMode -eq 'Both') {
    $rollupOutcome = if ($postResult.FailedChecks -eq 0 -and (-not $remediationResult.RollbackTriggered -or $remediationResult.RollbackSucceeded)) { 'Success' } else { 'Failed' }
    $topline = [pscustomobject]@{
        ActiveBefore   = $preResult.PassedChecks
        Remediated     = $fixedChecks
        ActiveNow      = $postResult.PassedChecks
        TotalPolicies  = $preResult.TotalChecks
        ChangedSettings = $changeSet.ChangedCount
    }
    $rollup = [pscustomobject]@{
        Computer         = $env:COMPUTERNAME
        Outcome          = $rollupOutcome
        PreStatus        = $preResult.Status
        PreFailed        = $preResult.FailedChecks
        RemAttempted     = $remediationResult.Attempted
        RemSucceeded     = $remediationResult.Succeeded
        RemFailed        = $remediationResult.Failed
        RemSkipped       = $remediationResult.Skipped
        Changed          = $changeSet.ChangedCount
        PostStatus       = $postResult.Status
        PostFailed       = $postResult.FailedChecks
        FixedChecks      = $fixedChecks
        RollbackTriggered = $remediationResult.RollbackTriggered
        RollbackSucceeded = $remediationResult.RollbackSucceeded
    }
    $fleetSummary = [pscustomobject]@{
        Computer      = $env:COMPUTERNAME
        Outcome       = $rollupOutcome
        TotalPolicies = $preResult.TotalChecks
        ActiveBefore  = $preResult.PassedChecks
        Remediated    = $fixedChecks
        ActiveNow     = $postResult.PassedChecks
        PreFailed     = $preResult.FailedChecks
        PostFailed    = $postResult.FailedChecks
        RemAttempted  = $remediationResult.Attempted
        RemSucceeded  = $remediationResult.Succeeded
        RemFailed     = $remediationResult.Failed
        RemSkipped    = $remediationResult.Skipped
        Changed       = $changeSet.ChangedCount
    }

    $payload = [pscustomobject]@{
        TimestampUtc    = (Get-Date).ToUniversalTime().ToString('o')
        ComputerName    = $env:COMPUTERNAME
        Identity        = $identity
        IsSystem        = $isSystem
        IsAdmin         = $isAdmin
        Is64BitProcess  = $is64BitProcess
        ScriptVersion   = $ScriptVersion
        PowerShellVersion = $psVersion
        AuditPolPath    = $auditPolPath
        Baseline        = $baselineMetadata
        Mode            = [pscustomobject]@{
            AutoRemediate    = $AutoRemediate
            StrictReportOnly = $StrictReportOnlyMode
        }
        Verification    = [pscustomobject]@{
            MaxAttempts = $VerificationMaxAttempts
            RetryDelayMs = $VerificationRetryDelayMs
        }
        Privileges      = @($privilegeResults)
        Guardrails      = [pscustomobject]@{
            RequireSystemForRemediation = $RequireSystemForRemediation
            RequireAdminForRemediation  = $RequireAdminForRemediation
            Require64BitForRemediation  = $Require64BitForRemediation
            MaxRemediationActions       = $MaxRemediationActions
            TransactionalRemediation    = $TransactionalRemediation
            FailFastOnRollback          = $FailFastOnRollback
            RollbackEventLogsOnFailure  = $RollbackEventLogsOnFailure
            RollbackAuditPolicyOnFailure = $RollbackAuditPolicyOnFailure
            BlockDisableEventLog        = (-not $AllowDisablingEventLogs)
            BlockLogShrink              = (-not $AllowLogSizeDecrease)
            BlockDisableAuditFlags      = (-not $AllowDisablingAuditFlags)
            RequireAuditBackup          = $RequireAuditBackupBeforeChanges
        }
        Topline         = $topline
        Precheck        = $preResult
        Remediation     = $remediationResult
        Changes         = $changeSet
        FixedChecks     = $fixedChecks
        Postcheck       = $postResult
        Rollup          = $rollup
        FleetSummary    = $fleetSummary
    }

    Write-Host ("AUDIT_CHECK_JSON {0}" -f ($payload | ConvertTo-Json -Depth 10 -Compress))
}

if ($FailFastOnRollback -and $remediationResult.RollbackTriggered) {
    exit 1
}

if ($ExitIfStillNonCompliant -and $postResult.FailedChecks -gt 0) {
    exit 1
}

exit 0
