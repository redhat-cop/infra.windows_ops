[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-Service', Justification = 'Scoped stopped-service fixture; no native service is modified.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Test-Path', Justification = 'Scoped absent-printer-registry provider fixture; no registry writes occur.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-CimInstance',
    Justification = 'Script-scoped provider double exercises actual production enumeration without native volume or policy writes.')]
[CmdletBinding()]
param([string]$ReadProbeScript, [string]$VolumesScript, [string]$PolicyWriterScript, [string]$PrinterScript)
$ErrorActionPreference = 'Stop'
$runner = $Ansible
$cases = @()
# Invoke the real production readers with provider fixtures. No volume is mounted,
# formatted or converted. Enumeration scope and source exceptions are exercised.
function Get-CimInstance {
    param($Namespace,
        $ClassName,
        $Filter) if ($Filter) {
        return @($script:volumes |
                Where-Object DriveType -EQ 3)
    }
    return $script:volumes
}
function Get-Volume { return $script:volumes }
function Get-Partition {
    param($Volume) if ($script:partitionError) {
        throw 'Fixture provider denied access'
    }
    return [PSCustomObject]@{
        Type = $script:partitionType
        IsBoot = $false
        IsSystem = $false
    }
}
function Format-Volume { throw 'The reader/check-mode fixture attempted to format a volume' }
$probe = [scriptblock]::Create($ReadProbeScript)
$reconcile = [scriptblock]::Create($VolumesScript)
$fixed = [PSCustomObject]@{ ObjectId = 'fixed'; UniqueId = 'fixed'; DriveType = 3; FileSystem = 'NTFS'; DriveLetter = 'Q'; Size = 16777216 }
$data = [PSCustomObject]@{ ObjectId = 'removable'; UniqueId = 'removable'; DriveType = 2; FileSystem = 'FAT32'; DriveLetter = 'R'; Size = 16777216 }
foreach ($case in @(
        @{ name = 'removable FAT32 cannot be omitted'; drive = 2; fs = 'FAT32'; type = 'Basic'; pass = $false; count = 2 },
        @{ name = 'removable NTFS is compliant'; drive = 2; fs = 'NTFS'; type = 'Basic'; pass = $true; count = 2 },
        @{ name = 'unknown local drive remains in scope'; drive = 0; fs = 'FAT32'; type = 'Basic'; pass = $false; count = 2 },
        @{ name = 'EFI source exception'; drive = 3; fs = 'FAT32'; type = 'System'; pass = $true; count = 2 },
        @{ name = 'recovery source exception'; drive = 3; fs = 'FAT32'; type = 'Recovery'; pass = $true; count = 2 },
        @{ name = 'reserved is not an EFI/recovery exception'; drive = 3; fs = 'FAT32'; type = 'Reserved'; pass = $false; count = 2 },
        @{ name = 'optical media excluded'; drive = 5; fs = 'UDF'; type = 'Basic'; pass = $true; count = 1 },
        @{ name = 'remote volume excluded'; drive = 4; fs = 'FAT32'; type = 'Basic'; pass = $true; count = 1 }
    )) {
    $data.DriveType = $case.drive; $data.FileSystem = $case.fs
    $script:partitionType = $case.type; $script:partitionError = $false
    $script:volumes = @($fixed, $data)
    foreach ($reader in @('probe', 'reconcile')) {
        $Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
        if ($reader -eq 'probe') { & $probe -Probe volumes; $evidence = @($Ansible.Result.value) }
        else { & $reconcile; $evidence = @($Ansible.Result.observed) }
        if ($Ansible.Result.compliant -ne $case.pass -or
            $evidence.Count -ne $case.count -or
            $Ansible.Changed) {
            throw ('Scope or source-exception regression: ' + $reader + '/' + $case.name)
        }
        $cases += $reader + '/' + $case.name
    }
}
$script:volumes = @()
foreach ($reader in @('probe', 'reconcile')) {
    $rejected = $false
    try { if ($reader -eq 'probe') { & $probe -Probe volumes } else { & $reconcile } }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Missing volume evidence must never pass' }
    $cases += $reader + '/missing evidence rejected'
}
$script:volumes = @($fixed, $data); $data.DriveType = 2; $data.FileSystem = 'FAT32'; $script:partitionError = $true
foreach ($reader in @('probe', 'reconcile')) {
    $rejected = $false
    try { if ($reader -eq 'probe') { & $probe -Probe volumes } else { & $reconcile } }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Unresolved partition applicability must never pass' }
    $cases += $reader + '/inaccessible applicability rejected'
}
# Validate actual production parameter attributes without executing native policy writes.
$ast = [Management.Automation.Language.Parser]::ParseInput($PolicyWriterScript, [ref]$null, [ref]$null)
$bindingOnly = [scriptblock]::Create($ast.ParamBlock.Extent.Text + "`n throw 'binding-reached-sentinel'")
foreach ($key in @('PasswordHistorySize', 'LSAAnonymousNameLookup')) {
    $accepted = $false
    try { & $bindingOnly -Key $key -Value 0 }
    catch { $accepted = $_.Exception.Message -eq 'binding-reached-sentinel' }
    if (-not $accepted) { throw ('Required production account-policy parameter rejected: ' + $key) }
    $cases += 'policy binding/' + $key
}
$rejected = $false
try { & $bindingOnly -Key ArbitraryPolicy -Value 0 }
catch { $rejected = $_.Exception.Message -ne 'binding-reached-sentinel' }
if (-not $rejected) { throw 'Unknown account-policy keys must be rejected' }
$cases += 'policy binding/arbitrary key rejected'
if ($PrinterScript) {
    & {
        function Get-Service { param($Name) [PSCustomObject]@{ Status = 'Stopped' } }
        function Test-Path { param($LiteralPath) return $false }
        $Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
        & ([scriptblock]::Create($PrinterScript))
        if ($Ansible.Result.applicable -or
            -not $Ansible.Result.assessment_complete -or
            $Ansible.Changed -or
            $Ansible.Result.observed.configured_shared_queues -ne 0) {
            throw 'Stopped Spooler with an absent queue registry must be a verified no-printer exception, not a provider error'
        }
    }
    $cases += 'printers/stopped service and absent queue registry'
}
$Ansible = $runner
$Ansible.Changed = $false
$Ansible.Result = @{ cases = $cases; count = $cases.Count; native_security_writes = 0 }
