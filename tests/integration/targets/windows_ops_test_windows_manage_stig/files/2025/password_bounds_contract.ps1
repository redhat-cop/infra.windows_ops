[CmdletBinding()]
param([string]$ProductionScript)
$ErrorActionPreference = 'Stop'
$runner = $Ansible
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5)) {
    $Ansible.Result = @{ cases = 0; skipped = $true; reason = 'Local Administrator length boundary requires a non-DC SAM fixture' }
    return
}
$admin = @(Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' })
if ($admin.Count -ne 1) { throw 'The builtin Administrator SID must be unambiguous' }
$production = [scriptblock]::Create($ProductionScript)
$count = 0
foreach ($case in @(
        @{ id = 'V-277986'; length = 14; accepted = $true },
        @{ id = 'V-277989'; length = 14; accepted = $false },
        @{ id = 'V-277989'; length = 15; accepted = $true }
    )) {
    $metadata = @{}
    $metadata[$admin[0].SID.Value] = @{
        version = 'owned-boundary-fixture'
        approval_reference = 'Read-only source boundary test'
        minimum_length = $case.length
    }
    $Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
    $accepted = $true
    try { & $production -RuleId $case.id -RotationMetadataJson ($metadata | ConvertTo-Json -Depth 4) }
    catch {
        if ($_.Exception.Message -notlike 'Rotation metadata requires*minimum length of*') { throw }
        $accepted = $false
    }
    if ($accepted -ne $case.accepted -or $Ansible.Changed) { throw '2025 builtin/LAPS and application password bounds must remain distinct' }
    $count++
}
$Ansible = $runner
$Ansible.Changed = $false
$Ansible.Result = @{ cases = $count; skipped = $false; password_writes = 0 }
