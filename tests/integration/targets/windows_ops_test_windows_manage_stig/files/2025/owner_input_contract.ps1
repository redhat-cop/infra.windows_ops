[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-ItemProperty', Justification = 'Scoped policy double; native registry writes are prohibited.')]
[CmdletBinding()]
param([string]$MappingScript, [string]$HardwareScript, [string]$PatchesScript)
$ErrorActionPreference = 'Stop'
$runner = $Ansible
$script:policy = $null
$script:devices = @()
function Get-ItemProperty { param($LiteralPath) return $script:policy }
function Get-PnpDevice { param([switch]$PresentOnly) return $script:devices }
function Disable-PnpDevice { throw 'A provider contract must not disable real hardware' }
$mapping = [scriptblock]::Create($MappingScript)
$hardware = [scriptblock]::Create($HardwareScript)
$patches = [scriptblock]::Create($PatchesScript)
$thumbprint = 'A' * 40
$count = 0
foreach ($tuples in @(
        @($thumbprint + ';2.16.840.1;IssuerSubject'),
        @($thumbprint + ';2.16.840.1,1.3.6.1;UPNSuffix=fixture.invalid,IssuerSubject')
    )) {
    $script:policy = [PSCustomObject]@{ UseStrongNameMatches = 1; StrongNameMatchesList = $tuples }
    $Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
    & $mapping
    if (-not $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Valid actual source tuples must be accepted without a write' }
    $count++
}
foreach ($tuples in @(
        @($thumbprint + ';2.16.840.1;IssuerSubject', $thumbprint + ';1.3.6.1;UPNSuffix=fixture.invalid'),
        @('not-a-thumbprint;2.16.840.1;IssuerSubject'),
        @($thumbprint + ';IssuerSubject;2.16.840.1'),
        @($thumbprint + ';2.16.840.1;arbitrary=invalid'),
        @($thumbprint + ';2.16.840.1'),
        @($thumbprint + ';;IssuerSubject')
    )) {
    $script:policy = [PSCustomObject]@{ UseStrongNameMatches = 1; StrongNameMatchesList = $tuples }
    & $mapping
    if ($Ansible.Result.compliant -or $Ansible.Changed) { throw 'Invalid actual tuple policy must not pass or mutate' }
    $count++
    $rejected = $false
    try { & $mapping -OptionsJson (@{ tuples = $tuples; approval_reference = 'Owned fixture only' } | ConvertTo-Json -Depth 4) -Apply }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid desired tuple policy must be rejected before writing' }
    $count++
}
$script:policy = [PSCustomObject]@{ UseStrongNameMatches = 0 }
& $mapping -OptionsJson (@{ tuples = @($thumbprint + ';2.16.840.1;IssuerSubject'); approval_reference = 'Owned fixture only' } | ConvertTo-Json) -Apply
if (-not $Ansible.Changed -or $Ansible.Result.compliant) { throw 'Check mode cannot convert a predicted mapping write into PASS' }
$count++
$script:devices = @([PSCustomObject]@{ InstanceId = 'fixture-disk'; Class = 'DiskDrive'; Status = 'OK' })
$Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
& $hardware
if ($Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Observed hardware alone is not an approved inventory' }
$count++
$rejected = $false
try { & $hardware -OptionsJson '{"approved_instance_ids":["fixture-approved"],"disable_instance_ids":["fixture-disk"],"inventory_reference":"fixture"}' -Apply }
catch { $rejected = $true }
if (-not $rejected) { throw 'Critical unapproved hardware must require a physical maintenance decision' }
$count++
$Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
& $patches
if ($Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Missing update-service approval must remain unresolved' }
$count++
foreach ($days in @(-1, 0, 31)) {
    $rejected = $false
    try { & $patches -OptionsJson (@{ scan = $true; approval_reference = 'fixture'; deadline_days = $days } | ConvertTo-Json) }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid or unauthorised patch deadline must fail before network scanning' }
    $count++
}
$Ansible = $runner
$Ansible.Changed = $false
$Ansible.Result = @{ cases = $count; native_security_writes = 0 }
