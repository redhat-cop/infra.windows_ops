[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Import-Module', Justification = 'Scoped AD provider double; this fixture must never import or modify a real directory.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-CimInstance', Justification = 'Scoped DC identity double exercises production dispatch without promoting this host.')]
[CmdletBinding()]
param([string]$WriterScript, [string]$ReaderScript)
$ErrorActionPreference = 'Stop'
$runner = $Ansible
$script:writes = 0
$script:rodc = $false
$script:policy = @{}
function Get-CimInstance { param($ClassName) [PSCustomObject]@{ DomainRole = 5; PartOfDomain = $true } }
function Import-Module { param($Name) if ($Name -ne 'ActiveDirectory') { throw 'Unexpected module' } }
function Get-ADDomain { param($Server) [PSCustomObject]@{ DistinguishedName = 'DC=fixture,DC=invalid'; DNSRoot = 'fixture.invalid' } }
function Get-ADDomainController { param($Identity) [PSCustomObject]@{ IsReadOnly = $script:rodc } }
function Get-ADDefaultDomainPasswordPolicy { param($Identity, $Server) [PSCustomObject]$script:policy }
function Set-ADDefaultDomainPasswordPolicy {
    param($Identity, $Server, $PasswordHistoryCount, $MaxPasswordAge, $MinPasswordAge,
        $ComplexityEnabled, $ReversibleEncryptionEnabled, $LockoutThreshold, $LockoutObservationWindow, $LockoutDuration)
    foreach ($name in @('PasswordHistoryCount', 'MaxPasswordAge', 'MinPasswordAge', 'ComplexityEnabled',
            'ReversibleEncryptionEnabled', 'LockoutThreshold', 'LockoutObservationWindow', 'LockoutDuration')) {
        if ($PSBoundParameters.ContainsKey($name)) { $script:policy[$name] = $PSBoundParameters[$name] }
    }
    $script:writes++
}
$writer = [scriptblock]::Create($WriterScript)
$reader = [scriptblock]::Create($ReaderScript)
$cases = @(
    @{ key = 'PasswordHistorySize'; property = 'PasswordHistoryCount'; before = 1; desired = 24 },
    @{ key = 'MaximumPasswordAge'; property = 'MaxPasswordAge'; before = [TimeSpan]::FromDays(300); desired = 180 },
    @{ key = 'MinimumPasswordAge'; property = 'MinPasswordAge'; before = [TimeSpan]::Zero; desired = 1 },
    @{ key = 'PasswordComplexity'; property = 'ComplexityEnabled'; before = $false; desired = 1 },
    @{ key = 'ClearTextPassword'; property = 'ReversibleEncryptionEnabled'; before = $true; desired = 0 },
    @{ key = 'LockoutBadCount'; property = 'LockoutThreshold'; before = 0; desired = 3 },
    @{ key = 'ResetLockoutCount'; property = 'LockoutObservationWindow'; before = [TimeSpan]::FromMinutes(1); desired = 15 },
    @{ key = 'LockoutDuration'; property = 'LockoutDuration'; before = [TimeSpan]::FromMinutes(1); desired = -1 }
)
$count = 0
foreach ($case in $cases) {
    $script:policy = @{ unrelated = 'must be preserved' }
    $script:policy[$case.property] = $case.before
    $Ansible = @{ CheckMode = $true; Changed = $false; Result = @{} }
    $previousWrites = $script:writes
    & $writer -Key $case.key -Value $case.desired -DomainWriteApproved $true
    if (-not $Ansible.Changed -or $script:writes -ne $previousWrites) { throw 'Check mode must predict without a domain write' }
    $count++
    $Ansible.CheckMode = $false
    & $writer -Key $case.key -Value $case.desired -DomainWriteApproved $true
    if (-not $Ansible.Changed -or $Ansible.Result.value -ne $case.desired -or $script:writes -ne ($previousWrites + 1)) {
        throw 'The actual source-specific domain setter or readback was not exercised'
    }
    $count++
    & $reader -Area SECURITYPOLICY -Section 'System Access' -Key $case.key
    if ([int]$Ansible.Result.value -ne $case.desired -or $Ansible.Result.policy_scope -ne 'domain_default_password_policy') {
        throw 'The independent production domain reader did not report the applied value'
    }
    $count++
    & $writer -Key $case.key -Value $case.desired -DomainWriteApproved $true
    if ($Ansible.Changed -or $script:writes -ne ($previousWrites + 1) -or $script:policy.unrelated -ne 'must be preserved') {
        throw 'A compliant selected key must be idempotent and preserve unrelated policy'
    }
    $count++
}
foreach ($approved in @($false, $true)) {
    $script:policy.PasswordHistoryCount = 0
    $script:rodc = $approved
    $previousWrites = $script:writes
    $rejected = $false
    try { & $writer -Key PasswordHistorySize -Value 24 -DomainWriteApproved $approved }
    catch { $rejected = $true }
    if (-not $rejected -or $script:writes -ne $previousWrites) { throw 'Unapproved domain changes and RODC writes must be rejected' }
    $count++
}
$Ansible = $runner
$Ansible.Changed = $false
$Ansible.Result = @{ cases = $count; provider_writes = $script:writes; native_directory_writes = 0; live_domain_qualification = 'SKIPPED: no domain fixture' }
