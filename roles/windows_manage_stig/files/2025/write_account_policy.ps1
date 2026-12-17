[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('PasswordHistorySize', 'MaximumPasswordAge', 'MinimumPasswordAge',
        'PasswordComplexity', 'ClearTextPassword', 'LockoutBadCount', 'ResetLockoutCount', 'LockoutDuration', 'LSAAnonymousNameLookup')]
    [string]$Key,
    [Parameter(Mandatory)][int]$Value,
    [bool]$DomainWriteApproved = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$domainPasswordKeys = @{
    PasswordHistorySize = 'PasswordHistoryCount'
    MaximumPasswordAge = 'MaxPasswordAge'
    MinimumPasswordAge = 'MinPasswordAge'
    PasswordComplexity = 'ComplexityEnabled'
    ClearTextPassword = 'ReversibleEncryptionEnabled'
    LockoutBadCount = 'LockoutThreshold'
    ResetLockoutCount = 'LockoutObservationWindow'
    LockoutDuration = 'LockoutDuration'
}
function Read-DomainPolicyValue($Policy) {
    $current = $Policy.($domainPasswordKeys[$Key])
    if ($Key -in @('MaximumPasswordAge', 'MinimumPasswordAge')) { return [int][Math]::Abs($current.TotalDays) }
    if ($Key -in @('ResetLockoutCount', 'LockoutDuration')) {
        if ($Key -eq 'LockoutDuration' -and $current.TotalMinutes -eq 0) { return -1 }
        return [int][Math]::Abs($current.TotalMinutes)
    }
    return [int]$current
}
$system = Get-CimInstance -ClassName Win32_ComputerSystem
if ($system.DomainRole -in @(4, 5) -and $domainPasswordKeys.ContainsKey($Key)) {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain -Server $env:COMPUTERNAME
    $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName -Server $env:COMPUTERNAME
    $before = Read-DomainPolicyValue $policy
    $Ansible.Result = @{ key = $Key; before = $before; value = $before; policy_scope = 'domain_default_password_policy' }
    if ($before -eq $Value) { return }
    if (-not $DomainWriteApproved) { throw 'Domain password-policy remediation requires allow_disruptive=true and an approved writable DC' }
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($domain.DNSRoot, "Set only domain policy $Key")) {
        if ((Get-ADDomainController -Identity $env:COMPUTERNAME).IsReadOnly) { throw 'Apply domain password policy on an approved writable DC, not an RODC' }
        $selected = @{ Identity = $domain.DistinguishedName; Server = $env:COMPUTERNAME }
        $desired = if ($Key -in @('MaximumPasswordAge', 'MinimumPasswordAge')) { New-TimeSpan -Days $Value }
        elseif ($Key -in @('ResetLockoutCount', 'LockoutDuration')) { New-TimeSpan -Minutes ([Math]::Max(0, $Value)) }
        elseif ($Key -in @('PasswordComplexity', 'ClearTextPassword')) { [bool]$Value }
        else { $Value }
        $selected[$domainPasswordKeys[$Key]] = $desired
        Set-ADDefaultDomainPasswordPolicy @selected
        $after = Read-DomainPolicyValue (Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName -Server $env:COMPUTERNAME)
        if ($after -ne $Value) { throw 'Domain password-policy readback did not match the selected source value' }
        $Ansible.Result.value = $after
    }
    return
}
# Check mode still needs an owned temporary export for read-back. Policy writes
# remain guarded by $Ansible.CheckMode below.
$tempDirectory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())) -WhatIf:$false
$exportFile = Join-Path $tempDirectory.FullName 'policy.inf'

function Get-AccountPolicyValue {
    Set-Content -LiteralPath $exportFile -Value '' -Encoding Unicode -WhatIf:$false
    & secedit.exe /export /cfg $exportFile /areas SECURITYPOLICY /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Account-policy export failed with exit code $LASTEXITCODE" }
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $exportFile) {
        if ($line -match '^\[(.+)\]$') { $inSection = $Matches[1] -eq 'System Access'; continue }
        if ($inSection -and $line -match ('^' + [regex]::Escape($Key) + '\s*=\s*(-?[0-9]+)\s*$')) {
            return [int]$Matches[1]
        }
    }
    throw "Account-policy export is missing $Key"
}

try {
    $before = Get-AccountPolicyValue
    $Ansible.Result = @{ key = $Key; before = $before; value = $before }
    if ($before -eq $Value) { return }
    $Ansible.Changed = $true
    if ($Ansible.CheckMode) { return }

    # Reimporting a complete secedit export also reapplies unrelated registry-backed
    # security options. A fresh database and single-entry template bound this write.
    $template = Join-Path $tempDirectory.FullName 'selected-policy.inf'
    $database = Join-Path $tempDirectory.FullName 'selected-policy.sdb'
    $log = Join-Path $tempDirectory.FullName 'configure.log'
    $contents = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
        '[System Access]', "$Key = $Value")
    Set-Content -LiteralPath $template -Value $contents -Encoding Unicode
    & secedit.exe /configure /db $database /cfg $template /overwrite /areas SECURITYPOLICY /log $log /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Selected account-policy configuration failed with exit code $LASTEXITCODE" }
    $after = Get-AccountPolicyValue
    if ($after -ne $Value) { throw "Account-policy readback for $Key was $after instead of $Value" }
    $Ansible.Result.value = $after
}
finally {
    Remove-Item -LiteralPath $tempDirectory.FullName -Recurse -Force -ErrorAction Stop -WhatIf:$false
}
