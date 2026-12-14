[CmdletBinding()]
param(
    [ValidateSet('SECURITYPOLICY', 'USER_RIGHTS')][string]$Area,
    [string]$Section,
    [string]$Key,
    [string[]]$Principals = @(),
    [bool]$AllowHyperVVirtualMachines = $false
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
if ($system.DomainRole -in @(4, 5) -and $Area -eq 'SECURITYPOLICY' -and $Section -eq 'System Access' -and $domainPasswordKeys.ContainsKey($Key)) {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain -Server $env:COMPUTERNAME
    $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domain.DistinguishedName -Server $env:COMPUTERNAME
    $Ansible.Result = @{ exists = $true; value = [string](Read-DomainPolicyValue $policy); policy_scope = 'domain_default_password_policy' }
    return
}
$tempFile = [System.IO.Path]::GetTempFileName()
try {
    # An existing cfg needs a UTF-16 BOM; otherwise secedit can export ANSI.
    Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $policyScope = if ($domainJoined) { 'merged_domain_and_local' } else { 'standalone_local' }
    $exportArguments = @('/export', '/cfg', $tempFile, '/areas', $Area, '/quiet')
    # On a standalone server /mergedpolicy can succeed with only a template header.
    # Domain members must still supply merged evidence; missing sections remain errors.
    if ($domainJoined) { $exportArguments += '/mergedpolicy' }
    & secedit.exe @exportArguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
    $inSection = $false
    $sectionFound = $false
    $value = $null
    foreach ($line in Get-Content -LiteralPath $tempFile) {
        if ($line -match '^\[(.+)\]$') {
            $inSection = $Matches[1] -eq $Section
            if ($inSection) { $sectionFound = $true }
            continue
        }
        if ($inSection -and $line -match ('^' + [regex]::Escape($Key) + '\s*=(.*)$')) {
            $value = $Matches[1].Trim()
        }
    }
    if (-not $sectionFound) { throw 'Security policy export did not contain the requested section' }
    if ($Area -eq 'USER_RIGHTS') {
        $actual = @()
        if ($value) {
            $actual = @($value.Split(',') | ForEach-Object {
                    $entry = $_.Trim().TrimStart('*')
                    if ($entry -notmatch '^S-1-') {
                        $entry = ([Security.Principal.NTAccount]$entry).Translate([Security.Principal.SecurityIdentifier]).Value
                    }
                    $entry
                })
        }
        $sids = @()
        foreach ($principal in $Principals) {
            if ($principal -eq 'DOMAIN_ADMINS' -or $principal -eq 'ENTERPRISE_ADMINS') {
                $domain = [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
                if ($principal -eq 'ENTERPRISE_ADMINS') { $domain = $domain.Forest.RootDomain }
                $domainSid = (New-Object Security.Principal.SecurityIdentifier($domain.GetDirectoryEntry().objectSid[0], 0)).Value
                $sids += $domainSid + $(if ($principal -eq 'DOMAIN_ADMINS') { '-512' } else { '-519' })
            }
            else { $sids += $principal }
        }
        $hyperv = $false
        if ($AllowHyperVVirtualMachines) {
            if ($Key -ne 'SeCreateSymbolicLinkPrivilege') { throw 'The Hyper-V source exception applies only to Create symbolic links' }
            $feature = @(Get-WindowsFeature -Name Hyper-V -ErrorAction Stop)
            if ($feature.Count -ne 1 -or
                $feature[0].Installed -isnot [bool]) {
                throw 'Hyper-V role applicability is not unambiguous native evidence'
            }
            $hyperv = $feature[0].Installed
            if ($hyperv) { $sids += 'S-1-5-83-0' }
        }
        $names = @($sids | ForEach-Object { ([Security.Principal.SecurityIdentifier]$_).Translate([Security.Principal.NTAccount]).Value })
        $Ansible.Result = @{
            exists = $true
            value = $actual
            expected_sids = $sids
            expected_names = $names
            policy_scope = $policyScope
            hyperv_installed = $hyperv
        }
    }
    else {
        $Ansible.Result = @{ exists = $null -ne $value; value = $value; policy_scope = $policyScope }
    }
}
finally {
    Remove-Item -LiteralPath $tempFile -Force -ErrorAction Stop
}
