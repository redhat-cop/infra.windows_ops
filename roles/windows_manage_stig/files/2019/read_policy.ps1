[CmdletBinding()]
param(
    [ValidateSet('SECURITYPOLICY', 'USER_RIGHTS')][string]$Area,
    [string]$Section,
    [string]$Key,
    [string[]]$Principals = @(),
    [switch]$AllowHyperVVirtualMachines
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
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
        $hyperVInstalled = $null
        if ($AllowHyperVVirtualMachines) {
            $hyperV = @(Get-WindowsFeature -Name Hyper-V -ErrorAction Stop)
            if ($hyperV.Count -ne 1 -or $hyperV[0].Name -ne 'Hyper-V') {
                throw 'Require exact Hyper-V feature evidence before resolving the symbolic-link exception'
            }
            $hyperVInstalled = [bool]$hyperV[0].Installed
            if ($hyperVInstalled) { $sids += 'S-1-5-83-0' }
        }
        $names = @($sids | ForEach-Object { ([Security.Principal.SecurityIdentifier]$_).Translate([Security.Principal.NTAccount]).Value })
        $Ansible.Result = @{
            exists = $true
            value = $actual
            expected_sids = $sids
            expected_names = $names
            policy_scope = $policyScope
            hyperv_installed = $hyperVInstalled
        }
    }
    else {
        $Ansible.Result = @{ exists = $null -ne $value; value = $value; policy_scope = $policyScope }
    }
}
finally {
    Remove-Item -LiteralPath $tempFile -Force -ErrorAction Stop
}
