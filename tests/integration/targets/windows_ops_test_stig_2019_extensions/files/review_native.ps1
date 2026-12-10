[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Native I/O doubles exercise production scripts without Windows or remote escrow mutations.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'

# V-205647 may configure an approved identity mapping, but that is not proof
# of certificate type/network or issuer authority (including CIO-only CAs).
$sid = 'S-1-5-21-1-2-3-1234'
$pkiFixture = @{ Upn = '1234567890@mil' }
function Get-CimInstance { [PSCustomObject]@{ DomainRole = 4 } }
function Import-Module { param($Name) }
function Get-ADUser {
    param($Filter, $Server, $Properties)
    [PSCustomObject]@{
        SID = [PSCustomObject]@{ Value = $sid }
        Enabled = $true
        UserPrincipalName = $pkiFixture.Upn
    }
    [PSCustomObject]@{
        SID = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3-502' }
        Enabled = $true
    }
    [PSCustomObject]@{
        SID = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3-2345' }
        Enabled = $false
    }
}
foreach ($upn in @('1234567890@mil', 'approved-alt-token@organization.example', 'alice@example.com')) {
    $pkiFixture.Upn = $upn
    $Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
    $options = @{ upns = @{ $sid = $upn }; approval_reference = 'owned-test authority approval' } | ConvertTo-Json
    & (Join-Path $RolePath 'files/2019/user_pki_2019.ps1') -RuleId V-205647 -OptionsJson $options
    if ($Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or $Ansible.Changed) {
        throw 'Matching UPN configuration must not certify issuer authority or certificate-specific source conditions'
    }
    if (-not $Ansible.Result.mapping_complete -or $Ansible.Result.actions.Count -or $Ansible.Result.observed.Count -ne 1) {
        throw 'Exact mappings and source exclusions must remain available without claiming certificate compliance'
    }
}
$Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
$options = @{ upns = @{ $sid = 'new-approved-token@organization.example' }; approval_reference = 'owned-test' } | ConvertTo-Json
& (Join-Path $RolePath 'files/2019/user_pki_2019.ps1') -RuleId V-205647 -OptionsJson $options
if ($Ansible.Result.actions.Count -ne 1 -or $Ansible.Result.assessment_complete -or $Ansible.Changed) {
    throw 'A nonmatching approved mapping must remain an action proposal with unresolved certificate compliance'
}

# Reviewed source-specific certificate profiles complete only the matching
# format/authority case; a CIO exception must remain a finding.
foreach ($case in @(
        @{ upn = '1234567890@mil'; kind = 'standard_nipr'; authority = 'dod'; valid = $true },
        @{ upn = '1234567890@mil'; kind = 'standard_nipr'; authority = 'eca'; valid = $true },
        @{ upn = 'approved-alt@organization.example'; kind = 'alternate'; authority = 'dod'; valid = $true },
        @{ upn = '1234567890@mil'; kind = 'standard_nipr'; authority = 'component_cio'; valid = $false }
    )) {
    $pkiFixture.Upn = $case.upn
    $options = @{
        upns = @{ $sid = $case.upn }; approval_reference = 'owned-test'
        certificate_profiles = @{ $sid = @{ kind = $case.kind; authority = $case.authority; review_reference = 'owned-test PKI review' } }
    } | ConvertTo-Json -Depth 5
    $Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
    & (Join-Path $RolePath 'files/2019/user_pki_2019.ps1') -RuleId V-205647 -OptionsJson $options
    if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.compliant -ne $case.valid -or $Ansible.Changed) {
        throw 'Certificate profile scope or Component-CIO source exception was misclassified'
    }
}
$options = @{
    upns = @{ $sid = 'alice@example.com' }; approval_reference = 'owned-test'
    certificate_profiles = @{ $sid = @{ kind = 'standard_nipr'; authority = 'dod'; review_reference = 'owned-test' } }
} | ConvertTo-Json -Depth 5
$caught = ''
try { & (Join-Path $RolePath 'files/2019/user_pki_2019.ps1') -RuleId V-205647 -OptionsJson $options }
catch { $caught = $_.Exception.Message }
if ($caught -notlike 'Standard NIPR*') { throw 'An arbitrary UPN was accepted for a standard NIPR certificate' }

# Exercise the complete BitLocker script. The fixed numeric address is a test
# identity; all escrow, SMB, ACL and mutating cmdlets below are local doubles.
$recoveryPassword = ('000011-' * 7) + '000011'
$bitlockerFixture = @{ State = $null; Calls = @() }
function Get-Command { param($Name, $ErrorAction) [PSCustomObject]@{ Name = $Name } }
function Get-Volume {
    [PSCustomObject]@{ UniqueId = 'owned-volume'; DriveType = 'Fixed'; DriveLetter = 'Z'; FileSystem = 'NTFS' }
}
function Get-BitLockerVolume { param($MountPoint) $bitlockerFixture.State }
function Get-NetIPAddress { [PSCustomObject]@{ IPAddress = '192.0.2.11' } }
function Get-Content { param($LiteralPath, [switch]$Raw) $recoveryPassword }
function Get-SmbConnection {
    [PSCustomObject]@{ ServerName = '192.0.2.44'; ShareName = 'escrow'; Encrypted = $true }
}
function Get-Acl {
    param($LiteralPath)
    $acl = [PSCustomObject]@{}
    $acl | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { param($Type) [PSCustomObject]@{ Value = 'S-1-5-18' } }
    $acl | Add-Member -MemberType ScriptMethod -Name GetAccessRules -Value {
        param($Explicit, $Inherited, $Type)
        [PSCustomObject]@{ AccessControlType = 'Allow'; IdentityReference = [PSCustomObject]@{ Value = 'S-1-5-18' } }
    }
    $acl
}
function Add-BitLockerKeyProtector {
    param($MountPoint, [switch]$RecoveryPasswordProtector, $RecoveryPassword)
    $bitlockerFixture.Calls += 'add'
}
function Enable-BitLocker {
    param($MountPoint, $EncryptionMethod, [switch]$RecoveryPasswordProtector, $RecoveryPassword, [switch]$TpmProtector)
    $bitlockerFixture.Calls += 'enable'
}
function Resume-BitLocker { param($MountPoint) $bitlockerFixture.Calls += 'resume' }
$options = @{
    data_owner_reference = 'owned-test'
    volumes = @(@{
            volume_id = 'owned-volume'; required = $true
            escrow_path = '\\192.0.2.44\escrow\owned-volume.txt'
            recovery_sids = @('S-1-5-18'); recovery_reference = 'owned-test'; maintenance_reference = 'owned-test'
        })
} | ConvertTo-Json -Depth 5
$secrets = @{ 'owned-volume' = $recoveryPassword } | ConvertTo-Json
$cases = @(
    @{ status = 'EncryptionInProgress'; protection = 'On'; recovery = $true; calls = @(); changed = $false }
    @{ status = 'EncryptionInProgress'; protection = 'On'; recovery = $false; calls = @('add'); changed = $true }
    @{ status = 'FullyDecrypted'; protection = 'Off'; recovery = $true; calls = @('enable'); changed = $true }
    @{ status = 'FullyEncrypted'; protection = 'Off'; recovery = $true; calls = @('resume'); changed = $true }
    @{ status = 'FullyEncrypted'; protection = 'On'; recovery = $true; calls = @(); changed = $false }
)
foreach ($case in $cases) {
    foreach ($check in @($false, $true)) {
        $bitlockerFixture.Calls = @()
        $bitlockerFixture.State = [PSCustomObject]@{
            VolumeStatus = $case.status; ProtectionStatus = $case.protection
            EncryptionMethod = 'XtsAes256'; EncryptionPercentage = 50
            KeyProtector = if ($case.recovery) {
                @([PSCustomObject]@{
                        KeyProtectorType = 'RecoveryPassword'; RecoveryPassword = $recoveryPassword
                    })
            }
            else { @() }
        }
        $Ansible = @{ Changed = $false; CheckMode = $check; Result = @{} }
        $previousWhatIf = $WhatIfPreference
        try {
            $WhatIfPreference = $check
            & (Join-Path $RolePath 'files/2019/bitlocker_2019.ps1') -OptionsJson $options -RecoverySecretsJson $secrets -Apply
        }
        finally { $WhatIfPreference = $previousWhatIf }
        $expectedCalls = if ($check) { '' } else { $case.calls -join ',' }
        if (($bitlockerFixture.Calls -join ',') -cne $expectedCalls -or $Ansible.Changed -ne $case.changed) {
            throw "Incorrect BitLocker operations or change prediction for $($case.status), check=$check"
        }
        if ($case.status -eq 'EncryptionInProgress' -and $Ansible.Result.compliant) {
            throw 'In-progress encryption must not pass compliance'
        }
    }
}
Write-Output 'Validated unresolved PKI mappings and ten BitLocker apply/check-mode operation cases'
