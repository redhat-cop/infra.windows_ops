[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254414', 'V-254415')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [bool]$ApplySmartcard = $false, [string]$Classification = 'UNCLASSIFIED'
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw '2022 user PKI controls require a domain controller' }
$options = ConvertFrom-Json -InputObject $OptionsJson
$keys = if ($RuleId -eq 'V-254414') { @('upns', 'approval_reference', 'certificate_profiles') } else { @() }
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin $keys }).Count) {
    throw 'Unexpected user PKI option'
}
$upns = @{}
if ($null -ne $options.upns) {
    if ($options.upns -isnot [PSCustomObject] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'UPN mappings need a SID-to-UPN mapping and the PKI identity-authority approval_reference'
    }
    foreach ($property in $options.upns.PSObject.Properties) {
        if ($property.Name -notmatch '^S-1-5-21-(\d+-){3}\d+$' -or $property.Value -isnot [string] -or
            $property.Value -notmatch '^[^\s@]+@[^\s@]+$') {
            throw 'Use exact account SIDs and approved certificate-specific UPNs, including the network suffix'
        }
        $upns[$property.Name] = $property.Value
    }
}
$profiles = if ($null -ne $options.certificate_profiles) { $options.certificate_profiles } else { [PSCustomObject]@{} }
if ($profiles -isnot [PSCustomObject] -or
    @($profiles.PSObject.Properties |
            Where-Object {
                $_.Name -notin $upns.Keys }).Count) {
    throw 'Certificate profiles must belong to the approved exact SID-to-UPN mapping'
}
foreach ($property in $profiles.PSObject.Properties) {
    $certificateProfile = $property.Value
    if ($certificateProfile -isnot [PSCustomObject] -or $certificateProfile.kind -notin @('standard_nipr', 'alternate', 'other_network') -or
        $certificateProfile.authority -notin @('dod', 'eca', 'component_cio', 'other_network_authority') -or
        [string]::IsNullOrWhiteSpace($certificateProfile.review_reference) -or
        @($certificateProfile.PSObject.Properties |
                Where-Object Name -NotIn @('kind',
                    'authority',
                    'review_reference')).Count) {
        throw 'Every certificate profile needs its actual type, issuing authority classification and PKI review reference'
    }
    if ($certificateProfile.kind -eq 'standard_nipr' -and
        $upns[$property.Name] -notmatch '^\d{10}@mil$') {
        throw 'Standard NIPR certificate identities require the source EDI-PI and mil suffix'
    }
    if (($certificateProfile.kind -eq 'other_network' -or
            $certificateProfile.authority -eq 'other_network_authority') -and
        $Classification -eq 'UNCLASSIFIED') {
        throw 'Other-network authority decisions do not replace standard unclassified PKI requirements'
    }
}
Import-Module ActiveDirectory
$users = @(Get-ADUser -Filter * -Server $env:COMPUTERNAME -Properties UserPrincipalName, SmartcardLogonRequired)
if (@($upns.Keys | Where-Object { $_ -notin $users.SID.Value }).Count) { throw 'A UPN mapping does not identify an existing user in this domain' }
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$observed = @()
$actions = @()
$unknown = @()
$protected = @()
foreach ($user in $users | Where-Object Enabled | Sort-Object { $_.SID.Value }) {
    $sid = $user.SID.Value
    if ($RuleId -eq 'V-254414') {
        if ($sid -match '-502$') { continue }
        $known = $upns.ContainsKey($sid)
        $certificateProfile = $profiles.PSObject.Properties[$sid]
        $authorityKnown = $null -ne $certificateProfile
        $cioOnly = $authorityKnown -and $certificateProfile.Value.authority -eq 'component_cio'
        $valid = $known -and $authorityKnown -and -not $cioOnly -and $user.UserPrincipalName -ceq $upns[$sid]
        $observed += @{
            sid = $sid
            upn = $user.UserPrincipalName
            compliant = $valid
            identity_mapping_supplied = $known
            certificate_profile_reviewed = $authorityKnown
            component_cio_cat_ii_finding = $cioOnly
        }
        if (-not $known -or -not $authorityKnown) { $unknown += $sid }
        elseif (-not $cioOnly -and $user.UserPrincipalName -cne $upns[$sid]) { $actions += @{ sid = $sid; upn = $upns[$sid] } }
    }
    else {
        $valid = [bool]$user.SmartcardLogonRequired
        $observed += @{ sid = $sid; smartcard_required = $valid; compliant = $valid }
        if (-not $valid) {
            if ($sid -eq $currentSid) { $protected += $sid }
            elseif ($ApplySmartcard -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($sid, 'Require smart-card interactive logon')) {
                # microsoft.ad.user has no narrowly scoped smart-card flag
                # option. Preserve every other UAC bit with the native setter.
                Set-ADAccountControl -Identity $sid -Server $env:COMPUTERNAME -SmartcardLogonRequired $true
                $Ansible.Changed = $true
            }
        }
    }
}
$Ansible.Result = @{
    assessment_complete = $unknown.Count -eq 0
    compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = $observed
    actions = $actions
    unknown_identity_sids = $unknown
    protected_connection_sids = $protected
    domain_server = $env:COMPUTERNAME
}
