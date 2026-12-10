[CmdletBinding()]
param([string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('approved_sids',
                    'approval_reference') }).Count) {
    throw 'Administrator membership accepts approved_sids and approval_reference only'
}
$configured = $null -ne $options.approved_sids
$approved = @()
if ($configured) {
    if ($options.approved_sids -isnot [array] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Administrator membership needs a list and the responsibility-review reference'
    }
    foreach ($sid in $options.approved_sids) {
        if ($sid -isnot [string] -or
            $sid -notmatch '^S-1-5-21-(\d+-){3}\d+$') {
            throw 'Use exact account/group SIDs, never names or wildcard approvals'
        }
        $approved += $sid
    }
    if (@($approved | Sort-Object -Unique).Count -ne $approved.Count) { throw 'Duplicate administrator SID' }
}
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$dc = $computer.DomainRole -in @(4, 5)
if ($dc) {
    Import-Module ActiveDirectory
    $domainSid = (Get-ADDomain -Server $env:COMPUTERNAME).DomainSID.Value
    $group = Get-ADGroup -Identity 'S-1-5-32-544' -Server $env:COMPUTERNAME
    $members = @(Get-ADGroupMember -Identity $group -Server $env:COMPUTERNAME | ForEach-Object { @{ sid = $_.SID.Value; name = $_.SamAccountName } })
    $builtin = "$domainSid-500"
}
else {
    $group = Get-LocalGroup -SID 'S-1-5-32-544'
    $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { @{ sid = $_.SID.Value; name = $_.Name } })
    $builtin = @(Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' }).SID.Value
    if (@($builtin).Count -ne 1) { throw 'Cannot resolve the built-in administrator SID' }
}
$prohibitedDomainAdmins = $null
$memberAdminGroup = $false
if ($computer.PartOfDomain -and -not $dc) {
    $domain = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    try {
        $entry = $domain.GetDirectoryEntry()
        try { $domainSid = (New-Object Security.Principal.SecurityIdentifier($entry.objectSid[0], 0)).Value }
        finally { $entry.Dispose() }
    }
    finally { $domain.Dispose() }
    $prohibitedDomainAdmins = "$domainSid-512"
    if ($prohibitedDomainAdmins -in $approved) { throw 'V-254428 does not permit approving Domain Admins on a member server' }
    foreach ($sid in $approved | Where-Object { $_.StartsWith($domainSid + '-') }) {
        $entry = New-Object DirectoryServices.DirectoryEntry("LDAP://<SID=$sid>")
        try { if ('group' -in @($entry.objectClass)) { $memberAdminGroup = $true } }
        finally { $entry.Dispose() }
    }
}
$allowed = @($approved) + @($builtin)
$current = [Security.Principal.WindowsIdentity]::GetCurrent()
$tokenSids = @($current.User.Value) + @($current.Groups.Value)
$remove = @()
$protected = @()
foreach ($member in $members) {
    if (-not $member.sid) { throw 'An administrator group member has no readable SID' }
    if ($member.sid -notin $allowed -or $member.sid -eq $prohibitedDomainAdmins) {
        if ($member.sid -in $tokenSids) { $protected += $member.sid }
        elseif ($configured) { $remove += $member }
    }
}
$add = @()
if ($configured) {
    foreach ($sid in $approved | Where-Object { $_ -notin $members.sid }) {
        $name = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]).Value
        $add += @{ sid = $sid; name = $name }
    }
}
$excess = @($members | Where-Object { $_.sid -notin $allowed -or $_.sid -eq $prohibitedDomainAdmins })
$requiresReplacement = $computer.PartOfDomain -and -not $dc
$assessmentComplete = $configured -or ($excess.Count -eq 0 -and -not $requiresReplacement)
$Ansible.Result = @{
    domain_controller = $dc
    domain_server = $env:COMPUTERNAME
    group_name = $group.Name
    assessment_complete = [bool]$assessmentComplete
    compliant = $excess.Count -eq 0 -and $add.Count -eq 0 -and (-not $requiresReplacement -or $memberAdminGroup)
    observed = @{ members = @($members | Sort-Object sid); approved_member_admin_group = $memberAdminGroup; unapproved_sids = @($excess.sid) }
    add = $add
    remove = $remove
    protected_connection_sids = $protected
}
