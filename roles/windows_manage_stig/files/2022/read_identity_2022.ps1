[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('V-254238', 'V-254241', 'V-254244')][string]$RuleId, [string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$allowed = if ($RuleId -eq 'V-254244') {
    @('accounts',
        'inventory_reference',
        'remove_sids')
}
else {
    @('pairs',
        'inventory_reference',
        'ordinary_accounts')
}
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin $allowed }).Count) {
    throw 'Unexpected account-ownership option'
}
$dc = (Get-CimInstance Win32_ComputerSystem).DomainRole -in @(4, 5)
if ($dc) {
    Import-Module ActiveDirectory
    $users = @(Get-ADUser -Filter * -Server $env:COMPUTERNAME |
            ForEach-Object {
                [PSCustomObject]@{
                    SID = $_.SID
                    Name = $_.SamAccountName
                    Enabled = $_.Enabled
                } })
}
else { $users = @(Get-LocalUser) }
$bySid = @{}
foreach ($user in $users) { $bySid[$user.SID.Value] = $user }
$unknown = @()
$connectionSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($RuleId -ne 'V-254244') {
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $contextType = if ($dc) { 'Domain' } else { 'Machine' }
    $context = New-Object DirectoryServices.AccountManagement.PrincipalContext($contextType, $env:COMPUTERNAME)
    $privileged = @{}
    $unknown = @()
    try {
        foreach ($groupSid in @('S-1-5-32-544', 'S-1-5-32-551')) {
            $group = [DirectoryServices.AccountManagement.GroupPrincipal]::FindByIdentity($context,
                [DirectoryServices.AccountManagement.IdentityType]::Sid,
                $groupSid)
            if ($null -eq $group) { throw 'A required built-in group could not be resolved' }
            try {
                $members = $group.GetMembers($true)
                try {
                    $privileged[$groupSid] = @($members | ForEach-Object {
                            if ($null -eq $_.Sid) { throw 'A privileged principal has no SID' }
                            $_.Sid.Value
                        })
                }
                finally { $members.Dispose() }
            }
            finally { $group.Dispose() }
        }
    }
    finally { $context.Dispose() }
}
# Include domain users whose privileged security membership comes through
# primaryGroupID, not only explicit member links returned by group recursion.
if ($dc -and $RuleId -ne 'V-254244') {
    foreach ($user in $users) {
        $native = Get-ADUser -Identity $user.SID.Value -Server $env:COMPUTERNAME -Properties tokenGroups
        if ($null -eq $native.tokenGroups -or
            @($native.tokenGroups).Count -eq 0) {
            throw 'A domain identity has no readable constructed token-group evidence'
        }
        $token = @($native.tokenGroups | ForEach-Object { (New-Object Security.Principal.SecurityIdentifier($_, 0)).Value })
        foreach ($groupSid in @('S-1-5-32-544', 'S-1-5-32-551')) {
            if ($groupSid -in $token) { $privileged[$groupSid] = @($privileged[$groupSid]) + @($user.SID.Value) | Sort-Object -Unique }
        }
    }
}
$observed = @()
$actions = @()
$configured = $false
$applicable = $true
if ($RuleId -eq 'V-254244') {
    $records = @{}
    $approvedRemoval = if ($null -ne $options.remove_sids) { @($options.remove_sids) } else { @() }
    $machineSidPrefix = ($users | Where-Object { $_.SID.Value -match '-500$' }).SID.Value -replace '-500$', ''
    if (-not $machineSidPrefix) { throw 'The local account authority could not be established' }
    if ($null -ne $options.accounts) {
        if ($options.accounts -isnot [array] -or
            $options.inventory_reference -isnot [string] -or
            [string]::IsNullOrWhiteSpace($options.inventory_reference)) {
            throw 'Account ownership needs a complete accounts inventory and reference'
        }
        foreach ($record in $options.accounts) {
            if ($record -isnot [PSCustomObject] -or
                $record.sid -isnot [string] -or
                (-not $bySid.ContainsKey($record.sid) -and $record.sid -notin $approvedRemoval) -or
                -not $record.sid.StartsWith($machineSidPrefix + '-', [StringComparison]::Ordinal) -or
                $records.ContainsKey($record.sid) -or
                $record.owners -isnot [array] -or
                @($record.owners |
                        Where-Object {
                            $_ -isnot [string] -or
                            [string]::IsNullOrWhiteSpace($_) }).Count -or
                @($record.PSObject.Properties |
                        Where-Object {
                            $_.Name -notin @('sid',
                                'owners',
                                'application_exception') }).Count) {
                throw 'Each ownership entry needs a unique existing local SID and owner identifiers'
            }
            if ($record.owners.Count -eq 0) { throw 'An enabled or application account needs an identified owner' }
            $exception = $record.application_exception
            if ($null -ne $exception -and ($exception -isnot [PSCustomObject] -or
                    @('reason',
                        'accessors_reference',
                        'mitigation',
                        'monitoring_reference',
                        'isso_reference' |
                            Where-Object {
                                $exception.$_ -isnot [string] -or
                                [string]::IsNullOrWhiteSpace($exception.$_) }).Count -or
                    @($exception.PSObject.Properties |
                            Where-Object {
                                $_.Name -notin @('reason',
                                    'accessors_reference',
                                    'mitigation',
                                    'monitoring_reference',
                                    'isso_reference') }).Count)) {
                throw 'A required shared application account needs every source-prescribed ISSO exception field'
            }
            $records[$record.sid] = $record
        }
        $configured = $true
    }
    $remove = @()
    if ($null -ne $options.remove_sids) {
        if ($options.remove_sids -isnot [array]) { throw 'remove_sids must be an explicit list' }
        $remove = @($options.remove_sids)
        foreach ($sid in $remove) {
            if ($sid -isnot [string] -or
                -not $records.ContainsKey($sid) -or
                $records[$sid].owners.Count -lt 2 -or
                $null -ne $records[$sid].application_exception) {
                throw 'Only reviewed unapproved shared identities may be removed'
            }
        }
    }
    $sharedCount = 0
    foreach ($user in $users) {
        $sid = $user.SID.Value
        if (-not $records.ContainsKey($sid)) { $unknown += $sid; continue }
        $record = $records[$sid]
        $shared = $record.owners.Count -gt 1
        if ($shared) { $sharedCount++ }
        $ok = -not $shared -or $null -ne $record.application_exception
        $observed += @{ sid = $sid; shared = $shared; approved_exception = $null -ne $record.application_exception; compliant = $ok }
        if (-not $ok -and $sid -in $remove) {
            if ($sid -eq $connectionSid -or [int]$sid.Split('-')[-1] -lt 1000) {
                $unknown += 'The active connection or a protected built-in identity cannot be removed by this operation'
                continue
            }
            $actions += @{ sid = $sid; name = $user.Name }
        }
    }
    $applicable = $sharedCount -gt 0
}
else {
    $pairs = @{}
    if ($null -ne $options.pairs) {
        if ($options.pairs -isnot [array] -or
            $options.inventory_reference -isnot [string] -or
            [string]::IsNullOrWhiteSpace($options.inventory_reference)) {
            throw 'Duty separation needs approved pairs and an inventory reference'
        }
        $ordinary = @{}
        foreach ($pair in $options.pairs) {
            if ($pair -isnot [PSCustomObject] -or
                $pair.privileged_sid -isnot [string] -or
                $pair.privileged_sid -notmatch '^S-1-' -or
                $pairs.ContainsKey($pair.privileged_sid) -or
                $pair.ordinary_name -isnot [string] -or
                $pair.ordinary_name -notmatch '^[A-Za-z0-9_.-]{1,20}$' -or
                ($ordinary.ContainsKey($pair.ordinary_name) -and $ordinary[$pair.ordinary_name] -cne $pair.owner_reference) -or
                $pair.owner_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($pair.owner_reference) -or
                @($pair.PSObject.Properties |
                        Where-Object {
                            $_.Name -notin @('privileged_sid',
                                'ordinary_name',
                                'owner_reference') }).Count) {
                throw 'Duty pairs need unique privileged SIDs, unique local ordinary names and owner references'
            }
            $pairs[$pair.privileged_sid] = $pair
            $ordinary[$pair.ordinary_name] = $pair.owner_reference
        }
        $configured = $true
    }
    $groupSid = if ($RuleId -eq 'V-254238') { 'S-1-5-32-544' } else { 'S-1-5-32-551' }
    $allPrivileged = @($privileged['S-1-5-32-544']) + @($privileged['S-1-5-32-551'])
    $members = @($privileged[$groupSid])
    if ($RuleId -eq 'V-254241') { $applicable = $members.Count -gt 0 }
    foreach ($sid in $members) {
        if (-not $pairs.ContainsKey($sid)) { $unknown += $sid; continue }
        $name = $pairs[$sid].ordinary_name
        $normal = @($users | Where-Object Name -EQ $name)
        $ok = $normal.Count -eq 1 -and $normal[0].Enabled -and $normal[0].SID.Value -ne $sid -and $normal[0].SID.Value -notin $allPrivileged
        $observed += @{ privileged_sid = $sid; ordinary_name = $name; compliant = $ok }
    }
    # Creating an ordinary identity is allowed only for a mapped principal.
    if ($null -ne $options.ordinary_accounts) {
        if ($options.ordinary_accounts -isnot [array]) { throw 'ordinary_accounts must be a list' }
        foreach ($account in $options.ordinary_accounts) {
            if ($account -isnot [PSCustomObject] -or $account.name -notin @($pairs.Values | ForEach-Object ordinary_name) -or
                @($account.PSObject.Properties |
                        Where-Object {
                            $_.Name -notin @('name',
                                'password') }).Count) {
                throw 'Create only explicitly mapped ordinary account names'
            }
            if (@($users | Where-Object Name -EQ $account.name).Count -eq 0) { $actions += @{ name = $account.name } }
        }
    }
}
$Ansible.Result = @{
    domain_controller = $dc
    assessment_complete = ($configured -or -not $applicable) -and $unknown.Count -eq 0
    applicable = $applicable; observed = $observed; unknown = $unknown; actions = $actions
    compliant = $unknown.Count -eq 0 -and @($observed | Where-Object { -not $_.compliant }).Count -eq 0
}
