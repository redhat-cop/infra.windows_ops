[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('V-254267', 'V-254268', 'V-254256')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [string[]]$ApplicationSids = @()
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$allowed = if ($RuleId -eq 'V-254256') { @('disable_sids', 'retained_accounts', 'approval_reference') } else { @('accounts', 'inventory_reference') }
if ($options -isnot [PSCustomObject] -or @($options.PSObject.Properties | Where-Object { $_.Name -notin $allowed }).Count) {
    throw 'Unexpected lifecycle option for this 2022 source rule'
}
function Convert-RecordedTime($Value) {
    if ($Value -isnot [string] -or
        $Value -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') {
        throw 'Account lifecycle dates must be UTC YYYY-MM-DDTHH:MM:SSZ'
    }
    return [DateTime]::ParseExact($Value,
        "yyyy-MM-dd'T'HH:mm:ss'Z'",
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
}
$records = @{}
$retained = @{}
$disableSids = @()
$configured = $false
if ($RuleId -eq 'V-254256') {
    if ($null -ne $options.disable_sids) {
        if ($options.disable_sids -isnot [array] -or [string]::IsNullOrWhiteSpace($options.approval_reference)) {
            throw 'Reviewed disable_sids must be a list with an approval_reference'
        }
        foreach ($sid in $options.disable_sids) {
            if ($sid -isnot [string] -or $sid -notmatch '^S-1-5-21-(\d+-){3}\d+$') { throw 'An account removal approval needs an exact SID' }
        }
        $disableSids = @($options.disable_sids)
    }
    if ($null -ne $options.retained_accounts) {
        if ($options.retained_accounts -isnot [array]) { throw 'retained_accounts must be a list of SID/approval_reference records' }
        foreach ($record in $options.retained_accounts) {
            if ($record -isnot [PSCustomObject] -or $record.sid -notmatch '^S-1-5-21-(\d+-){3}\d+$' -or
                [string]::IsNullOrWhiteSpace($record.approval_reference) -or
                (@($record.PSObject.Properties.Name |
                        Sort-Object) -join ',') -ne 'approval_reference,sid') {
                throw 'A retained inactive account needs its exact SID and ISSO reference'
            }
            if ($retained.ContainsKey($record.sid)) { throw 'Duplicate retained SID' }
            $retained[$record.sid] = $record.approval_reference
        }
    }
    $configured = $true
}
elseif ($null -ne $options.accounts) {
    if ($options.accounts -isnot [array] -or $options.inventory_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.inventory_reference)) { throw 'Account classifications need a list and an inventory_reference' }
    foreach ($record in $options.accounts) {
        if ($record -isnot [PSCustomObject] -or $record.sid -isnot [string] -or $record.sid -notmatch '^S-1-5-21-(\d+-){3}\d+$' -or
            $record.kind -notin @('ordinary', 'application', 'temporary', 'emergency') -or
            @($record.PSObject.Properties.Name |
                    Where-Object {
                        $_ -notin @('sid',
                            'kind',
                            'issued_at',
                            'ongoing_crisis',
                            'crisis_resolved_at',
                            'crisis_reference') }).Count) {
            throw 'Each lifecycle classification needs an exact SID, supported kind and typed source fields'
        }
        if ($records.ContainsKey($record.sid)) { throw 'Duplicate classified account SID' }
        if ($record.kind -in @('temporary', 'emergency')) {
            $issued = Convert-RecordedTime $record.issued_at
            if ($issued -gt [DateTime]::UtcNow.AddMinutes(5)) { throw 'The account issue time cannot be in the future' }
        }
        if ($null -ne $record.ongoing_crisis -and $record.ongoing_crisis -isnot [bool]) { throw 'ongoing_crisis must be a boolean' }
        if ($record.ongoing_crisis -and ([string]::IsNullOrWhiteSpace($record.crisis_reference) -or $record.crisis_resolved_at)) {
            throw 'An ongoing crisis needs an incident reference and cannot also be resolved'
        }
        if ($record.crisis_resolved_at) { $null = Convert-RecordedTime $record.crisis_resolved_at }
        $records[$record.sid] = $record
    }
    $configured = $true
}
$dc = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5)
if ($dc) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $users = @(Get-ADUser -Filter * -Server $env:COMPUTERNAME -Properties AccountExpirationDate, LastLogonDate, whenCreated | ForEach-Object {
            @{
                sid = $_.SID.Value
                name = $_.SamAccountName
                enabled = $_.Enabled
                expires = $_.AccountExpirationDate
                last_logon = $_.LastLogonDate
                created = $_.whenCreated
            }
        })
}
else {
    $users = @(Get-LocalUser | ForEach-Object {
            @{ sid = $_.SID.Value; name = $_.Name; enabled = $_.Enabled; expires = $_.AccountExpires; last_logon = $_.LastLogon; created = $null }
        })
}
$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$actions = @()
$observed = @()
$unknown = @()
$applicableCount = 0
foreach ($user in $users | Sort-Object sid) {
    if (-not $user.enabled) {
        $category = if ($RuleId -eq 'V-254267') { 'temporary' } else { 'emergency' }
        if ($RuleId -ne 'V-254256' -and $records.ContainsKey($user.sid) -and $records[$user.sid].kind -eq $category) {
            $applicableCount++
            $observed += @{ sid = $user.sid; name = $user.name; enabled = $false; compliant = $true; reason = 'Classified account is disabled' }
        }
        continue
    }
    $valid = $true
    $reason = 'Not in this source account category'
    $action = $null
    if ($RuleId -eq 'V-254256') {
        if ($user.sid -match '-500$' -or $user.sid -in $ApplicationSids) { continue }
        $applicableCount++
        $inactive = $null -eq $user.last_logon -or $user.last_logon.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-35)
        $valid = -not $inactive -or $retained.ContainsKey($user.sid)
        $reason = if ($retained.ContainsKey($user.sid)) {
            'Retained with an ISSO reference'
        }
        elseif ($inactive) {
            'Inactive or never logged on; review required'
        }
        else {
            'Used within 35 days'
        }
        if (-not $valid -and $user.sid -in $disableSids) { $action = @{ sid = $user.sid; name = $user.name; disable = $true; expiration = $null } }
    }
    else {
        if (-not $records.ContainsKey($user.sid)) {
            $unknown += $user.sid
            $valid = $false
            $reason = 'Enabled identity has no reviewed account classification'
        }
        else {
            $record = $records[$user.sid]
            $kind = if ($RuleId -eq 'V-254267') { 'temporary' } else { 'emergency' }
            if ($record.kind -ne $kind) { continue }
            $applicableCount++
            $issued = Convert-RecordedTime $record.issued_at
            if ($null -ne $user.created -and $user.created.ToUniversalTime() -lt $issued) { $issued = $user.created.ToUniversalTime() }
            $deadline = $issued.AddHours(72)
            $resolved = $kind -eq 'emergency' -and
            $record.crisis_resolved_at -and
 (Convert-RecordedTime $record.crisis_resolved_at) -le [DateTime]::UtcNow
            $ongoing = $kind -eq 'emergency' -and $record.ongoing_crisis
            $valid = -not $resolved -and ($ongoing -or ($null -ne $user.expires -and $user.expires.ToUniversalTime() -le $deadline))
            $reason = if ($resolved) {
                'Crisis resolved; account must be disabled'
            }
            elseif ($ongoing) {
                'Ongoing crisis documented by incident owner'
            }
            else {
                'Expiration must be no later than issue time plus 72 hours'
            }
            if (-not $valid) {
                $action = @{
                    sid = $user.sid
                    name = $user.name
                    disable = $resolved -or
                    $deadline -le [DateTime]::UtcNow
                    expiration = $deadline.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                }
            }
        }
    }
    $observed += @{
        sid = $user.sid
        name = $user.name
        enabled = $true
        expires = if ($user.expires) {
            $user.expires.ToUniversalTime().ToString('o')
        }
        else {
            $null
        }
        last_logon = if ($user.last_logon) { $user.last_logon.ToUniversalTime().ToString('o') } else { $null }
        compliant = [bool]$valid; reason = $reason
    }
    if ($null -ne $action -and $action.sid -ne $currentSid) { $actions += $action }
}
$Ansible.Result = @{
    domain_controller = $dc
    domain_server = $env:COMPUTERNAME
    assessment_complete = $configured -and $unknown.Count -eq 0
    applicable = $RuleId -eq 'V-254256' -or $applicableCount -gt 0 -or $unknown.Count -gt 0 -or -not $configured
    compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = $observed
    unclassified_enabled_sids = $unknown
    actions = $actions
}
