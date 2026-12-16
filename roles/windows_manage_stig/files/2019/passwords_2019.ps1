[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-205657', 'V-205661', 'V-205847')][string]$RuleId,
    [string]$OptionsJson = '{}', [string]$RotationMetadataJson = '{}', [string]$LapsStateJson = '{}',
    [ValidateSet('Read', 'Record')][string]$Mode = 'Read', [string]$RecordSid = ''
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$rotations = ConvertFrom-Json -InputObject $RotationMetadataJson
if ($options -isnot [PSCustomObject] -or $rotations -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('accounts',
                    'inventory_reference', 'laps', 'password_policy_reference') }).Count) {
    throw 'Unexpected password-lifecycle option'
}
$system = Get-CimInstance Win32_ComputerSystem
$dc = $system.DomainRole -in @(4, 5)
if ($dc) {
    Import-Module ActiveDirectory
    $users = @(Get-ADUser -Filter * -Server $env:COMPUTERNAME -Properties PasswordLastSet |
            ForEach-Object {
                [PSCustomObject]@{
                    SID = $_.SID
                    Name = $_.SamAccountName
                    Enabled = $_.Enabled
                    PasswordLastSet = $_.PasswordLastSet
                } })
}
else { $users = @(Get-LocalUser) }
$known = @{}
foreach ($user in $users) { $known[$user.SID.Value] = $user }
$records = @{}
$configured = $RuleId -eq 'V-205657'
if ($null -ne $options.accounts) {
    if ($options.accounts -isnot [array] -or
        $options.inventory_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.inventory_reference)) {
        throw 'Application password checks need a complete local account classification inventory'
    }
    foreach ($record in $options.accounts) {
        if ($record -isnot [PSCustomObject] -or
            $record.sid -isnot [string] -or
            -not $known.ContainsKey($record.sid) -or
            $records.ContainsKey($record.sid) -or
            $record.kind -notin @('ordinary', 'application', 'managed_service') -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('sid',
                            'kind',
                            'departure_utc',
                            'dependency_review_reference', 'services') }).Count) {
            throw 'Classify each local identity with its exact SID and supported account kind'
        }
        if ($record.departure_utc) {
            if ($record.departure_utc -isnot [string] -or
                $record.departure_utc -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') {
                throw 'Departure dates must be UTC timestamps'
            }
            if ([DateTime]::Parse($record.departure_utc).ToUniversalTime() -gt [DateTime]::UtcNow) {
                throw 'Departure events cannot be in the future'
            }
        }
        $records[$record.sid] = $record
    }
    $configured = $true
}
$root = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2019\PasswordReceipts'
foreach ($property in $rotations.PSObject.Properties) {
    $metadata = $property.Value
    if (-not $known.ContainsKey($property.Name) -or $metadata -isnot [PSCustomObject] -or
        $metadata.version -isnot [string] -or [string]::IsNullOrWhiteSpace($metadata.version) -or
        $metadata.approval_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($metadata.approval_reference) -or
        ($metadata.minimum_length -isnot [int] -and $metadata.minimum_length -isnot [long]) -or $metadata.minimum_length -lt 14 -or
        @($metadata.PSObject.Properties |
                Where-Object {
                    $_.Name -notin @('version',
                        'approval_reference',
                        'minimum_length') }).Count) {
        throw 'Rotation metadata requires an existing SID, version, approval reference and minimum length of 14'
    }
}
function ConvertFrom-StigPasswordReceipt([string]$Json) {
    $parameters = @{ InputObject = $Json }
    if ((Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $parameters.DateKind = 'String' }
    return ConvertFrom-Json @parameters
}
function Read-Receipt([string]$Sid) {
    $path = Join-Path -Path $root -ChildPath ($Sid + '.json')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    foreach ($entry in @((Split-Path -Parent $root), $root, $path)) {
        $item = Get-Item -LiteralPath $entry -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Password receipt paths must not redirect' }
        $acl = Get-Acl -LiteralPath $entry
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18',
                'S-1-5-32-544')) {
            throw 'Untrusted password receipt owner'
        }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
                ([int]$ace.FileSystemRights -band 0x500D0156) -ne 0) { throw 'An untrusted principal can modify password evidence' }
        }
    }
    return ConvertFrom-StigPasswordReceipt -Json (Get-Content -LiteralPath $path -Raw)
}
if ($Mode -eq 'Record') {
    if (-not $known.ContainsKey($RecordSid) -or
        $null -eq $rotations.PSObject.Properties[$RecordSid]) {
        throw 'Record only a selected, verified rotation'
    }
    $user = if ($dc) { Get-ADUser -Identity $RecordSid -Server $env:COMPUTERNAME -Properties PasswordLastSet } else { Get-LocalUser -SID $RecordSid }
    if ($null -eq $user.PasswordLastSet) { throw 'Native password-last-set evidence is unavailable' }
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($RecordSid, 'Record a protected secret-free applied-password receipt')) {
        $metadata = $rotations.$RecordSid
        $receipt = @{
            sid = $RecordSid
            password_last_set_utc = $user.PasswordLastSet.ToUniversalTime().ToString('o')
            version = $metadata.version
            minimum_length = $metadata.minimum_length
            approval_reference = $metadata.approval_reference
        }
        $path = Join-Path -Path $root -ChildPath ($RecordSid + '.json')
        [IO.File]::WriteAllText($path, ($receipt | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
        $Ansible.Changed = $true
    }
    return
}
$pending = @()
$observed = @()
$actions = @()
$applicable = $false
$nativeServices = @(Get-CimInstance -ClassName Win32_Service)
$connection = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($user in $users) {
    $sid = $user.SID.Value
    if ($RuleId -eq 'V-205657') { if ($dc -or $sid -notmatch '-500$' -or -not $user.Enabled) { continue } }
    else {
        if (-not $records.ContainsKey($sid)) { $pending += $sid; continue }
        if ($records[$sid].kind -ne 'application') { continue }
    }
    $serviceDependencies = @()
    $unresolvedServiceDependency = $false
    if ($RuleId -ne 'V-205657') {
        $selection = $records[$sid].services
        if ($null -ne $selection -and
 ($selection -isnot [array] -or
            @($selection |
                    Where-Object {
                        $_ -isnot [string] -or
                        $_ -notmatch '^[A-Za-z0-9_. $-]+$' }).Count)) {
            throw 'Select literal existing service names for credential dependency updates'
        }
        foreach ($service in $nativeServices) {
            $startName = [string]$service.StartName
            $accountName = ($startName -split '\\')[-1].Split('@')[0]
            if ($accountName -ine $user.Name) { continue }
            $boundSid = try { ([Security.Principal.NTAccount]$startName).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $null }
            if ($startName -ieq ('.\' + $user.Name) -or $startName -ieq ($env:COMPUTERNAME + '\' + $user.Name)) { $boundSid = $sid }
            if ($null -eq $boundSid) {
                $pending += ('Resolve the actual service logon identity before rotation: ' + $service.Name)
                $unresolvedServiceDependency = $true
                continue
            }
            if ($boundSid -cne $sid) { continue }
            if ($service.Name -in @('WinRM',
                    'sshd',
                    'Netlogon',
                    'NTDS',
                    'Kdc')) {
                throw 'Core management/domain service identities are outside application credential rotation'
            }
            if ($service.Name -notin @($selection)) {
                $pending += ('Approve the discovered service credential dependency before rotating this SID: ' + $service.Name)
            }
            $serviceDependencies += @{ name = $service.Name; username = $startName; was_running = $service.State -eq 'Running' }
        }
        foreach ($name in @($selection |
                    Where-Object {
                        $null -ne $_ })) {
            if ($name -notin @($serviceDependencies |
                        ForEach-Object { $_.name })) {
                throw 'An approved service dependency is not bound to the selected account SID'
            }
        }
    }
    $applicable = $true
    $last = if ($null -ne $user.PasswordLastSet) { $user.PasswordLastSet.ToUniversalTime() } else { $null }
    $receipt = Read-Receipt $sid
    $receiptValid = $null -ne $last -and $null -ne $receipt -and $receipt.sid -eq $sid -and
    $receipt.password_last_set_utc -ceq $last.ToString('o') -and $receipt.minimum_length -ge 14
    $ok = $false
    if ($RuleId -eq 'V-205661') { $ok = $receiptValid }
    elseif ($null -ne $last) {
        $limit = if ($RuleId -eq 'V-205657') { [DateTime]::UtcNow.AddDays(-60) } else { [DateTime]::UtcNow.AddYears(-1) }
        $ok = $last -ge $limit
        if ($RuleId -eq 'V-205847' -and
            $records[$sid].departure_utc) {
            $ok = $ok -and
            $last -ge [DateTime]::Parse($records[$sid].departure_utc).ToUniversalTime()
        }
    }
    $lapsObserved = $null
    $lapsRequired = $RuleId -eq 'V-205657' -and $system.PartOfDomain -and -not $dc
    if ($lapsRequired) {
        $laps = ConvertFrom-Json -InputObject $LapsStateJson
        $lapsObserved = $laps.observed
        $ok = $ok -and $laps.compliant
        if (-not $laps.assessment_complete) { $pending += $laps.pending }
    }
    $observed += @{
        sid = $sid
        last_set_utc = if ($last) {
            $last.ToString('o')
        }
        else {
            $null
        }
        length_receipt_valid = $receiptValid; laps = $lapsObserved
        compliant = $ok
    }
    $metadata = $rotations.PSObject.Properties[$sid]
    $newVersion = $null -ne $metadata -and (-not $receiptValid -or $receipt.version -cne $metadata.Value.version)
    if ((-not $ok -or $newVersion) -and $null -ne $metadata -and -not $lapsRequired) {
        if ($sid -eq $connection) { $pending += 'Use an alternate administrator before rotating the active connection credential'; continue }
        if ($RuleId -ne 'V-205657' -and
            [string]::IsNullOrWhiteSpace($records[$sid].dependency_review_reference)) {
            $pending += 'Application rotation needs its dependency review reference'
            continue
        }
        if ($unresolvedServiceDependency) { continue }
        if ($RuleId -ne 'V-205657' -and @($serviceDependencies | Where-Object { $_.name -notin @($records[$sid].services) }).Count) { continue }
        $actions += @{ sid = $sid; name = $user.Name; services = $serviceDependencies }
    }
}
if ($RuleId -eq 'V-205661' -and $applicable -and [string]::IsNullOrWhiteSpace($options.password_policy_reference)) {
    $pending += 'Review the actual organizational policy requiring at least 14 characters for every manually managed application/service account'
}
$Ansible.Result = @{
    domain_controller = $dc
    domain_server = $env:COMPUTERNAME
    assessment_complete = $configured -and
    $pending.Count -eq 0
    applicable = $applicable
    observed = $observed
    pending = $pending
    actions = $actions
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
