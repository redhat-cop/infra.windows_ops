[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-205657', 'V-205661', 'V-205847')][string]$RuleId,
    [string]$OptionsJson = '{}', [string]$RotationMetadataJson = '{}',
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
                    'inventory_reference') }).Count) {
    throw 'Unexpected password-lifecycle option'
}
$system = Get-CimInstance Win32_ComputerSystem
if ($system.DomainRole -ge 4) { throw 'The local password backend does not qualify domain-account rotation' }
$users = @(Get-LocalUser)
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
        if ($record -isnot [PSCustomObject] -or $record.sid -isnot [string] -or -not $known.ContainsKey($record.sid) -or $records.ContainsKey($record.sid) -or
            $record.kind -notin @('ordinary', 'application', 'managed_service') -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('sid',
                            'kind',
                            'departure_utc',
                            'dependency_review_reference') }).Count) {
            throw 'Classify each local identity with its exact SID and supported account kind'
        }
        if ($record.departure_utc) {
            if ($record.departure_utc -isnot [string] -or
                $record.departure_utc -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') {
                throw 'Departure dates must be UTC timestamps'
            }
            if ([DateTime]::Parse($record.departure_utc).ToUniversalTime() -gt [DateTime]::UtcNow) { throw 'Departure events cannot be in the future' }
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
        $metadata.minimum_length -isnot [int] -or $metadata.minimum_length -lt 14 -or
        @($metadata.PSObject.Properties |
                Where-Object {
                    $_.Name -notin @('version',
                        'approval_reference',
                        'minimum_length') }).Count) {
        throw 'Rotation metadata requires an existing SID, version, approval reference and minimum length of 14'
    }
}
function Read-Receipt([string]$Sid) {
    $path = Join-Path -Path $root -ChildPath ($Sid + '.json')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    foreach ($entry in @((Split-Path -Parent $root), $root, $path)) {
        $item = Get-Item -LiteralPath $entry -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Password receipt paths must not redirect' }
        $acl = Get-Acl -LiteralPath $entry
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18', 'S-1-5-32-544')) { throw 'Untrusted password receipt owner' }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
                ([int]$ace.FileSystemRights -band 0x500D0156) -ne 0) { throw 'An untrusted principal can modify password evidence' }
        }
    }
    return ConvertFrom-Json -InputObject (Get-Content -LiteralPath $path -Raw)
}
if ($Mode -eq 'Record') {
    if (-not $known.ContainsKey($RecordSid) -or $null -eq $rotations.PSObject.Properties[$RecordSid]) { throw 'Record only a selected, verified rotation' }
    $user = Get-LocalUser -SID $RecordSid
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
$connection = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($user in $users) {
    $sid = $user.SID.Value
    if ($RuleId -eq 'V-205657') { if ($sid -notmatch '-500$' -or -not $user.Enabled) { continue } }
    else {
        if (-not $records.ContainsKey($sid)) { $pending += $sid; continue }
        if ($records[$sid].kind -ne 'application') { continue }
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
    $lapsRequired = $RuleId -eq 'V-205657' -and $system.PartOfDomain
    if ($lapsRequired) { $pending += 'Domain-joined SID-500 rotation requires Windows LAPS policy and operational verification'; $ok = $false }
    $observed += @{ sid = $sid; last_set_utc = if ($last) { $last.ToString('o') } else { $null }; length_receipt_valid = $receiptValid; compliant = $ok }
    $metadata = $rotations.PSObject.Properties[$sid]
    $newVersion = $null -ne $metadata -and (-not $receiptValid -or $receipt.version -cne $metadata.Value.version)
    if ((-not $ok -or $newVersion) -and $null -ne $metadata -and -not $lapsRequired) {
        if ($sid -eq $connection) { $pending += 'Use an alternate administrator before rotating the active connection credential'; continue }
        if ($RuleId -ne 'V-205657' -and
            [string]::IsNullOrWhiteSpace($records[$sid].dependency_review_reference)) {
            $pending += 'Application rotation needs its dependency review reference'
            continue
        }
        $actions += @{ sid = $sid; name = $user.Name }
    }
}
$Ansible.Result = @{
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
