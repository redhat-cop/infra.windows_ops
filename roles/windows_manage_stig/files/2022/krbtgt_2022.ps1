[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-254427')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Get-StigKrbtgtDecision {
    param([DateTime]$NowUtc, [DateTime]$LastSetUtc, [ValidateRange(0, 2)][int]$Phase,
        [string]$RequestedFirst = '', [string]$RecordedFirst = '', [string]$RecordedSecond = '',
        [bool]$ReplicaHealthy = $false, [double]$TicketLifetimeHours = 10)
    $pendingFirst = -not [string]::IsNullOrWhiteSpace($RecordedFirst) -and [string]::IsNullOrWhiteSpace($RecordedSecond)
    $due = $LastSetUtc -lt $NowUtc.AddDays(-180)
    $pending = $pendingFirst
    $reset = $false
    if ($Phase -eq 1) { $reset = $due -and -not $pending -and $ReplicaHealthy }
    elseif ($Phase -eq 2) {
        if ($RequestedFirst -notmatch '^\d{4}-\d\d-\d\dT.+Z$') { throw 'Phase 2 requires the exact native first-reset UTC timestamp' }
        $first = [DateTime]::Parse($RequestedFirst).ToUniversalTime()
        if ($first -gt $NowUtc -or $LastSetUtc -lt $first) { throw 'The first reset is newer than actual observed domain state' }
        if ($pendingFirst -and $RecordedFirst -cne $RequestedFirst) { throw 'The requested first reset differs from the protected domain receipt' }
        if ($LastSetUtc.ToString('o') -ceq $RequestedFirst) {
            $pending = $true
            $reset = $ReplicaHealthy -and $NowUtc -gt $first.AddHours([Math]::Max(10, $TicketLifetimeHours))
        }
    }
    return @{ due = $due; in_progress = $pending; can_reset = $reset; compliant = -not $due -and -not $pending -and $ReplicaHealthy }
}
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('phase',
                'first_reset_utc',
                'approval_reference')).Count) {
    throw 'Unexpected krbtgt rotation option'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'V-254427 requires a native DC' }
Import-Module ActiveDirectory
$domain = Get-ADDomain -Server $env:COMPUTERNAME
$server = $domain.PDCEmulator
$sid = $domain.DomainSID.Value + '-502'
$account = Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet
if ($null -eq $account.PasswordLastSet) { throw 'krbtgt password-last-set evidence is unavailable' }
$last = $account.PasswordLastSet.ToUniversalTime()
$controllers = @(Get-ADDomainController -Filter * -Server $server | Where-Object { -not $_.IsReadOnly })
$replication = @(); $healthy = $true
foreach ($dc in $controllers) {
    $copy = Get-ADUser -Identity $sid -Server $dc.HostName -Properties PasswordLastSet
    $failures = @(Get-ADReplicationFailure -Target $dc.HostName -Scope Server)
    $partners = @(Get-ADReplicationPartnerMetadata -Target $dc.HostName -Scope Server)
    $ok = $copy.PasswordLastSet.ToUniversalTime() -eq $last -and
    $failures.Count -eq 0 -and
    @($partners |
            Where-Object LastReplicationResult -NE 0).Count -eq 0
    if (-not $ok) { $healthy = $false }
    $replication += @{ dc = $dc.HostName; password_last_set_utc = $copy.PasswordLastSet.ToUniversalTime().ToString('o'); replication_healthy = $ok }
}
$receiptRoot = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022\Krbtgt'
$receiptPath = Join-Path -Path $receiptRoot -ChildPath ($domain.DomainSID.Value + '.json')
$receipt = $null
if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
    foreach ($path in @((Split-Path -Parent $receiptRoot), $receiptRoot, $receiptPath)) {
        $item = Get-Item -LiteralPath $path -Force
        $acl = Get-Acl -LiteralPath $path
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18',
                'S-1-5-32-544')) {
            throw 'Untrusted krbtgt rotation receipt identity'
        }
        if (@($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
                    $_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
                    ([int]$_.FileSystemRights -band 0x500D0156) -ne 0 }).Count) { throw 'Untrusted principal can modify krbtgt rotation evidence' }
    }
    $receipt = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $receiptPath -Raw)
    if ($receipt.domain_sid -cne $domain.DomainSID.Value -or
        $receipt.krbtgt_sid -cne $sid) {
        throw 'Rotation evidence belongs to another domain identity'
    }
}
$pending = @(); $phase = $options.phase
if ($null -ne $phase -and
 ($phase -isnot [int] -or $phase -notin @(1,
        2) -or
    [string]::IsNullOrWhiteSpace($options.approval_reference))) {
    throw 'Approve an explicit first or second reset phase'
}
$recordedFirst = if ($null -ne $receipt) { [string]$receipt.first_reset_utc } else { '' }
$recordedSecond = if ($null -ne $receipt) { [string]$receipt.second_reset_utc } else { '' }
$selectedPhase = if ($null -eq $phase) { 0 } else { [int]$phase }
$hours = 10
if ($selectedPhase -eq 2 -and $last.ToString('o') -ceq $options.first_reset_utc) {
    $template = '\\' + $domain.DNSRoot + '\SYSVOL\' + $domain.DNSRoot +
    '\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
    $text = [IO.File]::ReadAllText($template)
    $ticket = [regex]::Matches($text, '(?im)^\s*MaxTicketAge\s*=\s*(\d+)\s*$')
    $service = [regex]::Matches($text, '(?im)^\s*MaxServiceAge\s*=\s*(\d+)\s*$')
    if ($ticket.Count -ne 1 -or $service.Count -ne 1) { throw 'Resolve the actual ticket lifetime policy before a second reset' }
    $hours = [Math]::Max(10, [Math]::Max([int]$ticket[0].Groups[1].Value, [double]$service[0].Groups[1].Value / 60))
}
$decisionParameters = @{
    NowUtc = [DateTime]::UtcNow
    LastSetUtc = $last
    Phase = $selectedPhase
    RequestedFirst = [string]$options.first_reset_utc
    RecordedFirst = $recordedFirst
    RecordedSecond = $recordedSecond
    ReplicaHealthy = $healthy
    TicketLifetimeHours = $hours
}
$decision = Get-StigKrbtgtDecision @decisionParameters
$due = $decision.due
$inProgress = $decision.in_progress
$canReset = $decision.can_reset
if ($inProgress -or ($selectedPhase -eq 1 -and $canReset)) {
    $pending += ('Retain the native first-reset timestamp and complete phase 2 after the effective ticket lifetime ' +
        'and healthy replication; one reset is not a completed rotation')
}
if ($Apply -and $canReset) {
    if (-not $healthy) { throw 'All writable DCs must converge and report healthy replication before resetting krbtgt' }
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($sid, ('Perform approved krbtgt reset phase ' + $phase))) {
        $bytes = New-Object byte[] 96
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $random.GetBytes($bytes); $password = ConvertTo-SecureString -String ([Convert]::ToBase64String($bytes) + '!aA9') -AsPlainText -Force }
        finally { $random.Dispose(); [Array]::Clear($bytes, 0, $bytes.Length) }
        $lock = $null
        try {
            # One PDC-side directory object serializes cooperating runs across
            # different controllers; never adopt/delete a pre-existing lock.
            $lockParameters = @{
                Name = 'InfraWindowsOpsSTIG2022KrbtgtRotationLock'
                Type = 'container'
                Path = 'CN=System,' + $domain.DistinguishedName
                Server = $server
                OtherAttributes = @{ description = 'infra.windows_ops source-bound krbtgt rotation lock' }
                PassThru = $true
            }
            $lock = New-ADObject @lockParameters
            $current = Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet
            if ($current.PasswordLastSet.ToUniversalTime() -ne $last) {
                throw 'krbtgt changed concurrently; reread domain state before another reset'
            }
            Set-ADAccountPassword -Identity $sid -Server $server -Reset -NewPassword $password
            $written = (Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet).PasswordLastSet.ToUniversalTime().ToString('o')
            $proof = @{
                domain_sid = $domain.DomainSID.Value
                krbtgt_sid = $sid
                first_reset_utc = if ($phase -eq 1) { $written } else { $options.first_reset_utc }
                second_reset_utc = if ($phase -eq 2) { $written } else { $null }
                approval_reference = $options.approval_reference
            }
            [IO.File]::WriteAllText($receiptPath, ($proof | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
        }
        finally {
            $password.Dispose()
            if ($null -ne $lock) { Remove-ADObject -Identity $lock.ObjectGUID -Server $server -Confirm:$false }
        }
    }
}
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = -not $due -and -not $inProgress -and $healthy
    observed = @{
        domain_sid = $domain.DomainSID.Value
        krbtgt_sid = $sid
        password_last_set_utc = $last.ToString('o')
        writable_controllers = $replication
        phase2_pending = [bool]$inProgress; recorded_first_reset_utc = $recordedFirst
    }
    pending = $pending
    manual_requirements = @(('The domain owner schedules two distinct reset phases, retains the native first-reset timestamp and ' +
            'approves the maintenance. Never run rapid consecutive resets; schedule the second apply after ' +
            'ticket lifetime and replication convergence.'))
    notes = ('Pin domain RID 502 and the PDC. Two resumable explicit phases enforce actual timestamp, ticket ' +
        'lifetime and writable-DC convergence. A single fresh timestamp during phase 2 is not a completed ' +
        'rotation.')
}
