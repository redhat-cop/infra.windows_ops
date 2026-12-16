[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-205877')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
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
            $reset = $pendingFirst -and $ReplicaHealthy -and $NowUtc -gt $first.AddHours([Math]::Max(10, $TicketLifetimeHours))
        }
    }
    return @{ due = $due; in_progress = $pending; can_reset = $reset; compliant = -not $due -and -not $pending -and $ReplicaHealthy }
}
function ConvertFrom-StigKrbtgtJson {
    param([string]$Json)
    $parameters = @{ InputObject = $Json }
    # PowerShell 7.5+ otherwise turns exact UTC receipt strings into DateTime
    # objects. Keep the same wire representation as Windows PowerShell 5.1.
    if ((Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $parameters.DateKind = 'String' }
    return ConvertFrom-Json @parameters
}
$options = ConvertFrom-StigKrbtgtJson -Json $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('phase',
                'first_reset_utc',
                'approval_reference')).Count) {
    throw 'Unexpected krbtgt rotation option'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'V-205877 requires a native DC' }
Import-Module ActiveDirectory
$domain = Get-ADDomain -Server $env:COMPUTERNAME
$server = $domain.PDCEmulator
$sid = $domain.DomainSID.Value + '-502'
$account = Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet
if ($null -eq $account.PasswordLastSet) { throw 'krbtgt password-last-set evidence is unavailable' }
$last = $account.PasswordLastSet.ToUniversalTime()
$controllers = @(Get-ADDomainController -Filter * -Server $server | Where-Object { -not $_.IsReadOnly })
if ($controllers.Count -eq 0 -or $server -notin @($controllers.HostName)) { throw 'A complete writable-DC inventory including the PDC is required' }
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
# All controllers read the same domain-SID-bound receipt directly from the PDC.
# The directory owner and every effective write ACE are checked before trusting it.
$receiptName = 'InfraWindowsOpsSTIG2019KrbtgtRotationState'
$receiptBase = 'CN=System,' + $domain.DistinguishedName
$forestRoot = Get-ADDomain -Identity $domain.Forest -Server $server
$trustedReceiptSids = @('S-1-5-18', 'S-1-5-32-544', ($domain.DomainSID.Value + '-512'), ($forestRoot.DomainSID.Value + '-519'))
function Get-StigKrbtgtReceipt {
    $entries = @(Get-ADObject -LDAPFilter ('(cn=' + $receiptName + ')') -SearchBase $receiptBase `
            -SearchScope OneLevel -Server $server -Properties description, nTSecurityDescriptor)
    if ($entries.Count -eq 0) { return $null }
    if ($entries.Count -ne 1) { throw 'Rotation state identity is ambiguous' }
    $entry = $entries[0]
    $acl = $entry.nTSecurityDescriptor
    if ($null -eq $acl -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trustedReceiptSids) {
        throw 'Untrusted domain rotation receipt owner'
    }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        # Reject write-property, create/delete child, extended/control and ownership
        # rights held by identities outside the domain/forest administrative boundary.
        if ($ace.AccessControlType -eq 'Allow' -and
            -not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            $ace.IdentityReference.Value -notin $trustedReceiptSids -and
            ([int]$ace.ActiveDirectoryRights -band 0xD016B) -ne 0) {
            throw 'Untrusted principal can modify domain rotation evidence'
        }
    }
    if (@($entry.description).Count -ne 1) { throw 'Rotation receipt must have exactly one state record' }
    $encoded = [string]@($entry.description)[0]
    $proof = ConvertFrom-StigKrbtgtJson -Json $encoded
    if ($proof.domain_sid -cne $domain.DomainSID.Value -or $proof.krbtgt_sid -cne $sid) {
        throw 'Rotation evidence belongs to another domain identity'
    }
    return @{ entry = $entry; proof = $proof; encoded = $encoded }
}
$state = Get-StigKrbtgtReceipt
$receipt = if ($null -ne $state) { $state.proof } else { $null }
$pending = @(); $phase = $options.phase
if ($null -ne $phase -and
 (($phase -isnot [int] -and $phase -isnot [long]) -or $phase -notin @(1,
        2) -or
    [string]::IsNullOrWhiteSpace($options.approval_reference))) {
    throw 'Approve an explicit first or second reset phase'
}
$recordedFirst = if ($null -ne $receipt) { [string]$receipt.first_reset_utc } else { '' }
$recordedSecond = if ($null -ne $receipt) { [string]$receipt.second_reset_utc } else { '' }
$selectedPhase = if ($null -eq $phase) { 0 } else { [int]$phase }
$hours = 10
$ticketPolicyVerified = $false
if ($selectedPhase -eq 2 -and $last.ToString('o') -ceq $options.first_reset_utc) {
    # The default GPO file alone is not proof of the winning KDC policy.
    # Query every writable KDC through authenticated domain PowerShell remoting.
    $readLifetime = {
        $ErrorActionPreference = 'Stop'
        $computer = Get-CimInstance Win32_ComputerSystem
        if ($computer.DomainRole -notin @(4, 5)) { throw 'Ticket-policy target is not a native DC' }
        $temporary = [IO.Path]::GetTempFileName()
        try {
            & "$env:SystemRoot\System32\secedit.exe" /export /mergedpolicy /cfg $temporary /areas SECURITYPOLICY /quiet | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Effective KDC policy export failed' }
            $text = Get-Content -LiteralPath $temporary -Raw
            $ticket = [regex]::Matches($text, '(?im)^\s*MaxTicketAge\s*=\s*(\d+)\s*$')
            $service = [regex]::Matches($text, '(?im)^\s*MaxServiceAge\s*=\s*(\d+)\s*$')
            if ($ticket.Count -ne 1 -or $service.Count -ne 1 -or
                [double]$ticket[0].Groups[1].Value -le 0 -or [double]$service[0].Groups[1].Value -le 0) {
                throw 'Resolve finite effective ticket and service lifetimes before a second reset'
            }
            return @{
                computer = $env:COMPUTERNAME; domain = $computer.Domain
                ticket_hours = [double]$ticket[0].Groups[1].Value
                service_hours = [double]$service[0].Groups[1].Value / 60
            }
        }
        finally { Remove-Item -LiteralPath $temporary -Force }
    }
    foreach ($dc in $controllers) {
        $proof = @(Invoke-Command -ComputerName $dc.HostName -ScriptBlock $readLifetime -ErrorAction Stop)
        if ($proof.Count -ne 1 -or $proof[0].computer -ine ($dc.HostName -split '\.')[0] -or
            $proof[0].domain -ine $domain.DNSRoot -or $proof[0].ticket_hours -le 0 -or $proof[0].service_hours -le 0) {
            throw 'Effective ticket policy does not match the discovered writable DC'
        }
        $hours = [Math]::Max($hours, [Math]::Max($proof[0].ticket_hours, $proof[0].service_hours))
    }
    $ticketPolicyVerified = $true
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
if ($null -ne $receipt -and $receipt.pending_reset) {
    # An interrupted reset must be reconciled by the directory owner. Never infer
    # completion from a fresh password timestamp or repeat an uncertain reset.
    $decision.in_progress = $true
    $decision.can_reset = $false
    $decision.compliant = $false
}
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
                Name = 'InfraWindowsOpsSTIG2019KrbtgtRotationLock'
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
            $lockedState = Get-StigKrbtgtReceipt
            if (($null -eq $lockedState) -ne ($null -eq $state) -or
                ($null -ne $state -and ($lockedState.encoded -cne $state.encoded))) {
                throw 'Rotation evidence changed concurrently; reread domain state'
            }
            # Persist intent BEFORE changing the password. A failure between the
            # reset and final receipt update remains unresolved on every DC.
            $intent = @{
                domain_sid = $domain.DomainSID.Value
                krbtgt_sid = $sid
                first_reset_utc = $recordedFirst
                second_reset_utc = $recordedSecond
                pending_reset = $true
                phase = $phase
                approval_reference = $options.approval_reference
            }
            $encodedIntent = $intent | ConvertTo-Json -Compress
            if ($null -eq $state) {
                $stateParameters = @{
                    Name = $receiptName; Type = 'container'; Path = $receiptBase; Server = $server
                    OtherAttributes = @{ description = $encodedIntent }
                }
                New-ADObject @stateParameters
            }
            else {
                Set-ADObject -Identity $state.entry.ObjectGUID -Server $server -Replace @{ description = $encodedIntent }
            }
            $preparedState = Get-StigKrbtgtReceipt
            if ($null -eq $preparedState -or -not $preparedState.proof.pending_reset) {
                throw 'Protected domain rotation intent was not persisted'
            }
            Set-ADAccountPassword -Identity $sid -Server $server -Reset -NewPassword $password
            $written = (Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet).PasswordLastSet.ToUniversalTime().ToString('o')
            $proof = @{
                domain_sid = $domain.DomainSID.Value
                krbtgt_sid = $sid
                first_reset_utc = if ($phase -eq 1) { $written } else { $options.first_reset_utc }
                second_reset_utc = if ($phase -eq 2) { $written } else { $null }
                approval_reference = $options.approval_reference
                pending_reset = $false
            }
            Set-ADObject -Identity $preparedState.entry.ObjectGUID -Server $server -Replace @{ description = ($proof | ConvertTo-Json -Compress) }
        }
        finally {
            $password.Dispose()
            if ($null -ne $lock) { Remove-ADObject -Identity $lock.ObjectGUID -Server $server -Confirm:$false }
        }
    }
}
$stable = (Get-ADUser -Identity $sid -Server $server -Properties PasswordLastSet).PasswordLastSet.ToUniversalTime() -eq $last
$Ansible.Result = @{
    assessment_complete = $stable; applicable = $true; compliant = -not $due -and -not $inProgress -and $healthy
    observed = @{
        receipt_server = $server
        receipt_scope = 'domain directory'
        effective_ticket_wait_hours = $hours
        effective_ticket_policy_verified = $ticketPolicyVerified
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
        'rotation. Protected domain-directory state on the PDC is shared by every controller; an interrupted reset requires owner reconciliation.')
}
