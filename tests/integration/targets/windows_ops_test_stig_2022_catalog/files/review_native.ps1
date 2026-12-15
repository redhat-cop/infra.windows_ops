[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-CimInstance', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Import-Module', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-Content', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-Acl', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-PSDrive', Justification = 'Native provider double supplies only isolated in-memory drive identities.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Invoke-CimMethod', Justification = 'Native provider double supplies only secret-free protector metadata.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '',
    Scope = 'Function', Target = 'Get-ADReplicationPartnerMetadata', Justification = 'Match the actual ActiveDirectory cmdlet name for this provider double.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSupportsShouldProcess', '',
    Scope = 'Function', Target = 'Remove-ADObject', Justification = 'Match the native Confirm parameter; the fixture only clears an in-memory lock.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-WinEvent', Justification = 'Isolated collector double rejects provider-dependent queries; no real logs are read.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{}
$Ansible = [PSCustomObject]@{ Changed = $false; CheckMode = $false; Result = $null }
function Assert-Fixture {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
$forwarding = Join-Path $RolePath 'files/2022/forwarding_2022.ps1'
$krbtgt = Join-Path $RolePath 'files/2022/krbtgt_2022.ps1'
$bitlocker = Join-Path $RolePath 'files/2022/bitlocker_2022.ps1'
$laps = Join-Path $RolePath 'files/2022/laps_2022.ps1'
$originalProgramData = $env:ProgramData
$originalComputerName = $env:COMPUTERNAME
try {
    $env:ProgramData = [IO.Path]::GetTempPath()
    $env:COMPUTERNAME = 'DC1'
    # Load the production pure functions without executing Windows APIs.
    foreach ($path in @($forwarding, $laps)) {
        $tokens = $null; $parseErrors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$parseErrors)
        Assert-Fixture ($parseErrors.Count -eq 0) 'Production helper did not parse'
        foreach ($definition in $ast.FindAll({
                    param($node)
                    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                    $node.Name -in @('Get-ForwardingManagerState', 'New-ForwardingQuery', 'Get-ForwardedProbeResult', 'Get-LapsPolicySetting')
                }, $true)) {
            . ([ScriptBlock]::Create($definition.Extent.Text))
        }
    }
    $managerCases = @(
        @{ policy = $null; slot = '1'; valid = $false }
        @{ policy = [PSCustomObject]@{ '1' = 'other' }; slot = '2'; valid = $false }
        @{ policy = [PSCustomObject]@{ '1' = 'other'; '2' = 'approved' }; slot = '2'; valid = $true }
        @{ policy = [PSCustomObject]@{ '1' = 'other'; '3' = 'third' }; slot = '2'; valid = $false }
        @{ policy = [PSCustomObject]@{ '1' = 'approved'; '2' = 'approved' }; slot = '1'; valid = $true }
        @{ policy = [PSCustomObject]@{ PSPath = 'approved'; '1' = 'other' }; slot = '2'; valid = $false }
        @{ policy = [PSCustomObject]@{ '0' = 'approved'; '1' = @('approved') }; slot = '2'; valid = $false }
    )
    foreach ($case in $managerCases) {
        $actual = Get-ForwardingManagerState -Policy $case.policy -Manager approved
        Assert-Fixture ($actual.manager_value_name -eq $case.slot -and $actual.policy_valid -eq $case.valid) 'Collector entry selection lost scope'
    }
    foreach ($channels in @(@('Security'), @('Security', 'System'), @('Security', 'Application'), @('Security', 'Security'))) {
        $query = New-ForwardingQuery -Channels $channels
        $application = @($query.SelectNodes("//Select[@Path='Application']"))
        Assert-Fixture ($application.Count -eq 1) 'Probe channel duplicated or absent'
        if ('Application' -in $channels) { Assert-Fixture ($application[0].InnerText -ceq '*') 'Approved Application scope was narrowed' }
        else {
            Assert-Fixture ($application[0].InnerText -ceq "*[System[Provider[@Name='InfraWindowsOpsSTIG2022'] and EventID=2022]]") `
                'Unapproved Application events would leave the host'
        }
        Assert-Fixture (@($query.SelectNodes("//Select[@Path='Security']")).Count -eq 1) 'Approved Security channel duplicated or omitted'
    }
    # No provider registration exists on this simulated collector. Its event
    # reader accepts only a direct log/XPath query, never FilterHashtable.
    $fixture.probeReads = 0; $fixture.probeError = ''; $fixture.probeEvents = @()
    $probeSource = [PSCustomObject]@{
        fqdn = 'source.example.test'
        probe = [PSCustomObject]@{ token = ('a' * 32); created_utc = '2026-12-15T12:00:00.0000000Z' }
    }
    function Get-WinEvent {
        [CmdletBinding()]
        param([string]$LogName, [string]$FilterXPath, [int]$MaxEvents)
        $fixture.probeReads++
        Assert-Fixture ($LogName -ceq 'ForwardedEvents' -and $MaxEvents -eq 256) 'Probe query lost its destination or bound'
        $expected = "*[System[Provider[@Name='InfraWindowsOpsSTIG2022'] and EventID=2022 and TimeCreated[@SystemTime >= '2026-12-15T11:59:55.0000000Z']]]"
        Assert-Fixture ($FilterXPath -ceq $expected) 'Probe query lost provider, ID or UTC time bounds'
        if ($fixture.probeError) {
            $record = New-Object Management.Automation.ErrorRecord(
                (New-Object InvalidOperationException('fixture collector error')),
                $fixture.probeError, [Management.Automation.ErrorCategory]::ReadError, $null)
            $PSCmdlet.ThrowTerminatingError($record)
        }
        return $fixture.probeEvents
    }
    $matchingProbe = [PSCustomObject]@{
        MachineName = 'SOURCE.example.test'; Message = 'STIG2022 forwarding verification ' + $probeSource.probe.token
        TimeCreated = [DateTime]::Parse('2026-12-15T12:00:01Z')
    }
    $fixture.probeEvents = @($matchingProbe)
    foreach ($attempt in 1..2) {
        $actual = Get-ForwardedProbeResult -Source $probeSource
        Assert-Fixture ($actual.delivered -and $actual.event_created_utc -eq '2026-12-15T12:00:01.0000000Z') `
            'A delivered probe required local provider registration or failed on repeat'
    }
    foreach ($unrelated in @(
            [PSCustomObject]@{ MachineName = 'other.example.test'; Message = $matchingProbe.Message },
            [PSCustomObject]@{ MachineName = $matchingProbe.MachineName; Message = 'another token' })) {
        $fixture.probeEvents = @($unrelated)
        $actual = Get-ForwardedProbeResult -Source $probeSource
        Assert-Fixture (-not $actual.delivered -and $actual.event_created_utc -eq '') 'An unrelated event proved delivery'
    }
    $fixture.probeEvents = @()
    $actual = Get-ForwardedProbeResult -Source $probeSource
    Assert-Fixture (-not $actual.delivered) 'Empty collector result proved delivery'
    $fixture.probeError = 'NoMatchingEventsFound'
    $actual = Get-ForwardedProbeResult -Source $probeSource
    Assert-Fixture (-not $actual.delivered) 'No-match error proved delivery'
    $fixture.probeError = 'UnauthorizedAccess'; $caught = ''
    try { Get-ForwardedProbeResult -Source $probeSource | Out-Null }
    catch { $caught = $_.FullyQualifiedErrorId }
    Assert-Fixture ($caught -like 'UnauthorizedAccess,*') 'Collector permission failure was swallowed'
    $probeSource.probe.token = 'invalid'; $caught = ''; $reads = $fixture.probeReads
    try { Get-ForwardedProbeResult -Source $probeSource | Out-Null }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -eq 'Invalid native probe token' -and $fixture.probeReads -eq $reads) 'Invalid token reached the event reader'

    $lapsCases = @(
        @{ policy = $null; invalid = @('AdministratorAccountName', 'BackupDirectory', 'PasswordAgeDays', 'PasswordComplexity', 'PasswordLength') }
        @{ policy = @{ BackupDirectory = 1; PasswordAgeDays = 30; PasswordLength = 20; PasswordComplexity = 4 }; invalid = @('BackupDirectory') }
        @{ policy = @{ BackupDirectory = 2; PasswordAgeDays = 180; PasswordLength = 14; PasswordComplexity = 4 }; invalid = @() }
        @{ policy = @{ BackupDirectory = 2; PasswordAgeDays = 1; PasswordLength = 32; PasswordComplexity = 4 }; invalid = @() }
        @{ policy = @{ BackupDirectory = 2; PasswordAgeDays = 365; PasswordLength = 20; PasswordComplexity = 4 }; invalid = @('PasswordAgeDays') }
        @{ policy = @{ BackupDirectory = 2; PasswordAgeDays = 30; PasswordLength = 8; PasswordComplexity = 4 }; invalid = @('PasswordLength') }
        @{ policy = @{ BackupDirectory = 2; PasswordAgeDays = 0; PasswordLength = 20; PasswordComplexity = 3
                AdministratorAccountName = 'different'
            }
            invalid = @('AdministratorAccountName', 'PasswordAgeDays', 'PasswordComplexity')
        }
    )
    foreach ($case in $lapsCases) {
        $settings = @(Get-LapsPolicySetting -Policy $(if ($null -eq $case.policy) { $null } else { [PSCustomObject]$case.policy }))
        $invalid = @($settings | Where-Object { -not $_.compliant } | ForEach-Object name | Sort-Object)
        Assert-Fixture ($settings.Count -eq 5 -and ($invalid -join ',') -ceq ($case.invalid -join ',')) 'LAPS bounds weakened or skipped a requirement'
    }
    # Actual script parameter binding and schema validation, before native APIs.
    foreach ($mode in @('ReadSource', 'ApplySource', 'ProbeSource', 'ReadCollector', 'ApplyCollector')) {
        $caught = ''
        try { & $forwarding -Mode $mode -OptionsJson '{}' }
        catch { $caught = $_.Exception.Message }
        Assert-Fixture ($caught -like 'Approve an existing HTTPS*') ('Mode rejected before options validation: ' + $mode)
    }
    $caught = ''
    try { & $forwarding -Mode InvalidOperation }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like '*ValidateSet*' -or $caught -like '*does not belong to the set*') 'Unknown forwarding mode was accepted'
    function Get-CimInstance { throw 'fixture-native-boundary' }
    $options = @{
        collector = 'collector'; collector_fqdn = 'collector.example.test'
        approval_reference = 'fixture approval'; channels = @('Security')
        collector_certificate_thumbprint = ('A' * 40)
    }
    $caught = ''
    try { & $forwarding -Mode ApplySource -OptionsJson ($options | ConvertTo-Json) }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -eq 'fixture-native-boundary') 'Approved listener thumbprint was rejected by the forwarding schema'
    $options.unapproved_option = $true
    $caught = ''
    try { & $forwarding -Mode ReadSource -OptionsJson ($options | ConvertTo-Json) }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like 'Approve an existing HTTPS*') 'Unknown forwarding option was accepted'

    # Execute the complete production krbtgt script on two simulated controllers.
    # All AD calls are mocked; both callers access one PDC-side directory object.
    $fixture.directory = @{
        last = [DateTime]::UtcNow.AddDays(-181); state = $null; lock = $false
        resets = 0; uncertain = $false; untrusted = $false; untrustedWriter = $false
    }
    $domainSid = 'S-1-5-21-1-2-3'
    $security = [PSCustomObject]@{}
    $security | Add-Member ScriptMethod GetOwner {
        param($IdentityType)
        return [PSCustomObject]@{ Value = if ($fixture.directory.untrusted) { 'S-1-5-21-1-2-3-1234' } else { 'S-1-5-21-1-2-3-512' } }
    }
    $security | Add-Member ScriptMethod GetAccessRules {
        param($Explicit, $Inherited, $IdentityType)
        if ($fixture.directory.untrustedWriter) {
            return [PSCustomObject]@{
                IdentityReference = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3-1234' }
                AccessControlType = 'Allow'; ActiveDirectoryRights = 32; PropagationFlags = 0
            }
        }
        return @()
    }
    function Import-Module { param($Name) }
    function Get-CimInstance { return [PSCustomObject]@{ DomainRole = 5 } }
    function Get-ADDomain {
        param($Server, $Identity)
        return [PSCustomObject]@{
            PDCEmulator = 'dc1.example.test'; DomainSID = [PSCustomObject]@{ Value = 'S-1-5-21-1-2-3' }
            DistinguishedName = 'DC=example,DC=test'; DNSRoot = 'example.test'; Forest = 'example.test'
        }
    }
    function Get-ADUser {
        param($Identity, $Server, $Properties)
        return [PSCustomObject]@{ PasswordLastSet = $fixture.directory.last }
    }
    function Get-ADDomainController {
        param($Filter, $Server)
        return @([PSCustomObject]@{ HostName = 'dc1.example.test'; IsReadOnly = $false },
            [PSCustomObject]@{ HostName = 'dc2.example.test'; IsReadOnly = $false })
    }
    function Get-ADReplicationFailure { param($Target, $Scope); return @() }
    function Get-ADReplicationPartnerMetadata {
        param($Target, $Scope)
        return [PSCustomObject]@{ LastReplicationResult = 0 }
    }
    function Get-ADObject {
        param($LDAPFilter, $SearchBase, $SearchScope, $Server, $Properties)
        Assert-Fixture ($Server -eq 'dc1.example.test') 'Receipt was read outside the PDC'
        if ($null -ne $fixture.directory.state) {
            return [PSCustomObject]@{
                ObjectGUID = 'state-guid'; description = $fixture.directory.state; nTSecurityDescriptor = $security
            }
        }
    }
    function New-ADObject {
        param($Name, $Type, $Path, $Server, $OtherAttributes, [switch]$PassThru)
        Assert-Fixture ($Server -eq 'dc1.example.test') 'Receipt/lock was created outside the PDC'
        if ($Name -eq 'InfraWindowsOpsSTIG2022KrbtgtRotationLock') {
            Assert-Fixture (-not $fixture.directory.lock) 'A concurrent rotation lock was adopted'
            $fixture.directory.lock = $true
            return [PSCustomObject]@{ ObjectGUID = 'lock-guid' }
        }
        Assert-Fixture ($null -eq $fixture.directory.state) 'Existing rotation state was replaced'
        $fixture.directory.state = $OtherAttributes.description
    }
    function Set-ADObject {
        param($Identity, $Server, $Replace)
        Assert-Fixture ($Identity -eq 'state-guid' -and $Server -eq 'dc1.example.test') 'Unbound receipt update'
        $fixture.directory.state = $Replace.description
    }
    function Remove-ADObject {
        param($Identity, $Server, [switch]$Confirm)
        Assert-Fixture ($Identity -eq 'lock-guid') 'Rotation state was deleted during lock cleanup'
        $fixture.directory.lock = $false
    }
    function Set-ADAccountPassword {
        param($Identity, $Server, [switch]$Reset, $NewPassword)
        $intent = $fixture.directory.state | ConvertFrom-Json
        Assert-Fixture ($intent.pending_reset -and $fixture.directory.lock) 'Password changed before shared intent and lock'
        $fixture.directory.resets++
        # Simulate the first phase having elapsed eleven hours before phase 2.
        $fixture.directory.last = if ($fixture.directory.resets -eq 1) { [DateTime]::UtcNow.AddHours(-11) } else { [DateTime]::UtcNow }
        if ($fixture.directory.uncertain) { throw 'fixture-interrupted-after-password-reset' }
    }
    function Get-Content {
        param($LiteralPath, [switch]$Raw)
        return "[Kerberos Policy]`nMaxTicketAge=10`nMaxServiceAge=600"
    }
    & $krbtgt -RuleId V-254427 -OptionsJson '{"phase":1,"approval_reference":"fixture approval"}' -Apply
    Assert-Fixture ($fixture.directory.resets -eq 1) 'Phase 1 did not reset exactly once'
    $env:COMPUTERNAME = 'DC2'
    & $krbtgt -RuleId V-254427
    Assert-Fixture ($Ansible.Result.observed.phase2_pending -and -not $Ansible.Result.compliant) 'Second DC falsely passed a pending first reset'
    $first = $Ansible.Result.observed.recorded_first_reset_utc
    $phase2 = @{ phase = 2; first_reset_utc = $first; approval_reference = 'fixture approval' } | ConvertTo-Json
    & $krbtgt -RuleId V-254427 -OptionsJson $phase2 -Apply
    $env:COMPUTERNAME = 'DC1'
    & $krbtgt -RuleId V-254427
    Assert-Fixture ($Ansible.Result.compliant -and -not $Ansible.Result.observed.phase2_pending) `
        'First DC retained stale pending state after second-DC completion'
    & $krbtgt -RuleId V-254427 -OptionsJson $phase2 -Apply
    Assert-Fixture ($fixture.directory.resets -eq 2 -and -not $Ansible.Changed) 'Completed phase 2 was repeated'
    $fixture.directory.untrusted = $true
    $caught = ''
    try { & $krbtgt -RuleId V-254427 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like 'Untrusted domain*') 'Untrusted receipt owner was accepted'
    $fixture.directory.untrusted = $false
    $fixture.directory.untrustedWriter = $true
    $caught = ''
    try { & $krbtgt -RuleId V-254427 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like 'Untrusted principal*') 'Untrusted receipt write ACE was accepted'
    $fixture.directory.untrustedWriter = $false
    $proof = $fixture.directory.state | ConvertFrom-Json
    $proof.domain_sid = 'S-1-5-21-9-9-9'
    $fixture.directory.state = $proof | ConvertTo-Json
    $caught = ''
    try { & $krbtgt -RuleId V-254427 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like '*another domain identity*') 'Cross-domain receipt was accepted'
    $fixture.directory.state = $null
    $fixture.directory.last = [DateTime]::UtcNow.AddDays(-181)
    $fixture.directory.uncertain = $true
    $caught = ''
    try { & $krbtgt -RuleId V-254427 -OptionsJson '{"phase":1,"approval_reference":"fixture approval"}' -Apply }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -eq 'fixture-interrupted-after-password-reset') 'Interrupted reset was not simulated'
    $env:COMPUTERNAME = 'DC2'
    & $krbtgt -RuleId V-254427
    Assert-Fixture (-not $Ansible.Result.compliant -and $Ansible.Result.observed.phase2_pending) 'Interrupted reset falsely passed on another DC'

    # Execute the production BitLocker helper against in-memory volume/escrow mocks.
    $fixture.encryptionWrites = 0
    $fixture.escrowSteps = @(); $fixture.encrypted = $true; $fixture.mapping = $null
    $fixture.existingMapping = 'lettered'; $fixture.expectedDrive = 'Y:'; $fixture.unlettered = $false
    $password = (@('000011') * 8) -join '-'
    $fixture.volumeState = [PSCustomObject]@{
        VolumeStatus = 'EncryptionInProgress'; ProtectionStatus = 'Off'
        EncryptionMethod = 'XtsAes256'; EncryptionPercentage = 50
        KeyProtector = @([PSCustomObject]@{ KeyProtectorId = '{existing-id}'; KeyProtectorType = 'RecoveryPassword'; RecoveryPassword = $password })
    }
    function Get-Volume {
        return [PSCustomObject]@{ UniqueId = 'fixture-volume'; DriveLetter = $(if ($fixture.unlettered) { '' } else { 'D' })
            FileSystem = 'NTFS'; DriveType = 'Fixed'
        }
    }
    function Get-BitLockerVolume { param($MountPoint); return $fixture.volumeState }
    function Get-NetIPAddress { return [PSCustomObject]@{ IPAddress = '192.0.2.2' } }
    function Get-PSDrive { param($PSProvider); return @([PSCustomObject]@{ Name = 'C' }, [PSCustomObject]@{ Name = 'D' }) }
    function Get-SmbMapping {
        if ($fixture.existingMapping -ne 'none') {
            return [PSCustomObject]@{ LocalPath = $(if ($fixture.existingMapping -eq 'lettered') { 'Z:' } else { '' })
                RemotePath = '\\other\existing'
            }
        }
    }
    function New-SmbMapping {
        param($LocalPath, $RemotePath, $Persistent, $RequirePrivacy)
        Assert-Fixture ($RequirePrivacy -and -not $Persistent -and $LocalPath -eq $fixture.expectedDrive) `
            'Temporary mapping weakened privacy or reused another drive'
        Assert-Fixture ($RemotePath -ceq '\\192.0.2.1\recovery') 'Mapping selected another escrow'
        $fixture.escrowSteps += 'map'; $fixture.mapping = $LocalPath
    }
    function Remove-SmbMapping {
        [CmdletBinding(SupportsShouldProcess)]
        param($LocalPath, [switch]$Force)
        if ($PSCmdlet.ShouldProcess($LocalPath, 'Remove only the owned in-memory mapping')) {
            Assert-Fixture ($LocalPath -eq $fixture.mapping) 'Cleanup touched an unowned mapping'
            $fixture.escrowSteps += 'remove'; $fixture.mapping = $null
        }
    }
    function Get-SmbConnection {
        $fixture.escrowSteps += 'verify'
        return [PSCustomObject]@{ ServerName = '192.0.2.1'; ShareName = 'recovery'; Encrypted = $fixture.encrypted }
    }
    function Get-Content {
        param($LiteralPath, [switch]$Raw)
        $fixture.escrowSteps += 'secret'
        Assert-Fixture ($fixture.mapping -eq $fixture.expectedDrive -and $LiteralPath -ceq ($fixture.mapping + '\key.txt')) `
            'Secret was read outside the privacy-required mapping'
        return $password
    }
    function Get-Acl { param($LiteralPath); return $security }
    function Add-BitLockerKeyProtector { param($MountPoint, [switch]$RecoveryPasswordProtector, $RecoveryPassword); $fixture.encryptionWrites++ }
    function Enable-BitLocker { param($MountPoint, $EncryptionMethod, [switch]$RecoveryPasswordProtector, $RecoveryPassword); $fixture.encryptionWrites++ }
    function Resume-BitLocker { param($MountPoint); $fixture.encryptionWrites++ }
    $encryptionOptions = @{
        volumes = @(@{
                volume_id = 'fixture-volume'; required = $true; escrow_path = '\\192.0.2.1\recovery\key.txt'
                recovery_sids = @($domainSid + '-512'); recovery_reference = 'fixture escrow approval'; maintenance_reference = 'fixture maintenance'
            })
        data_owner_reference = 'fixture owner'
    } | ConvertTo-Json -Depth 5
    $recovery = @{ 'fixture-volume' = $password } | ConvertTo-Json
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture (-not $Ansible.Changed -and $fixture.encryptionWrites -eq 0) 'Encryption progress falsely reported a mutation'
    Assert-Fixture (($fixture.escrowSteps -join ',') -ceq 'map,verify,secret,remove') 'Recovery secret read preceded encrypted-session verification'
    Assert-Fixture (-not (($Ansible.Result | ConvertTo-Json -Depth 8).Contains($password))) 'Recovery password escaped into reported metadata'
    $fixture.encrypted = $false; $fixture.escrowSteps = @(); $caught = ''
    try { & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like '*must use SMB encryption*' -and ($fixture.escrowSteps -join ',') -ceq 'map,verify,remove') `
        'Unencrypted connection read the recovery password or leaked its mapping'
    $fixture.encrypted = $true; $fixture.escrowSteps = @()
    foreach ($mode in @('none', 'deviceless')) {
        $fixture.existingMapping = $mode; $fixture.expectedDrive = 'Z:'; $fixture.escrowSteps = @()
        & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
        Assert-Fixture (($fixture.escrowSteps -join ',') -ceq 'map,verify,secret,remove') 'Empty/deviceless mapping inventory broke escrow access'
    }
    $fixture.existingMapping = 'lettered'; $fixture.expectedDrive = 'Y:'; $fixture.escrowSteps = @()
    $Ansible.CheckMode = $true
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture (-not $Ansible.Changed -and $fixture.encryptionWrites -eq 0) 'Encryption progress falsely predicted a mutation'
    Assert-Fixture ($fixture.escrowSteps.Count -eq 0) 'Check mode created a mapping or read the secret'
    $Ansible.CheckMode = $false
    $fixture.volumeState.KeyProtector = @()
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture ($Ansible.Changed -and $fixture.encryptionWrites -eq 1) 'Added recovery protector did not report changed'
    $fixture.volumeState.KeyProtector = @([PSCustomObject]@{ KeyProtectorType = 'RecoveryPassword'; RecoveryPassword = $password })
    $fixture.volumeState.VolumeStatus = 'FullyDecrypted'
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture ($Ansible.Changed -and $fixture.encryptionWrites -eq 2) 'Enabled encryption did not report changed'
    $fixture.volumeState.VolumeStatus = 'FullyEncrypted'
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture ($Ansible.Changed -and $fixture.encryptionWrites -eq 3) 'Resumed protection did not report changed'
    $fixture.volumeState.ProtectionStatus = 'On'
    & $bitlocker -OptionsJson $encryptionOptions -RecoverySecretsJson $recovery -Apply
    Assert-Fixture (-not $Ansible.Changed -and $fixture.encryptionWrites -eq 3) 'Compliant encryption falsely reported changed'
    Assert-Fixture ($null -eq $fixture.mapping) 'Owned recovery mapping remained after verification'
    $fixture.volumeState.KeyProtector = $null
    & $bitlocker -OptionsJson $encryptionOptions
    Assert-Fixture ($Ansible.Result.observed[0].key_protectors.Count -eq 0) 'An empty protector inventory emitted a fabricated protector'
    $fixture.unlettered = $true; $fixture.cimFailure = $false; $fixture.notActivated = $false
    function Get-CimInstance { param($Namespace, $ClassName); return [PSCustomObject]@{ DeviceID = 'fixture-volume' } }
    function Invoke-CimMethod {
        param($InputObject, $MethodName, $Arguments)
        switch ($MethodName) {
            GetConversionStatus { return @{ ReturnValue = 0; ConversionStatus = $(if ($fixture.notActivated) { 0 } else { 1 }); EncryptionPercentage = 100 } }
            GetProtectionStatus { return @{ ReturnValue = 0; ProtectionStatus = $(if ($fixture.notActivated) { 0 } else { 1 }) } }
            GetEncryptionMethod { return @{ ReturnValue = 0; EncryptionMethod = $(if ($fixture.notActivated) { 0 } else { 7 }) } }
            GetKeyProtectors {
                return @{ ReturnValue = $(if ($fixture.cimFailure) { 5 } elseif ($fixture.notActivated) { [uint32]2150694920 } else { 0 })
                    VolumeKeyProtectorID = @('{native-id}')
                }
            }
            GetKeyProtectorType { return @{ ReturnValue = 0; KeyProtectorType = 3 } }
            default { throw 'Unexpected native method; recovery secrets must never be requested' }
        }
    }
    & $bitlocker -OptionsJson $encryptionOptions
    Assert-Fixture ($Ansible.Result.observed[0].key_protectors[0].id -eq '{native-id}' -and
        $Ansible.Result.observed[0].key_protectors[0].type -eq '3') 'Unlettered protector metadata was omitted'
    $fixture.notActivated = $true
    & $bitlocker -OptionsJson $encryptionOptions
    Assert-Fixture ($Ansible.Result.assessment_complete -and -not $Ansible.Result.compliant -and
        $Ansible.Result.observed[0].key_protectors.Count -eq 0) 'An unencrypted unlettered volume was not assessed as noncompliant'
    $fixture.cimFailure = $true; $caught = ''
    try { & $bitlocker -OptionsJson $encryptionOptions }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like '*unlettered-volume encryption assessment failed*') 'Failed protector inventory was treated as complete'
    Write-Output ('{"forwarding_contracts":19,"collector_probe_cases":8,"laps_policy_cases":7,' +
        '"krbtgt_domain_state":8,"bitlocker_states":15,"native_security_writes":0}')
}
finally {
    $env:ProgramData = $originalProgramData
    $env:COMPUTERNAME = $originalComputerName
}
