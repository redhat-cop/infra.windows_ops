[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-CimInstance', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Import-Module', Justification = 'Native provider double in an isolated test process; no real security change is allowed.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Invoke-Command', Justification = 'Effective KDC policy I/O double; no native remoting or security change occurs.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '',
    Scope = 'Function', Target = 'Get-ADReplicationPartnerMetadata', Justification = 'Match the actual ActiveDirectory cmdlet name for this provider double.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSupportsShouldProcess', '',
    Scope = 'Function', Target = 'Remove-ADObject', Justification = 'Match the native Confirm parameter; the fixture only clears an in-memory lock.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{}
$Ansible = [PSCustomObject]@{ Changed = $false; CheckMode = $false; Result = $null }
function Assert-Fixture {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
$forwarding = Join-Path $RolePath 'files/2019/forwarding_2019.ps1'
$krbtgt = Join-Path $RolePath 'files/2019/krbtgt_2019.ps1'
$originalProgramData = $env:ProgramData
$originalComputerName = $env:COMPUTERNAME
try {
    $env:ProgramData = [IO.Path]::GetTempPath()
    $env:COMPUTERNAME = 'DC1'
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

    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($forwarding, [ref]$tokens, [ref]$errors)
    Assert-Fixture ($errors.Count -eq 0) 'Forwarding production script failed parsing'
    $helper = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-StigForwardingQuery'
        }, $false)
    . ([scriptblock]::Create($helper.Extent.Text))
    $raw = '<QueryList><Query Id="0"><Select Path="Security">*</Select><Select Path="Application">*</Select></Query></QueryList>'
    Assert-Fixture (Test-StigForwardingQuery -Value $raw -Channels @('Security')) 'Text query read-back rejected'
    [xml]$inline = '<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription"><Query>' + $raw + '</Query></Subscription>'
    Assert-Fixture (Test-StigForwardingQuery -Value $inline.Subscription.Query -Channels @('Security')) 'Native nested query with inherited namespace rejected'
    [xml]$nativeCdata = ('<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription"><Query><![CDATA[' +
        "`n" + $raw + "`n`t`t" + ']]></Query></Subscription>')
    $cdataAccepted = Test-StigForwardingQuery -Value $nativeCdata.Subscription.Query -Channels @('Security')
    Assert-Fixture $cdataAccepted 'Native CDATA query with surrounding whitespace rejected'
    foreach ($bad in @(
            $raw.Replace('Id="0"', 'Id="1"'),
            $raw.Replace('Path="Security"', 'Path="System"'),
            $raw.Replace('>*</Select>', '>*[System[EventID=1]]</Select>'),
            $raw.Replace('</Query>', '<Suppress Path="Security">*</Suppress></Query>'),
            $raw.Replace('</Query>', '<Select Path="Security">*</Select></Query>'),
            $raw.Replace('<QueryList>', '<QueryList xmlns="urn:unapproved">'),
            ('<!DOCTYPE QueryList [<!ENTITY x "test">]>' + $raw))) {
        $failureMessage = 'A changed or unsafe query passed exact scope validation: ' + $bad
        Assert-Fixture (-not (Test-StigForwardingQuery -Value $bad -Channels @('Security'))) $failureMessage
    }

    # Execute the complete production krbtgt script on two simulated controllers.
    # All AD calls are mocked; both callers access one PDC-side directory object.
    $fixture.directory = @{
        last = [DateTime]::UtcNow.AddDays(-181); state = $null; lock = $false
        resets = 0; uncertain = $false; untrusted = $false; untrustedWriter = $false
    }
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
        if ($Name -eq 'InfraWindowsOpsSTIG2019KrbtgtRotationLock') {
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
    function Invoke-Command {
        param($ComputerName, $ScriptBlock, $ErrorAction)
        Assert-Fixture ($ComputerName -in @('dc1.example.test', 'dc2.example.test')) 'Unexpected effective-policy target'
        if ($fixture.directory.policyUnavailable) { throw 'fixture-effective-policy-unavailable' }
        return @{
            computer = ($ComputerName -split '\.')[0]; domain = 'example.test'
            ticket_hours = if ($fixture.directory.longTicket -and $ComputerName -eq 'dc2.example.test') { 20 } else { 10 }; service_hours = 10
        }
    }
    $Ansible.CheckMode = $true
    & $krbtgt -RuleId V-205877 -OptionsJson '{"phase":1,"approval_reference":"fixture approval"}' -Apply
    Assert-Fixture ($fixture.directory.resets -eq 0 -and $null -eq $fixture.directory.state -and
        -not $fixture.directory.lock) 'Check mode mutated krbtgt or directory state'
    $Ansible.CheckMode = $false
    & $krbtgt -RuleId V-205877 -OptionsJson '{"phase":1,"approval_reference":"fixture approval"}' -Apply
    Assert-Fixture ($fixture.directory.resets -eq 1) 'Phase 1 did not reset exactly once'
    $env:COMPUTERNAME = 'DC2'
    & $krbtgt -RuleId V-205877
    Assert-Fixture ($Ansible.Result.observed.phase2_pending -and -not $Ansible.Result.compliant) 'Second DC falsely passed a pending first reset'
    $first = $Ansible.Result.observed.recorded_first_reset_utc
    $phase2 = @{ phase = 2; first_reset_utc = $first; approval_reference = 'fixture approval' } | ConvertTo-Json
    $fixture.directory.policyUnavailable = $true
    $caught = ''
    try { & $krbtgt -RuleId V-205877 -OptionsJson $phase2 -Apply }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -eq 'fixture-effective-policy-unavailable' -and $fixture.directory.resets -eq 1) `
        'The second reset proceeded without effective KDC policy evidence'
    $fixture.directory.policyUnavailable = $false
    $fixture.directory.longTicket = $true
    & $krbtgt -RuleId V-205877 -OptionsJson $phase2 -Apply
    Assert-Fixture ($fixture.directory.resets -eq 1 -and $Ansible.Result.observed.effective_ticket_wait_hours -eq 20) `
        'A longer winning KDC policy was ignored before the second reset'
    $fixture.directory.longTicket = $false
    & $krbtgt -RuleId V-205877 -OptionsJson $phase2 -Apply
    $env:COMPUTERNAME = 'DC1'
    & $krbtgt -RuleId V-205877
    Assert-Fixture ($Ansible.Result.compliant -and -not $Ansible.Result.observed.phase2_pending) `
        'First DC retained stale pending state after second-DC completion'
    & $krbtgt -RuleId V-205877 -OptionsJson $phase2 -Apply
    Assert-Fixture ($fixture.directory.resets -eq 2 -and -not $Ansible.Changed) 'Completed phase 2 was repeated'
    $fixture.directory.untrusted = $true
    $caught = ''
    try { & $krbtgt -RuleId V-205877 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like 'Untrusted domain*') 'Untrusted receipt owner was accepted'
    $fixture.directory.untrusted = $false
    $fixture.directory.untrustedWriter = $true
    $caught = ''
    try { & $krbtgt -RuleId V-205877 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like 'Untrusted principal*') 'Untrusted receipt write ACE was accepted'
    $fixture.directory.untrustedWriter = $false
    $proof = $fixture.directory.state | ConvertFrom-Json
    $proof.domain_sid = 'S-1-5-21-9-9-9'
    $fixture.directory.state = $proof | ConvertTo-Json
    $caught = ''
    try { & $krbtgt -RuleId V-205877 }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -like '*another domain identity*') 'Cross-domain receipt was accepted'
    $fixture.directory.state = $null
    $fixture.directory.last = [DateTime]::UtcNow.AddDays(-181)
    $fixture.directory.uncertain = $true
    $caught = ''
    try { & $krbtgt -RuleId V-205877 -OptionsJson '{"phase":1,"approval_reference":"fixture approval"}' -Apply }
    catch { $caught = $_.Exception.Message }
    Assert-Fixture ($caught -eq 'fixture-interrupted-after-password-reset') 'Interrupted reset was not simulated'
    $env:COMPUTERNAME = 'DC2'
    & $krbtgt -RuleId V-205877
    Assert-Fixture (-not $Ansible.Result.compliant -and $Ansible.Result.observed.phase2_pending) 'Interrupted reset falsely passed on another DC'

    Write-Output 'Validated forwarding input contracts and protected resumable krbtgt state across two simulated DCs'

}
finally {
    $env:ProgramData = $originalProgramData
    $env:COMPUTERNAME = $originalComputerName
}
