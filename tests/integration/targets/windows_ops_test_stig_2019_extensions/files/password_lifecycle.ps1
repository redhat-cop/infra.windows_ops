[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Native I/O doubles execute password/LAPS decisions against owned temporary nonsecret receipts only.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{
    DC = $false; Member = $false; Connection = 'S-1-5-21-9-9-9-1234'; Services = @()
    User = $null; Policy = $null; Events = @(); Cycles = 0; Resets = 0
}
$Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
function Get-CimInstance {
    param($ClassName)
    if ($ClassName -eq 'Win32_Service') { return $fixture.Services }
    [PSCustomObject]@{ DomainRole = if ($fixture.DC) { 5 } else { 2 }; PartOfDomain = $fixture.Member }
}
function Get-LocalUser { param($SID) $fixture.User }
function Get-ADUser {
    param($Filter, $Identity, $Server, $Properties)
    [PSCustomObject]@{
        SID = $fixture.User.SID; SamAccountName = $fixture.User.Name
        Enabled = $fixture.User.Enabled; PasswordLastSet = $fixture.User.PasswordLastSet
    }
}
function Import-Module { param($Name) }
function Get-FixtureConnectionSid { $fixture.Connection }
function Get-Acl {
    param($LiteralPath)
    $acl = [PSCustomObject]@{}
    $acl | Add-Member ScriptMethod GetOwner { param($Type) [PSCustomObject]@{ Value = 'S-1-5-18' } }
    $acl | Add-Member ScriptMethod GetAccessRules { param($Explicit, $Inherited, $Type) @() }
    $acl
}
$originalProgramData = $env:ProgramData
$originalComputerName = $env:COMPUTERNAME
$temporary = Join-Path ([IO.Path]::GetTempPath()) ('stig19-passwords-' + [guid]::NewGuid().ToString('N'))
try {
    $env:ProgramData = $temporary; $env:COMPUTERNAME = 'OWNED-DC'
    $receipts = Join-Path $temporary 'InfraWindowsOpsSTIG2019/PasswordReceipts'
    $null = New-Item -ItemType Directory -Path $receipts -Force
    $text = [IO.File]::ReadAllText((Join-Path $RolePath 'files/2019/passwords_2019.ps1'))
    # Replace only the Windows-token I/O boundary in memory. The complete
    # production inventory, receipt, dependency and action decisions execute.
    $boundary = '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value'
    if (($text.Split($boundary).Count - 1) -ne 1) { throw 'The production token boundary changed' }
    $passwords = [scriptblock]::Create($text.Replace($boundary, '(Get-FixtureConnectionSid)'))
    foreach ($dc in @($false, $true)) {
        $fixture.DC = $dc
        $sid = if ($dc) { 'S-1-5-21-4-5-6-1234' } else { 'S-1-5-21-1-2-3-1234' }
        $fixture.User = [PSCustomObject]@{
            SID = [PSCustomObject]@{ Value = $sid }; Name = 'owned_svc'; Enabled = $true
            PasswordLastSet = [DateTime]::UtcNow.AddDays(-2)
        }
        $record = @{ sid = $sid; kind = 'application'; dependency_review_reference = 'owned-test'; services = @() }
        $options = @{ accounts = @($record); inventory_reference = 'owned-test'; password_policy_reference = 'owned-test 14-character policy' }
        $metadata = @{ $sid = @{ version = 'owned-version-1'; approval_reference = 'owned-test'; minimum_length = 14 } }
        $arguments = @{ RuleId = 'V-205661'; OptionsJson = ($options | ConvertTo-Json -Depth 5); RotationMetadataJson = ($metadata | ConvertTo-Json -Depth 5) }
        & $passwords @arguments
        if ($Ansible.Result.compliant -or $Ansible.Result.actions.Count -ne 1 -or $Ansible.Result.domain_controller -ne $dc) {
            throw 'Unproven password length must request the approved SID-bound local/domain rotation'
        }
        $Ansible.CheckMode = $true
        & $passwords @arguments -Mode Record -RecordSid $sid
        if (Test-Path -LiteralPath (Join-Path $receipts ($sid + '.json'))) { throw 'Check mode wrote a password receipt' }
        $Ansible.CheckMode = $false
        & $passwords @arguments -Mode Record -RecordSid $sid
        & $passwords @arguments
        if (-not $Ansible.Result.compliant -or $Ansible.Result.actions.Count -or $Ansible.Changed) {
            throw 'A matching exact native timestamp/version receipt must be idempotent on local and domain accounts'
        }
        $metadata[$sid].version = 'owned-version-2'
        $arguments.RotationMetadataJson = $metadata | ConvertTo-Json -Depth 5
        & $passwords @arguments
        if ($Ansible.Result.actions.Count -ne 1) { throw 'An explicit new secret version was ignored' }
        $fixture.Connection = $sid
        & $passwords @arguments
        if ($Ansible.Result.actions.Count -or $Ansible.Result.assessment_complete) { throw 'The active management credential was offered for rotation' }
        $fixture.Connection = 'S-1-5-21-9-9-9-1234'
        $fixture.User.PasswordLastSet = [DateTime]::UtcNow.AddYears(-2)
        $arguments.RuleId = 'V-205847'
        & $passwords @arguments
        if ($Ansible.Result.compliant -or $Ansible.Result.actions.Count -ne 1) { throw 'An expired application password passed annual review' }
        if (-not $dc) {
            $fixture.Services = @([PSCustomObject]@{ Name = 'OwnedWork'; StartName = '.\owned_svc'; State = 'Running' })
            & $passwords @arguments
            if ($Ansible.Result.assessment_complete -or $Ansible.Result.actions.Count) { throw 'An unapproved live service dependency was ignored' }
            $record.services = @('OwnedWork')
            $arguments.OptionsJson = $options | ConvertTo-Json -Depth 5
            & $passwords @arguments
            if ($Ansible.Result.actions.Count -ne 1 -or $Ansible.Result.actions[0].services[0].name -ne 'OwnedWork') {
                throw 'The SID-bound approved service dependency was omitted from rotation actions'
            }
            $fixture.Services = @()
        }
    }

    # Execute native LAPS policy/event processing decisions with the same
    # token boundary doubled; no actual credential is changed.
    function Get-ItemProperty { param($LiteralPath, $ErrorAction) $fixture.Policy }
    function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction) $fixture.Events }
    function Invoke-LapsPolicyProcessing {
        $fixture.Cycles++
        if ($fixture.ProcessRotates) {
            $fixture.User.PasswordLastSet = [DateTime]::UtcNow
            $fixture.Events = @(10004, 10018, 10020 | ForEach-Object {
                    [PSCustomObject]@{ Id = $_; TimeCreated = $fixture.User.PasswordLastSet }
                })
        }
    }
    function Reset-LapsPassword {
        $fixture.Resets++; $fixture.User.PasswordLastSet = [DateTime]::UtcNow
        $fixture.Events = @(10004, 10018, 10020 | ForEach-Object {
                [PSCustomObject]@{ Id = $_; TimeCreated = $fixture.User.PasswordLastSet }
            })
    }
    $fixture.DC = $false; $fixture.Member = $true
    $fixture.User.SID.Value = 'S-1-5-21-1-2-3-500'
    $fixture.User.PasswordLastSet = [DateTime]::UtcNow.AddDays(-61)
    $fixture.Policy = [PSCustomObject]@{ BackupDirectory = 2; PasswordAgeDays = 60; PasswordLength = 14; PasswordComplexity = 4; AdministratorAccountName = '' }
    $fixture.Events = @(10004, 10018, 10020 | ForEach-Object { [PSCustomObject]@{ Id = $_; TimeCreated = [DateTime]::UtcNow.AddMinutes(-2) } })
    $text = [IO.File]::ReadAllText((Join-Path $RolePath 'files/2019/laps_2019.ps1'))
    if (($text.Split($boundary).Count - 1) -ne 1) { throw 'The production LAPS token boundary changed' }
    $laps = [scriptblock]::Create($text.Replace($boundary, '(Get-FixtureConnectionSid)'))
    $options = '{"approval_reference":"owned-test","domain_preparation_reference":"owned-test","process_policy":true}'
    & $laps -OptionsJson $options
    if ($Ansible.Result.compliant) { throw 'Successful old events must not hide a local password older than 60 days' }
    $Ansible.CheckMode = $true
    & $laps -OptionsJson $options -Apply
    if ($fixture.Resets -or $fixture.Cycles) { throw 'Check mode processed or reset a LAPS credential' }
    $Ansible.CheckMode = $false
    & $laps -OptionsJson $options -Apply
    & $laps -OptionsJson $options
    if ($fixture.Resets -ne 1 -or $fixture.Cycles -ne 1 -or -not $Ansible.Result.compliant) {
        throw 'Expired Windows LAPS credential was not reconciled and independently observed'
    }
    $fixture.ProcessRotates = $true
    $fixture.User.PasswordLastSet = [DateTime]::UtcNow.AddDays(-61)
    & $laps -OptionsJson $options -Apply
    if ($fixture.Resets -ne 1) { throw 'Policy processing already rotated the password but a second reset was requested' }
    $fixture.ProcessRotates = $false
    $currentEvents = $fixture.Events
    foreach ($staleId in @(10018, 10020)) {
        $fixture.Events = @($currentEvents | ForEach-Object {
                [PSCustomObject]@{ Id = $_.Id; TimeCreated = if ($_.Id -eq $staleId) { $_.TimeCreated.AddHours(-2) } else { $_.TimeCreated } }
            })
        & $laps -OptionsJson $options
        if ($Ansible.Result.compliant) { throw 'Old backup/reset events concealed a different current password version' }
    }
    $fixture.Events = $currentEvents
    $fixture.Policy.PasswordAgeDays = 180
    & $laps -OptionsJson $options
    if ($Ansible.Result.compliant) { throw 'The Windows 2022 180-day limit leaked into the 2019 60-day source' }
    $fixture.Policy.PasswordAgeDays = 60
    $fixture.Events = @([PSCustomObject]@{ Id = 10005; TimeCreated = [DateTime]::UtcNow })
    & $laps -OptionsJson $options
    if ($Ansible.Result.compliant) { throw 'A failed latest native LAPS cycle passed' }
    $fixture.Member = $false
    & $laps -OptionsJson '{}'
    if ($Ansible.Result.applicable -or -not $Ansible.Result.assessment_complete) { throw 'Standalone LAPS applicability was lost' }
    Write-Output 'Validated local/domain password receipts, version no-ops, service ownership and 2019 Windows LAPS processing'
}
finally {
    $env:ProgramData = $originalProgramData
    $env:COMPUTERNAME = $originalComputerName
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Recurse -Force }
    if (Test-Path -LiteralPath $temporary) { throw 'Owned secret-free password fixture receipts remain after cleanup' }
}
