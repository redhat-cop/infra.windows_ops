[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('approval_reference',
                'domain_preparation_reference',
                'process_policy')).Count) {
    throw 'Unexpected Windows LAPS option'
}
$system = Get-CimInstance Win32_ComputerSystem
$users = if ($system.DomainRole -notin @(4, 5)) { @(Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' -and $_.Enabled }) } else { @() }
if (-not $system.PartOfDomain -or $users.Count -eq 0) {
    $Ansible.Result = @{
        execution_check_mode = [bool]$Ansible.CheckMode
        assessment_complete = $true
        compliant = $true
        applicable = $false
        pending = @()
        observed = 'No enabled local SID-500 requiring domain-member Windows LAPS'
    }
    return
}
$configured = -not [string]::IsNullOrWhiteSpace($options.approval_reference) -and
-not [string]::IsNullOrWhiteSpace($options.domain_preparation_reference)
$available = $null -ne (Get-Command Invoke-LapsPolicyProcessing -ErrorAction SilentlyContinue)
$policy = Get-ItemProperty -LiteralPath 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS' -ErrorAction SilentlyContinue
$policyOk = $null -ne $policy -and $policy.BackupDirectory -eq 2 -and $policy.PasswordAgeDays -ge 1 -and $policy.PasswordAgeDays -le 60 -and
$policy.PasswordLength -ge 14 -and $policy.PasswordComplexity -eq 4 -and [string]::IsNullOrWhiteSpace($policy.AdministratorAccountName)
$pending = @()
$connection = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($Apply -and $configured -and $available -and $policyOk) {
    if ($connection -eq $users[0].SID.Value) {
        $pending += 'Use an alternate administrator before processing a policy that can rotate the active connection credential'
    }
    elseif ($options.process_policy -eq $true -and
        -not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess($env:COMPUTERNAME,
            'Process approved Windows LAPS policy and rotate an expired local Administrator credential')) {
        Invoke-LapsPolicyProcessing
        $processedUser = Get-LocalUser -SID $users[0].SID
        if ($null -eq $processedUser.PasswordLastSet -or
            $processedUser.PasswordLastSet.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-60)) {
            Reset-LapsPassword
        }
        $Ansible.Changed = $true
    }
}
$events = @()
if ($available) {
    try {
        $events = @(Get-WinEvent -FilterHashtable @{
                LogName = 'Microsoft-Windows-LAPS/Operational'
                Id = @(10004,
                    10005,
                    10018,
                    10020)
                StartTime = (Get-Date).AddDays(-61)
            } -MaxEvents 512 -ErrorAction Stop)
    }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
}
$lastCycle = @($events | Where-Object Id -In @(10004, 10005) | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$lastBackup = @($events | Where-Object Id -EQ 10018 | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$lastReset = @($events | Where-Object Id -EQ 10020 | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$passwordSetUtc = if ($null -ne $users[0].PasswordLastSet) { $users[0].PasswordLastSet.ToUniversalTime() } else { $null }
$backupCurrent = $null -ne $passwordSetUtc -and $lastBackup.Count -eq 1 -and
[Math]::Abs(($lastBackup[0].TimeCreated.ToUniversalTime() - $passwordSetUtc).TotalSeconds) -le 60
$resetCurrent = $null -ne $passwordSetUtc -and $lastReset.Count -eq 1 -and
[Math]::Abs(($lastReset[0].TimeCreated.ToUniversalTime() - $passwordSetUtc).TotalSeconds) -le 60
$operational = $lastCycle.Count -eq 1 -and
$lastCycle[0].Id -eq 10004 -and
$lastCycle[0].TimeCreated.ToUniversalTime() -ge [DateTime]::UtcNow.AddHours(-24) -and
$backupCurrent -and $resetCurrent
if (-not $configured) {
    $pending += ('Approve LAPS deployment after the domain owner has prepared the schema, computer self-permissions ' +
        'and recovery access')
}
if (-not $available) { $pending += 'Install supported Windows Server 2019 cumulative updates that include Windows LAPS' }
$passwordCurrent = $null -ne $users[0].PasswordLastSet -and
$users[0].PasswordLastSet.ToUniversalTime() -ge [DateTime]::UtcNow.AddDays(-60)
$Ansible.Result = @{
    execution_check_mode = [bool]$Ansible.CheckMode
    assessment_complete = $available -and $pending.Count -eq 0
    policy_valid = $policyOk; applicable = $true
    compliant = $policyOk -and $operational -and $passwordCurrent
    pending = $pending
    observed = @{
        policy_valid = $policyOk
        password_current = $passwordCurrent
        backup_matches_current_password = $backupCurrent
        reset_matches_current_password = $resetCurrent
        successful_current_cycle = $operational
        latest_events = @($events |
                Select-Object -First 12 |
                ForEach-Object {
                    @{
                        id = $_.Id
                        created_utc = $_.TimeCreated.ToUniversalTime().ToString('o')
                    } })
    }
}
