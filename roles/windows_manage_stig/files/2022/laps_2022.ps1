[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Get-LapsPolicySetting {
    param([object]$Policy)
    return @(
        @{ name = 'BackupDirectory'; type = 'dword'; value = 2; compliant = $null -ne $policy -and $policy.BackupDirectory -eq 2 }
        @{ name = 'PasswordAgeDays'; type = 'dword'; value = 180
            compliant = $null -ne $policy -and $policy.PasswordAgeDays -ge 1 -and $policy.PasswordAgeDays -le 180
        }
        @{ name = 'PasswordLength'; type = 'dword'; value = 14; compliant = $null -ne $policy -and $policy.PasswordLength -ge 14 }
        @{ name = 'PasswordComplexity'; type = 'dword'; value = 4; compliant = $null -ne $policy -and $policy.PasswordComplexity -eq 4 }
        @{ name = 'AdministratorAccountName'; type = 'string'; value = ''
            compliant = $null -ne $policy -and [string]::IsNullOrWhiteSpace($policy.AdministratorAccountName)
        }
    )
}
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
$settings = @(Get-LapsPolicySetting -Policy $policy)
$policyOk = @($settings | Where-Object { -not $_.compliant }).Count -eq 0
$pending = @()
if ($Apply -and $configured -and $available -and $policyOk) {
    $connection = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ($connection -eq $users[0].SID.Value) {
        $pending += 'Use an alternate administrator before processing a policy that can rotate the active connection credential'
    }
    elseif ($options.process_policy -eq $true -and
        -not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess($env:COMPUTERNAME,
            'Process approved Windows LAPS policy and rotate an expired local Administrator credential')) {
        Invoke-LapsPolicyProcessing
        if ($null -eq $users[0].PasswordLastSet -or
            $users[0].PasswordLastSet.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-180)) {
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
                StartTime = (Get-Date).AddDays(-181)
            } -MaxEvents 512 -ErrorAction Stop)
    }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
}
$lastCycle = @($events | Where-Object Id -In @(10004, 10005) | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$lastBackup = @($events | Where-Object Id -EQ 10018 | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$lastReset = @($events | Where-Object Id -EQ 10020 | Sort-Object TimeCreated -Descending | Select-Object -First 1)
$operational = $lastCycle.Count -eq 1 -and
$lastCycle[0].Id -eq 10004 -and
$lastCycle[0].TimeCreated.ToUniversalTime() -ge [DateTime]::UtcNow.AddHours(-24) -and
$lastBackup.Count -eq 1 -and
$lastReset.Count -eq 1
if (-not $configured) {
    $pending += ('Approve LAPS deployment after the domain owner has prepared the schema, computer self-permissions ' +
        'and recovery access')
}
if (-not $available) { $pending += 'Install supported Windows Server 2022 cumulative updates that include Windows LAPS' }
$Ansible.Result = @{
    assessment_complete = $available -and $pending.Count -eq 0; policy_valid = $policyOk; applicable = $true; compliant = $policyOk -and $operational
    settings = $settings
    pending = $pending
    observed = @{
        policy_valid = $policyOk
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
