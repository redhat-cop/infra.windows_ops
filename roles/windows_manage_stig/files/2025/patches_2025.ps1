[CmdletBinding()]
param([string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or @($options.PSObject.Properties | Where-Object Name -NotIn @(
            'approval_reference', 'scan', 'install_updates', 'deadline_days', 'deadline_reference', 'wsus_url', 'reboot')).Count) {
    throw 'Unexpected security-update option'
}
$configured = $options.scan -eq $true -and -not [string]::IsNullOrWhiteSpace($options.approval_reference)
if (-not $configured) {
    $Ansible.Result = @{ assessment_complete = $false
        applicable = $true
        compliant = $false
        observed = 'Update-agent scan requires an approved source and network window'
        pending = @('Approve the update service and scan; document any authoritative alternate deadline')
    }
    return
}
$days = if ($null -ne $options.deadline_days) { $options.deadline_days } else { 30 }
if ($days -isnot [int] -or $days -lt 1 -or ($days -gt 30 -and [string]::IsNullOrWhiteSpace($options.deadline_reference))) {
    throw 'An alternate patch deadline needs its authoritative reference'
}
$session = New-Object -ComObject Microsoft.Update.Session
try {
    $searcher = $session.CreateUpdateSearcher()
    $searcher.ServerSelection = 0
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    if ($result.ResultCode -ne 2) { throw 'Update discovery was incomplete; do not infer compliance' }
    $missing = @()
    foreach ($update in $result.Updates) {
        $security = @($update.Categories | Where-Object CategoryID -In @(
                '0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4')).Count -gt 0
        if ($security) {
            $missing += @{ id = $update.Identity.UpdateID
                title = $update.Title
                release_utc = $update.LastDeploymentChangeTime.ToUniversalTime().ToString('o')
                overdue = $update.LastDeploymentChangeTime.ToUniversalTime() -lt [DateTime]::UtcNow.AddDays(-$days)
            }
        }
    }
    $policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
    $automatic = $null -ne $policy -and $policy.NoAutoUpdate -eq 0 -and $policy.AUOptions -eq 4
    $Ansible.Result = @{
        assessment_complete = $true; applicable = $true; compliant = $automatic -and @($missing | Where-Object overdue).Count -eq 0
        observed = @{ automatic_install = $automatic; deadline_days = $days; missing_security_updates = $missing }
        pending = @()
    }
}
finally { if ($null -ne $session) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($session) } }
