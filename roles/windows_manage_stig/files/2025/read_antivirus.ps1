[CmdletBinding()]
param([string[]]$ApprovedEngineServices = @())
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$services = @(Get-Service -ErrorAction Stop)
$defender = @($services | Where-Object Name -eq 'WinDefend')
$defenderRunning = $defender.Count -eq 1 -and $defender[0].Status -eq 'Running'
$defenderEnabled = $false
$defenderQueryError = $false
if ($defenderRunning) {
    try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        $defenderEnabled = [bool]$status.AMServiceEnabled -and [bool]$status.AntivirusEnabled
    }
    catch { $defenderQueryError = $true }
}
$engines = @(foreach ($name in $ApprovedEngineServices) {
        $found = @($services | Where-Object Name -eq $name)
        if ($found.Count -gt 1) { throw 'An approved antivirus service identity is ambiguous' }
        @{ name = $name; installed = $found.Count -eq 1; running = $found.Count -eq 1 -and $found[0].Status -eq 'Running' }
    })
$Ansible.Result = @{
    defender_installed = $defender.Count -eq 1
    defender_running = $defenderRunning
    defender_enabled = $defenderEnabled
    defender_query_error = $defenderQueryError
    approved_engines = $engines
    # These observations request classification, never an automatic AV pass.
    source_vendor_candidates = @($services | Where-Object DisplayName -Match '(?i)mcafee|symantec' | Select-Object -ExpandProperty Name)
}
