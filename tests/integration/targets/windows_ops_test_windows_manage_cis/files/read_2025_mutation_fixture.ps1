[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$path = [System.IO.Path]::GetTempFileName()
try {
    $lines = @()
    # Native secedit can omit SECURITYPOLICY when combined with USER_RIGHTS.
    foreach ($area in @('SECURITYPOLICY', 'USER_RIGHTS')) {
        Set-Content -LiteralPath $path -Value '' -Encoding Unicode
        $exportArgs = @('/export', '/cfg', $path, '/areas', $area, '/quiet')
        if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) { $exportArgs += '/mergedpolicy' }
        & secedit.exe @exportArgs | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Independent fixture export failed' }
        $lines += @(Get-Content -LiteralPath $path -Encoding Unicode)
    }
    $rights = @{}
    foreach ($name in @('SeRemoteInteractiveLogonRight', 'SeNetworkLogonRight')) {
        $entry = @($lines | Where-Object { $_ -match ('^' + $name + '\s*=') })
        if ($entry.Count -gt 1) { throw 'Ambiguous independent privilege evidence' }
        $rights[$name] = @()
        if ($entry.Count -eq 1) {
            $value = ($entry[0] -split '=', 2)[1].Trim()
            if ($value) {
                $rights[$name] = @($value.Split(',') | ForEach-Object {
                        $principal = $_.Trim().TrimStart('*')
                        if ($principal -match '^S-1-') { $principal }
                        else { ([System.Security.Principal.NTAccount]::new($principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
                    } | Sort-Object -Unique)
            }
        }
    }
    $option = @($lines | Where-Object { $_ -match '^LSAAnonymousNameLookup\s*=' })
    if ($option.Count -ne 1) { throw 'Missing independent anonymous lookup evidence' }
    $service = Get-CimInstance Win32_Service -Filter "Name='Spooler'" -ErrorAction Stop
    if ($null -eq $service) { throw 'Missing independent Spooler evidence' }
    $mode = switch ($service.StartMode) { 'Auto' { 'auto' } 'Manual' { 'manual' } 'Disabled' { 'disabled' } default { throw 'Unknown startup' } }
    if ($mode -eq 'auto') {
        $startup = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\Spooler' -ErrorAction Stop
        if ($startup.DelayedAutoStart -eq 1) { $mode = 'delayed' }
    }
    $Ansible.Result = @{
        right = @($rights['SeRemoteInteractiveLogonRight'])
        network = @($rights['SeNetworkLogonRight'])
        option = [int](($option[0] -split '=', 2)[1].Trim())
        start_mode = $mode
        state = $service.State
    }
}
finally { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
