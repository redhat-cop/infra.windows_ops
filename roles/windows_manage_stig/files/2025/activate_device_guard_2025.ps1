[CmdletBinding(SupportsShouldProcess)]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$bcd = Join-Path -Path $env:SystemRoot -ChildPath 'System32\bcdedit.exe'
$state = & $bcd /enum '{current}' 2>&1
if ($LASTEXITCODE -ne 0) { throw 'Cannot read the current boot entry' }
$off = ($state -join "`n") -match '(?im)^\s*hypervisorlaunchtype\s+Off\s*$'
if ($off) {
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess('{current}', 'Enable hypervisor launch for approved VBS activation')) {
        $output = & $bcd /set '{current}' hypervisorlaunchtype Auto 2>&1
        if ($LASTEXITCODE -ne 0) { throw ('Failed to enable hypervisor launch: ' + ($output -join ' ')) }
    }
}
$Ansible.Result = @{ reboot_required = $off; hypervisor_explicitly_disabled = $off }
