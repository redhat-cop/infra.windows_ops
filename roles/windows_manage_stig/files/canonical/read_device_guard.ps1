[CmdletBinding()]
param([ValidateSet('vbs', 'credential_guard')][string]$Check)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction Stop
if ($null -eq $guard) { throw 'Device Guard returned no effective runtime evidence' }
$compliant = if ($Check -eq 'vbs') {
    $guard.VirtualizationBasedSecurityStatus -eq 2 -and 2 -in $guard.RequiredSecurityProperties
}
else { 1 -in $guard.SecurityServicesRunning }
$Ansible.Result = @{
    compliant = [bool]$compliant
    vbs_status = $guard.VirtualizationBasedSecurityStatus
    required_properties = @($guard.RequiredSecurityProperties)
    services_running = @($guard.SecurityServicesRunning)
}
