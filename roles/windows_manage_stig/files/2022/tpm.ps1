[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Read', 'Initialize')][string]$Action = 'Read')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$tpm = Get-Tpm -ErrorAction Stop
$version = $null
if ($tpm.TpmPresent) {
    $devices = @(Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop)
    if ($devices.Count -ne 1 -or [string]::IsNullOrWhiteSpace($devices[0].SpecVersion)) {
        throw 'A present TPM requires unambiguous native specification-version evidence'
    }
    $version = ($devices[0].SpecVersion -split ',')[0].Trim()
}
$state = @{
    present = [bool]$tpm.TpmPresent
    ready = [bool]$tpm.TpmReady
    enabled = [bool]$tpm.TpmEnabled
    activated = [bool]$tpm.TpmActivated
    owned = [bool]$tpm.TpmOwned
    version = $version
}
$restart = $false
$physicalPresence = $false
$clear = $false
$shutdown = $false
if ($Action -eq 'Initialize' -and $state.present -and $version -eq '2.0' -and -not $state.ready) {
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess('TPM 2.0', 'Initialize without clearing or requesting physical presence')) {
        # Never pass AllowClear/AllowPhysicalPresence or expose owner secrets.
        $provisioning = Initialize-Tpm -ErrorAction Stop
        $restart = [bool]$provisioning.RestartRequired
        $physicalPresence = [bool]$provisioning.PhysicalPresenceRequired
        $clear = [bool]$provisioning.ClearRequired
        $shutdown = [bool]$provisioning.ShutdownRequired
    }
}
$Ansible.Result = @{
    state = $state
    restart_required = $restart
    shutdown_required = $shutdown
    physical_presence_required = $physicalPresence
    clear_required = $clear
}
