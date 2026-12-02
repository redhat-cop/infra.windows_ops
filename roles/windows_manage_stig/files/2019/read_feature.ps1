[CmdletBinding()]
param([string]$Feature)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$featureInfo = Get-WindowsFeature -Name $Feature -ErrorAction Stop
if ($null -eq $featureInfo) { throw "Feature $Feature could not be queried" }
$Ansible.Result = @{ name = $featureInfo.Name; installed = [bool]$featureInfo.Installed; state = [string]$featureInfo.InstallState }
