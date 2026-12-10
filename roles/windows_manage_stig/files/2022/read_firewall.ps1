[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$service = Get-Service -Name MpsSvc -ErrorAction Stop
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | Sort-Object Name | ForEach-Object {
        $state = $_.Enabled.ToString()
        if ($state -notin @('True', 'False')) { throw 'Effective firewall profile did not return an unambiguous enabled state' }
        $policyKey = $_.Name + 'Profile'
        $path = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$policyKey"
        $policy = Get-ItemProperty -LiteralPath $path -Name EnableFirewall -ErrorAction SilentlyContinue
        $policyEnabled = $null
        if ($null -ne $policy -and (Get-Item -LiteralPath $path).GetValueKind('EnableFirewall').ToString() -eq 'DWord') {
            if ($policy.EnableFirewall -in @(0, 1)) { $policyEnabled = $policy.EnableFirewall -eq 1 }
        }
        @{ name = $_.Name; enabled = $state -eq 'True'; policy_key = $policyKey; policy_exists = $null -ne $policy; policy_enabled = $policyEnabled }
    })
if (($profiles.name -join ',') -ne 'Domain,Private,Public') { throw 'Require exact effective Domain, Private and Public firewall profiles' }
$Ansible.Result = @{ profiles = $profiles; service_running = $service.Status -eq 'Running' }
