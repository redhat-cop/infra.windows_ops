[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$role = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole
$accounts = @()
if ($role -in @(4, 5)) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $domainSid = (Get-ADDomain -ErrorAction Stop).DomainSID.Value
    foreach ($user in Get-ADUser -Filter * -Properties PasswordNotRequired, PasswordNeverExpires, userAccountControl -ErrorAction Stop) {
        # Trusted-domain accounts are excluded by the source; ordinary user
        # accounts are not exempt merely because their names end in '$'.
        if (([int]$user.userAccountControl -band 0x0800) -ne 0) { continue }
        $accounts += @{
            sid = $user.SID.Value
            name = $user.SamAccountName
            enabled = [bool]$user.Enabled
            password_required = if ($null -eq $user.PasswordNotRequired) { $null } else { -not [bool]$user.PasswordNotRequired }
            password_expires = if ($null -eq $user.PasswordNeverExpires) { $null } else { -not [bool]$user.PasswordNeverExpires }
            krbtgt = $user.SID.Value -eq "$domainSid-502"
        }
    }
}
else {
    foreach ($user in Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop) {
        $accounts += @{
            sid = $user.SID
            name = $user.Name
            enabled = -not [bool]$user.Disabled
            password_required = $user.PasswordRequired
            password_expires = $user.PasswordExpires
            krbtgt = $false
        }
    }
}
$Ansible.Result = @{ accounts = @($accounts | Sort-Object sid); domain_controller = $role -in @(4, 5) }
