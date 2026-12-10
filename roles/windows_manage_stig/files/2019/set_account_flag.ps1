[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('password_required', 'password_expires')][string]$Flag,
    [Parameter(Mandatory)][ValidatePattern('^S-1-5-21-\d+-\d+-\d+-\d+$')][string]$Sid
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$role = [int](Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole
if ($role -in @(4, 5)) {
    Import-Module ActiveDirectory -ErrorAction Stop
    $user = Get-ADUser -Identity $Sid -Properties PasswordNotRequired, PasswordNeverExpires, userAccountControl -ErrorAction Stop
    if (-not $user.Enabled -or ([int]$user.userAccountControl -band 0x0800) -ne 0) { return }
    if ($Flag -eq 'password_expires' -and $Sid -eq ((Get-ADDomain -ErrorAction Stop).DomainSID.Value + '-502')) { return }
    $needsChange = if ($Flag -eq 'password_required') {
        $null -eq $user.PasswordNotRequired -or $user.PasswordNotRequired
    }
    else { $null -eq $user.PasswordNeverExpires -or $user.PasswordNeverExpires }
    $Ansible.Changed = [bool]$needsChange
    if ($needsChange -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($Sid, "Enforce $Flag")) {
        if ($Flag -eq 'password_required') { Set-ADUser -Identity $Sid -PasswordNotRequired $false -ErrorAction Stop }
        else { Set-ADUser -Identity $Sid -PasswordNeverExpires $false -ErrorAction Stop }
    }
}
else {
    $users = @(Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True and SID='$Sid'" -ErrorAction Stop)
    if ($users.Count -ne 1) { throw 'The selected existing local account SID was not found unambiguously' }
    if ($users[0].Disabled) { return }
    $current = if ($Flag -eq 'password_required') { $users[0].PasswordRequired } else { $users[0].PasswordExpires }
    $Ansible.Changed = $current -ne $true
    if ($Ansible.Changed -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($Sid, "Enforce $Flag")) {
        if ($Flag -eq 'password_expires') {
            Set-LocalUser -SID ([Security.Principal.SecurityIdentifier]$Sid) -PasswordNeverExpires $false -ErrorAction Stop
        }
        else {
            # win_user has no password-required argument. Change only the
            # native PASSWD_NOTREQD flag and verify the bound account identity.
            $entry = New-Object DirectoryServices.DirectoryEntry("WinNT://$env:COMPUTERNAME/$($users[0].Name),user")
            try {
                $boundSid = New-Object Security.Principal.SecurityIdentifier([byte[]]$entry.Properties['objectSid'].Value, 0)
                if ($boundSid.Value -ne $Sid) { throw 'Local account identity changed before password-required remediation' }
                $entry.Properties['UserFlags'].Value = [int]$entry.Properties['UserFlags'].Value -band (-bnot 0x20)
                $entry.CommitChanges()
            }
            finally { $entry.Dispose() }
        }
    }
}
