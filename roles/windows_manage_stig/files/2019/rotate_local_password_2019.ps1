[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^S-1-5-21-(\d+-){3}\d+$')][string]$Sid,
    [Parameter(Mandatory)][SecureString]$NewPassword,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ApprovalReference
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5)) { throw 'Use the domain password backend on a DC' }
$user = Get-LocalUser -SID $Sid
if ($null -eq $user -or $user.SID.Value -cne $Sid) { throw 'The selected local account SID no longer exists' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ceq $Sid) { throw 'Never rotate the active connection identity' }
# win_user tests the proposed credential through LogonUser, including in check
# mode. Repeated planned rotations can therefore increment bad-password counts
# and lock the account. The caller already reconciles protected version receipts;
# a direct SID-bound native reset needs no authentication attempt or user create.
$Ansible.Changed = $true
if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($Sid, 'Reset the approved existing local credential without testing a password')) {
    Set-LocalUser -SID $user.SID -Password $NewPassword
}
