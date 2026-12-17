[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^S-1-5-21-\d+-\d+-\d+-\d+$')][string]$Sid,
    [Parameter(Mandatory)][Security.SecureString]$Password
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ($Sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -or $Sid -match '-50[12]$') {
    throw 'Do not rotate the active connection, Guest or krbtgt through the application password backend'
}
$dc = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5)
if ($dc) {
    Import-Module ActiveDirectory
    $domain = Get-ADDomain -Server $env:COMPUTERNAME
    if (-not $Sid.StartsWith($domain.DomainSID.Value + '-', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The selected password SID does not belong to this controller domain'
    }
    if ((Get-ADDomainController -Identity $env:COMPUTERNAME).IsReadOnly) { throw 'Use an approved writable DC for password rotation' }
    $user = Get-ADUser -Identity $Sid -Server $env:COMPUTERNAME
    if ($user.SID.Value -ne $Sid) { throw 'Select one existing domain user by SID' }
}
else {
    $users = @(Get-LocalUser -SID ([Security.Principal.SecurityIdentifier]$Sid))
    if ($users.Count -ne 1 -or $users[0].SID.Value -ne $Sid) {
        throw 'Select one existing local user by SID'
    }
}
# The caller selects an actual due/new approved version using the protected
# receipt and PasswordLastSet. A speculative logon with a proposed new password
# would consume bad-password attempts, including in check mode (win_user does
# this while validating credentials). Native administrative reset avoids that.
$Ansible.Changed = $true
if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($Sid, 'Reset only the selected approved account credential')) {
    if ($dc) { Set-ADAccountPassword -Identity $Sid -Server $env:COMPUTERNAME -Reset -NewPassword $Password }
    else { Set-LocalUser -SID ([Security.Principal.SecurityIdentifier]$Sid) -Password $Password }
}
$Ansible.Result = @{ sid = $Sid; domain_controller = $dc; credential_logon_attempts = 0 }
