[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Sid,
    [Parameter(Mandatory)][ValidateLength(1, 20)][string]$Name
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ($Sid -notmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(500|501)$') {
    throw 'Only the native built-in administrator or Guest SID may be renamed'
}
if ($Name -match '["/\\\[\]:;|=,+*?<>@]' -or [string]::IsNullOrWhiteSpace($Name) -or $Name.EndsWith('.')) {
    throw 'The requested account name is invalid'
}
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5)) {
    throw 'Use the directory-account backend on a domain controller'
}
$accounts = @(Get-LocalUser | Where-Object { $_.SID.Value -eq $Sid })
if ($accounts.Count -ne 1) { throw 'The supplied built-in SID is not a unique native local account' }
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq $Sid) {
    throw 'Reconnect through another approved administrator before renaming the active connection identity'
}
$before = $accounts[0].Name
$Ansible.Result = @{ sid = $Sid; before = $before; name = $before }
if ($before -ieq $Name) { return }
$conflict = @(Get-LocalUser | Where-Object { $_.Name -ieq $Name -and $_.SID.Value -ne $Sid })
if ($conflict.Count -gt 0) { throw 'The requested name belongs to a different local identity' }
$Ansible.Changed = $true
if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($Sid, 'Rename only the selected built-in local identity')) {
    Rename-LocalUser -SID $accounts[0].SID -NewName $Name
    $after = @(Get-LocalUser | Where-Object { $_.SID.Value -eq $Sid })
    if ($after.Count -ne 1 -or $after[0].Name -cne $Name) { throw 'Built-in rename read-back did not match the requested name and unchanged SID' }
    $Ansible.Result.name = $after[0].Name
}
