[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet(500, 501)][int]$Rid)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
if ($computer.DomainRole -in @(4, 5)) {
    $domain = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    try {
        $entry = $domain.GetDirectoryEntry()
        try { $domainSid = New-Object Security.Principal.SecurityIdentifier($entry.objectSid[0], 0) }
        finally { $entry.Dispose() }
    }
    finally { $domain.Dispose() }
    $sid = "$($domainSid.Value)-$Rid"
    $account = New-Object DirectoryServices.DirectoryEntry("LDAP://<SID=$sid>")
    try { $name = [string]$account.sAMAccountName.Value }
    finally { $account.Dispose() }
}
else {
    $accounts = @(Get-LocalUser | Where-Object { $_.SID.Value -match "-$Rid`$" })
    if ($accounts.Count -ne 1) { throw 'Cannot uniquely resolve the built-in account SID' }
    $sid = $accounts[0].SID.Value
    $name = $accounts[0].Name
}
if ([string]::IsNullOrWhiteSpace($name)) { throw 'The built-in account has no readable name' }
$original = if ($Rid -eq 500) { 'Administrator' } else { 'Guest' }
$Ansible.Result = @{
    domain_controller = $computer.DomainRole -in @(4, 5)
    sid = $sid
    name = $name
    compliant = $name -ine $original
    current_connection_account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value -eq $sid
}
