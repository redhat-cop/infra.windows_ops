# Configure only the disposable GitHub-hosted runner.
$ErrorActionPreference = 'Stop'

$expectedBuild = @{ '2022' = 20348; '2025' = 26100 }[$env:WINDOWS_VERSION]
if ([Environment]::OSVersion.Version.Build -ne $expectedBuild) {
    throw "Expected Windows Server $env:WINDOWS_VERSION (build $expectedBuild)"
}

$password = [Guid]::NewGuid().ToString('N') + 'aA1!'
Write-Output "::add-mask::$password"
$fixturePassword = [Guid]::NewGuid().ToString('N') + 'bB2@'
Write-Output "::add-mask::$fixturePassword"
$securePassword = [Security.SecureString]::new()
foreach ($character in $password.ToCharArray()) { $securePassword.AppendChar($character) }
$securePassword.MakeReadOnly()
New-LocalUser -Name 'ansible_test' -Password $securePassword -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -Group 'Administrators' -Member 'ansible_test'

Enable-PSRemoting -SkipNetworkProfileCheck -Force
New-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null

# Initialize the new user's WinRM session/profile before the Linux controller
# connects. Report a local endpoint error separately from an Ansible role error.
$credential = [PSCredential]::new("$env:COMPUTERNAME\ansible_test", $securePassword)
$session = New-PSSession -ComputerName 127.0.0.1 -Credential $credential -Authentication Negotiate
Remove-PSSession -Session $session

# Accept WinRM only on the host-side WSL NAT interface, from its local subnet.
# The Linux controller replaces the inventory placeholder with this NAT gateway.
$wslAddresses = @(
    Get-NetIPAddress -AddressFamily IPv4 | Where-Object {
        $_.InterfaceAlias -like 'vEthernet (WSL*)'
    } | Select-Object -ExpandProperty IPAddress
)
if ($wslAddresses.Count -eq 0) {
    throw 'No host-side WSL NAT interface was found'
}
New-NetFirewallRule -DisplayName 'Ansible CI WinRM from WSL' -Direction Inbound `
    -Action Allow -Protocol TCP -LocalPort 5985 -LocalAddress $wslAddresses `
    -RemoteAddress LocalSubnet -Profile Any | Out-Null

# NTLM encrypts WinRM messages over HTTP. The WinRM target can manage HTTPS
# listeners independently. This placeholder must be replaced before connecting.
$inventory = Join-Path $env:GITHUB_WORKSPACE 'ansible_collections/infra/windows_ops/tests/integration/inventory.winrm'
@"
[windows]
ci ansible_host=127.0.0.1

[windows:vars]
ansible_connection=winrm
ansible_user=ansible_test
ansible_password=$password
ansible_port=5985
ansible_winrm_transport=ntlm
ansible_winrm_message_encryption=always
ansible_winrm_connection_timeout=30
windows_manage_accounts_test_password=$fixturePassword

[winrm:children]
windows

[testhost:children]
windows
"@ | Set-Content -LiteralPath $inventory -Encoding Ascii

# Only these non-secret values need to cross into the WSL controller.
$wslVariables = 'GITHUB_WORKSPACE/p:TEST_TARGET:WINDOWS_VERSION'
if ($env:WSLENV) { $wslVariables = $env:WSLENV + ':' + $wslVariables }
"WSLENV=$wslVariables" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
