# Configure only the disposable GitHub-hosted runner, never a persistent lab host.
$ErrorActionPreference = 'Stop'

$password = [Guid]::NewGuid().ToString('N') + 'aA1!'
Write-Output "::add-mask::$password"
$securePassword = ConvertTo-SecureString -String $password -AsPlainText -Force
New-LocalUser -Name 'ansible_test' -Password $securePassword -PasswordNeverExpires | Out-Null
Add-LocalGroupMember -Group 'Administrators' -Member 'ansible_test'

Enable-PSRemoting -SkipNetworkProfileCheck -Force
New-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null

# WSL 1 shares the runner's loopback network. NTLM encrypts WinRM messages.
$inventory = Join-Path $env:GITHUB_WORKSPACE 'ansible_collections/infra/windows_ops/tests/integration/inventory.winrm'
@"
[windows]
ci ansible_host=127.0.0.1

[windows:vars]
ansible_connection=winrm
ansible_user=$env:COMPUTERNAME\ansible_test
ansible_password=$password
ansible_port=5985
ansible_winrm_transport=ntlm
ansible_winrm_message_encryption=always

[winrm:children]
windows

[testhost:children]
windows
"@ | Set-Content -LiteralPath $inventory -Encoding Ascii
