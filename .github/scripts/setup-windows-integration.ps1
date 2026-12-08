# Configure only the disposable GitHub-hosted runner.
$ErrorActionPreference = 'Stop'

$expectedBuild = @{ '2022' = 20348; '2025' = 26100 }[$env:WINDOWS_VERSION]
if ([Environment]::OSVersion.Version.Build -ne $expectedBuild) {
    throw "Expected Windows Server $env:WINDOWS_VERSION (build $expectedBuild)"
}

$password = [Guid]::NewGuid().ToString('N') + 'aA1!'
Write-Output "::add-mask::$password"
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

# WSL 1 shares the runner's loopback network. NTLM encrypts WinRM messages.
# HTTP also allows the WinRM test to create and remove HTTPS listeners.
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
ansible_winrm_connection_timeout=30

[winrm:children]
windows

[testhost:children]
windows
"@ | Set-Content -LiteralPath $inventory -Encoding Ascii

# Only these non-secret values need to cross into the WSL controller.
$wslVariables = 'GITHUB_WORKSPACE/p:TEST_TARGET:WINDOWS_VERSION'
if ($env:WSLENV) { $wslVariables = $env:WSLENV + ':' + $wslVariables }
"WSLENV=$wslVariables" | Out-File -FilePath $env:GITHUB_ENV -Encoding utf8 -Append
