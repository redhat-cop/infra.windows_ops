# Configure only the disposable GitHub-hosted runner.
$ErrorActionPreference = 'Stop'

$expectedBuild = @{ '2022' = 20348; '2025' = 26100 }[$env:WINDOWS_VERSION]
if ([Environment]::OSVersion.Version.Build -ne $expectedBuild) {
    throw "Expected Windows Server $env:WINDOWS_VERSION (build $expectedBuild)"
}

if ($env:TEST_TARGET -eq 'windows_ops_test_windows_manage_dsc3') {
    $dscArchive = Join-Path $env:RUNNER_TEMP 'dsc-3.3.0.zip'
    $dscRoot = Join-Path $env:ProgramFiles 'DSC'
    $dscUrl = 'https://github.com/PowerShell/DSC/releases/download/v3.3.0/DSC-3.3.0-x86_64-pc-windows-msvc.zip'
    Invoke-WebRequest -Uri $dscUrl -OutFile $dscArchive -UseBasicParsing
    $dscHash = '3f8b27f648661903d066cc19d5a6e7a8c13bd07eb738d4d765ce7239619b8b5f'
    if ((Get-FileHash -LiteralPath $dscArchive -Algorithm SHA256).Hash -ne $dscHash) {
        throw 'DSC release checksum did not match the pinned SHA-256'
    }
    Expand-Archive -LiteralPath $dscArchive -DestinationPath $dscRoot -Force
    $machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    [Environment]::SetEnvironmentVariable('Path', "$dscRoot;$machinePath", 'Machine')
    $env:PATH = "$dscRoot;$env:PATH"
    Remove-Item -LiteralPath $dscArchive -Force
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

# CIS exercises enabling Administrator after applying password policy. Hosted
# images may have this account disabled with no usable password (or renamed).
$administratorPassword = [Guid]::NewGuid().ToString('N') + 'cC3#'
Write-Output "::add-mask::$administratorPassword"
$administratorSecurePassword = [Security.SecureString]::new()
foreach ($character in $administratorPassword.ToCharArray()) {
    $administratorSecurePassword.AppendChar($character)
}
$administratorSecurePassword.MakeReadOnly()
if (Get-LocalUser -Name 'Administrator' -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name 'Administrator' -Password $administratorSecurePassword
}
else {
    New-LocalUser -Name 'Administrator' -Password $administratorSecurePassword -Disabled | Out-Null
    Add-LocalGroupMember -Group 'Administrators' -Member 'Administrator'
}

Enable-PSRemoting -SkipNetworkProfileCheck -Force
New-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -Name 'LocalAccountTokenFilterPolicy' -Value 1 -PropertyType DWord -Force | Out-Null

# Initialize the new user's WinRM session/profile before the Linux controller
# connects. Report a local endpoint error separately from an Ansible role error.
$credential = [PSCredential]::new("$env:COMPUTERNAME\ansible_test", $securePassword)
$session = New-PSSession -ComputerName 127.0.0.1 -Credential $credential -Authentication Negotiate
if ($env:TEST_TARGET -eq 'windows_ops_test_windows_manage_dsc3') {
    Invoke-Command -Session $session -ScriptBlock {
        Get-Command dsc.exe -ErrorAction Stop | Out-Null
        & dsc.exe --version
        if ($LASTEXITCODE -ne 0) { throw 'DSC engine readiness check failed' }
    }
}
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

# Select the actual primary adapter, retaining its working DNS server first
# while the DNS integration target tests two distinct configurations.
$dnsAdapter = Get-NetIPConfiguration | Where-Object {
    $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up'
} | Select-Object -First 1
if (-not $dnsAdapter) {
    throw 'No primary network adapter was found for DNS integration'
}
$dnsServers = @((Get-DnsClientServerAddress -InterfaceAlias $dnsAdapter.InterfaceAlias -AddressFamily IPv4).ServerAddresses)
if ($dnsServers.Count -eq 0) {
    throw 'No existing primary DNS server was found'
}
$adapterJson = ConvertTo-Json -InputObject $dnsAdapter.InterfaceAlias -Compress
$dnsA = @($dnsServers[0], '8.8.8.8') | Select-Object -Unique
$dnsB = @($dnsServers[0], '1.1.1.1') | Select-Object -Unique
$dnsAJson = ConvertTo-Json -InputObject @($dnsA) -Compress
$dnsBJson = ConvertTo-Json -InputObject @($dnsB) -Compress
$inventoryHost = @(
    'ci ansible_host=127.0.0.1'
    "windows_manage_dns_client_test_adapter='$adapterJson'"
    "windows_manage_dns_client_test_dns_a='$dnsAJson'"
    "windows_manage_dns_client_test_dns_b='$dnsBJson'"
) -join ' '

# NTLM encrypts WinRM messages over HTTP. The WinRM target can manage HTTPS
# listeners independently. This placeholder must be replaced before connecting.
$inventory = Join-Path $env:GITHUB_WORKSPACE 'ansible_collections/infra/windows_ops/tests/integration/inventory.winrm'
@"
[windows]
$inventoryHost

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
