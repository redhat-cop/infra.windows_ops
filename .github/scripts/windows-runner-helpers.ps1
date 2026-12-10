# Helpers for disposable hosted-runner provisioning only.
function Invoke-WslSetup {
    param([string[]]$WslArguments)

    foreach ($attempt in 1..3) {
        & wsl.exe @WslArguments
        if ($LASTEXITCODE -eq 0) { return }
        if ($attempt -eq 3) { throw "WSL setup failed: $WslArguments" }
        Start-Sleep -Seconds (5 * $attempt)
    }
}

function Get-VerifiedSetupFile {
    param([string]$Uri, [string]$Destination, [string]$ExpectedHash)

    # Rendering progress makes large Invoke-WebRequest downloads very slow in
    # Windows PowerShell 5.1. Errors still propagate through provisioning.
    $ProgressPreference = 'SilentlyContinue'
    Write-Output "Downloading verified setup file: $Destination"
    foreach ($attempt in 1..3) {
        try {
            Invoke-WebRequest -Uri $Uri -OutFile $Destination -UseBasicParsing -ErrorAction Stop
            break
        }
        catch {
            if ($attempt -eq 3) { throw }
            Start-Sleep -Seconds (5 * $attempt)
        }
    }
    if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -ne $ExpectedHash) {
        throw "Setup file checksum did not match the pinned SHA-256: $Destination"
    }
}

function Initialize-WslController {
    # Use a fixed official release asset, avoiding the automatic updater's
    # discovery/download endpoints that returned HTTP 403/500 on hosted VMs.
    $installer = Join-Path $env:RUNNER_TEMP 'wsl.3.0.5.0.x64.msi'
    $runtime = 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi'
    $runtimeHash = '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa'
    Get-VerifiedSetupFile -Uri $runtime -Destination $installer -ExpectedHash $runtimeHash
    $installerLog = Join-Path $env:RUNNER_TEMP 'wsl-install.log'
    $arguments = @('/i', "`"$installer`"", '/qn', '/norestart', '/log', "`"$installerLog`"")
    Write-Output 'Installing pinned WSL runtime 3.0.5'
    $process = Start-Process -FilePath msiexec.exe -ArgumentList $arguments -Wait -PassThru
    if ($process.ExitCode -eq 3010) { throw 'WSL installation requires a reboot; the hosted runner cannot reboot' }
    if ($process.ExitCode -ne 0) { throw "WSL MSI installation failed with exit code $($process.ExitCode); log: $installerLog" }
    Remove-Item -LiteralPath $installer -Force
    Invoke-WslSetup -WslArguments @('--version')

    # Import first so setup-wsl only configures this distro, without updating
    # the runtime again or consulting the Microsoft Store.
    $archive = Join-Path $env:RUNNER_TEMP 'ubuntu-22.04-rootfs.tar.gz'
    $image = 'https://cloud-images.ubuntu.com/wsl/jammy/20250318/ubuntu-jammy-wsl-amd64-ubuntu22.04lts.rootfs.tar.gz'
    $imageHash = '1483cc5c1dce13064f774834cbffdff226559fd522a67a381a8ea77d63fb4109'
    Get-VerifiedSetupFile -Uri $image -Destination $archive -ExpectedHash $imageHash
    $installation = Join-Path $env:RUNNER_TEMP 'ubuntu-22.04'
    Invoke-WslSetup -WslArguments @('--import', 'Ubuntu-22.04', $installation, $archive, '--version', '2')
    Invoke-WslSetup -WslArguments @('--distribution', 'Ubuntu-22.04', '--user', 'root', '--exec', 'true')
    Remove-Item -LiteralPath $archive -Force
}

function Get-DnsInventoryFixture {
    # Avoid Get-NetIPConfiguration's composite NetAdapter property, which can
    # throw on hosted images with multiple matching CIM adapter instances.
    $adapters = @(Get-NetAdapter)
    $routes = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Sort-Object RouteMetric, InterfaceIndex
    foreach ($route in $routes) {
        $adapter = $adapters | Where-Object {
            $_.ifIndex -eq $route.InterfaceIndex -and $_.Status -eq 'Up'
        } | Select-Object -First 1
        if (-not $adapter) { continue }
        $servers = @((Get-DnsClientServerAddress -InterfaceIndex $route.InterfaceIndex -AddressFamily IPv4).ServerAddresses)
        if ($servers.Count -eq 0) { continue }
        $adapterJson = ConvertTo-Json -InputObject $adapter.Name -Compress
        $dnsA = @($servers[0], '8.8.8.8') | Select-Object -Unique
        $dnsB = @($servers[0], '1.1.1.1') | Select-Object -Unique
        $dnsAJson = ConvertTo-Json -InputObject @($dnsA) -Compress
        $dnsBJson = ConvertTo-Json -InputObject @($dnsB) -Compress
        return @(
            "windows_manage_dns_client_test_adapter='$adapterJson'"
            "windows_manage_dns_client_test_dns_a='$dnsAJson'"
            "windows_manage_dns_client_test_dns_b='$dnsBJson'"
        ) -join ' '
    }
    throw 'No active default-route adapter with IPv4 DNS servers was found'
}

# Preserve only user rights for disposable-runner teardown. Policy assertions run
# before restoration; no compliance controls are skipped or weakened for tests.
function Save-IntegrationUserRightSnapshot {
    param([string]$Path)

    & secedit.exe /export /cfg $Path /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE -ne 0) { throw 'Could not snapshot runner user rights' }
}

function Restore-IntegrationUserRightSnapshot {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path)) { return }
    $database = [IO.Path]::ChangeExtension($Path, '.sdb')
    & secedit.exe /configure /db $database /cfg $Path /areas USER_RIGHTS /quiet
    if ($LASTEXITCODE -ne 0) { throw 'Could not restore runner user rights before WSL cleanup' }
    Remove-Item -LiteralPath $Path -Force
    Remove-Item -LiteralPath $database -Force -ErrorAction SilentlyContinue
}
