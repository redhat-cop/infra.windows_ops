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

function Initialize-WslController {
    # Rendering progress makes large Invoke-WebRequest downloads very slow in
    # Windows PowerShell 5.1. Errors still propagate through provisioning.
    $ProgressPreference = 'SilentlyContinue'
    # setup-wsl otherwise unconditionally uses the Store update endpoint on
    # Windows 2022. Import first so the action only configures this distro.
    Invoke-WslSetup -WslArguments @('--update', '--web-download')
    $archive = Join-Path $env:RUNNER_TEMP 'ubuntu-22.04-rootfs.tar.gz'
    $image = 'https://cloud-images.ubuntu.com/wsl/jammy/20250318/ubuntu-jammy-wsl-amd64-ubuntu22.04lts.rootfs.tar.gz'
    foreach ($attempt in 1..3) {
        try {
            Invoke-WebRequest -Uri $image -OutFile $archive -UseBasicParsing
            break
        }
        catch {
            if ($attempt -eq 3) { throw }
            Start-Sleep -Seconds (5 * $attempt)
        }
    }
    $expectedHash = '1483cc5c1dce13064f774834cbffdff226559fd522a67a381a8ea77d63fb4109'
    if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expectedHash) {
        throw 'Ubuntu WSL image checksum did not match the pinned SHA-256'
    }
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
