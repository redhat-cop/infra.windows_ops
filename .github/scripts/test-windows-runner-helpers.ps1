# Offline regression checks; run with Windows PowerShell before the preflight.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute(
    'PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Scoped test doubles prevent host changes and network access.'
)]
param([switch]$CheckHostedNetwork)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/windows-runner-helpers.ps1"

& {
    function Get-NetAdapter {
        @(
            [PSCustomObject]@{ ifIndex = 2; Name = 'Disconnected'; Status = 'Down' }
            [PSCustomObject]@{ ifIndex = 3; Name = 'Ethernet 0'; Status = 'Up' }
            [PSCustomObject]@{ ifIndex = 3; Name = 'Duplicate CIM instance'; Status = 'Up' }
        )
    }
    function Get-NetRoute {
        @(
            [PSCustomObject]@{ InterfaceIndex = 3; RouteMetric = 20 }
            [PSCustomObject]@{ InterfaceIndex = 2; RouteMetric = 10 }
        )
    }
    function Get-NetIPConfiguration { throw 'Composite adapter discovery must not be used' }
    function Get-DnsClientServerAddress {
        [PSCustomObject]@{ ServerAddresses = @('168.63.129.16', '10.0.0.1') }
    }
    $fixture = Get-DnsInventoryFixture
    if ($fixture -notmatch 'test_adapter=''"Ethernet 0"''') {
        throw "Expected the active adapter, got: $fixture"
    }
    if ($fixture -notmatch 'test_dns_a=''\["168.63.129.16","8.8.8.8"\]''') {
        throw 'DNS state A must preserve the primary resolver'
    }
    if ($fixture -notmatch 'test_dns_b=''\["168.63.129.16","1.1.1.1"\]''') {
        throw 'DNS state B must preserve the primary resolver and differ from A'
    }
    function Get-DnsClientServerAddress { [PSCustomObject]@{ ServerAddresses = @() } }
    $rejected = $false
    try { Get-DnsInventoryFixture | Out-Null }
    catch { $rejected = $_.Exception.Message -like 'No active default-route*' }
    if (-not $rejected) { throw 'Missing DNS configuration must fail provisioning' }
}

& {
    $script:attempts = 0
    function Start-Sleep { }
    function wsl.exe {
        $script:attempts++
        $global:LASTEXITCODE = [int]($script:attempts -lt 3)
    }
    Invoke-WslSetup -WslArguments @('--version')
    if ($script:attempts -ne 3) { throw 'Transient WSL setup failures were not retried' }
    $script:attempts = 0
    function wsl.exe {
        $script:attempts++
        $global:LASTEXITCODE = 7
    }
    $rejected = $false
    try { Invoke-WslSetup -WslArguments @('--version') }
    catch { $rejected = $_.Exception.Message -like 'WSL setup failed:*' }
    if (-not $rejected -or $script:attempts -ne 3) { throw 'Persistent WSL setup failure must propagate after three attempts' }
}

& {
    $originalTemp = $env:RUNNER_TEMP
    $env:RUNNER_TEMP = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $env:RUNNER_TEMP | Out-Null
    try {
        $script:wslCalls = @()
        $script:installerExit = 0
        $script:installerCalls = 0
        $script:downloadFailures = 0
        $script:downloads = 0
        function wsl.exe {
            $script:wslCalls += , @($args)
            $global:LASTEXITCODE = 0
        }
        function Invoke-WebRequest {
            param($OutFile)
            $script:downloads++
            if ($script:downloads -le $script:downloadFailures) { throw 'Simulated setup download failure' }
            Set-Content -LiteralPath $OutFile -Value 'test image'
        }
        function Get-FileHash {
            param($LiteralPath)
            if ($LiteralPath -like '*.msi') {
                return [PSCustomObject]@{ Hash = '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa' }
            }
            [PSCustomObject]@{ Hash = '1483cc5c1dce13064f774834cbffdff226559fd522a67a381a8ea77d63fb4109' }
        }
        function Start-Sleep { }
        function Start-Process {
            param($FilePath, $ArgumentList)
            $script:installerCalls++
            if ($FilePath -ne 'msiexec.exe' -or '/qn' -notin $ArgumentList -or '/norestart' -notin $ArgumentList) {
                throw 'The WSL MSI must install quietly without rebooting the runner'
            }
            [PSCustomObject]@{ ExitCode = $script:installerExit }
        }
        $script:downloadFailures = 2
        Initialize-WslController | Out-Null
        if ($script:downloads -ne 4 -or $script:installerCalls -ne 1) {
            throw 'Verified downloads must recover after transient failures and install the pinned runtime once'
        }
        if (($script:wslCalls[0] -join ' ') -ne '--version') {
            throw 'The pinned runtime must be checked without calling the automatic updater'
        }
        if (($script:wslCalls[1] -join ' ') -notmatch '^--import Ubuntu-22.04 .+ --version 2$') {
            throw 'The verified distro must be imported as Ubuntu-22.04 on WSL 2'
        }
        if (($script:wslCalls[2] -join ' ') -ne '--distribution Ubuntu-22.04 --user root --exec true') {
            throw 'The imported distro must be usable before setup-wsl runs'
        }
        if (Test-Path -LiteralPath (Join-Path $env:RUNNER_TEMP 'ubuntu-22.04-rootfs.tar.gz')) {
            throw 'The image archive must be removed after successful import'
        }
        $script:wslCalls = @()
        foreach ($exitCode in @(1603, 3010)) {
            $script:installerExit = $exitCode
            $rejected = $false
            try { Initialize-WslController | Out-Null }
            catch { $rejected = $_.Exception.Message -like 'WSL *' }
            if (-not $rejected -or $script:wslCalls.Count -ne 0) {
                throw 'Installer errors and reboot requirements must stop provisioning before import'
            }
        }
        $script:installerExit = 0
        $script:installerCalls = 0
        $script:downloads = 0
        $script:downloadFailures = 10
        $rejected = $false
        try { Initialize-WslController | Out-Null }
        catch { $rejected = $_.Exception.Message -eq 'Simulated setup download failure' }
        if (-not $rejected -or $script:downloads -ne 3 -or $script:installerCalls -ne 0) {
            throw 'Persistent download failures must stop after three attempts without running the installer'
        }
        $script:downloadFailures = 0
        function Get-FileHash { [PSCustomObject]@{ Hash = 'incorrect' } }
        $rejected = $false
        try { Initialize-WslController | Out-Null }
        catch { $rejected = $_.Exception.Message -like 'Setup file checksum*' }
        if (-not $rejected -or $script:installerCalls -ne 0 -or $script:wslCalls.Count -ne 0) {
            throw 'An unverified installer must never execute'
        }
        function Get-FileHash {
            param($LiteralPath)
            $hash = 'incorrect'
            if ($LiteralPath -like '*.msi') {
                $hash = '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa'
            }
            [PSCustomObject]@{ Hash = $hash }
        }
        $rejected = $false
        try { Initialize-WslController | Out-Null }
        catch { $rejected = $_.Exception.Message -like 'Setup file checksum*' }
        if (-not $rejected -or $script:installerCalls -ne 1 -or $script:wslCalls.Count -ne 1) {
            throw 'An unverified root filesystem must never be imported'
        }
    }
    finally {
        Remove-Item -LiteralPath $env:RUNNER_TEMP -Recurse -Force
        $env:RUNNER_TEMP = $originalTemp
    }
}
if ($CheckHostedNetwork) {
    # The test doubles above are scoped; also exercise real Windows cmdlets on
    # each preflight runner after WSL has created its virtual interfaces.
    Get-DnsInventoryFixture | Out-Null
}
Write-Output 'Hosted runner helper regressions passed'
