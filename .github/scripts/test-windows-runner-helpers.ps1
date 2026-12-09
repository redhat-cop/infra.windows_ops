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
    Invoke-WslSetup -WslArguments @('--update', '--web-download')
    if ($script:attempts -ne 3) { throw 'Transient WSL setup failures were not retried' }
    $script:attempts = 0
    function wsl.exe {
        $script:attempts++
        $global:LASTEXITCODE = 7
    }
    $rejected = $false
    try { Invoke-WslSetup -WslArguments @('--update', '--web-download') }
    catch { $rejected = $_.Exception.Message -like 'WSL setup failed:*' }
    if (-not $rejected -or $script:attempts -ne 3) { throw 'Persistent WSL setup failure must propagate after three attempts' }
}

& {
    $originalTemp = $env:RUNNER_TEMP
    $env:RUNNER_TEMP = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $env:RUNNER_TEMP | Out-Null
    try {
        $script:wslCalls = @()
        function wsl.exe {
            $script:wslCalls += , @($args)
            $global:LASTEXITCODE = 0
        }
        function Invoke-WebRequest {
            param($OutFile)
            Set-Content -LiteralPath $OutFile -Value 'test image'
        }
        function Get-FileHash {
            [PSCustomObject]@{ Hash = '1483cc5c1dce13064f774834cbffdff226559fd522a67a381a8ea77d63fb4109' }
        }
        Initialize-WslController
        if (($script:wslCalls[0] -join ' ') -ne '--update --web-download') {
            throw 'WSL update must avoid the Microsoft Store endpoint'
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
        function Get-FileHash { [PSCustomObject]@{ Hash = 'incorrect' } }
        $rejected = $false
        try { Initialize-WslController }
        catch { $rejected = $_.Exception.Message -like 'Ubuntu WSL image checksum*' }
        if (-not $rejected -or $script:wslCalls.Count -ne 1) { throw 'An unverified image must never be imported' }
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
