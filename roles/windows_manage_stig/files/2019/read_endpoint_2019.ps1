[CmdletBinding()]
param([string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$keys = @('providers', 'approval_reference', 'nid_exception', 'nid_reference', 'package')
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin $keys }).Count) {
    throw 'Unexpected HIDS/HIPS provider option'
}
if ($null -ne $options.nid_exception -and $options.nid_exception -isnot [bool]) { throw 'The NID exception must be a boolean' }
$nidException = $options.nid_exception -eq $true
if ($nidException -and ($options.nid_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($options.nid_reference))) {
    throw 'The source HIDS exception needs its ISSO-approved network-intrusion-device reference'
}
$configured = $null -ne $options.providers
$providers = @()
$services = @{}
if ($configured) {
    if ($options.providers -isnot [array] -or $options.providers.Count -eq 0 -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Select the approved HIDS/HIPS product capabilities and exact service/binary identities'
    }
    foreach ($provider in $options.providers) {
        if ($provider -isnot [PSCustomObject] -or
            @($provider.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('capabilities',
                            'services',
                            'binary_sha256') }).Count -or
            $provider.capabilities -isnot [array] -or $provider.capabilities.Count -eq 0 -or
            @($provider.capabilities | Where-Object { $_ -notin @('hids', 'hips', 'nid') }).Count -or
            $provider.services -isnot [array] -or $provider.services.Count -eq 0 -or $provider.binary_sha256 -isnot [PSCustomObject]) {
            throw 'A provider needs explicit hids/hips/nid capabilities and service-to-SHA256 binary identities'
        }
        foreach ($name in $provider.services) {
            if ($name -isnot [string] -or $name -notmatch '^[A-Za-z0-9_. -]+$' -or $services.ContainsKey($name) -or
                $provider.binary_sha256.$name -isnot [string] -or $provider.binary_sha256.$name -notmatch '^[0-9A-Fa-f]{64}$') {
                throw 'Every provider service/driver needs a unique literal name and expected SHA256'
            }
            $services[$name] = $provider.binary_sha256.$name
        }
        if (@($provider.binary_sha256.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin $provider.services }).Count) {
            throw 'A binary pin does not identify a selected provider service'
        }
        $providers += $provider
    }
    $capabilities = @($providers | ForEach-Object { $_.capabilities })
    if ('hips' -notin $capabilities -or (-not $nidException -and 'hids' -notin $capabilities) -or ($nidException -and 'nid' -notin $capabilities)) {
        throw 'The source needs both HIDS and HIPS; a documented installed NID replaces HIDS only, never HIPS'
    }
}
$observed = @()
$starts = @()
foreach ($name in $services.Keys | Sort-Object) {
    $serviceMatches = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'")
    $driver = $false
    if ($serviceMatches.Count -eq 0) { $serviceMatches = @(Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='$name'"); $driver = $true }
    if ($serviceMatches.Count -gt 1) { throw 'The endpoint service identity is ambiguous' }
    if ($serviceMatches.Count -eq 0) { $observed += @{ service = $name; present = $false; binary_matches = $false; running = $false }; continue }
    $service = $serviceMatches[0]
    $command = [Environment]::ExpandEnvironmentVariables([string]$service.PathName).Trim()
    if ($command.StartsWith('\SystemRoot\', [StringComparison]::OrdinalIgnoreCase)) { $command = $env:SystemRoot + $command.Substring(11) }
    if ($command.StartsWith('\??\')) { $command = $command.Substring(4) }
    if ($command -match '^"([^"]+)"(?:\s|$)') { $binary = $Matches[1] }
    elseif ($command -match '^(\S+)(?:\s|$)') { $binary = $Matches[1] }
    else { throw 'The provider binary path could not be resolved without guessing its command-line interpretation' }
    if (-not [IO.Path]::IsPathRooted($binary) -or
        -not (Test-Path -LiteralPath $binary -PathType Leaf)) {
        throw 'The endpoint binary is missing or its unquoted path is ambiguous'
    }
    $hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    $serviceMatchesPin = $hash -ieq $services[$name]
    $running = $service.State -eq 'Running'
    $observed += @{
        service = $name
        present = $true
        binary = $binary
        binary_sha256 = $hash
        binary_matches = $serviceMatchesPin
        running = $running
        driver = $driver
    }
    if ($serviceMatchesPin -and -not $running) { $starts += @{ name = $name; driver = $driver } }
}
$Ansible.Result = @{
    configured = $configured
    compliant = $configured -and @($observed | Where-Object { -not $_.present -or -not $_.binary_matches -or -not $_.running }).Count -eq 0
    observed = $observed
    start_services = $starts
    nid_exception = $nidException
}
