[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][object[]]$Controls)

$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false

function Test-CisRegistrySetting {
    param([object]$Setting, [object]$Observed)
    if (-not $Observed.exists) { return $false }
    $typeNames = @{ dword = 'DWord'; string = 'String' }
    $accepted = if ($Setting.accepted_registry_types) { @($Setting.accepted_registry_types) } else { @($Setting.registry_type) }
    if ($Observed.type -cnotin @($accepted | ForEach-Object { $typeNames[$_] })) { return $false }
    if ($Setting.comparator -eq 'hardened_unc') {
        $flags = @{}
        foreach ($entry in ([string]$Observed.value).Split(',')) {
            $pair = $entry.Split('=', 2)
            if ($pair.Count -ne 2 -or $flags.ContainsKey($pair[0].Trim()) -or $pair[1].Trim() -cne '1') { return $false }
            $flags[$pair[0].Trim()] = $pair[1].Trim()
        }
        return (
            $flags.Count -eq 3 -and $flags.ContainsKey('RequireMutualAuthentication') -and
            $flags.ContainsKey('RequireIntegrity') -and $flags.ContainsKey('RequirePrivacy')
        )
    }
    if ($Setting.comparator -eq 'equal') {
        return [string]$Observed.value -ceq [string]$Setting.value
    }
    if ($Setting.comparator -eq 'allowed') {
        return [string]$Observed.value -cin @($Setting.allowed | ForEach-Object { [string]$_ })
    }
    [long]$number = 0
    if (-not [long]::TryParse([string]$Observed.value, [ref]$number)) { return $false }
    if ($number -lt 0 -or $number -gt [uint32]::MaxValue) { return $false }
    switch ($Setting.comparator) {
        'minimum' { return $number -ge [long]$Setting.value }
        'maximum' { return $number -ge [long]$Setting.minimum -and $number -le [long]$Setting.value }
        'range' { return $number -ge [long]$Setting.minimum -and $number -le [long]$Setting.value }
        default { throw "Unknown registry comparator: $($Setting.comparator)" }
    }
}

function Get-CisRegistryValue {
    param([object]$Setting)
    if (-not $Setting.path.StartsWith('HKLM:\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The 2019 registry reader requires an explicit machine-hive path.'
    }
    $hive = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)
    $key = $null
    try {
        $key = $hive.OpenSubKey($Setting.path.Substring(6), $false)
        if ($null -eq $key -or $Setting.name -notin $key.GetValueNames()) {
            return @{ exists = $false; type = $null; value = $null }
        }
        $kind = $key.GetValueKind($Setting.name).ToString()
        $value = $key.GetValue($Setting.name, $null,
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($kind -eq 'DWord' -and [long]$value -lt 0) { $value = [long]$value + 4294967296 }
        return @{ exists = $true; type = $kind; value = $value }
    }
    finally {
        if ($null -ne $key) { $key.Dispose() }
        $hive.Dispose()
    }
}

$findings = @()
$remediation = @()
foreach ($control in $Controls) {
    $observations = @()
    $compliant = $true
    foreach ($setting in $control.settings) {
        $observed = Get-CisRegistryValue -Setting $setting
        $settingCompliant = Test-CisRegistrySetting -Setting $setting -Observed $observed
        $observations += @{
            path = $setting.path; name = $setting.name
            exists = $observed.exists; type = $observed.type
            value = $observed.value; compliant = $settingCompliant
        }
        if (-not $settingCompliant) {
            $compliant = $false
            $remediation += $setting
        }
    }
    if (@($control.settings).Count -eq 0) { throw 'Empty registry recommendation' }
    $findings += @{
        rule_id = $control.rule_id; compliant = $compliant
        observations = $observations
    }
}
$Ansible.Result = @{ findings = $findings; remediation = $remediation }
