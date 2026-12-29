[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [string]$DescriptorsJson
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false

function Get-CisRegistryValue {
    param($Spec)
    $pathMatch = [regex]::Match([string]$Spec.path, '^HKLM:\\(.+)$')
    if (-not $pathMatch.Success) { throw 'Only explicit HKLM paths are supported.' }
    $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $key = $null
    try {
        $key = $base.OpenSubKey($pathMatch.Groups[1].Value, $false)
        if ($null -eq $key -or $Spec.name -notin $key.GetValueNames()) {
            return @{ exists = $false; type = $null; value = $null }
        }
        $kind = $key.GetValueKind($Spec.name).ToString()
        $types = @{
            DWord = 'REG_DWORD'
            QWord = 'REG_QWORD'
            String = 'REG_SZ'
            ExpandString = 'REG_EXPAND_SZ'
            MultiString = 'REG_MULTI_SZ'
            Binary = 'REG_BINARY'
            None = 'REG_NONE'
        }
        if (-not $types.ContainsKey($kind)) { throw "Unrecognized registry kind: $kind" }
        $value = $key.GetValue($Spec.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($kind -eq 'DWord') { $value = [long]$value -band 0xffffffffL }
        return @{ exists = $true; type = $types[$kind]; value = $value }
    }
    finally {
        if ($null -ne $key) { $key.Dispose() }
        $base.Dispose()
    }
}

function Get-CisOptionalService {
    param([Parameter(Mandatory = $true)][string]$Name)
    # Get-Service can flatten a query failure into a not-found result. Require
    # a successful native inventory before treating a conditional service as absent.
    $inventory = @(Get-CimInstance -ClassName Win32_Service -Property Name, StartMode -ErrorAction Stop)
    if ($inventory.Count -eq 0 -or @($inventory | Where-Object {
                $_.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($_.Name)
            }).Count -gt 0) {
        throw 'Missing or malformed native service inventory.'
    }
    $matchingServices = @($inventory | Where-Object { $_.Name -eq $Name })
    if ($matchingServices.Count -eq 0) { return $null }
    if ($matchingServices.Count -ne 1 -or $matchingServices[0].StartMode -isnot [string] -or
        $matchingServices[0].StartMode -notin @('Boot', 'System', 'Auto', 'Manual', 'Disabled')) {
        throw "Missing or ambiguous native service state: $Name"
    }
    return $matchingServices[0]
}

function Test-CisSet {
    param([object[]]$Actual, [object[]]$Expected, [bool]$Includes = $false)
    $left = @($Actual | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    $right = @($Expected | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object -Unique)
    if (@($right | Where-Object { $_ -notin $left }).Count -gt 0) { return $false }
    return $Includes -or $left.Count -eq $right.Count
}

function Test-CisRegistryValue {
    param($Spec, $Observed)
    if ($Observed.exists -isnot [bool]) { throw 'Malformed registry existence evidence.' }
    if ($Spec.comparison -eq 'absent') { return -not $Observed.exists }
    if (-not $Observed.exists) { return $false }
    if ($Spec.comparison -eq 'dword_or_string') {
        return ($Observed.type -eq 'REG_DWORD' -and ($Observed.value -is [int] -or $Observed.value -is [long] -or
                $Observed.value -is [uint32] -or $Observed.value -is [uint64]) -and $Observed.value -eq 1) -or
        ($Observed.type -eq 'REG_SZ' -and $Observed.value -is [string] -and $Observed.value -ceq '1')
    }
    if ($Observed.type -ne $Spec.type) { return $false }
    if ($Spec.type -eq 'REG_DWORD' -and
        ($Observed.value -isnot [int] -and $Observed.value -isnot [long] -and
        $Observed.value -isnot [uint32] -and $Observed.value -isnot [uint64])) { throw 'Malformed DWORD evidence.' }
    if ($Spec.type -eq 'REG_SZ' -and $Observed.value -isnot [string]) { throw 'Malformed string evidence.' }
    if ($Spec.type -eq 'REG_MULTI_SZ' -and $Observed.value -isnot [array]) { throw 'Malformed multi-string evidence.' }
    switch ($Spec.comparison) {
        'equal' { return $Observed.value -ceq $Spec.value }
        'one_of' { return $Observed.value -cin $Spec.options }
        'range' {
            $number = 0L
            if (-not [long]::TryParse([string]$Observed.value, [ref]$number)) { return $false }
            return $number -ge $Spec.minimum -and $number -le $Spec.maximum
        }
        'set' {
            $expected = @($Spec.value)
            if ($Spec.conditional_services) {
                foreach ($entry in $Spec.conditional_services.PSObject.Properties) {
                    $service = Get-CisOptionalService -Name $entry.Name
                    if ($null -eq $service) { $expected = @($expected | Where-Object { $_ -ne $entry.Value }) }
                }
            }
            return Test-CisSet @($Observed.value) $expected
        }
        'anonymous_pipes' {
            if (@($Observed.value).Count -eq 0) { return $true }
            $browser = Get-CisOptionalService -Name Browser
            return $null -ne $browser -and $browser.StartMode -ne 'Disabled' -and
            (Test-CisSet @($Observed.value) @('BROWSER'))
        }
        'hardened_unc' {
            $pairs = @{}
            foreach ($part in $Observed.value.Split(',')) {
                $pair = $part.Trim().Split('=')
                if ($pair.Count -ne 2 -or $pairs.ContainsKey($pair[0].Trim())) { return $false }
                $pairs[$pair[0].Trim()] = $pair[1].Trim()
            }
            foreach ($name in @('RequireMutualAuthentication', 'RequireIntegrity', 'RequirePrivacy')) {
                if ($pairs[$name] -ne '1') { return $false }
            }
            return $true
        }
        default { throw "Unsupported registry comparison: $($Spec.comparison)" }
    }
}

function Read-CisSecurityExport {
    param([Parameter(Mandatory = $true)][string]$Path)
    $sections = @{}
    $section = ''
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\[(.+)\]$') {
            $section = $Matches[1]
            if ($sections.ContainsKey($section)) { throw "Duplicate export section: $section" }
            $sections[$section] = @{}
        }
        elseif ($line -match '^([^=]+?)\s*=\s*(.*)$' -and $sections.ContainsKey($section)) {
            $key = $Matches[1].Trim()
            if ($sections[$section].ContainsKey($key)) { throw "Duplicate policy key: $key" }
            $sections[$section][$key] = $Matches[2].Trim()
        }
    }
    return $sections
}

function Get-CisSecurityExport {
    param(
        [Parameter(Mandatory = $true)][string[]]$RequiredSections,
        [string[]]$RequiredPolicyKeys = @()
    )
    $file = [IO.Path]::GetTempFileName()
    try {
        $domain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
        $arguments = @('/export', '/cfg', $file, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
        if ($domain) { $arguments += '/mergedpolicy' }
        & secedit.exe @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $LASTEXITCODE" }

        $sections = Read-CisSecurityExport -Path $file
        $exportFallback = $false

        if ($domain) {
            $missingSections = @($RequiredSections | Where-Object { -not $sections.ContainsKey($_) })
            $missingPolicyKeys = @(
                $RequiredPolicyKeys | Where-Object {
                    $sections.ContainsKey('System Access') -and
                    -not $sections['System Access'].ContainsKey($_)
                }
            )
            if ($missingSections.Count -gt 0 -or $missingPolicyKeys.Count -gt 0) {
                $exportFallback = $true
                Set-Content -LiteralPath $file -Value '' -Encoding Unicode
                $arguments = @('/export', '/cfg', $file, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
                & secedit.exe @arguments | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $LASTEXITCODE" }
                $localSections = Read-CisSecurityExport -Path $file

                foreach ($section in $missingSections) {
                    if (-not $localSections.ContainsKey($section)) {
                        throw "The local security export lacks required section: $section"
                    }
                    $sections[$section] = $localSections[$section]
                }

                if ($missingPolicyKeys.Count -gt 0) {
                    if (-not $localSections.ContainsKey('System Access')) {
                        throw 'The local security export lacks required section: System Access'
                    }
                    foreach ($key in $missingPolicyKeys) {
                        if (-not $localSections['System Access'].ContainsKey($key)) {
                            throw "Missing or malformed effective security policy: $key"
                        }
                        if (-not $sections.ContainsKey('System Access')) {
                            $sections['System Access'] = @{}
                        }
                        $sections['System Access'][$key] = $localSections['System Access'][$key]
                    }
                }
            }
        }

        foreach ($section in $RequiredSections) {
            if (-not $sections.ContainsKey($section)) {
                throw "The security export lacks required section: $section"
            }
        }
        foreach ($key in $RequiredPolicyKeys) {
            if (-not $sections['System Access'].ContainsKey($key) -or
                $sections['System Access'][$key] -notmatch '^\d+$') {
                throw "Malformed effective security policy: $key"
            }
        }

        return @{ sections = $sections; export_fallback = $exportFallback }
    }
    finally {
        # Remove only our owned export, including when the caller requests WhatIf.
        Remove-Item -LiteralPath $file -Force -ErrorAction Stop -WhatIf:$false
    }
}
function ConvertTo-CisSid {
    param([string]$Identity)
    $value = $Identity.Trim().TrimStart('*')
    if ($value -match '^S-1-(\d+-)+\d+$') { return $value }
    $account = New-Object System.Security.Principal.NTAccount($value)
    return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
}

# Windows PowerShell 5.1 emits a JSON array as one pipeline object.
# Assignment unwraps that object before foreach iterates individual descriptors.
$descriptors = ConvertFrom-Json -InputObject $DescriptorsJson
$findings = @{}
$security = $null
$exportFallback = $false
$securityRequirements = @()
$securityPolicyKeys = @()
foreach ($descriptor in $descriptors) {
    switch ($descriptor.mechanism) {
        'user_right' { $securityRequirements += 'Privilege Rights' }
        'security_policy' {
            $securityRequirements += 'System Access'
            $securityPolicyKeys += [string]$descriptor.key
        }
    }
}
$securityRequirements = @($securityRequirements | Sort-Object -Unique)
$securityPolicyKeys = @($securityPolicyKeys | Sort-Object -Unique)
if ($securityRequirements.Count -gt 0) {
    $securityExport = Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys
    $security = $securityExport.sections
    $exportFallback = [bool]$securityExport.export_fallback
}
foreach ($descriptor in $descriptors) {
    $id = [string]$descriptor.rule_id
    if ([string]::IsNullOrWhiteSpace($id) -or $findings.ContainsKey($id)) { throw 'Missing or duplicate recommendation identity.' }
    $observations = @()
    $compliant = $true
    switch ($descriptor.mechanism) {
        'registry' {
            foreach ($spec in $descriptor.settings) {
                $observed = Get-CisRegistryValue $spec
                $matchesSource = Test-CisRegistryValue $spec $observed
                $observations += @{ path = $spec.path; name = $spec.name; observed = $observed; compliant = $matchesSource }
                $compliant = $compliant -and $matchesSource
            }
            if ($observations.Count -eq 0) { throw 'A registry assessment requires settings.' }
        }
        'user_right' {
            $raw = $security['Privilege Rights'][$descriptor.key]
            $actual = @()
            if (-not [string]::IsNullOrWhiteSpace($raw)) {
                $actual = @($raw.Split(',') | ForEach-Object { ConvertTo-CisSid $_ })
            }
            $expected = @($descriptor.expected | ForEach-Object { ConvertTo-CisSid $_ })
            if ($descriptor.conditional_feature) {
                $condition = $descriptor.conditional_feature
                $feature = Get-WindowsFeature -Name $condition.feature -ErrorAction Stop
                if ($null -eq $feature -or $feature.Installed -isnot [bool]) { throw 'Missing native feature evidence.' }
                if ($feature.Installed) { $expected += $condition.sid }
                else { $expected = @($expected | Where-Object { $_ -ne $condition.sid }) }
            }
            $compliant = Test-CisSet -Actual $actual -Expected $expected -Includes ($descriptor.comparison -eq 'includes')
            $observations += @{ key = $descriptor.key; observed = $actual; expected = $expected; compliant = $compliant }
        }
        'security_policy' {
            $actual = $security['System Access'][$descriptor.key]
            if ($null -eq $actual -or $actual -notmatch '^\d+$') { throw "Missing or malformed effective security policy: $($descriptor.key)" }
            $compliant = [long]$actual -eq $descriptor.value
            $observations += @{ key = $descriptor.key; observed = $actual; expected = $descriptor.value; compliant = $compliant }
        }
        default { throw "Unsupported assessment mechanism: $($descriptor.mechanism)" }
    }
    $findings[$id] = @{ compliant = [bool]$compliant; observations = @($observations); changed = $false }
}
$Ansible.Result = @{ findings = $findings; count = $findings.Count; export_fallback = $exportFallback }
