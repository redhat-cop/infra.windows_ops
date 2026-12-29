[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$SourceScript)
$ErrorActionPreference = 'Stop'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($SourceScript, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}
$cases = @()
function Assert-Case {
    param([string]$Name, [bool]$Passed)
    if (-not $Passed) { throw "Failed: $Name" }
    $script:cases += @{ name = $Name; passed = $true }
}
function Test-RegistryFixture {
    param([string]$Name, [hashtable]$Spec, [hashtable]$Observed, [bool]$Expected)
    $s = $Spec | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    Assert-Case $Name ((Test-CisRegistryValue $s $Observed) -eq $Expected)
}
$rejected = $false
try { $null = Get-CisRegistryValue ([pscustomobject]@{ path = 'HKCU:\Software'; name = 'test' }) }
catch { $rejected = $_.Exception.Message -eq 'Only explicit HKLM paths are supported.' }
Assert-Case 'non-machine hive rejected before native registry access' $rejected
$equal = @{ type = 'REG_DWORD'; comparison = 'equal'; value = 1 }
Test-RegistryFixture `
    -Name 'absent is not a numeric zero/default' `
    -Spec $equal `
    -Observed @{ exists = $false } `
    -Expected $false
Test-RegistryFixture `
    -Name 'matching typed DWORD' `
    -Spec $equal `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 1 } `
    -Expected $true
Test-RegistryFixture `
    -Name 'wrong DWORD value' `
    -Spec $equal `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 0 } `
    -Expected $false
Test-RegistryFixture `
    -Name 'string cannot substitute for DWORD' `
    -Spec $equal `
    -Observed @{ exists = $true; type = 'REG_SZ'; value = '1' } `
    -Expected $false
Test-RegistryFixture `
    -Name 'correct absent-value policy' `
    -Spec @{ comparison = 'absent' } `
    -Observed @{ exists = $false } `
    -Expected $true
Test-RegistryFixture `
    -Name 'present value is not absence' `
    -Spec @{ comparison = 'absent' } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 0 } `
    -Expected $false
foreach ($number in @(0, 1, 899, 900, 901, 4294967295L)) {
    Test-RegistryFixture `
        -Name "positive timeout boundary $number" `
        -Spec @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 1; maximum = 900 } `
        -Observed @{ exists = $true; type = 'REG_DWORD'; value = $number } `
        -Expected ($number -ge 1 -and $number -le 900)
}
Test-RegistryFixture `
    -Name 'minimum log size preserves larger values' `
    -Spec @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 32768; maximum = 4294967295L } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 65536 } `
    -Expected $true
Test-RegistryFixture `
    -Name 'minimum log size rejects smaller values' `
    -Spec @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 32768; maximum = 4294967295L } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 32767 } `
    -Expected $false
foreach ($value in @('0', '4', '5', 'invalid')) {
    Test-RegistryFixture `
        -Name "numeric string bound $value" `
        -Spec @{ type = 'REG_SZ'; comparison = 'range'; minimum = 0; maximum = 4 } `
        -Observed @{ exists = $true; type = 'REG_SZ'; value = $value } `
        -Expected ($value -in @('0', '4'))
}
Test-RegistryFixture `
    -Name 'source alternative accepted' `
    -Spec @{ type = 'REG_DWORD'; comparison = 'one_of'; options = @(3, 5, 11) } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 11 } `
    -Expected $true
Test-RegistryFixture `
    -Name 'unlisted alternative rejected' `
    -Spec @{ type = 'REG_DWORD'; comparison = 'one_of'; options = @(3, 5, 11) } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 7 } `
    -Expected $false
Test-RegistryFixture `
    -Name 'string alternative preserves type' `
    -Spec @{ type = 'REG_SZ'; comparison = 'one_of'; options = @('1', '2', '3') } `
    -Observed @{ exists = $true; type = 'REG_SZ'; value = '2' } `
    -Expected $true
Test-RegistryFixture `
    -Name 'empty multi-string' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @() } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @() } `
    -Expected $true
Test-RegistryFixture `
    -Name 'set comparison ignores order and case' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A', 'B') } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('b', 'a') } `
    -Expected $true
Test-RegistryFixture `
    -Name 'set comparison rejects extra access' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A') } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A', 'B') } `
    -Expected $false
Test-RegistryFixture `
    -Name 'UNC order does not alter semantics' `
    -Spec @{ type = 'REG_SZ'; comparison = 'hardened_unc' } `
    -Observed @{
    exists = $true
    type = 'REG_SZ'
    value = 'RequirePrivacy=1, RequireIntegrity=1, RequireMutualAuthentication=1'
} `
    -Expected $true
Test-RegistryFixture `
    -Name 'UNC missing privacy is rejected' `
    -Spec @{ type = 'REG_SZ'; comparison = 'hardened_unc' } `
    -Observed @{ exists = $true; type = 'REG_SZ'; value = 'RequireIntegrity=1,RequireMutualAuthentication=1' } `
    -Expected $false
Test-RegistryFixture `
    -Name 'UNC duplicate key is rejected' `
    -Spec @{ type = 'REG_SZ'; comparison = 'hardened_unc' } `
    -Observed @{
    exists = $true
    type = 'REG_SZ'
    value = 'RequirePrivacy=1,RequirePrivacy=0,RequireIntegrity=1,RequireMutualAuthentication=1'
} `
    -Expected $false
Test-RegistryFixture `
    -Name 'padding check DWORD permitted' `
    -Spec @{ comparison = 'dword_or_string' } `
    -Observed @{ exists = $true; type = 'REG_DWORD'; value = 1 } `
    -Expected $true
Test-RegistryFixture `
    -Name 'padding check string permitted' `
    -Spec @{ comparison = 'dword_or_string' } `
    -Observed @{ exists = $true; type = 'REG_SZ'; value = '1' } `
    -Expected $true
Test-RegistryFixture `
    -Name 'padding check wrong type rejected' `
    -Spec @{ comparison = 'dword_or_string' } `
    -Observed @{ exists = $true; type = 'REG_QWORD'; value = 1 } `
    -Expected $false
foreach ($bad in @(
        @{},
        @{ exists = 'true' },
        @{ exists = $true; type = 'REG_DWORD'; value = $true },
        @{ exists = $true; type = 'REG_DWORD'; value = '1' },
        @{ exists = $true; type = 'REG_DWORD'; value = 1.5 })) {
    $rejected = $false
    try { $null = Test-CisRegistryValue ([pscustomobject]$equal) $bad } catch { $rejected = $true }
    Assert-Case 'malformed native numeric evidence rejected' $rejected
}
Assert-Case 'rights inclusion preserves other denials' (Test-CisSet -Actual @('S-1-5-32-546', 'S-1-5-113') -Expected @('S-1-5-32-546') -Includes $true)
Assert-Case 'exact rights reject surplus grants' (-not (Test-CisSet @('S-1-5-32-544', 'S-1-5-11') @('S-1-5-32-544')))
Assert-Case 'no-one rights support empty assignment' (Test-CisSet @() @())
Assert-Case 'star-prefixed exported SID canonicalized' ((ConvertTo-CisSid '*S-1-5-32-544') -eq 'S-1-5-32-544')
$script:serviceRows = @([pscustomobject]@{ Name = 'WinRM'; StartMode = 'Auto' })
$script:serviceError = $false
function New-CisFixtureServiceError {
    return [System.Management.Automation.ErrorRecord]::new(
        [UnauthorizedAccessException]::new('Fixture service inventory denied.'),
        'FixtureServiceInventoryDenied', [System.Management.Automation.ErrorCategory]::PermissionDenied, 'services')
}
function Get-CimInstance {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
        Justification = 'Test-only CIM double verifies inventory errors and merged-policy export without Windows.')]
    [CmdletBinding()]
    param([string]$ClassName, [string[]]$Property)
    if ($ClassName -eq 'Win32_ComputerSystem') { return @{ PartOfDomain = $true } }
    if ($ClassName -ne 'Win32_Service' -or $Property.Count -ne 2 -or
        'Name' -notin $Property -or 'StartMode' -notin $Property) {
        throw 'Unexpected or excessive native service query.'
    }
    if ($script:serviceError) { $PSCmdlet.WriteError((New-CisFixtureServiceError)) }
    return $script:serviceRows
}
# Retain the legacy cmdlet double so regressions fail at the policy evidence
# assertion, rather than a missing Windows cmdlet on a Linux controller.
function Get-Service {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
        Justification = 'Test-only legacy service double proves the prior swallowed-error failure boundary.')]
    [CmdletBinding()]
    param($Name)
    if ($script:serviceError) { $PSCmdlet.WriteError((New-CisFixtureServiceError)) }
    foreach ($row in @($script:serviceRows | Where-Object { $_.Name -eq $Name })) {
        [pscustomobject]@{ StartType = $(if ($row.StartMode -eq 'Auto') { 'Automatic' } else { $row.StartMode }) }
    }
}
Test-RegistryFixture `
    -Name 'empty anonymous pipe list permitted' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @() } `
    -Expected $true
Test-RegistryFixture `
    -Name 'browser pipe requires installed enabled service' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } `
    -Expected $false
$script:serviceRows += [pscustomobject]@{ Name = 'Browser'; StartMode = 'Auto' }
Test-RegistryFixture `
    -Name 'browser pipe allowed with enabled service' `
    -Spec @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } `
    -Expected $true
Test-RegistryFixture `
    -Name 'conditional service path omitted when service absent' `
    -Spec @{
    type = 'REG_MULTI_SZ'
    comparison = 'set'
    value = @('A', 'CertPath')
    conditional_services = @{ CertSvc = 'CertPath' }
} `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A') } `
    -Expected $true
# The actual predicates must reject provider errors instead of authorizing an exception.
$conditional = @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A', 'CertPath'); conditional_services = @{ CertSvc = 'CertPath' } }
$pipe = @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' }
foreach ($spec in @($conditional, $pipe)) {
    $script:serviceError = $true
    $rejected = $false
    try {
        $values = @('A')
        if ($spec.comparison -ne 'set') { $values = @('BROWSER') }
        $observed = @{ exists = $true; type = 'REG_MULTI_SZ'; value = $values }
        $null = Test-CisRegistryValue ($spec | ConvertTo-Json -Depth 10 | ConvertFrom-Json) $observed
    }
    catch { $rejected = $_.Exception.Message -like '*Fixture service inventory denied*' }
    finally { $script:serviceError = $false }
    Assert-Case "provider denial fails closed: $($spec.comparison)" $rejected
}
$script:serviceRows = @([pscustomobject]@{ Name = 'WinRM'; StartMode = 'Auto' },
    [pscustomobject]@{ Name = 'Browser'; StartMode = 'Disabled' })
Test-RegistryFixture -Name 'disabled Browser cannot authorize a named pipe' -Spec $pipe `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } -Expected $false
$script:serviceRows[1].StartMode = 'Manual'
Test-RegistryFixture -Name 'manual Browser retains the supported service exception' -Spec $pipe `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } -Expected $true
$script:serviceRows = @([pscustomobject]@{ Name = 'WinRM'; StartMode = 'Auto' },
    [pscustomobject]@{ Name = 'CertSvc'; StartMode = 'Auto' })
Test-RegistryFixture -Name 'installed CertSvc requires its source registry path' -Spec $conditional `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A') } -Expected $false
Test-RegistryFixture -Name 'installed CertSvc accepts its complete source paths' -Spec $conditional `
    -Observed @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A', 'CertPath') } -Expected $true
foreach ($rows in @(
        @{ name = 'empty'; rows = @() },
        @{ name = 'missing-name'; rows = @([pscustomobject]@{ StartMode = 'Auto' }) },
        @{ name = 'unknown-mode'; rows = @([pscustomobject]@{ Name = 'Browser'; StartMode = 'Unknown' }) },
        @{ name = 'non-string-mode'; rows = @([pscustomobject]@{ Name = 'Browser'; StartMode = @('Auto', 'Disabled') }) },
        @{
            name = 'duplicate'
            rows = @([pscustomobject]@{ Name = 'Browser'; StartMode = 'Auto' },
                [pscustomobject]@{ Name = 'Browser'; StartMode = 'Disabled' })
        })) {
    $script:serviceRows = $rows.rows
    $rejected = $false
    try { $null = Get-CisOptionalService -Name Browser }
    catch { $rejected = $_.Exception.Message -match '^Missing or (malformed|ambiguous) native service' }
    Assert-Case "unusable native service evidence rejected: $($rows.name)" $rejected
}
$script:serviceRows = @([pscustomobject]@{ Name = 'WinRM'; StartMode = 'Auto' })
# Exercise the actual export function and cleanup using controlled native-command fixtures.
$script:exportMode = 'valid'
$script:exportPath = ''
$securityRequirements = @('System Access', 'Privilege Rights')
$securityPolicyKeys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
function secedit.exe {
    $script:exportPath = $args[[array]::IndexOf($args, '/cfg') + 1]
    if ('SECURITYPOLICY' -notin $args -or 'USER_RIGHTS' -notin $args) { throw 'Incomplete native export scope.' }
    $global:LASTEXITCODE = 0
    switch ($script:exportMode) {
        'valid' {
            Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                '[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0',
                '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11')
        }
        'missing' { Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value '[System Access]' }
        'fallback' {
            if ('/mergedpolicy' -in $args) {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value '[System Access]'
            }
            else {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                    '[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0',
                    '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11')
            }
        }
        'partial' {
            if ('/mergedpolicy' -in $args) {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                    '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11')
            }
            else {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                    '[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0')
            }
        }
        'malformed' {
            if ('/mergedpolicy' -in $args) {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                    '[System Access]', 'EnableGuestAccount = invalid', 'LSAAnonymousNameLookup = 0',
                    '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11')
            }
            else {
                Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                    '[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0',
                    '[Privilege Rights]', 'SeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11')
            }
        }
        'duplicate' {
            Set-Content -LiteralPath $script:exportPath -WhatIf:$false -Value @(
                '[System Access]', 'EnableGuestAccount=0', 'EnableGuestAccount=1', '[Privilege Rights]')
        }
        'failed' { $global:LASTEXITCODE = 5 }
    }
}
$securityExport = Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys
$security = $securityExport.sections
Assert-Case 'complete effective export parsed' ($security['System Access']['EnableGuestAccount'] -eq '0')
Assert-Case 'complete effective export does not require fallback' (-not $securityExport.export_fallback)
Assert-Case 'native export temp file removed after success' (-not (Test-Path -LiteralPath $script:exportPath))
$script:exportMode = 'fallback'
$securityExport = Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys
$security = $securityExport.sections
Assert-Case 'incomplete merged export falls back to local policy' $securityExport.export_fallback
Assert-Case 'fallback preserves complete effective sections' ($security['System Access']['EnableGuestAccount'] -eq '0')
Assert-Case 'fallback removes owned export file' (-not (Test-Path -LiteralPath $script:exportPath))
$script:exportMode = 'partial'
$securityExport = Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys
$security = $securityExport.sections
Assert-Case 'partial merged export preserves valid privilege evidence' ($security['Privilege Rights']['SeNetworkLogonRight'] -eq '*S-1-5-32-544,*S-1-5-11')
Assert-Case 'partial merged export fills missing local security policy' ($security['System Access']['EnableGuestAccount'] -eq '0')
Assert-Case 'partial merged export marks fallback' $securityExport.export_fallback
$script:exportMode = 'valid'
foreach ($mode in @('missing', 'malformed', 'duplicate', 'failed')) {
    $script:exportMode = $mode
    $rejected = $false
    try { $null = Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys } catch { $rejected = $true }
    Assert-Case "bad export rejected: $mode" $rejected
    Assert-Case "native export temp file removed after $mode" (-not (Test-Path -LiteralPath $script:exportPath))
}
$script:exportMode = 'valid'
$WhatIfPreference = $true
try { $security = (Get-CisSecurityExport -RequiredSections $securityRequirements -RequiredPolicyKeys $securityPolicyKeys).sections }
finally { $WhatIfPreference = $false }
Assert-Case 'effective export still reads under caller WhatIf' ($security['System Access']['EnableGuestAccount'] -eq '0')
Assert-Case 'owned export cleanup runs under caller WhatIf' (-not (Test-Path -LiteralPath $script:exportPath))
# Invoke the source's real main statements with observed values supplied independently.
function Get-CisRegistryValue {
    param($Spec)
    return @{ exists = $true; type = 'REG_DWORD'; value = $(if ($Spec.name -eq 'first') { 1 } else { 0 }) }
}
$script:exportMode = 'valid'
$DescriptorsJson = @'
[
    {
        "rule_id": "multi",
        "mechanism": "registry",
        "settings": [
            {
                "path": "HKLM:\\Test",
                "name": "first",
                "type": "REG_DWORD",
                "comparison": "equal",
                "value": 1
            },
            {
                "path": "HKLM:\\Test",
                "name": "second",
                "type": "REG_DWORD",
                "comparison": "equal",
                "value": 1
            }
        ]
    },
    {
        "rule_id": "rights",
        "mechanism": "user_right",
        "key": "SeNetworkLogonRight",
        "expected": [
            "S-1-5-32-544",
            "S-1-5-11"
        ],
        "comparison": "set"
    },
    {
        "rule_id": "security",
        "mechanism": "security_policy",
        "key": "EnableGuestAccount",
        "value": 0
    }
]
'@
$null = $DescriptorsJson | ConvertFrom-Json
$Ansible = @{ Changed = $false; Result = @{} }
$main = ($ast.EndBlock.Statements |
        Where-Object { $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] } |
        ForEach-Object { $_.Extent.Text }) -join "`n"
. ([scriptblock]::Create($main))
Assert-Case 'main retains every unique selected control' ($Ansible.Result.count -eq 3)
Assert-Case 'multi-value control requires every constituent value' (-not $Ansible.Result.findings.multi.compliant)
Assert-Case 'main assesses exact effective rights' $Ansible.Result.findings.rights.compliant
Assert-Case 'main assesses effective security policy' $Ansible.Result.findings.security.compliant
Assert-Case 'assessment never reports a policy mutation' (-not $Ansible.Changed -and -not $Ansible.Result.findings.multi.changed)
# Reproduce Windows PowerShell 5.1's non-enumerating JSON pipeline behavior.
$validDescriptorsJson = $DescriptorsJson
function ConvertFrom-Json {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
        Justification = 'Test-only JSON mock reproduces the Windows PowerShell 5.1 array pipeline contract.')]
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline = $true)][string]$InputObject)
    process {
        Microsoft.PowerShell.Utility\ConvertFrom-Json -InputObject $InputObject -NoEnumerate
    }
}
$DescriptorsJson = $validDescriptorsJson
. ([scriptblock]::Create($main))
Assert-Case 'legacy JSON arrays retain all individual identities' ($Ansible.Result.count -eq 3)
Assert-Case 'legacy JSON arrays preserve complete multi-value comparison' (-not $Ansible.Result.findings.multi.compliant)
Remove-Item -LiteralPath function:ConvertFrom-Json
$DescriptorsJson = @'
[
    {
        "rule_id": "duplicate",
        "mechanism": "registry",
        "settings": []
    },
    {
        "rule_id": "duplicate",
        "mechanism": "registry",
        "settings": []
    }
]
'@
$null = $DescriptorsJson | ConvertFrom-Json
$rejected = $false
try { . ([scriptblock]::Create($main)) } catch { $rejected = $true }
Assert-Case 'empty settings or repeated identity rejected' $rejected
@{ count = $cases.Count; cases = $cases } | ConvertTo-Json -Depth 5 -Compress
