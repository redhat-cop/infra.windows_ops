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
function Check-Registry {
    param([string]$Name, [hashtable]$Spec, [hashtable]$Observed, [bool]$Expected)
    $s = $Spec | ConvertTo-Json -Depth 10 | ConvertFrom-Json
    Assert-Case $Name ((Test-CisRegistryValue $s $Observed) -eq $Expected)
}
$equal = @{ type = 'REG_DWORD'; comparison = 'equal'; value = 1 }
Check-Registry 'absent is not a numeric zero/default' $equal @{ exists = $false } $false
Check-Registry 'matching typed DWORD' $equal @{ exists = $true; type = 'REG_DWORD'; value = 1 } $true
Check-Registry 'wrong DWORD value' $equal @{ exists = $true; type = 'REG_DWORD'; value = 0 } $false
Check-Registry 'string cannot substitute for DWORD' $equal @{ exists = $true; type = 'REG_SZ'; value = '1' } $false
Check-Registry 'correct absent-value policy' @{ comparison = 'absent' } @{ exists = $false } $true
Check-Registry 'present value is not absence' @{ comparison = 'absent' } @{ exists = $true; type = 'REG_DWORD'; value = 0 } $false
foreach ($number in @(0, 1, 899, 900, 901, 4294967295L)) {
    Check-Registry "positive timeout boundary $number" @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 1; maximum = 900 } @{ exists = $true; type = 'REG_DWORD'; value = $number } ($number -ge 1 -and $number -le 900)
}
Check-Registry 'minimum log size preserves larger values' @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 32768; maximum = 4294967295L } @{ exists = $true; type = 'REG_DWORD'; value = 65536 } $true
Check-Registry 'minimum log size rejects smaller values' @{ type = 'REG_DWORD'; comparison = 'range'; minimum = 32768; maximum = 4294967295L } @{ exists = $true; type = 'REG_DWORD'; value = 32767 } $false
foreach ($value in @('0', '4', '5', 'invalid')) {
    Check-Registry "numeric string bound $value" @{ type = 'REG_SZ'; comparison = 'range'; minimum = 0; maximum = 4 } @{ exists = $true; type = 'REG_SZ'; value = $value } ($value -in @('0', '4'))
}
Check-Registry 'source alternative accepted' @{ type = 'REG_DWORD'; comparison = 'one_of'; options = @(3, 5, 11) } @{ exists = $true; type = 'REG_DWORD'; value = 11 } $true
Check-Registry 'unlisted alternative rejected' @{ type = 'REG_DWORD'; comparison = 'one_of'; options = @(3, 5, 11) } @{ exists = $true; type = 'REG_DWORD'; value = 7 } $false
Check-Registry 'string alternative preserves type' @{ type = 'REG_SZ'; comparison = 'one_of'; options = @('1', '2', '3') } @{ exists = $true; type = 'REG_SZ'; value = '2' } $true
Check-Registry 'empty multi-string' @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @() } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @() } $true
Check-Registry 'set comparison ignores order and case' @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A', 'B') } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('b', 'a') } $true
Check-Registry 'set comparison rejects extra access' @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A') } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A', 'B') } $false
Check-Registry 'UNC order does not alter semantics' @{ type = 'REG_SZ'; comparison = 'hardened_unc' } @{ exists = $true; type = 'REG_SZ'; value = 'RequirePrivacy=1, RequireIntegrity=1, RequireMutualAuthentication=1' } $true
Check-Registry 'UNC missing privacy is rejected' @{ type = 'REG_SZ'; comparison = 'hardened_unc' } @{ exists = $true; type = 'REG_SZ'; value = 'RequireIntegrity=1,RequireMutualAuthentication=1' } $false
Check-Registry 'UNC duplicate key is rejected' @{ type = 'REG_SZ'; comparison = 'hardened_unc' } @{ exists = $true; type = 'REG_SZ'; value = 'RequirePrivacy=1,RequirePrivacy=0,RequireIntegrity=1,RequireMutualAuthentication=1' } $false
Check-Registry 'padding check DWORD permitted' @{ comparison = 'dword_or_string' } @{ exists = $true; type = 'REG_DWORD'; value = 1 } $true
Check-Registry 'padding check string permitted' @{ comparison = 'dword_or_string' } @{ exists = $true; type = 'REG_SZ'; value = '1' } $true
Check-Registry 'padding check wrong type rejected' @{ comparison = 'dword_or_string' } @{ exists = $true; type = 'REG_QWORD'; value = 1 } $false
foreach ($bad in @(@{}, @{ exists = 'true' }, @{ exists = $true; type = 'REG_DWORD'; value = $true }, @{ exists = $true; type = 'REG_DWORD'; value = '1' }, @{ exists = $true; type = 'REG_DWORD'; value = 1.5 })) {
    $rejected = $false
    try { $null = Test-CisRegistryValue ([pscustomobject]$equal) $bad } catch { $rejected = $true }
    Assert-Case 'malformed native numeric evidence rejected' $rejected
}
Assert-Case 'rights inclusion preserves other denials' (Test-CisSet @('S-1-5-32-546', 'S-1-5-113') @('S-1-5-32-546') $true)
Assert-Case 'exact rights reject surplus grants' (-not (Test-CisSet @('S-1-5-32-544', 'S-1-5-11') @('S-1-5-32-544')))
Assert-Case 'no-one rights support empty assignment' (Test-CisSet @() @())
Assert-Case 'star-prefixed exported SID canonicalized' ((ConvertTo-CisSid '*S-1-5-32-544') -eq 'S-1-5-32-544')
$script:browserEnabled = $false
function Get-Service {
    param($Name, $ErrorAction)
    if ($Name -eq 'Browser' -and $script:browserEnabled) { return [pscustomobject]@{ StartType = 'Automatic' } }
    return $null
}
Check-Registry 'empty anonymous pipe list permitted' @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @() } $true
Check-Registry 'browser pipe requires installed enabled service' @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } $false
$script:browserEnabled = $true
Check-Registry 'browser pipe allowed with enabled service' @{ type = 'REG_MULTI_SZ'; comparison = 'anonymous_pipes' } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('BROWSER') } $true
Check-Registry 'conditional service path omitted when service absent' @{ type = 'REG_MULTI_SZ'; comparison = 'set'; value = @('A', 'CertPath'); conditional_services = @{ CertSvc = 'CertPath' } } @{ exists = $true; type = 'REG_MULTI_SZ'; value = @('A') } $true
# Exercise the actual export function and cleanup using controlled native-command fixtures.
$script:exportMode = 'valid'
$script:exportPath = ''
function Get-CimInstance { param($ClassName, $ErrorAction) return @{ PartOfDomain = $true } }
function secedit.exe {
    $script:exportPath = $args[[array]::IndexOf($args, '/cfg') + 1]
    if ('/mergedpolicy' -notin $args -or 'USER_RIGHTS' -notin $args) { throw 'Incomplete native export scope.' }
    $global:LASTEXITCODE = 0
    switch ($script:exportMode) {
        'valid' { Set-Content -LiteralPath $script:exportPath -Value "[System Access]`nEnableGuestAccount = 0`nLSAAnonymousNameLookup = 0`n[Privilege Rights]`nSeNetworkLogonRight = *S-1-5-32-544,*S-1-5-11" }
        'missing' { Set-Content -LiteralPath $script:exportPath -Value '[System Access]' }
        'duplicate' { Set-Content -LiteralPath $script:exportPath -Value "[System Access]`nEnableGuestAccount=0`nEnableGuestAccount=1`n[Privilege Rights]" }
        'failed' { $global:LASTEXITCODE = 5 }
    }
}
$security = Get-CisSecurityExport
Assert-Case 'complete effective export parsed' ($security['System Access']['EnableGuestAccount'] -eq '0')
Assert-Case 'native export temp file removed after success' (-not (Test-Path -LiteralPath $script:exportPath))
foreach ($mode in @('missing', 'duplicate', 'failed')) {
    $script:exportMode = $mode
    $rejected = $false
    try { $null = Get-CisSecurityExport } catch { $rejected = $true }
    Assert-Case "bad export rejected: $mode" $rejected
    Assert-Case "native export temp file removed after $mode" (-not (Test-Path -LiteralPath $script:exportPath))
}
# Invoke the source's real main statements with observed values supplied independently.
function Get-CisRegistryValue {
    param($Spec)
    return @{ exists = $true; type = 'REG_DWORD'; value = $(if ($Spec.name -eq 'first') { 1 } else { 0 }) }
}
$script:exportMode = 'valid'
$DescriptorsJson = '[{"rule_id":"multi","mechanism":"registry","settings":[{"path":"HKLM:\\Test","name":"first","type":"REG_DWORD","comparison":"equal","value":1},{"path":"HKLM:\\Test","name":"second","type":"REG_DWORD","comparison":"equal","value":1}]},{"rule_id":"rights","mechanism":"user_right","key":"SeNetworkLogonRight","expected":["S-1-5-32-544","S-1-5-11"],"comparison":"set"},{"rule_id":"security","mechanism":"security_policy","key":"EnableGuestAccount","value":0}]'
$Ansible = @{ Changed = $false; Result = @{} }
$main = ($ast.EndBlock.Statements | Where-Object { $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text }) -join "`n"
. ([scriptblock]::Create($main))
Assert-Case 'main retains every unique selected control' ($Ansible.Result.count -eq 3)
Assert-Case 'multi-value control requires every constituent value' (-not $Ansible.Result.findings.multi.compliant)
Assert-Case 'main assesses exact effective rights' $Ansible.Result.findings.rights.compliant
Assert-Case 'main assesses effective security policy' $Ansible.Result.findings.security.compliant
Assert-Case 'assessment never reports a policy mutation' (-not $Ansible.Changed -and -not $Ansible.Result.findings.multi.changed)
$DescriptorsJson = '[{"rule_id":"duplicate","mechanism":"registry","settings":[]},{"rule_id":"duplicate","mechanism":"registry","settings":[]}]'
$rejected = $false
try { . ([scriptblock]::Create($main)) } catch { $rejected = $true }
Assert-Case 'empty settings or repeated identity rejected' $rejected
@{ count = $cases.Count; cases = $cases } | ConvertTo-Json -Depth 5 -Compress
