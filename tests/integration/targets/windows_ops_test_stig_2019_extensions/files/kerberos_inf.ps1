[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$path = Join-Path -Path $RolePath -ChildPath 'files/2019/kerberos_gpo_2019.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Production Kerberos PowerShell did not parse' }
foreach ($name in @('Get-KerberosInfValue', 'Set-KerberosInfValue')) {
    $function = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false))
    if ($function.Count -ne 1) { throw 'The production INF transform function was not found uniquely' }
    . ([scriptblock]::Create($function[0].Extent.Text))
}
foreach ($newline in @("`n", "`r`n")) {
    $source = @('[Unicode]', 'Unicode=yes', '[Kerberos Policy]', 'MaxServiceAge = 0', 'MaxTicketAge = 8',
        '[System Access]', 'MinimumPasswordLength = 14', '[Registry Values]', 'MACHINE\Example=4,1') -join $newline
    $changed = Set-KerberosInfValue -Text $source -Key 'MaxServiceAge' -Value 600
    if ($changed -cne $source.Replace('MaxServiceAge = 0', 'MaxServiceAge = 600')) { throw 'Unselected INF content or line endings changed' }
    if ((Get-KerberosInfValue $changed 'MaxServiceAge') -ne 600) { throw 'Selected Kerberos value did not change' }
    if ((Get-KerberosInfValue $changed 'MaxTicketAge') -ne 8) { throw 'Unselected Kerberos value changed' }
    if ((Set-KerberosInfValue -Text $changed -Key 'MaxServiceAge' -Value 600) -cne $changed) { throw 'INF transform is not idempotent' }
    $inserted = Set-KerberosInfValue -Text $source -Key 'MaxRenewAge' -Value 7
    if ((Get-KerberosInfValue $inserted 'MaxRenewAge') -ne 7 -or -not $inserted.Contains('[System Access]' + $newline + 'MinimumPasswordLength = 14')) {
        throw 'Missing-key insertion changed an unrelated section'
    }
    $without = '[Unicode]' + $newline + 'Unicode=yes'
    $added = Set-KerberosInfValue -Text $without -Key 'MaxClockSkew' -Value 5
    if ((Get-KerberosInfValue $added 'MaxClockSkew') -ne 5 -or -not $added.StartsWith($without)) { throw 'Missing-section insertion failed' }
}
$failed = $false
try { $null = Get-KerberosInfValue "[Kerberos Policy]`nMaxTicketAge = 10`nMaxTicketAge = 99" 'MaxTicketAge' }
catch { if ($_.Exception.Message -ne 'Duplicate Kerberos policy value') { throw }; $failed = $true }
if (-not $failed) { throw 'Duplicate values were accepted' }
$failed = $false
try { $null = Get-KerberosInfValue "[Kerberos Policy]`nMaxTicketAge = never" 'MaxTicketAge' }
catch { if ($_.Exception.Message -ne 'Kerberos policy value is not a nonnegative integer') { throw }; $failed = $true }
if (-not $failed) { throw 'Nonnumeric values were accepted' }
Write-Output ('Production INF transforms preserve unrelated settings, exact line endings, numeric semantics and ' +
    'no-op behavior')
