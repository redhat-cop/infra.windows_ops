[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', 'RuleId',
    Justification = 'The production ACL functions read RuleId from the calling scope.') ]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
foreach ($item in @(
        @{ file = 'filesystem_acl_2019.ps1'; functions = @('Expand-StigFileRight', 'Get-StigFileLimit') },
        @{ file = 'registry_acl_2019.ps1'; functions = @('Expand-StigRegistryRight', 'Get-StigRegistryLimit') }
    )) {
    $tokens = $null
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path -Path $RolePath -ChildPath ('files/2019/' +
                $item.file)),
        [ref]$tokens,
        [ref]$errors)
    if ($errors.Count) { throw 'Production ACL script did not parse' }
    foreach ($name in $item.functions) {
        $function = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $false))
        if ($function.Count -ne 1) { throw 'Production ACL bound function was not found uniquely' }
        . ([scriptblock]::Create($function[0].Extent.Text))
    }
}
$full = 0x1F01FF
$read = 0x1200A9
$modify = 0x1301BF
$trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$RuleId = 'V-205734'
if (((Get-StigFileLimit -Sid 'S-1-5-32-545' -Scope 'self' -IdentityType 4) -band 2) -ne 0) { throw 'Root Users may not create files in the root itself' }
if (((Get-StigFileLimit -Sid 'S-1-5-32-545' -Scope 'self' -IdentityType 4) -band 4) -ne 4) { throw 'Source default create-folders exception was lost' }
if (((Get-StigFileLimit -Sid 'S-1-5-32-545' -Scope 'directories' -IdentityType 4) -band
        2) -ne 2) {
    throw 'Source default write-data-on-subfolders exception was lost'
}
if (((Get-StigFileLimit -Sid 'S-1-5-32-545' -Scope 'files' -IdentityType 4) -band 2) -ne 0) { throw 'Subfolder write-data exception leaked to all files' }
if ((Get-StigFileLimit -Sid 'S-1-3-0' -Scope 'self' -IdentityType 5) -ne 0 -or
    (Get-StigFileLimit -Sid 'S-1-3-0' -Scope 'files' -IdentityType 5) -ne $full) {
    throw 'Creator Owner scope is wrong'
}
if ((Get-StigFileLimit -Sid 'S-1-5-21-1-2-3-1001' -Scope 'self' -IdentityType 1) -ne 0) { throw 'An individual account was allowed direct root permissions' }
if ((Get-StigFileLimit -Sid 'S-1-5-21-1-2-3-1002' -Scope 'self' -IdentityType 2) -ne $read) { throw 'A group cannot retain a source-permitted read grant' }
$RuleId = 'V-205736'
if ((Get-StigFileLimit -Sid 'S-1-5-18' -Scope 'self' -IdentityType 5) -ne $modify -or
    (Get-StigFileLimit -Sid 'S-1-5-18' -Scope 'files' -IdentityType 5) -ne $full) {
    throw 'Windows SYSTEM self/descendant permissions were conflated'
}
if ((Get-StigFileLimit -Sid $trustedInstaller -Scope 'self' -IdentityType 5) -ne $full -or
    (Get-StigFileLimit -Sid $trustedInstaller -Scope 'files' -IdentityType 5) -ne 0) {
    throw 'TrustedInstaller scope differs from the 2019 source'
}
$RuleId = 'V-205739'
if ((Get-StigFileLimit -Sid 'S-1-5-32-544' -Scope 'self' -IdentityType 4) -ne $full -or
    (Get-StigFileLimit -Sid 'S-1-5-11' -Scope 'self' -IdentityType 5) -ne 0) {
    throw 'NTDS permits a non-source principal'
}
if ((Expand-StigFileRight -2147483648) -ne 0x120089 -or
    (Expand-StigFileRight 0x20000000) -ne 0x1200A0) {
    throw 'Generic file read/execute masks were interpreted incorrectly'
}
$full = 0xF003F
$read = 0x20019
$target = @{ name = 'SECURITY'; baseline = $null }
if ((Get-StigRegistryLimit -Target $target -Sid 'S-1-5-32-544' -Scope 0) -ne 0x60000) {
    throw 'SECURITY special Admin access must be RCWD, not Full Control or ReadKey'
}
if ((Get-StigRegistryLimit -Target $target -Sid 'S-1-5-11' -Scope 0) -ne 0) { throw 'Nonprivileged SECURITY data access was introduced' }
$target.name = 'SYSTEM'
if ((Get-StigRegistryLimit -Target $target -Sid 'S-1-3-0' -Scope 0) -ne 0 -or
    (Get-StigRegistryLimit -Target $target -Sid 'S-1-3-0' -Scope 2) -ne $full) {
    throw 'Registry Creator Owner self/descendant permissions were conflated'
}
$capabilitySid = 'S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681'
if ((Get-StigRegistryLimit -Target $target -Sid $capabilitySid -Scope 0) -ne $read) {
    throw 'The source capability-SID read exception was lost'
}
if ((Expand-StigRegistryRight -268435456) -ne $full -or
    (Expand-StigRegistryRight -2147483648) -ne $read) {
    throw 'Generic registry masks differ from native rights'
}
Write-Output ('Source ACL scope boundaries, individual-account restrictions, special registry rights and ' +
    'generic masks validated')
