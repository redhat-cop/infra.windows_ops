[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$tokens = $null
$errors = $null
$path = Join-Path -Path $RolePath -ChildPath 'files/2019/directory_audit_2019.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Production directory-audit PowerShell did not parse' }
$function = @($ast.FindAll({
            param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Test-StigAuditCoverage' },
        $false))
if ($function.Count -ne 1) { throw 'The production audit-coverage predicate was not found uniquely' }
. ([scriptblock]::Create($function[0].Extent.Text))
$empty = [guid]::Empty.ToString()
$property = 'f30e3bbe-9ff0-11d1-b603-0000f80367c1'
$ou = 'bf967aa5-0de6-11d0-a285-00aa003049e2'
$gpo = 'f30e3bc2-9ff0-11d1-b603-0000f80367c1'
$base = @{ sid = 'S-1-1-0'; rights = 7; flags = 2; scope = 'All'; object_type = $empty; inherited_object_type = $empty }
$cases = @(
    @{ name = 'full direct coverage'; actual = @($base); expected = $base; valid = $true }
    @{ name = 'success is not failure'; actual = @($base + @{ unused = $true }); expected = (@{} + $base); valid = $true }
    @{ name = 'wrong principal'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'wrong audit flag'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'missing rights'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'descendants do not audit self'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'restricted class does not cover all classes'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'specific property does not audit all properties'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'all properties cover a specific property'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $true }
    @{ name = 'fragmented compatible masks combine'; actual = @((@{} + $base), (@{} + $base)); expected = (@{} + $base); valid = $true }
    @{ name = 'unrelated classes never combine'; actual = @((@{} + $base), (@{} + $base)); expected = (@{} + $base); valid = $false }
    @{ name = 'source GPO descendant failure alternative'; actual = @((@{} + $base)); expected = (@{} + $base); valid = $true }
)
$cases[1].expected.flags = 1
$cases[1].valid = $false
$cases[2].actual[0].sid = 'S-1-5-11'
$cases[3].actual[0].flags = 1
$cases[4].actual[0].rights = 3
$cases[5].actual[0].scope = 'Descendents'
$cases[5].expected.scope = 'None'
$cases[6].actual[0].inherited_object_type = $ou
$cases[7].actual[0].object_type = $property
$cases[8].expected.object_type = $property
$cases[9].actual[0].rights = 3
$cases[9].actual[1].rights = 4
$cases[10].actual[0].rights = 3
$cases[10].actual[0].inherited_object_type = $ou
$cases[10].actual[1].rights = 4
$cases[10].actual[1].inherited_object_type = $gpo
$cases[11].actual[0].scope = 'Descendents'
$cases[11].actual[0].inherited_object_type = $gpo
$cases[11].expected.alternative_gpo_descendants = $gpo
foreach ($case in $cases) {
    $result = Test-StigAuditCoverage $case.actual $case.expected
    if ($result -ne $case.valid) { throw ('Audit coverage case failed: ' + $case.name) }
}
Write-Output "Validated $($cases.Count) production audit scope/rights/principal/flag predicates"
