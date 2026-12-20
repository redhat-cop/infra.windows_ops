[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceScript
)
$ErrorActionPreference = 'Stop'
$cases = @(
    @{ Name = 'standalone scope'; Domain = $false; Lines = @('[System Access]', 'PasswordHistorySize = 24'); Exit = 0 },
    @{ Name = 'merged domain scope'; Domain = $true; Lines = @('[System Access]', 'PasswordHistorySize = 24'); Exit = 0 },
    @{
        Name = 'ignore other sections'; Domain = $false; Exit = 0
        Lines = @('[System Access]', 'PasswordHistorySize = 24', '[Other]', 'PasswordHistorySize = 0')
    },
    @{
        Name = 'missing selected key'; Domain = $false; Exit = 0
        Lines = @('[System Access]', 'MinimumPasswordLength = 14')
        Failure = 'Missing or malformed effective policy'
    },
    @{
        Name = 'malformed selected value'; Domain = $false; Exit = 0
        Lines = @('[System Access]', 'PasswordHistorySize = invalid')
        Failure = 'Missing or malformed effective policy'
    },
    @{
        Name = 'guest account policy'; Domain = $false; Exit = 0; Key = 'EnableGuestAccount'; Expected = '0'
        Lines = @('[System Access]', 'EnableGuestAccount = 0')
    },
    @{
        Name = 'anonymous lookup policy'; Domain = $true; Exit = 0; Key = 'LSAAnonymousNameLookup'; Expected = '0'
        Lines = @('[System Access]', 'LSAAnonymousNameLookup = 0')
    },
    @{
        Name = 'duplicate selected policy'; Domain = $false; Exit = 0; Failure = 'Duplicate effective policy'
        Lines = @('[System Access]', 'PasswordHistorySize = 24', 'PasswordHistorySize = 0')
    },
    @{
        Name = 'missing selected security option'; Domain = $false; Exit = 0; Key = 'EnableGuestAccount'
        Failure = 'Missing or malformed effective policy'; Lines = @('[System Access]', 'PasswordHistorySize = 24')
    },
    @{
        Name = 'malformed selected security option'; Domain = $false; Exit = 0; Key = 'LSAAnonymousNameLookup'
        Failure = 'Missing or malformed effective policy'; Lines = @('[System Access]', 'LSAAnonymousNameLookup = invalid')
    },
    @{ Name = 'failed export' ; Domain = $false; Lines = @(); Exit = 1; Failure = 'secedit export failed' }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $fixtureCapture = @{ ExportPath = $null; UsedMergedPolicy = $false }
        function Get-CimInstance {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Nested test-only CIM mock exercises the production reader unchanged.')]
            [CmdletBinding()]
            param([string]$ClassName)
            if ($ClassName -ne 'Win32_ComputerSystem') { throw 'Unexpected CIM query' }
            [PSCustomObject]@{ PartOfDomain = $Fixture.Domain }
        }
        function secedit.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            $index = [Array]::IndexOf($Arguments, '/cfg')
            if ($index -lt 0) { throw 'Export command did not supply a cfg path' }
            $fixtureCapture.ExportPath = [string]$Arguments[$index + 1]
            $fixtureCapture.UsedMergedPolicy = '/mergedpolicy' -in $Arguments
            Set-Content -LiteralPath $fixtureCapture.ExportPath -Value $Fixture.Lines -Encoding Unicode
            $global:LASTEXITCODE = $Fixture.Exit
        }
        $failure = $null
        $selectedKey = if ($Fixture.ContainsKey('Key')) { $Fixture.Key } else { 'PasswordHistorySize' }
        try { & $ScriptPath -Keys @($selectedKey) }
        catch { $failure = $_.Exception.Message }
        if ($Fixture.ContainsKey('Failure')) {
            if (-not $failure -or $failure -notlike ($Fixture.Failure + '*')) {
                throw "Expected precise failure for $($Fixture.Name); received: $failure"
            }
        }
        else {
            if ($failure) { throw $failure }
            $expectedValue = if ($Fixture.ContainsKey('Expected')) { $Fixture.Expected } else { '24' }
            if ($Ansible.Result.policies[$selectedKey] -ne $expectedValue) { throw 'Incorrect parsed value' }
            $expectedScope = if ($Fixture.Domain) { 'merged_domain_and_local' } else { 'standalone_local' }
            if ($Ansible.Result.policy_scope -ne $expectedScope) { throw 'Incorrect effective policy scope' }
        }
        if ($Ansible.Changed -ne $false) { throw 'Read-only policy query reported a change' }
        if ($fixtureCapture.UsedMergedPolicy -ne $Fixture.Domain) { throw 'Incorrect merged-policy export arguments' }
        if (-not $fixtureCapture.ExportPath -or (Test-Path -LiteralPath $fixtureCapture.ExportPath)) {
            throw 'Production reader did not clean up its export file'
        }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
