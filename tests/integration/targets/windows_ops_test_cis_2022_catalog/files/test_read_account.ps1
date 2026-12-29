[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceScript
)
$ErrorActionPreference = 'Stop'
$cases = @(
    @{
        Name = 'standalone scope'; Domain = $false; Exit = 0
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24')
    },
    @{
        Name = 'merged domain scope'; Domain = $true; Exit = 0
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24')
        LocalLines = @('[System Access]', 'PasswordHistorySize = 99')
    },
    @{
        Name = 'merged domain fallback to local'; Domain = $true; Exit = 0
        Key = 'PasswordHistorySize'; Expected = '24'
        MergedLines = @('[System Access]', 'MinimumPasswordLength = 14')
        LocalLines = @('[System Access]', 'PasswordHistorySize = 24')
    },
    @{
        Name = 'ignore other sections'; Domain = $false; Exit = 0
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24', '[Other]', 'PasswordHistorySize = 0')
    },
    @{
        Name = 'missing selected key'; Domain = $false; Exit = 0
        MergedLines = @('[System Access]', 'MinimumPasswordLength = 14')
        Failure = 'Missing or malformed effective policy'
    },
    @{
        Name = 'malformed selected value'; Domain = $false; Exit = 0
        MergedLines = @('[System Access]', 'PasswordHistorySize = invalid')
        Failure = 'Missing or malformed effective policy'
    },
    @{
        Name = 'guest account policy'; Domain = $false; Exit = 0
        Key = 'EnableGuestAccount'; Expected = '0'
        MergedLines = @('[System Access]', 'EnableGuestAccount = 0')
    },
    @{
        Name = 'anonymous lookup policy'; Domain = $true; Exit = 0
        Key = 'LSAAnonymousNameLookup'; Expected = '0'
        MergedLines = @('[System Access]', 'LSAAnonymousNameLookup = 0')
        LocalLines = @('[System Access]', 'LSAAnonymousNameLookup = 1')
    },
    @{
        Name = 'duplicate selected policy'; Domain = $false; Exit = 0
        Failure = 'Duplicate effective policy'
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24', 'PasswordHistorySize = 0')
    },
    @{
        Name = 'missing selected security option'; Domain = $false; Exit = 0
        Key = 'EnableGuestAccount'
        Failure = 'Missing or malformed effective policy'
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24')
    },
    @{
        Name = 'malformed selected security option'; Domain = $false; Exit = 0
        Key = 'LSAAnonymousNameLookup'
        Failure = 'Missing or malformed effective policy'
        MergedLines = @('[System Access]', 'LSAAnonymousNameLookup = invalid')
    },
    @{
        Name = 'failed standalone export'; Domain = $false; Exit = 1
        MergedLines = @(); Failure = 'secedit export failed'
    },
    @{
        Name = 'failed merged export'; Domain = $true; Exit = 1
        MergedLines = @(); LocalLines = @(); Failure = 'merged secedit export failed'
    },
    @{
        Name = 'failed local export'; Domain = $true; Exit = 0; LocalExit = 1
        MergedLines = @('[System Access]', 'PasswordHistorySize = 24')
        LocalLines = @(); Failure = 'local secedit export failed'
    }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $fixtureCapture = @{ Paths = @(); UsedMerged = @(); Calls = 0 }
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
            $exportPath = [string]$Arguments[$index + 1]
            $usedMerged = '/mergedpolicy' -in $Arguments
            $fixtureCapture.Paths = @($fixtureCapture.Paths + $exportPath)
            $fixtureCapture.UsedMerged = @($fixtureCapture.UsedMerged + $usedMerged)
            $fixtureCapture.Calls += 1
            $lines = if (-not $Fixture.Domain) { $Fixture.MergedLines } elseif ($usedMerged) { $Fixture.MergedLines } else { $Fixture.LocalLines }
            Set-Content -LiteralPath $exportPath -Value $lines -Encoding Unicode
            $exitCode = if ($usedMerged) { $Fixture.Exit } else { if ($Fixture.ContainsKey('LocalExit')) { $Fixture.LocalExit } else { $Fixture.Exit } }
            $global:LASTEXITCODE = $exitCode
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
        $expectedCalls = if ($Fixture.Domain) {
            if ($Fixture.ContainsKey('Failure') -and $Fixture.Failure -like 'merged secedit export failed*') { 1 } else { 2 }
        }
        else { 1 }
        if ($fixtureCapture.Calls -ne $expectedCalls) { throw "Expected $expectedCalls secedit exports; received $($fixtureCapture.Calls)" }
        if ($Fixture.Domain) {
            if (-not $fixtureCapture.UsedMerged[0]) { throw 'Merged export was not requested first' }
            if ($fixtureCapture.UsedMerged[1]) { throw 'Local export incorrectly requested merged policy' }
        }
        elseif ($fixtureCapture.UsedMerged[0]) {
            throw 'Standalone export incorrectly requested merged policy'
        }
        foreach ($path in $fixtureCapture.Paths) {
            if (-not $path -or (Test-Path -LiteralPath $path)) {
                throw 'Production reader did not clean up its export file'
            }
        }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
