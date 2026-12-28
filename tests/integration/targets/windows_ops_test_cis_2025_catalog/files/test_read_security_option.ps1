[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$SourceScript)
$ErrorActionPreference = 'Stop'
$cases = @(
    @{
        Name = 'standalone local policies'; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        Lines = @('[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 1')
        Expected = @{ EnableGuestAccount = '0'; LSAAnonymousNameLookup = '1' }
        ExpectedFallback = $false
        ExpectedCalls = @($false)
    },
    @{
        Name = 'standalone missing policy'; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        Lines = @('[System Access]', 'EnableGuestAccount = 0')
        Failure = 'Missing or malformed effective policy: LSAAnonymousNameLookup'
        ExpectedCalls = @($false)
    },
    @{
        Name = 'merged domain policies'; Domain = $true; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        MergedLines = @('[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 0')
        Lines = @('[System Access]', 'EnableGuestAccount = 1', 'LSAAnonymousNameLookup = 1')
        Expected = @{ EnableGuestAccount = '0'; LSAAnonymousNameLookup = '0' }
        ExpectedFallback = $false
        ExpectedCalls = @($true)
    },
    @{
        Name = 'merged missing falls back to local'; Domain = $true; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        MergedLines = @('[Unicode]', 'Unicode=yes')
        Lines = @('[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 1')
        Expected = @{ EnableGuestAccount = '0'; LSAAnonymousNameLookup = '1' }
        ExpectedFallback = $true
        ExpectedCalls = @($true, $false)
    },
    @{
        Name = 'merged partial missing fills from local'; Domain = $true; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        MergedLines = @('[System Access]', 'EnableGuestAccount = 0')
        Lines = @('[System Access]', 'EnableGuestAccount = 1', 'LSAAnonymousNameLookup = 1')
        Expected = @{ EnableGuestAccount = '0'; LSAAnonymousNameLookup = '1' }
        ExpectedFallback = $true
        ExpectedCalls = @($true, $false)
    },
    @{
        Name = 'merged malformed fails closed'; Domain = $true; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        MergedLines = @('[System Access]', 'EnableGuestAccount = invalid', 'LSAAnonymousNameLookup = 1')
        Lines = @('[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 1')
        Failure = 'Malformed effective policy: EnableGuestAccount'
        ExpectedCalls = @($true)
    },
    @{
        Name = 'merged and local missing policy'; Domain = $true; Exit = 0
        Keys = @('EnableGuestAccount', 'LSAAnonymousNameLookup')
        MergedLines = @('[Unicode]', 'Unicode=yes')
        Lines = @('[System Access]', 'EnableGuestAccount = 0')
        Failure = 'Missing or malformed effective policy: LSAAnonymousNameLookup'
        ExpectedCalls = @($true, $false)
    },
    @{
        Name = 'export failure'; Exit = 1
        Keys = @('EnableGuestAccount')
        Lines = @()
        Failure = 'secedit export failed with exit code 1'
        ExpectedCalls = @($false)
    },
    @{
        Name = 'single requested policy'; Domain = $true; Exit = 0
        Keys = @('LSAAnonymousNameLookup')
        MergedLines = @('[System Access]', 'EnableGuestAccount = 1', 'LSAAnonymousNameLookup = 0')
        Lines = @('[System Access]', 'EnableGuestAccount = 0', 'LSAAnonymousNameLookup = 1')
        Expected = @{ LSAAnonymousNameLookup = '0' }
        ExpectedFallback = $false
        ExpectedCalls = @($true)
    }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $capture = @{ Path = $null; Calls = @() }
        function Get-CimInstance {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Nested test-only CIM mock validates policy scope selection.')]
            [CmdletBinding()]
            param([string]$ClassName)
            if ($ClassName -ne 'Win32_ComputerSystem') { throw 'Unexpected CIM query' }
            [PSCustomObject]@{ PartOfDomain = [bool]$Fixture.Domain }
        }
        function secedit.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            $index = [Array]::IndexOf($Arguments, '/cfg')
            if ($index -lt 0) { throw 'Missing export path' }
            $capture.Path = [string]$Arguments[$index + 1]
            $merged = '/mergedpolicy' -in $Arguments
            $capture.Calls = @($capture.Calls + $merged)
            if ($merged -and $Fixture.ContainsKey('MergedLines')) {
                Set-Content -LiteralPath $capture.Path -Value $Fixture.MergedLines -Encoding Unicode
            }
            else {
                Set-Content -LiteralPath $capture.Path -Value $Fixture.Lines -Encoding Unicode
            }
            $global:LASTEXITCODE = $Fixture.Exit
        }
        $failure = $null
        try {
            & $ScriptPath -Keys @($Fixture.Keys)
        }
        catch { $failure = $_.Exception.Message }
        if ($Fixture.ContainsKey('Failure')) {
            if (-not $failure -or $failure -notlike ($Fixture.Failure + '*')) {
                throw "Expected precise failure for $($Fixture.Name); received: $failure"
            }
        }
        else {
            if ($failure) { throw "$($Fixture.Name): $failure" }
            foreach ($key in $Fixture.Keys) {
                if ($Ansible.Result.policies[$key] -cne $Fixture.Expected[$key]) { throw "Incorrect policy value for $key" }
            }
            if ($Ansible.Result.export_fallback -ne [bool]$Fixture.ExpectedFallback) { throw 'Incorrect export fallback marker' }
            $scope = if ($Fixture.Domain) { 'merged_domain_and_local' } else { 'standalone_local' }
            if ($Ansible.Result.policy_scope -ne $scope) { throw 'Incorrect policy evidence scope' }
        }
        $expectedCalls = @($Fixture.ExpectedCalls)
        if (($capture.Calls -join ',') -cne ($expectedCalls -join ',')) { throw 'Incorrect secedit export sequence' }
        if ($Ansible.Changed -ne $false) { throw 'Read-only policy query reported a change' }
        if (-not $capture.Path -or (Test-Path -LiteralPath $capture.Path)) { throw 'Export file was not removed' }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
