[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$SourceScript)
$ErrorActionPreference = 'Stop'
$cases = @(
    @{
        Name = 'explicit empty right before another entry'; Exit = 0; Expected = @()
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = ', 'SeAuditPrivilege = *S-1-5-19')
    },
    @{
        Name = 'unassigned right'; Exit = 0; Expected = @()
        Lines = @('[Privilege Rights]', 'SeAuditPrivilege = *S-1-5-19')
    },
    @{
        Name = 'literal SID set'; Exit = 0; Expected = @('S-1-5-19', 'S-1-5-20')
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = *S-1-5-20,*S-1-5-19')
    },
    @{
        Name = 'missing section'; Exit = 0; Failure = 'Missing Privilege Rights section'
        Lines = @('[Other]', 'SeTrustedCredManAccessPrivilege = ')
    },
    @{
        Name = 'duplicate entry'; Exit = 0; Failure = 'Ambiguous privilege export'
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = *S-1-5-19', 'SeTrustedCredManAccessPrivilege = *S-1-5-20')
    },
    @{
        Name = 'UTF16 export without BOM'; Expected = @(); Exit = 0; NoBom = $true
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = ')
    },
    @{ Name = 'failed export'; Lines = @(); Failure = 'secedit export failed'; Exit = 1 }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $capture = @{ Path = $null; Merged = $false }
        function secedit.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            $index = [Array]::IndexOf($Arguments, '/cfg')
            if ($index -lt 0) { throw 'Missing export path' }
            $capture.Path = [string]$Arguments[$index + 1]
            $capture.Merged = '/mergedpolicy' -in $Arguments
            if ($Fixture.NoBom) {
                [System.IO.File]::WriteAllBytes($capture.Path, [System.Text.Encoding]::Unicode.GetBytes(($Fixture.Lines -join "`r`n")))
            }
            else { Set-Content -LiteralPath $capture.Path -Value $Fixture.Lines -Encoding Unicode }
            $global:LASTEXITCODE = $Fixture.Exit
        }
        $failure = $null
        try { & $ScriptPath -Right SeTrustedCredManAccessPrivilege -Principals @() }
        catch { $failure = $_.Exception.Message }
        if ($Fixture.ContainsKey('Failure')) {
            if (-not $failure -or $failure -notlike ($Fixture.Failure + '*')) {
                throw "Expected precise failure for $($Fixture.Name); received: $failure"
            }
        }
        else {
            if ($failure) { throw "$($Fixture.Name): $failure" }
            if (($Fixture.Expected -join ',') -cne ($Ansible.Result.actual -join ',')) { throw 'Incorrect actual SID set' }
            if ($Ansible.Result.expected.Count -ne 0) { throw 'Incorrect expected SID set' }
        }
        if ($Ansible.Changed -ne $false -or -not $capture.Merged) { throw 'Incorrect read-only export contract' }
        if (-not $capture.Path -or (Test-Path -LiteralPath $capture.Path)) { throw 'Export file was not removed' }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
