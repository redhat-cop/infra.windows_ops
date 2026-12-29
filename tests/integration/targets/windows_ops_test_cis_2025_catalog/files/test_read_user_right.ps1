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
        Name = 'generic service SID fallback'; Right = 'SeAuditPrivilege'; Exit = 0
        Expected = @('S-1-5-19')
        Principals = @('S-1-5-19', 'NT SERVICE\FakeDiagnosticService')
        ExpectedPrincipals = @('S-1-5-19', 'S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555')
        Lines = @('[Privilege Rights]', 'SeAuditPrivilege = *S-1-5-19')
    },
    @{
        Name = 'print spooler service SID fallback'; Right = 'SeAuditPrivilege'; Exit = 0
        Expected = @('S-1-5-19')
        Principals = @('S-1-5-19', 'RESTRICTED SERVICES\PrintSpoolerService')
        ExpectedPrincipals = @('S-1-5-19', 'S-1-5-80-3951239711-1671533544-1416304335-3763227691-3930497994')
        Lines = @('[Privilege Rights]', 'SeAuditPrivilege = *S-1-5-19')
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
    @{
        Name = 'merged domain scope'; Domain = $true; Expected = @(); Exit = 0
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = ')
    },
    @{
        Name = 'merged empty falls back to local'; Domain = $true; Expected = @('S-1-5-19'); Exit = 0
        MergedLines = @('[Unicode]', 'Unicode=yes', '[Version]')
        Lines = @('[Privilege Rights]', 'SeTrustedCredManAccessPrivilege = *S-1-5-19')
    },
    @{
        Name = 'IIS impersonation principal is required'; Right = 'SeImpersonatePrivilege'; Exit = 0; Expected = @()
        Principals = @('S-1-5-19', 'S-1-5-20', 'S-1-5-32-544'); ExpectedPrincipals = @('S-1-5-19', 'S-1-5-20', 'S-1-5-32-544', 'S-1-5-32-568')
        Features = @{ 'Web-WebServer' = $true }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'IIS absent needs no IIS group'; Right = 'SeImpersonatePrivilege'; Exit = 0; Expected = @()
        Principals = @('S-1-5-19'); ExpectedPrincipals = @('S-1-5-19'); Features = @{ 'Web-WebServer' = $false }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'Connection Broker permits Authenticated Users'; Right = 'SeRemoteInteractiveLogonRight'; Exit = 0; Expected = @()
        Principals = @('S-1-5-32-544', 'S-1-5-32-555'); ExpectedPrincipals = @('S-1-5-11', 'S-1-5-32-544', 'S-1-5-32-555')
        Features = @{ 'RDS-Connection-Broker' = $true }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'IIS service identity review required'; Exit = 0; Expected = @(); Review = @('iis'); ReviewRequired = $true
        Features = @{ 'Web-WebServer' = $true }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'Reviewed IIS identity retained'; Exit = 0; Expected = @(); Review = @('iis'); Reviewed = $true
        Features = @{ 'Web-WebServer' = $true }; Extras = @('S-1-5-21-100'); ExpectedPrincipals = @('S-1-5-21-100'); Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'Explicit empty workload review'; Exit = 0; Expected = @(); Review = @('iis'); Reviewed = $true
        Features = @{ 'Web-WebServer' = $true }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'SQL instance review required'; Exit = 0; Expected = @(); Review = @('sql'); ReviewRequired = $true
        Services = @('MSSQL$INSTANCE'); Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'Integration Services review required'; Exit = 0; Expected = @(); Review = @('sql_integration'); ReviewRequired = $true
        Services = @('MsDtsServer160'); Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'ADFS service review required'; Exit = 0; Expected = @(); Review = @('adfs'); ReviewRequired = $true
        Features = @{ 'ADFS-Federation' = $true }; Lines = @('[Privilege Rights]')
    },
    @{
        Name = 'Hyper-V absent excludes virtual-machine identity'; Right = 'SeCreateSymbolicLinkPrivilege'; Exit = 0; Expected = @()
        Features = @{ 'Hyper-V' = $false }; Principals = @('NT VIRTUAL MACHINE\Virtual Machines', 'S-1-5-32-544')
        ExpectedPrincipals = @('S-1-5-32-544'); Lines = @('[Privilege Rights]')
    },
    @{ Name = 'failed export'; Lines = @(); Failure = 'secedit export failed'; Exit = 1 }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $capture = @{ Path = $null; Calls = @() }
        function Get-CimInstance {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Nested test-only CIM mock validates production scope selection.')]
            [CmdletBinding()]
            param([string]$ClassName)
            if ($ClassName -ne 'Win32_ComputerSystem') { throw 'Unexpected CIM query' }
            [PSCustomObject]@{ PartOfDomain = [bool]$Fixture.Domain }
        }
        function Get-WindowsFeature {
            [CmdletBinding()]
            param([string[]]$Name)
            foreach ($feature in $Name) {
                if (-not $Fixture.Features.ContainsKey($feature)) { throw "Unexpected feature query: $feature" }
                [PSCustomObject]@{ Name = $feature; Installed = $Fixture.Features[$feature] }
            }
        }
        function Get-Service {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Scoped workload fixture supplies service discovery without Windows.')]
            [CmdletBinding()]
            param()
            foreach ($name in $Fixture.Services) { [PSCustomObject]@{ Name = $name } }
        }
        function sc.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            if ($Arguments.Count -ge 2 -and [string]$Arguments[0] -eq 'showsid' -and [string]$Arguments[1] -eq 'FakeDiagnosticService') {
                $global:LASTEXITCODE = 0
                @('NAME: FakeDiagnosticService', 'SERVICE SID: S-1-5-80-1111111111-2222222222-3333333333-4444444444-5555555555', 'STATUS: Active')
            }
            elseif ($Arguments.Count -ge 2 -and [string]$Arguments[0] -eq 'showsid' -and [string]$Arguments[1] -eq 'Spooler') {
                $global:LASTEXITCODE = 0
                @('NAME: Spooler', 'SERVICE SID: S-1-5-80-3951239711-1671533544-1416304335-3763227691-3930497994', 'STATUS: Active')
            }
            else {
                $global:LASTEXITCODE = 1
                @()
            }
        }
        function secedit.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            $index = [Array]::IndexOf($Arguments, '/cfg')
            if ($index -lt 0) { throw 'Missing export path' }
            $capture.Path = [string]$Arguments[$index + 1]
            $merged = '/mergedpolicy' -in $Arguments
            $capture.Calls = @($capture.Calls + $merged)
            if ($merged -and -not $Fixture.Domain) {
                # Match native standalone behavior: success with no privilege data.
                Set-Content -LiteralPath $capture.Path -Value @('[Unicode]', 'Unicode=yes', '[Version]') -Encoding Unicode
            }
            elseif ($merged -and $Fixture.ContainsKey('MergedLines')) {
                Set-Content -LiteralPath $capture.Path -Value $Fixture.MergedLines -Encoding Unicode
            }
            elseif ($Fixture.NoBom) {
                [System.IO.File]::WriteAllBytes($capture.Path, [System.Text.Encoding]::Unicode.GetBytes(($Fixture.Lines -join "`r`n")))
            }
            else { Set-Content -LiteralPath $capture.Path -Value $Fixture.Lines -Encoding Unicode }
            $global:LASTEXITCODE = $Fixture.Exit
        }
        $failure = $null
        foreach ($key in @('Principals', 'Review', 'Extras', 'ExpectedPrincipals')) {
            if (-not $Fixture.ContainsKey($key)) { $Fixture[$key] = @() }
        }
        $right = if ($Fixture.Right) { $Fixture.Right } else { 'SeTrustedCredManAccessPrivilege' }
        try {
            & $ScriptPath -Right $right -Principals @($Fixture.Principals) -ReviewWorkloads @($Fixture.Review) `
                -ExceptionPrincipals @($Fixture.Extras) -ExceptionsReviewed ([bool]$Fixture.Reviewed)
        }
        catch { $failure = $_.Exception.Message }
        if ($Fixture.ContainsKey('Failure')) {
            if (-not $failure -or $failure -notlike ($Fixture.Failure + '*')) {
                throw "Expected precise failure for $($Fixture.Name); received: $failure"
            }
        }
        else {
            if ($failure) { throw "$($Fixture.Name): $failure" }
            if (($Fixture.Expected -join ',') -cne ($Ansible.Result.actual -join ',')) { throw 'Incorrect actual SID set' }
            if (($Ansible.Result.expected -join ',') -cne (@($Fixture.ExpectedPrincipals) -join ',')) { throw 'Incorrect expected SID set' }
            if ($Ansible.Result.review_required -ne [bool]$Fixture.ReviewRequired) { throw 'Incorrect workload review gate' }
            $scope = if ($Fixture.Domain) { 'merged_domain_and_local' } else { 'standalone_local' }
            if ($Ansible.Result.policy_scope -ne $scope) { throw 'Incorrect policy evidence scope' }
        }
        $expectedCalls = if ($Fixture.Domain) {
            if ($Fixture.ContainsKey('MergedLines') -and (($Fixture.MergedLines -join "`r`n") -notmatch '(?m)^\[Privilege Rights\]\s*$')) { @($true, $false) }
            else { @($true) }
        }
        else { @($false) }
        if (($capture.Calls -join ',') -cne ($expectedCalls -join ',')) { throw 'Incorrect secedit export sequence' }
        if (-not $Fixture.ContainsKey('Failure')) {
            $expectedFallback = $expectedCalls.Count -eq 2
            if ($Ansible.Result.export_fallback -ne $expectedFallback) { throw 'Incorrect export fallback marker' }
        }
        if ($Ansible.Changed -ne $false) { throw 'Read-only policy query reported a change' }
        if (-not $capture.Path -or (Test-Path -LiteralPath $capture.Path)) { throw 'Export file was not removed' }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
