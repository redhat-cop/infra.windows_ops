[CmdletBinding()]
param([Parameter(Mandatory)][string]$SourceScript)
$ErrorActionPreference = 'Stop'
$results = foreach ($case in @(
        @{ Name = 'standalone policy snapshot'; Mode = 'Auto'; ExpectedMode = 'auto'; Option = 0 },
        @{ Name = 'domain policy snapshot'; Mode = 'Manual'; ExpectedMode = 'manual'; Domain = $true; Option = 1 },
        @{ Name = 'disabled service snapshot'; Mode = 'Disabled'; ExpectedMode = 'disabled'; Option = 0 },
        @{ Name = 'delayed automatic snapshot'; Mode = 'Auto'; Delayed = 1; ExpectedMode = 'delayed'; Option = 0 }
    )) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{}
        $capture = @{ Areas = @(); Path = $null }
        function Get-CimInstance {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Scoped independent native snapshot fixture supplies Windows CIM data.')]
            [CmdletBinding()]
            param([string]$ClassName, [string]$Filter)
            if ($ClassName -eq 'Win32_ComputerSystem') { [PSCustomObject]@{ PartOfDomain = [bool]$Fixture.Domain } }
            elseif ($ClassName -eq 'Win32_Service' -and $Filter -eq "Name='Spooler'") {
                [PSCustomObject]@{ StartMode = $Fixture.Mode; State = 'Running' }
            }
            else { throw 'Unexpected independent CIM query' }
        }
        function Get-ItemProperty {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Scoped service startup fixture supplies delayed-start metadata.')]
            [CmdletBinding()]
            param([string]$LiteralPath)
            if ($LiteralPath -ne ('HKLM:{0}SYSTEM{0}CurrentControlSet{0}Services{0}Spooler' -f [char]92)) { throw 'Unexpected registry query' }
            [PSCustomObject]@{ DelayedAutoStart = [int]$Fixture.Delayed }
        }
        function secedit.exe {
            param([Parameter(ValueFromRemainingArguments)][object[]]$Arguments)
            $areaIndex = [Array]::IndexOf($Arguments, '/areas')
            $end = [Array]::IndexOf($Arguments, '/quiet')
            $areas = @($Arguments[($areaIndex + 1)..($end - 1)])
            # Reproduce the observed native combined-export omission: only the
            # last requested policy area appears in the exported template.
            $effectiveArea = $areas[-1]
            $capture.Areas += $effectiveArea
            $capture.Path = [string]$Arguments[[Array]::IndexOf($Arguments, '/cfg') + 1]
            if (('/mergedpolicy' -in $Arguments) -ne [bool]$Fixture.Domain) { throw 'Wrong native policy scope' }
            $lines = if ($effectiveArea -eq 'USER_RIGHTS') {
                @('[Privilege Rights]', 'SeRemoteInteractiveLogonRight = *S-1-5-32-544',
                    'SeNetworkLogonRight = *S-1-5-32-545,*S-1-5-32-544')
            }
            elseif ($effectiveArea -eq 'SECURITYPOLICY') { @('[System Access]', "LSAAnonymousNameLookup = $($Fixture.Option)") }
            else { throw 'Unexpected native policy area' }
            Set-Content -LiteralPath $capture.Path -Encoding Unicode -Value $lines
            $global:LASTEXITCODE = 0
        }
        & $ScriptPath
        if ((($capture.Areas | Sort-Object) -join ',') -ne 'SECURITYPOLICY,USER_RIGHTS') { throw 'Incomplete independent export evidence' }
        if ($Ansible.Result.option -ne $Fixture.Option) { throw 'Wrong anonymous lookup snapshot' }
        if (($Ansible.Result.right -join ',') -ne 'S-1-5-32-544') { throw 'Wrong RDP snapshot' }
        if (($Ansible.Result.network -join ',') -ne 'S-1-5-32-544,S-1-5-32-545') { throw 'Wrong unrelated privilege snapshot' }
        if ($Ansible.Result.start_mode -ne $Fixture.ExpectedMode -or $Ansible.Result.state -ne 'Running') { throw 'Wrong service snapshot' }
        if ($Ansible.Changed -ne $false -or (Test-Path -LiteralPath $capture.Path)) { throw 'Snapshot must be read-only and remove its export file' }
        @{ name = $Fixture.Name; passed = $true }
    } $case $SourceScript
}
@{ count = @($results).Count; cases = @($results) } | ConvertTo-Json -Depth 4 -Compress
