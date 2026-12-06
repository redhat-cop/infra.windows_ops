[CmdletBinding()]
param([string]$ScriptText, [string]$MockCasesJson, [ValidateSet('device_guard', 'wifi')][string]$TestKind = 'device_guard')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$rows = @(& {
        # The mock exists only in this nested test scope. Execute the actual
        # production script unchanged, without querying or changing hardware.
        function Get-CimInstance {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
                'PSAvoidOverwritingBuiltInCmdlets', '',
                Justification = 'Nested test-only CIM mock executes the production script unchanged.'
            )]
            [CmdletBinding()]
            param([string]$ClassName, [string]$Namespace)
            if ($ClassName -ne 'Win32_DeviceGuard' -or $Namespace -ne 'root\Microsoft\Windows\DeviceGuard') {
                throw 'Unexpected CIM query in runtime evidence fixture'
            }
            return $stigRuntimeCimFixture
        }
        function Get-NetAdapter {
            [CmdletBinding()]
            param()
            if ($stigRuntimeQueryError) { throw 'Expected adapter query failure' }
            return $stigRuntimeCimFixture
        }
        foreach ($case in (ConvertFrom-Json $MockCasesJson)) {
            $stigRuntimeCimFixture = $case.data
            $stigRuntimeQueryError = $null -ne $case.PSObject.Properties['query_error'] -and [bool]$case.query_error
            $Ansible.Result = $null
            $probeError = $null
            try {
                if ($TestKind -eq 'wifi') { & ([scriptblock]::Create($ScriptText)) }
                else { & ([scriptblock]::Create($ScriptText)) -Check $case.check }
            }
            catch { $probeError = $_.Exception.Message }
            $expectsError = $null -ne $case.PSObject.Properties['error'] -and [bool]$case.error
            if ($expectsError) {
                if ($null -eq $probeError) { throw "Expected missing-evidence error: $($case.name)" }
            }
            else {
                if ($null -ne $probeError) { throw $probeError }
                if ($Ansible.Result.compliant -isnot [bool]) { throw 'Runtime compliance must be a native boolean' }
                if ($TestKind -eq 'wifi' -and @($Ansible.Result.value).Count -ne $case.count) {
                    throw "Incorrect adapter evidence: $($case.name)"
                }
                if ($Ansible.Result.compliant -ne $case.expected) { throw "Incorrect runtime result: $($case.name)" }
            }
            [ordered]@{ name = $case.name; passed = $true }
        }
    })
$Ansible.Result = @{ cases = $rows }
