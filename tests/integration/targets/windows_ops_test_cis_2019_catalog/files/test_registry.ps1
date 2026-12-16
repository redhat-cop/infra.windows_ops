param([Parameter(Mandatory)][string]$SourceScript)
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath $SourceScript -Raw
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$compare = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-CisRegistrySetting'
    }, $true)
. ([scriptblock]::Create($compare.Extent.Text))
$uncValid = 'requireprivacy = 1, RequireIntegrity=1, RequireMutualAuthentication=1'
$uncDuplicate = 'RequirePrivacy=1, RequirePrivacy=1, RequireIntegrity=1, RequireMutualAuthentication=1'
$uncDisabled = 'RequirePrivacy=0, RequireIntegrity=1, RequireMutualAuthentication=1'
$cases = @(
    @{
        s = @{ registry_type = 'dword'; comparator = 'equal'; value = 1 }
        o = @{ exists = $false }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'equal'; value = 1 }
        o = @{ exists = $true; type = 'String'; value = '1' }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'equal'; value = 1 }
        o = @{ exists = $true; type = 'DWord'; value = 1 }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'equal'; value = 1 }
        o = @{ exists = $true; type = 'DWord'; value = 0 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'minimum'; value = 32768 }
        o = @{ exists = $true; type = 'DWord'; value = 32767 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'minimum'; value = 32768 }
        o = @{ exists = $true; type = 'DWord'; value = 65536 }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'maximum'; value = 900; minimum = 1 }
        o = @{ exists = $true; type = 'DWord'; value = 0 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'maximum'; value = 900; minimum = 1 }
        o = @{ exists = $true; type = 'DWord'; value = 900 }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'maximum'; value = 900; minimum = 1 }
        o = @{ exists = $true; type = 'DWord'; value = 901 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'allowed'; value = 2; allowed = @(1, 2) }
        o = @{ exists = $true; type = 'DWord'; value = 3 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'allowed'; value = 2; allowed = @(1, 2) }
        o = @{ exists = $true; type = 'DWord'; value = 1 }
        expected = $true
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'maximum'; value = '4'; minimum = 0 }
        o = @{ exists = $true; type = 'String'; value = 'invalid' }
        expected = $false
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'maximum'; value = '4'; minimum = 0 }
        o = @{ exists = $true; type = 'String'; value = '-1' }
        expected = $false
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'maximum'; value = '4'; minimum = 0 }
        o = @{ exists = $true; type = 'String'; value = '3' }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'range'; value = 14; minimum = 5 }
        o = @{ exists = $true; type = 'DWord'; value = 4 }
        expected = $false
    }
)
$cases += @(
    @{
        s = @{ registry_type = 'dword'; accepted_registry_types = @('dword', 'string'); comparator = 'equal'; value = 1 }
        o = @{ exists = $true; type = 'String'; value = '1' }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; accepted_registry_types = @('dword', 'string'); comparator = 'equal'; value = 1 }
        o = @{ exists = $true; type = 'String'; value = '0' }
        expected = $false
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'hardened_unc' }
        o = @{ exists = $true; type = 'String'; value = $uncValid }
        expected = $true
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'hardened_unc' }
        o = @{ exists = $true; type = 'String'; value = 'RequireIntegrity=1, RequireMutualAuthentication=1' }
        expected = $false
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'hardened_unc' }
        o = @{ exists = $true; type = 'String'; value = $uncDuplicate }
        expected = $false
    },
    @{
        s = @{ registry_type = 'string'; comparator = 'hardened_unc' }
        o = @{ exists = $true; type = 'String'; value = $uncDisabled }
        expected = $false
    }
)
# A stronger caller target must govern the read and remediation decision.
$cases += @(
    @{
        s = @{ registry_type = 'dword'; comparator = 'minimum'; value = 65536; source_value = 32768 }
        o = @{ exists = $true; type = 'DWord'; value = 32768 }
        expected = $false
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'minimum'; value = 65536; source_value = 32768 }
        o = @{ exists = $true; type = 'DWord'; value = 65536 }
        expected = $true
    },
    @{
        s = @{ registry_type = 'dword'; comparator = 'minimum'; value = 65536; source_value = 32768 }
        o = @{ exists = $true; type = 'DWord'; value = 131072 }
        expected = $true
    }
)
foreach ($case in $cases) {
    $actual = Test-CisRegistrySetting -Setting $case.s -Observed $case.o
    if ($actual -ne $case.expected) { throw "Comparison mismatch: $($case | ConvertTo-Json -Depth 6 -Compress)" }
}
# Execute the complete reader with an OS-independent native-read boundary.
# This substitutes only the external API, not the comparator or aggregation.
$native = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-CisRegistryValue'
    }, $true)
$mock = 'function Get-CisRegistryValue { param($Setting) return @{ exists = $true; type = "DWord"; value = 1 } }'
$reader = $source.Replace($native.Extent.Text, $mock)
$Ansible = @{ Changed = $true; Result = $null }
$controls = @(@{
        rule_id = 'multi'; settings = @(
            @{ path = 'HKLM:\Software\Fixture'; name = 'One'; registry_type = 'dword'; comparator = 'equal'; value = 1 },
            @{ path = 'HKLM:\Software\Fixture'; name = 'Two'; registry_type = 'dword'; comparator = 'equal'; value = 0 }
        )
    })
& ([scriptblock]::Create($reader)) -Controls $controls
if ($Ansible.Changed -or $Ansible.Result.findings.Count -ne 1 -or $Ansible.Result.findings[0].compliant -or
    $Ansible.Result.findings[0].observations.Count -ne 2 -or $Ansible.Result.remediation.Count -ne 1 -or
    $Ansible.Result.remediation[0].name -ne 'Two') { throw 'Multi-value aggregation failed' }
@{ cases = $cases.Count + 1 } | ConvertTo-Json -Compress
