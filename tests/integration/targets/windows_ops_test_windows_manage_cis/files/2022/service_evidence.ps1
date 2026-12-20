[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory = $true)][string]$SourceScriptText)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ($os.BuildNumber -ne '20348' -or $os.ProductType -ne 3) {
    throw 'The native service-evidence probe requires Windows Server 2022.'
}
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($SourceScriptText, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count) { throw 'The production service reader could not be parsed.' }
$definitions = @($ast.EndBlock.Statements | Where-Object {
        $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -eq 'Get-CisOptionalService'
    })
if ($definitions.Count -ne 1) { throw 'Expected exactly one production service lookup implementation.' }
. ([scriptblock]::Create($definitions[0].Extent.Text))
$before = Get-Service -Name WinRM -ErrorAction Stop
$observed = Get-CisOptionalService -Name WinRM
$absent = Get-CisOptionalService -Name ('AnsibleMissingService_' + [guid]::NewGuid().ToString('N'))
$after = Get-Service -Name WinRM -ErrorAction Stop
$mode = if ([string]$before.StartType -eq 'Automatic') { 'Auto' } else { [string]$before.StartType }
$Ansible.Result = @{
    build = $os.BuildNumber
    check_mode = $Ansible.CheckMode
    name_matches = $null -ne $observed -and $observed.Name -eq $before.Name
    mode_matches = $null -ne $observed -and $observed.StartMode -eq $mode
    genuine_absence = $null -eq $absent
    original_state_preserved = $before.Name -eq $after.Name -and $before.StartType -eq $after.StartType -and
    $before.Status -eq $after.Status
}
