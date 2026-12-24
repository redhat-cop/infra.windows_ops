[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory = $true)][object[]]$Controls)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
if ($os.BuildNumber -ne '20348' -or $os.ProductType -ne 3) {
    throw 'The Event Log definition fixture requires Windows Server 2022.'
}
$path = Join-Path -Path $env:windir -ChildPath 'PolicyDefinitions\EventLog.admx'
$definition = [xml](Get-Content -LiteralPath $path -Raw -ErrorAction Stop)
$policies = $definition.SelectNodes('//*[local-name()="policy" and @class="Machine"]')
$verified = @()
foreach ($control in $Controls) {
    $matchingPolicies = @($policies | Where-Object {
            $_.key -ieq $control.path.Substring(6) -and $_.valueName -eq $control.name
        })
    if ($matchingPolicies.Count -ne 1) { throw "Missing or ambiguous Event Log policy: $($control.rule_id)" }
    $disabled = @($matchingPolicies[0].SelectNodes('./*[local-name()="disabledValue"]/*'))
    if ($disabled.Count -ne 1 -or $disabled[0].LocalName -ne 'string' -or
        $control.expected_type -ne 'REG_SZ' -or $disabled[0].InnerText -cne [string]$control.value) {
        throw "Installed policy type/value disagrees with CIS $($control.rule_id)"
    }
    $verified += $control.rule_id
}
$Ansible.Result = @{ verified = $verified; build = $os.BuildNumber }
