param([Parameter(Mandatory)][object[]]$Controls)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$verified = 0
foreach ($control in $Controls) {
    $path = Join-Path -Path $env:windir -ChildPath ("PolicyDefinitions\" + $control.admx)
    $definition = [xml](Get-Content -LiteralPath $path -Raw)
    foreach ($setting in $control.settings) {
        $key = $setting.path.Substring(6)
        $policyMatches = @($definition.SelectNodes('//*[@key and @valueName]') | Where-Object {
                $_.key -ieq $key -and $_.valueName -eq $setting.name
            })
        if (-not $policyMatches.Count) { throw "Installed ADMX disagrees with $($control.rule_id): $($setting.path)\$($setting.name)" }
        $verified++
    }
}
$Ansible.Result = @{ verified = $verified }
