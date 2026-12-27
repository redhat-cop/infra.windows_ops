[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Right,
    [string[]]$Principals = @(),
    [ValidateSet('iis', 'sql', 'sql_integration', 'adfs')][string[]]$ReviewWorkloads = @(),
    [string[]]$ExceptionPrincipals = @(),
    [bool]$ExceptionsReviewed = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ($Right -notmatch '^Se[A-Za-z]+(?:Right|Privilege)$') { throw 'Invalid privilege identifier' }
$featureNames = @()
if ($Right -eq 'SeCreateSymbolicLinkPrivilege') { $featureNames += 'Hyper-V' }
if ($Right -eq 'SeImpersonatePrivilege' -or 'iis' -in $ReviewWorkloads) { $featureNames += 'Web-WebServer' }
if ($Right -eq 'SeRemoteInteractiveLogonRight') { $featureNames += 'RDS-Connection-Broker' }
if ('adfs' -in $ReviewWorkloads) { $featureNames += 'ADFS-Federation' }
$features = @{}
if ($featureNames.Count) {
    foreach ($feature in Get-WindowsFeature -Name @($featureNames | Sort-Object -Unique) -ErrorAction Stop) {
        $features[$feature.Name] = [bool]$feature.Installed
    }
    foreach ($name in $featureNames) {
        if (-not $features.ContainsKey($name)) { throw "Cannot establish feature applicability: $name" }
    }
}
if ($Right -eq 'SeCreateSymbolicLinkPrivilege' -and -not $features['Hyper-V']) {
    $Principals = @($Principals | Where-Object { $_ -ne 'NT VIRTUAL MACHINE\Virtual Machines' })
}
if ($Right -eq 'SeImpersonatePrivilege' -and $features['Web-WebServer']) { $Principals += 'S-1-5-32-568' }
if ($Right -eq 'SeRemoteInteractiveLogonRight' -and $features['RDS-Connection-Broker']) { $Principals += 'S-1-5-11' }
$workloads = @()
if ('iis' -in $ReviewWorkloads -and $features['Web-WebServer']) { $workloads += 'iis' }
if ('adfs' -in $ReviewWorkloads -and $features['ADFS-Federation']) { $workloads += 'adfs' }
if ('sql' -in $ReviewWorkloads -or 'sql_integration' -in $ReviewWorkloads) {
    $services = @(Get-Service -ErrorAction Stop)
    if ('sql' -in $ReviewWorkloads -and @($services | Where-Object { $_.Name -match '^(MSSQLSERVER|MSSQL\$.+)$' }).Count) {
        $workloads += 'sql'
    }
    if ('sql_integration' -in $ReviewWorkloads -and @($services | Where-Object { $_.Name -match '^MsDtsServer' }).Count) {
        $workloads += 'sql_integration'
    }
}
if ($workloads.Count) { $Principals = @($Principals) + @($ExceptionPrincipals) }
$expected = @($Principals | ForEach-Object {
        if ($_ -match '^S-1-') { $_ }
        else { ([System.Security.Principal.NTAccount]::new($_)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    })
$path = [System.IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $path -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $arguments = @('/export', '/cfg', $path, '/areas', 'USER_RIGHTS', '/quiet')
    # A domain /mergedpolicy export can succeed with only template headers when
    # no domain GPO defines user rights. Fall back to the effective local view.
    if ($domainJoined) { $arguments += '/mergedpolicy' }
    & secedit.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $LASTEXITCODE" }
    $text = Get-Content -LiteralPath $path -Raw -Encoding Unicode -ErrorAction Stop
    $exportFallback = $false
    if ($domainJoined -and $text -notmatch '(?m)^\[Privilege Rights\]\s*$') {
        $exportFallback = $true
        Set-Content -LiteralPath $path -Value '' -Encoding Unicode
        $arguments = @('/export', '/cfg', $path, '/areas', 'USER_RIGHTS', '/quiet')
        & secedit.exe @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $LASTEXITCODE" }
        $text = Get-Content -LiteralPath $path -Raw -Encoding Unicode -ErrorAction Stop
    }
    if ($text -notmatch '(?m)^\[Privilege Rights\]\s*$') { throw 'Missing Privilege Rights section' }
    $matchesForRight = @([regex]::Matches($text, '(?m)^' + [regex]::Escape($Right) + '[ \t]*=[ \t]*([^\r\n]*)'))
    if ($matchesForRight.Count -gt 1) { throw 'Ambiguous privilege export' }
    $actual = @()
    if ($matchesForRight.Count -eq 1 -and $matchesForRight[0].Groups[1].Value.Trim()) {
        $actual = @($matchesForRight[0].Groups[1].Value.Split(',') | ForEach-Object {
                $principal = $_.Trim().TrimStart('*')
                if ($principal -match '^S-1-') { $principal }
                else { ([System.Security.Principal.NTAccount]::new($principal)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
            })
    }
    $Ansible.Result = @{
        right = $Right
        actual = @($actual | Sort-Object -Unique)
        expected = @($expected | Sort-Object -Unique)
        review_required = $workloads.Count -gt 0 -and -not $ExceptionsReviewed
        workloads = @($workloads)
        policy_scope = $(if ($domainJoined) { 'merged_domain_and_local' } else { 'standalone_local' })
        export_fallback = $exportFallback
    }
}
finally { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
