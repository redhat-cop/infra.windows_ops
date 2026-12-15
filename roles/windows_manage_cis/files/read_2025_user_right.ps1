[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$Right, [string[]]$Principals = @())
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ($Right -notmatch '^Se[A-Za-z]+(?:Right|Privilege)$') { throw 'Invalid privilege identifier' }
# CIS 2.2.18 requires Virtual Machines only when Hyper-V is installed.
if ($Right -eq 'SeCreateSymbolicLinkPrivilege') {
    $hyperv = Get-WindowsFeature -Name Hyper-V -ErrorAction Stop
    if ($null -eq $hyperv) { throw 'Cannot establish Hyper-V applicability' }
    if (-not $hyperv.Installed) {
        $Principals = @($Principals | Where-Object { $_ -ne 'NT VIRTUAL MACHINE\Virtual Machines' })
    }
}
$expected = @($Principals | ForEach-Object {
        if ($_ -match '^S-1-') { $_ }
        else { ([System.Security.Principal.NTAccount]::new($_)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
    })
$path = [System.IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $path -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $arguments = @('/export', '/cfg', $path, '/areas', 'USER_RIGHTS', '/quiet')
    # A standalone /mergedpolicy export can succeed with only template headers.
    if ($domainJoined) { $arguments += '/mergedpolicy' }
    & secedit.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed: $LASTEXITCODE" }
    $text = Get-Content -LiteralPath $path -Raw -Encoding Unicode -ErrorAction Stop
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
        policy_scope = $(if ($domainJoined) { 'merged_domain_and_local' } else { 'standalone_local' })
    }
}
finally { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
