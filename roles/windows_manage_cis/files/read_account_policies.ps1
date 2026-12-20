[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('PasswordHistorySize', 'MaximumPasswordAge', 'MinimumPasswordAge',
        'MinimumPasswordLength', 'PasswordComplexity', 'ClearTextPassword',
        'LockoutDuration', 'LockoutBadCount', 'ResetLockoutCount',
        'EnableGuestAccount', 'LSAAnonymousNameLookup')]
    [string[]]$Keys
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$tempFile = [System.IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $arguments = @('/export', '/cfg', $tempFile, '/areas', 'SECURITYPOLICY', '/quiet')
    if ($domainJoined) { $arguments += '/mergedpolicy' }
    & secedit.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
    $policies = @{}
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $tempFile) {
        if ($line -match '^\[(.+)\]$') {
            $inSection = $Matches[1] -eq 'System Access'
            continue
        }
        if ($inSection -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $key = $Matches[1].Trim()
            if ($key -in $Keys) {
                if ($policies.ContainsKey($key)) { throw "Duplicate effective policy: $key" }
                $policies[$key] = $Matches[2].Trim()
            }
        }
    }
    foreach ($key in $Keys) {
        if (-not $policies.ContainsKey($key) -or $policies[$key] -notmatch '^-?\d+$') {
            throw "Missing or malformed effective policy: $key"
        }
    }
    $Ansible.Result = @{
        policies = $policies
        policy_scope = $(if ($domainJoined) { 'merged_domain_and_local' } else { 'standalone_local' })
    }
}
finally {
    Remove-Item -LiteralPath $tempFile -Force -ErrorAction Stop
}
