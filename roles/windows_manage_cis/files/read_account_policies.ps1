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

function ConvertFrom-SeceditExport {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string[]]$RequestedKeys
    )
    $policies = @{}
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\[(.+)\]$') {
            $inSection = $Matches[1] -eq 'System Access'
            continue
        }
        if ($inSection -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $key = $Matches[1].Trim()
            if ($key -in $RequestedKeys) {
                if ($policies.ContainsKey($key)) { throw "Duplicate effective policy: $key" }
                $policies[$key] = $Matches[2].Trim()
            }
        }
    }
    return $policies
}

$mergedFile = [System.IO.Path]::GetTempFileName()
$localFile = [System.IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $mergedFile -Value '' -Encoding Unicode
    Set-Content -LiteralPath $localFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $policies = @{}

    if ($domainJoined) {
        $mergedArguments = @('/export', '/cfg', $mergedFile, '/areas', 'SECURITYPOLICY', '/quiet', '/mergedpolicy')
        & secedit.exe @mergedArguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "merged secedit export failed with exit code $LASTEXITCODE" }
        $mergedPolicies = ConvertFrom-SeceditExport -Path $mergedFile -RequestedKeys $Keys

        $localArguments = @('/export', '/cfg', $localFile, '/areas', 'SECURITYPOLICY', '/quiet')
        & secedit.exe @localArguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "local secedit export failed with exit code $LASTEXITCODE" }
        $localPolicies = ConvertFrom-SeceditExport -Path $localFile -RequestedKeys $Keys

        foreach ($key in $Keys) {
            if ($mergedPolicies.ContainsKey($key)) {
                $policies[$key] = $mergedPolicies[$key]
            }
            elseif ($localPolicies.ContainsKey($key)) {
                $policies[$key] = $localPolicies[$key]
            }
        }
    }
    else {
        $arguments = @('/export', '/cfg', $mergedFile, '/areas', 'SECURITYPOLICY', '/quiet')
        & secedit.exe @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
        $policies = ConvertFrom-SeceditExport -Path $mergedFile -RequestedKeys $Keys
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
    Remove-Item -LiteralPath $mergedFile -Force -ErrorAction Stop
    Remove-Item -LiteralPath $localFile -Force -ErrorAction Stop
}
