[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('EnableGuestAccount', 'LSAAnonymousNameLookup')]
    [string[]]$Keys
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$tempFile = [System.IO.Path]::GetTempFileName()

function Get-MissingPolicy {
    param([hashtable]$Policies)
    $missing = @()
    foreach ($key in $Keys) {
        if (-not $Policies.ContainsKey($key)) {
            $missing += $key
            continue
        }
        if ($Policies[$key] -notmatch '^-?\d+$') {
            throw "Malformed effective policy: $key"
        }
    }
    return $missing
}

function Read-Policy {
    param([string]$Path)
    $policies = @{}
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\[(.+)\]$') {
            $inSection = $Matches[1] -eq 'System Access'
            continue
        }
        if ($inSection -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $key = $Matches[1].Trim()
            if ($key -in $Keys) { $policies[$key] = $Matches[2].Trim() }
        }
    }
    return $policies
}

try {
    Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $arguments = @('/export', '/cfg', $tempFile, '/areas', 'SECURITYPOLICY', '/quiet')
    if ($domainJoined) { $arguments += '/mergedpolicy' }
    & secedit.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }

    $policies = Read-Policy -Path $tempFile
    $missingPolicies = Get-MissingPolicy -Policies $policies
    $exportFallback = $false

    if ($domainJoined -and $missingPolicies.Count -gt 0) {
        $exportFallback = $true
        Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
        $arguments = @('/export', '/cfg', $tempFile, '/areas', 'SECURITYPOLICY', '/quiet')
        & secedit.exe @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
        $localPolicies = Read-Policy -Path $tempFile
        foreach ($key in $missingPolicies) {
            if (-not $localPolicies.ContainsKey($key) -or $localPolicies[$key] -notmatch '^-?\d+$') {
                throw "Missing or malformed effective policy: $key"
            }
            $policies[$key] = $localPolicies[$key]
        }
        $missingPolicies = Get-MissingPolicy -Policies $policies
    }

    if ($missingPolicies.Count -gt 0) {
        foreach ($key in $missingPolicies) {
            throw "Missing or malformed effective policy: $key"
        }
    }

    $Ansible.Result = @{
        policies = $policies
        policy_scope = $(if ($domainJoined) { 'merged_domain_and_local' } else { 'standalone_local' })
        export_fallback = $exportFallback
    }
}
finally {
    Remove-Item -LiteralPath $tempFile -Force -ErrorAction Stop
}
