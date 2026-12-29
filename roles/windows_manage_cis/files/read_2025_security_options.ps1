[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('EnableGuestAccount', 'LSAAnonymousNameLookup')]
    [string[]]$Keys
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$tempFile = [System.IO.Path]::GetTempFileName()

function Read-Policy {
    param([string]$Path)
    $policies = @{}
    $sectionPresent = $false
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\[(.+)\]$') {
            if ($Matches[1] -eq 'System Access') { $sectionPresent = $true }
            $inSection = $Matches[1] -eq 'System Access'
            continue
        }
        if ($inSection -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $key = $Matches[1].Trim()
            if ($key -in $Keys) { $policies[$key] = $Matches[2].Trim() }
        }
    }
    return @{ Policies = $policies; SectionPresent = $sectionPresent }
}

function Test-PoliciesComplete {
    param([hashtable]$Policies)
    foreach ($key in $Keys) {
        if (-not $Policies.ContainsKey($key) -or $Policies[$key] -notmatch '^-?\d+$') {
            return $false
        }
    }
    return $true
}
try {
    Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $arguments = @('/export', '/cfg', $tempFile, '/areas', 'SECURITYPOLICY', '/quiet')
    if ($domainJoined) { $arguments += '/mergedpolicy' }
    & secedit.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }

    $policyExport = Read-Policy -Path $tempFile
    $policies = $policyExport.Policies
    $exportFallback = $false

    if ($domainJoined -and -not $policyExport.SectionPresent) {
        $exportFallback = $true
        Set-Content -LiteralPath $tempFile -Value '' -Encoding Unicode
        $arguments = @('/export', '/cfg', $tempFile, '/areas', 'SECURITYPOLICY', '/quiet')
        & secedit.exe @arguments | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "secedit export failed with exit code $LASTEXITCODE" }
        $policyExport = Read-Policy -Path $tempFile
        $policies = $policyExport.Policies
    }

    if (-not (Test-PoliciesComplete -Policies $policies)) {
        foreach ($key in $Keys) {
            if (-not $policies.ContainsKey($key)) {
                throw "Missing effective policy: $key"
            }
            if ($policies[$key] -notmatch '^-?\d+$') {
                throw "Malformed effective policy: $key"
            }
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
