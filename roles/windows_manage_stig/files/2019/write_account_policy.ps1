[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('PasswordHistorySize', 'MaximumPasswordAge', 'MinimumPasswordAge', 'MinimumPasswordLength',
        'PasswordComplexity', 'ClearTextPassword', 'LockoutBadCount', 'ResetLockoutCount', 'LockoutDuration', 'LSAAnonymousNameLookup')]
    [string]$Key,
    [Parameter(Mandatory)][int]$Value
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
# Check mode still needs an owned temporary export for read-back. Policy writes
# remain guarded by $Ansible.CheckMode below.
$tempDirectory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())) -WhatIf:$false
$exportFile = Join-Path $tempDirectory.FullName 'policy.inf'

function Get-AccountPolicyValue {
    Set-Content -LiteralPath $exportFile -Value '' -Encoding Unicode -WhatIf:$false
    & secedit.exe /export /cfg $exportFile /areas SECURITYPOLICY /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Account-policy export failed with exit code $LASTEXITCODE" }
    $inSection = $false
    foreach ($line in Get-Content -LiteralPath $exportFile) {
        if ($line -match '^\[(.+)\]$') { $inSection = $Matches[1] -eq 'System Access'; continue }
        if ($inSection -and $line -match ('^' + [regex]::Escape($Key) + '\s*=\s*(-?[0-9]+)\s*$')) {
            return [int]$Matches[1]
        }
    }
    throw "Account-policy export is missing $Key"
}

try {
    $before = Get-AccountPolicyValue
    $Ansible.Result = @{ key = $Key; before = $before; value = $before }
    if ($before -eq $Value) { return }
    $Ansible.Changed = $true
    if ($Ansible.CheckMode -or -not $PSCmdlet.ShouldProcess($Key, 'Set only the selected account-policy value')) { return }

    # Reimporting a complete secedit export also reapplies unrelated registry-backed
    # security options. A fresh database and single-entry template bound this write.
    $template = Join-Path $tempDirectory.FullName 'selected-policy.inf'
    $database = Join-Path $tempDirectory.FullName 'selected-policy.sdb'
    $log = Join-Path $tempDirectory.FullName 'configure.log'
    $contents = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
        '[System Access]', "$Key = $Value")
    Set-Content -LiteralPath $template -Value $contents -Encoding Unicode
    & secedit.exe /configure /db $database /cfg $template /overwrite /areas SECURITYPOLICY /log $log /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Selected account-policy configuration failed with exit code $LASTEXITCODE" }
    $after = Get-AccountPolicyValue
    if ($after -ne $Value) { throw "Account-policy readback for $Key was $after instead of $Value" }
    $Ansible.Result.value = $after
}
finally {
    Remove-Item -LiteralPath $tempDirectory.FullName -Recurse -Force -ErrorAction Stop -WhatIf:$false
}
