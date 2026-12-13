[CmdletBinding()]
param([string]$RegistrySettingsJson)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Get-TextHash([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '') }
    finally { $sha.Dispose() }
}
$tempDirectory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString()))
$policyFile = Join-Path $tempDirectory.FullName 'security-policy.inf'
# auditpol /backup refuses to overwrite an existing file.
$auditFile = Join-Path $tempDirectory.FullName 'audit-policy.csv'
try {
    Set-Content -LiteralPath $policyFile -Value '' -Encoding Unicode
    $domainJoined = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    $exportArguments = @('/export', '/cfg', $policyFile, '/areas', 'SECURITYPOLICY', 'USER_RIGHTS', '/quiet')
    if ($domainJoined) { $exportArguments += '/mergedpolicy' }
    & secedit.exe @exportArguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Security-policy snapshot failed' }
    $policyLines = @(Get-Content -LiteralPath $policyFile)
    if ($policyLines -notcontains '[System Access]' -or $policyLines -notcontains '[Privilege Rights]') {
        throw 'Security-policy snapshot is missing account-policy or user-right evidence'
    }
    & auditpol.exe /backup "/file:$auditFile" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Audit-policy snapshot failed' }
    $registry = @()
    foreach ($entry in (ConvertFrom-Json $RegistrySettingsJson)) {
        $key = Get-Item -LiteralPath $entry.path -ErrorAction SilentlyContinue
        $present = $null -ne $key -and $entry.name -in $key.GetValueNames()
        $registry += [ordered]@{
            path = $entry.path; name = $entry.name; exists = [bool]$present
            value = if ($present) { $key.GetValue($entry.name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } else { $null }
            type = if ($present) { [string]$key.GetValueKind($entry.name) } else { $null }
        }
    }
    $features = @(Get-WindowsFeature -ErrorAction Stop | Sort-Object Name | ForEach-Object {
            [ordered]@{ Name = [string]$_.Name; InstallState = [string]$_.InstallState }
        })
    if ($features.Count -eq 0) { throw 'Windows-feature snapshot is empty' }
    $Ansible.Result = @{
        policy_hash = Get-TextHash (($policyLines | Sort-Object) -join "`n")
        audit_hash = Get-TextHash ((Get-Content -LiteralPath $auditFile | Sort-Object) -join "`n")
        registry_hash = Get-TextHash (ConvertTo-Json -InputObject $registry -Depth 8 -Compress)
        feature_hash = Get-TextHash (ConvertTo-Json -InputObject $features -Depth 4 -Compress)
        # Retain exact evidence so a restoration mismatch can be diagnosed.
        features = $features
        policy_lines = @($policyLines | Sort-Object)
        registry = $registry
    }
}
finally {
    Remove-Item -LiteralPath $tempDirectory.FullName -Recurse -Force -ErrorAction Stop
}
