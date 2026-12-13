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
    $features = @(Get-WindowsFeature | Sort-Object Name | Select-Object Name, InstallState)
    $capabilities = @(Get-WindowsCapability -Online -LimitAccess -ErrorAction Stop |
            Where-Object { $_.Name -like 'OpenSSH.*' } | Sort-Object Name | ForEach-Object {
                [ordered]@{ name = $_.Name; state = [string]$_.State }
            })
    $serviceModes = @(Get-CimInstance Win32_Service -Filter "Name='sshd' OR Name='bthserv'" -ErrorAction Stop |
            Sort-Object Name | Select-Object Name, StartMode)
    $wifi = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.PhysicalMediaType -eq 'Native 802.11' } | Sort-Object Name | Select-Object Name, AdminStatus)
    $Ansible.Result = @{
        policy_hash = Get-TextHash (($policyLines | Sort-Object) -join "`n")
        audit_hash = Get-TextHash ((Get-Content -LiteralPath $auditFile | Sort-Object) -join "`n")
        registry_hash = Get-TextHash (ConvertTo-Json -InputObject $registry -Depth 8 -Compress)
        registry_values = $registry
        feature_hash = Get-TextHash (ConvertTo-Json -InputObject $features -Depth 4 -Compress)
        capability_hash = Get-TextHash (ConvertTo-Json -InputObject $capabilities -Depth 4 -Compress)
        service_mode_hash = Get-TextHash (ConvertTo-Json -InputObject $serviceModes -Depth 4 -Compress)
        wifi_admin_state_hash = Get-TextHash (ConvertTo-Json -InputObject $wifi -Depth 4 -Compress)
    }
}
finally {
    Remove-Item -LiteralPath $tempDirectory.FullName -Recurse -Force -ErrorAction Stop
}
