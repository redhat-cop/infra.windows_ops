[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
# win_reg_stat cannot read unloaded NTUSER.DAT files. Read a private copy
# through RegLoadKey; application hives reject normal per-key user-hive ACLs.
# The source hive and its recovery logs are never mounted or saved for audit.
$relative = 'Software\Microsoft\Windows\CurrentVersion\Policies\Attachments'
$profilesKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
$profiles = @(Get-ChildItem -LiteralPath $profilesKey | Where-Object { $_.PSChildName -match '^S-1-5-21-(\d+-){3}\d+$' })
$targets = @()
$removedProfiles = @()
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$localUsers = if ($computer.DomainRole -notin @(4, 5)) { @(Get-LocalUser) } else { @() }
$machineSids = @($localUsers | Where-Object { $_.SID.Value -match '-500$' } | ForEach-Object { $_.SID.Value -replace '-500$', '' })
foreach ($profile in $profiles) {
    $sid = $profile.PSChildName
    $path = [Environment]::ExpandEnvironmentVariables([string]$profile.GetValue('ProfileImagePath'))
    if ([string]::IsNullOrWhiteSpace($path)) { throw 'A user profile has no resolvable directory' }
    $loadedKey = [Microsoft.Win32.Registry]::Users.OpenSubKey($sid)
    $loaded = $null -ne $loadedKey
    if ($null -ne $loadedKey) { $loadedKey.Dispose() }
    if (-not $loaded -and -not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
        $sidDomain = $sid -replace '-\d+$', ''
        if ($sidDomain -in $machineSids -and $sid -notin @($localUsers.SID.Value)) {
            # Account and on-disk profile are both gone. Keep explicit evidence
            # of the stale ProfileList record, without deleting it or attempting
            # to open a nonexistent NTUSER.DAT. Domain-resolution failures do
            # not enter this branch.
            $removedProfiles += @{ sid = $sid; account_absent = $true; directory_absent = $true }
            continue
        }
        throw 'An existing or domain user profile directory is missing; its policy state is unknown'
    }
    $targets += @{ sid = $sid; loaded = $loaded; hive = Join-Path -Path $path -ChildPath 'NTUSER.DAT' }
}
# Also cover loaded user hives whose ProfileList entry was removed. Losing a
# profile entry is not a reason to ignore an effective per-user policy.
$known = @($targets.sid)
foreach ($sid in [Microsoft.Win32.Registry]::Users.GetSubKeyNames()) {
    if ($sid -match '^S-1-5-21-(\d+-){3}\d+$' -and $sid -notin $known) {
        $targets += @{ sid = $sid; loaded = $true; hive = $null }
    }
}
$defaultPath = (Get-Item -LiteralPath $profilesKey).GetValue('Default')
if ([string]::IsNullOrWhiteSpace($defaultPath)) { throw 'Default user profile path is unreadable' }
$targets += @{
    sid = 'DefaultUserTemplate'
    loaded = $false
    hive = Join-Path -Path ([Environment]::ExpandEnvironmentVariables($defaultPath)) -ChildPath 'NTUSER.DAT'
}
$observed = @()
$fixes = @()
foreach ($target in $targets | Sort-Object sid) {
    $root = $null
    $key = $null
    $temporary = $null
    $mountName = $null
    try {
        if ($target.loaded) { $root = [Microsoft.Win32.Registry]::Users.OpenSubKey($target.sid, $false) }
        else {
            $temporary = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('AnsibleStig2022Hive-' + [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path $temporary
            $security = New-Object Security.AccessControl.DirectorySecurity
            $security.SetAccessRuleProtection($true, $false)
            foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544') | Select-Object -Unique) {
                $identity = New-Object Security.Principal.SecurityIdentifier($sid)
                $rule = New-Object Security.AccessControl.FileSystemAccessRule($identity,
                    'FullControl',
                    'ContainerInherit,ObjectInherit',
                    'None',
                    'Allow')
                $security.AddAccessRule($rule)
            }
            Set-Acl -LiteralPath $temporary -AclObject $security
            $sourceHash = (Get-FileHash -LiteralPath $target.hive -Algorithm SHA256).Hash
            $file = Get-Item -LiteralPath $target.hive -Force
            foreach ($sibling in Get-ChildItem -LiteralPath $file.DirectoryName -Force -File |
                    Where-Object {
                        $_.Name.StartsWith($file.Name,
                            [StringComparison]::OrdinalIgnoreCase) }) {
                Copy-Item -LiteralPath $sibling.FullName -Destination (Join-Path -Path $temporary -ChildPath $sibling.Name)
            }
            if ($sourceHash -cne (Get-FileHash -LiteralPath $target.hive -Algorithm SHA256).Hash) {
                throw 'The source user hive changed while being copied; retry the assessment'
            }
            $name = 'AnsibleStig2022Read-' + [guid]::NewGuid().ToString('N')
            & "$env:SystemRoot\System32\reg.exe" load "HKU\$name" (Join-Path -Path $temporary -ChildPath $file.Name) | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'Could not load the private user-hive copy for assessment' }
            $mountName = $name
            $root = [Microsoft.Win32.Registry]::Users.OpenSubKey($mountName, $false)
        }
        if ($null -eq $root) { throw 'A user hive could not be opened read-only' }
        $key = $root.OpenSubKey($relative, $false)
        $exists = $null -ne $key -and 'SaveZoneInformation' -in $key.GetValueNames()
        $value = if ($exists) { $key.GetValue('SaveZoneInformation') } else { $null }
        $kind = if ($exists) { [string]$key.GetValueKind('SaveZoneInformation') } else { 'Absent' }
        $valid = -not $exists -or ($kind -eq 'DWord' -and $value -eq 2)
        $observed += @{ sid = $target.sid; exists = $exists; value = $value; kind = $kind; compliant = $valid }
        if (-not $valid) {
            $fixes += @{
                path = if ($target.loaded) { "HKU:\$($target.sid)\$relative" } else { "HKLM:\ANSIBLE\$relative" }
                hive = if ($target.loaded) { $null } else { $target.hive }
            }
        }
    }
    finally {
        if ($null -ne $key) { $key.Dispose() }
        if ($null -ne $root) { $root.Dispose() }
        if ($mountName) {
            & "$env:SystemRoot\System32\reg.exe" unload "HKU\$mountName" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw 'The private assessment hive did not unload; cleanup must finish before continuing' }
        }
        if ($temporary -and (Test-Path -LiteralPath $temporary)) { Remove-Item -LiteralPath $temporary -Recurse -Force }
    }
}
$Ansible.Result = @{ compliant = $fixes.Count -eq 0; observed = $observed; fixes = $fixes; removed_profile_records = $removedProfiles }
