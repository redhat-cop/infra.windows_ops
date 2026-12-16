[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-205723')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('relocations')).Count) {
    throw 'Unexpected DC share-storage option'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'V-205723 requires a native DC' }
$database = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters').'DSA Database file'
if ([string]::IsNullOrWhiteSpace($database)) { throw 'The actual AD database location is unavailable' }
$dbVolumes = @(Get-Volume -FilePath $database)
if ($dbVolumes.Count -ne 1) { throw 'AD database volume identity is not unique' }
$plans = @{}
if ($null -ne $options.relocations) {
    if ($options.relocations -isnot [array]) { throw 'relocations must be an approved list' }
    foreach ($plan in $options.relocations) {
        if ($plan -isnot [PSCustomObject] -or $plan.share -isnot [string] -or $plans.ContainsKey($plan.share) -or
            $plan.source -isnot [string] -or $plan.destination -isnot [string] -or
            $plan.source -notmatch '^[A-Za-z]:\\.+' -or $plan.destination -notmatch '^[A-Za-z]:\\.+' -or
            $plan.delete_original -isnot [bool] -or -not $plan.delete_original -or
            [string]::IsNullOrWhiteSpace($plan.backup_reference) -or [string]::IsNullOrWhiteSpace($plan.maintenance_reference) -or
            @($plan.PSObject.Properties |
                    Where-Object Name -NotIn @('share',
                        'source',
                        'destination',
                        'delete_original',
                        'backup_reference',
                        'maintenance_reference')).Count) {
            throw 'Approve exact source/destination, backup, exclusive maintenance and deletion of the verified original data'
        }
        $plans[$plan.share] = $plan
    }
}
function Get-TreeManifest([string]$Path) {
    $root = Get-Item -LiteralPath $Path -Force
    $items = @($root) + @(Get-ChildItem -LiteralPath $Path -Recurse -Force)
    if (@($items |
                Where-Object {
                    $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
        throw 'Relocate reparse-point data through its owning storage workflow'
    }
    $entries = foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName -Audit
        @{
            path = $item.FullName.Substring($root.FullName.Length)
            directory = [bool]$item.PSIsContainer
            sddl = $acl.Sddl
            hash = if ($item.PSIsContainer) {
                ''
            }
            else {
 (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
            }
        }
    }
    return ConvertTo-Json -InputObject @($entries | Sort-Object { $_.path }) -Depth 4 -Compress
}
$shares = @(Get-SmbShare |
        Where-Object {
            -not $_.Special -and
            [string]$_.ShareType -in @('0',
                'FileSystemDirectory') -and
            $_.Name -notin @('NETLOGON',
                'SYSVOL') })
$observed = @(); $pending = @()
foreach ($share in $shares) {
    $volumes = @(Get-Volume -FilePath $share.Path)
    if ($volumes.Count -ne 1) { throw 'A data share cannot be mapped to one actual volume' }
    $ok = $volumes[0].UniqueId -ne $dbVolumes[0].UniqueId
    $observed += @{ share = $share.Name; path = $share.Path; volume_id = $volumes[0].UniqueId; separate_from_database = $ok }
    if ($ok) { continue }
    if (-not $plans.ContainsKey($share.Name)) { $pending += ('Approve relocation of ' + $share.Name); continue }
    $plan = $plans[$share.Name]
    if ($share.Path.TrimEnd('\') -ine $plan.source.TrimEnd('\') -or
        $share.ScopeName -notin @('',
            '*') -or
        $share.ContinuouslyAvailable -or
        $share.Temporary) {
        throw 'The approved source must match a persistent, nonclustered data share'
    }
    $source = [IO.Path]::GetFullPath($plan.source).TrimEnd('\')
    $destination = [IO.Path]::GetFullPath($plan.destination).TrimEnd('\')
    if ($destination.StartsWith($source + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $source.StartsWith($destination + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $database.StartsWith($source + '\', [StringComparison]::OrdinalIgnoreCase) -or $source -ieq $env:SystemRoot -or
        $source.StartsWith($env:SystemRoot + '\',
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A data migration must not overlap the AD database, Windows, its source, or other shares'
    }
    foreach ($other in $shares | Where-Object Name -NE $share.Name) {
        $otherPath = [IO.Path]::GetFullPath($other.Path).TrimEnd('\')
        foreach ($migrationPath in @($source, $destination)) {
            if ($migrationPath -ieq $otherPath -or
                $otherPath.StartsWith($migrationPath + '\', [StringComparison]::OrdinalIgnoreCase) -or
                $migrationPath.StartsWith($otherPath + '\', [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Overlapping shares require a coordinated storage migration'
            }
        }
    }
    if (-not (Test-Path -LiteralPath $destination -PathType Container) -or
        @(Get-ChildItem -LiteralPath $destination -Force).Count) {
        throw 'Provide an existing empty destination on the approved non-AD volume'
    }
    $destinationVolume = @(Get-Volume -FilePath $destination)
    if ($destinationVolume.Count -ne 1 -or
        $destinationVolume[0].UniqueId -eq $dbVolumes[0].UniqueId) {
        throw 'Destination must reside on a different actual volume from AD'
    }
    $null = Get-TreeManifest $source
    if ($Apply) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($share.Name,
 ('Quiesce, copy and verify backed-up data, recreate its share with preserved security, and remove the ' +
                'approved original'))) {
            if (@(Get-SmbOpenFile |
                        Where-Object {
                            $_.Path -ieq $source -or
                            $_.Path.StartsWith($source + '\',
                                [StringComparison]::OrdinalIgnoreCase) }).Count) {
                throw 'Close every share handle before migration; handles are never forcibly closed'
            }
            if ([string]::IsNullOrWhiteSpace($share.SecurityDescriptor)) { throw 'Cannot preserve an unreadable share security descriptor' }
            $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($share.SecurityDescriptor)
            if ($null -eq $descriptor.DiscretionaryAcl) { throw 'A null share DACL requires explicit storage-owner recovery' }
            $properties = @{
                Name = $share.Name
                Path = $source
                Description = $share.Description
                SecurityDescriptor = $share.SecurityDescriptor
                EncryptData = [bool]$share.EncryptData
                FolderEnumerationMode = $share.FolderEnumerationMode
                CachingMode = $share.CachingMode
                ConcurrentUserLimit = $share.ConcurrentUserLimit
            }
            Remove-SmbShare -Name $share.Name -Force
            $created = $false
            try {
                $before = Get-TreeManifest $source
                & "$env:SystemRoot\System32\robocopy.exe" $source $destination /E /COPYALL /DCOPY:DAT /R:1 /W:1 /XJ /NP /NFL /NDL | Out-Null
                if ($LASTEXITCODE -ge 8) { throw 'Data/security copy failed; original data is retained' }
                if ((Get-TreeManifest $source) -cne $before -or
 (Get-TreeManifest $destination) -cne $before) {
                    throw 'Source changed or destination content/security differs; original data is retained'
                }
                $properties.Path = $destination
                $null = New-SmbShare @properties
                $created = $true
                Remove-Item -LiteralPath $source -Recurse -Force
            }
            catch {
                if (-not $created) { $properties.Path = $source; $null = New-SmbShare @properties }
                throw
            }
        }
    }
}
foreach ($name in $plans.Keys) { if ($name -notin @($shares.Name)) { throw 'Relocation approval names an absent data share' } }
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = @($observed | Where-Object { -not $_.separate_from_database }).Count -eq 0
    observed = @{ database_volume_id = $dbVolumes[0].UniqueId; data_shares = $observed }; pending = $pending
    manual_requirements = @(('The storage owner approves a recoverable backup, exclusive maintenance and the destination. ' +
            'Clustered storage, reparse-point data and overlapping shares require their platform-specific ' +
            'coordinated migration procedure.'))
    notes = ('Enumerate all non-system SMB shares, including hidden user shares. Compare actual volume ' +
        'identities. Approved ordinary-share migration verifies all file bytes and security before deleting ' +
        'original data.')
}
