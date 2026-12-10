[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('conversions', 'reformats') }).Count) {
    throw 'Volume reconciliation accepts only approved FAT-to-NTFS conversions'
}
$conversions = @{}
if ($null -ne $options.conversions) {
    if ($options.conversions -isnot [array]) { throw 'conversions must be a list' }
    foreach ($record in $options.conversions) {
        if ($record -isnot [PSCustomObject] -or $record.volume_id -isnot [string] -or $conversions.ContainsKey($record.volume_id) -or
            $record.backup_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($record.backup_reference) -or
            $record.maintenance_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($record.maintenance_reference) -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('volume_id',
                            'backup_reference',
                            'maintenance_reference') }).Count) {
            throw 'Every conversion needs the actual volume ID and backup/maintenance approvals'
        }
        $conversions[$record.volume_id] = $record
    }
}
$reformats = @{}
if ($null -ne $options.reformats) {
    if ($options.reformats -isnot [array]) { throw 'reformats must be an explicit list' }
    foreach ($record in $options.reformats) {
        if ($record -isnot [PSCustomObject] -or
            $record.volume_id -isnot [string] -or
            $reformats.ContainsKey($record.volume_id) -or
            $conversions.ContainsKey($record.volume_id) -or
            $record.expected_filesystem -isnot [string] -or $record.expected_size -isnot [long] -and $record.expected_size -isnot [int] -or
            $record.filesystem -notin @('NTFS', 'ReFS') -or $record.discard_existing_data -isnot [bool] -or -not $record.discard_existing_data -or
            [string]::IsNullOrWhiteSpace($record.backup_reference) -or [string]::IsNullOrWhiteSpace($record.maintenance_reference) -or
            @($record.PSObject.Properties |
                    Where-Object Name -NotIn @('volume_id',
                        'expected_filesystem',
                        'expected_size',
                        'filesystem',
                        'discard_existing_data',
                        'backup_reference',
                        'maintenance_reference')).Count) {
            throw ('A destructive data-volume format needs exact actual volume identity, old filesystem/size, explicit ' +
                'data-discard consent and backup/maintenance references')
        }
        $reformats[$record.volume_id] = $record
    }
}
# The source covers every local volume, including removable data volumes.
# Optical media and remote shares are not local data volumes; unknown drive
# types remain in scope so an unclassified volume cannot silently pass.
$volumes = @(Get-Volume | Where-Object { [string]$_.DriveType -notin @('4', '5', 'Remote', 'CD-ROM', 'CDROM') })
if ($volumes.Count -eq 0) { throw 'No local volumes returned' }
$observed = @()
$pending = @()
foreach ($volume in $volumes) {
    $ok = $volume.FileSystem -in @('NTFS', 'ReFS', 'CSVFS', 'CSVFS_NTFS', 'CSVFS_ReFS')
    $excluded = $false
    if (-not $ok) {
        $partitions = @(Get-Partition -Volume $volume)
        if ($partitions.Count -eq 0) { throw 'A nonconforming volume could not be associated with its partition' }
        $excluded = @($partitions | Where-Object { $_.Type -notin @('Recovery', 'System') }).Count -eq 0
        if (-not $excluded -and $conversions.ContainsKey($volume.UniqueId)) {
            if ($volume.FileSystem -notin @('FAT', 'FAT32') -or -not $volume.DriveLetter -or
                @($partitions | Where-Object { $_.IsBoot -or $_.IsSystem }).Count -gt 0 -or
                $volume.DriveLetter -eq $env:SystemDrive.TrimEnd(':')) {
                throw 'Convert only approved nonboot, nonsystem FAT/FAT32 data volumes with drive letters'
            }
            if ($Apply) {
                $Ansible.Changed = $true
                if (-not $Ansible.CheckMode -and
                    $PSCmdlet.ShouldProcess($volume.UniqueId,
                        'Convert the backed-up data volume to NTFS without scheduling a boot conversion')) {
                    if (@(Get-Process -Name convert -ErrorAction SilentlyContinue).Count -gt 0) {
                        throw 'A volume conversion is already running; wait for native completion'
                    }
                    $drive = [string]$volume.DriveLetter + ':'
                    # Redirect stdin so a dismount/label prompt cannot hang or
                    # silently authorize a disruptive forced conversion.
                    $start = New-Object Diagnostics.ProcessStartInfo
                    $start.FileName = Join-Path -Path $env:SystemRoot -ChildPath 'System32\convert.exe'
                    $start.Arguments = $drive + ' /FS:NTFS'
                    $start.UseShellExecute = $false
                    $start.RedirectStandardInput = $true
                    $process = [Diagnostics.Process]::Start($start)
                    try {
                        $null = $process.Handle
                        if ($volume.FileSystemLabel) {
                            if ([string]$volume.FileSystemLabel -match '[\r\n]') { throw 'Volume label contains an unexpected line separator' }
                            $process.StandardInput.WriteLine([string]$volume.FileSystemLabel)
                        }
                        $process.StandardInput.Close()
                        $process.WaitForExit()
                        if ($process.ExitCode -ne 0) { throw 'Native conversion failed or required an interactive maintenance operation' }
                    }
                    finally { $process.Dispose() }
                }
            }
        }
        elseif (-not $excluded -and $reformats.ContainsKey($volume.UniqueId)) {
            $plan = $reformats[$volume.UniqueId]
            if ($volume.FileSystem -cne $plan.expected_filesystem -or [long]$volume.Size -ne $plan.expected_size -or
                @($partitions |
                        Where-Object {
                            $_.IsBoot -or
                            $_.IsSystem }).Count -gt 0 -or
                $volume.DriveLetter -eq $env:SystemDrive.TrimEnd(':')) {
                throw 'Format approval differs from actual nonboot data-volume identity, filesystem or capacity'
            }
            if ($Apply) {
                $Ansible.Changed = $true
                if (-not $Ansible.CheckMode -and
                    $PSCmdlet.ShouldProcess($volume.UniqueId,
                        'Erase explicitly approved discardable data and create the compliant filesystem')) {
                    $null = $volume | Format-Volume -FileSystem $plan.filesystem -Force -Confirm:$false
                }
            }
        }
        elseif (-not $excluded) { $pending += $volume.UniqueId }
    }
    $observed += @{
        volume_id = $volume.UniqueId
        filesystem = $volume.FileSystem
        excluded_system_partition = $excluded
        compliant = $ok -or
        $excluded
    }
}
foreach ($id in @($conversions.Keys) + @($reformats.Keys)) {
    if ($id -notin @($volumes.UniqueId)) {
        throw 'A conversion approval does not match an actual local volume'
    }
}
$Ansible.Result = @{
    assessment_complete = $true
    applicable = $true
    observed = $observed
    pending = $pending
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
