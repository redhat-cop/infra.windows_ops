[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -ne 'conversions' }).Count) {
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
        $excluded = @($partitions | Where-Object { $_.Type -notin @('Recovery', 'System', 'Reserved') }).Count -eq 0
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
                        $process.StandardInput.Close()
                        $process.WaitForExit()
                        if ($process.ExitCode -ne 0) { throw 'Native conversion failed or required an interactive maintenance operation' }
                    }
                    finally { $process.Dispose() }
                }
            }
        }
        elseif (-not $excluded) { $pending += $volume.UniqueId }
    }
    $observed += @{ volume_id = $volume.UniqueId; filesystem = $volume.FileSystem; excluded_system_partition = $excluded; compliant = $ok -or $excluded }
}
foreach ($id in $conversions.Keys) { if ($id -notin @($volumes.UniqueId)) { throw 'A conversion approval does not match an actual local volume' } }
$Ansible.Result = @{
    assessment_complete = $true
    applicable = $true
    observed = $observed
    pending = $pending
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
