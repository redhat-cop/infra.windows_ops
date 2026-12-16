[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('Create', 'Read', 'Cleanup')][string]$Action, [string]$Root)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if (-not [IO.Path]::IsPathRooted($Root) -or $Root -match '["\r\n]') { throw 'Use the actual owned fixture directory' }
$rootItem = Get-Item -LiteralPath $Root -Force
if (-not $rootItem.PSIsContainer -or
 ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The owned VHD directory must not redirect'
}
$imagePath = Join-Path -Path $Root -ChildPath 'stig2022-owned-data.vhd'
$scriptPath = Join-Path -Path $Root -ChildPath 'stig2022-owned-diskpart.txt'
if ($Action -eq 'Create') {
    if (Test-Path -LiteralPath $imagePath) { throw 'Never adopt or overwrite an existing disk image' }
    $letters = @((Get-Volume).DriveLetter) + @(Get-PSDrive -PSProvider FileSystem | ForEach-Object Name)
    $letter = @('Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z') | Where-Object { $_ -notin $letters } | Select-Object -First 1
    if (-not $letter) { throw 'No unused test drive letter is available' }
    $commands = @(('create vdisk file="' + $imagePath + '" maximum=128 type=expandable'),
 ('select vdisk file="' + $imagePath + '"'),
        'attach vdisk',
        'create partition primary',
        'format fs=fat32 label=ANSSTIG22 quick',
 ('assign letter=' + $letter),
        'exit')
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($imagePath, 'Create and attach only the new owned disposable FAT32 VHD')) {
        # DiskPart scripts use the system OEM code page. Refuse an unrepresentable
        # path instead of operating on a lossy filename.
        $encoding = [Text.Encoding]::Default
        $text = $commands -join "`r`n"
        if ($encoding.GetString($encoding.GetBytes($text)) -cne $text) { throw 'The owned test path is not representable for DiskPart' }
        [IO.File]::WriteAllText($scriptPath, $text, $encoding)
        & "$env:SystemRoot\System32\diskpart.exe" /s $scriptPath | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Owned VHD creation failed' }
        $Ansible.Changed = $true
    }
}
if ($Action -eq 'Cleanup') {
    if (Test-Path -LiteralPath $imagePath) {
        $image = Get-DiskImage -ImagePath $imagePath
        if ($image.Attached -and
            -not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($imagePath,
                'Detach only the owned test disk image')) {
            Dismount-DiskImage -ImagePath $imagePath
        }
        if ((Get-DiskImage -ImagePath $imagePath).Attached) { throw 'Owned disk image is still attached; do not delete it' }
        if (-not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($imagePath,
                'Delete only the detached owned VHD')) {
            Remove-Item -LiteralPath $imagePath -Force
            $Ansible.Changed = $true
        }
    }
    if (Test-Path -LiteralPath $scriptPath) { Remove-Item -LiteralPath $scriptPath -Force }
    $Ansible.Result = @{ absent = -not (Test-Path -LiteralPath $imagePath) -and -not (Test-Path -LiteralPath $scriptPath) }
    return
}
$image = Get-DiskImage -ImagePath $imagePath
if (-not $image.Attached -or $image.ImagePath -ine $imagePath) { throw 'The exact owned disk image is not attached' }
$disk = @($image | Get-Disk)
if ($disk.Count -ne 1 -or $disk[0].IsBoot -or $disk[0].IsSystem) { throw 'The owned image does not uniquely identify a disposable nonboot disk' }
$volumes = @($disk[0] | Get-Partition | Get-Volume)
if ($volumes.Count -ne 1 -or -not $volumes[0].DriveLetter) { throw 'The owned image has no unique lettered test volume' }
$volume = $volumes[0]
$Ansible.Result = @{
    volume_id = $volume.UniqueId
    filesystem = $volume.FileSystem
    size = [long]$volume.Size
    image_path = $imagePath
    drive_letter = [string]$volume.DriveLetter
    disk_number = $disk[0].Number
}
