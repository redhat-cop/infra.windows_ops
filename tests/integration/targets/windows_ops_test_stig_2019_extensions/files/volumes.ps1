[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Test doubles exercise the production script without touching native resources.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$volumeFixtures = @()
function Get-Volume { $volumeFixtures }
function Get-Partition {
    param($Volume)
    [PSCustomObject]@{ Type = $Volume.partition; IsBoot = $false; IsSystem = $Volume.partition -eq 'System' }
}
$volumeFixtures = @(
    [PSCustomObject]@{UniqueId = 'fixed-ntfs'; DriveType = 'Fixed'; FileSystem = 'NTFS'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'usb-fat'; DriveType = 'Removable'; FileSystem = 'FAT32'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'usb-ntfs'; DriveType = 2; FileSystem = 'NTFS'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'ram-refs'; DriveType = 6; FileSystem = 'ReFS'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'efi'; DriveType = 3; FileSystem = 'FAT32'; partition = 'System' },
    [PSCustomObject]@{UniqueId = 'recovery'; DriveType = 'Fixed'; FileSystem = 'FAT32'; partition = 'Recovery' },
    [PSCustomObject]@{UniqueId = 'unknown'; DriveType = 0; FileSystem = 'RAW'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'remote'; DriveType = 'Remote'; FileSystem = 'FAT32'; partition = 'Basic' },
    [PSCustomObject]@{UniqueId = 'optical'; DriveType = 5; FileSystem = 'UDF'; partition = 'Basic' }
)
$Ansible = @{Changed = $false; CheckMode = $false; Result = @{} }
& (Join-Path $RolePath 'files/2019/volumes_2019.ps1')
if ($Ansible.Changed -or $Ansible.Result.compliant) { throw 'Read-only mixed-volume assessment must report the actual failures' }
$observed = @($Ansible.Result.observed)
if ($observed.Count -ne 7) { throw 'A local volume was omitted or nonlocal media was included' }
$failed = @($observed | Where-Object { -not $_.compliant } | ForEach-Object volume_id | Sort-Object)
if (($failed -join ',') -ne 'unknown,usb-fat') { throw 'Nonconforming removable/unknown volumes must not be ignored' }
if (@($observed | Where-Object excluded_system_partition).Count -ne 2) { throw 'Only proven system/recovery partitions are exempt' }
$volumeFixtures = @($volumeFixtures | Where-Object { $_.UniqueId -notin @('usb-fat', 'unknown') })
$Ansible = @{Changed = $false; CheckMode = $true; Result = @{} }
& (Join-Path $RolePath 'files/2019/volumes_2019.ps1')
if (-not $Ansible.Result.compliant -or $Ansible.Changed) {
    throw 'Source-permitted local filesystems and system-partition exemptions must pass without mutation'
}
Write-Output 'All-local-volume scope and source exemptions passed'
