[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [string]$RecoverySecretsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$secrets = ConvertFrom-Json -InputObject $RecoverySecretsJson
if ($options -isnot [PSCustomObject] -or $secrets -isnot [PSCustomObject] -or
    @($options.PSObject.Properties | Where-Object { $_.Name -notin @('volumes', 'data_owner_reference', 'install_feature') }).Count -or
    ($null -ne $options.install_feature -and
    $options.install_feature -isnot [bool])) {
    throw 'Data-at-rest options need typed volume decisions and secret-store recovery inputs'
}
$records = @{}
$configured = $null -ne $options.volumes
if ($configured) {
    if ($options.volumes -isnot [array] -or
        $options.data_owner_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.data_owner_reference)) {
        throw 'Data-at-rest applicability requires a data-owner volume inventory'
    }
    foreach ($record in $options.volumes) {
        if ($record -isnot [PSCustomObject] -or
            $record.volume_id -isnot [string] -or
            $records.ContainsKey($record.volume_id) -or
            $record.required -isnot [bool] -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('volume_id',
                            'required',
                            'escrow_path',
                            'recovery_sids',
                            'recovery_reference',
                            'maintenance_reference') }).Count) {
            throw 'Each volume needs a unique native volume ID and explicit required boolean'
        }
        $records[$record.volume_id] = $record
    }
}
$available = $null -ne (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)
$volumes = @(Get-Volume | Where-Object DriveType -EQ Fixed)
if ($volumes.Count -eq 0) { throw 'No fixed-volume applicability inventory returned' }
$pending = @()
$observed = @()
$applicable = $false
foreach ($volume in $volumes) {
    if (-not $records.ContainsKey($volume.UniqueId)) { $pending += $volume.UniqueId; continue }
    $record = $records[$volume.UniqueId]
    if (-not $record.required) { $observed += @{ volume_id = $volume.UniqueId; required = $false; compliant = $true }; continue }
    $applicable = $true
    if (-not $available) { $pending += 'BitLocker tooling is unavailable; approved feature installation/reboot is required'; continue }
    if (-not $volume.DriveLetter -or
        $volume.FileSystem -ne 'NTFS') {
        $pending += 'The native encryption backend currently supports lettered NTFS volumes only'
        continue
    }
    $mount = [string]$volume.DriveLetter + ':'
    $state = Get-BitLockerVolume -MountPoint $mount
    $ok = $state.VolumeStatus -eq 'FullyEncrypted' -and $state.ProtectionStatus -eq 'On' -and $state.EncryptionMethod -eq 'XtsAes256'
    if (-not $ok -and $Apply) {
        $secret = $secrets.PSObject.Properties[$volume.UniqueId]
        if ($null -eq $secret) { $pending += 'Encryption requires an approved recoverable key already held in the remote escrow'; continue }
        $password = $secret.Value
        if ($password -isnot [string] -or $password -notmatch '^\d{6}(-\d{6}){7}$' -or
            @($password.Split('-') | Where-Object { [int]$_ -gt 720885 -or [int]$_ % 11 -ne 0 }).Count -gt 0 -or
            $record.escrow_path -isnot [string] -or $record.escrow_path -notmatch '^\\\\[^\\]+\\[^\\]+\\.+' -or
            $record.recovery_sids -isnot [array] -or $record.recovery_sids.Count -eq 0 -or
            $record.recovery_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($record.recovery_reference) -or
            $record.maintenance_reference -isnot [string] -or
            [string]::IsNullOrWhiteSpace($record.maintenance_reference)) {
            throw ('Encryption needs a valid recovery password, remote escrow path, permitted recovery SIDs and ' +
                'recovery/maintenance approvals')
        }
        $server = $record.escrow_path.Split('\')[2]
        $share = $record.escrow_path.Split('\')[3]
        $localAddresses = @(Get-NetIPAddress | ForEach-Object { $_.IPAddress })
        if ($server -in @('.',
                'localhost',
                $env:COMPUTERNAME) -or
            @([Net.Dns]::GetHostAddresses($server) |
                    Where-Object {
                        $_.ToString() -in $localAddresses -or
                        [Net.IPAddress]::IsLoopback($_) }).Count) {
            throw 'Recovery escrow must be off this computer'
        }
        if ((Get-Content -LiteralPath $record.escrow_path -Raw).Trim() -cne $password) {
            throw 'The remote escrow does not contain the selected recovery secret'
        }
        $connections = @(Get-SmbConnection | Where-Object { $_.ServerName -ieq $server -and $_.ShareName -ieq $share })
        if ($connections.Count -eq 0 -or
            @($connections |
                    Where-Object {
                        -not $_.Encrypted }).Count -gt 0) {
            throw 'Remote recovery escrow access must use SMB encryption'
        }
        $acl = Get-Acl -LiteralPath $record.escrow_path
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $record.recovery_sids) { throw 'The recovery escrow owner is not approved' }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and
                $ace.IdentityReference.Value -notin $record.recovery_sids) {
                throw 'The recovery escrow permits an unapproved reader'
            }
        }
        if ($state.VolumeStatus -ne 'FullyDecrypted' -and
            $state.EncryptionMethod -ne 'XtsAes256') {
            throw 'Changing an existing encryption algorithm needs a separate approved decrypt/re-encrypt workflow'
        }
        $recovery = @($state.KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' -and $_.RecoveryPassword -ceq $password })
        $needsEnable = $state.VolumeStatus -eq 'FullyDecrypted'
        $needsResume = $state.VolumeStatus -eq 'FullyEncrypted' -and $state.ProtectionStatus -eq 'Off'
        $needsChange = $recovery.Count -eq 0 -or $needsEnable -or $needsResume
        if ($Ansible.CheckMode) { $Ansible.Changed = $Ansible.Changed -or $needsChange }
        elseif ($needsChange -and
            $PSCmdlet.ShouldProcess($volume.UniqueId,
                'Enable approved software encryption after independent off-host recovery verification')) {
            if ($recovery.Count -eq 0) {
                Add-BitLockerKeyProtector -MountPoint $mount -RecoveryPasswordProtector -RecoveryPassword $password | Out-Null
                $Ansible.Changed = $true
            }
            if ($needsEnable) {
                if ($mount -ieq $env:SystemDrive) {
                    $tpm = Get-Tpm
                    if (-not $tpm.TpmPresent -or -not $tpm.TpmReady) { throw 'OS-volume encryption requires a ready TPM and approved boot/recovery handling' }
                    Enable-BitLocker -MountPoint $mount -EncryptionMethod XtsAes256 -TpmProtector | Out-Null
                }
                else { Enable-BitLocker -MountPoint $mount -EncryptionMethod XtsAes256 -RecoveryPasswordProtector -RecoveryPassword $password | Out-Null }
                $Ansible.Changed = $true
            }
            elseif ($needsResume) {
                Resume-BitLocker -MountPoint $mount | Out-Null
                $Ansible.Changed = $true
            }
        }
    }
    $observed += @{
        volume_id = $volume.UniqueId
        required = $true
        volume_status = [string]$state.VolumeStatus
        protection = [string]$state.ProtectionStatus
        method = [string]$state.EncryptionMethod
        percentage = $state.EncryptionPercentage
        compliant = $ok
    }
}
foreach ($id in $records.Keys) { if ($id -notin @($volumes.UniqueId)) { throw 'The data-owner inventory references a missing or unsupported volume' } }
$Ansible.Result = @{
    assessment_complete = $configured -and
    $pending.Count -eq 0
    applicable = $applicable
    observed = $observed
    pending = $pending
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
    feature_available = $available
}
