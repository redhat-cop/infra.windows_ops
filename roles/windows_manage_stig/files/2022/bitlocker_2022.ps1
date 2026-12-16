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
                            'maintenance_reference', 'temporary_drive_letter', 'not_required_reason', 'exception_approval_reference') }).Count) {
            throw 'Each volume needs a unique native volume ID and explicit required boolean'
        }
        $records[$record.volume_id] = $record
    }
}
$available = $null -ne (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)
$volumes = @(Get-Volume | Where-Object { [string]$_.DriveType -notin @('4', '5', 'Remote', 'CD-ROM', 'CDROM') })
if ($volumes.Count -eq 0) { throw 'No fixed-volume applicability inventory returned' }
$pending = @()
$observed = @()
$applicable = $false
foreach ($volume in $volumes) {
    if (-not $records.ContainsKey($volume.UniqueId)) { $pending += $volume.UniqueId; continue }
    $record = $records[$volume.UniqueId]
    if (-not $record.required -and
 ([string]::IsNullOrWhiteSpace($record.not_required_reason) -or
        [string]::IsNullOrWhiteSpace($record.exception_approval_reference))) {
        throw ('Document the actual owner-approved physical/data classification or external-encryption reason ' +
            'before excluding a volume')
    }
    if (-not $record.required) { $observed += @{ volume_id = $volume.UniqueId; required = $false; compliant = $true }; continue }
    $applicable = $true
    if (-not $available) { $pending += 'BitLocker tooling is unavailable; approved feature installation/reboot is required'; continue }
    if ($volume.FileSystem -notin @('NTFS', 'ReFS')) {
        $pending += 'Migrate the approved persistent-data volume to NTFS/ReFS, or use its source-permitted approved external encryption workflow'
        continue
    }
    $mount = if ($volume.DriveLetter) { [string]$volume.DriveLetter + ':' } else { '' }
    if ($mount) { $state = Get-BitLockerVolume -MountPoint $mount }
    else {
        # Independent native read for hidden/mounted data volumes; no drive
        # letter is assigned during audit or check mode.
        $native = @(Get-CimInstance -Namespace 'root\CIMV2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume |
                Where-Object { $_.DeviceID -ieq $volume.UniqueId -or $_.DeviceID -ieq $volume.Path })
        if ($native.Count -ne 1) { throw 'Unlettered BitLocker volume identity is not unique' }
        $conversion = Invoke-CimMethod -InputObject $native[0] -MethodName GetConversionStatus
        $protection = Invoke-CimMethod -InputObject $native[0] -MethodName GetProtectionStatus
        $method = Invoke-CimMethod -InputObject $native[0] -MethodName GetEncryptionMethod
        $protectorIds = Invoke-CimMethod -InputObject $native[0] -MethodName GetKeyProtectors -Arguments @{ KeyProtectorType = 0 }
        $notActivated = $protectorIds.ReturnValue -eq [uint32]2150694920 -and $conversion.ConversionStatus -eq 0 -and
        $protection.ProtectionStatus -eq 0 -and $method.EncryptionMethod -eq 0
        if ($conversion.ReturnValue -ne 0 -or
            $protection.ReturnValue -ne 0 -or
            $method.ReturnValue -ne 0 -or ($protectorIds.ReturnValue -ne 0 -and -not $notActivated)) {
            throw 'Native unlettered-volume encryption assessment failed'
        }
        $states = @{
            0 = 'FullyDecrypted'
            1 = 'FullyEncrypted'
            2 = 'EncryptionInProgress'
            3 = 'DecryptionInProgress'
            4 = 'EncryptionPaused'
            5 = 'DecryptionPaused'
        }
        $methods = @{
            0 = 'None'
            1 = 'Aes128Diffuser'
            2 = 'Aes256Diffuser'
            3 = 'Aes128'
            4 = 'Aes256'
            5 = 'HardwareEncryption'
            6 = 'XtsAes128'
            7 = 'XtsAes256'
        }
        $protectors = @(foreach ($id in $(if ($notActivated) { @() } else { $protectorIds.VolumeKeyProtectorID })) {
                $type = Invoke-CimMethod -InputObject $native[0] -MethodName GetKeyProtectorType -Arguments @{ VolumeKeyProtectorID = $id }
                if ($type.ReturnValue -ne 0) { throw 'Native key-protector metadata assessment failed' }
                [PSCustomObject]@{ KeyProtectorId = $id; KeyProtectorType = [string]$type.KeyProtectorType }
            })
        $state = [PSCustomObject]@{
            VolumeStatus = $states[[int]$conversion.ConversionStatus]
            ProtectionStatus = if ($protection.ProtectionStatus -eq 1) {
                'On'
            }
            else {
                'Off'
            }
            EncryptionMethod = $methods[[int]$method.EncryptionMethod]
            EncryptionPercentage = $conversion.EncryptionPercentage
            KeyProtector = $protectors
        }
    }
    $approvedMethod = $state.EncryptionMethod -in @('Aes128', 'Aes256', 'XtsAes128', 'XtsAes256')
    $ok = $state.VolumeStatus -eq 'FullyEncrypted' -and $state.ProtectionStatus -eq 'On' -and $approvedMethod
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
        if ($Ansible.CheckMode) {
            $pending += 'Apply mode must verify recovery escrow through a temporary SMB mapping that requires encryption'
            continue
        }
        $server = $record.escrow_path.Split('\')[2]
        $share = $record.escrow_path.Split('\')[3]
        $localAddresses = @(Get-NetIPAddress | ForEach-Object IPAddress)
        if ($server -in @('.',
                'localhost',
                $env:COMPUTERNAME) -or
            @([Net.Dns]::GetHostAddresses($server) |
                    Where-Object {
                        $_.ToString() -in $localAddresses -or
                        [Net.IPAddress]::IsLoopback($_) }).Count) {
            throw 'Recovery escrow must be off this computer'
        }
        # Use an owned devicename so an unrelated mapping is never altered and
        # RequirePrivacy continues to prohibit plaintext after reconnects.
        $sharePath = '\\' + $server + '\' + $share
        $used = @((Get-PSDrive -PSProvider FileSystem).Name) + @(Get-SmbMapping | ForEach-Object {
                if ($_.LocalPath) { $_.LocalPath.TrimEnd(':') }
            })
        $drive = $null
        foreach ($code in 90..68) {
            if ([string][char]$code -notin $used) { $drive = [string][char]$code + ':'; break }
        }
        if (-not $drive) { throw 'Recovery verification needs an unused temporary SMB drive letter' }
        $mapped = $false
        try {
            if (-not $PSCmdlet.ShouldProcess($sharePath, 'Open a temporary SMB mapping requiring encryption')) {
                $pending += 'Recovery escrow was not verified'; continue
            }
            $null = New-SmbMapping -LocalPath $drive -RemotePath $sharePath -Persistent $false -RequirePrivacy $true
            $mapped = $true
            $connections = @(Get-SmbConnection | Where-Object { $_.ServerName -ieq $server -and $_.ShareName -ieq $share })
            if ($connections.Count -eq 0 -or @($connections | Where-Object { -not $_.Encrypted }).Count) {
                throw 'Remote recovery escrow access must use SMB encryption'
            }
            $escrowFile = $drive + $record.escrow_path.Substring($sharePath.Length)
            $acl = Get-Acl -LiteralPath $escrowFile
            if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $record.recovery_sids) {
                throw 'The recovery escrow owner is not approved'
            }
            foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
                if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $record.recovery_sids) {
                    throw 'The recovery escrow permits an unapproved reader'
                }
            }
            if ((Get-Content -LiteralPath $escrowFile -Raw).Trim() -cne $password) {
                throw 'The remote escrow does not contain the selected recovery secret'
            }
        }
        finally {
            if ($mapped) { Remove-SmbMapping -LocalPath $drive -Force -Confirm:$false | Out-Null }
        }
        if ($state.VolumeStatus -ne 'FullyDecrypted' -and
            -not $approvedMethod) {
            throw 'Changing an existing encryption algorithm needs a separate approved decrypt/re-encrypt workflow'
        }
        $temporaryAccess = $null
        try {
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($volume.UniqueId,
                    'Enable approved software encryption after independent off-host recovery verification')) {
                if (-not $mount) {
                    if ($record.temporary_drive_letter -isnot [string] -or
                        $record.temporary_drive_letter -notmatch '^[D-Z]$') {
                        throw 'Approve an unused temporary data-volume drive letter for unlettered encryption operations'
                    }
                    $letter = $record.temporary_drive_letter
                    if ($letter -in @(Get-Volume |
                                ForEach-Object DriveLetter) -or
 (Test-Path -LiteralPath ($letter + ':'))) {
                        throw 'The approved temporary letter is already in use'
                    }
                    $partition = @(Get-Partition -Volume $volume)
                    if ($partition.Count -ne 1 -or
                        $partition[0].IsBoot -or
                        $partition[0].IsSystem) {
                        throw 'Assign a temporary letter only to the exact approved nonboot data partition'
                    }
                    $mount = $letter + ':'
                    $null = $partition[0] | Add-PartitionAccessPath -AccessPath ($mount + '')
                    $temporaryAccess = $partition[0]
                    $state = Get-BitLockerVolume -MountPoint $mount
                }
                $recovery = @($state.KeyProtector |
                        Where-Object {
                            $_.KeyProtectorType -eq 'RecoveryPassword' -and
                            $_.RecoveryPassword -ceq $password })
                if ($recovery.Count -eq 0) {
                    Add-BitLockerKeyProtector -MountPoint $mount -RecoveryPasswordProtector -RecoveryPassword $password |
                        Out-Null
                    $Ansible.Changed = $true
                }
                if ($state.VolumeStatus -eq 'FullyDecrypted') {
                    if ($mount -ieq $env:SystemDrive) {
                        $tpm = Get-Tpm
                        if (-not $tpm.TpmPresent -or
                            -not $tpm.TpmReady) {
                            throw 'OS-volume encryption requires a ready TPM and approved boot/recovery handling'
                        }
                        Enable-BitLocker -MountPoint $mount -EncryptionMethod XtsAes256 -TpmProtector | Out-Null
                    }
                    else {
                        Enable-BitLocker -MountPoint $mount -EncryptionMethod XtsAes256 -RecoveryPasswordProtector -RecoveryPassword $password |
                            Out-Null
                    }
                    $Ansible.Changed = $true
                }
                elseif ($state.VolumeStatus -eq 'FullyEncrypted' -and
                    $state.ProtectionStatus -eq 'Off') {
                    Resume-BitLocker -MountPoint $mount |
                        Out-Null
                    $Ansible.Changed = $true
                }
            }

        }
        finally {
            if ($null -ne $temporaryAccess) { $null = $temporaryAccess | Remove-PartitionAccessPath -AccessPath ($mount + '') }
        }
    }
    $observed += @{
        volume_id = $volume.UniqueId
        required = $true
        volume_status = [string]$state.VolumeStatus
        protection = [string]$state.ProtectionStatus
        method = [string]$state.EncryptionMethod
        percentage = $state.EncryptionPercentage
        key_protectors = @($state.KeyProtector | Where-Object { $null -ne $_ } | ForEach-Object {
                @{ id = [string]$_.KeyProtectorId; type = [string]$_.KeyProtectorType }
            } | Sort-Object { $_.id }, { $_.type })
        compliant = $ok
    }
}
foreach ($id in $records.Keys) {
    if ($id -notin @($volumes.UniqueId)) {
        throw 'The data-owner inventory references a missing or unsupported volume'
    }
}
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
