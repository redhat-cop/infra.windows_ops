[CmdletBinding()]
param([ValidateSet('uefi', 'secure_boot', 'guest', 'volumes')][string]$Probe)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
switch ($Probe) {
    'uefi' {
        $mode = [string](Get-ComputerInfo -Property BiosFirmwareType).BiosFirmwareType
        if ([string]::IsNullOrWhiteSpace($mode)) { throw 'Firmware query returned no evidence' }
        $Ansible.Result = @{ compliant = $mode -eq 'Uefi'; value = $mode }
    }
    'secure_boot' {
        try {
            $enabled = Confirm-SecureBootUEFI -ErrorAction Stop
            $Ansible.Result = @{ compliant = [bool]$enabled; value = [bool]$enabled }
        }
        catch {
            if ($_.FullyQualifiedErrorId -like 'CmdletNotSupported,*') {
                $Ansible.Result = @{ compliant = $false; value = 'Secure Boot is not supported on this platform' }
            }
            else { throw }
        }
    }
    'guest' {
        $dc = (Get-CimInstance Win32_ComputerSystem).DomainRole -in @(4, 5)
        if ($dc) {
            Import-Module ActiveDirectory
            $sid = (Get-ADDomain -Server $env:COMPUTERNAME).DomainSID.Value + '-501'
            $guests = @(Get-ADUser -Identity $sid -Server $env:COMPUTERNAME)
        }
        else { $guests = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -match '-501$' }) }
        if ($guests.Count -ne 1) { throw 'Could not uniquely identify the built-in Guest account by SID' }
        $Ansible.Result = @{
            compliant = -not $guests[0].Enabled
            value = [bool]$guests[0].Enabled
            account_name = $guests[0].Name
            sid = $guests[0].SID.Value
            domain_controller = $dc
        }

    }
    'volumes' {
        # Query the local provider, including volumes without drive letters.
        $volumes = @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_Volume -ErrorAction Stop |
                Where-Object { [int]$_.DriveType -notin @(4, 5) })
        if ($volumes.Count -eq 0) { throw 'No local-volume evidence returned' }
        $evidence = @()
        $bad = @()
        foreach ($volume in $volumes) {
            $allowed = $volume.FileSystem -in @('NTFS', 'ReFS', 'CSVFS', 'CSVFS_NTFS', 'CSVFS_ReFS')
            $excluded = $false
            if (-not $allowed) {
                $partition = @(Get-Partition -Volume $volume -ErrorAction Stop)
                if ($partition.Count -eq 0) { throw 'Could not establish applicability for a non-NTFS local volume' }
                $excluded = @($partition | Where-Object { $_.Type -notin @('Recovery', 'System') }).Count -eq 0
            }
            $entry = @{ volume = $volume.ObjectId; file_system = $volume.FileSystem; excluded_system_partition = $excluded }
            $evidence += $entry
            if (-not $allowed -and -not $excluded) { $bad += $entry }
        }
        $Ansible.Result = @{ compliant = $bad.Count -eq 0; value = $evidence }
    }
}
