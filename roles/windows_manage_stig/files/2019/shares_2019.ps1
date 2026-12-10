[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('shares',
                    'approval_reference') }).Count) {
    throw 'Share permissions require source-specific share approvals'
}
function Expand-StigFileRight([int]$Mask) {
    $unsigned = [BitConverter]::ToUInt32([BitConverter]::GetBytes($Mask), 0)
    $expanded = [long]($unsigned -band 0x0FFFFFFF)
    if ($unsigned -band 0x80000000L) { $expanded = $expanded -bor 0x120089 }
    if ($unsigned -band 0x40000000L) { $expanded = $expanded -bor 0x120116 }
    if ($unsigned -band 0x20000000L) { $expanded = $expanded -bor 0x1200A0 }
    if ($unsigned -band 0x10000000L) { $expanded = $expanded -bor 0x1F01FF }
    return $expanded
}
$approved = @{}
if ($null -ne $options.shares) {
    if ($options.shares -isnot [array] -or
        $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'A complete share list needs its data-owner approval reference'
    }
    foreach ($record in $options.shares) {
        if ($record -isnot [PSCustomObject] -or
            $record.name -isnot [string] -or
            [string]::IsNullOrWhiteSpace($record.name) -or
            $approved.ContainsKey($record.name) -or
            $record.path -isnot [string] -or
            -not [IO.Path]::IsPathRooted($record.path) -or
            $record.principals -isnot [array] -or
            $record.principals.Count -eq 0 -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('name',
                            'path',
                            'principals') }).Count) {
            throw 'Each approved share needs its unique name, exact path and permitted SID/right bounds'
        }
        $sids = @{}
        foreach ($principal in $record.principals) {
            if ($principal -isnot [PSCustomObject] -or
                $principal.sid -isnot [string] -or
                $principal.sid -notmatch '^S-1-' -or
                $sids.ContainsKey($principal.sid) -or
                $principal.share_right -notin @('Read', 'Change', 'Full') -or $principal.ntfs_rights -isnot [array] -or $principal.ntfs_rights.Count -eq 0 -or
                @($principal.PSObject.Properties |
                        Where-Object {
                            $_.Name -notin @('sid',
                                'share_right',
                                'ntfs_rights') }).Count) {
                throw 'A share principal needs exact SID, share right and native NTFS rights'
            }
            $sid = New-Object Security.Principal.SecurityIdentifier($principal.sid)
            $null = $sid.Translate([Security.Principal.NTAccount])
            $rights = [Security.AccessControl.FileSystemRights]0
            foreach ($right in $principal.ntfs_rights) {
                if ($right -isnot [string] -or
                    $right -notmatch '^[A-Za-z]+$' -or
                    -not [Enum]::IsDefined([Security.AccessControl.FileSystemRights],
                        $right)) {
                    throw 'Use literal native FileSystemRights names'
                }
                $rights = $rights -bor [Security.AccessControl.FileSystemRights]$right
            }
            $sids[$principal.sid] = @{ share = $principal.share_right; mask = ([int]$rights -bor [int][Security.AccessControl.FileSystemRights]::Synchronize) }
        }
        $approved[$record.name] = @{ path = [IO.Path]::GetFullPath($record.path).TrimEnd('\'); sids = $sids }
    }
}
$shares = @(Get-SmbShare | Where-Object { -not $_.Special })
$observed = @()
$pending = @()
foreach ($share in $shares) {
    if (-not $approved.ContainsKey($share.Name)) { $pending += $share.Name; continue }
    $record = $approved[$share.Name]
    if ([IO.Path]::GetFullPath($share.Path).TrimEnd('\') -ine $record.path) { throw 'The approved share path no longer matches the actual share' }
    $item = Get-Item -LiteralPath $share.Path -Force
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Share root redirection needs an approved backend' }
    $shareBad = @()
    $grantsPrepared = $false
    $currentPermissions = @(Get-SmbShareAccess -Name $share.Name)
    foreach ($ace in $currentPermissions) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = (New-Object Security.Principal.NTAccount($ace.AccountName)).Translate([Security.Principal.SecurityIdentifier]).Value
        $rank = @{ Read = 1; Change = 2; Full = 3 }
        $ok = $record.sids.ContainsKey($sid) -and $rank[[string]$ace.AccessRight] -le $rank[$record.sids[$sid].share]
        if ($ok) { continue }
        $shareBad += $sid
        if ($Apply) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($share.Name, 'Restrict reviewed SMB allow permissions')) {
                if (-not $grantsPrepared) {
                    # Preserve approved access before revoking a broad grant.
                    foreach ($approvedSid in $record.sids.Keys) {
                        $account = (New-Object Security.Principal.SecurityIdentifier($approvedSid)).Translate([Security.Principal.NTAccount]).Value
                        $existing = @($currentPermissions | Where-Object { $_.AccountName -ieq $account -and $_.AccessControlType -eq 'Allow' })
                        if ($existing.Count -eq 0) {
                            Grant-SmbShareAccess -Name $share.Name -AccountName $account -AccessRight $record.sids[$approvedSid].share -Force | Out-Null
                        }
                    }
                    $grantsPrepared = $true
                }
                Revoke-SmbShareAccess -Name $share.Name -AccountName $ace.AccountName -Force | Out-Null
                if ($record.sids.ContainsKey($sid)) {
                    Grant-SmbShareAccess -Name $share.Name -AccountName $ace.AccountName -AccessRight $record.sids[$sid].share -Force |
                        Out-Null
                }
            }
        }
    }
    $acl = Get-Acl -LiteralPath $share.Path
    $ntfsBad = @()
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow') { continue }
        $sid = $ace.IdentityReference.Value
        # SYSTEM/Administrators are approved explicitly too; no implicit broad exception.
        $allowed = if ($record.sids.ContainsKey($sid)) { $record.sids[$sid].mask } else { 0 }
        $mask = Expand-StigFileRight -Mask ([int]$ace.FileSystemRights)
        if (($mask -band (-bnot $allowed)) -eq 0) { continue }
        $ntfsBad += $sid
    }
    if ($ntfsBad.Count -gt 0 -and $Apply) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($share.Path,
                'Restrict reviewed NTFS allow permissions, retaining owner, SACL and deny entries')) {
            # Copy inherited entries before narrowing only this share root.
            $acl.SetAccessRuleProtection($true, $true)
            # .NET retains inherited ACE flags in memory until persistence; its
            # removal API ignores those entries. Materialize the protected copy
            # before narrowing, without an intermediate permissive disk write.
            $descriptor = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
            foreach ($entry in $descriptor.DiscretionaryAcl) {
                $entry.AceFlags = [Security.AccessControl.AceFlags]([int]$entry.AceFlags -band 0xEF)
            }
            $binary = New-Object byte[] $descriptor.BinaryLength
            $descriptor.GetBinaryForm($binary, 0)
            $acl.SetSecurityDescriptorBinaryForm($binary, [Security.AccessControl.AccessControlSections]::Access)
            foreach ($ace in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                if ($ace.AccessControlType -ne 'Allow') { continue }
                $sid = $ace.IdentityReference.Value
                $allowed = if ($record.sids.ContainsKey($sid)) { $record.sids[$sid].mask } else { 0 }
                $mask = Expand-StigFileRight -Mask ([int]$ace.FileSystemRights)
                if (($mask -band (-bnot $allowed)) -eq 0) { continue }
                $acl.RemoveAccessRuleSpecific($ace)
                $retained = $mask -band $allowed
                if ($retained -ne 0) {
                    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($ace.IdentityReference,
                                $retained,
                                $ace.InheritanceFlags,
                                $ace.PropagationFlags,
                                'Allow')))
                }
            }
            Set-Acl -LiteralPath $share.Path -AclObject $acl
        }
    }
    $observed += @{
        name = $share.Name
        path = $share.Path
        excessive_share_sids = $shareBad
        excessive_ntfs_sids = $ntfsBad
        compliant = $shareBad.Count -eq 0 -and
        $ntfsBad.Count -eq 0
    }
}
$Ansible.Result = @{
    assessment_complete = $pending.Count -eq 0
    applicable = $shares.Count -gt 0
    observed = $observed
    pending = $pending
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
