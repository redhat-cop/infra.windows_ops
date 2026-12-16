[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [bool]$Apply = $false)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -ne 'samples' }).Count) {
    throw 'Registry ACL options accept additional source samples only'
}
function Expand-StigRegistryRight([int]$Mask) {
    $unsigned = [BitConverter]::ToUInt32([BitConverter]::GetBytes($Mask), 0)
    $expanded = [long]($unsigned -band 0x0FFFFFFF)
    if ($unsigned -band 0x80000000L) { $expanded = $expanded -bor 0x20019 }
    if ($unsigned -band 0x40000000L) { $expanded = $expanded -bor 0x20006 }
    if ($unsigned -band 0x20000000L) { $expanded = $expanded -bor 0x20019 }
    if ($unsigned -band 0x10000000L) { $expanded = $expanded -bor 0xF003F }
    return $expanded
}
$targets = @(
    @{ name = 'SECURITY'; baseline = $null },
    @{ name = 'SOFTWARE'; baseline = $null },
    @{ name = 'SYSTEM'; baseline = $null }
)
if ($null -ne $options.samples) {
    if ($options.samples -isnot [array]) { throw 'Registry samples must be a list of key/default_sddl/baseline_reference mappings' }
    foreach ($sample in $options.samples) {
        if ($sample -isnot [PSCustomObject] -or
 (@($sample.PSObject.Properties.Name |
                    Sort-Object) -join ',') -ne 'baseline_reference,default_sddl,key' -or
            $sample.key -isnot [string] -or $sample.key -notmatch '^(SECURITY|SOFTWARE|SYSTEM)\\[^\r\n\x00]+$' -or
            $sample.default_sddl -isnot [string] -or
            $sample.baseline_reference -isnot [string] -or
            [string]::IsNullOrWhiteSpace($sample.baseline_reference)) {
            throw 'Sample only descendants of the three source hives with an approved vendor/default descriptor reference'
        }
        $baseline = New-Object Security.AccessControl.RegistrySecurity
        $baseline.SetSecurityDescriptorSddlForm($sample.default_sddl, [Security.AccessControl.AccessControlSections]::Access)
        $raw = New-Object Security.AccessControl.RawSecurityDescriptor($baseline.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $raw.DiscretionaryAcl) { throw 'A sample baseline cannot be an unrestricted null DACL' }
        $targets += @{ name = $sample.key; baseline = $baseline }
    }
    if (@($targets.name | Sort-Object -Unique).Count -ne $targets.Count) { throw 'Duplicate registry target' }
}
$read = [int][Security.AccessControl.RegistryRights]::ReadKey
$full = [int][Security.AccessControl.RegistryRights]::FullControl
function Get-StigRegistryLimit($Target, [string]$Sid, [int]$Scope) {
    if ($null -ne $Target.baseline) {
        $allowed = 0
        foreach ($baseline in $Target.baseline.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($baseline.AccessControlType -ne 'Allow' -or $baseline.IdentityReference.Value -ne $Sid) { continue }
            $applies = if ($Scope -eq 0) { -not ($baseline.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) }
            else {
                ($baseline.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit) -and
                    ($Scope -ne 2 -or -not ($baseline.PropagationFlags -band [Security.AccessControl.PropagationFlags]::NoPropagateInherit))
            }
            if ($applies) { $allowed = $allowed -bor (Expand-StigRegistryRight ([int]$baseline.RegistryRights)) }
        }
        return $allowed
    }
    if ($Target.name -eq 'SECURITY') {
        if ($Sid -eq 'S-1-5-18') { return $full }
        # Native 2022 SECURITY special access is READ_CONTROL | WRITE_DAC
        # (RCWD), not ReadKey and not Full Control.
        if ($Sid -eq 'S-1-5-32-544') { return 0x60000 }
        return 0
    }
    if ($Sid -in @('S-1-5-18', 'S-1-5-32-544')) { return $full }
    if ($Sid -eq 'S-1-3-0') {
        if ($Target.name -eq 'SYSTEM' -and $Scope -eq 0) { return 0 }
        return $full
    }
    return $read
}
$observed = @()
foreach ($target in $targets) {
    $access = [Security.AccessControl.RegistryRights]::ReadPermissions
    if ($Apply -and -not $Ansible.CheckMode) { $access = $access -bor [Security.AccessControl.RegistryRights]::ChangePermissions }
    # Request READ_CONTROL explicitly. Opening SECURITY with the default
    # ReadKey permission would require protected hive-data access unnecessarily.
    $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($target.name, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, $access)
    if ($null -eq $key) { throw 'A source registry target is absent or unreadable' }
    try {
        $acl = $key.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
        $raw = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $raw.DiscretionaryAcl) { throw 'A source registry key has an unrestricted null DACL' }
        $rules = @()
        $violations = @()
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            $sid = $ace.IdentityReference.Value
            $mask = Expand-StigRegistryRight ([int]$ace.RegistryRights)
            $scopes = @()
            if (-not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { $scopes += 0 }
            if ($ace.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit) {
                $scopes += 1
                if (-not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::NoPropagateInherit)) { $scopes += 2 }
            }
            $bad = $false
            foreach ($scope in $scopes) {
                if (($mask -band (-bnot (Get-StigRegistryLimit -Target $target -Sid $sid -Scope $scope))) -ne 0) {
                    $bad = $true
                }
            }
            $bad = $bad -and $ace.AccessControlType -eq 'Allow'
            $rules += @{
                sid = $sid
                rights = [int]$ace.RegistryRights
                type = [string]$ace.AccessControlType
                inheritance = [int]$ace.InheritanceFlags
                propagation = [int]$ace.PropagationFlags
                excessive = $bad
            }
            if ($bad) { $violations += @{ ace = $ace; mask = $mask; scopes = $scopes } }
        }
        $observed += @{
            key = $target.name
            rules = @($rules |
                    Sort-Object sid,
                    rights,
                    type,
                    inheritance,
                    propagation)
            compliant = $violations.Count -eq 0
        }
        if ($Apply -and
            $violations.Count -gt 0 -and
            -not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($target.name,
                'Restrict source registry ACLs without changing values, owner or SACL')) {
            if (@($violations | Where-Object { $_.ace.IsInherited }).Count) { $acl.SetAccessRuleProtection($true, $true) }
            foreach ($violation in $violations) {
                $bad = $violation.ace
                foreach ($copy in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                    if ($copy.IdentityReference -eq $bad.IdentityReference -and
                        $copy.RegistryRights -eq $bad.RegistryRights -and
                        $copy.AccessControlType -eq 'Allow' -and
                        $copy.InheritanceFlags -eq $bad.InheritanceFlags -and
                        $copy.PropagationFlags -eq $bad.PropagationFlags) {
                        $acl.RemoveAccessRuleSpecific($copy)
                    }
                }
                foreach ($scope in @($violation.scopes | Where-Object { $_ -ne 1 -or 2 -notin $violation.scopes })) {
                    $limit = Get-StigRegistryLimit -Target $target -Sid $bad.IdentityReference.Value -Scope $scope
                    if ($scope -eq 2) { $limit = $limit -band (Get-StigRegistryLimit -Target $target -Sid $bad.IdentityReference.Value -Scope 1) }
                    $retained = $violation.mask -band $limit
                    if ($retained -eq 0) { continue }
                    $inheritance = if ($scope -eq 0) { 'None' } else { 'ContainerInherit' }
                    $propagation = if ($scope -eq 0) {
                        [Security.AccessControl.PropagationFlags]::None
                    }
                    else {
                        [Security.AccessControl.PropagationFlags]::InheritOnly
                    }
                    if ($scope -eq 1) { $propagation = $propagation -bor [Security.AccessControl.PropagationFlags]::NoPropagateInherit }
                    $replacement = New-Object Security.AccessControl.RegistryAccessRule($bad.IdentityReference,
                        [Security.AccessControl.RegistryRights]$retained,
                        $inheritance,
                        $propagation,
                        'Allow')
                    $acl.AddAccessRule($replacement)
                }
            }
            $key.SetAccessControl($acl)
            $Ansible.Changed = $true
        }
    }
    finally { $key.Dispose() }
}
$Ansible.Result = @{ compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0; observed = $observed }
