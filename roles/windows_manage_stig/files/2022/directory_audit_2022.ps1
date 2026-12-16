[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254401', 'V-254402', 'V-254403', 'V-254404', 'V-254405', 'V-254406')][string]$RuleId,
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Test-StigAuditCoverage($Records, $Required) {
    $covered = 0
    foreach ($record in $Records) {
        if ($record.sid -ne $Required.sid -or ($record.flags -band $Required.flags) -ne $Required.flags) { continue }
        if ($record.object_type -ne [guid]::Empty.ToString() -and $record.object_type -ne $Required.object_type) { continue }
        $inheritanceMatches = $record.inherited_object_type -eq [guid]::Empty.ToString() -or
        $record.inherited_object_type -eq $Required.inherited_object_type
        $scopeMatches = switch ($Required.scope) {
            'None' { $record.scope -in @('None', 'All', 'SelfAndChildren') }
            'All' { $record.scope -eq 'All' -and $inheritanceMatches }
            'Descendents' { $record.scope -in @('All', 'Descendents') -and $inheritanceMatches }
            default { throw 'Unsupported source audit scope' }
        }
        if (-not $scopeMatches -and $Required.alternative_gpo_descendants) {
            $scopeMatches = $record.scope -in @('All', 'Descendents') -and
            $record.inherited_object_type -in @([guid]::Empty.ToString(), $Required.alternative_gpo_descendants)
        }
        if ($scopeMatches) { $covered = $covered -bor $record.rights }
    }
    return ($covered -band $Required.rights) -eq $Required.rights
}
function New-StigAuditRequirement([string]$Sid, [int]$Rights, [int]$Flags, [string]$Scope = 'None',
    [string]$ObjectType = '00000000-0000-0000-0000-000000000000', [string]$InheritedType = '00000000-0000-0000-0000-000000000000') {
    return @{ sid = $Sid; rights = $Rights; flags = $Flags; scope = $Scope; object_type = $ObjectType; inherited_object_type = $InheritedType }
}
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -notin @(4,
        5)) {
    throw 'Directory auditing controls require a native 2022 domain controller'
}
Import-Module ActiveDirectory
$server = $env:COMPUTERNAME
$domain = Get-ADDomain -Server $server
$schema = (Get-ADRootDSE -Server $server).SchemaNamingContext
$schemaIds = @{}
foreach ($name in @('gPLink', 'gPOptions', 'organizationalUnit', 'groupPolicyContainer')) {
    $objects = @(Get-ADObject -LDAPFilter "(lDAPDisplayName=$name)" -SearchBase $schema -Server $server -Properties schemaIDGUID)
    if ($objects.Count -ne 1) { throw 'A source audit property/class could not be resolved uniquely in this forest schema' }
    $schemaIds[$name] = (New-Object guid -ArgumentList (, $objects[0].schemaIDGUID)).ToString()
}
$policySearchBase = "CN=Policies,CN=System,$($domain.DistinguishedName)"
$targets = switch ($RuleId) {
    'V-254401' {
        @(Get-ADObject -LDAPFilter '(objectClass=groupPolicyContainer)' -SearchBase $policySearchBase -SearchScope OneLevel -Server $server)
    }
    'V-254402' { @(Get-ADObject -Identity $domain.DistinguishedName -Server $server) }
    'V-254403' { @(Get-ADObject -Identity ("CN=Infrastructure,$($domain.DistinguishedName)") -Server $server) }
    'V-254404' { @(Get-ADObject -Identity $domain.DomainControllersContainer -Server $server) }
    'V-254405' { @(Get-ADObject -Identity ("CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)") -Server $server) }
    'V-254406' { @(Get-ADObject -Identity ('CN=RID Manager$,CN=System,' + $domain.DistinguishedName) -Server $server) }
}
$targets = @($targets)
if ($targets.Count -eq 0) { throw 'The source audit object set is empty; absence is not a DC applicability exception' }
$everyone = 'S-1-1-0'
$full = [int][DirectoryServices.ActiveDirectoryRights]::GenericAll
$writeProperty = [int][DirectoryServices.ActiveDirectoryRights]::WriteProperty
$writeDacl = [int][DirectoryServices.ActiveDirectoryRights]::WriteDacl
$writeOwner = [int][DirectoryServices.ActiveDirectoryRights]::WriteOwner
$extended = [int][DirectoryServices.ActiveDirectoryRights]::ExtendedRight
$requirements = @()
$failureScope = if ($RuleId -in @('V-254401', 'V-254404')) { 'All' } else { 'None' }
$failure = New-StigAuditRequirement -Sid $everyone -Rights $full -Flags 2 -Scope $failureScope
if ($RuleId -eq 'V-254401') { $failure.alternative_gpo_descendants = $schemaIds.groupPolicyContainer }
$requirements += $failure
switch ($RuleId) {
    'V-254401' {
        $requirements += New-StigAuditRequirement -Sid $everyone -Rights ($writeProperty -bor
            $writeDacl) -Flags 1 -Scope 'Descendents' -ObjectType ([guid]::Empty.ToString()) -InheritedType $schemaIds.groupPolicyContainer
    }
    'V-254402' {
        $requirements += New-StigAuditRequirement -Sid ($domain.DomainSID.Value + '-513') -Rights $extended -Flags 1
        $requirements += New-StigAuditRequirement -Sid 'S-1-5-32-544' -Rights $extended -Flags 1
        $requirements += New-StigAuditRequirement -Sid $everyone -Rights ($writeProperty -bor $writeDacl -bor $writeOwner) -Flags 1
    }
    'V-254403' { $requirements += New-StigAuditRequirement -Sid $everyone -Rights ($writeProperty -bor $extended) -Flags 1 }
    'V-254404' {
        $modify = $writeProperty -bor $writeDacl -bor $writeOwner
        foreach ($name in @('CreateChild', 'DeleteChild', 'Self', 'DeleteTree', 'Delete')) {
            $modify = $modify -bor [int][Enum]::Parse([DirectoryServices.ActiveDirectoryRights], $name)
        }
        $requirements += New-StigAuditRequirement -Sid $everyone -Rights $modify -Flags 1
        $requirements += New-StigAuditRequirement -Sid $everyone -Rights $writeProperty -Flags 1 -Scope 'All'
    }
    'V-254405' { $requirements += New-StigAuditRequirement -Sid $everyone -Rights ($writeProperty -bor $writeDacl -bor $writeOwner) -Flags 1 }
    'V-254406' { $requirements += New-StigAuditRequirement -Sid $everyone -Rights ($writeProperty -bor $extended) -Flags 1 }
}
# The default GUI's two "blank" success entries audit writes of gPLink and
# gPOptions for OU descendants. Resolve their GUIDs from this actual schema,
# instead of treating an unreadable summary label as an empty audit mask.
$propertyScope = if ($RuleId -eq 'V-254402') { 'All' } else { 'Descendents' }
foreach ($name in @('gPLink', 'gPOptions')) {
    $propertyRequirement = @{
        Sid = $everyone
        Rights = $writeProperty
        Flags = 1
        Scope = $propertyScope
        ObjectType = $schemaIds[$name]
        InheritedType = $schemaIds.organizationalUnit
    }
    $requirements += New-StigAuditRequirement @propertyRequirement
}
$observed = @()
foreach ($target in $targets | Sort-Object DistinguishedName) {
    $dn = $target.DistinguishedName
    $entry = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/$dn")
    try {
        $entry.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Sacl
        $acl = $entry.ObjectSecurity
        $records = @($acl.GetAuditRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object {
                @{
                    sid = $_.IdentityReference.Value; rights = [int]$_.ActiveDirectoryRights; flags = [int]$_.AuditFlags
                    scope = [string]$_.InheritanceType
                    object_type = $_.ObjectType.ToString()
                    inherited_object_type = $_.InheritedObjectType.ToString()
                }
            })
        $missing = @($requirements | Where-Object { -not (Test-StigAuditCoverage $records $_) })
        $observed += @{
            dn = $dn
            audits = @($records |
                    Sort-Object sid,
                    rights,
                    flags,
                    object_type,
                    scope)
            missing_requirements = $missing
            compliant = $missing.Count -eq 0
        }
        if ($Apply -and
            $missing.Count -gt 0 -and
            -not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($dn,
                'Add missing source audit coverage without granting access')) {
            foreach ($item in $missing) {
                $sid = New-Object Security.Principal.SecurityIdentifier($item.sid)
                $audit = New-Object DirectoryServices.ActiveDirectoryAuditRule($sid, [DirectoryServices.ActiveDirectoryRights]$item.rights,
                    [Security.AccessControl.AuditFlags]$item.flags, [guid]$item.object_type,
                    [DirectoryServices.ActiveDirectorySecurityInheritance]$item.scope, [guid]$item.inherited_object_type)
                $acl.AddAuditRule($audit)
            }
            $entry.ObjectSecurity = $acl
            $entry.CommitChanges()
            $Ansible.Changed = $true
        }
    }
    finally { $entry.Dispose() }
}
$Ansible.Result = @{ compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0; observed = $observed; requirements = $requirements }
