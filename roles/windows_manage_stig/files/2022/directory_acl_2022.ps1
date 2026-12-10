[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254393', 'V-254394', 'V-254395')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'Directory ACL controls require a 2022 domain controller' }
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('delegations',
                    'exchange_review_reference') }).Count) {
    throw 'Directory ACL options accept exact source-permitted delegations and the Exchange review reference only'
}
Import-Module ActiveDirectory
$server = $env:COMPUTERNAME
$domain = Get-ADDomain -Server $server
$forest = Get-ADForest -Server $server
$rootDomain = if ($forest.RootDomain -ieq $domain.DNSRoot) { $domain } else { Get-ADDomain -Server $forest.RootDomain }
$domainSid = $domain.DomainSID.Value
$rootSid = $rootDomain.DomainSID.Value
$common = @('S-1-5-18', 'S-1-3-0', "$domainSid-512", "$rootSid-519", 'S-1-5-9')
$privileged = if ($RuleId -eq 'V-254393') { $common } else {
    $common + @('S-1-5-10', 'S-1-5-32-544', "$domainSid-526", "$rootSid-527")
}
$policySearchBase = "CN=Policies,CN=System,$($domain.DistinguishedName)"
$targets = if ($RuleId -eq 'V-254393') {
    @(Get-ADObject -LDAPFilter '(objectClass=groupPolicyContainer)' -SearchBase $policySearchBase -SearchScope OneLevel -Server $server)
}
elseif ($RuleId -eq 'V-254394') { @(Get-ADObject -Identity $domain.DomainControllersContainer -Server $server) }
else { @(Get-ADOrganizationalUnit -Filter * -Server $server | Where-Object DistinguishedName -NE $domain.DomainControllersContainer) }
if ($RuleId -ne 'V-254395' -and $targets.Count -eq 0) { throw 'Expected GPO/DC-OU security targets were not found' }
$exchangePresent = $false
if ($RuleId -eq 'V-254394') {
    $configuration = (Get-ADRootDSE -Server $server).ConfigurationNamingContext
    $exchangePresent = @(Get-ADObject -LDAPFilter '(objectClass=msExchOrganizationContainer)' -SearchBase $configuration -Server $server).Count -gt 0
}
$delegations = @()
if ($null -ne $options.delegations) {
    if ($options.delegations -isnot [array]) { throw 'Delegations must be a list of exact DN/SID/right/scope approvals' }
    foreach ($item in $options.delegations) {
        $keys = @('dn', 'sid', 'rights', 'object_type', 'inheritance', 'inherited_object_type', 'approval_reference', 'kind')
        if ($item -isnot [PSCustomObject] -or @($item.PSObject.Properties | Where-Object { $_.Name -notin $keys }).Count -or
            $item.dn -notin $targets.DistinguishedName -or $item.sid -notmatch '^S-1-\d+(-\d+)+$' -or
            $item.rights -isnot [array] -or $item.rights.Count -eq 0 -or $item.approval_reference -isnot [string] -or
            [string]::IsNullOrWhiteSpace($item.approval_reference)) {
            throw 'Every delegation needs a discovered target DN, exact SID, rights list and source authority reference'
        }
        if ($item.sid -in @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-554')) {
            throw ('The source explicitly restricts standard broad-access groups to read permissions; no broad write ' +
                'exemption is accepted')
        }
        $expectedKind = @{ 'V-254393' = 'isso_delegation'; 'V-254394' = 'exchange'; 'V-254395' = 'distributed_administration' }[$RuleId]
        if ($item.kind -ne $expectedKind -or
             ($RuleId -eq 'V-254394' -and
            -not $exchangePresent)) {
            throw 'The delegation type is not an applicable source-permitted exception'
        }
        foreach ($name in $item.rights) {
            if ($name -isnot [string] -or
                $name -notin [Enum]::GetNames([DirectoryServices.ActiveDirectoryRights])) {
                throw 'A delegation contains an unknown directory right'
            }
        }
        $mask = [int][Enum]::Parse([DirectoryServices.ActiveDirectoryRights], ($item.rights -join ','))
        $inheritance = if ($item.inheritance) {
            [DirectoryServices.ActiveDirectorySecurityInheritance]$item.inheritance
        }
        else {
            [DirectoryServices.ActiveDirectorySecurityInheritance]::None
        }
        $delegations += @{
            dn = $item.dn; sid = $item.sid; mask = $mask
            object_type = if ($item.object_type) { ([guid]$item.object_type).ToString() } else { [guid]::Empty.ToString() }
            inheritance = $inheritance
            inherited_object_type = if ($item.inherited_object_type) {
 ([guid]$item.inherited_object_type).ToString()
            }
            else {
                [guid]::Empty.ToString()
            }
        }
    }
}
$readMask = [int][DirectoryServices.ActiveDirectoryRights]::GenericRead
$applyPolicy = [guid]'edacfd8f-ffb3-11d1-b41d-00a0c968f939'
$observed = @()
$pendingExchange = @()
foreach ($target in $targets | Sort-Object DistinguishedName) {
    $dn = $target.DistinguishedName
    $entry = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/$dn")
    try {
        # Request/write the DACL only: do not retrieve or overwrite owner/SACL.
        $entry.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
        $acl = $entry.ObjectSecurity
        $raw = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
        if ($null -eq $raw.DiscretionaryAcl) { throw 'A directory object has a null DACL; it must not be assessed as no excessive ACEs' }
        $violations = @()
        $rules = @()
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            $sid = $ace.IdentityReference.Value
            $mask = [int]$ace.ActiveDirectoryRights
            $allowed = $readMask
            if ($RuleId -eq 'V-254393' -and
                $ace.ObjectType -eq $applyPolicy) {
                $allowed = $allowed -bor
                [int][DirectoryServices.ActiveDirectoryRights]::ExtendedRight
            }
            $exception = @($delegations | Where-Object {
                    $_.dn -ieq $dn -and $_.sid -eq $sid -and $_.object_type -eq $ace.ObjectType.ToString() -and
                    $_.inheritance -eq $ace.InheritanceType -and $_.inherited_object_type -eq $ace.InheritedObjectType.ToString() -and
                ($mask -band (-bnot $_.mask)) -eq 0
                }).Count -gt 0
            $bad = $ace.AccessControlType -eq 'Allow' -and $sid -notin $privileged -and -not $exception -and ($mask -band (-bnot $allowed)) -ne 0
            $rules += @{
                sid = $sid; rights = $mask; type = [string]$ace.AccessControlType; object_type = $ace.ObjectType.ToString()
                inheritance = [string]$ace.InheritanceType; inherited_object_type = $ace.InheritedObjectType.ToString(); excessive = $bad
            }
            if ($bad) { $violations += @{ ace = $ace; retained = $mask -band $allowed } }
        }
        $reviewPending = $RuleId -eq 'V-254394' -and $exchangePresent -and $violations.Count -gt 0 -and
        [string]::IsNullOrWhiteSpace($options.exchange_review_reference)
        if ($reviewPending) { $pendingExchange += $dn }
        if ($Apply -and $violations.Count -gt 0 -and -not $reviewPending -and -not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($dn, 'Remove only source-prohibited directory allow rights')) {
            if (@($violations | Where-Object { $_.ace.IsInherited }).Count) { $acl.SetAccessRuleProtection($true, $true) }
            foreach ($violation in $violations) {
                $bad = $violation.ace
                foreach ($copy in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                    if ($copy.IdentityReference -eq $bad.IdentityReference -and $copy.ActiveDirectoryRights -eq $bad.ActiveDirectoryRights -and
                        $copy.AccessControlType -eq 'Allow' -and $copy.ObjectType -eq $bad.ObjectType -and
                        $copy.InheritanceType -eq $bad.InheritanceType -and $copy.InheritedObjectType -eq $bad.InheritedObjectType) {
                        $acl.RemoveAccessRuleSpecific($copy)
                    }
                }
                if ($violation.retained -gt 0) {
                    $replacement = New-Object DirectoryServices.ActiveDirectoryAccessRule($bad.IdentityReference,
                        [DirectoryServices.ActiveDirectoryRights]$violation.retained,
                        'Allow',
                        $bad.ObjectType,
                        $bad.InheritanceType,
                        $bad.InheritedObjectType)
                    $acl.AddAccessRule($replacement)
                }
            }
            $entry.ObjectSecurity = $acl
            $entry.CommitChanges()
            $Ansible.Changed = $true
        }
        $observed += @{ dn = $dn; access_rules = @($rules | Sort-Object sid, rights, object_type, inheritance); compliant = $violations.Count -eq 0 }
    }
    finally { $entry.Dispose() }
}
$Ansible.Result = @{
    applicable = $targets.Count -gt 0
    assessment_complete = $pendingExchange.Count -eq 0
    compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = $observed
    pending_exchange_review = $pendingExchange
}
