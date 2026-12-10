[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-205726', 'V-205875')][string]$RuleId,
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -notin @(4, 5)) {
    throw 'This 2019 LDAP implementation requires a native domain controller'
}
Add-Type -AssemblyName System.DirectoryServices.Protocols
$server = "$env:COMPUTERNAME"
$root = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/RootDSE")
try {
    $configuration = [string]$root.configurationNamingContext.Value
    $namingContext = [string]$root.defaultNamingContext.Value
    $ntdsDn = [string]$root.dsServiceName.Value
    if (-not $configuration -or -not $namingContext -or -not $ntdsDn) {
        throw 'The current DC did not return its naming contexts and NTDS identity'
    }
}
finally { $root.Dispose() }
if ($RuleId -eq 'V-205726') {
    $ntds = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/$ntdsDn")
    try { $queryDn = [string]$ntds.queryPolicyObject.Value }
    finally { $ntds.Dispose() }
    $scope = 'domain_controller'
    if (-not $queryDn) {
        # CN=NTDS Settings,CN=server,CN=Servers,CN=site,...
        $siteDn = ($ntdsDn -split ',', 4)[3]
        $site = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/CN=NTDS Site Settings,$siteDn")
        try { $queryDn = [string]$site.queryPolicyObject.Value }
        finally { $site.Dispose() }
        $scope = 'site'
    }
    if (-not $queryDn) {
        $queryDn = "CN=Default Query Policy,CN=Query-Policies,CN=Directory Service,CN=Windows NT,CN=Services,$configuration"
        $scope = 'forest_default'
    }
    $policy = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/$queryDn")
    try {
        $limits = @($policy.Properties['lDAPAdminLimits'] | ForEach-Object { [string]$_ })
        $idle = @($limits | Where-Object { $_ -imatch '^MaxConnIdleTime=' })
        if ($idle.Count -gt 1 -or ($idle.Count -eq 1 -and $idle[0] -notmatch '^MaxConnIdleTime=\d+$')) {
            throw 'LDAP idle-time policy is malformed or ambiguous'
        }
        $value = if ($idle.Count -eq 1) { [int]$idle[0].Split('=')[1] } else { $null }
        $compliant = $null -ne $value -and $value -le 300
        if ($Apply -and -not $compliant -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($queryDn, 'Set only MaxConnIdleTime=300')) {
            # Use the multivalued property's remove/add operations; replacing the
            # whole attribute would overwrite unrelated administrative limits.
            foreach ($old in $idle) { $policy.Properties['lDAPAdminLimits'].Remove($old) }
            $null = $policy.Properties['lDAPAdminLimits'].Add('MaxConnIdleTime=300')
            $policy.CommitChanges()
            $Ansible.Changed = $true
        }
        $Ansible.Result = @{
            compliant = [bool]$compliant
            observed = @{ query_policy_dn = $queryDn; policy_scope = $scope; max_idle_seconds = $value }
            expected = 'Explicit effective MaxConnIdleTime at most 300 seconds'
        }
    }
    finally { $policy.Dispose() }
}
else {
    $identifier = New-Object DirectoryServices.Protocols.LdapDirectoryIdentifier($server, 389, $false, $false)
    $connection = New-Object DirectoryServices.Protocols.LdapConnection($identifier)
    try {
        $connection.AuthType = [DirectoryServices.Protocols.AuthType]::Anonymous
        $connection.SessionOptions.ProtocolVersion = 3
        $connection.Timeout = [TimeSpan]::FromSeconds(30)
        $connection.Bind()
        $request = New-Object DirectoryServices.Protocols.SearchRequest(
            $namingContext, '(objectClass=*)', [DirectoryServices.Protocols.SearchScope]::Base, @('*'))
        $denied = $false
        $attributes = 0
        try {
            $response = [DirectoryServices.Protocols.SearchResponse]$connection.SendRequest($request)
            foreach ($entry in $response.Entries) { $attributes += $entry.Attributes.Count }
            $denied = $attributes -eq 0
        }
        catch [DirectoryServices.Protocols.DirectoryOperationException] {
            $response = $_.Exception.Response
            $code = [int]$response.ResultCode
            # An unreachable LDAP server, invalid DN or arbitrary operations
            # error is not evidence of an anonymous-access restriction.
            if ($code -eq 50 -or ($code -eq 1 -and $response.ErrorMessage -match '000004DC')) { $denied = $true }
            else { throw }
        }
        if ($Apply -and
            -not $denied -and
            -not $Ansible.CheckMode -and
            $PSCmdlet.ShouldProcess($configuration,
                'Disable anonymous directory operations outside RootDSE')) {
            $serviceDn = "CN=Directory Service,CN=Windows NT,CN=Services,$configuration"
            $service = New-Object DirectoryServices.DirectoryEntry("LDAP://$server/$serviceDn")
            try {
                $value = [string]$service.dsHeuristics.Value
                $chars = $value.PadRight(7, '0').ToCharArray()
                $chars[6] = '0'
                $service.Properties['dsHeuristics'].Value = -join $chars
                $service.CommitChanges()
                $Ansible.Changed = $true
            }
            finally { $service.Dispose() }
        }
        $Ansible.Result = @{
            compliant = $denied
            observed = @{ naming_context = $namingContext; anonymous_attribute_count = $attributes; access_denied = $denied }
            expected = 'Anonymous LDAP search cannot read domain naming-context attributes outside RootDSE'
        }
    }
    finally { $connection.Dispose() }
}
