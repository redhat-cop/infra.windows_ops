[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-205645', 'V-205646')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('thumbprint',
                'issuer_authority',
                'approved_root_thumbprints',
                'approval_reference',
                'pfx_path',
                'pfx_sha256',
                'pfx_password')).Count) {
    throw 'Unexpected DC PKI option'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'DC certificate rules require a native DC' }
$configured = $options.thumbprint -is [string] -and
$options.thumbprint -match '^[A-Fa-f0-9]{40}$' -and
-not [string]::IsNullOrWhiteSpace($options.approval_reference)
if ($RuleId -eq 'V-205646') {
    $configured = $configured -and
    $options.issuer_authority -in @('dod', 'eca', 'component_cio') -and
    $options.approved_root_thumbprints -is [array] -and
    $options.approved_root_thumbprints.Count -gt 0 -and
    @($options.approved_root_thumbprints |
            Where-Object {
                $_ -notmatch '^[A-Fa-f0-9]{40}$' }).Count -eq 0
}
$fqdn = [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
$observed = @(); $pending = @()
function Read-StigDerLength([byte[]]$Data, [ref]$Offset, [int]$Limit) {
    if ($Offset.Value -ge $Limit) { throw 'Truncated certificate SAN length' }
    $value = [int]$Data[$Offset.Value]; $Offset.Value++
    if ($value -band 0x80) {
        $bytes = $value -band 0x7F
        if ($bytes -eq 0 -or $bytes -gt 4 -or $Offset.Value + $bytes -gt $Limit) { throw 'Invalid certificate SAN length' }
        $value = [long]0
        for ($index = 0; $index -lt $bytes; $index++) { $value = $value * 256 + $Data[$Offset.Value]; $Offset.Value++ }
    }
    if ($value -gt $Limit - $Offset.Value) { throw 'Certificate SAN exceeds its enclosing value' }
    return [int]$value
}
function Get-StigDcDnsName($Certificate) {
    $extensions = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
    if ($extensions.Count -gt 1) { throw 'Duplicate certificate SAN extensions' }
    $names = @()
    if ($extensions.Count) {
        [byte[]]$data = $extensions[0].RawData
        if ($data.Length -lt 2 -or $data[0] -ne 0x30) { throw 'Invalid certificate SAN sequence' }
        $offset = 1
        $length = Read-StigDerLength -Data $data -Offset ([ref]$offset) -Limit $data.Length
        $limit = $offset + $length
        if ($limit -ne $data.Length) { throw 'Unexpected data after certificate SAN sequence' }
        while ($offset -lt $limit) {
            $tag = $data[$offset]; $offset++
            $length = Read-StigDerLength -Data $data -Offset ([ref]$offset) -Limit $limit
            if ($tag -eq 0x82) {
                if ($length -eq 0) { throw 'Empty certificate DNS identity' }
                $nameBytes = $data[$offset..($offset + $length - 1)]
                if (@($nameBytes | Where-Object { $_ -eq 0 -or $_ -gt 127 }).Count) { throw 'Invalid certificate DNS encoding' }
                $names += [Text.Encoding]::ASCII.GetString($nameBytes)
            }
            $offset += $length
        }
    }
    if ($names.Count) { return $names }
    return $Certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
}
function Get-StigDcServerEku($Certificate) {
    # X509Store returns raw .NET certificates. Read their native extension rather
    # than relying on the Cert: provider's optional PowerShell type properties.
    return @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } |
            ForEach-Object { $_.EnhancedKeyUsages } | ForEach-Object { $_.Value })
}
$store = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
try {
    $flags = if ($Apply -and
        -not $Ansible.CheckMode) {
        [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
    }
    else {
        [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly
    }
    $store.Open($flags)
    if ($configured -and @($store.Certificates | Where-Object Thumbprint -EQ $options.thumbprint).Count -eq 0 -and $options.pfx_path) {
        if ($options.pfx_path -isnot [string] -or
            $options.pfx_path -notmatch '^(?:[A-Za-z]:\\|\\\\)' -or
            $options.pfx_sha256 -notmatch '^[A-Fa-f0-9]{64}$') {
            throw 'Pin an absolute approved DC certificate artifact'
        }
        $bytes = [IO.File]::ReadAllBytes($options.pfx_path)
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '') } finally { $algorithm.Dispose() }
        if ($hash -ine $options.pfx_sha256) { throw 'DC certificate artifact changed since approval' }
        # Ephemeral verification does not import a private key during audit or check mode.
        $validation = New-Object Security.Cryptography.X509Certificates.X509Certificate2
        try {
            $validation.Import($bytes, [string]$options.pfx_password, [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
            $invalid = @()
            if ($validation.Thumbprint -ine $options.thumbprint) { $invalid += 'thumbprint' }
            if (-not $validation.HasPrivateKey) { $invalid += 'private_key' }
            if ($validation.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow) { $invalid += 'not_yet_valid' }
            if ($validation.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) { $invalid += 'expired' }
            if ('1.3.6.1.5.5.7.3.1' -notin @(Get-StigDcServerEku $validation)) { $invalid += 'server_authentication_eku' }
            if ($fqdn -notin @(Get-StigDcDnsName $validation)) { $invalid += 'dc_dns_identity' }
            if ($invalid.Count) { throw ('The approved PFX failed identity validation: ' + ($invalid -join ', ')) }
        }
        finally { $validation.Dispose() }
        if ($Apply) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($options.thumbprint,
                    'Import the approved DC server certificate and private key into LocalMachine Personal')) {
                $import = New-Object Security.Cryptography.X509Certificates.X509Certificate2
                try {
                    $import.Import($bytes,
                        [string]$options.pfx_password,
 ([Security.Cryptography.X509Certificates.X509KeyStorageFlags]::MachineKeySet -bor [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::PersistKeySet))
                    $store.Add($import)
                }
                finally { $import.Dispose() }
            }
        }
    }
    foreach ($certificate in $store.Certificates) {
        $eku = @(Get-StigDcServerEku $certificate)
        if ('1.3.6.1.5.5.7.3.1' -notin $eku -and $certificate.Thumbprint -ine $options.thumbprint) { continue }
        $nameMatches = $fqdn -in @(Get-StigDcDnsName $certificate)
        $valid = $certificate.HasPrivateKey -and
        $certificate.NotBefore.ToUniversalTime() -le [DateTime]::UtcNow -and
        $certificate.NotAfter.ToUniversalTime() -gt [DateTime]::UtcNow -and
        $nameMatches -and
        '1.3.6.1.5.5.7.3.1' -in $eku
        $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
        try {
            $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Online
            $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(20)
            $chainValid = $chain.Build($certificate)
            $root = if ($chain.ChainElements.Count) { $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate.Thumbprint } else { '' }
        }
        finally { $chain.Dispose() }
        $approved = $certificate.Thumbprint -ieq $options.thumbprint -and
 ($RuleId -eq 'V-205645' -or
 ($options.issuer_authority -ne 'component_cio' -and $chainValid -and
        $root -in @($options.approved_root_thumbprints)))
        $observed += @{
            thumbprint = $certificate.Thumbprint
            valid_dc_server_identity = $valid
            chain_valid = $chainValid
            root_thumbprint = $root
            approved = $approved
        }
    }
}
finally { $store.Close() }
if (-not $configured) { $pending += 'Obtain and approve the DC-issued identity and, for V-205646, the authorized DoD/ECA trust anchors' }
$cioCertificate = @($observed | Where-Object {
        $_.valid_dc_server_identity -and $_.chain_valid -and
        $_.thumbprint -ieq $options.thumbprint -and
        $_.root_thumbprint -in @($options.approved_root_thumbprints)
    }).Count -gt 0
$cioOnly = $RuleId -eq 'V-205646' -and $configured -and
$options.issuer_authority -eq 'component_cio' -and $cioCertificate
$Ansible.Result = @{
    assessment_complete = $RuleId -eq 'V-205645' -or $configured; applicable = $true
    compliant = @($observed | Where-Object { $_.valid_dc_server_identity -and ($RuleId -eq 'V-205645' -or $_.approved) }).Count -gt 0
    observed = $observed; pending = $pending
    finding_severity = if ($cioOnly) { 'CAT II' } else { '' }
    manual_requirements = @(('The authorized PKI issues the certificate and approves DoD/ECA trust anchors; a Component CIO-only ' +
            'exception still requires the finding specified in V-205646. Review service selection if multiple ' +
            'usable DC certificates exist.'))
    notes = ('Read actual Personal-store certificates, server identity, private-key availability, validity and ' +
        'chain. Import only a pinned issued PFX. Domain fixtures remain required for native qualification.')
}
