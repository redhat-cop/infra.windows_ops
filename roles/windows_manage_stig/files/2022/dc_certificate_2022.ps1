[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-254412', 'V-254413')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('thumbprint',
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
if ($RuleId -eq 'V-254413') {
    $configured = $configured -and
    $options.approved_root_thumbprints -is [array] -and
    $options.approved_root_thumbprints.Count -gt 0 -and
    @($options.approved_root_thumbprints |
            Where-Object {
                $_ -notmatch '^[A-Fa-f0-9]{40}$' }).Count -eq 0
}
$fqdn = [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
$observed = @(); $pending = @()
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
            if ($validation.Thumbprint -ine $options.thumbprint -or
                -not $validation.HasPrivateKey -or
                $validation.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) {
                throw 'The PFX does not contain the approved current DC identity and private key'
            }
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
        $eku = @($certificate.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId.Value })
        if ('1.3.6.1.5.5.7.3.1' -notin $eku -and $certificate.Thumbprint -ine $options.thumbprint) { continue }
        $nameMatches = $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false) -ieq $fqdn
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
 ($RuleId -eq 'V-254412' -or
 ($chainValid -and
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
if (-not $configured) { $pending += 'Obtain and approve the DC-issued identity and, for V-254413, the authorized DoW/ECA trust anchors' }
$Ansible.Result = @{
    assessment_complete = $RuleId -eq 'V-254412' -or $configured; applicable = $true
    compliant = @($observed | Where-Object { $_.valid_dc_server_identity -and ($RuleId -eq 'V-254412' -or $_.approved) }).Count -gt 0
    observed = $observed; pending = $pending
    manual_requirements = @(('The authorized PKI issues the certificate and approves DoW/ECA trust anchors; a Component CIO-only ' +
            'exception still requires the finding specified in V-254413. Review service selection if multiple ' +
            'usable DC certificates exist.'))
    notes = ('Read actual Personal-store certificates, server identity, private-key availability, validity and ' +
        'chain. Import only a pinned issued PFX. Domain fixtures remain required for native qualification.')
}
