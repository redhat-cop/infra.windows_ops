[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('V-205648', 'V-205649', 'V-205650')]
    [string]$RuleId,
    [string]$CertificateFilesJson = '{}',
    [ValidateSet('LocalMachine', 'CurrentUser')][string]$StoreLocation = 'LocalMachine'
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$subjectPrefix = 'OU=PKI, OU=DoD, O=U.S. Government, C=US'
$requirements = switch ($RuleId) {
    'V-205648' {
        # The initial source list supplies a valid 40-hex Root CA 6 thumbprint;
        # its alternate occurrence has an extra trailing character.
        @{ thumbprint = 'D73CA91102A2204A36459ED32213B467D7CE97FB'; subject = "CN=DoD Root CA 3, $subjectPrefix"; issuer = $null }
        @{ thumbprint = 'B8269F25DBD937ECAFD4C35A9838571723F2D026'; subject = "CN=DoD Root CA 4, $subjectPrefix"; issuer = $null }
        @{ thumbprint = '4ECB5CC3095670454DA1CBD410FC921F46B8564B'; subject = "CN=DoD Root CA 5, $subjectPrefix"; issuer = $null }
        @{ thumbprint = 'D37ECF61C0B4ED88681EF3630C4E2FC787B37AEF'; subject = "CN=DoD Root CA 6, $subjectPrefix"; issuer = $null }
    }
    'V-205649' {
        @{
            thumbprint = '49CBE933151872E17C8EAE7F0ABA97FB610F6477'
            subject = "CN=DoD Root CA 3, $subjectPrefix"
            issuer = "CN=DoD Interoperability Root CA 2, $subjectPrefix"
        }
    }
    'V-205650' {
        @{
            thumbprint = '9B74964506C7ED9138070D08D5F8B969866560C8'
            subject = "CN=DoD Root CA 3, $subjectPrefix"
            issuer = "CN=US DoD CCEB Interoperability Root CA 2, $subjectPrefix"
        }
        @{
            thumbprint = 'D471CA32F7A692CE6CBB6196BD3377FE4DBCD106'
            subject = "CN=DoD Root CA 6, $subjectPrefix"
            issuer = "CN=US DoD CCEB Interoperability Root CA 2, $subjectPrefix"
        }
    }
}
$requirements = @($requirements)
$storeName = if ($RuleId -eq 'V-205648') { 'Root' } else { 'Disallowed' }
$files = ConvertFrom-Json -InputObject $CertificateFilesJson -ErrorAction Stop
if ($null -eq $files -or $files -isnot [PSCustomObject]) {
    throw 'Certificate files must be a mapping keyed by a complete source thumbprint'
}
foreach ($property in $files.PSObject.Properties) {
    if ($property.Name -cnotmatch '^[0-9A-F]{40}$' -or $property.Name -notin $requirements.thumbprint) {
        throw 'A certificate artifact key is not a complete thumbprint required by this 2019 rule'
    }
    if ($property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($property.Value)) {
        throw 'A certificate artifact path must be a nonempty string'
    }
}
$observed = @()
$imports = @()
$missingInputs = @()
$store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $StoreLocation)
try {
    $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
    foreach ($requirement in $requirements) {
        $found = @($store.Certificates | Where-Object Thumbprint -EQ $requirement.thumbprint)
        if ($found.Count -gt 1) { throw 'The required certificate identity is ambiguous' }
        $identityMatches = $found.Count -eq 1 -and $found[0].Subject -eq $requirement.subject
        if ($identityMatches -and $null -ne $requirement.issuer) {
            $identityMatches = $found[0].Issuer -eq $requirement.issuer
        }
        $observed += @{
            thumbprint = $requirement.thumbprint
            present = $found.Count -eq 1
            source_identity_matches = [bool]$identityMatches
        }
        if ($identityMatches) { continue }
        $property = $files.PSObject.Properties[$requirement.thumbprint]
        if ($null -eq $property) {
            $missingInputs += $requirement.thumbprint
            continue
        }
        $path = $property.Value
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw 'A supplied public certificate artifact was not found on the managed host'
        }
        # Import exactly one public certificate: a PFX, private key or bundled
        # PKCS7 must not introduce unrelated trust entries during remediation.
        $type = [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($path)
        if ($type -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) {
            throw 'Supply one DER/PEM public certificate, not a private-key or certificate bundle'
        }
        $certificate = New-Object Security.Cryptography.X509Certificates.X509Certificate2($path)
        try {
            if ($certificate.HasPrivateKey -or $certificate.Thumbprint -cne $requirement.thumbprint -or
                $certificate.Subject -ne $requirement.subject -or
                ($null -ne $requirement.issuer -and $certificate.Issuer -ne $requirement.issuer)) {
                throw 'Certificate artifact does not match this exact 2019 source identity'
            }
            $imports += @{ path = $path; thumbprint = $requirement.thumbprint; store_name = $storeName }
        }
        finally { $certificate.Dispose() }
    }
}
finally { $store.Close() }
# Do not reject historical expired cross-certificates: the source deliberately
# requires their presence in Disallowed. A source thumbprint is an identity pin.
$snapshot = @()
foreach ($name in @('Root', 'CA', 'Disallowed')) {
    $otherStore = New-Object Security.Cryptography.X509Certificates.X509Store($name, $StoreLocation)
    try {
        $otherStore.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $snapshot += @($otherStore.Certificates | ForEach-Object { $name + ':' + $_.Thumbprint } | Sort-Object)
    }
    finally { $otherStore.Close() }
}
$algorithm = [Security.Cryptography.SHA256]::Create()
try { $snapshotHash = [BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes(($snapshot -join "`n")))).Replace('-', '') }
finally { $algorithm.Dispose() }
$Ansible.Result = @{
    snapshot_sha256 = $snapshotHash
    current_user_sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    compliant = @($observed | Where-Object { -not $_.source_identity_matches }).Count -eq 0
    observed = $observed
    requirements = $requirements
    store_name = $storeName
    imports = $imports
    pending_certificate_artifacts = $missingInputs
    fbca_cleanup_source_step = $RuleId -ne 'V-205648'
}
