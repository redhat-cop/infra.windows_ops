[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('V-254442', 'V-254443', 'V-254444')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [ValidateSet('LocalMachine', 'CurrentUser')][string]$StoreLocation = 'LocalMachine',
    [string]$Classification = 'UNCLASSIFIED',
    [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
$allowed = @('required_thumbprints',
    'certificate_files',
    'approval_reference',
    'fbca',
    'retire_thumbprints',
    'pki_scope',
    'network_approval_reference')
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn $allowed).Count) {
    throw 'Unexpected 2022 public-certificate option'
}
$alternate = $options.pki_scope -eq 'other_approved_network'
if ($null -ne $options.pki_scope -and $options.pki_scope -notin @('dod', 'other_approved_network')) { throw 'Unknown PKI scope' }
if ($alternate -and
 ($RuleId -ne 'V-254442' -or
    $Classification -eq 'UNCLASSIFIED' -or
    [string]::IsNullOrWhiteSpace($options.network_approval_reference))) {
    throw 'Other-network root approval requires the source-permitted classified network and its PKI authority decision'
}
$retire = @($options.retire_thumbprints | Where-Object { $null -ne $_ })
if (($null -ne $options.retire_thumbprints -and
        $options.retire_thumbprints -isnot [array]) -or
    @($retire |
            Where-Object {
                $_ -notmatch '^[A-Fa-f0-9]{40}$' }).Count) {
    throw 'Retire only explicit approved certificate thumbprints'
}
$required = @(); $pending = @(); $observed = @(); $imports = @()
$configured = $null -ne $options.required_thumbprints
if ($configured) {
    if ($options.required_thumbprints -isnot [array] -or $options.required_thumbprints.Count -eq 0 -or
        @($options.required_thumbprints | Where-Object { $_ -isnot [string] -or $_ -notmatch '^[A-Fa-f0-9]{40}$' }).Count -or
        @($options.required_thumbprints | ForEach-Object ToUpperInvariant | Sort-Object -Unique).Count -ne $options.required_thumbprints.Count -or
        $options.approval_reference -isnot [string] -or [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw ('Supply the complete organizationally approved certificate identities and PKI approval reference; ' +
            '2022 examples are not an exhaustive pinned list')
    }
    $required = @($options.required_thumbprints | ForEach-Object ToUpperInvariant)
}
else { $pending += 'The approved complete PKI certificate manifest and authority review are required; source common names are examples' }
$files = if ($null -ne $options.certificate_files) { $options.certificate_files } else { [PSCustomObject]@{} }
if ($files -isnot [PSCustomObject] -or
    @($files.PSObject.Properties |
            Where-Object {
                $_.Name.ToUpperInvariant() -notin $required }).Count) {
    throw 'Artifact keys must belong to the approved certificate manifest'
}
$storeName = if ($RuleId -eq 'V-254442') { 'Root' } else { 'Disallowed' }
function Test-SourceCertificate {
    param($Certificate)
    $valid = $Certificate.NotAfter.ToUniversalTime() -gt [DateTime]::UtcNow -and $Certificate.NotBefore.ToUniversalTime() -le [DateTime]::UtcNow
    $subject = $Certificate.Subject
    $issuer = $Certificate.Issuer
    $identity = if ($RuleId -eq 'V-254442') {
        ($alternate -or $subject -match '(?:^|,\s*)CN=DoD Root CA [0-9]+(?:,|$)') -and $subject -eq $issuer
    }
    elseif ($RuleId -eq 'V-254443') {
        $issuer -match '(?:^|,\s*)CN=DoD Interoperability Root CA [0-9]+(?:,|$)'
    }
    else { $issuer -match '(?:^|,\s*)CN=US DoD CCEB Interoperability Root CA [0-9]+(?:,|$)' }
    return $valid -and $identity -and -not $Certificate.HasPrivateKey
}
$store = New-Object Security.Cryptography.X509Certificates.X509Store($storeName, $StoreLocation)
try {
    $flags = if ($Apply -and
        -not $Ansible.CheckMode) {
        [Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite
    }
    else {
        [Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly
    }
    $store.Open($flags)
    foreach ($certificate in $store.Certificates) {
        if ($certificate.Thumbprint -in $required -or
            ($RuleId -eq 'V-254442' -and $certificate.Subject -like '*CN=DoD Root CA *') -or
            ($RuleId -eq 'V-254443' -and $certificate.Issuer -like '*CN=DoD Interoperability Root CA *') -or
            ($RuleId -eq 'V-254444' -and $certificate.Issuer -like '*CN=US DoD CCEB Interoperability Root CA *')) {
            $observed += @{
                thumbprint = $certificate.Thumbprint
                subject = $certificate.Subject
                issuer = $certificate.Issuer
                not_after = $certificate.NotAfter.ToUniversalTime().ToString('o')
                source_valid = [bool](Test-SourceCertificate $certificate)
            }
        }
    }
    foreach ($entry in $observed) {
        if (-not $entry.source_valid) {
            $pending += ('Replace or retire the expired or invalid source-class certificate after PKI review: ' + $entry.thumbprint)
        }
    }
    foreach ($thumbprint in $required) {
        $actual = @($store.Certificates | Where-Object Thumbprint -EQ $thumbprint)
        if ($actual.Count -gt 1) { throw 'The required certificate is ambiguous in the target store' }
        if ($actual.Count -eq 1 -and (Test-SourceCertificate $actual[0])) { continue }
        if ($actual.Count -eq 1) {
            $pending += "The approved certificate $thumbprint is expired, not yet valid or does not match this source certificate class"
            continue
        }
        $artifact = $files.PSObject.Properties | Where-Object { $_.Name -ieq $thumbprint } | Select-Object -ExpandProperty Value
        if ($null -eq $artifact) { $pending += "Approved public certificate artifact missing: $thumbprint"; continue }
        if ($artifact -isnot [PSCustomObject] -or $artifact.path -isnot [string] -or $artifact.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or
            @($artifact.PSObject.Properties | Where-Object Name -NotIn @('path', 'sha256')).Count -or
            -not (Test-Path -LiteralPath $artifact.path -PathType Leaf) -or
            [string]::IsNullOrWhiteSpace($artifact.sha256)) { throw 'The certificate artifact is missing, unpinned or has changed since approval' }
        $bytes = [IO.File]::ReadAllBytes($artifact.path)
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($bytes)).Replace('-', '') } finally { $algorithm.Dispose() }
        if ($hash -ine $artifact.sha256) { throw 'The approved public certificate artifact changed' }
        $contentType = [Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes)
        if ($contentType -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) {
            throw 'Import exactly one public certificate, never a PFX/private key or bundle'
        }
        $cert = New-Object Security.Cryptography.X509Certificates.X509Certificate2(, $bytes)
        try {
            if ($cert.Thumbprint -ine $thumbprint -or
                -not (Test-SourceCertificate $cert)) {
                throw 'Artifact identity, validity or certificate class differs from the approved 2022 requirement'
            }
            if ($Apply) {
                $Ansible.Changed = $true
                if (-not $Ansible.CheckMode -and
                    $PSCmdlet.ShouldProcess($thumbprint,
                        'Import the exact hash- and identity-validated in-memory public certificate')) {
                    $store.Add($cert)
                }
            }
            $imports += @{ path = $artifact.path; thumbprint = $thumbprint; sha256 = $artifact.sha256; store_name = $storeName }
        }
        finally { $cert.Dispose() }
    }
    if ($Apply -and $retire.Count) {
        foreach ($identity in $required) {
            $replacement = @($store.Certificates | Where-Object Thumbprint -EQ $identity)
            if ($replacement.Count -ne 1 -or
                -not (Test-SourceCertificate $replacement[0])) {
                throw 'Retain old trust material until every approved replacement identity is present and valid'
            }
        }
    }
    foreach ($thumbprint in $retire) {
        if (-not $configured -or
            $thumbprint -in $required) {
            throw 'Never retire a required identity or change trust stores without an approved complete replacement manifest'
        }
        $actual = @($store.Certificates | Where-Object Thumbprint -EQ $thumbprint)
        if ($actual.Count -eq 0) { continue }
        if ($thumbprint -notin @($observed | ForEach-Object thumbprint)) { throw 'Retirement must target this source-specific certificate class' }
        if ($Apply) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($thumbprint,
                    'Retire the explicitly approved superseded public certificate')) {
                $store.Remove($actual[0])
            }
        }
    }

}
finally { $store.Close() }
$Ansible.Result = @{
    assessment_complete = $configured
    applicable = $true
    current_user_sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    compliant = $configured -and $pending.Count -eq 0 -and $imports.Count -eq 0
    observed = $observed; requirements = $required; imports = $imports; pending = $pending
    manual_requirements = @(('PKI authority must approve the complete non-exhaustive certificate manifest and obtain issued ' +
            'public artifacts; a matching common name alone is not authorization'))
    fbca_cleanup_source_step = $RuleId -ne 'V-254442'
    notes = ('2022 V2R11 certificate examples are non-exhaustive; approved identities, actual validity periods, ' +
        'source certificate class and target stores are verified independently.')
}
