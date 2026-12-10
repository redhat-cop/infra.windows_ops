[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Native I/O doubles execute production domain readers without touching AD, shares, certificates or installed products.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '',
    Scope = 'Function', Target = 'Get-ADReplicationPartnerMetadata', Justification = 'Match the native AD cmdlet name.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{ ExtraRole = $true; Product = $true; Shares = @(); Certificates = @(); ChainValid = $true; Root = 'B' * 40 }
$Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
function Get-CimInstance { param($ClassName) [PSCustomObject]@{ DomainRole = 5 } }
function Import-Module { param($Name) }
function Get-WindowsFeature {
    foreach ($name in @('AD-Domain-Services', 'DNS', 'FileAndStorage-Services')) {
        [PSCustomObject]@{ Name = $name; Installed = $true; FeatureType = 'Role' }
    }
    if ($fixture.ExtraRole) { [PSCustomObject]@{ Name = 'Web-Server'; Installed = $true; FeatureType = 'Role' } }
}
function Test-Path { param($LiteralPath) $LiteralPath -eq 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall' }
function Get-ChildItem {
    param($LiteralPath)
    if ($fixture.Product) { [PSCustomObject]@{ PSPath = 'owned-fixture-product' } }
}
function Get-ItemProperty {
    param($LiteralPath)
    if ($LiteralPath -eq 'owned-fixture-product') {
        [PSCustomObject]@{ DisplayName = 'Owned fixture application'; PSChildName = 'owned-fixture-product'; SystemComponent = $false }
    }
    else { [PSCustomObject]@{ 'DSA Database file' = 'C:\NTDS\ntds.dit' } }
}
$dedicated = Join-Path $RolePath 'files/2019/dc_dedicated_2019.ps1'
& $dedicated -RuleId V-205695
if ($Ansible.Result.assessment_complete -or $Ansible.Changed) { throw 'Unclassified application necessity must remain unresolved without mutation' }
$options = @{
    required_roles = @('AD-Domain-Services', 'DNS', 'FileAndStorage-Services')
    required_products = @(); remove_roles = @('Web-Server'); remove_products = @('owned-fixture-product')
    approval_reference = 'owned-test review'
} | ConvertTo-Json
& $dedicated -RuleId V-205695 -OptionsJson $options
if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or
    $Ansible.Result.remove_roles -notcontains 'Web-Server' -or $Ansible.Result.remove_products -notcontains 'owned-fixture-product') {
    throw 'Dedicated DC inventory did not propose exactly the approved unnecessary role/product'
}
$bad = $options | ConvertFrom-Json
$bad.remove_roles = @('AD-Domain-Services')
$caught = ''
try { & $dedicated -RuleId V-205695 -OptionsJson ($bad | ConvertTo-Json) }
catch { $caught = $_.Exception.Message }
if ($caught -notlike 'Remove only approved*') { throw 'Core DC-role removal was accepted' }
$fixture.ExtraRole = $false; $fixture.Product = $false
$clean = $options | ConvertFrom-Json
$clean.remove_roles = @(); $clean.remove_products = @()
& $dedicated -RuleId V-205695 -OptionsJson ($clean | ConvertTo-Json)
if (-not $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Approved dedicated inventory must pass without mutation' }

function Get-ADReplicationPartnerMetadata {
    param($Target, $Scope)
    [PSCustomObject]@{ Server = 'owned-dc'; Partner = 'owned-peer'; Partition = 'owned-domain'; LastReplicationResult = 0 }
}
$type1 = Join-Path $RolePath 'files/2019/type1_2019.ps1'
foreach ($options in @('{}', '{"lower_classified_network":false,"classification_reference":"owned-test"}',
        '{"lower_classified_network":true,"classification_reference":"owned-test","equipment_review_reference":"this string is not machine proof"}')) {
    & $type1 -RuleId V-205818 -OptionsJson $options
    if ($Ansible.Changed -or $Ansible.Result.compliant) { throw 'A classification/equipment note must not manufacture Type 1 compliance' }
    $classification = $options | ConvertFrom-Json
    $na = $classification.lower_classified_network -is [bool] -and -not $classification.lower_classified_network
    if ($Ansible.Result.assessment_complete -ne $na -or $Ansible.Result.applicable -eq $na) {
        throw 'Type 1 classification applicability was misclassified'
    }
}

function Get-SmbShare { $fixture.Shares }
function Get-Volume {
    param($FilePath)
    [PSCustomObject]@{ UniqueId = if ($FilePath -like 'E:*') { 'other-volume' } else { 'ad-volume' } }
}
$fixture.Shares = @(
    [PSCustomObject]@{ Name = 'C$'; Special = $true; ShareType = 0; Path = 'C:\' },
    [PSCustomObject]@{ Name = 'SYSVOL'; Special = $false; ShareType = 0; Path = 'C:\SYSVOL' },
    [PSCustomObject]@{ Name = 'OwnedHidden$'; Special = $false; ShareType = 0; Path = 'C:\OwnedData' },
    [PSCustomObject]@{ Name = 'OwnedMount'; Special = $false; ShareType = 0; Path = 'D:\MountedSameVolume' },
    [PSCustomObject]@{ Name = 'OwnedSeparate'; Special = $false; ShareType = 0; Path = 'E:\OwnedData' }
)
$storage = Join-Path $RolePath 'files/2019/dc_storage_2019.ps1'
& $storage -RuleId V-205723
if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or $Ansible.Changed -or
    $Ansible.Result.observed.data_shares.Count -ne 3 -or $Ansible.Result.pending.Count -ne 2) {
    throw 'Hidden user shares and mount points on the AD volume must be assessed; genuine system shares must be excluded'
}
$fixture.Shares = @($fixture.Shares | Where-Object { $_.Name -notin @('OwnedHidden$', 'OwnedMount') })
& $storage -RuleId V-205723
if (-not $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Separate native volume identities must pass without migration' }
$options = @{ relocations = @(@{
            share = 'OwnedSeparate'; source = 'E:\OwnedData'; destination = 'F:\OwnedData'; delete_original = $false
            backup_reference = 'owned-test'; maintenance_reference = 'owned-test'
        })
} | ConvertTo-Json -Depth 5
$caught = ''
try { & $storage -RuleId V-205723 -OptionsJson $options -Apply }
catch { $caught = $_.Exception.Message }
if ($caught -notlike 'Approve exact source/destination*') { throw 'Unapproved migration/deletion semantics were accepted' }

# Alias, ancestor and descendant shares on either side must be rejected before
# touching any native share, directory or file.
foreach ($otherPath in @('C:\OwnedData', 'C:\OwnedData\Child', 'C:\', 'E:\OwnedData', 'E:\OwnedData\Child', 'E:\')) {
    $fixture.Shares = @(
        [PSCustomObject]@{ Name = 'OwnedSource'; Special = $false; ShareType = 0; Path = 'C:\OwnedData'
            ScopeName = '*'; ContinuouslyAvailable = $false; Temporary = $false
        },
        [PSCustomObject]@{ Name = 'OtherShare'; Special = $false; ShareType = 0; Path = $otherPath }
    )
    $options = @{ relocations = @(@{
                share = 'OwnedSource'; source = 'C:\OwnedData'; destination = 'E:\OwnedData'; delete_original = $true
                backup_reference = 'owned-test'; maintenance_reference = 'owned-test'
            })
    } | ConvertTo-Json -Depth 5
    $caught = ''
    try { & $storage -RuleId V-205723 -OptionsJson $options -Apply }
    catch { $caught = $_.Exception.Message }
    if ($caught -ne 'Overlapping shares require a coordinated storage migration') { throw ('Unsafe overlap accepted: ' + $otherPath + ': ' + $caught) }
}

# The actual store/chain calls are the I/O boundary; execute every production
# validity/identity/root-authority decision against controlled certificate data.
$originalComputerName = $env:COMPUTERNAME
try {
    $env:COMPUTERNAME = 'localhost'
    $fixture.Fqdn = [Net.Dns]::GetHostEntry('localhost').HostName
    $fixture.CertificateName = $fixture.Fqdn
    $certificate = [PSCustomObject]@{
        Thumbprint = 'A' * 40; HasPrivateKey = $true
        NotBefore = [DateTime]::UtcNow.AddDays(-1); NotAfter = [DateTime]::UtcNow.AddDays(30)
        Extensions = @([PSCustomObject]@{
                Oid = [PSCustomObject]@{ Value = '2.5.29.37' }
                EnhancedKeyUsages = @([PSCustomObject]@{ Value = '1.3.6.1.5.5.7.3.1' })
            })
    }
    $certificate | Add-Member ScriptMethod GetNameInfo { param($Type, $Issuer) $fixture.CertificateName }
    function New-Object {
        param($TypeName, $ArgumentList)
        if ($TypeName -like '*X509Store*') {
            $store = [PSCustomObject]@{ Certificates = $fixture.Certificates }
            $store | Add-Member ScriptMethod Open { param($Flags) }
            $store | Add-Member ScriptMethod Close {}
            return $store
        }
        if ($TypeName -like '*X509Chain*') {
            $chain = [PSCustomObject]@{
                ChainPolicy = [PSCustomObject]@{ RevocationMode = $null; UrlRetrievalTimeout = $null }
                ChainElements = @([PSCustomObject]@{ Certificate = [PSCustomObject]@{ Thumbprint = $fixture.Root } })
            }
            $chain | Add-Member ScriptMethod Build { param($Certificate) $fixture.ChainValid }
            $chain | Add-Member ScriptMethod Dispose {}
            return $chain
        }
        throw ('Unexpected native object: ' + $TypeName)
    }
    $reader = Join-Path $RolePath 'files/2019/dc_certificate_2019.ps1'
    & $reader -RuleId V-205645
    if ($Ansible.Result.compliant) { throw 'Missing DC server certificate passed' }
    $fixture.Certificates = @($certificate)
    & $reader -RuleId V-205645
    if (-not $Ansible.Result.compliant -or $Ansible.Changed) { throw 'A valid actual DC server identity did not pass the presence check' }
    foreach ($authority in @('dod', 'eca', 'component_cio')) {
        $options = @{
            thumbprint = 'A' * 40; approved_root_thumbprints = @('B' * 40)
            issuer_authority = $authority; approval_reference = 'owned-test PKI review'
        } | ConvertTo-Json
        & $reader -RuleId V-205646 -OptionsJson $options
        if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.compliant -ne ($authority -ne 'component_cio')) {
            throw 'DC issuer authorization or CIO-only source finding was misclassified'
        }
        if ($authority -eq 'component_cio' -and $Ansible.Result.finding_severity -ne 'CAT II') {
            throw 'CIO-only certificate must retain the source CAT II finding'
        }
    }
    $options = @{ thumbprint = 'A' * 40; approved_root_thumbprints = @('B' * 40); issuer_authority = 'dod'; approval_reference = 'owned-test' } | ConvertTo-Json
    $fixture.ChainValid = $false
    & $reader -RuleId V-205646 -OptionsJson $options
    if ($Ansible.Result.compliant) { throw 'Untrusted or unverified certificate chain passed' }
    $fixture.ChainValid = $true; $fixture.Root = 'C' * 40
    & $reader -RuleId V-205646 -OptionsJson $options
    if ($Ansible.Result.compliant) { throw 'An unapproved actual trust anchor passed' }
    # A raw .NET certificate has no dependency on the Cert: provider's type
    # adapters. Exercise the real EKU extension and key/DNS/validity properties.
    $key = [Security.Cryptography.RSA]::Create(2048)
    try {
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new(
            ('CN=' + $fixture.Fqdn), $key, [Security.Cryptography.HashAlgorithmName]::SHA256,
            [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $san = [Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
        $san.AddDnsName('different.example.test')
        $san.AddDnsName($fixture.Fqdn)
        foreach ($index in 1..10) { $san.AddDnsName(('additional-' + $index + '.example.test')) }
        $request.CertificateExtensions.Add($san.Build())
        $oids = [Security.Cryptography.OidCollection]::new()
        $null = $oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids, $false))
        $rawCertificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        try {
            $fixture.Certificates = @($rawCertificate)
            & $reader -RuleId V-205645
            if (-not $Ansible.Result.compliant) { throw 'A raw native certificate with Server Authentication EKU and a matching second DNS SAN was rejected' }
            $WhatIfPreference = $true
            try {
                & $reader -RuleId V-205645
                if (-not $Ansible.Result.compliant) { throw 'Native WhatIf preference suppressed certificate EKU reads' }
            }
            finally { $WhatIfPreference = $false }
        }
        finally { $rawCertificate.Dispose() }
    }
    finally { $key.Dispose() }
    $originalExtensions = $certificate.Extensions
    foreach ($badSan in @([byte[]]@(0x30, 0x80), [byte[]]@(0x30, 0x03, 0x82, 0x02, 0x61))) {
        $certificate.Extensions = @($originalExtensions) + @([PSCustomObject]@{
                Oid = [PSCustomObject]@{ Value = '2.5.29.17' }; RawData = $badSan
            })
        $fixture.Certificates = @($certificate)
        $caught = ''
        try { & $reader -RuleId V-205645 }
        catch { $caught = $_.Exception.Message }
        if ($caught -notmatch 'certificate SAN|Certificate SAN') { throw 'Malformed certificate SAN length was accepted' }
    }
    $certificate.Extensions = $originalExtensions
    $fixture.Certificates = @($certificate)
    $fixture.CertificateName = 'different.example.test'
    & $reader -RuleId V-205645
    if ($Ansible.Result.compliant) { throw 'A certificate for another machine passed' }
}
finally { $env:COMPUTERNAME = $originalComputerName }
Write-Output 'Validated DC certificate identity/issuer decisions, dedicated inventory, hidden-share storage and Type 1 non-substitution'
