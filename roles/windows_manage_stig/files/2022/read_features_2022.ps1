[CmdletBinding()]
param([string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('required_features',
                    'approval_reference') }).Count) {
    throw 'Feature documentation accepts only required_features and approval_reference'
}
$features = @(Get-WindowsFeature -ErrorAction Stop)
if ($features.Count -eq 0) { throw 'Windows returned no feature inventory' }
$installed = @($features | Where-Object Installed | Select-Object -ExpandProperty Name | Sort-Object)
$approved = @()
$configured = $null -ne $options.required_features
if ($configured) {
    if ($options.required_features -isnot [array] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) { throw 'Required features must be a list with an approval reference' }
    foreach ($name in $options.required_features) {
        if ($name -isnot [string] -or $name -notin $features.Name) { throw 'An approved feature is not an exact native Windows feature name' }
    }
    $approved = @($options.required_features | Sort-Object -Unique)
    if ($approved.Count -ne $options.required_features.Count) { throw 'Duplicate approved feature name' }
    if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -in @(4, 5) -and 'AD-Domain-Services' -notin $approved) {
        throw 'A domain controller cannot have its AD DS role removed by the feature-documentation rule'
    }
}
$documentPath = Join-Path -Path $env:ProgramData -ChildPath 'Ansible\STIG\2022\required-features.json'
$documentMatches = $false
if (Test-Path -LiteralPath $documentPath -PathType Leaf) {
    $document = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $documentPath -Raw)
    $documentMatches = $configured -and $document.approval_reference -ceq $options.approval_reference -and
        (@($document.required_features | Sort-Object) -join '|') -ceq ($approved -join '|')
}
$unapproved = if ($configured) { @($installed | Where-Object { $_ -notin $approved }) } else { @() }
$Ansible.Result = @{
    configured = $configured
    compliant = $configured -and $documentMatches -and $unapproved.Count -eq 0
    observed = @{ installed = $installed; required_features_documented = $documentMatches; unapproved_installed = @($unapproved) }
    document_path = $documentPath
    required_features = $approved
    unapproved_features = @($unapproved)
}
