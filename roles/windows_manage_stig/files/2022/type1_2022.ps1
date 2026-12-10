[CmdletBinding()]
param([ValidateSet('V-254398')][string]$RuleId, [string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('lower_classified_network',
                'classification_reference',
                'equipment_review_reference')).Count) {
    throw 'Unexpected Type 1 classification input'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'V-254398 requires a native DC' }
Import-Module ActiveDirectory
$partners = @(Get-ADReplicationPartnerMetadata -Target $env:COMPUTERNAME -Scope Server |
        Select-Object Server,
        Partner,
        Partition,
        LastReplicationSuccess,
        LastReplicationResult)
$configured = $options.lower_classified_network -is [bool] -and -not [string]::IsNullOrWhiteSpace($options.classification_reference)
$required = -not $configured -or $options.lower_classified_network
$Ansible.Result = @{
    assessment_complete = $configured -and -not $required; applicable = $required; compliant = $false
    observed = @{
        replication_partners = $partners
        lower_classified_network = $options.lower_classified_network
        physical_type1_verification = 'UNVERIFIED'
    }
    pending = if ($required) {
        @(('Inspect the approved network diagram, all replication paths and the actual NSA Type 1 equipment and ' +
                'operating configuration'))
    }
    else {
        @()
    }
    manual_requirements = @(('A classification authority determines relative network classification. Qualified personnel install ' +
            'and verify approved external Type 1 cryptographic equipment. Windows TLS/IPsec or an ' +
            'equipment-reference string cannot establish this requirement.'))
    notes = ('Automatically discover replication partners. Never turn a classification assertion or physical ' +
        'equipment attestation into a machine-verified PASS.')
}
