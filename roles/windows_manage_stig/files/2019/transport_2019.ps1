[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('required',
                    'shares',
                    'data_owner_reference',
                    'complete_flow_inventory_reference') }).Count) {
    throw 'Transport protection requires explicit data-owner applicability and a complete flow inventory'
}
$configured = $null -ne $options.required
if ($configured -and
     ($options.required -isnot [bool] -or
    $options.data_owner_reference -isnot [string] -or
    [string]::IsNullOrWhiteSpace($options.data_owner_reference))) {
    throw 'The data owner must explicitly decide whether strict protection is required'
}
$observed = @()
if ($configured -and $options.required) {
    if ($options.shares -isnot [array] -or $options.shares.Count -eq 0 -or
        @($options.shares | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or
        @($options.shares | Sort-Object -Unique).Count -ne $options.shares.Count -or
        $options.complete_flow_inventory_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.complete_flow_inventory_reference)) {
        throw 'The SMB backend requires exact share names and owner confirmation that these cover every required flow'
    }
    foreach ($name in $options.shares) {
        $shares = @(Get-SmbShare -Name $name)
        if ($shares.Count -ne 1 -or $shares[0].Special) { throw 'Select an existing non-system data share only' }
        $share = $shares[0]
        if ($Apply -and -not $share.EncryptData) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($name,
                    'Require SMB encryption for the approved data flow')) {
                Set-SmbShare -Name $name -EncryptData $true -Force |
                    Out-Null
            }
        }
        $sessions = @(Get-SmbSession | Where-Object { $_.NumOpens -gt 0 })
        # The share policy rejects unencrypted opens; current server sessions
        # are supplementary evidence, never a substitute for that policy.
        $observed += @{ share = $name; encryption_required = [bool]$share.EncryptData; smb_sessions = $sessions.Count; compliant = [bool]$share.EncryptData }
    }
}
$Ansible.Result = @{
    assessment_complete = $configured
    applicable = $configured -and
    $options.required
    observed = $observed
    compliant = $configured -and
    @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
