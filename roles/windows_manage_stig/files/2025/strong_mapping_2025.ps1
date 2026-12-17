[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties | Where-Object Name -NotIn @('tuples', 'approval_reference')).Count) {
    throw 'Unexpected strong certificate mapping option'
}
function Test-MappingTuple([string[]]$Values) {
    if ($Values.Count -eq 0) { return $false }
    $seen = @{}
    foreach ($value in $Values) {
        $parts = $value -split ';'
        if ($parts.Count -ne 3) { return $false }
        $thumbprint = $parts[0].Trim().ToUpperInvariant()
        if ($thumbprint -notmatch '^[0-9A-F]{40}$' -or $seen.ContainsKey($thumbprint)) { return $false }
        $seen[$thumbprint] = $true
        $oids = @($parts[1] -split ',' | ForEach-Object { $_.Trim() })
        $methods = @($parts[2] -split ',' | ForEach-Object { $_.Trim() })
        if ($oids.Count -eq 0 -or @($oids | Where-Object { $_ -notmatch '^[0-2](\.\d+)+$' }).Count -or
            $methods.Count -eq 0 -or @($methods | Where-Object { $_ -notmatch '^(IssuerSubject|UPNSuffix=[A-Za-z0-9.-]+)$' }).Count) { return $false }
    }
    return $true
}
$configured = $null -ne $options.tuples
$desired = @()
if ($configured) {
    if ($options.tuples -isnot [array] -or @($options.tuples | Where-Object { $_ -isnot [string] }).Count -or
        -not (Test-MappingTuple $options.tuples) -or [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Each approved mapping needs one unique CA thumbprint, policy OIDs and name-match methods in that order'
    }
    $desired = @($options.tuples)
}
$path = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters'
$policy = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
$values = if ($null -ne $policy.StrongNameMatchesList) { @($policy.StrongNameMatchesList) } else { @() }
$valid = $null -ne $policy -and $policy.UseStrongNameMatches -eq 1 -and (Test-MappingTuple $values)
if ($configured) { $valid = $valid -and ($values -join "`n") -ceq ($desired -join "`n") }
if ($Apply -and $configured -and -not $valid) {
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($path, 'Configure approved source-prescribed strong name mapping tuples')) {
        $null = New-Item -Path $path -Force
        $null = New-ItemProperty -LiteralPath $path -Name UseStrongNameMatches -PropertyType DWord -Value 1 -Force
        $null = New-ItemProperty -LiteralPath $path -Name StrongNameMatchesList -PropertyType MultiString -Value $desired -Force
    }
}
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = $valid
    observed = @{ enabled = $null -ne $policy -and $policy.UseStrongNameMatches -eq 1; tuples = $values }
    pending = if (-not $valid -and -not $configured) { @('PKI owner must supply the approved CA thumbprints, OIDs and name mappings') } else { @() }
}
