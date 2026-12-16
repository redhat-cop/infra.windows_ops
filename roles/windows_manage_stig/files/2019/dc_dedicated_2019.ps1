[CmdletBinding()]
param([ValidateSet('V-205695')][string]$RuleId, [string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('required_roles',
                'required_products',
                'remove_roles',
                'remove_products',
                'approval_reference')).Count) {
    throw 'Unexpected dedicated-DC option'
}
if ((Get-CimInstance Win32_ComputerSystem).DomainRole -notin @(4, 5)) { throw 'V-205695 requires a native DC' }
$configured = $null -ne $options.required_roles -and $null -ne $options.required_products
if ($configured -and
 ($options.required_roles -isnot [array] -or
    $options.required_products -isnot [array] -or
    [string]::IsNullOrWhiteSpace($options.approval_reference))) {
    throw 'Approve the complete required roles and product inventory'
}
$roles = @(Get-WindowsFeature | Where-Object { $_.Installed -and $_.FeatureType -eq 'Role' } | ForEach-Object { $_.Name })
$products = @()
foreach ($path in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    if (Test-Path -LiteralPath $path) {
        $products += @(Get-ChildItem -LiteralPath $path |
                ForEach-Object {
                    Get-ItemProperty -LiteralPath $_.PSPath } |
                Where-Object {
                    $_.DisplayName -and
                    -not $_.SystemComponent -and
                    -not $_.ParentKeyName } |
                ForEach-Object {
                    @{
                        product_id = $_.PSChildName
                        display_name = $_.DisplayName
                    } })
    }
}
$extraRoles = @($roles | Where-Object { $_ -notin @($options.required_roles) })
$extraProducts = @($products | Where-Object { $_.product_id -notin @($options.required_products) })
foreach ($key in @('required_roles', 'required_products', 'remove_roles', 'remove_products')) {
    if ($null -ne $options.$key -and
 ($options.$key -isnot [array] -or
        @($options.$key |
                Where-Object {
                    $_ -isnot [string] -or
                    [string]::IsNullOrWhiteSpace($_) }).Count)) {
        throw 'Role and product selections must be exact identifier lists'
    }
}
if (@($options.remove_roles |
            Where-Object {
                $null -ne $_ } |
            Where-Object {
                $_ -notin $extraRoles -or
                $_ -in @('AD-Domain-Services',
                    'DNS',
                    'FileAndStorage-Services') }).Count -or
    @($options.remove_products | Where-Object { $null -ne $_ } | Where-Object { $_ -notin @($extraProducts | ForEach-Object { $_.product_id }) }).Count -or
    ((@($options.remove_roles |
                Where-Object {
                    $null -ne $_ }).Count -or
        @($options.remove_products |
                Where-Object {
                    $null -ne $_ }).Count) -and
    -not $configured)) {
    throw 'Remove only approved unneeded products or noncore roles; DC demotion is never a cleanup action'
}
$Ansible.Result = @{
    assessment_complete = $configured; applicable = $true; compliant = $configured -and $extraRoles.Count -eq 0 -and $extraProducts.Count -eq 0
    observed = @{ roles = $roles; products = $products; unneeded_roles = $extraRoles; unneeded_products = $extraProducts }
    remove_roles = @($options.remove_roles | Where-Object { $_ -in $extraRoles })
    remove_products = @($options.remove_products | Where-Object { $_ -in @($extraProducts | ForEach-Object { $_.product_id }) })
    pending = if ($configured) { @() } else { @('The system owner must classify every installed role and product for dedicated DC use') }
    manual_requirements = @('The DC owner approves business necessity; review application data, backups, dependencies and reboots before removal')
    notes = ('Inventory actual installed roles and uninstall registry entries without Win32_Product side effects; ' +
        'reconcile only explicitly approved removals.')
}
