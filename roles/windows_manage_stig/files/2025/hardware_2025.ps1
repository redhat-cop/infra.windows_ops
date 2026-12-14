[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or @($options.PSObject.Properties | Where-Object Name -NotIn @(
            'approved_instance_ids', 'disable_instance_ids', 'inventory_reference')).Count) { throw 'Unexpected hardware option' }
$devices = @(Get-PnpDevice -PresentOnly)
$observed = @($devices | Sort-Object InstanceId | Select-Object InstanceId, Class, Status)
$configured = $null -ne $options.approved_instance_ids
if (-not $configured) {
    $Ansible.Result = @{ assessment_complete = $false
        applicable = $true
        compliant = $false
        observed = $observed
        pending = @('Supply the ISSO/ISSM-approved complete device inventory')
    }
    return
}
if ($options.approved_instance_ids -isnot [array] -or $options.approved_instance_ids.Count -eq 0 -or
    @($options.approved_instance_ids | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -or
    [string]::IsNullOrWhiteSpace($options.inventory_reference) -or
    ($null -ne $options.disable_instance_ids -and $options.disable_instance_ids -isnot [array])) {
    throw 'Supply exact device instance IDs and an approved inventory reference'
}
$approved = @($options.approved_instance_ids | Sort-Object -Unique)
$disabled = @($options.disable_instance_ids | Where-Object { $null -ne $_ })
foreach ($id in $disabled) {
    $selectedMatches = @($devices | Where-Object InstanceId -EQ $id)
    if ($id -isnot [string] -or $selectedMatches.Count -ne 1 -or $id -in $approved -or
        $selectedMatches[0].Class -in @('System', 'Computer', 'Net', 'DiskDrive', 'Volume', 'HDC', 'SCSIAdapter', 'USB', 'SecurityDevices')) {
        throw 'Only explicitly selected unapproved noncritical peripherals may be disabled; remove critical hardware during approved maintenance'
    }
    if ($Apply -and (Get-PnpDeviceProperty -InstanceId $id -KeyName DEVPKEY_Device_ProblemCode).Data -ne 22) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($id, 'Disable explicitly unapproved peripheral')) {
            Disable-PnpDevice -InstanceId $id -Confirm:$false
        }
    }
}
$path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions'
$policy = Get-ItemProperty -LiteralPath $path -ErrorAction SilentlyContinue
$listPath = Join-Path -Path $path -ChildPath 'AllowInstanceIDs'
$allowedNow = @()
if (Test-Path -LiteralPath $listPath) {
    $key = Get-Item -LiteralPath $listPath
    $allowedNow = @($key.GetValueNames() | ForEach-Object { [string]$key.GetValue($_) } | Sort-Object -Unique)
}
# Existing class/device allow policies can bypass DenyUnspecified. Require their
# owner to reconcile them instead of deleting unrelated device-management policy.
$conflicts = @()
foreach ($name in @('AllowDeviceClasses', 'AllowDeviceIDs', 'AllowAdminInstall', 'AllowDenyLayered')) {
    if ($policy.$name -eq 1) { $conflicts += $name }
}
$policyOk = $null -ne $policy -and $policy.DenyUnspecified -eq 1 -and $policy.AllowInstanceIDs -eq 1 -and
($approved -join "`n") -ceq ($allowedNow -join "`n") -and $conflicts.Count -eq 0
if ($Apply -and -not $policyOk -and $conflicts.Count -eq 0) {
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($path, 'Enforce the approved device installation allowlist')) {
        $null = New-Item -Path $path -Force
        $null = New-Item -Path $listPath -Force
        $key = Get-Item -LiteralPath $listPath
        foreach ($name in $key.GetValueNames()) { $key.DeleteValue($name) }
        for ($i = 0; $i -lt $approved.Count; $i++) { $key.SetValue([string]($i + 1), $approved[$i], [Microsoft.Win32.RegistryValueKind]::String) }
        $null = New-ItemProperty -LiteralPath $path -Name AllowInstanceIDs -PropertyType DWord -Value 1 -Force
        $null = New-ItemProperty -LiteralPath $path -Name DenyUnspecified -PropertyType DWord -Value 1 -Force
    }
}
$bad = @($devices | Where-Object {
        $_.InstanceId -notin $approved -and
        (Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_ProblemCode).Data -ne 22 })
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = $policyOk -and $bad.Count -eq 0
    observed = @{ devices = $observed
        allowed_instance_ids = $allowedNow
        policy_enforced = $policyOk
        unapproved = @($bad.InstanceId)
        conflicting_policies = $conflicts
    }
    pending = @($bad.InstanceId) + $conflicts
}
