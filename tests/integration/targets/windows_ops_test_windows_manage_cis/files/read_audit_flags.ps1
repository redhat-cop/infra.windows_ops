[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [guid[]]$Guids
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$csv = & auditpol.exe /get /category:* /r
if ($LASTEXITCODE -ne 0) { throw "Independent auditpol query failed: $LASTEXITCODE" }
$rows = @($csv | ConvertFrom-Csv)
$policies = @{}
foreach ($guid in $Guids) {
    $id = $guid.ToString('B').ToLowerInvariant()
    $selected = @($rows | Where-Object { $_.'Subcategory GUID' -eq $id })
    if ($selected.Count -ne 1) { throw "Missing or ambiguous auditpol source GUID: $id" }
    $setting = $selected[0].'Inclusion Setting'.ToLowerInvariant()
    if ($setting -notin @('no auditing', 'success', 'failure', 'success and failure')) {
        throw "Unsupported auditpol evidence for $id"
    }
    $mask = 0
    if ($setting -match 'success') { $mask += 1 }
    if ($setting -match 'failure') { $mask += 2 }
    $auditType = switch ($mask) {
        0 { 'none' }
        1 { 'success' }
        2 { 'failure' }
        3 { 'success,failure' }
    }
    $policies[$id] = @{
        subcategory = $selected[0].Subcategory
        mask = $mask
        audit_type = $auditType
    }
}
$Ansible.Result = @{ policies = $policies }
