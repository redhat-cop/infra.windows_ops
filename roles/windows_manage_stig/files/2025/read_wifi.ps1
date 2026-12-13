[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
# Follow the source's adapter-type query, including renamed interfaces.
$adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.PhysicalMediaType -eq 'Native 802.11' })
$evidence = @(foreach ($adapter in $adapters) {
        @{ name = $adapter.Name; status = [string]$adapter.Status; physical_media_type = [string]$adapter.PhysicalMediaType }
    })
$Ansible.Result = @{ compliant = $adapters.Count -eq 0; value = $evidence }
