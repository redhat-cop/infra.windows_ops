[CmdletBinding()]
param([string[]]$ApprovedPeers = @())
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
foreach ($peer in $ApprovedPeers) {
    if ($peer -notmatch '^[A-Za-z0-9][A-Za-z0-9.:-]*(,0x[0-9A-Fa-f]+)?$') {
        throw 'A time peer must be a host/IP optionally followed by a hexadecimal W32Time flag'
    }
}
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$isPdc = $false
if ($computer.PartOfDomain) {
    $domain = [DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
    try { $isPdc = $domain.PdcRoleOwner.Name.Split('.')[0] -ieq $env:COMPUTERNAME }
    finally { $domain.Dispose() }
}
$requiresHierarchy = [bool]$computer.PartOfDomain -and -not $isPdc
$configuration = @(& "$env:SystemRoot\System32\w32tm.exe" /query /configuration)
if ($LASTEXITCODE -ne 0) { throw "W32Time configuration query failed ($LASTEXITCODE)" }
$typeLines = @($configuration | Where-Object { $_ -match '^\s*Type:\s*(\S+)\s+\(' })
$peerLines = @($configuration | Where-Object { $_ -match '^\s*NtpServer:\s*(.*?)\s+\(' })
if ($typeLines.Count -ne 1) { throw 'Effective W32Time Type was missing or ambiguous; no registry-only PASS is accepted' }
$null = $typeLines[0] -match '^\s*Type:\s*(\S+)\s+\('
$type = $Matches[1]
$peers = @()
if ($peerLines.Count -gt 1) { throw 'Effective W32Time NtpServer was ambiguous' }
if ($peerLines.Count -eq 1) {
    $null = $peerLines[0] -match '^\s*NtpServer:\s*(.*?)\s+\('
    $peers = @($Matches[1].Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
}
$approvedHosts = @($ApprovedPeers | ForEach-Object { $_.Split(',')[0].ToLowerInvariant() })
$unapproved = @($peers | Where-Object { $_.Split(',')[0].ToLowerInvariant() -notin $approvedHosts })
$compliant = if ($requiresHierarchy) { $type -eq 'NT5DS' } else {
    $type -eq 'NTP' -and $peers.Count -gt 0 -and $approvedHosts.Count -gt 0 -and $unapproved.Count -eq 0
}
$Ansible.Result = @{
    compliant = [bool]$compliant
    requires_domain_hierarchy = $requiresHierarchy
    observed = @{ type = $type; peers = $peers; pdc_emulator = $isPdc }
    pending_inputs = @($(if (-not $requiresHierarchy -and $ApprovedPeers.Count -eq 0) { 'approved_peers' }))
}
