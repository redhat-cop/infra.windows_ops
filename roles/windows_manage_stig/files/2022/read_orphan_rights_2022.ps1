[CmdletBinding()]
param([string]$OptionsJson = '{}')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('obsolete_sids',
                    'approval_reference') }).Count) {
    throw 'Orphan-right remediation accepts obsolete_sids and approval_reference only'
}
$obsolete = @()
if ($null -ne $options.obsolete_sids) {
    if ($options.obsolete_sids -isnot [array] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Obsolete SIDs require an exact list and the directory/account owner approval_reference'
    }
    foreach ($sid in $options.obsolete_sids) {
        if ($sid -isnot [string] -or $sid -notmatch '^S-1-\d+(-\d+)+$') { throw 'Obsolete identity entries must be complete SIDs' }
        try {
            $null = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount])
            throw 'An approved obsolete SID currently resolves to a valid principal; review the stale removal approval'
        }
        catch [Security.Principal.IdentityNotMappedException] {
            # An unresolvable SID is precisely the reviewed obsolete identity.
            $null = $_
        }
        $obsolete += $sid
    }
}
$temporary = [IO.Path]::GetTempFileName()
$assignments = @()
$unresolved = @()
$removals = @()
try {
    Set-Content -LiteralPath $temporary -Value '' -Encoding Unicode
    $arguments = @('/export', '/cfg', $temporary, '/areas', 'USER_RIGHTS', '/quiet')
    if ((Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain) { $arguments += '/mergedpolicy' }
    & "$env:SystemRoot\System32\secedit.exe" @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'The effective user-rights export failed' }
    $inRights = $false
    $found = $false
    foreach ($line in Get-Content -LiteralPath $temporary) {
        if ($line -match '^\[(.+)\]$') {
            $inRights = $Matches[1] -eq 'Privilege Rights'
            if ($inRights) { $found = $true }
            continue
        }
        if (-not $inRights -or $line -notmatch '^\s*(Se\w+)\s*=(.*)$') { continue }
        $right = $Matches[1]
        $principals = $Matches[2]
        $sids = @()
        $remove = @()
        foreach ($entry in $principals.Split(',') | Where-Object { $_.Trim() }) {
            $sid = $entry.Trim().TrimStart('*')
            if ($sid -notmatch '^S-1-') { $sid = ([Security.Principal.NTAccount]$sid).Translate([Security.Principal.SecurityIdentifier]).Value }
            $null = New-Object Security.Principal.SecurityIdentifier($sid)
            $sids += $sid
            try { $null = ([Security.Principal.SecurityIdentifier]$sid).Translate([Security.Principal.NTAccount]) }
            catch [Security.Principal.IdentityNotMappedException] {
                $unresolved += @{ right = $right; sid = $sid; approved_obsolete = $sid -in $obsolete }
                if ($sid -in $obsolete) { $remove += $sid }
            }
        }
        $assignments += @{ right = $right; sids = @($sids | Sort-Object -Unique) }
        if ($remove.Count) { $removals += @{ right = $right; sids = @($remove | Sort-Object -Unique) } }
    }
    if (-not $found) { throw 'Effective export did not contain the Privilege Rights section' }
}
finally { Remove-Item -LiteralPath $temporary -Force }
$Ansible.Result = @{
    compliant = $unresolved.Count -eq 0
    assessment_complete = @($unresolved | Where-Object { -not $_.approved_obsolete }).Count -eq 0
    assignments = @($assignments | Sort-Object right)
    observed = $unresolved
    removals = $removals
}
