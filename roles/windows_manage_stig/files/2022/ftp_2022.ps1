[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254279', 'V-254280')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject]) { throw 'FTP options must be a mapping' }
$allowedOptions = if ($RuleId -eq 'V-254280') { @('directories', 'approval_reference') } else { @() }
if (@($options.PSObject.Properties | Where-Object { $_.Name -notin $allowedOptions }).Count) { throw 'Unexpected FTP option' }
$feature = @(Get-WindowsFeature -Name Web-Ftp-Service)
if ($feature.Count -ne 1) { throw 'FTP feature information is missing or ambiguous' }
if (-not $feature[0].Installed) {
    $Ansible.Result = @{ applicable = $false; compliant = $false; observed = 'Web-Ftp-Service is not installed'; pending_inputs = @() }
    return
}
Add-Type -LiteralPath "$env:SystemRoot\System32\inetsrv\Microsoft.Web.Administration.dll"
function Get-AnonymousElement($Element) {
    return $Element.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('authentication').GetChildElement('anonymousAuthentication')
}
function Test-SharedFolder([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if ($expanded -notmatch '^[A-Za-z]:\\') { return $false }
    $full = [IO.Path]::GetFullPath($expanded).TrimEnd('\')
    if ($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')) { return $false }
    $forbidden = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)})
    foreach ($area in $forbidden | Where-Object { $_ }) {
        $area = [IO.Path]::GetFullPath($area).TrimEnd('\')
        if ($full -ieq $area -or $full.StartsWith($area + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return $false }
    # Refuse unresolved redirections. This deliberately retains a pending
    # qualification instead of declaring a junction/remote share safe merely
    # because its visible path is below an innocuous folder name.
    $cursor = Get-Item -LiteralPath $full -Force
    while ($null -ne $cursor) {
        if ($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        $cursor = $cursor.Parent
    }
    $redirected = @(Get-ChildItem -LiteralPath $full -Recurse -Force -ErrorAction Stop |
            Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint })
    return $redirected.Count -eq 0
}
$desired = @{}
if ($null -ne $options.directories) {
    if ($options.directories -isnot [array]) { throw 'FTP directories must be a list of site, virtual_path and physical_path mappings' }
    if ([string]::IsNullOrWhiteSpace($options.approval_reference)) { throw 'FTP directory changes require the resource-owner approval reference' }
    foreach ($item in $options.directories) {
        if ($item -isnot [PSCustomObject] -or (@($item.PSObject.Properties.Name | Sort-Object) -join ',') -ne 'physical_path,site,virtual_path') {
            throw 'Each FTP directory needs exactly site, virtual_path and physical_path'
        }
        if ($item.site -isnot [string] -or -not $item.site -or $item.virtual_path -isnot [string] -or
            -not $item.virtual_path.StartsWith('/') -or $item.physical_path -isnot [string] -or
            -not (Test-SharedFolder $item.physical_path)) {
            throw 'The requested FTP folder is missing, redirected or includes a prohibited system area'
        }
        $key = $item.site + '|' + $item.virtual_path
        if ($desired.ContainsKey($key)) { throw 'Duplicate FTP directory input' }
        $desired[$key] = $item.physical_path
    }
}
$manager = New-Object Microsoft.Web.Administration.ServerManager
try {
    $configuration = $manager.GetApplicationHostConfiguration()
    $section = $configuration.GetSection('system.applicationHost/sites')
    $sites = @($manager.Sites | Where-Object { @($_.Bindings | Where-Object Protocol -EQ 'ftp').Count -gt 0 })
    $observed = @()
    $pending = @()
    $changed = $false
    if ($RuleId -eq 'V-254279') {
        $elements = @(@{ name = 'siteDefaults'; value = (Get-AnonymousElement $section.GetChildElement('siteDefaults')) })
        foreach ($site in $sites) { $elements += @{ name = $site.Name; value = (Get-AnonymousElement $site) } }
        foreach ($entry in $elements) {
            $enabled = [bool]$entry.value['enabled']
            $observed += @{ site = $entry.name; anonymous_enabled = $enabled; compliant = -not $enabled }
            if ($Apply -and $enabled -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($entry.name, 'Disable FTP anonymous authentication')) {
                $entry.value['enabled'] = $false
                $changed = $true
            }
        }
    }
    else {
        foreach ($site in $sites) {
            foreach ($application in $site.Applications) {
                foreach ($directory in $application.VirtualDirectories) {
                    $virtual = ($application.Path.TrimEnd('/') + $directory.Path)
                    $key = $site.Name + '|' + $virtual
                    $path = [string]$directory.PhysicalPath
                    $safe = Test-SharedFolder $path
                    $observed += @{ site = $site.Name; virtual_path = $virtual; physical_path = $path; compliant = $safe }
                    if (-not $safe) {
                        if (-not $desired.ContainsKey($key)) { $pending += $key }
                        elseif ($Apply -and -not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($key, 'Use the approved shared FTP folder')) {
                            $directory.PhysicalPath = $desired[$key]
                            $changed = $true
                        }
                    }
                    $null = $desired.Remove($key)
                }
            }
        }
        if ($desired.Count) { throw 'A supplied FTP directory does not identify an existing FTP site/virtual directory' }
    }
    if ($changed) { $manager.CommitChanges(); $Ansible.Changed = $true }
    $Ansible.Result = @{
        applicable = $true
        compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
        observed = $observed
        pending_inputs = $pending
    }
}
finally { $manager.Dispose() }
