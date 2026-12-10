[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaselinePath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedBaselineSha256,
    [Parameter(Mandatory)][string]$ReportPath,
    [ValidateSet('Validate', 'Scan')][string]$Mode = 'Scan'
)
$ErrorActionPreference = 'Stop'
$started = [DateTime]::UtcNow
$baselineHash = (Get-FileHash -LiteralPath $BaselinePath -Algorithm SHA256).Hash
if ($baselineHash -ine $ExpectedBaselineSha256) { throw 'The trusted FIM manifest does not match its approved SHA256' }
$baseline = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $BaselinePath -Raw)
if ($baseline.schema_version -ne 1 -or $baseline.os_build -ne '20348' -or $baseline.roots -isnot [array] -or
    $baseline.roots.Count -eq 0 -or $baseline.approval_reference -isnot [string] -or $baseline.scope_inventory_reference -isnot [string] -or
    [string]::IsNullOrWhiteSpace($baseline.approval_reference) -or
    [string]::IsNullOrWhiteSpace($baseline.scope_inventory_reference) -or
    $baseline.files -isnot [PSCustomObject] -or
    @($baseline.files.PSObject.Properties).Count -eq 0) {
    throw 'A FIM baseline needs schema_version 1, os_build 20348, complete system roots and nonempty file-to-SHA256 entries'
}
$roots = @()
foreach ($root in $baseline.roots) {
    if ($root -isnot [string] -or
        $root -notmatch '^[A-Za-z]:\\' -or
        -not (Test-Path -LiteralPath $root -PathType Container)) {
        throw 'Every approved FIM root must be an existing local absolute directory'
    }
    $roots += [IO.Path]::GetFullPath($root).TrimEnd('\')
}
$mandatoryRoots = @($env:SystemRoot,
    $env:ProgramW6432,
    $env:ProgramFiles,
    ${env:ProgramFiles(x86)} |
        Where-Object {
            $_ -and
     (Test-Path -LiteralPath $_ -PathType Container) } |
        Sort-Object -Unique)
foreach ($required in $mandatoryRoots) {
    $required = [IO.Path]::GetFullPath($required).TrimEnd('\')
    if (@($roots | Where-Object { $required -ieq $_ -or $required.StartsWith($_ + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
        throw 'The manifest omits a Windows or Program Files system-file location'
    }
}
$expected = @{}
foreach ($property in $baseline.files.PSObject.Properties) {
    if ($property.Name -notmatch '^[A-Za-z]:\\' -or
        $property.Value -isnot [string] -or
        $property.Value -notmatch '^[0-9A-Fa-f]{64}$') {
        throw 'FIM file identities require absolute paths and SHA256 hashes'
    }
    $path = [IO.Path]::GetFullPath($property.Name)
    if (@($roots |
                Where-Object {
                    $path.StartsWith($_ +
                        '\',
                        [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
        throw 'A baseline file lies outside the declared system-file roots'
    }
    $expected[$path] = $property.Value.ToUpperInvariant()
}
if ($Mode -eq 'Validate') {
    if ($null -ne $Ansible) { $Ansible.Changed = $false; $Ansible.Result = @{ valid = $true; roots = $roots; baseline_files = $expected.Count } }
    return
}
$report = @{
    schema_version = 1; started_utc = $started.ToString('o'); completed_utc = $null
    worker_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    baseline_sha256 = $baselineHash; roots = $roots; status = 'ERROR'; files_scanned = 0
    changed = @(); added = @(); deleted = @(); errors = @()
}
try {
    $current = @{}
    $extensions = @('.exe', '.bat', '.com', '.cmd', '.dll', '.sys', '.ps1', '.psm1', '.psd1', '.ocx', '.cpl', '.scr', '.efi')
    $directories = [Collections.Generic.Stack[string]]::new()
    foreach ($root in $roots) { $directories.Push($root) }
    $visited = @{}
    while ($directories.Count -gt 0) {
        $root = $directories.Pop()
        if ($visited.ContainsKey($root)) { continue }
        $visited[$root] = $true
        # Do not silently treat a denied directory as an empty one. Reparse
        # targets require explicit root coverage; a link cannot conceal files.
        foreach ($item in Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $targets = @($item.Target)
                if ($targets.Count -eq 0) { throw 'A system-file redirection has no resolvable target' }
                foreach ($target in $targets) {
                    if (-not [IO.Path]::IsPathRooted($target)) {
                        $parent = if ($item.PSIsContainer) { $item.Parent.FullName } else { $item.DirectoryName }
                        $target = Join-Path -Path $parent -ChildPath $target
                    }
                    $target = [IO.Path]::GetFullPath($target).TrimEnd('\')
                    if (@($roots |
                                Where-Object {
                                    $target -ieq $_ -or
                                    $target.StartsWith($_ + '\',
                                        [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) {
                        throw 'A redirected system-file location is outside the approved FIM root inventory'
                    }
                }
                continue
            }
            if ($item.PSIsContainer) { $directories.Push($item.FullName); continue }
            if (($item.Extension.ToLowerInvariant() -notin $extensions -and -not $expected.ContainsKey($item.FullName))) { continue }
            if ($current.ContainsKey($item.FullName)) { continue }
            $stream = [IO.File]::Open($item.FullName,
                [IO.FileMode]::Open,
                [IO.FileAccess]::Read,
                [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)
            $algorithm = [Security.Cryptography.SHA256]::Create()
            try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
            finally { $algorithm.Dispose(); $stream.Dispose() }
            $current[$item.FullName] = $hash
            if (-not $expected.ContainsKey($item.FullName)) { $report.added += $item.FullName }
            elseif ($expected[$item.FullName] -cne $hash) { $report.changed += $item.FullName }
        }
    }
    foreach ($path in $expected.Keys) { if (-not $current.ContainsKey($path)) { $report.deleted += $path } }
    $report.files_scanned = $current.Count
    $report.status = 'COMPLETE'
    $source = 'Infra.WindowsOps.STIG2022.FIM'
    if (-not [Diagnostics.EventLog]::SourceExists($source)) { [Diagnostics.EventLog]::CreateEventSource($source, 'Application') }
    $count = $report.changed.Count + $report.added.Count + $report.deleted.Count
    $level = if ($count -gt 0) { [Diagnostics.EventLogEntryType]::Warning } else { [Diagnostics.EventLogEntryType]::Information }
    [Diagnostics.EventLog]::WriteEntry($source,
        "FIM comparison completed. Changed/new/deleted system files: $count. Protected report: $ReportPath",
        $level,
        4000)
}
catch { $report.errors += $_.Exception.Message; $report.status = 'ERROR' }
finally {
    $report.completed_utc = [DateTime]::UtcNow.ToString('o')
    $temporary = $ReportPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($temporary, ($report | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $ReportPath -Force
}
if ($report.status -ne 'COMPLETE') { exit 1 }
