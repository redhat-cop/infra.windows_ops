[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('exceptions',
                    'remove',
                    'approval_reference') }).Count) {
    throw 'Certificate-file cleanup accepts exact exceptions and reviewed removal identities only'
}
$exceptions = @{}
$remove = @{}
foreach ($kind in @('exceptions', 'remove')) {
    if ($null -eq $options.$kind) { continue }
    if ($options.$kind -isnot [array]) { throw 'Certificate-file selections must be lists' }
    foreach ($record in $options.$kind) {
        $fields = if ($kind -eq 'exceptions') { @('path', 'sha256', 'reason', 'isso_reference') } else { @('path', 'sha256') }
        if ($record -isnot [PSCustomObject] -or $record.path -isnot [string] -or -not [IO.Path]::IsPathRooted($record.path) -or
            $record.sha256 -isnot [string] -or $record.sha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
            @($record.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin $fields }).Count) {
            throw 'Every certificate-file selection requires an absolute path and SHA256'
        }
        $path = [IO.Path]::GetFullPath($record.path)
        if ([IO.Path]::GetExtension($path) -notin @('.p12', '.pfx')) { throw 'Cleanup is restricted to the two source extensions' }
        if ($kind -eq 'exceptions') {
            if ([IO.Path]::GetExtension($path) -ine '.p12' -or $record.reason -isnot [string] -or [string]::IsNullOrWhiteSpace($record.reason) -or
                $record.isso_reference -isnot [string] -or
                [string]::IsNullOrWhiteSpace($record.isso_reference) -or
                $exceptions.ContainsKey($path)) {
                throw 'Only documented required/noncertificate .p12 files qualify for a source exception'
            }
            $exceptions[$path] = $record
        }
        else {
            if ($remove.ContainsKey($path) -or
                $options.approval_reference -isnot [string] -or
                [string]::IsNullOrWhiteSpace($options.approval_reference)) {
                throw 'File removal needs a unique path/hash and approval reference'
            }
            $remove[$path] = $record
        }
    }
}
if (@($remove.Keys | Where-Object { $exceptions.ContainsKey($_) }).Count) { throw 'A file cannot be both excepted and selected for removal' }
# Enumerate local volumes, not user-mapped remote PSDrives. Include volumes
# without drive letters; inability to inspect one must remain an open finding.
$roots = @()
$pending = @()
foreach ($volume in Get-Volume -ErrorAction Stop) {
    if ([string]$volume.DriveType -in @('4', '5', 'Remote', 'CD-ROM', 'CDROM')) { continue }
    if ($volume.DriveLetter) { $roots += [string]$volume.DriveLetter + ':\' }
    elseif ($volume.Path) { $roots += [string]$volume.Path }
    else { $pending += [string]$volume.UniqueId }
}
$roots = @($roots | Sort-Object -Unique)
if ($roots.Count -eq 0) { throw 'No local filesystem roots could be enumerated' }
$stack = [Collections.Generic.Stack[string]]::new()
foreach ($root in $roots) { $stack.Push($root) }
$seen = @{}
$observed = @()
while ($stack.Count -gt 0) {
    $directory = $stack.Pop()
    if ($seen.ContainsKey($directory)) { continue }
    $seen[$directory] = $true
    try { $children = @((New-Object IO.DirectoryInfo($directory)).GetFileSystemInfos()) }
    catch { $pending += $directory; continue }
    foreach ($item in $children) {
        if (-not ([bool]($item.Attributes -band [IO.FileAttributes]::Directory)) -and $item.Extension -notin @('.p12', '.pfx')) { continue }
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            # Unresolved redirects cannot establish an all-drives clean result.
            try { $targets = @((Get-Item -LiteralPath $item.FullName -Force -ErrorAction Stop).Target) }
            catch { $pending += $item.FullName; continue }
            if ($targets.Count -eq 0) { $pending += $item.FullName; continue }
            foreach ($target in $targets) {
                if ($target -isnot [string] -or [string]::IsNullOrWhiteSpace($target)) {
                    $pending += $item.FullName
                    continue
                }
                # Never follow a local link to a remote host with the scan's
                # privileged token. Unknown remote scope requires review.
                if ($target.StartsWith('\\') -and $target -notmatch '^\\\\\?\\(?:[A-Za-z]:\\|Volume\{[0-9A-Fa-f-]+\}\\)') {
                    $pending += $item.FullName
                    continue
                }
                if (-not [IO.Path]::IsPathRooted($target)) {
                    $parent = if (([bool]($item.Attributes -band [IO.FileAttributes]::Directory))) {
                        $item.Parent.FullName
                    }
                    else {
                        $item.DirectoryName
                    }
                    $target = Join-Path -Path $parent -ChildPath $target
                }
                $target = [IO.Path]::GetFullPath($target)
                if (([bool]($item.Attributes -band [IO.FileAttributes]::Directory))) { $stack.Push($target) } else { $pending += $item.FullName }
            }
            continue
        }
        if (([bool]($item.Attributes -band [IO.FileAttributes]::Directory))) { $stack.Push($item.FullName); continue }
        if ($item.Extension -notin @('.p12', '.pfx')) { continue }
        try { $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash }
        catch { $pending += $item.FullName; continue }
        $exception = $exceptions.ContainsKey($item.FullName) -and $exceptions[$item.FullName].sha256 -ieq $hash
        $deleted = $false
        if (-not $exception -and $remove.ContainsKey($item.FullName)) {
            if ($remove[$item.FullName].sha256 -ine $hash) { throw 'A selected certificate installation file changed since approval' }
            if ($Apply) {
                $Ansible.Changed = $true
                if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($item.FullName, 'Remove the reviewed certificate installation file')) {
                    if ((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash -ine $hash) {
                        throw 'Certificate file changed before removal'
                    }
                    Remove-Item -LiteralPath $item.FullName -Force
                    $deleted = $true
                }
            }
        }
        if (-not $deleted) { $observed += @{ path = $item.FullName; sha256 = $hash; source_exception = $exception; compliant = $exception } }
    }
}
$Ansible.Result = @{
    assessment_complete = $pending.Count -eq 0
    applicable = $true
    observed = $observed
    pending = $pending
    compliant = @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
