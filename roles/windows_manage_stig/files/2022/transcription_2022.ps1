[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('V-254384')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('directory',
                'writer_sids',
                'approval_reference')).Count) {
    throw 'Transcription accepts a dedicated output directory, approved writer SIDs and approval reference'
}
$policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
$existing = Get-ItemProperty -LiteralPath $policy -ErrorAction SilentlyContinue
$directory = if ($options.directory) { [string]$options.directory } else { [string]$existing.OutputDirectory }
$writers = if ($null -ne $options.writer_sids) { @($options.writer_sids) } else { @('S-1-5-11', 'S-1-5-32-545') }
if ($writers.Count -eq 0 -or
    @($writers |
            Where-Object {
                $_ -isnot [string] -or
                $_ -notmatch '^S-1-(?:[0-9]+-)*[0-9]+$' -or
                $_ -in @('S-1-5-18',
                    'S-1-5-32-544') }).Count -or
    @($writers |
            Sort-Object -Unique).Count -ne $writers.Count) {
    throw 'Select unique standard-writer SIDs; administrator and SYSTEM rights are fixed'
}
$pending = @(); $observed = @(); $complete = $true
if (-not $directory) { $pending += 'Supply or configure the dedicated transcript output directory'; $complete = $false }
else {
    if (-not [IO.Path]::IsPathRooted($directory)) { throw 'The transcription directory must be absolute' }
    $directory = [IO.Path]::GetFullPath($directory).TrimEnd('\')
    $localRoot = if ($directory -notmatch '^\\\\') { [IO.Path]::GetPathRoot($directory).TrimEnd('\') } else { '' }
    $forbidden = @($localRoot, $env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, (Join-Path $env:SystemDrive 'Users'))
    if ($directory -in $forbidden) { throw 'Use a dedicated transcription directory, never a system/data root' }
    if ($Apply -and
        $options.directory -and
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Changing transcription location or permissions requires its approval reference'
    }
    if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
        if ($Apply -and $options.directory) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($directory, 'Create the dedicated transcription log directory')) {
                $null = New-Item -ItemType Directory -Path $directory -Force
            }
        }
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { $pending += 'The output directory does not exist'; $complete = $false }
    }
    if (Test-Path -LiteralPath $directory -PathType Container) {
        $root = Get-Item -LiteralPath $directory -Force
        if ($root.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The transcription root must not redirect to another path' }
        $items = @($root) + @(Get-ChildItem -LiteralPath $directory -Force -Recurse -ErrorAction Stop)
        if (@($items |
                    Where-Object {
                        $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
            throw 'Resolve transcript reparse points before changing ACLs'
        }
        foreach ($item in $items) {
            $acl = Get-Acl -LiteralPath $item.FullName
            $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
            $adminOk = $true
            foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
                $mask = 0
                foreach ($ace in $rules |
                        Where-Object {
                            $_.IdentityReference.Value -eq $sid -and
                            $_.AccessControlType -eq 'Allow' -and
                            -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) }) {
                    $mask = $mask -bor [int]$ace.FileSystemRights
                }
                if (($mask -band 0x1F01FF) -ne 0x1F01FF) { $adminOk = $false }
            }
            $bad = @($rules | Where-Object {
                    $_.AccessControlType -eq 'Deny' -or
                    ($_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
                    ($_.IdentityReference.Value -notin $writers -or ([int]$_.FileSystemRights -band (-bnot 0x100006)) -ne 0))
                }).Count -gt 0
            $writerOk = $true
            foreach ($sid in $writers) {
                $mask = 0
                foreach ($ace in $rules |
                        Where-Object {
                            $_.IdentityReference.Value -eq $sid -and
                            $_.AccessControlType -eq 'Allow' -and
                            -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) }) {
                    $mask = $mask -bor [int]$ace.FileSystemRights
                }
                if (($mask -band 6) -ne 6) { $writerOk = $false }
            }
            $ok = $adminOk -and $writerOk -and -not $bad
            $observed += @{ path = $item.FullName; directory = [bool]$item.PSIsContainer; compliant = $ok }
            if (-not $ok -and $Apply -and $options.directory) {
                $Ansible.Changed = $true
                if (-not $Ansible.CheckMode -and
                    $PSCmdlet.ShouldProcess($item.FullName,
                        'Apply the source transcription full-control and write-only ACL')) {
                    $newAcl = if ($item.PSIsContainer) {
                        New-Object Security.AccessControl.DirectorySecurity
                    }
                    else {
                        New-Object Security.AccessControl.FileSecurity
                    }
                    $newAcl.SetAccessRuleProtection($true, $false)
                    $inherit = if ($item.PSIsContainer) {
                        [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
                    }
                    else {
                        [Security.AccessControl.InheritanceFlags]::None
                    }
                    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544') + $writers) {
                        $rights = if ($sid -in $writers) {
                            [Security.AccessControl.FileSystemRights]6
                        }
                        else {
                            [Security.AccessControl.FileSystemRights]::FullControl
                        }
                        $ace = New-Object Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$sid,
                            $rights,
                            $inherit,
                            [Security.AccessControl.PropagationFlags]::None,
                            [Security.AccessControl.AccessControlType]::Allow)
                        $newAcl.AddAccessRule($ace)
                    }
                    Set-Acl -LiteralPath $item.FullName -AclObject $newAcl
                }
            }
        }
    }
}
if ($Apply -and $options.directory) {
    if ($existing.EnableTranscripting -ne 1 -or [string]$existing.OutputDirectory -cne $directory) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($policy, 'Enable transcription and its approved protected output location')) {
            $null = New-Item -Path $policy -Force
            $null = New-ItemProperty -LiteralPath $policy -Name EnableTranscripting -Value 1 -PropertyType DWord -Force
            $null = New-ItemProperty -LiteralPath $policy -Name OutputDirectory -Value $directory -PropertyType String -Force
        }
    }
}
$Ansible.Result = @{
    assessment_complete = $complete; applicable = $true
    compliant = $complete -and
    $existing.EnableTranscripting -eq 1 -and
    [string]$existing.OutputDirectory -ceq $directory -and
    @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
    observed = @{
        enabled = $existing.EnableTranscripting
        configured_directory = [string]$existing.OutputDirectory
        directory = $directory
        entries = $observed
    }
    pending = $pending
    manual_requirements = @(('Approve the storage location and standard-writer identities; network-share authentication and the ' +
            'remote server must permit independent ACL verification'))
    notes = ('2022 compound check: enablement, output directory, write-only standard access and every existing ' +
        'transcript ACL. Independent reread determines PASS; no registry-only shortcut.')
}
