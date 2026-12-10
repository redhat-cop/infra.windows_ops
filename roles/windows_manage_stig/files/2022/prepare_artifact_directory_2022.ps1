[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('FIM', 'AuditArchive', 'PasswordReceipts', 'FBCA', 'AuditForwarding', 'Krbtgt')][string]$Purpose)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$base = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022'
$leaf = Join-Path -Path $base -ChildPath $Purpose
foreach ($path in @($base, $leaf)) {
    $exists = Test-Path -LiteralPath $path
    if ($exists) {
        $item = Get-Item -LiteralPath $path -Force
        if (-not $item.PSIsContainer -or
             ($item.Attributes -band
            [IO.FileAttributes]::ReparsePoint)) {
            throw 'The private STIG artifact path is not a regular directory'
        }
        $acl = Get-Acl -LiteralPath $path
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $current = [Security.Principal.WindowsIdentity]::GetCurrent()
        $administrator = (New-Object Security.Principal.WindowsPrincipal($current)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($owner -notin @('S-1-5-18', 'S-1-5-32-544') -and -not ($administrator -and $owner -eq $current.User.Value)) {
            throw 'The private artifact directory is owned by an untrusted identity; no credential or executable is written'
        }
    }
    $security = New-Object Security.AccessControl.DirectorySecurity
    $security.SetAccessRuleProtection($true, $false)
    $security.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity,
                    'FullControl',
                    'ContainerInherit,ObjectInherit',
                    'None',
                    'Allow')))
    }
    $matchesDesired = $false
    if ($exists) {
        $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
        $matchesDesired = $acl.AreAccessRulesProtected -and $owner -eq 'S-1-5-32-544' -and $rules.Count -eq 2 -and
        @($rules | Where-Object {
                $_.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -or $_.AccessControlType -ne 'Allow' -or
                $_.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl -or
                $_.InheritanceFlags -ne ([Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                    [Security.AccessControl.InheritanceFlags]::ObjectInherit) -or
                $_.PropagationFlags -ne [Security.AccessControl.PropagationFlags]::None
            }).Count -eq 0
    }
    $changed = -not $matchesDesired
    if ($changed) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($path, 'Protect only the collection-owned private artifact directory')) {
            if (-not $exists) { $null = New-Item -ItemType Directory -Path $path }
            Set-Acl -LiteralPath $path -AclObject $security
        }
    }
}
$Ansible.Result = @{ path = $leaf }
