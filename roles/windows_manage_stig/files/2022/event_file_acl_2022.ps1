[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254296', 'V-254297', 'V-254298', 'V-254299')][string]$RuleId,
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$privileged = @('S-1-5-18', 'S-1-5-32-544')
# Resolve the Eventlog service SID from Windows, independent of UI language.
$eventlogSid = (New-Object Security.Principal.NTAccount('NT SERVICE', 'Eventlog')).Translate([Security.Principal.SecurityIdentifier]).Value
$privileged += $eventlogSid
if ($RuleId -eq 'V-254299') { $path = Join-Path -Path $env:SystemRoot -ChildPath 'System32\eventvwr.exe' }
else {
    $channel = @{ 'V-254296' = 'Application'; 'V-254297' = 'Security'; 'V-254298' = 'System' }[$RuleId]
    $configuration = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration($channel)
    try { $path = [Environment]::ExpandEnvironmentVariables($configuration.LogFilePath) }
    finally { $configuration.Dispose() }
}
if (-not [IO.Path]::IsPathRooted($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw 'The actual event log/viewer file could not be located; no default-path fallback is accepted'
}
$acl = Get-Acl -LiteralPath $path
$rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
$violations = @()
$evidence = @()
foreach ($rule in $rules) {
    $sid = $rule.IdentityReference.Value
    $mask = [int]$rule.FileSystemRights
    $allowed = if ($RuleId -eq 'V-254299') {
        if ($sid -eq $trustedInstaller) { [int][Security.AccessControl.FileSystemRights]::FullControl }
        else { [int][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [int][Security.AccessControl.FileSystemRights]::Synchronize }
    }
    else {
        if ($sid -in $privileged) { [int][Security.AccessControl.FileSystemRights]::FullControl } else { 0 }
    }
    # Generic read/execute ACEs are possible on inherited Windows defaults.
    # Expand generic file bits before comparing with concrete rights.
    $unsigned = [BitConverter]::ToUInt32([BitConverter]::GetBytes($mask), 0)
    $expanded = [long]($unsigned -band 0x0FFFFFFF)
    if ($unsigned -band 0x80000000L) { $expanded = $expanded -bor 0x120089 }
    if ($unsigned -band 0x40000000L) { $expanded = $expanded -bor 0x120116 }
    if ($unsigned -band 0x20000000L) { $expanded = $expanded -bor 0x1200A0 }
    if ($unsigned -band 0x10000000L) { $expanded = $expanded -bor 0x1F01FF }
    $bad = $rule.AccessControlType -eq 'Allow' -and ($expanded -band (-bnot $allowed)) -ne 0
    $evidence += @{ sid = $sid; rights = $mask; inherited = $rule.IsInherited; type = [string]$rule.AccessControlType; excessive = $bad }
    if ($bad) { $violations += $rule }
}
if ($Apply -and
    $violations.Count -gt 0 -and
    -not $Ansible.CheckMode -and
    $PSCmdlet.ShouldProcess($path,
        'Remove only source-prohibited allow rights')) {
    # No purpose-built ACL module removes unknown/inherited excessive ACEs
    # while retaining unrelated deny/read rules. Work on the selected file's
    # DACL only; never recurse into the log directory or change its owner/SACL.
    if (@($violations | Where-Object IsInherited).Count -gt 0) { $acl.SetAccessRuleProtection($true, $true) }
    foreach ($badRule in $violations) {
        $sid = $badRule.IdentityReference
        $mask = [int]$badRule.FileSystemRights
        foreach ($candidate in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
            if ($candidate.IdentityReference -eq $sid -and $candidate.FileSystemRights -eq $badRule.FileSystemRights -and
                $candidate.AccessControlType -eq 'Allow') {
                $acl.RemoveAccessRuleSpecific($candidate)
            }
        }
        if ($RuleId -eq 'V-254299') {
            $retained = $mask -band [int][Security.AccessControl.FileSystemRights]::ReadAndExecute
            if ($retained -gt 0) {
                $replacement = New-Object Security.AccessControl.FileSystemAccessRule($sid, $retained, 'Allow')
                $acl.AddAccessRule($replacement)
            }
        }
    }
    Set-Acl -LiteralPath $path -AclObject $acl
    $Ansible.Changed = $true
}
$Ansible.Result = @{
    compliant = $violations.Count -eq 0
    observed = @{ path = $path; access_rules = @($evidence | Sort-Object sid, rights, type) }
    expected = if ($RuleId -eq 'V-254299') { 'Only TrustedInstaller may modify Eventvwr.exe; other allow ACEs are at most Read & Execute' }
    else { 'Only Eventlog, SYSTEM and Administrators may access the actual event log file' }
}
