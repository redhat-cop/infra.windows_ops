[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254386', 'V-254387', 'V-254388', 'V-254389', 'V-254390')][string]$RuleId,
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Get-KerberosInfValue([string]$Text, [string]$Key) {
    $inSection = $false
    $values = @()
    foreach ($line in $Text -split '\r?\n') {
        if ($line -match '^\s*\[([^]]+)\]\s*$') { $inSection = $Matches[1] -eq 'Kerberos Policy'; continue }
        if ($inSection -and $line -match ('^\s*' + [regex]::Escape($Key) + '\s*=\s*(.*?)\s*$')) { $values += $Matches[1] }
    }
    if ($values.Count -gt 1) { throw 'Duplicate Kerberos policy value' }
    if ($values.Count -eq 0) { return $null }
    if ($values[0] -notmatch '^\d+$') { throw 'Kerberos policy value is not a nonnegative integer' }
    return [int]$values[0]
}
function Set-KerberosInfValue([string]$Text, [string]$Key, [int]$Value) {
    # Preserve every unrelated section/value; this is also tested on the
    # controller with exact before/after source-independent INF fixtures.
    $newline = if ($Text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($line in $Text -split '\r?\n') { $lines.Add($line) }
    $start = -1
    $end = $lines.Count
    $index = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*\[([^]]+)\]\s*$') {
            if ($start -ge 0) { $end = $i; break }
            if ($Matches[1] -eq 'Kerberos Policy') { $start = $i }
        }
        elseif ($start -ge 0 -and $lines[$i] -match ('^\s*' + [regex]::Escape($Key) + '\s*=')) {
            if ($index -ge 0) { throw 'Duplicate target Kerberos policy value' }
            $index = $i
        }
    }
    if ($index -ge 0) { $lines[$index] = "$Key = $Value" }
    elseif ($start -ge 0) { $lines.Insert($end, "$Key = $Value") }
    else { $lines.Add('[Kerberos Policy]'); $lines.Add("$Key = $Value") }
    return $lines -join $newline
}
$requirement = switch ($RuleId) {
    'V-254386' { @{ key = 'TicketValidateClient'; value = 1; minimum = 1; maximum = 1; unit = 'enabled' } }
    'V-254387' { @{ key = 'MaxServiceAge'; value = 600; minimum = 1; maximum = 600; unit = 'minutes' } }
    'V-254388' { @{ key = 'MaxTicketAge'; value = 10; minimum = 1; maximum = 10; unit = 'hours' } }
    'V-254389' { @{ key = 'MaxRenewAge'; value = 7; minimum = 0; maximum = 7; unit = 'days' } }
    'V-254390' { @{ key = 'MaxClockSkew'; value = 5; minimum = 0; maximum = 5; unit = 'minutes' } }
}
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -notin @(4,
        5)) {
    throw 'Kerberos GPO controls require a native 2022 domain controller'
}
Import-Module ActiveDirectory
$server = $env:COMPUTERNAME
$domain = Get-ADDomain -Server $server
$policyGuid = [guid]'31b2f340-016d-11d2-945f-00c04fb984f9'
$policyDn = "CN={$policyGuid},CN=Policies,CN=System,$($domain.DistinguishedName)"
$gpc = Get-ADObject -Identity $policyDn -Server $server -Properties versionNumber, gPCFileSysPath, gPCMachineExtensionNames
$sysvol = Get-SmbShare -Name SYSVOL
$relative = $domain.DNSRoot + '\Policies\{' + $policyGuid + '}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf'
$infPath = Join-Path -Path $sysvol.Path -ChildPath $relative
$expectedUnc = '\\' + $domain.DNSRoot + '\sysvol\' + $domain.DNSRoot + '\Policies\{' + $policyGuid + '}'
if ($gpc.gPCFileSysPath -ine $expectedUnc) { throw 'Default Domain Policy points outside its expected native SYSVOL identity' }
$gpoValue = $null
$templateExists = Test-Path -LiteralPath $infPath -PathType Leaf
if ($templateExists) { $gpoValue = Get-KerberosInfValue ([IO.File]::ReadAllText($infPath)) $requirement.key }
$effectiveFile = [IO.Path]::GetTempFileName()
try {
    Set-Content -LiteralPath $effectiveFile -Value '' -Encoding Unicode -WhatIf:$false
    & "$env:SystemRoot\System32\secedit.exe" /export /mergedpolicy /cfg $effectiveFile /areas SECURITYPOLICY /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Effective Kerberos security-policy export failed' }
    $effectiveValue = Get-KerberosInfValue ([IO.File]::ReadAllText($effectiveFile)) $requirement.key
}
finally { Remove-Item -LiteralPath $effectiveFile -Force -WhatIf:$false }
$gpoValid = $null -ne $gpoValue -and $gpoValue -ge $requirement.minimum -and $gpoValue -le $requirement.maximum
$effectiveValid = $null -ne $effectiveValue -and $effectiveValue -ge $requirement.minimum -and $effectiveValue -le $requirement.maximum
$moduleAvailable = $null -ne (Get-Module -ListAvailable -Name GroupPolicy | Select-Object -First 1)
if ($Apply -and
     (-not $gpoValid -or
    -not $effectiveValid) -and
    -not $Ansible.CheckMode -and
    $PSCmdlet.ShouldProcess($policyDn,
        'Reconcile the selected Default Domain Policy Kerberos field and refresh this DC')) {
    Import-Module GroupPolicy
    if (-not $gpoValid) {
        if (-not $templateExists) {
            throw ('Default Domain Policy has no security template; bootstrap qualification is pending. No raw ' +
                'SYSVOL file is created.')
        }
        $temporary = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('AnsibleStig2022Gpo-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $temporary
        try {
            $security = New-Object Security.AccessControl.DirectorySecurity
            $security.SetAccessRuleProtection($true, $false)
            foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User.Value, 'S-1-5-18', 'S-1-5-32-544') | Select-Object -Unique) {
                $identity = New-Object Security.Principal.SecurityIdentifier($sid)
                $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity,
                            'FullControl',
                            'ContainerInherit,ObjectInherit',
                            'None',
                            'Allow')))
            }
            Set-Acl -LiteralPath $temporary -AclObject $security
            $backup = Backup-GPO -Guid $policyGuid -Domain $domain.DNSRoot -Server $server -Path $temporary
            $files = @(Get-ChildItem -LiteralPath $temporary -Recurse -File | Where-Object Name -EQ 'GptTmpl.inf')
            if ($files.Count -ne 1) { throw 'The selected GPO backup has no unique security template' }
            $file = $files[0].FullName
            $bytes = [IO.File]::ReadAllBytes($file)
            if ($bytes.Length -lt 2 -or
                $bytes[0] -ne 255 -or
                $bytes[1] -ne 254) {
                throw 'GPO backup security-template encoding needs qualification; expected native UTF-16 LE'
            }
            $before = [IO.File]::ReadAllText($file)
            $after = Set-KerberosInfValue -Text $before -Key $requirement.key -Value $requirement.value
            if ((Get-KerberosInfValue $after $requirement.key) -ne $requirement.value) {
                throw 'The selected backup field did not reconcile correctly'
            }
            [IO.File]::WriteAllText($file, $after, [Text.Encoding]::Unicode)
            $current = Get-ADObject -Identity $policyDn -Server $server -Properties versionNumber
            if ($current.versionNumber -ne $gpc.versionNumber) {
                throw 'Default Domain Policy changed concurrently; refusing to overwrite a newer version'
            }
            # Import through Microsoft's GPO API so it owns versioning and
            # extension metadata. Never write directly into live SYSVOL.
            $null = Import-GPO -BackupId $backup.Id -Path $temporary -TargetGuid $policyGuid -Domain $domain.DNSRoot -Server $server
            $Ansible.Changed = $true
        }
        finally { Remove-Item -LiteralPath $temporary -Recurse -Force }
    }
    & "$env:SystemRoot\System32\gpupdate.exe" /target:computer /force /wait:120 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Computer policy refresh failed; effective state must be reviewed' }
    $Ansible.Changed = $true
}
$Ansible.Result = @{
    compliant = $gpoValid -and $effectiveValid
    group_policy_module_available = $moduleAvailable
    observed = @{
        default_domain_policy_guid = $policyGuid.ToString()
        key = $requirement.key
        gpo_value = $gpoValue
        effective_value = $effectiveValue
    }
    expected = $requirement
    template_exists = $templateExists
}
