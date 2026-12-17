[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^V-2853(1[3-9]|2[0-3])$')][string]$RuleId,
    [string]$BannerText = '', [switch]$Apply
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$root = Join-Path -Path $env:ProgramData -ChildPath 'ssh'
$config = Join-Path -Path $root -ChildPath 'sshd_config'
$exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\OpenSSH\sshd.exe'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='sshd'"
if ($null -eq $service) {
    $Ansible.Result = @{ assessment_complete = $true; applicable = $true; compliant = $false; observed = 'OpenSSH server is absent'; pending = @() }
    return
}
# Never edit the default file while a service actually reads a custom executable
# or -f configuration. Such a deployment needs an explicit owner-reviewed adapter.
$command = [Environment]::ExpandEnvironmentVariables([string]$service.PathName).Trim()
$expectedCommand = '^"?' + [regex]::Escape($exe) + '"?\s*$'
if ($command -notmatch $expectedCommand -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    $Ansible.Result = @{ assessment_complete = $false
        applicable = $true
        compliant = $false
        observed = 'Custom OpenSSH service executable/arguments'
        pending = @('Review the actual service configuration and apply the source directive to its effective file')
    }
    return
}
if ($RuleId -eq 'V-285313') {
    $Ansible.Result = @{ assessment_complete = $true
        applicable = $true
        compliant = $service.State -eq 'Running'
        observed = @{ state = $service.State
            start_mode = $service.StartMode
        }
        pending = @()
    }
    return
}
foreach ($path in @($root, $config)) {
    if (-not (Test-Path -LiteralPath $path)) { throw 'OpenSSH server configuration is missing; initialize the installation before hardening' }
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'OpenSSH paths must not redirect' }
}
$content = [IO.File]::ReadAllText($config)
# Includes may introduce later conditional overrides; do not silently certify a
# configuration tree that has not been reconciled by this bounded adapter.
if ($content -match '(?im)^\s*Include\s+') {
    $Ansible.Result = @{ assessment_complete = $false
        applicable = $true
        compliant = $false
        observed = 'Configuration has Include directives'
        pending = @('Flatten/review included configuration and apply every source directive; retain connection-test evidence')
    }
    return
}
$directives = @{
    'V-285314' = @('Banner', ($root.Replace('\', '/') + '/stig_banner.txt'))
    'V-285315' = @('PubkeyAuthentication', 'yes')
    'V-285316' = @('PermitEmptyPasswords', 'no')
    'V-285317' = @('RekeyLimit', '1G 1h')
    'V-285318' = @('ClientAliveCountMax', '1')
    'V-285319' = @('ClientAliveInterval', '600')
    'V-285323' = @('GSSAPIAuthentication', 'no')
}
if ($directives.ContainsKey($RuleId)) {
    $name, $value = $directives[$RuleId]
    if ($RuleId -eq 'V-285314' -and [string]::IsNullOrWhiteSpace($BannerText)) { throw 'The full approved mandatory notice is required' }
    $pattern = '(?im)^[\t ]*' + [regex]::Escape($name) + '[\t ]+([^\r\n#]+)(?:#[^\r\n]*)?\r?$'
    $selectedMatches = [regex]::Matches($content, $pattern)
    $values = @($selectedMatches | ForEach-Object { $_.Groups[1].Value.Trim() })
    $global = ($content -split '(?im)^\s*Match\s+', 2)[0]
    $globalMatches = [regex]::Matches($global, $pattern)
    # The same requirement is enforced in explicit Match overrides as well.
    $valid = $globalMatches.Count -gt 0 -and $values.Count -gt 0
    foreach ($actual in $values) {
        $ok = switch ($RuleId) {
            'V-285317' { $actual -match '^\d+[KMG]?\s+\d+[smhd]?$' -and $actual -notmatch '^0(?:[KMG])?\s|\s0(?:[smhd])?$' }
            'V-285319' { $actual -match '^\d+$' -and [int]$actual -ge 1 -and [int]$actual -le 600 }
            default { $actual.Trim('"') -ieq $value }
        }
        $valid = $valid -and $ok
    }
    $bannerPath = Join-Path -Path $root -ChildPath 'stig_banner.txt'
    if ($RuleId -eq 'V-285314') {
        $valid = $valid -and (Test-Path -LiteralPath $bannerPath -PathType Leaf)
        if (Test-Path -LiteralPath $bannerPath -PathType Leaf) {
            if ((Get-Item -LiteralPath $bannerPath -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Banner path must not redirect' }
            $valid = $valid -and ([IO.File]::ReadAllText($bannerPath) -replace '\s+', ' ').Trim() -ceq ($BannerText -replace '\s+', ' ').Trim()
        }
    }
    if ($Apply -and -not $valid) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($config, "Enforce $name in global and conditional SSH configuration")) {
            $line = $name + ' ' + $(if ($RuleId -eq 'V-285314') { '"' + $value + '"' } else { $value })
            $candidate = [regex]::Replace($content, $pattern, $line.Replace('$', '$$'))
            if ($globalMatches.Count -eq 0) { $candidate = $line + "`r`n" + $candidate }
            $temporary = Join-Path -Path $root -ChildPath ('stig-' + [guid]::NewGuid().ToString('N') + '.tmp')
            $bannerExisted = Test-Path -LiteralPath $bannerPath -PathType Leaf
            $bannerBefore = if ($bannerExisted) { [IO.File]::ReadAllBytes($bannerPath) } else { $null }
            try {
                if ($RuleId -eq 'V-285314') { [IO.File]::WriteAllText($bannerPath, $BannerText, (New-Object Text.UTF8Encoding($false))) }
                [IO.File]::WriteAllText($temporary, $candidate, (New-Object Text.UTF8Encoding($false)))
                $validation = & $exe -t -f $temporary 2>&1
                if ($LASTEXITCODE -ne 0) { throw ('Candidate sshd configuration is invalid: ' + ($validation -join ' ')) }
                [IO.File]::WriteAllText($config, $candidate, (New-Object Text.UTF8Encoding($false)))
            }
            catch {
                if ($RuleId -eq 'V-285314') {
                    if ($bannerExisted) { [IO.File]::WriteAllBytes($bannerPath, $bannerBefore) }
                    else { Remove-Item -LiteralPath $bannerPath -Force -ErrorAction SilentlyContinue }
                }
                throw
            }
            finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force } }
        }
    }
    $Ansible.Result = @{ assessment_complete = $true
        applicable = $true
        compliant = $valid
        observed = @{ directive = $name
            values = $values
            global_entries = $globalMatches.Count
        }
        pending = @()
    }
    return
}
$paths = if ($RuleId -eq 'V-285320') { @($config) }
elseif ($RuleId -eq 'V-285321') { @(Get-ChildItem -LiteralPath $root -Filter '*_key' -File | ForEach-Object FullName) }
else { @(Get-ChildItem -LiteralPath $root -Filter '*key.pub' -File | ForEach-Object FullName) }
if ($paths.Count -eq 0) { throw 'No host-key files found; missing key evidence is not a pass' }
$expected = @{ 'S-1-5-18' = [int][Security.AccessControl.FileSystemRights]::FullControl
    'S-1-5-32-544' = [int][Security.AccessControl.FileSystemRights]::FullControl
}
if ($RuleId -eq 'V-285320') { $expected['S-1-5-11'] = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute }
$observed = @()
foreach ($path in $paths) {
    if ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Key/config files must not redirect' }
    $acl = Get-Acl -LiteralPath $path
    $aces = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $valid = $aces.Count -eq $expected.Count
    foreach ($ace in $aces) {
        $sid = $ace.IdentityReference.Value
        $valid = $valid -and $expected.ContainsKey($sid) -and $ace.AccessControlType -eq 'Allow' -and
        [int]$ace.FileSystemRights -eq ($expected[$sid] -bor [int][Security.AccessControl.FileSystemRights]::Synchronize)
    }
    $observed += @{ path = $path; sddl = $acl.Sddl; compliant = $valid }
    if ($Apply -and -not $valid) {
        $Ansible.Changed = $true
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($path, 'Set the source-prescribed SSH DACL')) {
            $acl.SetAccessRuleProtection($true, $false)
            foreach ($ace in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) { $null = $acl.RemoveAccessRuleSpecific($ace) }
            foreach ($sid in $expected.Keys) {
                $identity = New-Object Security.Principal.SecurityIdentifier($sid)
                $entry = New-Object Security.AccessControl.FileSystemAccessRule($identity, [Security.AccessControl.FileSystemRights]$expected[$sid],
                    [Security.AccessControl.AccessControlType]::Allow)
                $acl.AddAccessRule($entry)
            }
            Set-Acl -LiteralPath $path -AclObject $acl
        }
    }
}
$Ansible.Result = @{ assessment_complete = $true
    applicable = $true
    compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = $observed
    pending = @()
}
