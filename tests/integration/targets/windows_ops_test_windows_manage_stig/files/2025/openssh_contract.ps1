[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Scope = 'Function', Target = 'Get-CimInstance', Justification = 'Scoped SSH service double; production writes target only owned temporary files.')]
[CmdletBinding()]
param([string]$ProductionScript)
$ErrorActionPreference = 'Stop'
$runner = $Ansible
$originalProgramData = $env:ProgramData
$base = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath ('stig25-ssh-' + [guid]::NewGuid().ToString('N'))
$exe = Join-Path -Path $env:SystemRoot -ChildPath 'System32\OpenSSH\sshd.exe'
$keygen = Join-Path -Path $env:SystemRoot -ChildPath 'System32\OpenSSH\ssh-keygen.exe'
if (-not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $keygen)) {
    $Ansible.Result = @{
        skipped = $true
        reason = 'OpenSSH server/keygen binaries are unavailable; do not change platform features for a file fixture'
        cases = 0
    }
    return
}
$script:serviceState = 'Running'
$script:serviceStartMode = 'Auto'
$script:sshExecutable = $exe
function Get-CimInstance {
    param($ClassName, $Filter)
    if ($ClassName -ne 'Win32_Service' -or $Filter -ne "Name='sshd'") { throw 'Unexpected native service query' }
    return [PSCustomObject]@{ PathName = $script:sshExecutable; State = $script:serviceState; StartMode = $script:serviceStartMode }
}
$count = 0
$controls = @()
try {
    $root = Join-Path -Path $base -ChildPath 'ssh'
    $null = New-Item -Path $root -ItemType Directory -Force
    $acl = Get-Acl -LiteralPath $base
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($ace in @($acl.GetAccessRules($true, $false, [Security.Principal.SecurityIdentifier]))) { $null = $acl.RemoveAccessRuleSpecific($ace) }
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $identity = New-Object Security.Principal.SecurityIdentifier($sid)
        $ace = New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($ace)
    }
    Set-Acl -LiteralPath $base -AclObject $acl
    $env:ProgramData = $base
    $config = Join-Path -Path $root -ChildPath 'sshd_config'
    $key = Join-Path -Path $root -ChildPath 'ssh_host_ed25519_key'
    & $keygen -q -t ed25519 -N '""' -f $key
    if ($LASTEXITCODE -ne 0) { throw 'Owned SSH host-key generation failed' }
    $baseline = 'HostKey "' + $key.Replace('\', '/') + '"' + "`r`n"
    $production = [scriptblock]::Create($ProductionScript)
    foreach ($case in @(
            @{ id = 'V-285314'; name = 'Banner'; bad = 'none' },
            @{ id = 'V-285315'; name = 'PubkeyAuthentication'; bad = 'no' },
            @{ id = 'V-285316'; name = 'PermitEmptyPasswords'; bad = 'yes' },
            @{ id = 'V-285317'; name = 'RekeyLimit'; bad = '0 0' },
            @{ id = 'V-285318'; name = 'ClientAliveCountMax'; bad = '3' },
            @{ id = 'V-285319'; name = 'ClientAliveInterval'; bad = '0' },
            @{ id = 'V-285323'; name = 'GSSAPIAuthentication'; bad = 'yes' }
        )) {
        $bad = $baseline + $case.name + ' ' + $case.bad + "`r`nMatch User owned_fixture`r`n    " + $case.name + ' ' + $case.bad + "`r`n"
        [IO.File]::WriteAllText($config, $bad)
        $Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
        & $production -RuleId $case.id -BannerText 'Owned disposable test notice' -Apply
        if (-not $Ansible.Changed -or $Ansible.Result.compliant -or [IO.File]::ReadAllText($config) -cne $bad) {
            throw 'SSH check mode must preserve the actual failing file'
        }
        $count++
        $Ansible.CheckMode = $false
        & $production -RuleId $case.id -BannerText 'Owned disposable test notice' -Apply
        if (-not $Ansible.Changed) { throw 'SSH remediation did not change the owned failing file' }
        $count++
        & $production -RuleId $case.id -BannerText 'Owned disposable test notice'
        if (-not $Ansible.Result.compliant -or $Ansible.Changed) { throw 'Independent actual SSH readback did not pass' }
        $count++
        & $production -RuleId $case.id -BannerText 'Owned disposable test notice' -Apply
        if ($Ansible.Changed) { throw 'Compliant source-specific SSH directive must be idempotent' }
        $count++
        $controls += $case.id
    }
    [IO.File]::WriteAllText($config, $baseline)
    foreach ($case in @(
            @{ id = 'V-285320'; path = $config },
            @{ id = 'V-285321'; path = $key },
            @{ id = 'V-285322'; path = ($key + '.pub') }
        )) {
        $acl = Get-Acl -LiteralPath $case.path
        $identity = New-Object Security.Principal.SecurityIdentifier('S-1-1-0')
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', 'Allow')))
        Set-Acl -LiteralPath $case.path -AclObject $acl
        $before = (Get-Acl -LiteralPath $case.path).Sddl
        $Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
        & $production -RuleId $case.id -Apply
        if (-not $Ansible.Changed -or $Ansible.Result.compliant -or (Get-Acl -LiteralPath $case.path).Sddl -cne $before) {
            throw 'SSH ACL check mode mutated the owned file or accepted excessive access'
        }
        $count++
        $Ansible.CheckMode = $false
        & $production -RuleId $case.id -Apply
        if (-not $Ansible.Changed) { throw 'The excessive SSH DACL was not remediated' }
        $count++
        & $production -RuleId $case.id
        if (-not $Ansible.Result.compliant) { throw 'Actual SSH ACL readback did not pass' }
        $count++
        & $production -RuleId $case.id -Apply
        if ($Ansible.Changed) { throw 'SSH DACL reconciliation must be idempotent' }
        $count++
        $controls += $case.id
    }
    foreach ($state in @('Stopped', 'Running')) {
        $script:serviceState = $state
        & $production -RuleId V-285313
        if ($Ansible.Result.compliant -ne ($state -eq 'Running')) { throw 'SSH service state cannot be inferred from installation' }
        $count++
    }
    $script:serviceState = 'Running'
    $script:serviceStartMode = 'Manual'
    & $production -RuleId V-285313
    if (-not $Ansible.Result.compliant) { throw 'Source service check requires Running; manual startup is not a separate finding' }
    $count++
    $controls += 'V-285313'
}
finally {
    $env:ProgramData = $originalProgramData
    if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
    if (Test-Path -LiteralPath $base) { throw 'Owned SSH fixture cleanup failed' }
}
$Ansible = $runner
$Ansible.Changed = $false
$Ansible.Result = @{ cases = $count; controls = $controls; skipped = $false; native_service_writes = 0; owned_files_removed = $true }
