[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidateSet('V-254251', 'V-254252', 'V-254253', 'V-254391', 'V-254392')][string]$RuleId,
    [string]$OptionsJson = '{}',
    [bool]$Apply = $false
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
if (-not ('Stig2022.SecurityNative' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
namespace Stig2022 {
    public static class SecurityNative {
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern bool LookupAccountSid(string system, byte[] sid, StringBuilder name,
            ref uint nameLength, StringBuilder domain, ref uint domainLength, out int use);
        public static int SidUse(string sid) {
            SecurityIdentifier identity = new SecurityIdentifier(sid);
            byte[] bytes = new byte[identity.BinaryLength]; identity.GetBinaryForm(bytes, 0);
            uint n=0, d=0; int use;
            LookupAccountSid(null, bytes, null, ref n, null, ref d, out use);
            int error = Marshal.GetLastWin32Error();
            if (error == 1332) return 0;
            if (error != 122) throw new Win32Exception(error);
            if (!LookupAccountSid(null, bytes, new StringBuilder((int)n), ref n,
                new StringBuilder((int)d), ref d, out use)) throw new Win32Exception();
            return use;
        }
    }
    public sealed class RestorePrivilege : IDisposable {
        [StructLayout(LayoutKind.Sequential)] private struct Luid { public uint Low; public int High; }
        [StructLayout(LayoutKind.Sequential)] private struct Privileges { public uint Count; public Luid Id; public uint Attributes; }
        [DllImport("kernel32.dll")] private static extern IntPtr GetCurrentProcess();
        [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);
        [DllImport("advapi32.dll", SetLastError=true)] private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
        [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        private static extern bool LookupPrivilegeValue(string system, string name, out Luid id);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool AdjustTokenPrivileges(IntPtr token, bool disable, ref Privileges value,
            int size, out Privileges previous, out int returned);
        private IntPtr token; private Privileges previous;
        public RestorePrivilege() {
            Luid id;
            if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
            try {
                if (!LookupPrivilegeValue(null, "SeRestorePrivilege", out id)) throw new Win32Exception();
                Privileges value = new Privileges { Count=1, Id=id, Attributes=2 }; int returned;
                if (!AdjustTokenPrivileges(token, false, ref value, Marshal.SizeOf(typeof(Privileges)), out previous, out returned)) throw new Win32Exception();
                int error = Marshal.GetLastWin32Error(); if (error != 0) throw new Win32Exception(error);
            } catch { CloseHandle(token); token=IntPtr.Zero; throw; }
        }
        public void Dispose() {
            if (token == IntPtr.Zero) return;
            Privileges ignored; int returned;
            try {
                if (!AdjustTokenPrivileges(token, false, ref previous, Marshal.SizeOf(typeof(Privileges)), out ignored, out returned))
                    throw new Win32Exception();
            }
            finally { CloseHandle(token); token=IntPtr.Zero; }
        }
    }
}
'@
}
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('obsolete_sids',
                    'approval_reference') }).Count) {
    throw 'Filesystem controls accept exact reviewed obsolete_sids and approval_reference only'
}
$obsolete = @()
if ($null -ne $options.obsolete_sids) {
    if ($options.obsolete_sids -isnot [array] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Obsolete filesystem identities need a list and account-owner review reference'
    }
    foreach ($sid in $options.obsolete_sids) {
        if ($sid -isnot [string] -or $sid -notmatch '^S-1-\d+(-\d+)+$' -or [Stig2022.SecurityNative]::SidUse($sid) -notin @(0, 6)) {
            throw 'An obsolete SID must be complete and must not currently identify a valid principal'
        }
        $obsolete += $sid
    }
}
function Expand-StigFileRight([int]$Mask) {
    $unsigned = [BitConverter]::ToUInt32([BitConverter]::GetBytes($Mask), 0)
    $expanded = [long]($unsigned -band 0x0FFFFFFF)
    if ($unsigned -band 0x80000000L) { $expanded = $expanded -bor 0x120089 }
    if ($unsigned -band 0x40000000L) { $expanded = $expanded -bor 0x120116 }
    if ($unsigned -band 0x20000000L) { $expanded = $expanded -bor 0x1200A0 }
    if ($unsigned -band 0x10000000L) { $expanded = $expanded -bor 0x1F01FF }
    return $expanded
}
$full = [int][Security.AccessControl.FileSystemRights]::FullControl
$read = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [int][Security.AccessControl.FileSystemRights]::Synchronize
$modify = [int][Security.AccessControl.FileSystemRights]::Modify -bor [int][Security.AccessControl.FileSystemRights]::Synchronize
$trustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Get-StigFileLimit([string]$Sid, [string]$Scope, [int]$IdentityType) {
    if ($Sid -in $obsolete) { return 0 }
    if ($RuleId -eq 'V-254391') { if ($Sid -in @('S-1-5-18', 'S-1-5-32-544')) { return $full }; return 0 }
    if ($RuleId -eq 'V-254251') {
        if ($Sid -in @('S-1-5-18', 'S-1-5-32-544')) { return $full }
        if ($Sid -eq 'S-1-3-0') { if ($Scope -ne 'self') { return $full }; return 0 }
        if ($Sid -eq 'S-1-5-32-545') {
            if ($Scope -eq 'self') { return $read -bor 4 }
            if ($Scope -eq 'directories') { return $read -bor 4 -bor 2 }
            return $read
        }
    }
    elseif ($RuleId -eq 'V-254392') {
        if ($Sid -eq 'S-1-5-18') { return $full }
        if ($Sid -eq 'S-1-5-32-544') {
            if ($Scope -ne 'self') { return $full }
            return $modify -bor
            [int][Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [int][Security.AccessControl.FileSystemRights]::TakeOwnership
        }
        if ($Sid -eq 'S-1-3-0') { if ($Scope -ne 'self') { return $full }; return 0 }
    }
    else {
        if ($Sid -eq $trustedInstaller) { if ($Scope -ne 'files') { return $full }; return 0 }
        if ($Sid -in @('S-1-5-18', 'S-1-5-32-544')) { if ($Scope -eq 'self') { return $modify }; return $full }
        if ($Sid -eq 'S-1-3-0') { if ($Scope -ne 'self') { return $full }; return 0 }
    }
    if ($RuleId -in @('V-254251', 'V-254252', 'V-254253') -and $IdentityType -eq 1) { return 0 }
    return $read
}
$paths = switch ($RuleId) {
    'V-254251' { @($env:SystemDrive + '\') }
    'V-254252' {
        @($env:ProgramW6432,
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)} |
                Where-Object {
                    $_ -and
         (Test-Path -LiteralPath $_ -PathType Container) } |
                Sort-Object -Unique)
    }
    'V-254253' { @($env:SystemRoot) }
    'V-254391' {
        $settings = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $database = [Environment]::ExpandEnvironmentVariables([string]$settings.'DSA Database file')
        $logs = [Environment]::ExpandEnvironmentVariables([string]$settings.'Database log files path')
        if (-not (Test-Path -LiteralPath $database -PathType Leaf) -or
            -not (Test-Path -LiteralPath $logs -PathType Container)) {
            throw 'NTDS data/log locations are missing; no guessed default directory is used'
        }
        @(@((Get-Item -LiteralPath $database).DirectoryName, $logs) | Sort-Object -Unique | ForEach-Object {
                Get-ChildItem -LiteralPath $_ -File -Force -ErrorAction Stop | Select-Object -ExpandProperty FullName
            } | Sort-Object -Unique)
    }
    'V-254392' {
        $share = Get-SmbShare -Name SYSVOL
        $directory = Get-Item -LiteralPath $share.Path
        if ($directory.Name -ine 'sysvol' -or
            $null -eq $directory.Parent) {
            throw 'A nonstandard SYSVOL hierarchy needs native root-location qualification'
        }
        @($directory.Parent.FullName)
    }
}
$paths = @($paths)
if ($paths.Count -eq 0) { throw 'The source filesystem target set is empty' }
$observed = @()
$unknown = @()
foreach ($path in $paths) {
    $acl = Get-Acl -LiteralPath $path
    $raw = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $raw.DiscretionaryAcl) { throw 'A source filesystem object has a null DACL' }
    $rules = @()
    $violations = @()
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        $sid = $ace.IdentityReference.Value
        $mask = Expand-StigFileRight ([int]$ace.FileSystemRights)
        $type = 0
        if ($RuleId -in @('V-254251', 'V-254252', 'V-254253') -and $sid -match '^S-1-5-21-' -and $ace.AccessControlType -eq 'Allow') {
            $type = [Stig2022.SecurityNative]::SidUse($sid)
            if ($type -eq 0 -and $sid -notin $obsolete) { $unknown += @{ path = $path; sid = $sid } }
        }
        $scopes = @()
        if (-not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { $scopes += 'self' }
        if ($ace.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ContainerInherit) { $scopes += 'directories' }
        if ($ace.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) { $scopes += 'files' }
        $bad = $false
        foreach ($scope in $scopes) {
            if (($mask -band (-bnot (Get-StigFileLimit -Sid $sid -Scope $scope -IdentityType $type))) -ne 0) { $bad = $true }
        }
        $bad = $bad -and $ace.AccessControlType -eq 'Allow'
        if ($type -eq 0 -and
            $sid -match '^S-1-5-21-' -and
            $sid -notin $obsolete -and
            $RuleId -in @('V-254251',
                'V-254252',
                'V-254253')) {
            $bad = $false
        }
        $rules += @{
            sid = $sid
            rights = [int]$ace.FileSystemRights
            type = [string]$ace.AccessControlType
            inheritance = [int]$ace.InheritanceFlags
            propagation = [int]$ace.PropagationFlags
            excessive = $bad
        }
        if ($bad) { $violations += @{ ace = $ace; mask = $mask; scopes = $scopes; identity_type = $type } }
    }
    $observed += @{ path = $path; rules = @($rules | Sort-Object sid, rights, type, inheritance, propagation); compliant = $violations.Count -eq 0 }
    if ($Apply -and
        $violations.Count -gt 0 -and
        -not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess($path,
            'Restrict only excessive source filesystem allow permissions')) {
        if (@($violations | Where-Object { $_.ace.IsInherited }).Count) { $acl.SetAccessRuleProtection($true, $true) }
        foreach ($violation in $violations) {
            $bad = $violation.ace
            foreach ($copy in @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))) {
                if ($copy.IdentityReference -eq $bad.IdentityReference -and
                    $copy.FileSystemRights -eq $bad.FileSystemRights -and
                    $copy.AccessControlType -eq 'Allow' -and
                    $copy.InheritanceFlags -eq $bad.InheritanceFlags -and
                    $copy.PropagationFlags -eq $bad.PropagationFlags) {
                    $acl.RemoveAccessRuleSpecific($copy)
                }
            }
            foreach ($scope in $violation.scopes) {
                $retained = $violation.mask -band (Get-StigFileLimit -Sid $bad.IdentityReference.Value -Scope $scope -IdentityType $violation.identity_type)
                if ($retained -eq 0) { continue }
                $inheritance = switch ($scope) { 'self' { 'None' }; 'directories' { 'ContainerInherit' }; 'files' { 'ObjectInherit' } }
                $propagation = if ($scope -eq 'self') {
                    [Security.AccessControl.PropagationFlags]::None
                }
                else {
                    [Security.AccessControl.PropagationFlags]::InheritOnly
                }
                if ($scope -ne 'self' -and ($bad.PropagationFlags -band [Security.AccessControl.PropagationFlags]::NoPropagateInherit)) {
                    $propagation = $propagation -bor [Security.AccessControl.PropagationFlags]::NoPropagateInherit
                }
                $replacement = New-Object Security.AccessControl.FileSystemAccessRule($bad.IdentityReference,
                    [Security.AccessControl.FileSystemRights]$retained,
                    $inheritance,
                    $propagation,
                    'Allow')
                $acl.AddAccessRule($replacement)
            }
        }
        $privilege = New-Object Stig2022.RestorePrivilege
        try { Set-Acl -LiteralPath $path -AclObject $acl }
        finally { $privilege.Dispose() }
        $Ansible.Changed = $true
    }
}
$anonymous = @{ required = $RuleId -in @('V-254251', 'V-254252', 'V-254253'); compliant = $true }
if ($anonymous.required) {
    $key = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    $exists = 'EveryoneIncludesAnonymous' -in $key.GetValueNames()
    $anonymous.compliant = -not $exists -or
 ($key.GetValueKind('EveryoneIncludesAnonymous') -eq 'DWord' -and
    $key.GetValue('EveryoneIncludesAnonymous') -eq 0)
    $anonymous.value = if ($exists) { $key.GetValue('EveryoneIncludesAnonymous') } else { $null }
}
$Ansible.Result = @{
    assessment_complete = $unknown.Count -eq 0
    compliant = $anonymous.compliant -and @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = @{ objects = $observed; anonymous_option = $anonymous }
    unknown_identity_sids = $unknown
    anonymous_fix_needed = -not $anonymous.compliant
}
