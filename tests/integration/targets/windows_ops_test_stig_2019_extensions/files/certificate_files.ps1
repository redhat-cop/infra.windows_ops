param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$global:Stig2019CertificateCalls = @()
$global:Stig2019CertificateDeleted = @()
$global:Stig2019CertificateHash = 'A' * 64
function Get-Volume {
    [PSCustomObject]@{ DriveType = 'Fixed'; Path = '/fixture'; UniqueId = 'local' }
    [PSCustomObject]@{ DriveType = 'Remote'; Path = '//remote/share'; UniqueId = 'remote' }
}
function Get-ChildItem {
    param($LiteralPath, [switch]$Force, $ErrorAction)
    $global:Stig2019CertificateCalls += $LiteralPath
    switch ($LiteralPath) {
        '/fixture' {
            [PSCustomObject]@{ PSIsContainer = $false; Extension = '.pfx'; FullName = '/fixture/install.pfx'; Attributes = 0 }
            [PSCustomObject]@{ PSIsContainer = $true; FullName = '/fixture/denied'; Attributes = 0 }
            [PSCustomObject]@{
                PSIsContainer = $true; FullName = '/fixture/remote'; Attributes = [IO.FileAttributes]::ReparsePoint
                Target = '\\unapproved.invalid\share'
            }
            [PSCustomObject]@{
                PSIsContainer = $true; FullName = '/fixture/unresolved'; Attributes = [IO.FileAttributes]::ReparsePoint
                Target = $null
            }
        }
        '/fixture/denied' { throw 'Fixture access denied' }
        default { throw 'Unexpected directory traversal' }
    }
}
function Get-FileHash {
    param($LiteralPath, $Algorithm)
    [PSCustomObject]@{ Hash = $global:Stig2019CertificateHash }
}
function Remove-Item {
    param($LiteralPath, [switch]$Force)
    $global:Stig2019CertificateDeleted += $LiteralPath
}
$Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
& (Join-Path $RolePath 'files/2019/certificate_files_2019.ps1')
if ($Ansible.Changed -or $Ansible.Result.compliant -or $Ansible.Result.assessment_complete) {
    throw 'Unapproved certificate files and inaccessible scopes must not produce a clean result'
}
if ($Ansible.Result.observed.Count -ne 1 -or $Ansible.Result.pending.Count -ne 3) {
    throw 'The real scanner lost a file or an inaccessible/remote scope'
}
if ($global:Stig2019CertificateCalls.Count -ne 2 -or $global:Stig2019CertificateDeleted.Count) {
    throw 'An audit must neither follow remote links nor delete files'
}
$options = @{ remove = @(@{ path = '/fixture/install.pfx'; sha256 = 'A' * 64 }); approval_reference = 'owned-test' } | ConvertTo-Json -Depth 4
$Ansible = @{ Changed = $false; CheckMode = $true; Result = @{} }
& (Join-Path $RolePath 'files/2019/certificate_files_2019.ps1') -OptionsJson $options -Apply
if (-not $Ansible.Changed -or $global:Stig2019CertificateDeleted.Count) {
    throw 'Check mode must predict the reviewed deletion without mutating a file'
}
$Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
& (Join-Path $RolePath 'files/2019/certificate_files_2019.ps1') -OptionsJson $options -Apply
if ($global:Stig2019CertificateDeleted.Count -ne 1 -or $global:Stig2019CertificateDeleted[0] -ne '/fixture/install.pfx') {
    throw 'Apply may delete only the exact approved path and unchanged hash'
}
if ($Ansible.Result.assessment_complete) { throw 'A reviewed removal cannot hide unresolved scan scopes' }
$global:Stig2019CertificateHash = 'B' * 64
$rejected = $false
try {
    & (Join-Path $RolePath 'files/2019/certificate_files_2019.ps1') -OptionsJson $options -Apply
}
catch {
    if ($_.Exception.Message -ne 'A selected certificate installation file changed since approval') { throw }
    $rejected = $true
}
if (-not $rejected -or $global:Stig2019CertificateDeleted.Count -ne 1) {
    throw 'An approved identity whose hash changed must not be deleted'
}
Write-Output 'Certificate scan scope, denied paths, remote-link isolation and hash-bound removal passed'
