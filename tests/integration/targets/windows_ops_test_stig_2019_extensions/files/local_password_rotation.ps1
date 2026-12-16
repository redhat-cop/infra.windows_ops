[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Native account I/O doubles; no credential is tested or changed on the controller.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
    Scope = 'Function', Target = 'Set-LocalUser', Justification = 'Counter-only double; production ShouldProcess gates the reset.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{ Role = 2; Sid = 'S-1-5-21-1-2-3-1001'; Connection = 'S-1-5-21-1-2-3-500'; Resets = 0 }
function Get-CimInstance { param($ClassName) [PSCustomObject]@{ DomainRole = $fixture.Role } }
function Get-LocalUser { param($SID) [PSCustomObject]@{ SID = [PSCustomObject]@{ Value = $fixture.Sid } } }
function Set-LocalUser {
    param($SID, [SecureString]$Password)
    if ($SID.Value -cne $fixture.Sid -or $null -eq $Password) { throw 'Unbound or unprotected native reset' }
    $fixture.Resets++
}
function Get-FixtureConnectionSid { $fixture.Connection }
$path = Join-Path $RolePath 'files/2019/rotate_local_password_2019.ps1'
$text = [IO.File]::ReadAllText($path)
$boundary = '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value'
if (($text.Split($boundary).Count - 1) -ne 1) { throw 'The native token boundary changed' }
$script = [scriptblock]::Create($text.Replace($boundary, '(Get-FixtureConnectionSid)'))
$password = ConvertTo-SecureString -String 'Synthetic-test-only-Password_123!' -AsPlainText -Force
try {
    foreach ($check in @($true, $false)) {
        $Ansible = @{ Changed = $false; CheckMode = $check }
        $previous = $WhatIfPreference
        try {
            $WhatIfPreference = $check
            & $script -Sid $fixture.Sid -NewPassword $password -ApprovalReference owned-fixture
        }
        finally { $WhatIfPreference = $previous }
        if (-not $Ansible.Changed) { throw 'The selected native reset was not predicted or reported' }
        if ($fixture.Resets -ne $(if ($check) { 0 } else { 1 })) { throw 'Check mode changed a password or the native reset was omitted' }
    }
    $fixture.Connection = $fixture.Sid
    $caught = ''
    try { & $script -Sid $fixture.Sid -NewPassword $password -ApprovalReference owned-fixture }
    catch { $caught = $_.Exception.Message }
    if ($caught -ne 'Never rotate the active connection identity' -or $fixture.Resets -ne 1) { throw 'The connection identity was reset' }
    $fixture.Connection = 'S-1-5-21-1-2-3-500'; $fixture.Role = 5
    $caught = ''
    try { & $script -Sid $fixture.Sid -NewPassword $password -ApprovalReference owned-fixture }
    catch { $caught = $_.Exception.Message }
    if ($caught -ne 'Use the domain password backend on a DC' -or $fixture.Resets -ne 1) { throw 'The local backend accepted a DC' }
}
finally { $password.Dispose() }
Write-Output 'Validated protected SID-bound local resets, native WhatIf nonmutation and active-identity/DC refusal without authentication attempts'
