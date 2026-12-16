[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '',
    Justification = 'Native printer/service/registry doubles; no live printer or service is changed.')]
[CmdletBinding()]
param([Parameter(Mandatory)][string]$RolePath)
$ErrorActionPreference = 'Stop'
$fixture = @{ Status = 'Stopped'; StartType = 'Disabled'; Queues = @(); ProviderFailure = $false; Reads = 0 }
$Ansible = @{ Changed = $false; CheckMode = $false; Result = @{} }
function Get-Service { param($Name) [PSCustomObject]@{ Status = $fixture.Status; StartType = $fixture.StartType } }
function Test-Path { param($LiteralPath) $true }
function Get-ChildItem { param($LiteralPath) $fixture.Queues }
function Get-CimInstance {
    param($ClassName, $Filter)
    $fixture.Reads++
    if ($fixture.ProviderFailure) { throw 'fixture-printer-provider-failure' }
    @()
}
$reader = Join-Path $RolePath 'files/2019/printers_2019.ps1'
foreach ($check in @($false, $true)) {
    $Ansible.CheckMode = $check
    & $reader -Apply $true
    if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.applicable -or $Ansible.Changed -or $fixture.Reads) {
        throw 'A disabled spooler without any configured queues was not safely classified N/A'
    }
}
$fixture.Queues = @('owned-configured-queue')
& $reader -Apply $true
if ($Ansible.Result.assessment_complete -or $Ansible.Result.compliant -or $Ansible.Changed -or $fixture.Reads) {
    throw 'An unavailable provider with configured queues manufactured compliance or attempted native access'
}
$fixture.Queues = @(); $fixture.StartType = 'Automatic'
& $reader
if ($Ansible.Result.assessment_complete -or $fixture.Reads) { throw 'A temporarily stopped provider was treated as verified absence' }
$fixture.Status = 'Running'
& $reader
if (-not $Ansible.Result.assessment_complete -or $Ansible.Result.applicable -or $fixture.Reads -ne 1) {
    throw 'A running empty native inventory was misclassified'
}
$fixture.ProviderFailure = $true
$caught = ''
try { & $reader }
catch { $caught = $_.Exception.Message }
if ($caught -ne 'fixture-printer-provider-failure') { throw 'An unexpected running-provider error was hidden' }
Write-Output 'Validated disabled-spooler absence, unresolved stopped queues, check-mode nonmutation and running-provider errors'
