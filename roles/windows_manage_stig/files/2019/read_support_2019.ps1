[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$os = Get-CimInstance Win32_OperatingSystem
$version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
# Microsoft's Windows Server release-health table identifies 17763 as 2019
# LTSC and lists extended support through 2029-01-09. Do not extend this date
# automatically or accept another OS using the 2019 rulebook.
$identity = [string]$os.BuildNumber -eq '17763' -and $os.ProductType -in @(2, 3) -and
[string]$version.ProductName -match 'Windows Server 2019' -and $version.EditionID -match '^Server(Standard|Datacenter|Solution)'
$supported = $identity -and [DateTime]::UtcNow.Date -le [DateTime]'2029-01-09'
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = $supported
    observed = @{
        product = $version.ProductName
        edition = $version.EditionID
        build = $os.BuildNumber
        revision = $version.UBR
        supported = $supported
        support_through = '2029-01-09'
        authority = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
    }
}
