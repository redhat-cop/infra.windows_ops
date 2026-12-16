[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$os = Get-CimInstance Win32_OperatingSystem
$version = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
# Microsoft's Windows Server release-health table identifies 20348 as 2022
# LTSC and lists extended support through 2031-10-14. Do not extend this date
# automatically or accept another OS using the 2022 rulebook.
$identity = [string]$os.BuildNumber -eq '20348' -and $os.ProductType -in @(2, 3) -and
[string]$version.ProductName -match 'Windows Server 2022' -and $version.EditionID -match '^Server'
$supported = $identity -and [DateTime]::UtcNow.Date -le [DateTime]'2031-10-14'
$Ansible.Result = @{
    assessment_complete = $true; applicable = $true; compliant = $supported
    observed = @{
        product = $version.ProductName
        edition = $version.EditionID
        build = $os.BuildNumber
        revision = $version.UBR
        supported = $supported
        support_through = '2031-10-14'
        authority = 'https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info'
    }
}
