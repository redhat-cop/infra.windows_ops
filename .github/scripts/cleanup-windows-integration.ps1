# Runs natively after the selected target, including when its controller fails.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/windows-runner-helpers.ps1"

$inventory = Join-Path $env:GITHUB_WORKSPACE 'ansible_collections/infra/windows_ops/tests/integration/inventory.winrm'
Remove-Item -LiteralPath $inventory -Force -ErrorAction SilentlyContinue
try {
    Restore-IntegrationUserRightSnapshot -Path (Join-Path $env:RUNNER_TEMP 'windows-ops-user-rights.inf')
    & wsl.exe --distribution Ubuntu-22.04 --user root --exec rm -f /root/ansible_collections/infra/windows_ops/tests/integration/inventory.winrm
    if ($LASTEXITCODE -ne 0) { throw 'Could not remove the controller inventory during cleanup' }
}
finally {
    if (Get-LocalUser -Name 'ansible_test' -ErrorAction SilentlyContinue) {
        Remove-LocalUser -Name 'ansible_test'
    }
}
