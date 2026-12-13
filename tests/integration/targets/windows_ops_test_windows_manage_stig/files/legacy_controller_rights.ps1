# Read the runner's original controller dependencies; no policy is changed here.
$Ansible.Changed = $false
$path = Join-Path ([IO.Path]::GetTempPath()) ('ansible-stig-rights-' + [guid]::NewGuid().ToString('N') + '.inf')
try {
    & secedit.exe /export /cfg $path /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not export the native user-rights baseline' }
    $contents = @(Get-Content -LiteralPath $path -ErrorAction Stop)
    if ('[Privilege Rights]' -notin $contents) { throw 'Native user-rights export is incomplete' }
    $rights = @{}
    foreach ($name in @('SeServiceLogonRight', 'SeCreateSymbolicLinkPrivilege')) {
        $entries = @($contents | Where-Object { $_ -match ('^' + [regex]::Escape($name) + '\s*=') })
        if ($entries.Count -gt 1) { throw ('Ambiguous native user-rights evidence: ' + $name) }
        $rights[$name] = @()
        if ($entries.Count -eq 1) {
            $value = ($entries[0] -split '=', 2)[1].Trim()
            $rights[$name] = @($value -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } |
                    Where-Object { $_ } | Sort-Object)
        }
    }
    $Ansible.Result = @{ rights = $rights }
}
finally {
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction Stop }
}
