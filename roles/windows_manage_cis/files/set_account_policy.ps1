[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Section,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$Key,

    [Parameter(Mandatory = $true)]
    [AllowEmptyString()]
    [string]$Value
)

$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false

function Invoke-SecEdit {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    $logPath = [System.IO.Path]::GetTempFileName()
    try {
        $output = & secedit.exe @Arguments /log $logPath | Out-String
        $log = Get-Content -LiteralPath $logPath -ErrorAction SilentlyContinue
        return @{
            output = $output
            log = ($log -join "`n").Trim()
            exit_code = $LASTEXITCODE
        }
    }
    finally {
        Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue -WhatIf:$false
    }
}

function ConvertFrom-SecEditIni {
    param([Parameter(Mandatory = $true)][string]$Path)
    $ini = @{}
    $section = $null
    foreach ($line in Get-Content -LiteralPath $Path) {
        if ($line -match '^\[(.+)\]$') {
            $section = $Matches[1]
            if (-not $ini.ContainsKey($section)) {
                $ini[$section] = @{}
            }
        }
        elseif ($null -ne $section -and $line -match '^([^=]+?)\s*=\s*(.*)$') {
            $name = $Matches[1].Trim()
            $rawValue = $Matches[2].Trim()
            $ini[$section][$name] = $rawValue
        }
    }
    return $ini
}

function ConvertTo-SecEditIni {
    param([Parameter(Mandatory = $true)][hashtable]$Ini)
    $lines = @()
    foreach ($sectionName in $Ini.Keys) {
        $lines += "[$sectionName]"
        foreach ($keyName in $Ini[$sectionName].Keys) {
            $lines += "$keyName = $($Ini[$sectionName][$keyName])"
        }
        $lines += ''
    }
    return ($lines -join "`r`n")
}

$exportPath = [System.IO.Path]::GetTempFileName()
Set-Content -LiteralPath $exportPath -Value '' -Encoding Unicode
try {
    $export = Invoke-SecEdit -Arguments @('/export', '/cfg', $exportPath, '/quiet')
    if ($export.exit_code -ne 0 -or (Get-Item -LiteralPath $exportPath).Length -eq 0) {
        throw "Failed to export the local security policy: $($export.output)"
    }

    $ini = ConvertFrom-SecEditIni -Path $exportPath
    if (-not $ini.ContainsKey($Section)) {
        throw "The local security policy section '$Section' does not exist."
    }
    if (-not $ini[$Section].ContainsKey($Key)) {
        throw "The local security policy key '$Key' does not exist in section '$Section'."
    }

    $before = [string]$ini[$Section][$Key]
    if ($before -ceq $Value) {
        $Ansible.Result = @{
            section = $Section
            key = $Key
            before = $before
            after = $before
            changed = $false
        }
        return
    }

    $ini[$Section][$Key] = $Value
    if ($Ansible.CheckMode) {
        $Ansible.Changed = $true
        $Ansible.Result = @{
            section = $Section
            key = $Key
            before = $before
            after = $Value
            changed = $true
        }
        return
    }

    $importPath = [System.IO.Path]::GetTempFileName()
    $databasePath = [System.IO.Path]::GetTempFileName()
    Remove-Item -LiteralPath $databasePath -Force -ErrorAction SilentlyContinue -WhatIf:$false
    try {
        Set-Content -LiteralPath $importPath -Value (ConvertTo-SecEditIni -Ini $ini) -Encoding Unicode
        $import = Invoke-SecEdit -Arguments @('/configure', '/db', $databasePath, '/cfg', $importPath, '/quiet')
        if ($import.exit_code -ne 0) {
            throw "Failed to import the local security policy: $($import.output)"
        }
    }
    finally {
        Remove-Item -LiteralPath $importPath -Force -ErrorAction SilentlyContinue -WhatIf:$false
        Remove-Item -LiteralPath $databasePath -Force -ErrorAction SilentlyContinue -WhatIf:$false
    }

    $verificationPath = [System.IO.Path]::GetTempFileName()
    Set-Content -LiteralPath $verificationPath -Value '' -Encoding Unicode
    try {
        $verification = Invoke-SecEdit -Arguments @('/export', '/cfg', $verificationPath, '/quiet')
        if ($verification.exit_code -ne 0 -or (Get-Item -LiteralPath $verificationPath).Length -eq 0) {
            throw "Failed to verify the local security policy update: $($verification.output)"
        }
        $verificationIni = ConvertFrom-SecEditIni -Path $verificationPath
        if (-not $verificationIni.ContainsKey($Section) -or -not $verificationIni[$Section].ContainsKey($Key)) {
            throw "The local security policy key '$Key' disappeared after the update."
        }
        $after = [string]$verificationIni[$Section][$Key]
        if ($after -cne $Value) {
            throw "The local security policy update did not produce the requested value for '$Key' in '$Section'. Expected '$Value'; found '$after'."
        }
    }
    finally {
        Remove-Item -LiteralPath $verificationPath -Force -ErrorAction SilentlyContinue -WhatIf:$false
    }

    $Ansible.Changed = $true
    $Ansible.Result = @{
        section = $Section
        key = $Key
        before = $before
        after = $after
        changed = $true
    }
}
finally {
    Remove-Item -LiteralPath $exportPath -Force -ErrorAction SilentlyContinue -WhatIf:$false
}
