[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Read', 'RunAdministrator', 'RunCurrentUser', 'Record')][string]$Mode = 'Read',
    [string]$ToolPath = '', [string]$ToolSha256 = '', [string]$PublisherThumbprint = '',
    [string]$ExpectedUserSid = '', [string]$RunsJson = '[]'
)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$root = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022\FBCA'
$receiptPath = Join-Path -Path $root -ChildPath 'cleanup.json'
$configured = $ToolSha256 -match '^[0-9A-Fa-f]{64}$' -and $PublisherThumbprint -match '^[0-9A-Fa-f]{40}$' -and $ExpectedUserSid -match '^S-1-'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($Mode -in @('RunAdministrator', 'RunCurrentUser')) {
    if (-not $configured -or
        -not [IO.Path]::IsPathRooted($ToolPath) -or
        -not (Test-Path -LiteralPath $ToolPath -PathType Leaf)) {
        throw 'The approved FBCA executable, signer identity and target current-user SID are required'
    }
    if (($Mode -eq 'RunAdministrator' -and
            -not $elevated) -or
         ($Mode -eq 'RunCurrentUser' -and
         ($elevated -or
        $identity.User.Value -ne $ExpectedUserSid))) {
        throw 'FBCA execution did not receive the requested administrator or limited current-user context'
    }
    if ((Get-FileHash -LiteralPath $ToolPath -Algorithm SHA256).Hash -ine $ToolSha256) { throw 'FBCA executable identity changed' }
    $signature = Get-AuthenticodeSignature -LiteralPath $ToolPath
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.Thumbprint -ine $PublisherThumbprint) {
        throw 'FBCA signature does not match the approved trusted publisher'
    }
    if (-not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess($identity.User.Value,
            'Run the pinned FBCA tool with its documented noninteractive options')) {
        $process = Start-Process -FilePath $ToolPath -ArgumentList @('/silent', '/nododroot') -PassThru
        try {
            $null = $process.Handle # Cache the native handle so Windows PowerShell retains ExitCode after completion.
            if (-not $process.WaitForExit(300000)) {
                $process.Kill()
                throw 'FBCA did not complete noninteractively; certificate state must be independently reassessed'
            }
            if ($process.ExitCode -ne 0) { throw 'The FBCA tool reported a failed cleanup' }
            $Ansible.Result = @{
                sid = $identity.User.Value
                elevated = $elevated
                tool_sha256 = $ToolSha256
                publisher_thumbprint = $PublisherThumbprint
                exit_code = $process.ExitCode
                completed_utc = [DateTime]::UtcNow.ToString('o')
            }
            $Ansible.Changed = $true
        }
        finally { $process.Dispose() }
    }
    return
}
$trusted = $true
foreach ($path in @((Split-Path -Parent $root), $root, $receiptPath)) {
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $item = Get-Item -LiteralPath $path -Force
    $acl = Get-Acl -LiteralPath $path
    if (($item.Attributes -band
            [IO.FileAttributes]::ReparsePoint) -or
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18',
            'S-1-5-32-544')) {
        $trusted = $false
    }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and
            $ace.IdentityReference.Value -notin @('S-1-5-18',
                'S-1-5-32-544') -and
             ([int]$ace.FileSystemRights -band
            0x500D0156) -ne 0) {
            $trusted = $false
        }
    }
}
if (-not $trusted) { throw 'An untrusted principal can replace FBCA execution evidence' }
if ($Mode -eq 'Record') {
    $runs = @(ConvertFrom-Json -InputObject $RunsJson)
    if (-not $configured -or
        $runs.Count -ne 2 -or
        $runs[0].elevated -ne $true -or
        $runs[1].elevated -ne $false -or
        $runs[1].sid -ne $ExpectedUserSid) {
        throw 'Require both actual administrator and limited current-user invocations'
    }
    foreach ($run in $runs) {
        if ($run.exit_code -ne 0 -or $run.tool_sha256 -ine $ToolSha256 -or $run.publisher_thumbprint -ine $PublisherThumbprint -or
            $run.completed_utc -isnot [string] -or
            @($run.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('sid',
                            'elevated',
                            'tool_sha256',
                            'publisher_thumbprint',
                            'exit_code',
                            'completed_utc') }).Count) {
            throw 'The execution proof does not match the selected FBCA artifact'
        }
    }
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($receiptPath, 'Retain protected, secret-free proof of both successful tool contexts')) {
        [IO.File]::WriteAllText($receiptPath,
 (@{
                schema_version = 1
                runs = $runs
            } |
                ConvertTo-Json -Depth 5),
 (New-Object Text.UTF8Encoding($false)))
        $Ansible.Changed = $true
    }
    return
}
$valid = $false
if ($configured -and (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
    $receipt = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $receiptPath -Raw)
    $runs = @($receipt.runs)
    $valid = $receipt.schema_version -eq 1 -and $runs.Count -eq 2 -and $runs[0].elevated -eq $true -and $runs[1].elevated -eq $false -and
    $runs[1].sid -eq $ExpectedUserSid -and
    @($runs |
            Where-Object {
                $_.exit_code -ne 0 -or
                $_.tool_sha256 -ine $ToolSha256 -or
                $_.publisher_thumbprint -ine $PublisherThumbprint }).Count -eq 0
}
$Ansible.Result = @{ configured = $configured; receipt_valid = $valid; receipt_path = $receiptPath }
