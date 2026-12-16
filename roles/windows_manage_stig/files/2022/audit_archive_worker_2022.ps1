[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConfigurationPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ConfigurationSha256,
    [Parameter(Mandatory)][string]$ReportPath)
$ErrorActionPreference = 'Stop'
$configuration = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $ConfigurationPath -Raw)
if ((Get-FileHash -LiteralPath $ConfigurationPath -Algorithm SHA256).Hash -ine $ConfigurationSha256 -or
    $configuration.channels -isnot [array] -or 'Security' -notin $configuration.channels -or
    $configuration.client_thumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid or unapproved audit-archive configuration' }
$uri = New-Object Uri($configuration.base_uri)
if ($uri.Scheme -ne 'https' -or
    $uri.UserInfo -or
    $uri.Query -or
    $uri.Fragment -or
    $uri.IsLoopback) {
    throw 'Audit archives require an off-host HTTPS destination without embedded credentials'
}
$local = @(Get-NetIPAddress | ForEach-Object IPAddress)
if ($uri.Host -ieq $env:COMPUTERNAME -or
    @([Net.Dns]::GetHostAddresses($uri.DnsSafeHost) |
            Where-Object {
                $_.ToString() -in $local -or
                [Net.IPAddress]::IsLoopback($_) }).Count) {
    throw 'Audit delivery must leave the audited computer'
}
$certificate = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $configuration.client_thumbprint)
if (-not $certificate.HasPrivateKey -or
    $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow -or
    $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow) {
    throw 'The approved archive client certificate is missing, expired or lacks its private key'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
function New-ArchiveRequest([string]$Url, [string]$Method) {
    $request = [Net.HttpWebRequest]::Create($Url)
    $request.Method = $Method
    $request.AllowAutoRedirect = $false
    $request.Timeout = 60000
    $null = $request.ClientCertificates.Add($certificate)
    return $request
}
$report = @{
    schema_version = 1
    status = 'ERROR'
    completed_utc = ''
    worker_sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    configuration_sha256 = $ConfigurationSha256
    deliveries = @()
    errors = @()
}
$directory = Join-Path -Path (Split-Path -Parent $ReportPath) -ChildPath ([guid]::NewGuid().ToString('N'))
try {
    $null = New-Item -ItemType Directory -Path $directory
    foreach ($channel in $configuration.channels) {
        if ($channel -isnot [string] -or $channel -notmatch '^[A-Za-z0-9_. /-]+$') { throw 'Archive channels must be literal native event-log names' }
        $name = $env:COMPUTERNAME + '-' + $channel.Replace('/',
            '_').Replace(' ',
            '_') + '-' + [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ') + '.evtx'
        $path = Join-Path -Path $directory -ChildPath $name
        & (Join-Path -Path $env:SystemRoot -ChildPath 'System32\wevtutil.exe') epl $channel $path
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'Native event-log export failed' }
        # Verify the archive can actually be opened as an event log.
        $null = Get-WinEvent -ListLog $channel
        $archive = [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogInformation($path,
            [Diagnostics.Eventing.Reader.PathType]::FilePath)
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $url = $uri.AbsoluteUri.TrimEnd('/') + '/' + [Uri]::EscapeDataString($name)
        $request = New-ArchiveRequest $url PUT
        $request.ContentType = 'application/octet-stream'
        $file = [IO.File]::OpenRead($path)
        try {
            $request.ContentLength = $file.Length
            $output = $request.GetRequestStream()
            try { $file.CopyTo($output) } finally { $output.Dispose() }
            $response = $request.GetResponse()
            try {
                if ([int]$response.StatusCode -notin @(200,
                        201,
                        204)) {
                    throw 'Archive server did not accept the backup'
                }
            }
            finally {
                $response.Dispose()
            }
        }
        finally { $file.Dispose() }
        # A successful PUT or a local receipt alone cannot prove delivery.
        $response = (New-ArchiveRequest $url GET).GetResponse()
        $stream = $response.GetResponseStream()
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { $remoteHash = [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
        finally { $algorithm.Dispose(); $stream.Dispose(); $response.Dispose() }
        if ($remoteHash -cne $hash) { throw 'Off-host read-back differs from the exported audit archive' }
        $report.deliveries += @{
            channel = $channel
            url = $url
            sha256 = $hash
            records = $archive.RecordCount
            length = (Get-Item -LiteralPath $path).Length
        }
    }
    $report.status = 'COMPLETE'
}
catch { $report.errors += $_.Exception.Message }
finally {
    $report.completed_utc = [DateTime]::UtcNow.ToString('o')
    $temporary = $ReportPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    [IO.File]::WriteAllText($temporary, ($report | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $temporary -Destination $ReportPath -Force
    if (Test-Path -LiteralPath $directory) { Remove-Item -LiteralPath $directory -Recurse -Force }
}
if ($report.status -ne 'COMPLETE') { exit 1 }
