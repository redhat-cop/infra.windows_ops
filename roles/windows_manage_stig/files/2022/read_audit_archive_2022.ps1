[CmdletBinding()]
param([string]$WorkerSha256 = '', [string]$ConfigurationSha256 = '')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$root = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022\AuditArchive'
$worker = Join-Path -Path $root -ChildPath 'worker.ps1'
$configurationPath = Join-Path -Path $root -ChildPath 'configuration.json'
$reportPath = Join-Path -Path $root -ChildPath 'report.json'
$taskName = 'infra_windows_ops_stig_2022_audit_archive'
$executable = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
$configured = Test-Path -LiteralPath $configurationPath -PathType Leaf
$healthy = $false
$running = $false
$completed = ''
$deliveries = @()
$domain = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
if ($configured) {
    foreach ($path in @((Split-Path -Parent $root), $root, $worker, $configurationPath, $reportPath)) {
        if (-not (Test-Path -LiteralPath $path)) { continue }
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Archive artifacts must not redirect' }
        $acl = Get-Acl -LiteralPath $path
        if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18',
                'S-1-5-32-544')) {
            throw 'Untrusted archive artifact owner'
        }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
                ([int]$ace.FileSystemRights -band 0x500D0156) -ne 0) { throw 'An untrusted principal can replace archive artifacts' }
        }
    }
    $actualHash = (Get-FileHash -LiteralPath $configurationPath -Algorithm SHA256).Hash
    if (-not $ConfigurationSha256) { $ConfigurationSha256 = $actualHash }
    $configuration = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $configurationPath -Raw)
    $arguments = '-NoProfile -NonInteractive -File "' +
    $worker +
    '" -ConfigurationPath "' +
    $configurationPath +
    '" -ConfigurationSha256 ' +
    $ConfigurationSha256 +
    ' -ReportPath "' +
    $reportPath +
    '"'
    $task = Get-ScheduledTask | Where-Object { $_.TaskName -eq $taskName -and $_.TaskPath -eq '\' }
    $taskOk = $false
    if ($null -ne $task) {
        $running = $task.State -eq 'Running'
        [xml]$xml = Export-ScheduledTask -TaskName $taskName -TaskPath '\'
        $taskOk = @($xml.Task.Triggers.CalendarTrigger |
                Where-Object {
                    $_.ScheduleByWeek.WeeksInterval -eq '1' -and
                    $_.Enabled -ne 'false' }).Count -gt 0 -and
        $task.Principal.UserId -in @('SYSTEM', 'S-1-5-18') -and $task.Principal.LogonType -eq 'ServiceAccount' -and $task.Settings.Enabled -and
        @($task.Actions).Count -eq 1 -and $task.Actions[0].Execute -ieq $executable -and $task.Actions[0].Arguments -ceq $arguments -and
            (Get-ScheduledTaskInfo -TaskName $taskName -TaskPath '\').LastTaskResult -eq 0
    }
    $workerOk = (Test-Path -LiteralPath $worker -PathType Leaf) -and (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ieq $WorkerSha256
    $reportOk = $false
    if (Test-Path -LiteralPath $reportPath -PathType Leaf) {
        $report = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $reportPath -Raw)
        $date = [DateTime]::Parse($report.completed_utc).ToUniversalTime()
        $completed = $date.ToString('o')
        $age = ([DateTime]::UtcNow - $date).TotalHours
        $reportOk = $report.status -eq 'COMPLETE' -and
        $report.configuration_sha256 -ieq $ConfigurationSha256 -and
        $report.worker_sha256 -ieq $WorkerSha256 -and
        $age -ge 0 -and $age -le 170 -and @($report.errors).Count -eq 0 -and
        @($report.deliveries | ForEach-Object channel | Sort-Object -Unique).Count -eq @($configuration.channels).Count -and
        @($configuration.channels | Where-Object { $_ -notin @($report.deliveries | ForEach-Object channel) }).Count -eq 0
        if ($reportOk) {
            $baseUri = New-Object Uri($configuration.base_uri)
            $local = @(Get-NetIPAddress | ForEach-Object IPAddress)
            if ($baseUri.Scheme -ne 'https' -or $baseUri.IsLoopback -or $baseUri.Host -ieq $env:COMPUTERNAME -or
                @([Net.Dns]::GetHostAddresses($baseUri.DnsSafeHost) |
                        Where-Object {
                            $_.ToString() -in $local -or
                            [Net.IPAddress]::IsLoopback($_) }).Count) {
                throw 'The archive destination is not independently off-host HTTPS'
            }
            $certificate = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $configuration.client_thumbprint)
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            foreach ($delivery in $report.deliveries) {
                if ($delivery.url -isnot [string] -or
                    -not $delivery.url.StartsWith($baseUri.AbsoluteUri.TrimEnd('/') +
                        '/',
                        [StringComparison]::Ordinal) -or
                    $delivery.sha256 -notmatch '^[0-9A-Fa-f]{64}$') {
                    throw 'The delivery report points outside its approved destination'
                }
                $request = [Net.HttpWebRequest]::Create($delivery.url)
                $request.AllowAutoRedirect = $false
                $request.Timeout = 60000
                $null = $request.ClientCertificates.Add($certificate)
                $response = $request.GetResponse()
                $stream = $response.GetResponseStream()
                $algorithm = [Security.Cryptography.SHA256]::Create()
                try { $hash = [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
                finally { $algorithm.Dispose(); $stream.Dispose(); $response.Dispose() }
                $hashMatches = $hash -ieq $delivery.sha256
                if (-not $hashMatches) { $reportOk = $false }
                $deliveries += @{ channel = $delivery.channel; offhost_hash_matches = $hashMatches; records = $delivery.records }
            }
        }
    }
    $healthy = $actualHash -ieq $ConfigurationSha256 -and $workerOk -and $taskOk -and $reportOk
}
$Ansible.Result = @{
    configured = $configured; domain_joined = [bool]$domain; compliant = $healthy
    completed_utc = $completed; running = $running; root = $root; worker = $worker
    configuration_path = $configurationPath; configuration_sha256 = $ConfigurationSha256; report_path = $reportPath
    task_name = $taskName; executable = $executable
    observed = @{ healthy_weekly_archive = $healthy; offhost_deliveries = $deliveries; domain_realtime_backend_pending = [bool]$domain }
}
