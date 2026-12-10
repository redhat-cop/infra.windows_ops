[CmdletBinding()]
param([string]$BaselineSha256 = '', [string]$WorkerSha256 = '')
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$root = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022\FIM'
$worker = Join-Path -Path $root -ChildPath 'worker.ps1'
$baseline = Join-Path -Path $root -ChildPath 'baseline.json'
$reportPath = Join-Path -Path $root -ChildPath 'report.json'
$taskName = 'infra_windows_ops_stig_2022_fim'
$executable = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
$arguments = '-NoProfile -NonInteractive -File "' +
$worker +
'" -BaselinePath "' +
$baseline +
'" -ExpectedBaselineSha256 ' +
$BaselineSha256 +
' -ReportPath "' +
$reportPath +
'"'
$task = Get-ScheduledTask | Where-Object { $_.TaskName -eq $taskName -and $_.TaskPath -eq '\' }
if (-not $BaselineSha256 -and $null -ne $task -and @($task.Actions).Count -eq 1) {
    $prefix = '-NoProfile -NonInteractive -File "' + $worker + '" -BaselinePath "' + $baseline + '" -ExpectedBaselineSha256 '
    $suffix = ' -ReportPath "' + $reportPath + '"'
    $pattern = '^' + [regex]::Escape($prefix) + '([0-9A-Fa-f]{64})' + [regex]::Escape($suffix) + '$'
    if ($task.Actions[0].Arguments -match $pattern) {
        $BaselineSha256 = $Matches[1]
        $arguments = $prefix + $BaselineSha256 + $suffix
    }
}
$configured = $BaselineSha256 -match '^[0-9A-Fa-f]{64}$' -and $WorkerSha256 -match '^[0-9A-Fa-f]{64}$'
$artifactsTrusted = $true
foreach ($path in @((Split-Path -Parent $root), $root, $worker, $baseline, $reportPath)) {
    if (-not (Test-Path -LiteralPath $path)) { continue }
    $acl = Get-Acl -LiteralPath $path
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18', 'S-1-5-32-544')) { $artifactsTrusted = $false }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin @('S-1-5-18', 'S-1-5-32-544') -and
            -not ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ([int]$ace.FileSystemRights -band 0x500D0156) -ne 0) { $artifactsTrusted = $false }
    }
}
$workerMatches = (Test-Path -LiteralPath $worker -PathType Leaf) -and (Get-FileHash -LiteralPath $worker -Algorithm SHA256).Hash -ieq $WorkerSha256
$baselineMatches = (Test-Path -LiteralPath $baseline -PathType Leaf) -and
 (Get-FileHash -LiteralPath $baseline -Algorithm SHA256).Hash -ieq $BaselineSha256
$taskMatches = $false
$running = $false
$lastResult = $null
if ($null -ne $task) {
    [xml]$xml = Export-ScheduledTask -TaskName $taskName -TaskPath '\'
    $weekly = @($xml.Task.Triggers.CalendarTrigger | Where-Object { $_.ScheduleByWeek.WeeksInterval -eq '1' -and $_.Enabled -ne 'false' }).Count -gt 0
    $taskMatches = $weekly -and @($task.Actions).Count -eq 1 -and $task.Actions[0].Execute -ieq $executable -and
    $task.Actions[0].Arguments -ceq $arguments -and $task.Principal.UserId -in @('SYSTEM', 'S-1-5-18') -and
    $task.Principal.LogonType -eq 'ServiceAccount' -and $task.Settings.Enabled
    $running = $task.State -eq 'Running'
    $lastResult = (Get-ScheduledTaskInfo -TaskName $taskName -TaskPath '\').LastTaskResult
}
$reportValid = $false
$findings = $null
$completed = $null
if (Test-Path -LiteralPath $reportPath -PathType Leaf) {
    $report = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $reportPath -Raw)
    $completed = [DateTime]::Parse($report.completed_utc).ToUniversalTime()
    $age = ([DateTime]::UtcNow - $completed).TotalHours
    # Calendar-week scheduling can cross a DST transition; two hours account
    # for that without accepting a missed weekly scan.
    $reportValid = $report.status -eq 'COMPLETE' -and $report.baseline_sha256 -ieq $BaselineSha256 -and
    $report.worker_sha256 -ieq $WorkerSha256 -and
    $report.files_scanned -gt 0 -and $age -ge 0 -and $age -le 170 -and @($report.errors).Count -eq 0
    $findings = @($report.changed).Count + @($report.added).Count + @($report.deleted).Count
}
$Ansible.Result = @{
    baseline_sha256 = $BaselineSha256
    completed_utc = if ($completed) { $completed.ToString('o') } else { '' }
    root = $root; worker = $worker; baseline = $baseline; report_path = $reportPath; task_name = $taskName
    executable = $executable; arguments = $arguments; configured = $configured; running = $running
    compliant = $configured -and
    $artifactsTrusted -and
    $workerMatches -and
    $baselineMatches -and
    $taskMatches -and
    $reportValid -and
    $lastResult -eq 0
    observed = @{
        artifacts_trusted = $artifactsTrusted
        worker_matches = $workerMatches
        baseline_matches = $baselineMatches
        task_matches = $taskMatches
        latest_scan_complete = $reportValid
        last_result = $lastResult
        findings_for_review = $findings
    }
}
