[CmdletBinding()]
param([string]$ProductionScript)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$ast = [Management.Automation.Language.Parser]::ParseInput($ProductionScript, [ref]$null, [ref]$null)
$function = @($ast.FindAll({
            param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
            $node.Name -eq 'Get-StigKrbtgtDecision' },
        $true))
if ($function.Count -ne 1) { throw 'The real rotation decision function is missing or ambiguous' }
. ([scriptblock]::Create($function[0].Extent.Text))
$now = ([DateTime]'2026-12-10T12:00:00Z').ToUniversalTime()
$cases = 0
$old = $now.AddDays(-181)
$fresh = $now.AddHours(-1)
$exactBoundary = $now.AddDays(-180)
$first = $now.AddHours(-11).ToString('o')
foreach ($case in @(
        @{ last = $old; phase = 0; healthy = $true; due = $true; pending = $false; reset = $false; compliant = $false },
        @{ last = $old; phase = 1; healthy = $true; due = $true; pending = $false; reset = $true; compliant = $false },
        @{ last = $old; phase = 1; healthy = $false; due = $true; pending = $false; reset = $false; compliant = $false },
        @{ last = $fresh; phase = 0; healthy = $true; due = $false; pending = $false; reset = $false; compliant = $true },
        @{ last = $exactBoundary; phase = 0; healthy = $true; due = $false; pending = $false; reset = $false; compliant = $true },
        @{
            last = $fresh
            phase = 1
            healthy = $true
            recorded = $fresh.ToString('o')
            due = $false
            pending = $true
            reset = $false
            compliant = $false
        },
        @{
            last = $now.AddHours(-11)
            phase = 2
            healthy = $true
            requested = $first
            recorded = $first
            due = $false
            pending = $true
            reset = $true
            compliant = $false
        },
        @{
            last = $now.AddHours(-11)
            phase = 2
            healthy = $false
            requested = $first
            recorded = $first
            due = $false
            pending = $true
            reset = $false
            compliant = $false
        },
        @{
            last = $now.AddHours(-10)
            phase = 2
            healthy = $true
            requested = $now.AddHours(-10).ToString('o')
            due = $false
            pending = $true
            reset = $false
            compliant = $false
        },
        @{
            last = $now.AddHours(-11)
            phase = 2
            healthy = $true
            requested = $first
            lifetime = 20
            due = $false
            pending = $true
            reset = $false
            compliant = $false
        },
        @{
            last = $fresh
            phase = 2
            healthy = $true
            requested = $first
            recorded = $first
            second = $fresh.ToString('o')
            due = $false
            pending = $false
            reset = $false
            compliant = $true
        },
        @{ last = $fresh; phase = 0; healthy = $true; recorded = $first; due = $false; pending = $true; reset = $false; compliant = $false }
    )) {
    $parameters = @{
        NowUtc = $now
        LastSetUtc = $case.last
        Phase = $case.phase
        ReplicaHealthy = $case.healthy
        RequestedFirst = [string]$case.requested
        RecordedFirst = [string]$case.recorded
        RecordedSecond = [string]$case.second
        TicketLifetimeHours = if ($case.lifetime) {
            $case.lifetime
        }
        else {
            10
        }
    }
    $actual = Get-StigKrbtgtDecision @parameters
    if ($actual.due -ne $case.due -or
        $actual.in_progress -ne $case.pending -or
        $actual.can_reset -ne $case.reset -or
        $actual.compliant -ne $case.compliant) {
        throw ('Rotation security invariant failed for case ' + $cases)
    }
    $cases++
}
foreach ($invalid in @(
        @{ requested = 'not-a-date'; recorded = '' },
        @{ requested = $now.AddHours(1).ToString('o'); recorded = '' },
        @{ requested = $first; recorded = $now.AddHours(-12).ToString('o') }
    )) {
    $rejected = $false
    try {
        $null = Get-StigKrbtgtDecision -NowUtc $now -LastSetUtc ($now.AddHours(-11)) `
            -Phase 2 -RequestedFirst $invalid.requested -RecordedFirst $invalid.recorded -ReplicaHealthy $true
    }
    catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid first-reset evidence was accepted' }
    $cases++
}
$Ansible.Result = @{ cases = $cases; native_domain_writes = 0 }
