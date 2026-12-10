[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('V-254245', 'V-254240')][string]$RuleId, [string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('policy_path',
                    'sha256',
                    'approval_reference',
                    'tests',
                    'admin_policy_reference', 'restricted_applications', 'complete_application_inventory_reference') }).Count) {
    throw 'Application control accepts only a pinned policy, authority and typed decision tests'
}
Import-Module AppLocker
function Read-PolicyXml([string]$Text) {
    $xml = New-Object Xml.XmlDocument
    $xml.XmlResolver = $null
    $xml.LoadXml($Text)
    if ($null -ne $xml.DocumentType -or $xml.DocumentElement.Name -cne 'AppLockerPolicy') { throw 'Supply an AppLockerPolicy document without a DTD' }
    return , $xml
}
function Test-AppLockerCollection([xml]$Xml) {
    if ($RuleId -eq 'V-254240') {
        $executable = @($Xml.AppLockerPolicy.RuleCollection | Where-Object Type -EQ 'Exe')
        return $executable.Count -eq 1 -and $executable[0].EnforcementMode -eq 'Enabled'
    }
    foreach ($type in @('Exe', 'Msi', 'Script', 'Dll', 'Appx')) {
        $collection = @($Xml.AppLockerPolicy.RuleCollection | Where-Object Type -EQ $type)
        if ($collection.Count -ne 1 -or $collection[0].EnforcementMode -ne 'Enabled' -or
            @($collection[0].ChildNodes | Where-Object { $_.NodeType -eq 'Element' -and $_.Action -eq 'Allow' }).Count -eq 0) { return $false }
        foreach ($rule in $collection[0].FilePathRule | Where-Object Action -EQ Allow) {
            if ($rule.Conditions.FilePathCondition.Path -in @('*', '*.*', '%OSDRIVE%\*', 'C:\*')) { return $false }
        }
    }
    return $true
}
$restricted = @()
if ($null -ne $options.restricted_applications) {
    if ($RuleId -ne 'V-254240' -or $options.restricted_applications -isnot [array] -or $options.restricted_applications.Count -eq 0 -or
        [string]::IsNullOrWhiteSpace($options.complete_application_inventory_reference) -or
        [string]::IsNullOrWhiteSpace($options.admin_policy_reference)) {
        throw ('Restricted applications need the complete browser/mail inventory and the organization ' +
            'policy/exception reference')
    }
    foreach ($application in $options.restricted_applications) {
        if ($application -isnot [PSCustomObject] -or $application.path -isnot [string] -or -not [IO.Path]::IsPathRooted($application.path) -or
            $application.sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or $application.kind -notin @('browser', 'mail') -or
            @($application.PSObject.Properties | Where-Object Name -NotIn @('path', 'sha256', 'kind')).Count -or
            (Get-FileHash -LiteralPath $application.path -Algorithm SHA256).Hash -ine $application.sha256) {
            throw 'Every restricted browser/mail executable must match its approved path, classification and actual SHA256'
        }
        $restricted += $application
    }
}
$desired = $null
if ($options.policy_path) {
    if ($options.policy_path -isnot [string] -or -not [IO.Path]::IsPathRooted($options.policy_path) -or
        $options.sha256 -isnot [string] -or $options.sha256 -notmatch '^[0-9A-Fa-f]{64}$' -or
        $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Policy deployment needs its absolute managed-host path, SHA256 and approval reference'
    }
    if ((Get-FileHash -LiteralPath $options.policy_path -Algorithm SHA256).Hash -ine $options.sha256) {
        throw 'Application-control policy hash does not match approval'
    }
    $desired = Read-PolicyXml (Get-Content -LiteralPath $options.policy_path -Raw)
    if (-not (Test-AppLockerCollection $desired)) {
        throw ('Every executable category needs enabled permit-by-exception rules without an unrestricted ' +
            'whole-drive allow rule')
    }
}
$tests = @()
if ($null -ne $options.tests) {
    if ($options.tests -isnot [array] -or $options.tests.Count -lt 2) { throw 'Policy deployment needs positive and negative decision fixtures' }
    foreach ($test in $options.tests) {
        if ($test -isnot [PSCustomObject] -or $test.path -isnot [string] -or -not [IO.Path]::IsPathRooted($test.path) -or
            -not (Test-Path -LiteralPath $test.path -PathType Leaf) -or $test.user -isnot [string] -or [string]::IsNullOrWhiteSpace($test.user) -or
            $test.decision -notin @('Allowed', 'Denied') -or
            @($test.PSObject.Properties |
                    Where-Object {
                        $_.Name -notin @('path',
                            'user',
                            'decision') }).Count) {
            throw 'Policy decision tests need an existing file, actual user and Allowed/Denied expectation'
        }
        $tests += $test
    }
}
if ($null -ne $desired) {
    if (@($tests |
                Where-Object decision -EQ Allowed).Count -eq 0 -or
        @($tests |
                Where-Object decision -EQ Denied).Count -eq 0) {
        throw 'An approved policy needs both allow and deny preflight cases'
    }
    foreach ($test in $tests) {
        $decision = @(Test-AppLockerPolicy -XmlPolicy $options.policy_path -Path $test.path -User $test.user)
        if ($decision.Count -ne 1 -or ($test.decision -eq 'Allowed' -and $decision[0].PolicyDecision -ne 'Allowed') -or
            ($test.decision -eq 'Denied' -and
            $decision[0].PolicyDecision -notin @('Denied',
                'DeniedByDefault'))) {
            throw 'The candidate policy failed an approved preflight decision case'
        }
    }
}
$effective = Read-PolicyXml (Get-AppLockerPolicy -Effective -Xml)
$local = Read-PolicyXml (Get-AppLockerPolicy -Local -Xml)
# Compare normalized XML before changing local policy. Effective domain policy
# is still independently assessed and may keep the final result noncompliant.
if ($Apply -and $null -ne $desired -and $desired.OuterXml -cne $local.OuterXml) {
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess('Local AppLocker policy',
            'Install the hash-pinned owner-approved policy after decision preflight')) {
        if ((Get-FileHash -LiteralPath $options.policy_path -Algorithm SHA256).Hash -ine $options.sha256) { throw 'Policy changed before deployment' }
        Set-AppLockerPolicy -XmlPolicy $options.policy_path
    }
}
$decisions = @()
$effectiveObject = Get-AppLockerPolicy -Effective
foreach ($test in $tests) {
    $actual = @($effectiveObject | Test-AppLockerPolicy -Path $test.path -User $test.user)
    $ok = $actual.Count -eq 1 -and (($test.decision -eq 'Allowed' -and $actual[0].PolicyDecision -eq 'Allowed') -or
        ($test.decision -eq 'Denied' -and $actual[0].PolicyDecision -in @('Denied', 'DeniedByDefault')))
    $decisions += @{
        path = $test.path
        user = $test.user
        expected = $test.decision
        actual = @($actual |
                ForEach-Object {
                    [string]$_.PolicyDecision })
        compliant = $ok
    }
}
$administrativeRestrictions = @()
if ($RuleId -eq 'V-254240') {
    foreach ($application in $restricted) {
        $hash = '0x' + $application.sha256
        $denials = @($effective.AppLockerPolicy.RuleCollection | Where-Object Type -EQ Exe | ForEach-Object FileHashRule |
                Where-Object { $_.Action -eq 'Deny' -and $_.UserOrGroupSid -eq 'S-1-5-32-544' -and
                    @($_.Conditions.FileHashCondition.FileHash | Where-Object { $_.Type -eq 'SHA256' -and $_.Data -ieq $hash }).Count -gt 0 -and
                ($null -eq $_.Exceptions -or @($_.Exceptions.ChildNodes | Where-Object NodeType -EQ Element).Count -eq 0) })
        $administrativeRestrictions += @{
            path = $application.path
            kind = $application.kind
            all_administrator_tokens_denied = $denials.Count -gt 0
            compliant = $denials.Count -gt 0
        }
    }
}
$service = Get-Service -Name AppIDSvc
$ok = (Test-AppLockerCollection $effective) -and $service.Status -eq 'Running' -and @($decisions | Where-Object { -not $_.compliant }).Count -eq 0
if ($RuleId -eq 'V-254240') {
    $ok = $ok -and
    $restricted.Count -gt 0 -and
    @($administrativeRestrictions |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
$Ansible.Result = @{
    assessment_complete = $RuleId -eq 'V-254245'; applicable = $true; compliant = $ok
    observed = @{
        collections_enforced = Test-AppLockerCollection $effective
        application_identity_running = $service.Status -eq 'Running'
        decision_tests = $decisions
        administrative_restrictions = $administrativeRestrictions
        automated_portion_compliant = $ok
        organization_policy_review_required = $RuleId -eq 'V-254240'
    }
}
