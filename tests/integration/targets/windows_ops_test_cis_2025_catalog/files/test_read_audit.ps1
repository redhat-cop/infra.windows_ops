[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$SourceScript
)
$ErrorActionPreference = 'Stop'
$cases = @(
    @{ Text = 'No Auditing'; Mask = 0; AuditType = 'none'; Exit = 0 },
    @{ Text = 'Success'; Mask = 1; AuditType = 'success'; Exit = 0 },
    @{ Text = 'Failure'; Mask = 2; AuditType = 'failure'; Exit = 0 },
    @{ Text = 'Success and Failure'; Mask = 3; AuditType = 'success,failure'; Exit = 0 },
    @{ Text = 'Unknown'; Exit = 0; Failure = 'Unsupported auditpol evidence' },
    @{ Text = 'Success'; Exit = 1; Failure = 'Independent auditpol query failed' },
    @{ Text = 'Success'; Exit = 0; Duplicate = $true; Failure = 'Missing or ambiguous auditpol source GUID' }
)
$results = foreach ($case in $cases) {
    & {
        param($Fixture, $ScriptPath)
        $Ansible = @{ Changed = $null }
        $id = '{0cce9228-69ae-11d9-bed3-505054503030}'
        function auditpol.exe {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$Arguments)
            if (($Arguments -join ' ') -ne '/get /category:* /r') { throw 'Unexpected auditpol command' }
            $global:LASTEXITCODE = $Fixture.Exit
            'Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting'
            "fixture,System,Sensitive Privilege Use,$id,$($Fixture.Text),"
            if ($Fixture.Duplicate) { "fixture,System,Sensitive Privilege Use,$id,$($Fixture.Text)," }
        }
        $failure = $null
        try { & $ScriptPath -Guids @($id) }
        catch { $failure = $_.Exception.Message }
        if ($Fixture.ContainsKey('Failure')) {
            if (-not $failure -or $failure -notlike ($Fixture.Failure + '*')) {
                throw "Expected $($Fixture.Failure); received $failure"
            }
        }
        else {
            if ($failure) { throw $failure }
            $observed = $Ansible.Result.policies[$id]
            if ($observed.mask -ne $Fixture.Mask) { throw 'Incorrect independent flag mask' }
            if ($observed.audit_type -ne $Fixture.AuditType) { throw 'Incorrect canonical restoration flags' }
            if ($observed.subcategory -ne 'Sensitive Privilege Use') { throw 'Incorrect native subcategory identity' }
        }
        if ($Ansible.Changed -ne $false) { throw 'Read-only audit query reported a change' }
        @{ passed = $true }
    } $case $SourceScript
}
@{ cases = @($results); count = @($results).Count } | ConvertTo-Json -Depth 4 -Compress
