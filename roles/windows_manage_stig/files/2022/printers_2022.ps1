[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [bool]$Apply = $false)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('privileged_sids',
                    'approval_reference', 'start_spooler', 'maintenance_reference') }).Count) {
    throw 'Printer controls accept only privileged_sids and approval_reference'
}
$privileged = @('S-1-5-18', 'S-1-5-32-544', 'S-1-15-2-1', 'S-1-3-0')
if ($null -ne $options.privileged_sids) {
    if ($options.privileged_sids -isnot [array] -or $options.approval_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.approval_reference)) {
        throw 'Additional print administrators need an exact SID list and responsibility-review reference'
    }
    foreach ($sid in $options.privileged_sids) {
        if ($sid -isnot [string] -or
            $sid -notmatch '^S-1-5-21-(\d+-){3}\d+$') {
            throw 'Additional printer administrators must be identified by their exact account/group SIDs'
        }
        $privileged += $sid
    }
}
$spooler = $null
try { $spooler = Get-Service -Name Spooler -ErrorAction Stop }
catch { if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName,*') { throw } }
if ($null -eq $spooler -or $spooler.Status -ne 'Running') {
    $queuePath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Printers'
    $configured = @()
    $queueRootPresent = Test-Path -LiteralPath $queuePath -ErrorAction Stop
    if ($queueRootPresent) {
        $configured = @(Get-ChildItem -LiteralPath $queuePath -ErrorAction Stop |
                ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath } |
                Where-Object { ([int]$_.Attributes -band 8) -ne 0 -or -not [string]::IsNullOrWhiteSpace($_.'Share Name') })
    }
    $Ansible.Result = @{
        assessment_complete = $configured.Count -eq 0
        applicable = $configured.Count -gt 0
        compliant = $configured.Count -eq 0
        observed = @{
            spooler_running = $false
            configured_shared_queues = $configured.Count
            queue_registry_present = $queueRootPresent
            spooler_start_type = if ($null -ne $spooler) {
                [string]$spooler.StartType
            }
            else {
                'Absent'
            }
        }
        pending = if ($configured.Count) {
            @('Approve printer maintenance and native Spooler activation to inspect/reconcile configured shared-queue DACLs')
        }
        else {
            @()
        }
    }
    return
}
$printers = @(Get-CimInstance -ClassName Win32_Printer -Filter 'Shared=True')
$observed = @()
foreach ($printer in $printers | Sort-Object Name) {
    $response = Invoke-CimMethod -InputObject $printer -MethodName GetSecurityDescriptor
    if ($response.ReturnValue -ne 0 -or $null -eq $response.Descriptor -or $null -eq $response.Descriptor.DACL) {
        throw 'The shared printer DACL is missing or unreadable; a null DACL is not compliant'
    }
    $descriptor = $response.Descriptor
    $entries = @()
    $changed = $false
    foreach ($ace in $descriptor.DACL) {
        $sid = $ace.Trustee.SIDString
        if (-not $sid -and $ace.Trustee.SID) { $sid = (New-Object Security.Principal.SecurityIdentifier($ace.Trustee.SID, 0)).Value }
        if (-not $sid) { throw 'A printer trustee has no readable SID' }
        $mask = [long]$ace.AccessMask
        $expanded = $mask -band 0x0FFFFFFF
        if ($mask -band 0x80000000L) { $expanded = $expanded -bor 0x20008 }
        if ($mask -band 0x40000000L) { $expanded = $expanded -bor 0x20008 }
        if ($mask -band 0x20000000L) { $expanded = $expanded -bor 0x20008 }
        if ($mask -band 0x10000000L) { $expanded = $expanded -bor 0xF000C }
        $bad = $ace.AceType -eq 0 -and $sid -notin $privileged -and ($expanded -band (-bnot 0x20008)) -ne 0
        $entries += @{ sid = $sid; rights = $mask; type = $ace.AceType; flags = $ace.AceFlags; excessive = $bad }
        if ($bad -and $Apply -and -not $Ansible.CheckMode) {
            $ace.AccessMask = [uint32]($expanded -band 0x20008)
            $changed = $true
        }
    }
    $observed += @{
        printer = $printer.Name
        share = $printer.ShareName
        rules = $entries
        compliant = @($entries |
                Where-Object excessive).Count -eq 0
    }
    if ($changed -and $PSCmdlet.ShouldProcess($printer.Name, 'Restrict standard-user allow rights to Print')) {
        # The printer security-descriptor API preserves owner, group, SACL and
        # every unrelated ACE. No current collection module manages this DACL.
        $response = Invoke-CimMethod -InputObject $printer -MethodName SetSecurityDescriptor -Arguments @{ Descriptor = $descriptor }
        if ($response.ReturnValue -ne 0) { throw "Printer security update failed ($($response.ReturnValue))" }
        $Ansible.Changed = $true
    }
}
$Ansible.Result = @{
    assessment_complete = $true
    applicable = $printers.Count -gt 0
    compliant = @($observed | Where-Object { -not $_.compliant }).Count -eq 0
    observed = $observed
}
