[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('ReadSource',
        'ApplySource',
        'ProbeSource',
        'ReadCollector',
        'ApplyCollector')][string]$Mode = 'ReadSource',
    [string]$OptionsJson = '{}',
    [string]$SourceJson = '{}',
    [ValidateRange(0, 30)][int]$WaitSeconds = 0)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function Get-ForwardingManagerState {
    param([object]$Policy, [string]$Manager)
    $entries = if ($null -ne $Policy) { @($Policy.PSObject.Properties | Where-Object Name -Match '^[1-9][0-9]*$') } else { @() }
    $matchingEntries = @($entries | Where-Object { $_.Value -is [string] -and $_.Value -ceq $Manager } | Sort-Object Name)
    $name = '1'
    if ($matchingEntries.Count) { $name = $matchingEntries[0].Name }
    else {
        $index = 1
        while ([string]$index -in @($entries.Name)) { $index++ }
        $name = [string]$index
    }
    return @{ policy_valid = $matchingEntries.Count -gt 0; manager_value_name = $name }
}
function New-ForwardingQuery {
    param([string[]]$Channels)
    $query = New-Object Xml.XmlDocument
    $query.LoadXml('<QueryList><Query Id="0"/></QueryList>')
    foreach ($channel in @($Channels) | Sort-Object -Unique) {
        $element = $query.CreateElement('Select')
        $element.SetAttribute('Path', $channel)
        $element.InnerText = '*'
        $null = $query.QueryList.Query.AppendChild($element)
    }
    if ('Application' -notin $Channels) {
        $element = $query.CreateElement('Select')
        $element.SetAttribute('Path', 'Application')
        $element.InnerText = "*[System[Provider[@Name='InfraWindowsOpsSTIG2022'] and EventID=2022]]"
        $null = $query.QueryList.Query.AppendChild($element)
    }
    return $query
}
function Get-ForwardedProbeResult {
    param([object]$Source)
    if ($Source.probe.token -notmatch '^[A-Fa-f0-9]{32}$') { throw 'Invalid native probe token' }
    $since = [DateTime]::Parse($Source.probe.created_utc).AddSeconds(-5).ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
    # A forwarded provider need not be registered on the collector. Query the
    # stored event XML without FilterHashtable's local provider/log validation.
    $filter = "*[System[Provider[@Name='InfraWindowsOpsSTIG2022'] and EventID=2022 and TimeCreated[@SystemTime >= '$since']]]"
    $events = @()
    try {
        $events = @(Get-WinEvent -LogName ForwardedEvents -FilterXPath $filter -MaxEvents 256 -ErrorAction Stop)
    }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
    $match = @($events |
            Where-Object {
                $_.MachineName -ieq $Source.fqdn -and
                $_.Message -like ('*' + $Source.probe.token + '*') } |
            Select-Object -First 1)
    $deliveryTime = ''
    if ($match.Count -eq 1) { $deliveryTime = $match[0].TimeCreated.ToUniversalTime().ToString('o') }
    return @{ delivered = $match.Count -eq 1; event_created_utc = $deliveryTime }
}
$options = ConvertFrom-Json -InputObject $OptionsJson
$source = ConvertFrom-Json -InputObject $SourceJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('collector',
                'collector_fqdn',
                'collector_certificate_thumbprint',
                'approval_reference',
                'channels')).Count -or
    $options.collector_fqdn -notmatch '^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$' -or
    [string]::IsNullOrWhiteSpace($options.approval_reference) -or $options.channels -isnot [array] -or
    'Security' -notin $options.channels -or
    @($options.channels |
            Where-Object {
                $_ -notin @('Security',
                    'System',
                    'Application') }).Count) {
    throw 'Approve an existing HTTPS WEC collector and an explicit channel scope including Security'
}
$manager = 'Server=https://' + $options.collector_fqdn + ':5986/wsman/SubscriptionManager/WEC,Refresh=60'
$receiptPath = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2022\AuditForwarding\probe.json'
if ($Mode -in @('ReadSource', 'ApplySource', 'ProbeSource')) {
    $computer = Get-CimInstance Win32_ComputerSystem
    if (-not $computer.PartOfDomain) { throw 'This native HTTPS/Kerberos WEF adapter requires a domain member or DC' }
    $fqdn = [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    if ($fqdn -ieq $options.collector_fqdn) { throw 'The event collector must be off-host' }
    $searcher = New-Object DirectoryServices.DirectorySearcher
    try {
        $searcher.Filter = '(&(objectCategory=computer)(sAMAccountName=' + $env:COMPUTERNAME + '$))'
        $null = $searcher.PropertiesToLoad.Add('objectSid')
        $match = $searcher.FindAll()
        try {
            if ($match.Count -ne 1) { throw 'Source computer account is not uniquely resolved in AD' }
            $sid = (New-Object Security.Principal.SecurityIdentifier($match[0].Properties['objectsid'][0], 0)).Value
        }
        finally { $match.Dispose() }
    }
    finally { $searcher.Dispose() }
    $channel = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration('Security')
    try {
        $security = New-Object Security.AccessControl.RawSecurityDescriptor($channel.SecurityDescriptor)
        $readAllowed = @($security.DiscretionaryAcl |
                Where-Object {
                    $_.AceQualifier -eq 'AccessAllowed' -and
                    $_.SecurityIdentifier.Value -eq 'S-1-5-20' -and
                    ($_.AccessMask -band 1) -eq 1 }).Count -gt 0
        $readDenied = @($security.DiscretionaryAcl |
                Where-Object {
                    $_.AceQualifier -eq 'AccessDenied' -and
                    $_.SecurityIdentifier.Value -in @('S-1-5-20',
                        'S-1-1-0',
                        'S-1-5-11') -and
                    ($_.AccessMask -band 1) -eq 1 }).Count -gt 0
        if ($Mode -eq 'ApplySource' -and -not $readAllowed -and -not $readDenied) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess('Security channel',
                    'Grant the native event-forwarding service read-only channel access without changing other ACEs')) {
                $ace = New-Object Security.AccessControl.CommonAce([Security.AccessControl.AceFlags]::None,
                    [Security.AccessControl.AceQualifier]::AccessAllowed,
                    1,
                    [Security.Principal.SecurityIdentifier]'S-1-5-20',
                    $false,
                    $null)
                $security.DiscretionaryAcl.InsertAce($security.DiscretionaryAcl.Count, $ace)
                $channel.SecurityDescriptor = $security.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
                $channel.SaveChanges()
            }
        }
    }
    finally { $channel.Dispose() }
    $probe = $null
    if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
        foreach ($path in @((Split-Path -Parent (Split-Path -Parent $receiptPath)), (Split-Path -Parent $receiptPath), $receiptPath)) {
            $item = Get-Item -LiteralPath $path -Force
            $acl = Get-Acl -LiteralPath $path
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18',
                    'S-1-5-32-544')) {
                throw 'Untrusted forwarding receipt identity'
            }
            if (@($acl.GetAccessRules($true,
                        $true,
                        [Security.Principal.SecurityIdentifier]) |
                        Where-Object {
                            $_.AccessControlType -eq 'Allow' -and
                            $_.IdentityReference.Value -notin @('S-1-5-18',
                                'S-1-5-32-544') -and
                            ([int]$_.FileSystemRights -band 0x500D0156) }).Count) {
                throw 'Untrusted forwarding receipt permissions'
            }
        }
        $probe = ConvertFrom-Json -InputObject (Get-Content -LiteralPath $receiptPath -Raw)
    }
    if ($Mode -eq 'ProbeSource') {
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($fqdn, 'Write one owned Application event to prove actual off-host forwarding')) {
            $provider = 'InfraWindowsOpsSTIG2022'
            if (-not [Diagnostics.EventLog]::SourceExists($provider)) { New-EventLog -LogName Application -Source $provider }
            if ([Diagnostics.EventLog]::LogNameFromSourceName($provider,
                    '.') -ne 'Application') {
                throw 'The owned event provider is bound to another log'
            }
            $probe = @{ token = [guid]::NewGuid().ToString('N'); created_utc = [DateTime]::UtcNow.ToString('o') }
            $forwardedProbeEntry = @{
                LogName = 'Application'
                Source = $provider
                EventId = 2022
                EntryType = 'Information'
                Message = 'STIG2022 forwarding verification ' + $probe.token
            }
            Write-EventLog @forwardedProbeEntry
            [IO.File]::WriteAllText($receiptPath, ($probe | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
            $Ansible.Changed = $true
        }
    }
    $subscriptionPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
    $policy = Get-ItemProperty -LiteralPath $subscriptionPolicy -ErrorAction SilentlyContinue
    $managerState = Get-ForwardingManagerState -Policy $policy -Manager $manager
    $Ansible.Result = @{
        fqdn = $fqdn
        computer_sid = $sid
        manager = $manager
        policy_valid = $managerState.policy_valid
        manager_value_name = $managerState.manager_value_name
        probe = $probe
        security_channel_readable = $readAllowed -and -not $readDenied; service_running = (Get-Service WinRM).Status -eq 'Running'
    }
    return
}
if ($source.computer_sid -notmatch '^S-1-5-21-(\d+-){3}\d+$' -or
    $source.fqdn -notmatch '^[A-Za-z0-9.-]+$') {
    throw 'Collector requires native source computer SID and FQDN'
}
$collectorFqdn = [Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
if ($collectorFqdn -ine $options.collector_fqdn -or
    $collectorFqdn -ieq $source.fqdn) {
    throw 'The approved collector inventory target does not match its actual native FQDN or is the source itself'
}
$listeners = @(Get-WSManInstance -ResourceURI winrm/config/Listener -Enumerate |
        Where-Object {
            $_.Transport -eq 'HTTPS' -and
            [int]$_.Port -eq 5986 -and
            [string]$_.Enabled -eq 'true' })
if ($Mode -eq 'ApplyCollector' -and $listeners.Count -eq 0 -and $options.collector_certificate_thumbprint) {
    if ($options.collector_certificate_thumbprint -notmatch '^[A-Fa-f0-9]{40}$') { throw 'Pin the actual issued HTTPS collector certificate' }
    $certificate = Get-Item -LiteralPath ('Cert:\LocalMachine\My\' + $options.collector_certificate_thumbprint)
    if (-not $certificate.HasPrivateKey -or
        $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow -or
        $certificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName,
            $false) -ine $collectorFqdn) {
        throw 'Collector certificate is missing, expired or has the wrong server identity'
    }
    $Ansible.Changed = $true
    if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($collectorFqdn, 'Create only the absent approved HTTPS event-collector listener')) {
        $null = New-WSManInstance -ResourceURI winrm/config/Listener -SelectorSet @{
            Address = '*'
            Transport = 'HTTPS'
        } -ValueSet @{
            Hostname = $collectorFqdn
            CertificateThumbprint = $options.collector_certificate_thumbprint
        }
    }
}
if ($Mode -eq 'ApplyCollector' -and -not $Ansible.CheckMode) {
    $log = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration('ForwardedEvents')
    try {
        if (-not $log.IsEnabled -and
            $PSCmdlet.ShouldProcess('ForwardedEvents',
                'Enable the approved collector destination channel')) {
            $log.IsEnabled = $true
            $log.SaveChanges()
            $Ansible.Changed = $true
        }
    }
    finally { $log.Dispose() }
}
$subscription = 'infra_stig_2022_' + $source.computer_sid
$xml = New-Object Xml.XmlDocument
$xml.LoadXml(('<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription"><Subscription' +
        'Id/><SubscriptionType>SourceInitiated</SubscriptionType><Description>infra.windows_ops STIG 2022 ' +
        'real-time audit offload</Description><Enabled>true</Enabled><Uri>http://schemas.microsoft.com/wbem/w' +
        'sman/1/windows/EventLog</Uri><ConfigurationMode>Custom</ConfigurationMode><Delivery ' +
        'Mode="Push"><Batching><MaxItems>1</MaxItems><MaxLatencyTime>1000</MaxLatencyTime></Batching><PushSet' +
        'tings><Heartbeat Interval="60000"/></PushSettings></Delivery><Query/><ReadExistingEvents>false</Read' +
        'ExistingEvents><TransportName>HTTPS</TransportName><ContentFormat>RenderedText</ContentFormat><Local' +
        'e Language="en-US"/><LogFile>ForwardedEvents</LogFile><AllowedSourceDomainComputers/></Subscription>'))
$xml.DocumentElement.SubscriptionId = $subscription
$xml.DocumentElement.AllowedSourceDomainComputers = 'O:NSG:NSD:(A;;GA;;;' + $source.computer_sid + ')'
$query = New-ForwardingQuery -Channels $options.channels
$xml.DocumentElement.Query = $query.OuterXml
$currentText = @(& "$env:SystemRoot\System32\wecutil.exe" gs $subscription /f:xml 2>$null)
$exists = $LASTEXITCODE -eq 0
$valid = $false
if ($exists) {
    [xml]$current = $currentText -join "`n"
    if ([string]$current.Subscription.Description -cne 'infra.windows_ops STIG 2022 real-time audit offload') {
        throw 'A foreign collector subscription occupies the owned identifier'
    }
    $valid = [string]$current.Subscription.Enabled -eq 'true' -and [string]$current.Subscription.TransportName -eq 'HTTPS' -and
    [string]$current.Subscription.Query -ceq $query.OuterXml -and
    [string]$current.Subscription.AllowedSourceDomainComputers -ceq [string]$xml.Subscription.AllowedSourceDomainComputers -and
    [string]$current.Subscription.Delivery.Batching.MaxItems -eq '1' -and [string]$current.Subscription.Delivery.Batching.MaxLatencyTime -eq '1000'
}
if ($Mode -eq 'ApplyCollector' -and -not $valid) {
    if (-not $Ansible.CheckMode -and
        $PSCmdlet.ShouldProcess($subscription,
            'Create or update the exact source-authorized HTTPS real-time event subscription')) {
        $temporary = [IO.Path]::GetTempFileName()
        try {
            [IO.File]::WriteAllText($temporary, $xml.OuterXml, (New-Object Text.UTF8Encoding($false)))
            if ($exists) { & "$env:SystemRoot\System32\wecutil.exe" ss $subscription ('/c:' + $temporary) | Out-Null }
            else { & "$env:SystemRoot\System32\wecutil.exe" cs $temporary | Out-Null }
            if ($LASTEXITCODE -ne 0) { throw 'Native collector subscription reconciliation failed' }
            $Ansible.Changed = $true
        }
        finally { Remove-Item -LiteralPath $temporary -Force }
    }
}
if (-not ('InfraStig2022.EventCollector' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace InfraStig2022 {
    public static class EventCollector {
        [DllImport("wecapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EcGetSubscriptionRunTimeStatus(string subscription,
            int property, string source, int flags, int length, IntPtr buffer, out int used);
        public static long Read(string subscription, string source, int property) {
            IntPtr buffer = Marshal.AllocHGlobal(16);
            try {
                int used;
                if (!EcGetSubscriptionRunTimeStatus(subscription, property, source, 0, 16, buffer, out used))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                return property == 6 ? Marshal.ReadInt64(buffer) : (long)(uint)Marshal.ReadInt32(buffer);
            } finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
'@
}
# Bounded read-only observation allows the newly emitted probe to arrive.
$deadline = [DateTime]::UtcNow.AddSeconds($WaitSeconds)
do {
    $runtimeHealthy = $false
    $heartbeat = ''
    if ($exists) {
        try {
            $active = [InfraStig2022.EventCollector]::Read($subscription, $source.fqdn, 0)
            $lastError = [InfraStig2022.EventCollector]::Read($subscription, $source.fqdn, 1)
            $lastHeartbeat = [DateTime]::FromFileTimeUtc([InfraStig2022.EventCollector]::Read($subscription, $source.fqdn, 6))
            $heartbeat = $lastHeartbeat.ToString('o')
            $age = ([DateTime]::UtcNow - $lastHeartbeat).TotalSeconds
            $runtimeHealthy = $active -eq 2 -and $lastError -eq 0 -and $age -ge 0 -and $age -le 180
        }
        catch { $runtimeHealthy = $false }
    }
    $delivered = $false; $deliveryTime = ''
    if ($null -ne $source.probe) {
        $probeResult = Get-ForwardedProbeResult -Source $source
        $delivered = $probeResult.delivered
        $deliveryTime = $probeResult.event_created_utc
    }
    $waiting = $Mode -eq 'ReadCollector' -and $null -ne $source.probe -and
    -not ($delivered -and $runtimeHealthy) -and [DateTime]::UtcNow -lt $deadline
    if ($waiting) { Start-Sleep -Milliseconds 500 }
} while ($waiting)
$Ansible.Result = @{
    subscription_valid = $valid; runtime_healthy = $runtimeHealthy; heartbeat_utc = $heartbeat
    delivered = $delivered
    source = $source.fqdn
    event_created_utc = $deliveryTime
    subscription = $subscription
}
