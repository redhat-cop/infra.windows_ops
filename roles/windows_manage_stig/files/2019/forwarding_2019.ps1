[CmdletBinding(SupportsShouldProcess)]
param([ValidateSet('ReadSource',
        'ApplySource',
        'ProbeSource',
        'ReadCollector',
        'ApplyCollector')][string]$Mode = 'ReadSource',
    [string]$OptionsJson = '{}',
    [string]$SourceJson = '{}',
    [ValidateRange(0, 180)][int]$WaitSeconds = 0, [switch]$RuntimeOnly)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
function ConvertFrom-StigForwardingJson([string]$Json) {
    $parameters = @{ InputObject = $Json }
    if ((Get-Command -Name ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $parameters.DateKind = 'String' }
    return ConvertFrom-Json @parameters
}
$options = ConvertFrom-StigForwardingJson -Json $OptionsJson
$source = ConvertFrom-StigForwardingJson -Json $SourceJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object Name -NotIn @('collector',
                'collector_fqdn',
                'collector_certificate_thumbprint',
                'approval_reference',
                'channels',
                'refresh_source_policy')).Count -or
    ($null -ne $options.refresh_source_policy -and $options.refresh_source_policy -isnot [bool]) -or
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
function Test-StigForwardingQuery([object]$Value, [string[]]$Channels) {
    try {
        $text = if ($Value -is [Xml.XmlElement]) {
            if ($Value.LocalName -eq 'Query') {
                if (@($Value.ChildNodes | Where-Object NodeType -EQ Element).Count) { $Value.InnerXml }
                else { $Value.InnerText }
            }
            else { $Value.OuterXml }
        }
        else { [string]$Value }
        $settings = New-Object Xml.XmlReaderSettings
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $settings.IgnoreWhitespace = $true
        $settings.MaxCharactersInDocument = 65536
        $reader = [Xml.XmlReader]::Create((New-Object IO.StringReader($text)), $settings)
        $document = New-Object Xml.XmlDocument
        try { $document.Load($reader) } finally { $reader.Dispose() }
        $root = $document.DocumentElement
        if ($root.LocalName -ne 'QueryList' -or
            @($root.Attributes | Where-Object Name -NotMatch '^xmlns(?:$|:)').Count -ne 0 -or
            $root.ChildNodes.Count -ne 1) { return $false }
        $queryNode = $root.FirstChild
        if ($queryNode.LocalName -ne 'Query' -or $queryNode.GetAttribute('Id') -cne '0' -or
            @($queryNode.Attributes | Where-Object Name -NotMatch '^xmlns(?:$|:)').Count -ne 1) { return $false }
        $paths = @()
        foreach ($select in $queryNode.ChildNodes) {
            if ($select.LocalName -ne 'Select' -or $select.InnerText -cne '*' -or
                $select.ChildNodes.Count -ne 1 -or $select.FirstChild.NodeType -ne 'Text' -or
                @($select.Attributes | Where-Object Name -NotMatch '^xmlns(?:$|:)').Count -ne 1 -or
                -not $select.HasAttribute('Path')) { return $false }
            $paths += $select.GetAttribute('Path')
        }
        foreach ($node in @($root, $queryNode) + @($queryNode.ChildNodes)) {
            if ($node.NamespaceURI -notin @('', 'http://schemas.microsoft.com/2006/03/windows/events/subscription')) { return $false }
        }
        $expected = @(@($Channels) + @('Application') | Sort-Object -Unique)
        return $paths.Count -eq $expected.Count -and
        @($paths | Sort-Object -Unique).Count -eq $paths.Count -and
        @(Compare-Object -ReferenceObject $expected -DifferenceObject $paths).Count -eq 0
    }
    catch { return $false }
}
function Get-StigForwardingPayloadHash([xml]$Document) {
    $payload = [string]$Document.Event.EventData.OuterXml + [string]$Document.Event.UserData.OuterXml
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))).Replace('-', '') }
    finally { $algorithm.Dispose() }
}
$manager = 'Server=https://' + $options.collector_fqdn + ':5986/wsman/SubscriptionManager/WEC,Refresh=60'
$receiptPath = Join-Path -Path $env:ProgramData -ChildPath 'InfraWindowsOpsSTIG2019\AuditForwarding\probe.json'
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
        $probe = ConvertFrom-StigForwardingJson -Json (Get-Content -LiteralPath $receiptPath -Raw)
    }
    if ($Mode -eq 'ProbeSource') {
        if (-not $Ansible.CheckMode -and $PSCmdlet.ShouldProcess($fqdn, 'Write one owned Application event to prove actual off-host forwarding')) {
            $provider = 'InfraWindowsOpsSTIG2019'
            if (-not [Diagnostics.EventLog]::SourceExists($provider)) { New-EventLog -LogName Application -Source $provider }
            if ([Diagnostics.EventLog]::LogNameFromSourceName($provider,
                    '.') -ne 'Application') {
                throw 'The owned event provider is bound to another log'
            }
            $probe = @{ token = [guid]::NewGuid().ToString('N'); created_utc = [DateTime]::UtcNow.ToString('o') }
            $forwardedProbeEntry = @{
                LogName = 'Application'
                Source = $provider
                EventId = 2019
                EntryType = 'Information'
                Message = 'STIG2019 forwarding verification ' + $probe.token
            }
            Write-EventLog @forwardedProbeEntry
            [IO.File]::WriteAllText($receiptPath, ($probe | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
            $Ansible.Changed = $true
        }
    }
    $subscriptionPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
    $policy = Get-ItemProperty -LiteralPath $subscriptionPolicy -ErrorAction SilentlyContinue
    $securityProbe = $null
    try {
        $securityEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security' } -MaxEvents 1 -ErrorAction Stop)
        if ($securityEvents.Count) {
            [xml]$securityXml = $securityEvents[0].ToXml()
            $securityProbe = @{
                provider = $securityEvents[0].ProviderName; id = $securityEvents[0].Id
                computer = [string]$securityXml.Event.System.Computer
                created_utc = [string]$securityXml.Event.System.TimeCreated.SystemTime
                payload_sha256 = Get-StigForwardingPayloadHash -Document $securityXml
            }
        }
    }
    catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
    $Ansible.Result = @{
        execution_check_mode = [bool]$Ansible.CheckMode
        security_probe = $securityProbe
        fqdn = $fqdn
        computer_sid = $sid
        manager = $manager
        policy_valid = $null -ne $policy -and
        $policy.'1' -ceq $manager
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
if ($Mode -eq 'ReadCollector' -and (Get-Service -Name Wecsvc).Status -ne 'Running') {
    $Ansible.Result = @{
        subscription_valid = $false; runtime_healthy = $false; heartbeat_utc = ''
        delivered = $false; security_event_delivered = $false; source = $source.fqdn
        event_created_utc = ''; subscription = 'infra_stig_2019_' + $source.computer_sid
    }
    return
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
$subscription = 'infra_stig_2019_' + $source.computer_sid
$xml = New-Object Xml.XmlDocument
$xml.LoadXml(('<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription"><Subscription' +
        'Id/><SubscriptionType>SourceInitiated</SubscriptionType><Description>infra.windows_ops STIG 2019 ' +
        'real-time audit offload</Description><Enabled>true</Enabled><Uri>http://schemas.microsoft.com/wbem/w' +
        'sman/1/windows/EventLog</Uri><ConfigurationMode>Custom</ConfigurationMode><Delivery ' +
        'Mode="Push"><Batching><MaxItems>1</MaxItems><MaxLatencyTime>1000</MaxLatencyTime></Batching><PushSet' +
        'tings><Heartbeat Interval="60000"/></PushSettings></Delivery><Query/><ReadExistingEvents>false</Read' +
        'ExistingEvents><TransportName>HTTPS</TransportName><ContentFormat>RenderedText</ContentFormat><Local' +
        'e Language="en-US"/><LogFile>ForwardedEvents</LogFile><AllowedSourceDomainComputers/></Subscription>'))
$xml.DocumentElement.SubscriptionId = $subscription
$xml.DocumentElement.AllowedSourceDomainComputers = 'O:NSG:NSD:(A;;GA;;;' + $source.computer_sid + ')'
$query = New-Object Xml.XmlDocument
$query.LoadXml('<QueryList><Query Id="0"/></QueryList>')
foreach ($channel in @($options.channels) + @('Application') | Sort-Object -Unique) {
    $element = $query.CreateElement('Select')
    $element.SetAttribute('Path', $channel)
    $element.InnerText = '*'
    $null = $query.QueryList.Query.AppendChild($element)
}
$xml.DocumentElement.Query = $query.OuterXml
$previousPreference = $ErrorActionPreference
try {
    # An absent subscription is an expected assessment state. PowerShell 5.1
    # otherwise promotes the redirected native stderr into a terminating error.
    $ErrorActionPreference = 'Continue'
    $currentText = @(& "$env:SystemRoot\System32\wecutil.exe" gs $subscription /f:xml 2>$null)
    $subscriptionReadCode = $LASTEXITCODE
}
finally { $ErrorActionPreference = $previousPreference }
if ($subscriptionReadCode -notin @(0, 2)) { throw ('Native collector subscription read failed: ' + $subscriptionReadCode) }
$exists = $subscriptionReadCode -eq 0
$valid = $false
if ($exists) {
    [xml]$current = $currentText -join "`n"
    if ([string]$current.Subscription.Description -cne 'infra.windows_ops STIG 2019 real-time audit offload') {
        throw 'A foreign collector subscription occupies the owned identifier'
    }
    $valid = [string]$current.Subscription.Enabled -eq 'true' -and [string]$current.Subscription.TransportName -eq 'HTTPS' -and
    (Test-StigForwardingQuery -Value $current.Subscription.Query -Channels $options.channels) -and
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
if (-not ('InfraStig2019.EventCollector' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace InfraStig2019 {
    public static class EventCollector {
        [DllImport("wecapi.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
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
$destination = New-Object Diagnostics.Eventing.Reader.EventLogConfiguration('ForwardedEvents')
try { $destinationEnabled = $destination.IsEnabled }
finally { $destination.Dispose() }
$listenerValid = @($listeners | Where-Object {
        -not $options.collector_certificate_thumbprint -or $_.CertificateThumbprint -ieq $options.collector_certificate_thumbprint
    }).Count -gt 0
if ($null -ne $source.security_probe) {
    $securityProof = $source.security_probe
    if ($securityProof.provider -notmatch '^[A-Za-z0-9_. -]+$' -or $securityProof.id -lt 0 -or $securityProof.id -gt 65535 -or
        $securityProof.computer -notmatch '^[A-Za-z0-9.-]+$' -or $securityProof.computer -ine $source.fqdn -or
        $securityProof.created_utc -notmatch '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$' -or
        $securityProof.payload_sha256 -notmatch '^[A-Fa-f0-9]{64}$') {
        throw 'Invalid native Security-event delivery proof'
    }
    $securityQuery = "*[System[Provider[@Name='" + $securityProof.provider + "'] and EventID=" + $securityProof.id +
    " and Computer='" + $securityProof.computer + "' and TimeCreated[@SystemTime='" + $securityProof.created_utc + "']]]"
}
# Bounded read-only observation allows the newly emitted probe to arrive.
$deadline = [DateTime]::UtcNow.AddSeconds($WaitSeconds)
do {
    $runtimeHealthy = $false
    $runtimeError = ''
    $heartbeat = ''
    if ($exists) {
        try {
            $active = [InfraStig2019.EventCollector]::Read($subscription, $source.fqdn, 0)
            $lastError = [InfraStig2019.EventCollector]::Read($subscription, $source.fqdn, 1)
            $lastHeartbeat = [DateTime]::FromFileTimeUtc([InfraStig2019.EventCollector]::Read($subscription, $source.fqdn, 6))
            $heartbeat = $lastHeartbeat.ToString('o')
            $age = ([DateTime]::UtcNow - $lastHeartbeat).TotalSeconds
            $runtimeHealthy = $active -eq 2 -and $lastError -eq 0 -and $age -ge 0 -and $age -le 180
        }
        catch { $runtimeHealthy = $false; $runtimeError = $_.Exception.GetBaseException().Message }
    }
    $delivered = $false; $deliveryTime = ''
    if ($exists -and $destinationEnabled -and $null -ne $source.probe) {
        if ($source.probe.token -notmatch '^[A-Fa-f0-9]{32}$') { throw 'Invalid native probe token' }
        $events = @()
        try {
            # ProviderName in FilterHashtable requires a local provider manifest;
            # forwarded classic events do not install their source on collectors.
            $eventFilter = @{
                LogName = 'ForwardedEvents'
                FilterXPath = "*[System[Provider[@Name='InfraWindowsOpsSTIG2019'] and EventID=2019]]"
                MaxEvents = 256
                ErrorAction = 'Stop'
            }
            $events = @(Get-WinEvent @eventFilter)
        }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
        $match = @()
        $probeStart = [DateTime]::Parse($source.probe.created_utc).ToUniversalTime().AddSeconds(-5)
        foreach ($event in $events) {
            if ($event.MachineName -ine $source.fqdn -or $event.TimeCreated.ToUniversalTime() -lt $probeStart) { continue }
            [xml]$eventXml = $event.ToXml()
            $data = @($eventXml.SelectNodes("/*[local-name()='Event']/*[local-name()='EventData']/*[local-name()='Data']"))
            if (@($data | Where-Object { $_.InnerText -ceq ('STIG2019 forwarding verification ' + $source.probe.token) }).Count) {
                $match = @($event)
                break
            }
        }
        $delivered = $match.Count -eq 1
        if ($delivered) { $deliveryTime = $match[0].TimeCreated.ToUniversalTime().ToString('o') }
    }
    $securityDelivered = $false
    if ($exists -and $destinationEnabled -and $null -ne $source.security_probe) {
        $securityMatches = @()
        try {
            $securityMatches = @(Get-WinEvent -LogName ForwardedEvents -FilterXPath $securityQuery -MaxEvents 16 -ErrorAction Stop)
        }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw } }
        foreach ($candidate in $securityMatches) {
            [xml]$candidateXml = $candidate.ToXml()
            if ((Get-StigForwardingPayloadHash -Document $candidateXml) -ceq $securityProof.payload_sha256) { $securityDelivered = $true; break }
        }
    }
    $waiting = $Mode -eq 'ReadCollector' -and [DateTime]::UtcNow -lt $deadline -and
    (-not $runtimeHealthy -or (-not $RuntimeOnly -and $null -ne $source.probe -and
        -not ($delivered -and $securityDelivered)))
    if ($waiting) { Start-Sleep -Milliseconds 500 }
} while ($waiting)
$Ansible.Result = @{
    subscription_valid = $valid -and $listenerValid -and $destinationEnabled
    runtime_healthy = $runtimeHealthy
    runtime_error = $runtimeError
    heartbeat_utc = $heartbeat
    delivered = $delivered
    security_event_delivered = $securityDelivered
    source = $source.fqdn
    event_created_utc = $deliveryTime
    subscription = $subscription
}
