[CmdletBinding(SupportsShouldProcess)]
param([string]$OptionsJson = '{}', [switch]$Apply)
$ErrorActionPreference = 'Stop'
$Ansible.Changed = $false
$options = ConvertFrom-Json -InputObject $OptionsJson
if ($options -isnot [PSCustomObject] -or
    @($options.PSObject.Properties |
            Where-Object {
                $_.Name -notin @('required',
                    'shares',
                    'data_owner_reference',
                    'complete_flow_inventory_reference', 'ipsec_flows') }).Count) {
    throw 'Transport protection requires explicit data-owner applicability and a complete flow inventory'
}
$configured = $null -ne $options.required
if ($configured -and
     ($options.required -isnot [bool] -or
    $options.data_owner_reference -isnot [string] -or
    [string]::IsNullOrWhiteSpace($options.data_owner_reference))) {
    throw 'The data owner must explicitly decide whether strict protection is required'
}
$observed = @()
if ($configured -and $options.required) {
    if (($null -ne $options.shares -and
            $options.shares -isnot [array]) -or
 (@($options.shares).Count -eq 0 -and
        @($options.ipsec_flows).Count -eq 0) -or
        @($options.shares | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0 -or
        @($options.shares | Sort-Object -Unique).Count -ne $options.shares.Count -or
        $options.complete_flow_inventory_reference -isnot [string] -or
        [string]::IsNullOrWhiteSpace($options.complete_flow_inventory_reference)) {
        throw 'The SMB backend requires exact share names and owner confirmation that these cover every required flow'
    }
    foreach ($name in @($options.shares | Where-Object { $null -ne $_ })) {
        $shares = @(Get-SmbShare -Name $name)
        if ($shares.Count -ne 1 -or $shares[0].Special) { throw 'Select an existing non-system data share only' }
        $share = $shares[0]
        if ($Apply -and -not $share.EncryptData) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($name,
                    'Require SMB encryption for the approved data flow')) {
                Set-SmbShare -Name $name -EncryptData $true -Force |
                    Out-Null
            }
        }
        $sessions = @(Get-SmbSession | Where-Object { $_.NumOpens -gt 0 })
        # The share policy rejects unencrypted opens; current server sessions
        # are supplementary evidence, never a substitute for that policy.
        $observed += @{
            share = $name
            encryption_required = [bool]$share.EncryptData
            smb_sessions = $sessions.Count
            compliant = [bool]$share.EncryptData
        }
    }
}
# Windows IPsec protects approved non-SMB IP flows without relying on application-specific TLS interfaces.
if ($configured -and $options.required -and $null -ne $options.ipsec_flows) {
    if ($options.ipsec_flows -isnot [array]) { throw 'ipsec_flows must be a list of exact approved endpoints' }
    $names = @{}
    foreach ($flow in $options.ipsec_flows) {
        if ($flow -isnot [PSCustomObject] -or
            @($flow.PSObject.Properties |
                    Where-Object Name -NotIn @('name',
                        'local_address',
                        'remote_address',
                        'protocol',
                        'local_port',
                        'remote_port',
                        'authentication',
                        'ca_subject',
                        'ca_thumbprint')).Count -or
            $flow.name -notmatch '^[A-Za-z0-9_-]{1,40}$' -or $names.ContainsKey($flow.name) -or $flow.protocol -notin @('TCP', 'UDP') -or
            $flow.authentication -notin @('Kerberos',
                'Certificate')) {
            throw 'IPsec flow needs a unique identifier, exact endpoint pair, TCP/UDP and machine authentication'
        }
        $names[$flow.name] = $true
        foreach ($key in @('local_address', 'remote_address')) {
            $parsed = $null
            if ($flow.$key -isnot [string] -or
                -not [Net.IPAddress]::TryParse($flow.$key,
                    [ref]$parsed) -or
                [Net.IPAddress]::IsLoopback($parsed) -or
                $flow.$key -in @('0.0.0.0',
                    '::')) {
                throw 'Use literal non-wildcard non-loopback IP endpoints'
            }
        }
        if ($flow.local_address -eq $flow.remote_address -or
            $flow.local_address -notin @(Get-NetIPAddress |
                    ForEach-Object IPAddress)) {
            throw 'Flow local identity must be an actual local address and remote must be off-host'
        }
        foreach ($key in @('local_port', 'remote_port')) {
            if ($flow.$key -isnot [int] -or
                $flow.$key -lt 1 -or
                $flow.$key -gt 65535 -or
                $flow.$key -in @(22,
                    3389,
                    5985,
                    5986)) {
                throw 'Approve exact data ports; remote management ports are outside this reconciler'
            }
        }
        if ($flow.authentication -eq 'Kerberos' -and
            -not (Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
            throw 'Machine Kerberos IPsec requires domain membership'
        }
        if ($flow.authentication -eq 'Certificate') {
            if ($flow.ca_thumbprint -notmatch '^[A-Fa-f0-9]{40}$' -or
                [string]::IsNullOrWhiteSpace($flow.ca_subject)) {
                throw 'Certificate IPsec requires the exact approved CA subject and root thumbprint'
            }
            $root = Get-Item -LiteralPath ('Cert:\LocalMachine\Root\' + $flow.ca_thumbprint)
            if ($root.Subject -cne $flow.ca_subject -or
                $root.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow) {
                throw 'The approved IPsec trust anchor is missing, expired or differs from its pinned identity'
            }
        }
        $name = 'infra_stig_2022_transport_' + $flow.name
        $marker = 'infra.windows_ops Windows Server 2022 V-254263 approved transport flow'
        $existing = @(Get-NetIPsecRule -PolicyStore PersistentStore | Where-Object Name -EQ $name)
        if ($existing.Count -gt 1 -or
 ($existing.Count -eq 1 -and
            $existing[0].Description -cne $marker)) {
            throw 'A foreign IPsec rule occupies the owned flow identity'
        }
        $auth = @(Get-NetIPsecPhase1AuthSet -PolicyStore PersistentStore | Where-Object Name -EQ $name)
        $crypto = @(Get-NetIPsecQuickModeCryptoSet -PolicyStore PersistentStore | Where-Object Name -EQ $name)
        foreach ($item in @($auth) + @($crypto)) {
            if ($item.Description -cne $marker) {
                throw 'Foreign IPsec authentication/crypto configuration occupies an owned name'
            }
        }
        $protocolNumber = if ($flow.protocol -eq 'TCP') { 6 } else { 17 }
        $ruleOk = $false
        $effective = @(Get-NetIPsecRule -PolicyStore ActiveStore | Where-Object Name -EQ $name)
        if ($effective.Count -eq 1 -and
            $effective[0].Enabled -eq 'True' -and
            $effective[0].InboundSecurity -eq 'Require' -and
            $effective[0].OutboundSecurity -eq 'Require' -and
            $effective[0].QuickModeCryptoSet -eq $name -and
            $effective[0].Phase1AuthSet -eq $name -and
            $effective[0].Mode -eq 'Transport') {
            $address = $effective[0] | Get-NetFirewallAddressFilter
            $port = $effective[0] | Get-NetFirewallPortFilter
            $proposal = @(Get-NetIPsecQuickModeCryptoSet -Name $name -PolicyStore ActiveStore | Select-Object -ExpandProperty Proposal)
            $authProposal = @(Get-NetIPsecPhase1AuthSet -Name $name -PolicyStore ActiveStore | Select-Object -ExpandProperty Proposal)
            $protocolNumber = if ($flow.protocol -eq 'TCP') { 6 } else { 17 }
            $desiredAuth = if ($flow.authentication -eq 'Kerberos') {
                New-NetIPsecAuthProposal -Machine -Kerberos
            }
            else {
                New-NetIPsecAuthProposal -Machine -Cert -Authority $flow.ca_subject -AuthorityType Root
            }
            $authenticationOk = $authProposal.Count -eq 1
            if ($authenticationOk) {
                foreach ($property in $desiredAuth.CimInstanceProperties) {
                    if ($property.Name -eq 'ElementName') { continue }
                    $actualProperty = $authProposal[0].CimInstanceProperties[$property.Name]
                    if ($null -eq $actualProperty -or
 (ConvertTo-Json -InputObject $actualProperty.Value -Compress) -cne (ConvertTo-Json -InputObject $property.Value -Compress)) {
                        $authenticationOk = $false
                    }
                }
            }
            $ruleOk = @($address.LocalAddress).Count -eq 1 -and
            $address.LocalAddress -eq $flow.local_address -and
            @($address.RemoteAddress).Count -eq 1 -and
            $address.RemoteAddress -eq $flow.remote_address -and
            [string]$port.Protocol -in @([string]$protocolNumber,
                $flow.protocol) -and
            [string]$port.LocalPort -eq [string]$flow.local_port -and
            [string]$port.RemotePort -eq [string]$flow.remote_port -and
            $proposal.Count -eq 1 -and
            $proposal[0].CipherAlgorithm -eq 65003 -and
            $proposal[0].HashAlgorithmESP -eq 65001 -and
            $proposal[0].Encapsulation -eq 2 -and
            $authenticationOk
        }
        if ($Apply -and -not $ruleOk) {
            $Ansible.Changed = $true
            if (-not $Ansible.CheckMode -and
                $PSCmdlet.ShouldProcess($name,
                    'Require authenticated AES-256 ESP encryption in both directions for the exact approved data flow')) {
                $proposal = New-NetIPsecQuickModeCryptoProposal -Encapsulation ESP -ESPHash SHA256 -Encryption AES256
                if ($crypto.Count) { $null = Set-NetIPsecQuickModeCryptoSet -Name $name -PolicyStore PersistentStore -Proposal $proposal }
                else {
                    $null = New-NetIPsecQuickModeCryptoSet -Name $name -DisplayName $name -Description $marker -PolicyStore PersistentStore -Proposal $proposal
                }
                $authProposal = if ($flow.authentication -eq 'Kerberos') {
                    New-NetIPsecAuthProposal -Machine -Kerberos
                }
                else {
                    New-NetIPsecAuthProposal -Machine -Cert -Authority $flow.ca_subject -AuthorityType Root
                }
                if ($auth.Count) { $null = Set-NetIPsecPhase1AuthSet -Name $name -PolicyStore PersistentStore -Proposal $authProposal }
                else {
                    $null = New-NetIPsecPhase1AuthSet -Name $name -DisplayName $name -Description $marker -PolicyStore PersistentStore -Proposal $authProposal
                }
                $parameters = @{
                    PolicyStore = 'PersistentStore'
                    Mode = 'Transport'
                    InboundSecurity = 'Require'
                    OutboundSecurity = 'Require'
                    Enabled = 'True'
                    Profile = 'Any'
                    LocalAddress = $flow.local_address
                    RemoteAddress = $flow.remote_address
                    Protocol = $flow.protocol
                    LocalPort = $flow.local_port
                    RemotePort = $flow.remote_port
                    Phase1AuthSet = $name
                    QuickModeCryptoSet = $name
                }
                if ($existing.Count) { $null = Set-NetIPsecRule -IPsecRuleName $name @parameters }
                else { $null = New-NetIPsecRule -IPsecRuleName $name -DisplayName $name -Description $marker @parameters }
            }
        }
        $sas = @(Get-NetIPsecQuickModeSA |
                Where-Object {
                    $_.LocalEndpoint -eq $flow.local_address -and
                    $_.RemoteEndpoint -eq $flow.remote_address -and
                    $_.LocalPort -in @(0,
                        $flow.local_port) -and
                    $_.RemotePort -in @(0,
                        $flow.remote_port) -and
                    $_.IpProtocol -in @(0,
                        $protocolNumber) })
        $encrypted = @($sas |
                Where-Object {
 ($_.FirstCipherAlgorithm -eq 65003 -and
                    $_.FirstIntegrityAlgorithm -eq 65001) -or
 ($_.SecondCipherAlgorithm -eq 65003 -and
                    $_.SecondIntegrityAlgorithm -eq 65001) }).Count -gt 0
        $observed += @{
            flow = $flow.name
            protection = 'IPsec ESP AES256 SHA256'
            enforced = $ruleOk
            active_encrypted_security_association = $encrypted
            compliant = $ruleOk -and
            $encrypted
        }
    }
}

$Ansible.Result = @{
    assessment_complete = $configured
    applicable = $configured -and
    $options.required
    observed = $observed
    pending = @($observed |
            Where-Object {
                -not $_.compliant } |
            ForEach-Object {
                'Reconcile the approved flow and exercise the real application to verify encryption: ' + $(if ($_.flow) {
                        $_.flow
                    }
                    else {
                        $_.share
                    }) })
    compliant = $configured -and
    @($observed |
            Where-Object {
                -not $_.compliant }).Count -eq 0
}
