# Windows Server 2022 CIS v5.1.0: administrative templates

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-18-1-1-1"></a>
## 18.1.1.1: Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **456**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization:NoLockScreenCamera
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Control
Panel\Personalization\Prevent enabling lock screen camera
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template ControlPanelDisplay.admx/adml that is included with the Microsoft
Windows 8.1 & Server 2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-1-1-2"></a>
## 18.1.1.2: Ensure 'Prevent enabling lock screen slide show' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **458**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization:NoLockScreenSlidesho
w
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Control
Panel\Personalization\Prevent enabling lock screen slide show
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template ControlPanelDisplay.admx/adml that is included with the Microsoft
Windows 8.1 & Server 2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-1-2-2"></a>
## 18.1.2.2: Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **462**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\InputPersonalization:AllowInputPersonalizati
on
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Control
Panel\Regional and Language Options\Allow users to enable online speech
recognition services
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Globalization.admx/adml that is included with the Microsoft Windows 10
RTM (version 1507) Administrative Templates (or newer).

Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Allow input personalization. It was renamed to Allow users to enable online
speech recognition services starting with the Windows 10 v1809 & Server 2019
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-1-3"></a>
## 18.1.3: Ensure 'Allow Online Tips' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **464**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:AllowOnlineT
ips
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Control Panel\Allow
Online Tips
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template ControlPanel.admx/adml that is included with the Microsoft Windows 10
version 1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-1"></a>
## 18.4.1: Ensure 'Apply UAC restrictions to local accounts on network logons' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **467**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:LocalAccountTo
kenFilterPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Apply UAC restrictions to local accounts on network logons
Note: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-2"></a>
## 18.4.2: Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **469**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 4.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\mrxsmb10:Start
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Disable driver (recommended):
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Configure SMB v1 client driver
Note: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-3"></a>
## 18.4.3: Ensure 'Configure SMB v1 server' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **472**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters:SMB1
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Configure SMB v1 server
Note: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-4"></a>
## 18.4.4: Ensure 'Enable Certificate Padding' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **475**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD or REG_SZ value of 1.
HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config:EnableCertPaddingCheck

32-bit subsystem on 64-bit OS
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD or REG_SZ value of 1.
HKLM\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config:EnableCertPa
ddingCheck
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Enable Certificate Padding
Note: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-5"></a>
## 18.4.5: Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **477**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Session
Manager\kernel:DisableExceptionChainValidation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Enable Structured Exception Handling Overwrite Protection (SEHOP)
Note: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
More information is available at MSKB 956607: How to enable Structured Exception
Handling Overwrite Protection (SEHOP) in Windows operating systems
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-4-6"></a>
## 18.4.6: Ensure 'NetBT NodeType configuration' is set to 'Enabled: P-node (recommended)'

Profiles: Level 1 - Member Server, Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **479**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters:NodeType
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: P-node (recommended):
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\NetBT NodeType configuration
Note: This change does not take effect until the computer has been restarted.
Note #2: This Group Policy path does not exist by default. An additional Group Policy
template (SecGuide.admx/adml) is required - it is available from Microsoft at this link.
Please note that this setting is only available in the Security baseline (FINAL) for
Windows 10 v1903 and Windows Server v1903 (or newer) release of
SecGuide.admx/adml, so if you previously downloaded this template, you may need to
update it from a newer Microsoft baseline to get this new NetBT NodeType
configuration setting.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-1"></a>
## 18.5.1: Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **483**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 0.
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon:AutoAdminLogon
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(AutoAdminLogon) Enable Automatic Logon
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-2"></a>
## 18.5.2: Ensure 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **485**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters:DisableIPSourceRouti
ng
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Highest protection, source routing is completely disabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(DisableIPSourceRouting IPv6) IP source routing protection level
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-3"></a>
## 18.5.3: Ensure 'MSS: (DisableIPSourceRouting) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **487**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters:DisableIPSourceRoutin
g
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Highest protection, source routing is completely disabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(DisableIPSourceRouting) IP source routing protection level
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-4"></a>
## 18.5.4: Ensure 'MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **489**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters:EnableICMPRedirect
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-5"></a>
## 18.5.5: Ensure 'MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds' is set to 'Enabled: 300,000 or 5 minutes'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **491**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 300000.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters:KeepAli
veTime
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 300,000 or 5 minutes:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(KeepAliveTime) How often keep-alive packets are sent in milliseconds
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-6"></a>
## 18.5.6: Ensure 'MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **493**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters:NoNameReleaseOnDemand
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release
requests except from WINS servers
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-7"></a>
## 18.5.7: Ensure 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **495**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters:PerformRouterDiscover
y
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway
addresses
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-8"></a>
## 18.5.8: Ensure 'MSS: (SafeDllSearchMode) Enable Safe DLL search mode' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **497**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager:SafeDllSearchMode
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(SafeDllSearchMode) Enable Safe DLL search mode
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-9"></a>
## 18.5.9: Ensure 'MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **499**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters:TcpMax
DataRetransmissions
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 3:
Computer Configuration\Policies\Administrative Templates\MSS
(Legacy)\MSS:(TcpMaxDataRetransmissions IPv6) How many times unacknowledged
data is retransmitted
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-10"></a>
## 18.5.10: Ensure 'MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **501**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters:TcpMaxD
ataRetransmissions
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 3:
Computer Configuration\Policies\Administrative Templates\MSS
(Legacy)\MSS:(TcpMaxDataRetransmissions) How many times unacknowledged data
is retransmitted
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-5-11"></a>
## 18.5.11: Ensure 'MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning' is set to 'Enabled: 90% or less'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **503**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 90.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Eventlog\Security:Warnin
gLevel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 90% or less:
Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:
(WarningLevel) Percentage threshold for the security event log at which the
system will generate a warning
Note: This Group Policy path does not exist by default. An additional Group Policy
template (MSS-legacy.admx/adml) is required - it is available from this TechNet blog
post: The MSS settings – Microsoft Security Guidance blog
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-4-1"></a>
## 18.6.4.1: Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **506**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient:EnableMDNS
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\DNS
Client\Configure multicast DNS (mDNS) protocol
Note: This Group Policy path is provided by the Group Policy template
DnsClient.admx/adml that is included with the Microsoft Windows 11 version 24H2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-4-2"></a>
## 18.6.4.2: Ensure 'Configure NetBIOS settings' is set to 'Enabled: Disable NetBIOS name resolution on public networks'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **508**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 or 2.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient:EnableNetbios
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Disable NetBIOS name resolution on public networks:
Computer Configuration\Policies\Administrative Templates\Network\DNS
Client\Configure NetBIOS settings
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DnsClient.admx/adml that is included with the Microsoft Windows 11 version
22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-4-3"></a>
## 18.6.4.3: Ensure 'Turn off default IPv6 DNS Servers' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **510**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows
NT\DNSClient:DisableIPv6DefaultDnsServers
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\DNS
Client\Turn off default IPv6 DNS Servers
Note: This Group Policy path is provided by the Group Policy template
DnsClient.admx/adml that is included with the Microsoft Windows 11 version 24H2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-4-4"></a>
## 18.6.4.4: Ensure 'Turn off multicast name resolution' is set to 'Enabled'

Profiles: Level 1 - Member Server, Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **512**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient:EnableMulticast
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\DNS
Client\Turn off multicast name resolution
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DnsClient.admx/adml that is included with the Microsoft Windows 8.0 &
Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-5-1"></a>
## 18.6.5.1: Ensure 'Enable Font Providers' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **515**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:EnableFontProviders
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\Fonts\Enable
Font Providers
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template GroupPolicy.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-7-1"></a>
## 18.6.7.1: Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **519**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 785.
HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanServer:MinSmb2Dialect
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 3.1.1:
Computer Configuration\Policies\Administrative Templates\Network\Lanman
Server\Mandate the minimum version of SMB
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LanmanServer.admx/adml that is included with the Microsoft Windows 11
version 24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-8-1"></a>
## 18.6.8.1: Ensure 'Enable insecure guest logons' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **522**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation:AllowInsecureGuest
Auth
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\Lanman
Workstation\Enable insecure guest logons
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LanmanWorkstation.admx/adml that is included with the Microsoft Windows
10 version 1511 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-8-2"></a>
## 18.6.8.2: Ensure 'Require Encryption' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **524**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation:RequireEncryption
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Lanman
Workstation\Require Encryption
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LanmanWorkstation.admx/adml that is included with the Microsoft Windows
11 version 24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-9-1"></a>
## 18.6.9.1: Ensure 'Turn on Mapper I/O (LLTDIO) driver' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **527**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry locations with a
REG_DWORD value of 0.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:AllowLLTDIOOnDoma
in
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:AllowLLTDIOOnPubl
icNet
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:EnableLLTDIO
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:ProhibitLLTDIOOnP
rivateNet
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\Link-Layer
Topology Discovery\Turn on Mapper I/O (LLTDIO) driver
Note: This Group Policy path is provided by the Group Policy template
LinkLayerTopologyDiscovery.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-9-2"></a>
## 18.6.9.2: Ensure 'Turn on Responder (RSPNDR) driver' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **529**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry locations with a
REG_DWORD value of 0.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:AllowRspndrOnDoma
in
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:AllowRspndrOnPubl
icNet
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:EnableRspndr
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\LLTD:ProhibitRspndrOnP
rivateNet
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\Link-Layer
Topology Discovery\Turn on Responder (RSPNDR) driver
Note: This Group Policy path is provided by the Group Policy template
LinkLayerTopologyDiscovery.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-10-2"></a>
## 18.6.10.2: Ensure 'Turn off Microsoft Peer-to-Peer Networking Services' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **532**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Peernet:Disabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Microsoft
Peer-to-Peer Networking Services\Turn off Microsoft Peer-to-Peer Networking
Services
Note: This Group Policy path is provided by the Group Policy template P2P-
pnrp.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-11-2"></a>
## 18.6.11.2: Ensure 'Prohibit installation and configuration of Network Bridge on your DNS domain network' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **536**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Network
Connections:NC_AllowNetBridge_NLA
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Network
Connections\Prohibit installation and configuration of Network Bridge on your
DNS domain network
Note: This Group Policy path is provided by the Group Policy template
NetworkConnections.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-11-3"></a>
## 18.6.11.3: Ensure 'Prohibit use of Internet Connection Sharing on your DNS domain network' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **538**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Network
Connections:NC_ShowSharedAccessUI
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Network
Connections\Prohibit use of Internet Connection Sharing on your DNS domain
network
Note: This Group Policy path is provided by the Group Policy template
NetworkConnections.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-11-4"></a>
## 18.6.11.4: Ensure 'Require domain users to elevate when setting a network's location' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **540**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Network
Connections:NC_StdDomainUserSetLocation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Network
Connections\Require domain users to elevate when setting a network's location
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template NetworkConnections.admx/adml that is included with the Microsoft Windows
7 & Server 2008 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-14-1"></a>
## 18.6.14.1: Ensure 'Hardened UNC Paths' is set to 'Enabled, with "Require Mutual Authentication", "Require Integrity", and "Require Privacy" set for all NETLOGON and SYSVOL shares'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **544**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry locations with a
REG_SZ value of RequireMutualAuthentication=1, RequireIntegrity=1,
RequirePrivacy=1.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\Harden
edPaths:\\*\NETLOGON
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\Harden
edPaths:\\*\SYSVOL
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled with the following paths configured, at a minimum:
\\*\NETLOGON RequireMutualAuthentication=1, RequireIntegrity=1,
RequirePrivacy=1 \\*\SYSVOL RequireMutualAuthentication=1,
RequireIntegrity=1, RequirePrivacy=1
Computer Configuration\Policies\Administrative Templates\Network\Network
Provider\Hardened UNC Paths
Note: This Group Policy path does not exist by default. An additional Group Policy
template (NetworkProvider.admx/adml) is required - it is included with the MS15-011
/ MSKB 3000483 security update or with the Microsoft Windows 10 RTM (version 1507)
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-19-2-1"></a>
## 18.6.19.2.1: Disable IPv6 (Ensure TCPIP6 Parameter 'DisabledComponents' is set to '0xff (255)')

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **550**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 255.
HKLM\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters:DisabledComponents
```

Remediation (pinned source):

```text
To establish the recommended configuration, set the following Registry value to 0xff
(255) (DWORD):
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters:Disabl
edComponents
Note: This change does not take effect until the computer has been restarted.
Note #2: Although Microsoft does not provide ADMX/ADML templates to configure this
registry value, custom templates (Configure-IPv6-Components-
KB929852.ADMX/ADML) are provided in the CIS Benchmark Build Kit to facilitate its
configuration. Be aware though that simply turning off (not configured) the group policy
setting with the template will not "undo" the change once applied. Instead, the opposite
setting must be applied to change the registry value to the opposite state.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-20-1"></a>
## 18.6.20.1: Ensure 'Configuration of wireless settings using Windows Connect Now' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **554**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry locations with a
REG_DWORD value of 0.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars:EnableR
egistrars
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars:Disable
UPnPRegistrar
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars:Disable
InBand802DOT11Registrar
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars:Disable
FlashConfigRegistrar
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars:Disable
WPDRegistrar
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Network\Windows
Connect Now\Configuration of wireless settings using Windows Connect Now
Note: This Group Policy path is provided by the Group Policy template
WindowsConnectNow.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-20-2"></a>
## 18.6.20.2: Ensure 'Prohibit access of the Windows Connect Now wizards' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **556**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WCN\UI:DisableWcnUi
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Windows
Connect Now\Prohibit access of the Windows Connect Now wizards
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsConnectNow.admx/adml that is included with the Microsoft Windows
8.0 & Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-21-1"></a>
## 18.6.21.1: Ensure 'Minimize the number of simultaneous connections to the Internet or a Windows Domain' is set to 'Enabled: 3 = Prevent Wi-Fi when on Ethernet'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **559**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy:fMi
nimizeConnections
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 3 = Prevent Wi-Fi when on Ethernet:
Computer Configuration\Policies\Administrative Templates\Network\Windows
Connection Manager\Minimize the number of simultaneous connections to the
Internet or a Windows Domain
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WCM.admx/adml that is included with the Microsoft Windows 8.0 & Server 2012
(non-R2) Administrative Templates. It was updated with a new Minimize Policy Options
sub-setting starting with the Windows 10 version 1903 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-6-21-2"></a>
## 18.6.21.2: Ensure 'Prohibit connection to non-domain networks when connected to domain authenticated network' is set to 'Enabled' (MS only)

Profiles: Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **561**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy:fBlockNonDomain
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Network\Windows
Connection Manager\Prohibit connection to non-domain networks when connected
to domain authenticated network
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WCM.admx/adml that is included with the Microsoft Windows 8.0 & Server 2012
(non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-1"></a>
## 18.7.1: Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **564**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\Software\Policies\Microsoft\Windows
NT\Printers:RegisterSpoolerRemoteRpcEndPoint
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Printers:Allow Print
Spooler to accept client connections
Note: This Group Policy path is provided by the Group Policy template
Printing2.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-2"></a>
## 18.7.2: Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **566**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers:RedirectionguardPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Redirection Guard Enabled:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
Redirection Guard
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-3"></a>
## 18.7.3: Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **568**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows
NT\Printers\RPC:RpcUseNamedPipeProtocol
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: RPC over TCP:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
RPC connection settings: Protocol to use for outgoing RPC connections
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-4"></a>
## 18.7.4: Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **570**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC:RpcAuthentication
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Default:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
RPC connection settings: Use authentication for outgoing RPC connections
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-5"></a>
## 18.7.5: Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **572**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 5.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows
NT\Printers\RPC:RpcProtocols
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: RCP over TCP:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
RPC listener settings: Configure protocol options for incoming RPC
connections
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-6"></a>
## 18.7.6: Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **574**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 or 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC:ForceKerberosForRpc
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Negotiate or Enabled: Kerberos:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
RPC listener settings: Configure protocol options for incoming RPC
connections
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-7"></a>
## 18.7.7: Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **576**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC:RpcTcpPort
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 0:
Computer Configuration\Policies\Administrative Templates\Printers\Configure
RPC over TCP port
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-8"></a>
## 18.7.8: Ensure 'Configure RPC packet level privacy setting for incoming connections' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **578**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Print:RpcAuthnLevelPrivacyEnabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\MS Security
Guide\Configure RPC packet level privacy setting for incoming connections
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-9"></a>
## 18.7.9: Ensure 'Limits print driver installation to Administrators' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **580**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows
NT\Printers\PointAndPrint:RestrictDriverInstallationToAdministrators
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled.
Computer Configuration\Policies\Administrative Templates\Printers\Limits
print driver installation to Administrators
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 10 version 21H2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-10"></a>
## 18.7.10: Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **582**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers:CopyFilesPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Limit Queue-specific files to Color profiles:
Computer Configuration\Policies\Administrative Templates\Printers\Manage
processing of Queue-specific files
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-11"></a>
## 18.7.11: Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt'

Profiles: Level 1 - Member Server, Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **584**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\Software\Policies\Microsoft\Windows
NT\Printers\PointAndPrint:NoWarningNoElevationOnInstall
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Show warning and elevation prompt:
Computer Configuration\Policies\Administrative Templates\Printers\Point and
Print Restrictions: When installing drivers for a new connection
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-7-12"></a>
## 18.7.12: Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt'

Profiles: Level 1 - Member Server, Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **587**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\Software\Policies\Microsoft\Windows
NT\Printers\PointAndPrint:UpdatePromptSettings
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Show warning and elevation prompt:
Computer Configuration\Policies\Administrative Templates\Printers\Point and
Print Restrictions: When updating drivers for an existing connection
Note: This Group Policy path is provided by the Group Policy template
Printing.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-8-1-1"></a>
## 18.8.1.1: Ensure 'Turn off notifications network usage' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **591**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications:NoC
loudApplicationNotification
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Start Menu and
Taskbar\Turn off notifications network usage
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WPN.admx/adml that is included with the Microsoft Windows 10 version 1607 &
Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-3-1"></a>
## 18.9.3.1: Ensure 'Include command line in process creation events' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **594**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit:ProcessC
reationIncludeCmdLine_Enabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Audit Process
Creation\Include command line in process creation events
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AuditSettings.admx/adml that is included with the Microsoft Windows 8.1 &
Server 2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-4-1"></a>
## 18.9.4.1: Ensure 'Encryption Oracle Remediation' is set to 'Enabled: Force Updated Clients'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **597**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parame
ters:AllowEncryptionOracle
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Force Updated Clients:
Computer Configuration\Policies\Administrative Templates\System\Credentials
Delegation\Encryption Oracle Remediation
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CredSsp.admx/adml that is included with the Microsoft Windows 10 version
1803 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-4-2"></a>
## 18.9.4.2: Ensure 'Remote host allows delegation of non-exportable credentials' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **599**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation:AllowProtected
Creds
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Credentials
Delegation\Remote host allows delegation of non-exportable credentials
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CredSsp.admx/adml that is included with the Microsoft Windows 10 version
1703 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-1"></a>
## 18.9.5.1: Ensure 'Turn On Virtualization Based Security' is set to 'Enabled'

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **602**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:EnableVirtualizationBase
dSecurity
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10 RTM
(version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-2"></a>
## 18.9.5.2: Ensure 'Turn On Virtualization Based Security: Select Platform Security Level' is set to 'Secure Boot' or higher

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **604**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1or 3.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:RequirePla
tformSecurityFeatures
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Secure
Boot or Secure Boot and DMA Protection:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Select Platform Security Level
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10 RTM
(version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-3"></a>
## 18.9.5.3: Ensure 'Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity' is set to 'Enabled with UEFI lock'

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **606**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:HypervisorEnforcedCodeIn
tegrity
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled with UEFI lock:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Virtualization Based Protection
of Code Integrity
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10 RTM
(version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-4"></a>
## 18.9.5.4: Ensure 'Turn On Virtualization Based Security: Require UEFI Memory Attributes Table' is set to 'True (checked)'

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **608**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:HVCIMATRequired
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to TRUE:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Require UEFI Memory Attributes
Table
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10
version 1703 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-5"></a>
## 18.9.5.5: Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Enabled with UEFI lock' (MS Only)

Profiles: Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **610**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:LsaCfgFlags
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled with UEFI lock (on Member Servers only):
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Credential Guard Configuration
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10
version 1511 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-6"></a>
## 18.9.5.6: Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only)

Profiles: Next Generation Windows Security - Domain Controller. Source assessment: **Automated**. Physical PDF page: **613**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:LsaCfgFlags
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Credential Guard Configuration
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10
version 1511 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-5-7"></a>
## 18.9.5.7: Ensure 'Turn On Virtualization Based Security: Secure Launch Configuration' is set to 'Enabled'

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **615**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard:ConfigureSystemGuardLaun
ch
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Device
Guard\Turn On Virtualization Based Security: Secure Launch Configuration
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DeviceGuard.admx/adml that is included with the Microsoft Windows 10
version 1809 & Server 2019 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-7-2"></a>
## 18.9.7.2: Ensure 'Prevent automatic download of applications associated with device metadata' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **619**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Device
Metadata:PreventDeviceMetadataFromNetwork
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Device
Installation\Prevent automatic download of applications associated with
device metadata
Note: This Group Policy path is provided by the Group Policy template
DeviceInstallation.admx/adml that is included with the Microsoft Windows 7 &
Server 2008 R2 Administrative Templates, or with the Group Policy template
DeviceSetup.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Prevent device metadata retrieval from the Internet. It was renamed to Prevent
automatic download of applications associated with device metadata starting with the
Windows 11 version 25H2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-13-1"></a>
## 18.9.13.1: Ensure 'Boot-Start Driver Initialization Policy' is set to 'Enabled: Good, unknown and bad but critical'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **623**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Policies\EarlyLaunch:DriverLoadPo
licy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Good, unknown and bad but critical:
Computer Configuration\Policies\Administrative Templates\System\Early Launch
Antimalware\Boot-Start Driver Initialization Policy
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template EarlyLaunchAM.admx/adml that is included with the Microsoft Windows 8.0 &
Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-17-1"></a>
## 18.9.17.1: Ensure 'Enable / disable CLFS logfile authentication' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **627**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Policies:ClfsAuthenticationChecking
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative
Templates\System\Filesystem\Enable / disable CLFS logfile authentication
Note: This Group Policy path is provided by the Group Policy template
FileSys.admx/adml that is included with the Microsoft Windows 11 version 25H2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-19-2"></a>
## 18.9.19.2: Ensure 'Configure security policy processing: Do not apply during periodic background processing' is set to 'Enabled: FALSE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **631**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-
A4EA-00C04F79F83A}:NoBackgroundPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled, then set the Do not apply during periodic background processing
option to FALSE (unchecked):
Computer Configuration\Policies\Administrative Templates\System\Group
Policy\Configure security policy processing
Note: This Group Policy path is provided by the Group Policy template
GroupPolicy.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-19-3"></a>
## 18.9.19.3: Ensure 'Configure security policy processing: Process even if the Group Policy objects have not changed' is set to 'Enabled: TRUE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **633**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-
A4EA-00C04F79F83A}:NoGPOListChanges
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled, then set the Process even if the Group Policy objects have not
changed option to TRUE (checked):
Computer Configuration\Policies\Administrative Templates\System\Group
Policy\Configure security policy processing
Note: This Group Policy path is provided by the Group Policy template
GroupPolicy.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-19-4"></a>
## 18.9.19.4: Ensure 'Continue experiences on this device' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **635**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:EnableCdp
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Group
Policy\Continue experiences on this device
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template GroupPolicy.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-19-5"></a>
## 18.9.19.5: Ensure 'Turn off background refresh of Group Policy' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **637**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location and
when set properly a value does not exist.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:
DisableBkGndGroupPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Group
Policy\Turn off background refresh of Group Policy
Note: This Group Policy path is provided by the Group Policy template
GroupPolicy.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-1"></a>
## 18.9.20.1.1: Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **641**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers:DisableWebPnPDownload
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off downloading
of print drivers over HTTP
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-2"></a>
## 18.9.20.1.2: Ensure 'Turn off handwriting personalization data sharing' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **643**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\TabletPC:PreventHandwritingDataShari
ng
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off handwriting
personalization data sharing
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template ShapeCollector.admx/adml that is included with the Microsoft Windows 7 &
Server 2008 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-3"></a>
## 18.9.20.1.3: Ensure 'Turn off handwriting recognition error reporting' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **645**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports:PreventHandw
ritingErrorReports
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off handwriting
recognition error reporting
Note: This Group Policy path is provided by the Group Policy template
InkWatson.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-4"></a>
## 18.9.20.1.4: Ensure 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **647**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Internet Connection
Wizard:ExitOnMSICW
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off Internet
Connection Wizard if URL connection is referring to Microsoft.com
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-5"></a>
## 18.9.20.1.5: Ensure 'Turn off Internet download for Web publishing and online ordering wizards' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **649**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:NoWebService
s
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off Internet
download for Web publishing and online ordering wizards
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-6"></a>
## 18.9.20.1.6: Ensure 'Turn off printing over HTTP' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **651**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers:DisableHTTPPrinting
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off printing
over HTTP
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-7"></a>
## 18.9.20.1.7: Ensure 'Turn off Registration if URL connection is referring to Microsoft.com' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **653**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Registration Wizard
Control:NoRegistration
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off
Registration if URL connection is referring to Microsoft.com
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-8"></a>
## 18.9.20.1.8: Ensure 'Turn off Search Companion content file updates' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **655**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\SearchCompanion:DisableContentFileUpdates
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off Search
Companion content file updates
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-9"></a>
## 18.9.20.1.9: Ensure 'Turn off the "Order Prints" picture task' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **657**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:NoOnlinePrin
tsWizard
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off the "Order
Prints" picture task
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-10"></a>
## 18.9.20.1.10: Ensure 'Turn off the "Publish to Web" task for files and folders' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **659**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:NoPublishing
Wizard
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off the
"Publish to Web" task for files and folders
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-11"></a>
## 18.9.20.1.11: Ensure 'Turn off the Windows Messenger Customer Experience Improvement Program' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **661**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SOFTWARE\Policies\Microsoft\Messenger\Client:CEIP
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off the Windows
Messenger Customer Experience Improvement Program
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-12"></a>
## 18.9.20.1.12: Ensure 'Turn off Windows Customer Experience Improvement Program' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **663**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\SQMClient\Windows:CEIPEnable
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off Windows
Customer Experience Improvement Program
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-20-1-13"></a>
## 18.9.20.1.13: Ensure 'Turn off Windows Error Reporting' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **665**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 (DoReport) and 1 (Disabled).
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Windows Error
Reporting:Disabled
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting:DoRepo
rt
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication settings\Turn off Windows
Error Reporting
Note: This Group Policy path is provided by the Group Policy template ICM.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-23-1"></a>
## 18.9.23.1: Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **669**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 (DevicePKInitBehavior) and 1 (DevicePKInitEnabled).
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\
kerberos\parameters:DevicePKInitBehavior
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\
kerberos\parameters:DevicePKInitEnabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Automatic:
Computer Configuration\Policies\Administrative
Templates\System\Kerberos\Support device authentication using certificate
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Kerberos.admx/adml that is included with the Microsoft Windows 10 RTM
(version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-24-1"></a>
## 18.9.24.1: Ensure 'Enumeration policy for external devices incompatible with Kernel DMA Protection' is set to 'Enabled: Block All'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **672**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA
Protection:DeviceEnumerationPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Block All:
Computer Configuration\Policies\Administrative Templates\System\Kernel DMA
Protection\Enumeration policy for external devices incompatible with Kernel
DMA Protection
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DmaGuard.admx/adml that is included with the Microsoft Windows 10 version
1809 & Server 2019 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-1"></a>
## 18.9.26.1: Ensure 'Configure password backup directory' is set to 'Enabled: Active Directory' or 'Enabled: Azure Active Directory' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **676**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 or 2.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:BackupDirectory
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Active Directory or Enabled: Azure Active Directory:
Computer Configuration\Policies\Administrative
Templates\System\LAPS\Configure password backup directory
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-2"></a>
## 18.9.26.2: Ensure 'Do not allow password expiration time longer than required by policy' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **678**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PasswordExpirati
onProtectionEnabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Do not
allow password expiration time longer than required by policy
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 23H2
Administrative Templates v2.0 (or newer).
Note #2: This setting also existed in the Microsoft Windows 11 version 22H2 v3.0 and
23H2 v1.0 Administrative Templates, but it was misconfigured in those versions with the
incorrect registry value. Please ensure you are using Windows 11 version 23H2
Administrative Templates v2.0 (or newer) when configuring this setting to ensure the
correct registry value is set.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-3"></a>
## 18.9.26.3: Ensure 'Enable password encryption' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **680**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:ADPasswordEncryp
tionEnabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Enable
password encryption
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-4"></a>
## 18.9.26.4: Ensure 'Password Settings: Password Complexity' is set to 'Enabled: Large letters + small letters + numbers + specials' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **682**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 4.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PasswordComplexi
ty
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Large letters + small letters + numbers + specials:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Password
Settings
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-5"></a>
## 18.9.26.5: Ensure 'Password Settings: Password Length' is set to 'Enabled: 15 or more' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **685**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 15.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PasswordLength
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled, and configure the Password Length option to 15 or more:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Password
Settings
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-6"></a>
## 18.9.26.6: Ensure 'Password Settings: Password Age (Days)' is set to 'Enabled: 30 or fewer' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **688**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 30.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PasswordAgeDays
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled, and configure the Password Age (Days) option to 30 or fewer:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Password
Settings
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-7"></a>
## 18.9.26.7: Ensure 'Post-authentication actions: Grace period (hours)' is set to 'Enabled: 8 or fewer hours, but not 0' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **690**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 8 or less, but not 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PostAuthenticati
onResetDelay
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 8 or fewer hours, but not 0:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Post-
authentication actions: Grace period (hours)
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-26-8"></a>
## 18.9.26.8: Ensure 'Post-authentication actions: Actions' is set to 'Enabled: Reset the password and logoff the managed account' or higher (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **692**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3, 5 or 11.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS:PostAuthenticati
onActions
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Reset the password and logoff the managed account, Reset the
password and reboot the device or Reset the password, logoff the managed
account, and terminate any remaining processes:
Computer Configuration\Policies\Administrative Templates\System\LAPS\Post-
authentication actions: Actions
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LAPS.admx/adml that is included with the Microsoft Windows 11 version 22H2
Administrative Templates v3.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-27-1"></a>
## 18.9.27.1: Ensure 'Allow Custom SSPs and APs to be loaded into LSASS' is set to 'Disabled' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **696**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:AllowCustomSSPsAPs
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Local
Security Authority\Allow Custom SSPs and APs to be loaded into LSASS
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LocalSecurityAuthority.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-27-2"></a>
## 18.9.27.2: Ensure 'Configures LSASS to run as a protected process' is set to 'Enabled: Enabled with UEFI Lock'

Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server. Source assessment: **Automated**. Physical PDF page: **698**.

Implementation: **outside_supported_profile**.

Automation boundary: Next Generation recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:RunAsPPL
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Enabled with UEFI Lock:
Computer Configuration\Policies\Administrative Templates\System\Local
Security Authority\Configures LSASS to run as a protected process
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template LocalSecurityAuthority.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
Note #2: In the Microsoft Windows 11 version 23H2 Administrative Templates, the
registry location of HKLM\SYSTEM\CurrentControlSet\Control\Lsa:RunAsPPL was set
for Configures LSASS to run as a protected process. This same registry location and
value was also created if the setting Ensure 'LSA Protection' is set to 'Enabled' was also
applied. This appears to have been a mistake in the ADMX/ADML Templates for that
release.
Starting with the Microsoft Windows 11 version 24H2 Administrative Templates, the
setting Configures LSASS to run as a protected process has a new registry location of
HKLM\Software\Policies\Microsoft\Windows\System. In addition, the setting LSA
Protection will be displayed by GPME when this setting (Configures LSASS to run as a
protected process) is configured.
If Configures LSASS to run as a protected process was configured using an older
version of the ADML/ADML templates, the new registry location will not auto-apply to
the system, and assessment scans using the latest benchmark might fail. To fix this
issue, the ADMX/ADML templates must be updated to the latest version, the setting
removed from the GPO, and then added back in.
If the CIS Microsoft Windows Server 2012 R2, Server 2016, or Server 2019 Benchmark
is applied, LSA Protection is configured via a separate recommendation for those older
versions of the Windows Server Operating System using the SecGuide.admx/adml
template. That configuration is verified separately from this recommendation.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-28-1"></a>
## 18.9.28.1: Ensure 'Disallow copying of user input methods to the system account for sign-in' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **702**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Control
Panel\International:BlockUserInputMethodsForSignIn
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Locale
Services\Disallow copying of user input methods to the system account for
sign-in
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Globalization.admx/adml that is included with the Microsoft Windows 8.0 &
Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-1"></a>
## 18.9.29.1: Ensure 'Block user from showing account details on sign-in' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **705**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:BlockUserFromShowingAccountDe
tailsOnSignin
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Logon\Block
user from showing account details on sign-in
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Logon.admx/adml that is included with the Microsoft Windows 10 version
1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-2"></a>
## 18.9.29.2: Ensure 'Do not display network selection UI' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **707**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:DontDisplayNetworkSelectionUI
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Logon\Do not
display network selection UI
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Logon.admx/adml that is included with the Microsoft Windows 8.1 & Server
2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-3"></a>
## 18.9.29.3: Ensure 'Do not enumerate connected users on domain- joined computers' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **709**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:DontEnumerateConnectedUsers
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Logon\Do not
enumerate connected users on domain-joined computers
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Logon.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-4"></a>
## 18.9.29.4: Ensure 'Enumerate local users on domain-joined computers' is set to 'Disabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **711**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:EnumerateLocalUsers
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative
Templates\System\Logon\Enumerate local users on domain-joined computers
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Logon.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-5"></a>
## 18.9.29.5: Ensure 'Turn off app notifications on the lock screen' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **713**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:DisableLockScreenAppNotificat
ions
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Logon\Turn
off app notifications on the lock screen
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Logon.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-29-6"></a>
## 18.9.29.6: Ensure 'Turn on convenience PIN sign-in' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **715**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:AllowDomainPINLogon
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Logon\Turn on
convenience PIN sign-in
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CredentialProviders.admx/adml that is included with the Microsoft
Windows 8.0 & Server 2012 (non-R2) Administrative Templates (or newer).

Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Turn on PIN sign-in, but it was renamed starting with the Windows 10 version
1511 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-33-1"></a>
## 18.9.33.1: Ensure 'Allow Clipboard synchronization across devices' is set to 'Disabled'

Profiles: Level 2 - Member Server, Level 2 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **719**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:AllowCrossDeviceClipboard
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\OS
Policies\Allow Clipboard synchronization across devices
Note: This Group Policy path is provided by the Group Policy template
OSPolicy.admx/adml that is included with the Microsoft Windows 10 version 1809 &
Server 2019 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-33-2"></a>
## 18.9.33.2: Ensure 'Allow upload of User Activities' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **721**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\System:UploadUserActivities
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\OS
Policies\Allow upload of User Activities
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template OSPolicy.admx/adml that is included with the Microsoft Windows 10 version
1803 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-35-6-1"></a>
## 18.9.35.6.1: Ensure 'Allow network connectivity during connected- standby (on battery)' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **726**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-
eafa664402d9:DCSettingIndex
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Power
Management\Sleep Settings\Allow network connectivity during connected-standby
(on battery)
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Power.admx/adml that is included with the Microsoft Windows 10 version
1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-35-6-2"></a>
## 18.9.35.6.2: Ensure 'Allow network connectivity during connected- standby (plugged in)' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **728**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-
eafa664402d9:ACSettingIndex
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Power
Management\Sleep Settings\Allow network connectivity during connected-standby
(plugged in)
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Power.admx/adml that is included with the Microsoft Windows 10 version
1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-35-6-3"></a>
## 18.9.35.6.3: Ensure 'Require a password when a computer wakes (on battery)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **730**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-
f7d2daa51f51:DCSettingIndex
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Power
Management\Sleep Settings\Require a password when a computer wakes (on
battery)
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Power.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-35-6-4"></a>
## 18.9.35.6.4: Ensure 'Require a password when a computer wakes (plugged in)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **732**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-
f7d2daa51f51:ACSettingIndex
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Power
Management\Sleep Settings\Require a password when a computer wakes (plugged
in)
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Power.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-37-1"></a>
## 18.9.37.1: Ensure 'Configure Offer Remote Assistance' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **736**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fAllowUnsolicited
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Remote
Assistance\Configure Offer Remote Assistance
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template RemoteAssistance.admx/adml that is included with the Microsoft Windows
8.0 & Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-37-2"></a>
## 18.9.37.2: Ensure 'Configure Solicited Remote Assistance' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **738**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:fAllowToGetHelp
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Remote
Assistance\Configure Solicited Remote Assistance
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template RemoteAssistance.admx/adml that is included with the Microsoft Windows
8.0 & Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-38-1"></a>
## 18.9.38.1: Ensure 'Enable RPC Endpoint Mapper Client Authentication' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **741**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc:EnableAuthEpResolution
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Remote
Procedure Call\Enable RPC Endpoint Mapper Client Authentication
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template RPC.admx/adml that is included with the Microsoft Windows 8.0 & Server 2012
(non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-38-2"></a>
## 18.9.38.2: Ensure 'Restrict Unauthenticated RPC clients' is set to 'Enabled: Authenticated' (MS only)

Profiles: Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **743**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc:RestrictRemoteClients
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Authenticated:
Computer Configuration\Policies\Administrative Templates\System\Remote
Procedure Call\Restrict Unauthenticated RPC clients
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template RPC.admx/adml that is included with the Microsoft Windows 8.0 & Server 2012
(non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-41-1"></a>
## 18.9.41.1: Ensure 'Configure validation of ROCA-vulnerable WHfB keys during authentication' is set to 'Enabled: Block' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **747**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM:SamNGCKeyR
OCAValidation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Block:
Computer Configuration\Policies\Administrative Templates\System\Security
Account Manager\Configure validation of ROCA-vulnerable WHfB keys during
authentication
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Sam.admx/adml that is included with the Microsoft Windows 11 version 21H2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-49-5-1"></a>
## 18.9.49.5.1: Ensure 'Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support provider' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **754**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy:D
isableQueryRemoteServer
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative
Templates\System\Troubleshooting and Diagnostics\Microsoft Support Diagnostic
Tool\Microsoft Support Diagnostic Tool: Turn on MSDT interactive
communication with support provider
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template MSDT.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-49-11-1"></a>
## 18.9.49.11.1: Ensure 'Enable/Disable PerfTrack' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **758**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WDI\{9c5a40da-b965-4fc3-8781-
88dd50a6299d}:ScenarioExecutionEnabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative
Templates\System\Troubleshooting and Diagnostics\Windows Performance
PerfTrack\Enable/Disable PerfTrack
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template PerformancePerftrack.admx/adml that is included with the Microsoft
Windows 7 & Server 2008 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-51-1"></a>
## 18.9.51.1: Ensure 'Turn off the advertising ID' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **762**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo:DisabledByGroupPolic
y
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\User
Profiles\Turn off the advertising ID
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template UserProfiles.admx/adml that is included with the Microsoft Windows 8.1 &
Server 2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-53-1-1"></a>
## 18.9.53.1.1: Ensure 'Enable Windows NTP Client' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **766**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient:Enabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\System\Windows Time
Service\Time Providers\Enable Windows NTP Client
Note: This Group Policy path is provided by the Group Policy template
W32Time.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-9-53-1-2"></a>
## 18.9.53.1.2: Ensure 'Enable Windows NTP Server' is set to 'Disabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **768**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpServer:Enabled
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\System\Windows Time
Service\Time Providers\Enable Windows NTP Server
Note: This Group Policy path is provided by the Group Policy template
W32Time.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-4-1"></a>
## 18.10.4.1: Ensure 'Allow a Windows app to share application data between users' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **771**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\AppModel\StateManager
:AllowSharedLocalAppData
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\App Package Deployment\Allow a Windows app to share application
data between users
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AppxPackageManager.admx/adml that is included with the Microsoft Windows
10 RTM (version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-6-1"></a>
## 18.10.6.1: Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **774**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:MSAOptional
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\App runtime\Allow Microsoft accounts to be optional
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AppXRuntime.admx/adml that is included with the Microsoft Windows 8.1 &
Server 2012 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-8-1"></a>
## 18.10.8.1: Ensure 'Disallow Autoplay for non-volume devices' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **777**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer:NoAutoplayfornonVolume
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\AutoPlay Policies\Disallow Autoplay for non-volume devices
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AutoPlay.admx/adml that is included with the Microsoft Windows 8.0 &
Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-8-2"></a>
## 18.10.8.2: Ensure 'Set the default behavior for AutoRun' is set to 'Enabled: Do not execute any autorun commands'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **779**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:NoAutorun
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Do not execute any autorun commands:
Computer Configuration\Policies\Administrative Templates\Windows
Components\AutoPlay Policies\Set the default behavior for AutoRun
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AutoPlay.admx/adml that is included with the Microsoft Windows 8.0 &
Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-8-3"></a>
## 18.10.8.3: Ensure 'Turn off Autoplay' is set to 'Enabled: All drives'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **781**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 255.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explore
r:NoDriveTypeAutoRun
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: All drives:
Computer Configuration\Policies\Administrative Templates\Windows
Components\AutoPlay Policies\Turn off Autoplay
Note: This Group Policy path is provided by the Group Policy template
AutoPlay.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-9-1-1"></a>
## 18.10.9.1.1: Ensure 'Configure enhanced anti-spoofing' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **784**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures:EnhancedAntiSpoofi
ng
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Biometrics\Facial Features\Configure enhanced anti-spoofing
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Biometrics.admx/adml that is included with the Microsoft Windows 10
version 1511 Administrative Templates (or newer).
Note #2: In the Windows 10 version 1511 and Windows 10 version 1607 & Server 2016
Administrative Templates, this setting was initially named Use enhanced anti-spoofing
when available. It was renamed to Configure enhanced anti-spoofing starting with the
Windows 10 version 1703 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-11-1"></a>
## 18.10.11.1: Ensure 'Allow Use of Camera' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **787**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Camera:AllowCamera
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Camera\Allow Use of Camera
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Camera.admx/adml that is included with the Microsoft Windows 10 version
1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-13-1"></a>
## 18.10.13.1: Ensure 'Turn off cloud consumer account state content' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **790**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent:DisableConsumerAccountS
tateContent
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Cloud Content\Turn off cloud consumer account state content
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 11
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-13-2"></a>
## 18.10.13.2: Ensure 'Turn off cloud optimized content' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **792**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent:DisableCloudOptimizedCo
ntent
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Cloud Content\Turn off cloud optimized content
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 10
version 20H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-14-1"></a>
## 18.10.14.1: Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **795**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1or 2.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Connect:RequirePinForPairing
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: First Time OR Enabled: Always:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Connect\Require pin for pairing
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WirelessDisplay.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer). The new Choose one
of the following actions sub-option was later added as of the Windows 10 version
1809 Administrative Templates. Choosing Enabled in the older templates is the
equivalent of choosing Enabled: First Time in the newer templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-15-1"></a>
## 18.10.15.1: Ensure 'Do not display the password reveal button' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **798**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI:DisablePasswordReveal
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Credential User Interface\Do not display the password reveal
button
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CredUI.admx/adml that is included with the Microsoft Windows 8.0 & Server
2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-15-2"></a>
## 18.10.15.2: Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **800**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI:EnumerateAdmin
istrators
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Credential User Interface\Enumerate administrator accounts on
elevation
Note: This Group Policy path is provided by the Group Policy template
CredUI.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-1"></a>
## 18.10.16.1: Ensure 'Allow Diagnostic Data' is set to 'Enabled: Diagnostic data off (not recommended)' or 'Enabled: Send required diagnostic data'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **803**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 or 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:AllowTelemetry
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Diagnostic data off (not recommended) or Enabled: Send required
diagnostic data:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Allow Diagnostic Data
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DataCollection.admx/adml that is included with the Microsoft Windows 10
RTM (version 1507) Administrative Templates (or newer).
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Allow Telemetry. It was renamed to Allow Diagnostic Data starting with the
Windows 11 version 21H2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-2"></a>
## 18.10.16.2: Ensure 'Configure Authenticated Proxy usage for the Connected User Experience and Telemetry service' is set to 'Enabled: Disable Authenticated Proxy usage'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **806**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:DisableEnterpriseAuth
Proxy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Disable Authenticated Proxy usage:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Configure Authenticated Proxy
usage for the Connected User Experience and Telemetry service
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DataCollection.admx/adml that is included with the Microsoft Windows 10
version 1703 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-3"></a>
## 18.10.16.3: Ensure 'Do not show feedback notifications' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **808**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:DoNotShowFeedbackNoti
fications
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Do not show feedback
notifications
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template FeedbackNotifications.admx/adml that is included with the Microsoft
Windows 10 version 1511 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-4"></a>
## 18.10.16.4: Ensure 'Enable OneSettings Auditing' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **810**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:EnableOneSettingsAudi
ting
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Enable OneSettings Auditing
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DataCollection.admx/adml that is included with the Microsoft Windows 11
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-5"></a>
## 18.10.16.5: Ensure 'Limit Diagnostic Log Collection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **812**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:LimitDiagnosticLogCol
lection
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Limit Diagnostic Log Collection
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DataCollection.admx/adml that is included with the Microsoft Windows 11
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-16-6"></a>
## 18.10.16.6: Ensure 'Limit Dump Collection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **814**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection:LimitDumpCollection
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled.
Computer Configuration\Policies\Administrative Templates\Windows
Components\Data Collection and Preview Builds\Limit Dump Collection
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DataCollection.admx/adml that is included with the Microsoft Windows 11
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-1"></a>
## 18.10.18.1: Ensure 'Enable App Installer' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **817**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableAppInstaller
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DesktopAppInstaller.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-2"></a>
## 18.10.18.2: Ensure 'Enable App Installer Experimental Features' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **819**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableExperimentalFeatu
res
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer Experimental Features
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DesktopAppInstaller.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-3"></a>
## 18.10.18.3: Ensure 'Enable App Installer Hash Override' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **821**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableHashOverride
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer Hash Override
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DesktopAppInstaller.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-4"></a>
## 18.10.18.4: Ensure 'Enable App Installer Local Archive Malware Scan Override' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **823**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableLocalArchiveMalwa
reScanOverride
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer Local Archive Malware
Scan Override
Note: This Group Policy path is provided by the Group Policy template
DesktopAppInstaller.admx/adml that is included with the Microsoft Windows 11
version 24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-5"></a>
## 18.10.18.5: Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **825**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableBypassCertificate
PinningForMicrosoftStore
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer Microsoft Store Source
Certificate Validation Bypass
Note: This Group Policy path is provided by the Group Policy template
DesktopAppInstaller.admx/adml that is included with the Microsoft Windows 11
version 24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-6"></a>
## 18.10.18.6: Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **827**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableMSAppInstallerPro
tocol
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable App Installer ms-appinstaller
protocol
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template DesktopAppInstaller.admx/adml that is included with the Microsoft
Windows 11 version 22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-18-7"></a>
## 18.10.18.7: Ensure 'Enable Windows Package Manager command line interfaces' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **829**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller:EnableWindowsPackageMan
agerCommandLineInterfaces
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Desktop App Installer\Enable Windows Package Manager command line
interfaces
Note: This Group Policy path is provided by the Group Policy template
DesktopAppInstaller.admx/adml that is included with the Microsoft Windows 11
version 24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-29-2"></a>
## 18.10.29.2: Ensure 'Do not apply the Mark of the Web tag to files copied from insecure sources' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **853**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer:DisableMotWOnInsecurePathCo
py
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\File Explorer\Do not apply the Mark of the Web tag to files copied
from insecure sources
Note: This Group Policy path is provided by the Group Policy template
WindowsExplorer.admx/adml that is included with the Microsoft Windows 11 version
24H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-29-3"></a>
## 18.10.29.3: Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **855**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer:NoDataExecutionPrevention
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\File Explorer\Turn off Data Execution Prevention for Explorer
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Explorer.admx/adml that is included with the Microsoft Windows 7 & Server
2008 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-29-4"></a>
## 18.10.29.4: Ensure 'Turn off heap termination on corruption' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **857**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer:NoHeapTerminationOnCorrupti
on
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\File Explorer\Turn off heap termination on corruption
Note: This Group Policy path is provided by the Group Policy template
Explorer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-29-5"></a>
## 18.10.29.5: Ensure 'Turn off shell protocol protected mode' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **859**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer:PreXPSP2Shel
lProtocolBehavior
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\File Explorer\Turn off shell protocol protected mode
Note: This Group Policy path is provided by the Group Policy template
WindowsExplorer.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-36-1"></a>
## 18.10.36.1: Ensure 'Turn off location' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **863**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors:DisableLocation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Location and Sensors\Turn off location
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Sensors.admx/adml that is included with the Microsoft Windows 7 & Server
2008 R2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-40-1"></a>
## 18.10.40.1: Ensure 'Allow Message Service Cloud Sync' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **866**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Messaging:AllowMessageSync
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Messaging\Allow Message Service Cloud Sync
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Messaging.admx/adml that is included with the Microsoft Windows 10 version
1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-41-1"></a>
## 18.10.41.1: Ensure 'Block all consumer Microsoft account user authentication' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **869**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\MicrosoftAccount:DisableUserAuth
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Microsoft accounts\Block all consumer Microsoft account user
authentication
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template MSAPolicy.admx/adml that is included with the Microsoft Windows 10 version
1703 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-56-1"></a>
## 18.10.56.1: Ensure 'Turn off Push To Install service' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **875**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\PushToInstall:DisablePushToInstall
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Push to Install\Turn off Push To Install service
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template PushToInstall.admx/adml that is included with the Microsoft Windows 10
version 1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-2-2"></a>
## 18.10.57.2.2: Ensure 'Do not allow passwords to be saved' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **878**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:DisablePasswordSaving
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Connection Client\Do not
allow passwords to be saved
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-2-1"></a>
## 18.10.57.3.2.1: Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **881**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fSingleSessionPerUser
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session
Host\Connections\Restrict Remote Desktop Services users to a single Remote
Desktop Services session
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was named
Restrict Terminal Services users to a single remote session, but it was renamed starting
with the Windows 7 & Server 2008 R2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-1"></a>
## 18.10.57.3.3.1: Ensure 'Allow UI Automation redirection' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **884**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:EnableUiaRedirection
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Administrative Templates\Windows Components\Remote
Desktop Services\Remote Desktop Session Host\Device and Resource
Redirection\Allow UI Automation redirection
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template TerminalServer.admx/adml that is included with the Microsoft Windows 10
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-2"></a>
## 18.10.57.3.3.2: Ensure 'Do not allow COM port redirection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **886**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:fDisableCcm
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Device and
Resource Redirection\Do not allow COM port redirection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-3"></a>
## 18.10.57.3.3.3: Ensure 'Do not allow drive redirection' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **888**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:fDisableCdm
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Device and
Resource Redirection\Do not allow drive redirection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-4"></a>
## 18.10.57.3.3.4: Ensure 'Do not allow location redirection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **890**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fDisableLocationRedir
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Administrative Templates\Windows Components\Remote
Desktop Services\Remote Desktop Session Host\Device and Resource
Redirection\Do not allow location redirection
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template TerminalServer.admx/adml that is included with the Microsoft Windows 10
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-5"></a>
## 18.10.57.3.3.5: Ensure 'Do not allow LPT port redirection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **892**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:fDisableLPT
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Device and
Resource Redirection\Do not allow LPT port redirection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-6"></a>
## 18.10.57.3.3.6: Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **894**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fDisablePNPRedir
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Device and
Resource Redirection\Do not allow supported Plug and Play device redirection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-3-7"></a>
## 18.10.57.3.3.7: Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **896**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fDisableWebAuthn
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Device and
Resource Redirection\Do not allow WebAuthn redirection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with the Microsoft Windows 11 version
22H2 Administrative Templates v1.0 (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-9-1"></a>
## 18.10.57.3.9.1: Ensure 'Always prompt for password upon connection' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **900**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fPromptForPassword
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session
Host\Security\Always prompt for password upon connection
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In the Microsoft Windows Vista Administrative Templates, this setting was
named Always prompt client for password upon connection, but it was renamed starting
with the Windows Server 2008 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-9-2"></a>
## 18.10.57.3.9.2: Ensure 'Require secure RPC communication' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **902**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:fEncryptRPCTraffic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session
Host\Security\Require secure RPC communication
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-9-3"></a>
## 18.10.57.3.9.3: Ensure 'Require use of specific security layer for remote (RDP) connections' is set to 'Enabled: SSL'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **904**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services:SecurityLayer
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: SSL:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session
Host\Security\Require use of specific security layer for remote (RDP)
connections
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-9-4"></a>
## 18.10.57.3.9.4: Ensure 'Require user authentication for remote connections by using Network Level Authentication' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **906**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:UserAuthentication
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session
Host\Security\Require user authentication for remote connections by using
Network Level Authentication
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In the Microsoft Windows Vista Administrative Templates, this setting was
initially named Require user authentication using RDP 6.0 for remote connections, but it
was renamed starting with the Windows Server 2008 (non-R2) Administrative
Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-9-5"></a>
## 18.10.57.3.9.5: Ensure 'Set client connection encryption level' is set to 'Enabled: High Level'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **908**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:MinEncryptionLevel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: High Level:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Security\Set
client connection encryption level
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-10-1"></a>
## 18.10.57.3.10.1: Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **911**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 900000 or less, but not 0
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:MaxIdleTime
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 15 minutes or less, but not Never (0):
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Session Time
Limits\Set time limit for active but idle Remote Desktop Services sessions
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was named
Set time limit for active but idle Terminal Services sessions, but it was renamed starting
with the Windows 7 & Server 2008 R2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-11-1"></a>
## 18.10.57.3.11.1: Ensure 'Do not delete temp folders upon exit' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **914**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:DeleteTempDirsOnExit
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Temporary
Folders\Do not delete temp folders upon exit
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was named
Do not delete temp folder upon exit, but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-57-3-11-2"></a>
## 18.10.57.3.11.2: Ensure 'Do not use temporary folders per session' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **916**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal
Services:PerSessionTempDir
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Remote Desktop Services\Remote Desktop Session Host\Temporary
Folders\Do not use temporary folders per session
Note: This Group Policy path is provided by the Group Policy template
TerminalServer.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-58-1"></a>
## 18.10.58.1: Ensure 'Prevent downloading of enclosures' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **919**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Internet
Explorer\Feeds:DisableEnclosureDownload
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\RSS Feeds\Prevent downloading of enclosures
Note: This Group Policy path is provided by the Group Policy template
InetRes.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was named
Turn off downloading of enclosures, but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-58-2"></a>
## 18.10.58.2: Ensure 'Turn on Basic feed authentication over HTTP' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **921**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0:
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Internet
Explorer\Feeds:AllowBasicAuthInClear
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Administrative Templates\Windows Components\RSS
Feeds\Turn on Basic feed authentication over HTTP
Note: This Group Policy path is provided by the Group Policy template
InetRes.admx/adml that is included with the Microsoft Windows 7 & Server 2008 R2
Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-59-2"></a>
## 18.10.59.2: Ensure 'Allow Cloud Search' is set to 'Enabled: Disable Cloud Search'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **924**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search:AllowCloudSearch
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Disable Cloud Search:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Search\Allow Cloud Search
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Search.admx/adml that is included with the Microsoft Windows 10 version
1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-59-3"></a>
## 18.10.59.3: Ensure 'Allow indexing of encrypted files' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **926**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows
Search:AllowIndexingEncryptedStoresOrItems
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Search\Allow indexing of encrypted files
Note: This Group Policy path is provided by the Group Policy template
Search.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-59-4"></a>
## 18.10.59.4: Ensure 'Allow search highlights' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **928**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows
Search:EnableDynamicContentInWSB
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Search\Allow search highlights
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template Search.admx/adml that is included with the Microsoft Windows 10 version
21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-63-1"></a>
## 18.10.63.1: Ensure 'Turn off KMS Client Online AVS Validation' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **931**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software
Protection Platform:NoGenTicket
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Software Protection Platform\Turn off KMS Client Online AVS
Validation
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template AVSValidationGP.admx/adml that is included with the Microsoft Windows 10
RTM (version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-77-2-1"></a>
## 18.10.77.2.1: Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **937**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 (EnableSmartScreen) and REG_SZ value of Block
(ShellSmartScreenLevel).
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System:EnableSmartScre
en
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System:ShellSmartScree
nLevel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Warn and prevent bypass:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Defender SmartScreen\Explorer\Configure Windows Defender
SmartScreen
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsExplorer.admx/adml that is included with the Microsoft Windows 8.0
& Server 2012 (non-R2) Administrative Templates (or newer).
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Configure Windows SmartScreen, but it was renamed starting with the Windows
10 version 1703 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-81-1"></a>
## 18.10.81.1: Ensure 'Allow suggested apps in Windows Ink Workspace' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **940**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace:AllowSuggestedAppsInWind
owsInkWorkspace
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Ink Workspace\Allow suggested apps in Windows Ink
Workspace
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsInkWorkspace.admx/adml that is included with the Microsoft
Windows 10 version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-81-2"></a>
## 18.10.81.2: Ensure 'Allow Windows Ink Workspace' is set to 'Enabled: On, but disallow access above lock' OR 'Enabled: Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **942**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0 or 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace:AllowWindowsInkWorkspace
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: On, but disallow access above lock OR Enabled: Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Ink Workspace\Allow Windows Ink Workspace
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsInkWorkspace.admx/adml that is included with the Microsoft
Windows 10 version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-82-1"></a>
## 18.10.82.1: Ensure 'Allow user control over installs' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **945**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer:EnableUserControl
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Installer\Allow user control over installs
Note: This Group Policy path is provided by the Group Policy template MSI.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.

Note #2: In older Microsoft Windows Administrative Templates, this setting was named
Enable user control over installs, but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-82-2"></a>
## 18.10.82.2: Ensure 'Always install with elevated privileges' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **947**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer:AlwaysInstallElevated
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Installer\Always install with elevated privileges
Note: This Group Policy path is provided by the Group Policy template MSI.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-82-3"></a>
## 18.10.82.3: Ensure 'Prevent Internet Explorer security prompt for Windows Installer scripts' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **949**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer:SafeForScripting
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Installer\Prevent Internet Explorer security prompt for
Windows Installer scripts
Note: This Group Policy path is provided by the Group Policy template MSI.admx/adml
that is included with all versions of the Microsoft Windows Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Disable IE security prompt for Windows Installer scripts, but it was renamed
starting with the Windows 8.0 & Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-83-1"></a>
## 18.10.83.1: Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **952**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableMPR
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Logon Options\Configure the transmission of the user's
password in the content of MPR notifications sent by winlogon.
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WinLogon.admx/adml that is included with the Microsoft Windows 11 version
22H2 Administrative Templates v1.0 (or newer).
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Enable MPR notifications for the system, but it was renamed starting with the
Windows 11 version 22H2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-83-2"></a>
## 18.10.83.2: Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **954**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:DisableAutomat
icRestartSignOn
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Logon Options\Sign-in and lock last interactive user
automatically after a restart
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WinLogon.admx/adml that is included with the Microsoft Windows 8.1 &
Server 2012 R2 Administrative Templates (or newer).
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Sign-in last interactive user automatically after a system-initiated restart, but it
was renamed starting with the Windows 10 version 1903 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-88-1"></a>
## 18.10.88.1: Ensure 'Turn on PowerShell Script Block Logging' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **957**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging:Enable
ScriptBlockLogging
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows PowerShell\Turn on PowerShell Script Block Logging
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template PowerShellExecutionPolicy.admx/adml that is included with the Microsoft
Windows 10 RTM (version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-88-2"></a>
## 18.10.88.2: Ensure 'Turn on PowerShell Transcription' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **959**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription:EnableTrans
cripting
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows PowerShell\Turn on PowerShell Transcription
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template PowerShellExecutionPolicy.admx/adml that is included with the Microsoft
Windows 10 RTM (version 1507) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-1-1"></a>
## 18.10.90.1.1: Ensure 'Allow Basic authentication' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **962**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client:AllowBasic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Client\Allow Basic
authentication
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-1-2"></a>
## 18.10.90.1.2: Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **964**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client:AllowUnencryptedTraffic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Client\Allow unencrypted
traffic
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-1-3"></a>
## 18.10.90.1.3: Ensure 'Disallow Digest authentication' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **966**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client:AllowDigest
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Client\Disallow Digest
authentication
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-2-1"></a>
## 18.10.90.2.1: Ensure 'Allow Basic authentication' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **969**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service:AllowBasic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Service\Allow Basic
authentication
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-2-2"></a>
## 18.10.90.2.2: Ensure 'Allow remote server management through WinRM' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **971**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service:AllowAutoConfig
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Administrative Templates\Windows Components\Windows
Remote Management (WinRM)\WinRM Service\Allow remote server management
through WinRM
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Allow automatic configuration of listeners, but it was renamed starting with the
Windows 8.0 & Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-2-3"></a>
## 18.10.90.2.3: Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **973**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service:AllowUnencryptedTraffi
c
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Service\Allow unencrypted
traffic
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteManagement.admx/adml that is included with all versions of the
Microsoft Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-90-2-4"></a>
## 18.10.90.2.4: Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **975**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service:DisableRunAs
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Management (WinRM)\WinRM Service\Disallow WinRM
from storing RunAs credentials
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsRemoteManagement.admx/adml that is included with the Microsoft
Windows 8.0 & Server 2012 (non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-91-1"></a>
## 18.10.91.1: Ensure 'Allow Remote Shell Access' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **978**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS:AllowRemoteShell
Access
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Remote Shell\Allow Remote Shell Access
Note: This Group Policy path is provided by the Group Policy template
WindowsRemoteShell.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-93-2-1"></a>
## 18.10.93.2.1: Ensure 'Prevent users from modifying settings' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **981**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and
Browser protection:DisallowExploitProtectionOverride
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Security\App and browser protection\Prevent users from
modifying settings
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsDefenderSecurityCenter.admx/adml that is included with the
Microsoft Windows 10 version 1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-94-1-1"></a>
## 18.10.94.1.1: Ensure 'No auto-restart with logged on users for scheduled automatic updates installations' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **984**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU:NoAutoRebootWithLog
gedOnUsers
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Update\Legacy Policies\No auto-restart with logged on
users for scheduled automatic updates installations
Note: This Group Policy path is provided by the Group Policy template
WindowsUpdate.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named No auto-restart for scheduled Automatic Updates installations, but it was
renamed starting with the Windows 7 & Server 2008 R2 Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-94-2-1"></a>
## 18.10.94.2.1: Ensure 'Configure Automatic Updates' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **987**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU:NoAutoUpdate
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Update\Manage end user experience\Configure Automatic
Updates
Note: This Group Policy path is provided by the Group Policy template
WindowsUpdate.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-94-2-2"></a>
## 18.10.94.2.2: Ensure 'Configure Automatic Updates: Scheduled install day' is set to '0 - Every day'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **990**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU:ScheduledInstallDay
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 0 -
Every day:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Update\Manage end user experience\Configure Automatic
Updates: Scheduled install day
Note: This Group Policy path is provided by the Group Policy template
WindowsUpdate.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-94-4-1"></a>
## 18.10.94.4.1: Ensure 'Manage preview builds' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **993**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate:ManagePreviewBuildsPol
icyValue
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Update\Manage updates offered from Windows Update\Manage
preview builds
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsUpdate.admx/adml that is included with the Microsoft Windows 10
version 1709 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-94-4-2"></a>
## 18.10.94.4.2: Ensure 'Select when Quality Updates are received' is set to 'Enabled: 0 days'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **995**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 (DeferQualityUpdates) and 0
(DeferQualityUpdatesPeriodInDays).
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate:DeferQua
lityUpdates
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate:DeferQua
lityUpdatesPeriodInDays
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:0 days:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Windows Update\Manage updates offered from Windows Update\Select
when Quality Updates are received
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WindowsUpdate.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-11-1"></a>
## 18.11.1: Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **999**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet
Settings\WinHttp:DisableWpad
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Checked:
Computer Configuration\Policies\Administrative Templates\Center for Internet
Security (CIS)\Additional Benchmark Settings\Disable HTTP proxy features:
Disable WPAD
Note: This Group Policy path is NOT provided by Microsoft. The Group Policy template
CIS.admx/adml is included with the CIS Microsoft Windows Build Kits published after
January 2026.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-11-2"></a>
## 18.11.2: Ensure 'Disable HTTP proxy features: Disable proxy authentication' is set to 'Enabled: Disable authentication over loopback interfaces' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1001**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 256 or 287.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet
Settings:DisableProxyAuthenticationSchemes
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: Disable authentication over loopback interfaces or Disable all
authentication protocols and loopback authentication:
Computer Configuration\Policies\Administrative Templates\Center for Internet
Security (CIS)\Additional Benchmark Settings\Disable HTTP proxy features:
Disable proxy authentication
Note: This Group Policy path is NOT provided by Microsoft. The Group Policy template
CIS.admx/adml is included with the CIS Microsoft Windows Build Kits published after
January 2026.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
