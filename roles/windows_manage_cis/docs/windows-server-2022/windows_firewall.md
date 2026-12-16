# Windows Server 2022 CIS v5.1.0: windows firewall

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-9-1-1"></a>
## 9.1.1: Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **325**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile:EnableFirewall
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to On
(recommended):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain
Profile\Firewall state
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-2"></a>
## 9.1.2: Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **327**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile:DefaultInbound
Action
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Block
(default):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain Profile\Inbound
connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-3"></a>
## 9.1.3: Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **329**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile:DisableNotific
ations
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain
Profile\Settings Customize\Display a notification
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-4"></a>
## 9.1.4: Ensure 'Windows Firewall: Domain: Logging: Name' is configured

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **331**.

Implementation: **manual_decision**.

Automation boundary: The source requires an organization-defined firewall log path. The role cannot infer the approved storage destination, access controls, retention and capacity from a nonempty registry string; the policy owner must verify the chosen path and logging evidence.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of <path>\<filename>.log. Where <path> is the location and <file> is
the log name specified by the organization.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging:LogFil
ePath
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
<path>\<file name>.log:
Where <path> is the location and <file> is the log name specified by the organization.
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging
Customize\Name
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-5"></a>
## 9.1.5: Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **333**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 16384.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\
Logging:LogFileSize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 16,384
KB or greater:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging
Customize\Size limit (KB)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-6"></a>
## 9.1.6: Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **335**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging:LogDro
ppedPackets
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging
Customize\Log dropped packets
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-1-7"></a>
## 9.1.7: Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **337**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging:LogSuc
cessfulConnections
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging
Customize\Log successful connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-1"></a>
## 9.2.1: Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **340**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile:EnableFirewal
l
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to On
(recommended):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Firewall state
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-2"></a>
## 9.2.2: Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **342**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile:DefaultInboun
dAction
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Block
(default):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Inbound connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-3"></a>
## 9.2.3: Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **344**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile:DisableNotifi
cations
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Settings Customize\Display a notification
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-4"></a>
## 9.2.4: Ensure 'Windows Firewall: Private: Logging: Name' is configured

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **346**.

Implementation: **manual_decision**.

Automation boundary: The source requires an organization-defined firewall log path. The role cannot infer the approved storage destination, access controls, retention and capacity from a nonempty registry string; the policy owner must verify the chosen path and logging evidence.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of <path>\<filename>.log. Where <path> is the location and <file> is
the log name specified by the organization.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging:LogFi
lePath
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
<path>\<file name>.log:
Where <path> is the location and <file> is the log name specified by the organization.
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Logging Customize\Name
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-5"></a>
## 9.2.5: Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **348**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 16384.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile
\Logging:LogFileSize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 16,384
KB or greater:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Logging Customize\Size limit (KB)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-6"></a>
## 9.2.6: Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **350**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging:LogDr
oppedPackets
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Logging Customize\Log dropped packets
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-2-7"></a>
## 9.2.7: Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **352**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging:LogSu
ccessfulConnections
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Private
Profile\Logging Customize\Log successful connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-1"></a>
## 9.3.1: Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **355**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile:EnableFirewall
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to On
(recommended):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public
Profile\Firewall state
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-2"></a>
## 9.3.2: Ensure 'Windows Firewall: Public: Inbound connections' is set to 'Block (default)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **357**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile:DefaultInbound
Action
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Block
(default):
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public Profile\Inbound
connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-3"></a>
## 9.3.3: Ensure 'Windows Firewall: Public: Settings: Display a notification' is set to 'No'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **359**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile:DisableNotific
ations
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 'No':
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public
Profile\Settings Customize\Display a notification
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-4"></a>
## 9.3.4: Ensure 'Windows Firewall: Public: Settings: Apply local firewall rules' is set to 'No'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **361**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile:AllowLocalPoli
cyMerge
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public
Profile\Settings Customize\Apply local firewall rules
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-5"></a>
## 9.3.5: Ensure 'Windows Firewall: Public: Settings: Apply local connection security rules' is set to 'No'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **363**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile:AllowLocalIPse
cPolicyMerge
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public
Profile\Settings Customize\Apply local connection security rules
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-6"></a>
## 9.3.6: Ensure 'Windows Firewall: Public: Logging: Name' is configured

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **365**.

Implementation: **manual_decision**.

Automation boundary: The source requires an organization-defined firewall log path. The role cannot infer the approved storage destination, access controls, retention and capacity from a nonempty registry string; the policy owner must verify the chosen path and logging evidence.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of <path>\<filename>.log. Where <path> is the location and <file> is
the log name specified by the organization.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging:LogFil
ePath
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
<path>\<file name>.log:
Where <path> is the location and <file> is the log name specified by the organization.
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging
Customize\Name
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-7"></a>
## 9.3.7: Ensure 'Windows Firewall: Public: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **367**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 16384.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\
Logging:LogFileSize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 16,384
KB or greater:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging
Customize\Size limit (KB)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-8"></a>
## 9.3.8: Ensure 'Windows Firewall: Public: Logging: Log dropped packets' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **369**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging:LogDro
ppedPackets
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging
Customize\Log dropped packets
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-9-3-9"></a>
## 9.3.9: Ensure 'Windows Firewall: Public: Logging: Log successful connections' is set to 'Yes'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **371**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging:LogSuc
cessfulConnections
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Yes:
Computer Configuration\Policies\Windows Settings\Security Settings\Windows
Defender Firewall with Advanced Security\Windows Defender Firewall with
Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging
Customize\Log successful connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
