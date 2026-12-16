# Windows Server 2022 CIS v5.1.0: event log

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-18-10-26-1-1"></a>
## 18.10.26.1.1: Ensure 'Application: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **833**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application:Retention
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Application\Control Event Log behavior when the
log file reaches its maximum size
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.

Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Retain old events, but it was renamed starting with the Windows 8.0 & Server
2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-1-2"></a>
## 18.10.26.1.2: Ensure 'Application: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **835**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 32768.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application:M
axSize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 32,768 or greater:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Application\Specify the maximum log file size
(KB)
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Maximum Log Size (KB), but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-2-1"></a>
## 18.10.26.2.1: Ensure 'Security: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **838**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security:Retention
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Security\Control Event Log behavior when the log
file reaches its maximum size
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.

Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Retain old events, but it was renamed starting with the Windows 8.0 & Server
2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-2-2"></a>
## 18.10.26.2.2: Ensure 'Security: Specify the maximum log file size (KB)' is set to 'Enabled: 196,608 or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **840**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 196608.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security:MaxS
ize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 196,608 or greater:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Security\Specify the maximum log file size (KB)
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Maximum Log Size (KB), but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-3-1"></a>
## 18.10.26.3.1: Ensure 'Setup: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **843**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup:Retention
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Setup\Control Event Log behavior when the log
file reaches its maximum size
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Retain old events, but it was renamed starting with the Windows 8.0 & Server
2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-3-2"></a>
## 18.10.26.3.2: Ensure 'Setup: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **845**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 32768.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup:MaxSize
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 32,768 or greater:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\Setup\Specify the maximum log file size (KB)
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Maximum Log Size (KB), but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-4-1"></a>
## 18.10.26.4.1: Ensure 'System: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **848**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 0.
HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System:Retention
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\System\Control Event Log behavior when the log
file reaches its maximum size
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.

Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Retain old events, but it was renamed starting with the Windows 8.0 & Server
2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-18-10-26-4-2"></a>
## 18.10.26.4.2: Ensure 'System: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **850**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 32768.
HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\EventLog\System:MaxSiz
e
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled: 32,768 or greater:
Computer Configuration\Policies\Administrative Templates\Windows
Components\Event Log Service\System\Specify the maximum log file size (KB)
Note: This Group Policy path is provided by the Group Policy template
EventLog.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
Note #2: In older Microsoft Windows Administrative Templates, this setting was initially
named Maximum Log Size (KB), but it was renamed starting with the Windows 8.0 &
Server 2012 (non-R2) Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
