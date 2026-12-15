# Windows Server 2022 CIS v5.1.0: additional registry

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-19-5-1-1"></a>
## 19.5.1.1: Ensure 'Turn off toast notifications on the lock screen' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1007**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\Windows\CurrentVersion\PushNotifications:NoT
oastApplicationNotificationOnLockScreen
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Start Menu and
Taskbar\Notifications\Turn off toast notifications on the lock screen
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template WPN.admx/adml that is included with the Microsoft Windows 8.0 & Server 2012
(non-R2) Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-6-6-1-1"></a>
## 19.6.6.1.1: Ensure 'Turn off Help Experience Improvement Program' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **1011**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\Assistance\Client\1.0:NoImplicitFeedback
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\System\Internet
Communication Management\Internet Communication Settings\Turn off Help
Experience Improvement Program
Note: This Group Policy path is provided by the Group Policy template
HelpAndSupport.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-5-1"></a>
## 19.7.5.1: Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1015**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKU\[USER
SID]\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments:SaveZoneI
nformation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
User Configuration\Policies\Administrative Templates\Windows
Components\Attachment Manager\Do not preserve zone information in file
attachments
Note: This Group Policy path is provided by the Group Policy template
AttachmentManager.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-5-2"></a>
## 19.7.5.2: Ensure 'Notify antivirus programs when opening attachments' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1017**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 3.
HKU\[USER
SID]\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments:ScanWithA
ntiVirus
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows
Components\Attachment Manager\Notify antivirus programs when opening
attachments
Note: This Group Policy path is provided by the Group Policy template
AttachmentManager.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-8-1"></a>
## 19.7.8.1: Ensure 'Configure Windows spotlight on lock screen' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1020**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKU\[USER
SID]\Software\Policies\Microsoft\Windows\CloudContent:ConfigureWindowsSpotlig
ht
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
User Configuration\Policies\Administrative Templates\Windows Components\Cloud
Content\Configure Windows spotlight on lock screen
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-8-2"></a>
## 19.7.8.2: Ensure 'Do not suggest third-party content in Windows spotlight' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1022**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\Windows\CloudContent:DisableThirdPartySugges
tions
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows Components\Cloud
Content\Do not suggest third-party content in Windows spotlight
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-8-3"></a>
## 19.7.8.3: Ensure 'Do not use diagnostic data for tailored experiences' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **1024**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\Windows\CloudContent:DisableTailoredExperien
cesWithDiagnosticData
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows Components\Cloud
Content\Do not use diagnostic data for tailored experiences
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 10
version 1703 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-8-4"></a>
## 19.7.8.4: Ensure 'Turn off all Windows spotlight features' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **1026**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\Windows\CloudContent:DisableWindowsSpotlight
Features
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows Components\Cloud
Content\Turn off all Windows spotlight features
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 10
version 1607 & Server 2016 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-8-5"></a>
## 19.7.8.5: Ensure 'Turn off Spotlight collection on Desktop' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1028**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location:
HKU\[USER
SID]\SOFTWARE\Policies\Microsoft\Windows\CloudContent:DisableSpotlightCollect
ionOnDesktop
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows Components\Cloud
Content\Turn off Spotlight collection on Desktop
Note: This Group Policy path may not exist by default. It is provided by the Group Policy
template CloudContent.admx/adml that is included with the Microsoft Windows 11
version 21H2 Administrative Templates (or newer).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-26-1"></a>
## 19.7.26.1: Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **1034**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer:NoInplaceSha
ring
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows
Components\Network Sharing\Prevent users from sharing files within their
profile.
Note: This Group Policy path is provided by the Group Policy template
Sharing.admx/adml that is included with all versions of the Microsoft Windows
Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-19-7-46-2-1"></a>
## 19.7.46.2.1: Ensure 'Prevent Codec Download' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **1041**.

Implementation: **automation_pending**.

Automation boundary: User Configuration requires the intended user population and user GPO scope; changing the WinRM service account HKCU cannot enforce policy for those users.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKU\[USER
SID]\Software\Policies\Microsoft\WindowsMediaPlayer:PreventCodecDownload
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
User Configuration\Policies\Administrative Templates\Windows
Components\Windows Media Player\Playback\Prevent Codec Download
Note: This Group Policy path is provided by the Group Policy template
WindowsMediaPlayer.admx/adml that is included with all versions of the Microsoft
Windows Administrative Templates.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
