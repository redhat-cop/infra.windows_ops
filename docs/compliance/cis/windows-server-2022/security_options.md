# Windows Server 2022 CIS v5.1.0: security options

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-2-3-1-1"></a>
## 2.3.1.1: Ensure 'Accounts: Guest account status' is set to 'Disabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **163**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Accounts: Guest account status
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-1-2"></a>
## 2.3.1.2: Ensure 'Accounts: Limit local account use of blank passwords to console logon only' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **165**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:LimitBlankPasswordUse
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Accounts: Limit local account use of blank
passwords to console logon only
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-1-3"></a>
## 2.3.1.3: Configure 'Accounts: Rename administrator account'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **167**.

Implementation: **manual_decision**.

Automation boundary: The replacement account name requires an organization-approved naming decision and coordination of dependent tasks and credentials. The role cannot choose that identity safely.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Accounts: Rename administrator account
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-1-4"></a>
## 2.3.1.4: Configure 'Accounts: Rename guest account'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **169**.

Implementation: **manual_decision**.

Automation boundary: The replacement account name requires an organization-approved naming decision and coordination of dependent tasks and credentials. The role cannot choose that identity safely.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Accounts: Rename guest account
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-2-1"></a>
## 2.3.2.1: Ensure 'Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **172**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.

HKLM\SYSTEM\CurrentControlSet\Control\Lsa:SCENoApplyLegacyAuditPolicy
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Audit: Force audit policy subcategory settings
(Windows Vista or later) to override audit policy category settings
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-2-2"></a>
## 2.3.2.2: Ensure 'Audit: Shut down system immediately if unable to log security audits' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **174**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:CrashOnAuditFail
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Audit: Shut down system immediately if unable to
log security audits
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-4-1"></a>
## 2.3.4.1: Ensure 'Devices: Prevent users from installing printer drivers' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **177**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print
Services\Servers:AddPrinterDrivers
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Devices: Prevent users from installing printer
drivers
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-5-1"></a>
## 2.3.5.1: Ensure 'Domain controller: Allow server operators to schedule tasks' is set to 'Disabled' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **180**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:SubmitControl
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain controller: Allow server operators to
schedule tasks
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-5-2"></a>
## 2.3.5.2: Ensure 'Domain controller: Allow vulnerable Netlogon secure channel connections' is set to 'Not Configured' (DC Only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **182**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location and
when set properly a REG_SZ value of does not exist.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:Vuln
erableChannelAllowList
Note: If this policy is set as prescribed, the registry key
vulnerablechannelallowlist, will not be present in the above registry location.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Not
Configured:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain controller: Allow vulnerable Netlogon secure
channel connections
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-5-3"></a>
## 2.3.5.3: Ensure 'Domain controller: LDAP server channel binding token requirements' is set to 'Always' (DC Only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **184**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters:LdapEnforceChannelBind
ing
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Always:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain controller: LDAP server channel binding
token requirements
Note: This Group Policy path requires the installation of the March 2020 (or later)
Windows security update. With that update, Microsoft added this setting to the built-in
OS security template.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-5-4"></a>
## 2.3.5.4: Ensure 'Domain controller: LDAP server signing requirements' is set to 'Require signing' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **187**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters:LDAPServerIntegrity
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Require signing:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain controller: LDAP server signing requirements
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-5-5"></a>
## 2.3.5.5: Ensure 'Domain controller: Refuse machine account password changes' is set to 'Disabled' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **190**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:RefusePasswordChan
ge
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain controller: Refuse machine account password
changes
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-1"></a>
## 2.3.6.1: Ensure 'Domain member: Digitally encrypt or sign secure channel data (always)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **193**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:RequireSignOrSeal
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Digitally encrypt or sign secure
channel data (always)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-2"></a>
## 2.3.6.2: Ensure 'Domain member: Digitally encrypt secure channel data (when possible)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **195**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:SealSecureChannel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Digitally encrypt secure channel
data (when possible)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-3"></a>
## 2.3.6.3: Ensure 'Domain member: Digitally sign secure channel data (when possible)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **197**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:SignSecureChannel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Digitally sign secure channel data
(when possible)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-4"></a>
## 2.3.6.4: Ensure 'Domain member: Disable machine account password changes' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **199**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:DisablePasswordCha
nge
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Disable machine account password
changes
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-5"></a>
## 2.3.6.5: Ensure 'Domain member: Maximum machine account password age' is set to '30 or fewer days, but not 0'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **201**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 30 or less, but not 0

HKLM\System\CurrentControlSet\Services\Netlogon\Parameters:MaximumPasswordAge
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 30 or
fewer days, but not 0:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Maximum machine account password age
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-6-6"></a>
## 2.3.6.6: Ensure 'Domain member: Require strong (Windows 2000 or later) session key' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **203**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:RequireStrongKey
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Domain member: Require strong (Windows 2000 or
later) session key
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-1"></a>
## 2.3.7.1: Ensure 'Interactive logon: Do not require CTRL+ALT+DEL' is set to 'Disabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **206**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:DisableCAD
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Do not require CTRL+ALT+DEL
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-2"></a>
## 2.3.7.2: Ensure 'Interactive logon: Don't display last signed-in' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **208**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:DontDisplayLas
tUserName
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Don't display last signed-in
Note: In older versions of Microsoft Windows, this setting was named Interactive logon:
Do not display last user name, but it was renamed starting with Windows Server 2019.
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-3"></a>
## 2.3.7.3: Ensure 'Interactive logon: Machine inactivity limit' is set to '900 or fewer second(s), but not 0'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **210**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 900 or less, but not 0
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:
InactivityTimeoutSecs
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 900 or
fewer seconds, but not 0:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Machine inactivity limit
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-4"></a>
## 2.3.7.4: Configure 'Interactive logon: Message text for users attempting to log on'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **212**.

Implementation: **manual_decision**.

Automation boundary: Approved legal notice wording is organization-specific. The role cannot invent a legal banner or infer approval from nonempty text.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of text.

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:
LegalNoticeText
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to a
value that is consistent with the security and operational requirements of your
organization:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Message text for users
attempting to log on
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-5"></a>
## 2.3.7.5: Configure 'Interactive logon: Message title for users attempting to log on'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **214**.

Implementation: **manual_decision**.

Automation boundary: Approved legal notice wording is organization-specific. The role cannot invent a legal banner or infer approval from nonempty text.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of text.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:
LegalNoticeCaption
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to a
value that is consistent with the security and operational requirements of your
organization:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Message title for users
attempting to log on
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-6"></a>
## 2.3.7.6: Ensure 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)' is set to '4 or fewer logon(s)' (MS only)

Profiles: Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **216**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location:

HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows
NT\CurrentVersion\Winlogon:CachedLogonsCount
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 4 or
fewer logon(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Number of previous logons to
cache (in case domain controller is not available)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-7"></a>
## 2.3.7.7: Ensure 'Interactive logon: Prompt user to change password before expiration' is set to 'between 5 and 14 days'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **218**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value between 5 and 14.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows
NT\CurrentVersion\Winlogon:PasswordExpiryWarning
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to a value
between 5 and 14 days:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Prompt user to change password
before expiration
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-8"></a>
## 2.3.7.8: Ensure 'Interactive logon: Require Domain Controller Authentication to unlock workstation' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **220**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon:ForceUnlockLogon
```

Remediation (pinned source):

```text
To implement the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Require Domain Controller
Authentication to unlock workstation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-7-9"></a>
## 2.3.7.9: Ensure 'Interactive logon: Smart card removal behavior' is set to 'Lock Workstation' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **222**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of 1, 2, or 3.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows
NT\CurrentVersion\Winlogon:ScRemoveOption
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Lock
Workstation, Force Logoff or Disconnect if a Remote Desktop Services
session:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Interactive logon: Smart card removal behavior
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-8-1"></a>
## 2.3.8.1: Ensure 'Microsoft network client: Digitally sign communications (always)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **225**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.

HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters:RequireSe
curitySignature
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network client: Digitally sign
communications (always)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-8-2"></a>
## 2.3.8.2: Ensure 'Microsoft network client: Send unencrypted password to third-party SMB servers' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **227**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters:EnablePla
inTextPassword
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network client: Send unencrypted password
to third-party SMB servers
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-9-1"></a>
## 2.3.9.1: Ensure 'Microsoft network server: Amount of idle time required before suspending session' is set to '15 or fewer minute(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **230**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 15 or less.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:
AutoDisconnect
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 15 or
fewer minute(s):

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network server: Amount of idle time
required before suspending session
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-9-2"></a>
## 2.3.9.2: Ensure 'Microsoft network server: Digitally sign communications (always)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **232**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:RequireSecurit
ySignature
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network server: Digitally sign
communications (always)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-9-3"></a>
## 2.3.9.3: Ensure 'Microsoft network server: Disconnect clients when logon hours expire' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **234**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:enableforcedlo
goff
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network server: Disconnect clients when
logon hours expire
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-9-4"></a>
## 2.3.9.4: Ensure 'Microsoft network server: Server SPN target name validation level' is set to 'Accept if provided by client' or higher (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **236**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 or 2.
HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:SMBServerNameH
ardeningLevel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Accept
if provided by client or Required from client:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Microsoft network server: Server SPN target name
validation level
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-1"></a>
## 2.3.10.1: Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **239**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Allow anonymous SID/Name
translation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-2"></a>
## 2.3.10.2: Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **241**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:RestrictAnonymousSAM
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Do not allow anonymous enumeration
of SAM accounts
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-3"></a>
## 2.3.10.3: Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **243**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:RestrictAnonymous
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Do not allow anonymous enumeration
of SAM accounts and shares
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-4"></a>
## 2.3.10.4: Ensure 'Network access: Do not allow storage of passwords and credentials for network authentication' is set to 'Enabled'

Profiles: Level 2 - Domain Controller, Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **245**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.

HKLM\SYSTEM\CurrentControlSet\Control\Lsa:DisableDomainCreds
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Do not allow storage of passwords
and credentials for network authentication
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-5"></a>
## 2.3.10.5: Ensure 'Network access: Let Everyone permissions apply to anonymous users' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **247**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:EveryoneIncludesAnonymous
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Let Everyone permissions apply to
anonymous users
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-6"></a>
## 2.3.10.6: Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **249**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_MULTI_SZ value of LSARPC,NETLOGON,SAMR.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:
NullSessionPipes
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Named Pipes that can be accessed
anonymously
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-7"></a>
## 2.3.10.7: Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **251**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_MULTI_SZ value of blank (i.e. None) or BROWSER (when the legacy Computer
Browser service is enabled).
HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:NullSessionPip
es
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Named Pipes that can be accessed
anonymously
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-8"></a>
## 2.3.10.8: Ensure 'Network access: Remotely accessible registry paths' is configured

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **253**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_MULTI_SZ value of
System\CurrentControlSet\Control\ProductOptions,System\CurrentControlS
et\Control\Server Applications,Software\Microsoft\Windows
NT\CurrentVersion.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\
AllowedExactPaths:Machine
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to:
System\CurrentControlSet\Control\ProductOptions
System\CurrentControlSet\Control\Server Applications
Software\Microsoft\Windows NT\CurrentVersion
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Remotely accessible registry paths
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-9"></a>
## 2.3.10.9: Ensure 'Network access: Remotely accessible registry paths and sub-paths' is configured

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **255**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_MULTI_SZ value of
System\CurrentControlSet\Control\Print\Printers,System\CurrentControlS
et\Services\Eventlog,Software\Microsoft\OLAP
Server,Software\Microsoft\Windows
NT\CurrentVersion\Print,Software\Microsoft\Windows
NT\CurrentVersion\Windows,System\CurrentControlSet\Control\ContentInde
x,System\CurrentControlSet\Control\Terminal
Server,System\CurrentControlSet\Control\Terminal
Server\UserConfig,System\CurrentControlSet\Control\Terminal
Server\DefaultUserConfiguration,Software\Microsoft\Windows
NT\CurrentVersion\Perflib,System\CurrentControlSet\Services\SysmonLog,
System\CurrentControlSet\Services\CertSvc,System\CurrentControlSet\Ser
vices\WINS.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\
AllowedPaths:Machine
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to:
System\CurrentControlSet\Control\Print\Printers
System\CurrentControlSet\Services\Eventlog Software\Microsoft\OLAP
Server Software\Microsoft\Windows NT\CurrentVersion\Print
Software\Microsoft\Windows NT\CurrentVersion\Windows
System\CurrentControlSet\Control\ContentIndex
System\CurrentControlSet\Control\Terminal Server
System\CurrentControlSet\Control\Terminal Server\UserConfig
System\CurrentControlSet\Control\Terminal
Server\DefaultUserConfiguration Software\Microsoft\Windows
NT\CurrentVersion\Perflib System\CurrentControlSet\Services\SysmonLog
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Remotely accessible registry paths
and sub-paths
When a server holds the Active Directory Certificate Services Role with Certification
Authority Role Service, the above list should also include:
System\CurrentControlSet\Services\CertSvc.
When a server has the WINS Server Feature installed, the above list should also
include:
System\CurrentControlSet\Services\WINS
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-10"></a>
## 2.3.10.10: Ensure 'Network access: Restrict anonymous access to Named Pipes and Shares' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **258**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:RestrictNullSe
ssAccess
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Restrict anonymous access to Named
Pipes and Shares
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-11"></a>
## 2.3.10.11: Ensure 'Network access: Restrict clients allowed to make remote calls to SAM' is set to 'Administrators: Remote Access: Allow' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **260**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_SZ value of O:BAG:BAD:(A;;RC;;;BA).

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa:restrictremotesam
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Administrators: Remote Access: Allow:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Restrict clients allowed to make
remote calls to SAM
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-12"></a>
## 2.3.10.12: Ensure 'Network access: Shares that can be accessed anonymously' is set to 'None'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **262**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_MULTI_SZ value that is blank i.e. no value in key.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters:
NullSessionShares
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
<blank> (i.e. None):
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Shares that can be accessed
anonymously
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-10-13"></a>
## 2.3.10.13: Ensure 'Network access: Sharing and security model for local accounts' is set to 'Classic - local users authenticate as themselves'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **264**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.

HKLM\SYSTEM\CurrentControlSet\Control\Lsa:ForceGuest
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Classic - local users authenticate as themselves:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network access: Sharing and security model for
local accounts
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-1"></a>
## 2.3.11.1: Ensure 'Network security: Allow Local System to use computer identity for NTLM' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **267**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:UseMachineId
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Allow Local System to use
computer identity for NTLM
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-2"></a>
## 2.3.11.2: Ensure 'Network security: Allow LocalSystem NULL session fallback' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **269**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0:AllowNullSessionFallback
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Allow LocalSystem NULL session
fallback
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-3"></a>
## 2.3.11.3: Ensure 'Network Security: Allow PKU2U authentication requests to this computer to use online identities' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **271**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u:AllowOnlineID
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network Security: Allow PKU2U authentication
requests to this computer to use online identities
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-4"></a>
## 2.3.11.4: Ensure 'Network security: Configure encryption types allowed for Kerberos' is set to 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **273**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2147483640.
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\
Kerberos\Parameters:SupportedEncryptionTypes
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Configure encryption types
allowed for Kerberos
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-5"></a>
## 2.3.11.5: Ensure 'Network security: Do not store LAN Manager hash value on next password change' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **275**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa:NoLMHash
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Do not store LAN Manager hash
value on next password change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-6"></a>
## 2.3.11.6: Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Manual**. Physical PDF page: **277**.

Implementation: **source_manual**.

Automation boundary: Publisher-designated manual assessment; verify the OS policy support and effective configuration using the documented audit procedure. The role does not infer compliance from a registry declaration.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled.

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Force logoff when logon hours
expire
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-7"></a>
## 2.3.11.7: Ensure 'Network security: LAN Manager authentication level' is set to 'Send NTLMv2 response only. Refuse LM & NTLM'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **279**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 5.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa:LmCompatibilityLevel
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to: Send
NTLMv2 response only. Refuse LM & NTLM:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: LAN Manager authentication level
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-8"></a>
## 2.3.11.8: Ensure 'Network security: LDAP client signing requirements' is set to 'Negotiate signing' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **282**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 or 2.

HKLM\SYSTEM\CurrentControlSet\Services\LDAP:LDAPClientIntegrity
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Negotiate signing or Require signing:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: LDAP client signing requirements
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-9"></a>
## 2.3.11.9: Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **284**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 537395200.

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0:NTLMMinClientS
ec
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Require NTLMv2 session security, Require 128-bit encryption:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Minimum session security for NTLM
SSP based (including secure RPC) clients
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-10"></a>
## 2.3.11.10: Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) servers' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **286**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 537395200.

HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0:NTLMMinServerS
ec
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Require NTLMv2 session security, Require 128-bit encryption:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Minimum session security for NTLM
SSP based (including secure RPC) servers
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-11"></a>
## 2.3.11.11: Ensure 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic' is set to 'Enable auditing for all accounts'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **288**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 2.
HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0:AuditReceivingNTLMTraffic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Enable
auditing for all accounts:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Restrict NTLM: Audit Incoming
NTLM Traffic
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-12"></a>
## 2.3.11.12: Ensure 'Network security: Restrict NTLM: Audit NTLM authentication in this domain' is set to 'Enable all' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **290**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 7.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters:Audi
tNTLMInDomain
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Enable
all:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Restrict NTLM: Audit NTLM
authentication in this domain
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-11-13"></a>
## 2.3.11.13: Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **292**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 or 2.

HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0:RestrictSendingNTLMTraffic
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Audit
all or Deny All:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Network security: Restrict NTLM: Outgoing NTLM
traffic to remote servers
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-13-1"></a>
## 2.3.13.1: Ensure 'Shutdown: Allow system to be shut down without having to log on' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **295**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:ShutdownWithou
tLogon
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\Shutdown: Allow system to be shut down without
having to log on
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-15-1"></a>
## 2.3.15.1: Ensure 'System objects: Require case insensitivity for non-Windows subsystems' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **298**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Session
Manager\Kernel:ObCaseInsensitive
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\System objects: Require case insensitivity for non-
Windows subsystems
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-15-2"></a>
## 2.3.15.2: Ensure 'System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **300**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SYSTEM\CurrentControlSet\Control\Session Manager:ProtectionMode
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\System objects: Strengthen default permissions of
internal system objects (e.g. Symbolic Links)
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-1"></a>
## 2.3.17.1: Ensure 'User Account Control: Admin Approval Mode for the Built-in Administrator account' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **303**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:FilterAdminist
ratorToken
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Admin Approval Mode for the
Built-in Administrator account
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-2"></a>
## 2.3.17.2: Ensure 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode' is set to 'Prompt for consent on the secure desktop' or higher

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **305**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1 or2.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:ConsentPromptB
ehaviorAdmin
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to Prompt
for consent on the secure desktop or Prompt for credentials on the
secure desktop:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Behavior of the elevation
prompt for administrators in Admin Approval Mode
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-3"></a>
## 2.3.17.3: Ensure 'User Account Control: Behavior of the elevation prompt for standard users' is set to 'Automatically deny elevation requests'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **307**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 0.

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:ConsentPromptB
ehaviorUser
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Automatically deny elevation requests:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Behavior of the elevation
prompt for standard users
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-4"></a>
## 2.3.17.4: Ensure 'User Account Control: Detect application installations and prompt for elevation' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **309**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableInstalle
rDetection
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Detect application
installations and prompt for elevation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-5"></a>
## 2.3.17.5: Ensure 'User Account Control: Only elevate UIAccess applications that are installed in secure locations' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **311**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableSecureUI
APaths
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Only elevate UIAccess
applications that are installed in secure locations
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-6"></a>
## 2.3.17.6: Ensure 'User Account Control: Run all administrators in Admin Approval Mode' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **313**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableLUA
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Run all administrators in
Admin Approval Mode
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-7"></a>
## 2.3.17.7: Ensure 'User Account Control: Switch to the secure desktop when prompting for elevation' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **315**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:PromptOnSecure
Desktop
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Switch to the secure desktop
when prompting for elevation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-3-17-8"></a>
## 2.3.17.8: Ensure 'User Account Control: Virtualize file and registry write failures to per-user locations' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **317**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System:EnableVirtuali
zation
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\Security Options\User Account Control: Virtualize file and registry
write failures to per-user locations
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
