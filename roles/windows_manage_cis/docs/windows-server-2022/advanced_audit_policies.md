# Windows Server 2022 CIS v5.1.0: advanced audit policies

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-17-1-1"></a>
## 17.1.1: Ensure 'Audit Credential Validation' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **375**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce923f-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Logon\Audit Credential
Validation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-1-2"></a>
## 17.1.2: Ensure 'Audit Kerberos Authentication Service' is set to 'Success and Failure' (DC Only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **377**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9242-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos
Authentication Service
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-1-3"></a>
## 17.1.3: Ensure 'Audit Kerberos Service Ticket Operations' is set to 'Success and Failure' (DC Only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **379**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9240-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos
Service Ticket Operations
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-1"></a>
## 17.2.1: Ensure 'Audit Application Group Management' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **382**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9239-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit
Application Group Management
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-2"></a>
## 17.2.2: Ensure 'Audit Computer Account Management' is set to include 'Success' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **384**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9236-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit Computer
Account Management
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-3"></a>
## 17.2.3: Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **386**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9238-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit
Distribution Group Management
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-4"></a>
## 17.2.4: Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **388**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce923a-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit Other
Account Management Events
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-5"></a>
## 17.2.5: Ensure 'Audit Security Group Management' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **390**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9237-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit Security
Group Management
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-2-6"></a>
## 17.2.6: Ensure 'Audit User Account Management' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **393**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9235-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Account Management\Audit User
Account Management
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-3-1"></a>
## 17.3.1: Ensure 'Audit PNP Activity' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **396**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9248-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit PNP
Activity
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-3-2"></a>
## 17.3.2: Ensure 'Audit Process Creation' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **398**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce922b-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit Process
Creation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-4-1"></a>
## 17.4.1: Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **401**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce923b-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service
Access
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-4-2"></a>
## 17.4.2: Ensure 'Audit Directory Service Changes' is set to include 'Success' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **403**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce923c-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service
Changes
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-1"></a>
## 17.5.1: Ensure 'Audit Account Lockout' is set to include 'Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **406**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9217-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Account Lockout
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-2"></a>
## 17.5.2: Ensure 'Audit Group Membership' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **408**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9249-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Group Membership
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-3"></a>
## 17.5.3: Ensure 'Audit Logoff' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **410**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9216-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logoff
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-4"></a>
## 17.5.4: Ensure 'Audit Logon' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **412**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9215-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logon
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-5"></a>
## 17.5.5: Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **414**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce921c-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Other
Logon/Logoff Events
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-5-6"></a>
## 17.5.6: Ensure 'Audit Special Logon' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **416**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce921b-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Special Logon
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-6-1"></a>
## 17.6.1: Ensure 'Audit Detailed File Share' is set to include 'Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **419**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9244-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Object Access\Audit Detailed File
Share
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-6-2"></a>
## 17.6.2: Ensure 'Audit File Share' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **422**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9224-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Object Access\Audit File Share
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-6-3"></a>
## 17.6.3: Ensure 'Audit Other Object Access Events' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **424**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9227-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Object Access\Audit Other Object
Access Events
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-6-4"></a>
## 17.6.4: Ensure 'Audit Removable Storage' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **426**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9245-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Object Access\Audit Removable
Storage
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-7-1"></a>
## 17.7.1: Ensure 'Audit Audit Policy Change' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **429**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce922f-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Policy Change\Audit Audit Policy
Change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-7-2"></a>
## 17.7.2: Ensure 'Audit Authentication Policy Change' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **431**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9230-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Policy Change\Audit Authentication
Policy Change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-7-3"></a>
## 17.7.3: Ensure 'Audit Authorization Policy Change' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **433**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9231-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Policy Change\Audit Authorization
Policy Change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-7-4"></a>
## 17.7.4: Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **435**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9232-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Policy Change\Audit MPSSVC Rule-
Level Policy Change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-7-5"></a>
## 17.7.5: Ensure 'Audit Other Policy Change Events' is set to include 'Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **438**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9234-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Policy Change\Audit Other Policy
Change Events
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-8-1"></a>
## 17.8.1: Ensure 'Audit Sensitive Privilege Use' is set to 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **441**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9228-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\Privilege Use\Audit Sensitive
Privilege Use
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-9-1"></a>
## 17.9.1: Ensure 'Audit IPsec Driver' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **444**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9213-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\System\Audit IPsec Driver
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-9-2"></a>
## 17.9.2: Ensure 'Audit Other System Events' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **447**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9214-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\System\Audit Other System Events
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-9-3"></a>
## 17.9.3: Ensure 'Audit Security State Change' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **449**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9210-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\System\Audit Security State Change
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-9-4"></a>
## 17.9.4: Ensure 'Audit Security System Extension' is set to include 'Success'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **451**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9211-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Success:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\System\Audit Security System
Extension
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-17-9-5"></a>
## 17.9.5: Ensure 'Audit System Integrity' is set to 'Success and Failure'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **453**.

Implementation: **implemented**.

Handler: `audit_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
OR
To audit the system using auditpol.exe, perform the following and confirm it is set as
prescribed:
auditpol /get /subcategory:"{0cce9212-69ae-11d9-bed3-505054503030}"
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Success and Failure:
Computer Configuration\Policies\Windows Settings\Security Settings\Advanced
Audit Policy Configuration\Audit Policies\System\Audit System Integrity
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
