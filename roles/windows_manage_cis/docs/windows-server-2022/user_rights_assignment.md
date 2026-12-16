# Windows Server 2022 CIS v5.1.0: user rights assignment

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-2-2-1"></a>
## 2.2.1: Ensure 'Access Credential Manager as a trusted caller' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **64**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Access Credential Manager as a trusted caller
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-2"></a>
## 2.2.2: Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **66**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Access this computer from the network
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-3"></a>
## 2.2.3: Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **69**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, Authenticated Users:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Access this computer from the network
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-4"></a>
## 2.2.4: Ensure 'Act as part of the operating system' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **71**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Act as part of the operating system
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-5"></a>
## 2.2.5: Ensure 'Add workstations to domain' is set to 'Administrators' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **73**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Add workstations to domain
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-6"></a>
## 2.2.6: Ensure 'Adjust memory quotas for a process' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **75**.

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
Administrators, LOCAL SERVICE, NETWORK SERVICE:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Adjust memory quotas for a process
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-7"></a>
## 2.2.7: Ensure 'Allow log on locally' is set to 'Administrators, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **77**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, ENTERPRISE DOMAIN CONTROLLERS:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Allow log on locally
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-8"></a>
## 2.2.8: Ensure 'Allow log on locally' is set to 'Administrators' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **79**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Allow log on locally
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-9"></a>
## 2.2.9: Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **81**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Allow log on through Remote Desktop Services
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-10"></a>
## 2.2.10: Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **83**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, Remote Desktop Users:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Allow log on through Remote Desktop Services
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-11"></a>
## 2.2.11: Ensure 'Back up files and directories' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **85**.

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
Administrators.
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Back up files and directories
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-12"></a>
## 2.2.12: Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **87**.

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
Administrators, LOCAL SERVICE:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Change the system time
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-13"></a>
## 2.2.13: Ensure 'Create a pagefile' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **90**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create a pagefile
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-14"></a>
## 2.2.14: Ensure 'Create a token object' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **92**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create a token object
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-15"></a>
## 2.2.15: Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **94**.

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
Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create global objects
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-16"></a>
## 2.2.16: Ensure 'Create permanent shared objects' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **96**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create permanent shared objects
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-17"></a>
## 2.2.17: Ensure 'Create symbolic links' is set to 'Administrators' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **98**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To implement the recommended configuration state, configure the following UI path to
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create symbolic links
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-18"></a>
## 2.2.18: Ensure 'Create symbolic links' is set to 'Administrators, NT VIRTUAL MACHINE\Virtual Machines' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **100**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To implement the recommended configuration state, configure the following UI path to
Administrators and (when the Hyper-V Role is installed) NT VIRTUAL
MACHINE\Virtual Machines:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Create symbolic links
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-19"></a>
## 2.2.19: Ensure 'Debug programs' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **102**.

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
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Debug programs
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-20"></a>
## 2.2.20: Ensure 'Deny access to this computer from the network' to include 'Guests' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **104**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
include Guests:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny access to this computer from the network
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-21"></a>
## 2.2.21: Ensure 'Deny access to this computer from the network' to include 'Guests, Local account and member of Administrators group' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **106**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
include Guests, Local account and member of Administrators group:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny access to this computer from the network
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-22"></a>
## 2.2.22: Ensure 'Deny log on as a batch job' to include 'Guests'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **108**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Guests:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny log on as a batch job
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-23"></a>
## 2.2.23: Ensure 'Deny log on as a service' to include 'Guests'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **110**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Guests:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny log on as a service
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-24"></a>
## 2.2.24: Ensure 'Deny log on locally' to include 'Guests'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **112**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to include
Guests:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny log on locally
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-25"></a>
## 2.2.25: Ensure 'Deny log on through Remote Desktop Services' to include 'Guests' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **114**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
include Guests:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny log on through Remote Desktop Services
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-26"></a>
## 2.2.26: Ensure 'Deny log on through Remote Desktop Services' is set to 'Guests, Local account' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **116**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Guests, Local account:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Deny log on through Remote Desktop Services
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-27"></a>
## 2.2.27: Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **118**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Enable computer and user accounts to be
trusted for delegation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-28"></a>
## 2.2.28: Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **120**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
No One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Enable computer and user accounts to be
trusted for delegation
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-29"></a>
## 2.2.29: Ensure 'Force shutdown from a remote system' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **122**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Force shutdown from a remote system
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-30"></a>
## 2.2.30: Ensure 'Generate security audits' is set to 'LOCAL SERVICE, NETWORK SERVICE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **124**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to LOCAL
SERVICE, NETWORK SERVICE:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Generate security audits
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-31"></a>
## 2.2.31: Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **126**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Impersonate a client after authentication
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-32"></a>
## 2.2.32: Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **128**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE and (when the
Web Server (IIS) Role with Web Services Role Service is installed) IIS_IUSRS:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Impersonate a client after authentication
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-33"></a>
## 2.2.33: Ensure 'Increase scheduling priority' is set to 'Administrators, Window Manager\Window Manager Group'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **130**.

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
Administrators, Window Manager\Window Manager Group:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Increase scheduling priority
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-34"></a>
## 2.2.34: Ensure 'Load and unload device drivers' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **132**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Load and unload device drivers
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-35"></a>
## 2.2.35: Ensure 'Lock pages in memory' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **134**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Lock pages in memory
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-36"></a>
## 2.2.36: Ensure 'Log on as a batch job' is set to 'Administrators' (DC Only)

Profiles: Level 2 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **136**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Administrators:
Computer Configuration\Windows Settings\Security Settings\Local Policies\User
Rights Assignment\Log on as a batch job
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-37"></a>
## 2.2.37: Ensure 'Manage auditing and security log' is set to 'Administrators' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **138**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Manage auditing and security log
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-38"></a>
## 2.2.38: Ensure 'Manage auditing and security log' is set to 'Administrators' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **140**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, configure the following UI path to
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Manage auditing and security log
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-39"></a>
## 2.2.39: Ensure 'Modify an object label' is set to 'No One'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **142**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Modify an object label
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-40"></a>
## 2.2.40: Ensure 'Modify firmware environment values' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **144**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Modify firmware environment values
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-41"></a>
## 2.2.41: Ensure 'Perform volume maintenance tasks' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **146**.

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
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Perform volume maintenance tasks
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-42"></a>
## 2.2.42: Ensure 'Profile single process' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **148**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Profile single process
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-43"></a>
## 2.2.43: Ensure 'Profile system performance' is set to 'Administrators, NT SERVICE\WdiServiceHost'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **150**.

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
Administrators, NT SERVICE\WdiServiceHost:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Profile system performance
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-44"></a>
## 2.2.44: Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **152**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to LOCAL
SERVICE, NETWORK SERVICE:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Replace a process level token
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-45"></a>
## 2.2.45: Ensure 'Restore files and directories' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **154**.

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
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Restore files and directories
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-46"></a>
## 2.2.46: Ensure 'Shut down the system' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **156**.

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
Administrators:

Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Shut down the system
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-47"></a>
## 2.2.47: Ensure 'Synchronize directory service data' is set to 'No One' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **158**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to No
One:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Synchronize directory service data
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-2-2-48"></a>
## 2.2.48: Ensure 'Take ownership of files or other objects' is set to 'Administrators'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **160**.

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
Administrators:
Computer Configuration\Policies\Windows Settings\Security Settings\Local
Policies\User Rights Assignment\Take ownership of files or other objects
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
