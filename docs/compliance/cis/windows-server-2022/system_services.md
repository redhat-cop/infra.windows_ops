# Windows Server 2022 CIS v5.1.0: system services

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-5-1"></a>
## 5.1: Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (DC only)

Profiles: Level 1 - Domain Controller. Source assessment: **Automated**. Physical PDF page: **320**.

Implementation: **outside_supported_profile**.

Automation boundary: Domain Controller only recommendation; the 2022 Member Server executor rejects this profile. Assess and remediate through the owning domain or platform team.

Owner: Windows/domain policy administrator; obtain application-owner approval for access, network or service changes. Record the operator, target, benchmark version, timestamp, effective policy, exception/approval reference and independent post-change result. A procedure alone is not evidence that the control passes.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 4.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Spooler:Start
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to:
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\System
Services\Print Spooler
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-5-2"></a>
## 5.2: Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (MS only)

Profiles: Level 2 - Member Server. Source assessment: **Automated**. Physical PDF page: **322**.

Implementation: **implemented_assessment**.

Handler: `host_assessment` (read-only). The role collects typed native registry/effective security-policy evidence and evaluates source bounds, alternatives, complete multi-value requirements and conditional service/feature applicability. Results remain unscored `AUDITED` with a separate configuration outcome. The role does not apply these settings; the approved policy owner executes the remediation procedure below and verifies persistence, reboot/application requirements and domain/backend prerequisites. Configuration evidence alone does not certify the recommendation.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 4.
HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Spooler:Start
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to:
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\System
Services\Print Spooler
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
