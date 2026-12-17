# Windows Server 2022 CIS v5.1.0: account lockout

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-1-2-1"></a>
## 1.2.1: Ensure 'Account lockout duration' is set to '15 or more minute(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **55**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 15 or
more minute(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Account Lockout Policy\Account lockout duration
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-2-2"></a>
## 1.2.2: Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **57**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 5 or
fewer invalid login attempt(s), but not 0:
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Account Lockout Policy\Account lockout threshold
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-2-3"></a>
## 1.2.3: Ensure 'Allow Administrator account lockout' is set to 'Enabled' (MS only)

Profiles: Level 1 - Member Server. Source assessment: **Manual**. Physical PDF page: **59**.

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
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Account Lockout Policies\Allow Administrator account lockout
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-2-4"></a>
## 1.2.4: Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **61**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 15 or
more minute(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Account Lockout Policy\Reset account lockout counter after
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
