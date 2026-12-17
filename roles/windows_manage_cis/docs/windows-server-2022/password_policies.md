# Windows Server 2022 CIS v5.1.0: password policies

Source: supplied CIS Microsoft Windows Server 2022 Benchmark v5.1.0, dated 2026-07-28.

Physical PDF pages below include the cover; printed page numbers are one lower. Procedures are tied to this source. Read the source impact and applicability notes before changing policy. For Member Servers, use the approved baseline GPO, confirm its target OU/security filtering and effective policy with `gpresult /h`, and retain before/after evidence. Domain Controller and Next Generation entries are inventoried for completeness and are outside this role executor.

<a id="cis-1-1-1"></a>
## 1.1.1: Ensure 'Enforce password history' is set to '24 or more password(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **36**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 24 or
more password(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Enforce password history
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-2"></a>
## 1.1.2: Ensure 'Maximum password age' is set to '365 or fewer days, but not 0'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **39**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 365 or
fewer days, but not 0:
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Maximum password age
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-3"></a>
## 1.1.3: Ensure 'Minimum password age' is set to '1 or more day(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **41**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 1 or
more day(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Minimum password age
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-4"></a>
## 1.1.4: Ensure 'Minimum password length' is set to '14 or more character(s)'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **44**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to 14 or
more character(s):
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Minimum password length
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-5"></a>
## 1.1.5: Ensure 'Password must meet complexity requirements' is set to 'Enabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **47**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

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
Policies\Password Policy\Password must meet complexity requirements
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-6"></a>
## 1.1.6: Ensure 'Relax minimum password length limits' is set to 'Enabled'

Profiles: Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **50**.

Implementation: **implemented**.

Handler: `registry`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed. This group policy setting is backed by the following registry location with a
REG_DWORD value of 1.
HKLM\System\CurrentControlSet\Control\SAM:RelaxMinimumPasswordLengthLimits
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Enabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Relax minimum password length limits
Note: This setting is only available within the built-in OS security template of Windows
10 version 2004 and Server 2022 (or newer), and is not available via older versions of
the OS, or via downloadable Administrative Templates (ADMX/ADML). Therefore, you
must use a Windows 10 version 2004 or Server 2022 system (or newer) to view or edit
this setting with the Group Policy Management Console (GPMC) or Group Policy
Management Editor (GPME).
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.

<a id="cis-1-1-7"></a>
## 1.1.7: Ensure 'Store passwords using reversible encryption' is set to 'Disabled'

Profiles: Level 1 - Domain Controller, Level 1 - Member Server. Source assessment: **Automated**. Physical PDF page: **52**.

Implementation: **implemented**.

Handler: `account_policy`. The role independently reads configuration before and after execution; actual caller check mode and audit-only mode prohibit security policy writes. Member Server host configuration evidence does not establish GPO persistence or policy placement.

Audit (pinned source):

```text
Navigate to the UI Path articulated in the Remediation section and confirm it is set as
prescribed.
```

Remediation (pinned source):

```text
To establish the recommended configuration via GP, set the following UI path to
Disabled:
Computer Configuration\Policies\Windows Settings\Security Settings\Account
Policies\Password Policy\Store passwords using reversible encryption
```

Verification: repeat the audit against effective state after policy refresh and retain the result. If the source requires organizational values, obtain the approved values from the control owner. Do not mark a manual or pending finding PASS based only on applying a GPO or running a command.
