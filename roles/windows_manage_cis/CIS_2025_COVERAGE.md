# CIS Microsoft Windows Server 2025 v2.1.1 coverage

This document covers only the supplied Server 2025 benchmark v2.1.1 (2026-11-03). The source SHA-256 is `1507082189de844bd7c3e321be9782ca4db9524ebcd86e8677896990488d0490`. Page references are physical PDF pages, including the cover. Obtain the full benchmark separately from [CIS](https://www.cisecurity.org/benchmark/microsoft_windows_server).

All **428 recommendations** have a catalog entry and an audit/remediation disposition below. The supported Member Server selection contains **312 L1 / 390 cumulative L2** recommendations. The other **38** are DC-only or optional NG recommendations and remain documented outside this execution profile.

Configuration handlers cover **287 L1 / 361 cumulative L2** recommendations. The remaining **25 L1 / 29 L2** require the documented manual workflow. This is 100% recommendation accounting, not 100% automated assessment, compliance, or full benchmark certification.

## Execution and evidence

Use exact IDs with `windows_manage_cis_only_rules` and `windows_manage_cis_skip_rules`; skips win. `Level 2` includes L1. The native build must be Server 2025 build 26100. Clients and DCs are rejected before policy access. Legacy feature flags do not establish benchmark coverage.

Run with `windows_manage_cis_audit_only: true` first. Account and audit handlers retain their source bounds and independent read-back. New registry-policy, user-right, security-option and service writes require `windows_manage_cis_allow_disruptive: true`, an approved maintenance window and an independent recovery path. Audit mode and inherited Ansible check mode prevent security writes. Reports can still be written unless `windows_manage_cis_report_in_check_mode: false`. There is no automatic restart or Group Policy refresh.

Handlers inspect the actual setting before and after a selected change and preserve known compliant alternatives. Multi-value recommendations produce one finding and require every value to match. Missing or malformed evidence does not earn compliance credit. Registry findings establish configured values only; evaluate activation after any required restart and verify resultant GPO separately. Service checks establish startup mode; the service owner must schedule stopping a running service.

For each manual control, the policy owner must record: target and profile, applicability, approved desired value, before-state evidence, change ticket and rollback, independent after-state evidence, reviewer and date. Use GPMC on an authorized domain management host to edit a GPO linked to the intended OU. On an approved standalone fixture, use the corresponding local policy editor. Export resultant policy with `gpresult /h C:\CISReports\rsop.html` and retain it with the assessment. No manual row becomes PASS merely because instructions exist.

Password/lockout host evidence does not verify Default Domain Policy placement or domain-user PSOs. Standalone results remain unscored `AUDITED` configuration evidence. Domain-joined Member Server configuration results do not certify GPO persistence or workload enforcement. Full-profile native, domain Member Server, Server Core and transport qualification remain open.

## Recommendation matrix

Each entry records its publisher assessment and exact profile applicability. Automation uses the catalog source predicate and module indicated below. Manual procedures require the benchmark target in the title, the policy path, and the stated evidence; human approval or applicability must not be inferred from the connection account.

<a id="control-1-1-1"></a>
### 1.1.1 - Ensure 'Enforce password history' is set to '24 or more password(s)'

Physical PDF page: **34**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `PasswordHistorySize`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Enforce password history`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-2"></a>
### 1.1.2 - Ensure 'Maximum password age' is set to '365 or fewer days, but not 0'

Physical PDF page: **36**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `MaximumPasswordAge`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Maximum password age`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-3"></a>
### 1.1.3 - Ensure 'Minimum password age' is set to '1 or more day(s)'

Physical PDF page: **38**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `MinimumPasswordAge`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Minimum password age`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-4"></a>
### 1.1.4 - Ensure 'Minimum password length' is set to '14 or more character(s)'

Physical PDF page: **40**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `MinimumPasswordLength`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Minimum password length`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-5"></a>
### 1.1.5 - Ensure 'Password must meet complexity requirements' is set to 'Enabled'

Physical PDF page: **43**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `PasswordComplexity`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Password must meet complexity requirements`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-6"></a>
### 1.1.6 - Ensure 'Relax minimum password length limits' is set to 'Enabled'

Physical PDF page: **47**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\SAM` / `RelaxMinimumPasswordLengthLimits`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Relax minimum password length limits`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-1-7"></a>
### 1.1.7 - Ensure 'Store passwords using reversible encryption' is set to 'Disabled'

Physical PDF page: **49**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `ClearTextPassword`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Password Policy\Store passwords using reversible encryption`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-2-1"></a>
### 1.2.1 - Ensure 'Account lockout duration' is set to '15 or more minute(s)'

Physical PDF page: **52**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `LockoutDuration`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Account Lockout Policy\Account lockout duration`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-2-2"></a>
### 1.2.2 - Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0'

Physical PDF page: **54**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `LockoutBadCount`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Account Lockout Policy\Account lockout threshold`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-1-2-3"></a>
### 1.2.3 - Ensure 'Allow Administrator account lockout' is set to 'Enabled' (MS only)

Physical PDF page: **56**. Publisher assessment: **Manual**. Profiles: Level 1 - Member Server.

**Manual disposition - `publisher_manual`.** CIS marks this recommendation Manual. An operator must verify the documented policy and applicability; the role cannot infer the required human assessment from a registry value.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Account Lockout Policies\Allow Administrator account lockout`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-1-2-4"></a>
### 1.2.4 - Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)'

Physical PDF page: **58**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `account_policy` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `ResetLockoutCount`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Account Lockout Policy\Reset account lockout counter after`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-1"></a>
### 2.2.1 - Ensure 'Access Credential Manager as a trusted caller' is set to 'No One'

Physical PDF page: **61**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeTrustedCredManAccessPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access Credential Manager as a trusted caller`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-2"></a>
### 2.2.2 - Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Physical PDF page: **63**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access this computer from the network`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-3"></a>
### 2.2.3 - Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users' (MS only)

Physical PDF page: **65**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeNetworkLogonRight`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-11"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access this computer from the network`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-4"></a>
### 2.2.4 - Ensure 'Act as part of the operating system' is set to 'No One'

Physical PDF page: **67**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeTcbPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Act as part of the operating system`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-5"></a>
### 2.2.5 - Ensure 'Add workstations to domain' is set to 'Administrators' (DC only)

Physical PDF page: **69**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Add workstations to domain`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-6"></a>
### 2.2.6 - Ensure 'Adjust memory quotas for a process' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE'

Physical PDF page: **71**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeIncreaseQuotaPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-19", "S-1-5-20"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Adjust memory quotas for a process`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-7"></a>
### 2.2.7 - Ensure 'Allow log on locally' is set to 'Administrators, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Physical PDF page: **73**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on locally`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-8"></a>
### 2.2.8 - Ensure 'Allow log on locally' is set to 'Administrators' (MS only)

Physical PDF page: **75**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeInteractiveLogonRight`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on locally`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-9"></a>
### 2.2.9 - Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only)

Physical PDF page: **77**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on through Remote Desktop Services`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-10"></a>
### 2.2.10 - Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' (MS only)

Physical PDF page: **79**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeRemoteInteractiveLogonRight`. Predicate: `whitelist`. Any existing subset is compliant; remediation removes unauthorized principals without granting additional access. A Connection Broker additionally permits Authenticated Users. Principals/SIDs: `["S-1-5-32-544", "S-1-5-32-555"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on through Remote Desktop Services`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-11"></a>
### 2.2.11 - Ensure 'Back up files and directories' is set to 'Administrators'

Physical PDF page: **81**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeBackupPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Back up files and directories`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-12"></a>
### 2.2.12 - Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE'

Physical PDF page: **83**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeSystemtimePrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-19"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Change the system time`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-13"></a>
### 2.2.13 - Ensure 'Create a pagefile' is set to 'Administrators'

Physical PDF page: **86**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeCreatePagefilePrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a pagefile`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-14"></a>
### 2.2.14 - Ensure 'Create a token object' is set to 'No One'

Physical PDF page: **88**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeCreateTokenPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a token object`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-15"></a>
### 2.2.15 - Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE'

Physical PDF page: **90**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeCreateGlobalPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-19", "S-1-5-20", "S-1-5-6"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create global objects`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-16"></a>
### 2.2.16 - Ensure 'Create permanent shared objects' is set to 'No One'

Physical PDF page: **92**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeCreatePermanentPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create permanent shared objects`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-17"></a>
### 2.2.17 - Ensure 'Create symbolic links' is set to 'Administrators' (DC only)

Physical PDF page: **94**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create symbolic links`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-18"></a>
### 2.2.18 - Ensure 'Create symbolic links' is set to 'Administrators, NT VIRTUAL MACHINE\Virtual Machines' (MS only)

Physical PDF page: **96**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeCreateSymbolicLinkPrivilege`. The native reader queries the Hyper-V server role and includes `NT VIRTUAL MACHINE\Virtual Machines` only when that role is installed; failed applicability queries abort assessment. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "NT VIRTUAL MACHINE\\Virtual Machines"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create symbolic links`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-19"></a>
### 2.2.19 - Ensure 'Debug programs' is set to 'Administrators'

Physical PDF page: **98**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDebugPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Debug programs`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-20"></a>
### 2.2.20 - Ensure 'Deny access to this computer from the network' to include 'Guests' (DC only)

Physical PDF page: **100**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny access to this computer from the network`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-21"></a>
### 2.2.21 - Ensure 'Deny access to this computer from the network' to include 'Guests, Local account and member of Administrators group' (MS only)

Physical PDF page: **102**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDenyNetworkLogonRight`. Predicate: `includes`. Principals/SIDs: `["S-1-5-32-546", "S-1-5-114"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny access to this computer from the network`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-22"></a>
### 2.2.22 - Ensure 'Deny log on as a batch job' to include 'Guests'

Physical PDF page: **104**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDenyBatchLogonRight`. Predicate: `includes`. Principals/SIDs: `["S-1-5-32-546"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a batch job`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-23"></a>
### 2.2.23 - Ensure 'Deny log on as a service' to include 'Guests'

Physical PDF page: **106**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDenyServiceLogonRight`. Predicate: `includes`. Principals/SIDs: `["S-1-5-32-546"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a service`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-24"></a>
### 2.2.24 - Ensure 'Deny log on locally' to include 'Guests'

Physical PDF page: **108**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDenyInteractiveLogonRight`. Predicate: `includes`. Principals/SIDs: `["S-1-5-32-546"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on locally`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-25"></a>
### 2.2.25 - Ensure 'Deny log on through Remote Desktop Services' to include 'Guests' (DC only)

Physical PDF page: **110**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on through Remote Desktop Services`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-26"></a>
### 2.2.26 - Ensure 'Deny log on through Remote Desktop Services' is set to 'Guests, Local account' (MS only)

Physical PDF page: **112**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeDenyRemoteInteractiveLogonRight`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-546", "S-1-5-113"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on through Remote Desktop Services`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-27"></a>
### 2.2.27 - Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only)

Physical PDF page: **114**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Enable computer and user accounts to be trusted for delegation`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-28"></a>
### 2.2.28 - Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' (MS only)

Physical PDF page: **116**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeEnableDelegationPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Enable computer and user accounts to be trusted for delegation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-29"></a>
### 2.2.29 - Ensure 'Force shutdown from a remote system' is set to 'Administrators'

Physical PDF page: **118**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeRemoteShutdownPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Force shutdown from a remote system`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-30"></a>
### 2.2.30 - Ensure 'Generate security audits' is set to 'LOCAL SERVICE, NETWORK SERVICE, RESTRICTED SERVICES\PrintSpoolerService'

Physical PDF page: **120**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeAuditPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-19", "S-1-5-20", "RESTRICTED SERVICES\\PrintSpoolerService"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Generate security audits`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-31"></a>
### 2.2.31 - Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE, RESTRICTED SERVICES\PrintSpoolerService' (DC only)

Physical PDF page: **122**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Impersonate a client after authentication`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-32"></a>
### 2.2.32 - Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE, RESTRICTED SERVICES\PrintSpoolerService' (MS only)

Physical PDF page: **124**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeImpersonatePrivilege`. IIS Web Services requires the additional `IIS_IUSRS` SID, detected natively. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-19", "S-1-5-20", "S-1-5-6", "RESTRICTED SERVICES\\PrintSpoolerService"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Impersonate a client after authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-33"></a>
### 2.2.33 - Ensure 'Increase scheduling priority' is set to 'Administrators, Window Manager\Window Manager Group'

Physical PDF page: **126**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeIncreaseBasePriorityPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "S-1-5-90-0"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Increase scheduling priority`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-34"></a>
### 2.2.34 - Ensure 'Load and unload device drivers' is set to 'Administrators'

Physical PDF page: **128**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeLoadDriverPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Load and unload device drivers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-35"></a>
### 2.2.35 - Ensure 'Lock pages in memory' is set to 'No One'

Physical PDF page: **130**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeLockMemoryPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Lock pages in memory`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-36"></a>
### 2.2.36 - Ensure 'Log on as a batch job' is set to 'Administrators' (DC Only)

Physical PDF page: **132**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Log on as a batch job`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-37"></a>
### 2.2.37 - Ensure 'Manage auditing and security log' is set to 'Administrators' (DC only)

Physical PDF page: **134**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Manage auditing and security log`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-38"></a>
### 2.2.38 - Ensure 'Manage auditing and security log' is set to 'Administrators' (MS only)

Physical PDF page: **136**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeSecurityPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Manage auditing and security log`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-39"></a>
### 2.2.39 - Ensure 'Modify an object label' is set to 'No One'

Physical PDF page: **138**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeRelabelPrivilege`. Predicate: `equal`. Principals/SIDs: `[]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify an object label`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-40"></a>
### 2.2.40 - Ensure 'Modify firmware environment values' is set to 'Administrators'

Physical PDF page: **140**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeSystemEnvironmentPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify firmware environment values`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-41"></a>
### 2.2.41 - Ensure 'Perform volume maintenance tasks' is set to 'Administrators'

Physical PDF page: **142**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeManageVolumePrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Perform volume maintenance tasks`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-42"></a>
### 2.2.42 - Ensure 'Profile single process' is set to 'Administrators'

Physical PDF page: **144**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeProfileSingleProcessPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile single process`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-43"></a>
### 2.2.43 - Ensure 'Profile system performance' is set to 'Administrators, NT SERVICE\WdiServiceHost'

Physical PDF page: **146**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeSystemProfilePrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544", "NT SERVICE\\WdiServiceHost"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile system performance`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-44"></a>
### 2.2.44 - Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE'

Physical PDF page: **148**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeAssignPrimaryTokenPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-19", "S-1-5-20"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Replace a process level token`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-45"></a>
### 2.2.45 - Ensure 'Restore files and directories' is set to 'Administrators'

Physical PDF page: **150**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeRestorePrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Restore files and directories`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-46"></a>
### 2.2.46 - Ensure 'Shut down the system' is set to 'Administrators'

Physical PDF page: **152**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeShutdownPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Shut down the system`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-2-47"></a>
### 2.2.47 - Ensure 'Synchronize directory service data' is set to 'No One' (DC only)

Physical PDF page: **154**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Synchronize directory service data`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-2-48"></a>
### 2.2.48 - Ensure 'Take ownership of files or other objects' is set to 'Administrators'

Physical PDF page: **156**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `user_right` using `secedit /mergedpolicy and ansible.windows.win_user_right`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Right: `SeTakeOwnershipPrivilege`. Predicate: `equal`. Principals/SIDs: `["S-1-5-32-544"]`. Native SID resolution must succeed; unresolved service principals abort assessment. Deny rules marked includes preserve other denied identities.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Take ownership of files or other objects`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-1-1"></a>
### 2.3.1.1 - Ensure 'Accounts: Guest account status' is set to 'Disabled' (MS only)

Physical PDF page: **159**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `security_option` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `EnableGuestAccount`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Guest account status`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-1-2"></a>
### 2.3.1.2 - Ensure 'Accounts: Limit local account use of blank passwords to console logon only' is set to 'Enabled'

Physical PDF page: **161**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `LimitBlankPasswordUse`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Limit local account use of blank passwords to console logon only`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-1-3"></a>
### 2.3.1.3 - Configure 'Accounts: Rename administrator account'

Physical PDF page: **163**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Rename administrator account`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-1-4"></a>
### 2.3.1.4 - Configure 'Accounts: Rename guest account'

Physical PDF page: **165**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Rename guest account`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-2-1"></a>
### 2.3.2.1 - Ensure 'Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings' is set to 'Enabled'

Physical PDF page: **168**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `SCENoApplyLegacyAuditPolicy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-2-2"></a>
### 2.3.2.2 - Ensure 'Audit: Shut down system immediately if unable to log security audits' is set to 'Disabled'

Physical PDF page: **170**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `CrashOnAuditFail`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Audit: Shut down system immediately if unable to log security audits`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-4-1"></a>
### 2.3.4.1 - Ensure 'Devices: Prevent users from installing printer drivers' is set to 'Enabled'

Physical PDF page: **173**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers` / `AddPrinterDrivers`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Devices: Prevent users from installing printer drivers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-5-1"></a>
### 2.3.5.1 - Ensure 'Domain controller: Allow server operators to schedule tasks' is set to 'Disabled' (DC only)

Physical PDF page: **176**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Allow server operators to schedule tasks`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-5-2"></a>
### 2.3.5.2 - Ensure 'Domain controller: Allow vulnerable Netlogon secure channel connections' is set to 'Not Configured' (DC Only)

Physical PDF page: **178**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Allow vulnerable Netlogon secure channel connections`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-5-3"></a>
### 2.3.5.3 - Ensure 'Domain controller: LDAP server channel binding token requirements' is set to 'Always' (DC Only)

Physical PDF page: **180**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: LDAP server channel binding token requirements`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-5-4"></a>
### 2.3.5.4 - Ensure 'Domain controller: LDAP server signing requirements Enforcement' is set to 'Enabled' (DC only)

Physical PDF page: **183**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: LDAP server signing requirements Enforcement`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-5-5"></a>
### 2.3.5.5 - Ensure 'Domain controller: Refuse machine account password changes' is set to 'Disabled' (DC only)

Physical PDF page: **186**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Refuse machine account password changes`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-6-1"></a>
### 2.3.6.1 - Ensure 'Domain member: Digitally encrypt or sign secure channel data (always)' is set to 'Enabled'

Physical PDF page: **189**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` / `RequireSignOrSeal`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Digitally encrypt or sign secure channel data (always)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-6-2"></a>
### 2.3.6.2 - Ensure 'Domain member: Digitally encrypt secure channel data (when possible)' is set to 'Enabled'

Physical PDF page: **192**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` / `SealSecureChannel`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Digitally encrypt secure channel data (when possible)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-6-3"></a>
### 2.3.6.3 - Ensure 'Domain member: Digitally sign secure channel data (when possible)' is set to 'Enabled'

Physical PDF page: **194**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` / `SignSecureChannel`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Digitally sign secure channel data (when possible)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-6-4"></a>
### 2.3.6.4 - Ensure 'Domain member: Disable machine account password changes' is set to 'Disabled'

Physical PDF page: **196**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` / `DisablePasswordChange`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Disable machine account password changes`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-6-5"></a>
### 2.3.6.5 - Ensure 'Domain member: Maximum machine account password age' is set to '30 or fewer days, but not 0'

Physical PDF page: **198**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters` / `MaximumPasswordAge`: `REG_DWORD`, predicate `range`, target `1 through 30 inclusive; remediation target 30`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Maximum machine account password age`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-6-6"></a>
### 2.3.6.6 - Ensure 'Domain member: Require strong (Windows 2000 or later) session key' is set to 'Enabled'

Physical PDF page: **200**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` / `RequireStrongKey`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain member: Require strong (Windows 2000 or later) session key`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-1"></a>
### 2.3.7.1 - Ensure 'Interactive logon: Do not require CTRL+ALT+DEL' is set to 'Disabled'

Physical PDF page: **203**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `DisableCAD`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Do not require CTRL+ALT+DEL`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-2"></a>
### 2.3.7.2 - Ensure 'Interactive logon: Don't display last signed-in' is set to 'Enabled'

Physical PDF page: **205**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `DontDisplayLastUserName`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Don't display last signed-in`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-3"></a>
### 2.3.7.3 - Ensure 'Interactive logon: Machine inactivity limit' is set to '900 or fewer second(s), but not 0'

Physical PDF page: **207**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `InactivityTimeoutSecs`: `REG_DWORD`, predicate `range`, target `1 through 900 inclusive; remediation target 900`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Machine inactivity limit`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-4"></a>
### 2.3.7.4 - Configure 'Interactive logon: Message text for users attempting to log on'

Physical PDF page: **209**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Message text for users attempting to log on`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-7-5"></a>
### 2.3.7.5 - Configure 'Interactive logon: Message title for users attempting to log on'

Physical PDF page: **211**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Message title for users attempting to log on`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-7-6"></a>
### 2.3.7.6 - Ensure 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)' is set to '4 or fewer logon(s)' (MS only)

Physical PDF page: **213**. Publisher assessment: **Automated**. Profiles: Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` / `CachedLogonsCount`: `REG_SZ`, predicate `numeric_range`, target `0 through 4 inclusive; remediation target 4`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Number of previous logons to cache (in case domain controller is not available)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-7"></a>
### 2.3.7.7 - Ensure 'Interactive logon: Prompt user to change password before expiration' is set to 'between 5 and 14 days'

Physical PDF page: **215**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` / `PasswordExpiryWarning`: `REG_DWORD`, predicate `range`, target `5 through 14 inclusive; remediation target 14`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Prompt user to change password before expiration`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-8"></a>
### 2.3.7.8 - Ensure 'Interactive logon: Require Domain Controller Authentication to unlock workstation' is set to 'Enabled' (MS only)

Physical PDF page: **217**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` / `ForceUnlockLogon`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Require Domain Controller Authentication to unlock workstation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-7-9"></a>
### 2.3.7.9 - Ensure 'Interactive logon: Smart card removal behavior' is set to 'Lock Workstation' or higher

Physical PDF page: **219**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` / `ScRemoveOption`: `REG_SZ`, predicate `one_of`, target `["1", "2", "3"]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Smart card removal behavior`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-8-1"></a>
### 2.3.8.1 - Ensure 'Microsoft network client: Digitally sign communications (always)' is set to 'Enabled'

Physical PDF page: **222**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `RequireSecuritySignature`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network client: Digitally sign communications (always)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-8-2"></a>
### 2.3.8.2 - Ensure 'Microsoft network client: Send unencrypted password to third-party SMB servers' is set to 'Disabled'

Physical PDF page: **224**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` / `EnablePlainTextPassword`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network client: Send unencrypted password to third-party SMB servers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-9-1"></a>
### 2.3.9.1 - Ensure 'Microsoft network server: Amount of idle time required before suspending session' is set to '15 or fewer minute(s)'

Physical PDF page: **227**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `AutoDisconnect`: `REG_DWORD`, predicate `range`, target `0 through 15 inclusive; remediation target 15`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network server: Amount of idle time required before suspending session`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-9-2"></a>
### 2.3.9.2 - Ensure 'Microsoft network server: Digitally sign communications (always)' is set to 'Enabled'

Physical PDF page: **229**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `RequireSecuritySignature`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network server: Digitally sign communications (always)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-9-3"></a>
### 2.3.9.3 - Ensure 'Microsoft network server: Disconnect clients when logon hours expire' is set to 'Enabled'

Physical PDF page: **231**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `enableforcedlogoff`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network server: Disconnect clients when logon hours expire`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-9-4"></a>
### 2.3.9.4 - Ensure 'Microsoft network server: Server SPN target name validation level' is set to 'Accept if provided by client' or higher (MS only)

Physical PDF page: **233**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `SMBServerNameHardeningLevel`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Microsoft network server: Server SPN target name validation level`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-1"></a>
### 2.3.10.1 - Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled'

Physical PDF page: **237**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `security_option` using `secedit and community.windows.win_security_policy`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Security policy: `System Access` / `LSAAnonymousNameLookup`. Verify the target in the heading against an independent effective policy export.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Allow anonymous SID/Name translation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-2"></a>
### 2.3.10.2 - Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts' is set to 'Enabled' (MS only)

Physical PDF page: **239**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `RestrictAnonymousSAM`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Do not allow anonymous enumeration of SAM accounts`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-3"></a>
### 2.3.10.3 - Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' is set to 'Enabled' (MS only)

Physical PDF page: **241**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `RestrictAnonymous`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Do not allow anonymous enumeration of SAM accounts and shares`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-4"></a>
### 2.3.10.4 - Ensure 'Network access: Do not allow storage of passwords and credentials for network authentication' is set to 'Enabled'

Physical PDF page: **243**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `DisableDomainCreds`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Do not allow storage of passwords and credentials for network authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-5"></a>
### 2.3.10.5 - Ensure 'Network access: Let Everyone permissions apply to anonymous users' is set to 'Disabled'

Physical PDF page: **245**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `EveryoneIncludesAnonymous`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Let Everyone permissions apply to anonymous users`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-6"></a>
### 2.3.10.6 - Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (DC only)

Physical PDF page: **247**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Named Pipes that can be accessed anonymously`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-10-7"></a>
### 2.3.10.7 - Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (MS only)

Physical PDF page: **249**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `NullSessionPipes`: `REG_MULTI_SZ`, predicate `set_equal`, target `[]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Named Pipes that can be accessed anonymously`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-8"></a>
### 2.3.10.8 - Ensure 'Network access: Remotely accessible registry paths' is configured

Physical PDF page: **251**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths` / `Machine`: `REG_MULTI_SZ`, predicate `set_equal`, target `["System\\CurrentControlSet\\Control\\ProductOptions", "System\\CurrentControlSet\\Control\\Server Applications", "Software\\Microsoft\\Windows NT\\CurrentVersion"]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Remotely accessible registry paths`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-9"></a>
### 2.3.10.9 - Ensure 'Network access: Remotely accessible registry paths and sub-paths' is configured

Physical PDF page: **253**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `workload_dependent`.** The approved remotely accessible path set depends on whether Certificate Services or WINS is installed and on authorized management workloads. A universal static list would remove required paths or expose unnecessary ones. The server owner must approve the role-specific list and verify the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Remotely accessible registry paths and sub-paths`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Use this baseline for the REG_MULTI_SZ path list:

```text
System\CurrentControlSet\Control\Print\Printers
System\CurrentControlSet\Services\Eventlog
Software\Microsoft\OLAP Server
Software\Microsoft\Windows NT\CurrentVersion\Print
Software\Microsoft\Windows NT\CurrentVersion\Windows
System\CurrentControlSet\Control\ContentIndex
System\CurrentControlSet\Control\Terminal Server
System\CurrentControlSet\Control\Terminal Server\UserConfig
System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration
Software\Microsoft\Windows NT\CurrentVersion\Perflib
System\CurrentControlSet\Services\SysmonLog
```

Add `System\CurrentControlSet\Services\CertSvc` only for Certification Authority servers and `System\CurrentControlSet\Services\WINS` only where WINS is installed. Remove unjustified entries only after management workload review. Compare the complete REG_MULTI_SZ `Machine` value under `HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths`; retain installed-role and owner-approval evidence.

<a id="control-2-3-10-10"></a>
### 2.3.10.10 - Ensure 'Network access: Restrict anonymous access to Named Pipes and Shares' is set to 'Enabled'

Physical PDF page: **257**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `RestrictNullSessAccess`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Restrict anonymous access to Named Pipes and Shares`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-11"></a>
### 2.3.10.11 - Ensure 'Network access: Restrict clients allowed to make remote calls to SAM' is set to 'Administrators: Remote Access: Allow' (MS only)

Physical PDF page: **260**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `restrictremotesam`: `REG_SZ`, predicate `equal`, target `"O:BAG:BAD:(A;;RC;;;BA)"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Restrict clients allowed to make remote calls to SAM`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-12"></a>
### 2.3.10.12 - Ensure 'Network access: Shares that can be accessed anonymously' is set to 'None'

Physical PDF page: **262**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` / `NullSessionShares`: `REG_MULTI_SZ`, predicate `set_equal`, target `[]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Shares that can be accessed anonymously`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-10-13"></a>
### 2.3.10.13 - Ensure 'Network access: Sharing and security model for local accounts' is set to 'Classic - local users authenticate as themselves'

Physical PDF page: **264**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `ForceGuest`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Sharing and security model for local accounts`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-1"></a>
### 2.3.11.1 - Ensure 'Network security: Allow Local System to use computer identity for NTLM' is set to 'Enabled'

Physical PDF page: **267**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `UseMachineId`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Allow Local System to use computer identity for NTLM`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-2"></a>
### 2.3.11.2 - Ensure 'Network security: Allow LocalSystem NULL session fallback' is set to 'Disabled'

Physical PDF page: **269**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `AllowNullSessionFallback`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Allow LocalSystem NULL session fallback`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-3"></a>
### 2.3.11.3 - Ensure 'Network Security: Allow PKU2U authentication requests to this computer to use online identities' is set to 'Disabled'

Physical PDF page: **271**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u` / `AllowOnlineID`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network Security: Allow PKU2U authentication requests to this computer to use online identities`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-4"></a>
### 2.3.11.4 - Ensure 'Network security: Configure encryption types allowed for Kerberos' is set to 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types'

Physical PDF page: **273**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters` / `SupportedEncryptionTypes`: `REG_DWORD`, predicate `equal`, target `2147483640`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Configure encryption types allowed for Kerberos`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-5"></a>
### 2.3.11.5 - Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled'

Physical PDF page: **275**. Publisher assessment: **Manual**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `publisher_manual`.** CIS marks this recommendation Manual. An operator must verify the documented policy and applicability; the role cannot infer the required human assessment from a registry value.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Force logoff when logon hours expire`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-11-6"></a>
### 2.3.11.6 - Ensure 'Network security: LAN Manager authentication level' is set to 'Send NTLMv2 response only. Refuse LM & NTLM'

Physical PDF page: **277**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` / `LmCompatibilityLevel`: `REG_DWORD`, predicate `equal`, target `5`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: LAN Manager authentication level`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-7"></a>
### 2.3.11.7 - Ensure 'Network security: LDAP client encryption requirements' is set to 'Negotiate sealing' or higher

Physical PDF page: **280**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LDAP` / `LDAPClientConfidentiality`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: LDAP client encryption requirements`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-8"></a>
### 2.3.11.8 - Ensure 'Network security: LDAP client signing requirements' is set to 'Negotiate signing' or higher

Physical PDF page: **282**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LDAP` / `LDAPClientIntegrity`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: LDAP client signing requirements`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-9"></a>
### 2.3.11.9 - Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Physical PDF page: **284**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `NTLMMinClientSec`: `REG_DWORD`, predicate `equal`, target `537395200`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Minimum session security for NTLM SSP based (including secure RPC) clients`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-10"></a>
### 2.3.11.10 - Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) servers' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Physical PDF page: **286**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `NTLMMinServerSec`: `REG_DWORD`, predicate `equal`, target `537395200`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Minimum session security for NTLM SSP based (including secure RPC) servers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-11"></a>
### 2.3.11.11 - Ensure 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic' is set to 'Enable auditing for all accounts'

Physical PDF page: **288**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `AuditReceivingNTLMTraffic`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Restrict NTLM: Audit Incoming NTLM Traffic`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-11-12"></a>
### 2.3.11.12 - Ensure 'Network security: Restrict NTLM: Audit NTLM authentication in this domain' is set to 'Enable all' (DC only)

Physical PDF page: **290**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Restrict NTLM: Audit NTLM authentication in this domain`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-2-3-11-13"></a>
### 2.3.11.13 - Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher

Physical PDF page: **292**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` / `RestrictSendingNTLMTraffic`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-13-1"></a>
### 2.3.13.1 - Ensure 'Shutdown: Allow system to be shut down without having to log on' is set to 'Disabled'

Physical PDF page: **295**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `ShutdownWithoutLogon`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Shutdown: Allow system to be shut down without having to log on`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-15-1"></a>
### 2.3.15.1 - Ensure 'System objects: Require case insensitivity for non-Windows subsystems' is set to 'Enabled'

Physical PDF page: **298**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel` / `ObCaseInsensitive`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\System objects: Require case insensitivity for non- Windows subsystems`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-15-2"></a>
### 2.3.15.2 - Ensure 'System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)' is set to 'Enabled'

Physical PDF page: **300**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager` / `ProtectionMode`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-1"></a>
### 2.3.17.1 - Ensure 'User Account Control: Admin Approval Mode for the Built-in Administrator account' is set to 'Enabled'

Physical PDF page: **303**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `FilterAdministratorToken`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Admin Approval Mode for the Built- in Administrator account`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-2"></a>
### 2.3.17.2 - Ensure 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode' is set to 'Prompt for consent on the secure desktop' or higher

Physical PDF page: **305**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `ConsentPromptBehaviorAdmin`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-3"></a>
### 2.3.17.3 - Ensure 'User Account Control: Behavior of the elevation prompt for standard users' is set to 'Automatically deny elevation requests'

Physical PDF page: **307**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `ConsentPromptBehaviorUser`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Behavior of the elevation prompt for standard users`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-4"></a>
### 2.3.17.4 - Ensure 'User Account Control: Detect application installations and prompt for elevation' is set to 'Enabled'

Physical PDF page: **309**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `EnableInstallerDetection`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Detect application installations and prompt for elevation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-5"></a>
### 2.3.17.5 - Ensure 'User Account Control: Only elevate UIAccess applications that are installed in secure locations' is set to 'Enabled'

Physical PDF page: **311**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `EnableSecureUIAPaths`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Only elevate UIAccess applications that are installed in secure locations`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-6"></a>
### 2.3.17.6 - Ensure 'User Account Control: Run all administrators in Admin Approval Mode' is set to 'Enabled'

Physical PDF page: **313**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `EnableLUA`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Run all administrators in Admin Approval Mode`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-7"></a>
### 2.3.17.7 - Ensure 'User Account Control: Switch to the secure desktop when prompting for elevation' is set to 'Enabled'

Physical PDF page: **315**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `PromptOnSecureDesktop`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Switch to the secure desktop when prompting for elevation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-2-3-17-8"></a>
### 2.3.17.8 - Ensure 'User Account Control: Virtualize file and registry write failures to per-user locations' is set to 'Enabled'

Physical PDF page: **317**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `EnableVirtualization`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\User Account Control: Virtualize file and registry write failures to per-user locations`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-5-1"></a>
### 5.1 - Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (DC only)

Physical PDF page: **320**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Print Spooler`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-5-2"></a>
### 5.2 - Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (MS only)

Physical PDF page: **322**. Publisher assessment: **Automated**. Profiles: Level 2 - Member Server.

**Automated configuration handler:** `service` using `ansible.windows.win_service_info / win_service`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Service: `Spooler`. Verify `start_mode: disabled` with the native Service Control Manager. Stop an already-running service only in the approved maintenance window.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Print Spooler`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-1"></a>
### 9.1.1 - Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)'

Physical PDF page: **325**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` / `EnableFirewall`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Firewall state`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-2"></a>
### 9.1.2 - Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)'

Physical PDF page: **327**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` / `DefaultInboundAction`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Inbound connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-3"></a>
### 9.1.3 - Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No'

Physical PDF page: **329**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` / `DisableNotifications`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Settings Customize\Display a notification`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-4"></a>
### 9.1.4 - Ensure 'Windows Firewall: Domain: Logging: Name' is configured

Physical PDF page: **331**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging Customize\Name`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-9-1-5"></a>
### 9.1.5 - Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Physical PDF page: **333**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` / `LogFileSize`: `REG_DWORD`, predicate `range`, target `16384 through 4294967295 inclusive; remediation target 16384`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging Customize\Size limit (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-6"></a>
### 9.1.6 - Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes'

Physical PDF page: **335**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` / `LogDroppedPackets`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging Customize\Log dropped packets`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-1-7"></a>
### 9.1.7 - Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes'

Physical PDF page: **337**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` / `LogSuccessfulConnections`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging Customize\Log successful connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-1"></a>
### 9.2.1 - Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)'

Physical PDF page: **340**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` / `EnableFirewall`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Firewall state`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-2"></a>
### 9.2.2 - Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)'

Physical PDF page: **342**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` / `DefaultInboundAction`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Inbound connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-3"></a>
### 9.2.3 - Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No'

Physical PDF page: **344**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` / `DisableNotifications`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Settings Customize\Display a notification`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-4"></a>
### 9.2.4 - Ensure 'Windows Firewall: Private: Logging: Name' is configured

Physical PDF page: **346**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Logging Customize\Name`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-9-2-5"></a>
### 9.2.5 - Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Physical PDF page: **348**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` / `LogFileSize`: `REG_DWORD`, predicate `range`, target `16384 through 4294967295 inclusive; remediation target 16384`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Logging Customize\Size limit (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-6"></a>
### 9.2.6 - Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes'

Physical PDF page: **350**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` / `LogDroppedPackets`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Logging Customize\Log dropped packets`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-2-7"></a>
### 9.2.7 - Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes'

Physical PDF page: **352**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` / `LogSuccessfulConnections`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Logging Customize\Log successful connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-1"></a>
### 9.3.1 - Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)'

Physical PDF page: **355**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` / `EnableFirewall`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Firewall state`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-2"></a>
### 9.3.2 - Ensure 'Windows Firewall: Public: Inbound connections' is set to 'Block (default)'

Physical PDF page: **357**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` / `DefaultInboundAction`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Inbound connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-3"></a>
### 9.3.3 - Ensure 'Windows Firewall: Public: Settings: Display a notification' is set to 'No'

Physical PDF page: **359**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` / `DisableNotifications`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Settings Customize\Display a notification`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-4"></a>
### 9.3.4 - Ensure 'Windows Firewall: Public: Settings: Apply local firewall rules' is set to 'No'

Physical PDF page: **361**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` / `AllowLocalPolicyMerge`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Settings Customize\Apply local firewall rules`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-5"></a>
### 9.3.5 - Ensure 'Windows Firewall: Public: Settings: Apply local connection security rules' is set to 'No'

Physical PDF page: **363**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` / `AllowLocalIPsecPolicyMerge`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Settings Customize\Apply local connection security rules`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-6"></a>
### 9.3.6 - Ensure 'Windows Firewall: Public: Logging: Name' is configured

Physical PDF page: **365**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `organization_defined`.** The benchmark requires an organization-defined name, legal message or log destination. The role cannot choose that approved value. The policy owner must select it, apply the documented policy and retain independent resultant-policy evidence.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging Customize\Name`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-9-3-7"></a>
### 9.3.7 - Ensure 'Windows Firewall: Public: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Physical PDF page: **367**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` / `LogFileSize`: `REG_DWORD`, predicate `range`, target `16384 through 4294967295 inclusive; remediation target 16384`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging Customize\Size limit (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-8"></a>
### 9.3.8 - Ensure 'Windows Firewall: Public: Logging: Log dropped packets' is set to 'Yes'

Physical PDF page: **369**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` / `LogDroppedPackets`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging Customize\Log dropped packets`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-9-3-9"></a>
### 9.3.9 - Ensure 'Windows Firewall: Public: Logging: Log successful connections' is set to 'Yes'

Physical PDF page: **371**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` / `LogSuccessfulConnections`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging Customize\Log successful connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-1-1"></a>
### 17.1.1 - Ensure 'Audit Credential Validation' is set to 'Success and Failure'

Physical PDF page: **374**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Credential Validation` (`{0cce923f-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Logon\Audit Credential Validation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-1-2"></a>
### 17.1.2 - Ensure 'Audit Kerberos Authentication Service' is set to 'Success and Failure' (DC Only)

Physical PDF page: **376**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos Authentication Service`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-1-3"></a>
### 17.1.3 - Ensure 'Audit Kerberos Service Ticket Operations' is set to 'Success and Failure' (DC Only)

Physical PDF page: **378**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos Service Ticket Operations`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-2-1"></a>
### 17.2.1 - Ensure 'Audit Application Group Management' is set to 'Success and Failure'

Physical PDF page: **381**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Application Group Management` (`{0cce9239-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Application Group Management`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-2-2"></a>
### 17.2.2 - Ensure 'Audit Computer Account Management' is set to include 'Success' (DC only)

Physical PDF page: **383**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Computer Account Management`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-2-3"></a>
### 17.2.3 - Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only)

Physical PDF page: **385**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Distribution Group Management`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-2-4"></a>
### 17.2.4 - Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only)

Physical PDF page: **387**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Other Account Management Events`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-2-5"></a>
### 17.2.5 - Ensure 'Audit Security Group Management' is set to include 'Success'

Physical PDF page: **389**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Security Group Management` (`{0cce9237-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Security Group Management`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-2-6"></a>
### 17.2.6 - Ensure 'Audit User Account Management' is set to 'Success and Failure'

Physical PDF page: **391**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `User Account Management` (`{0cce9235-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit User Account Management`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-3-1"></a>
### 17.3.1 - Ensure 'Audit PNP Activity' is set to include 'Success'

Physical PDF page: **394**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Plug and Play Events` (`{0cce9248-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit PNP Activity`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-3-2"></a>
### 17.3.2 - Ensure 'Audit Process Creation' is set to include 'Success'

Physical PDF page: **396**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Process Creation` (`{0cce922b-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Detailed Tracking\Audit Process Creation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-4-1"></a>
### 17.4.1 - Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only)

Physical PDF page: **399**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service Access`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-4-2"></a>
### 17.4.2 - Ensure 'Audit Directory Service Changes' is set to include 'Success' (DC only)

Physical PDF page: **401**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service Changes`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-17-5-1"></a>
### 17.5.1 - Ensure 'Audit Account Lockout' is set to include 'Failure'

Physical PDF page: **404**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Account Lockout` (`{0cce9217-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Account Lockout`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-5-2"></a>
### 17.5.2 - Ensure 'Audit Group Membership' is set to include 'Success'

Physical PDF page: **406**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Group Membership` (`{0cce9249-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Group Membership`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-5-3"></a>
### 17.5.3 - Ensure 'Audit Logoff' is set to include 'Success'

Physical PDF page: **408**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Logoff` (`{0cce9216-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logoff`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-5-4"></a>
### 17.5.4 - Ensure 'Audit Logon' is set to 'Success and Failure'

Physical PDF page: **410**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Logon` (`{0cce9215-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Logon`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-5-5"></a>
### 17.5.5 - Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure'

Physical PDF page: **412**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Other Logon/Logoff Events` (`{0cce921c-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Other Logon/Logoff Events`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-5-6"></a>
### 17.5.6 - Ensure 'Audit Special Logon' is set to include 'Success'

Physical PDF page: **414**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Special Logon` (`{0cce921b-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Logon/Logoff\Audit Special Logon`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-6-1"></a>
### 17.6.1 - Ensure 'Audit Detailed File Share' is set to include 'Failure'

Physical PDF page: **417**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Detailed File Share` (`{0cce9244-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit Detailed File Share`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-6-2"></a>
### 17.6.2 - Ensure 'Audit File Share' is set to 'Success and Failure'

Physical PDF page: **419**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `File Share` (`{0cce9224-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit File Share`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-6-3"></a>
### 17.6.3 - Ensure 'Audit Other Object Access Events' is set to 'Success and Failure'

Physical PDF page: **421**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Other Object Access Events` (`{0cce9227-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit Other Object Access Events`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-6-4"></a>
### 17.6.4 - Ensure 'Audit Removable Storage' is set to 'Success and Failure'

Physical PDF page: **423**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Removable Storage` (`{0cce9245-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Object Access\Audit Removable Storage`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-7-1"></a>
### 17.7.1 - Ensure 'Audit Audit Policy Change' is set to include 'Success'

Physical PDF page: **426**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Audit Policy Change` (`{0cce922f-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Policy Change\Audit Audit Policy Change`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-7-2"></a>
### 17.7.2 - Ensure 'Audit Authentication Policy Change' is set to include 'Success'

Physical PDF page: **428**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Authentication Policy Change` (`{0cce9230-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Policy Change\Audit Authentication Policy Change`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-7-3"></a>
### 17.7.3 - Ensure 'Audit Authorization Policy Change' is set to include 'Success'

Physical PDF page: **430**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Authorization Policy Change` (`{0cce9231-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Policy Change\Audit Authorization Policy Change`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-7-4"></a>
### 17.7.4 - Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure'

Physical PDF page: **432**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `MPSSVC Rule-Level Policy Change` (`{0cce9232-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Policy Change\Audit MPSSVC Rule-Level Policy Change`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-7-5"></a>
### 17.7.5 - Ensure 'Audit Other Policy Change Events' is set to include 'Failure'

Physical PDF page: **435**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Other Policy Change Events` (`{0cce9234-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Policy Change\Audit Other Policy Change Events`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-8-1"></a>
### 17.8.1 - Ensure 'Audit Sensitive Privilege Use' is set to 'Success'

Physical PDF page: **438**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Sensitive Privilege Use` (`{0cce9228-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Privilege Use\Audit Sensitive Privilege Use`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-9-1"></a>
### 17.9.1 - Ensure 'Audit IPsec Driver' is set to 'Success and Failure'

Physical PDF page: **441**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `IPsec Driver` (`{0cce9213-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit IPsec Driver`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-9-2"></a>
### 17.9.2 - Ensure 'Audit Other System Events' is set to 'Success and Failure'

Physical PDF page: **445**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Other System Events` (`{0cce9214-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit Other System Events`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-9-3"></a>
### 17.9.3 - Ensure 'Audit Security State Change' is set to include 'Success'

Physical PDF page: **447**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Security State Change` (`{0cce9210-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit Security State Change`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-9-4"></a>
### 17.9.4 - Ensure 'Audit Security System Extension' is set to include 'Success'

Physical PDF page: **449**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `Security System Extension` (`{0cce9211-69ae-11d9-bed3-505054503030}`). Predicate: `includes`; flags: `["success"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit Security System Extension`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-17-9-5"></a>
### 17.9.5 - Ensure 'Audit System Integrity' is set to 'Success and Failure'

Physical PDF page: **451**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `audit_policy` using `ansible.windows.win_audit_policy_system`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

Native subcategory: `System Integrity` (`{0cce9212-69ae-11d9-bed3-505054503030}`). Predicate: `equal`; flags: `["success", "failure"]`. Independently inspect `auditpol` output for this GUID and verify source audit policy override dependencies.

GPO remediation and persistence check: `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\System\Audit System Integrity`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-1-1-1"></a>
### 18.1.1.1 - Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'

Physical PDF page: **454**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization` / `NoLockScreenCamera`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Control Panel\Personalization\Prevent enabling lock screen camera`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-1-1-2"></a>
### 18.1.1.2 - Ensure 'Prevent enabling lock screen slide show' is set to 'Enabled'

Physical PDF page: **456**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization` / `NoLockScreenSlideshow`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Control Panel\Personalization\Prevent enabling lock screen slide show`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-1-2-2"></a>
### 18.1.2.2 - Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled'

Physical PDF page: **459**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization` / `AllowInputPersonalization`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Control Panel\Regional and Language Options\Allow users to enable online speech recognition services`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-1-3"></a>
### 18.1.3 - Ensure 'Allow Online Tips' is set to 'Disabled'

Physical PDF page: **461**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `AllowOnlineTips`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Control Panel\Allow Online Tips`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-1"></a>
### 18.4.1 - Ensure 'Apply UAC restrictions to local accounts on network logons' is set to 'Enabled' (MS only)

Physical PDF page: **464**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `LocalAccountTokenFilterPolicy`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Apply UAC restrictions to local accounts on network logons`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-2"></a>
### 18.4.2 - Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)'

Physical PDF page: **466**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10` / `Start`: `REG_DWORD`, predicate `equal`, target `4`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 client driver`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-3"></a>
### 18.4.3 - Ensure 'Configure SMB v1 server' is set to 'Disabled'

Physical PDF page: **468**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters` / `SMB1`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 server`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-4"></a>
### 18.4.4 - Ensure 'Enable Certificate Padding' is set to 'Enabled'

Physical PDF page: **470**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config` / `EnableCertPaddingCheck`: `REG_DWORD`, predicate `certificate_padding`, target `1`.
- `HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config` / `EnableCertPaddingCheck`: `REG_DWORD`, predicate `certificate_padding`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Enable Certificate Padding`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-5"></a>
### 18.4.5 - Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled'

Physical PDF page: **472**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel` / `DisableExceptionChainValidation`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Enable Structured Exception Handling Overwrite Protection (SEHOP)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-4-6"></a>
### 18.4.6 - Ensure 'NetBT NodeType configuration' is set to 'Enabled: P-node (recommended)'

Physical PDF page: **474**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` / `NodeType`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\NetBT NodeType configuration`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-1"></a>
### 18.5.1 - Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled'

Physical PDF page: **477**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` / `AutoAdminLogon`: `REG_SZ`, predicate `equal`, target `"0"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (AutoAdminLogon) Enable Automatic Logon`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-2"></a>
### 18.5.2 - Ensure 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Physical PDF page: **479**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters` / `DisableIPSourceRouting`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (DisableIPSourceRouting IPv6) IP source routing protection level`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-3"></a>
### 18.5.3 - Ensure 'MSS: (DisableIPSourceRouting) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Physical PDF page: **481**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` / `DisableIPSourceRouting`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (DisableIPSourceRouting) IP source routing protection level`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-4"></a>
### 18.5.4 - Ensure 'MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes' is set to 'Disabled'

Physical PDF page: **483**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` / `EnableICMPRedirect`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-5"></a>
### 18.5.5 - Ensure 'MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds' is set to 'Enabled: 300,000 or 5 minutes'

Physical PDF page: **485**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` / `KeepAliveTime`: `REG_DWORD`, predicate `equal`, target `300000`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-6"></a>
### 18.5.6 - Ensure 'MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers' is set to 'Enabled'

Physical PDF page: **487**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` / `NoNameReleaseOnDemand`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-7"></a>
### 18.5.7 - Ensure 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses' is set to 'Disabled'

Physical PDF page: **489**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` / `PerformRouterDiscovery`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-8"></a>
### 18.5.8 - Ensure 'MSS: (SafeDllSearchMode) Enable Safe DLL search mode' is set to 'Enabled'

Physical PDF page: **491**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager` / `SafeDllSearchMode`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (SafeDllSearchMode) Enable Safe DLL search mode`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-9"></a>
### 18.5.9 - Ensure 'MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Physical PDF page: **493**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters` / `TcpMaxDataRetransmissions`: `REG_DWORD`, predicate `equal`, target `3`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:(TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-10"></a>
### 18.5.10 - Ensure 'MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Physical PDF page: **495**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` / `TcpMaxDataRetransmissions`: `REG_DWORD`, predicate `equal`, target `3`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS:(TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-5-11"></a>
### 18.5.11 - Ensure 'MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning' is set to 'Enabled: 90% or less'

Physical PDF page: **497**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security` / `WarningLevel`: `REG_DWORD`, predicate `range`, target `0 through 90 inclusive; remediation target 90`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MSS (Legacy)\MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-4-1"></a>
### 18.6.4.1 - Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled'

Physical PDF page: **500**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `EnableMDNS`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\DNS Client\Configure multicast DNS (mDNS) protocol`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-4-2"></a>
### 18.6.4.2 - Ensure 'Configure NetBIOS settings' is set to 'Enabled: Disable NetBIOS name resolution on public networks'

Physical PDF page: **502**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `EnableNetbios`: `REG_DWORD`, predicate `one_of`, target `[0, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\DNS Client\Configure NetBIOS settings`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-4-3"></a>
### 18.6.4.3 - Ensure 'Turn off default IPv6 DNS Servers' is set to 'Enabled'

Physical PDF page: **504**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `DisableIPv6DefaultDnsServers`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\DNS Client\Turn off default IPv6 DNS Servers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-4-4"></a>
### 18.6.4.4 - Ensure 'Turn off multicast name resolution' is set to 'Enabled'

Physical PDF page: **506**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` / `EnableMulticast`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\DNS Client\Turn off multicast name resolution`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-5-1"></a>
### 18.6.5.1 - Ensure 'Enable Font Providers' is set to 'Disabled'

Physical PDF page: **509**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `EnableFontProviders`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Fonts\Enable Font Providers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-1"></a>
### 18.6.7.1 - Ensure 'Audit client does not support encryption' is set to 'Enabled'

Physical PDF page: **512**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `AuditClientDoesNotSupportEncryption`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Audit client does not support encryption`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-2"></a>
### 18.6.7.2 - Ensure 'Audit client does not support signing' is set to 'Enabled'

Physical PDF page: **514**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `AuditClientDoesNotSupportSigning`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Audit client does not support signing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-3"></a>
### 18.6.7.3 - Ensure 'Audit insecure guest logon' is set to 'Enabled'

Physical PDF page: **516**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `AuditInsecureGuestLogon`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Audit insecure guest logon`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-4"></a>
### 18.6.7.4 - Ensure 'Enable authentication rate limiter' is set to 'Enabled'

Physical PDF page: **518**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `EnableAuthRateLimiter`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Enable authentication rate limiter`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-5"></a>
### 18.6.7.5 - Ensure 'Enable remote mailslots' is set to 'Disabled'

Physical PDF page: **520**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Bowser` / `EnableMailslots`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Enable remote mailslots`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-6"></a>
### 18.6.7.6 - Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'

Physical PDF page: **522**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `MinSmb2Dialect`: `REG_DWORD`, predicate `equal`, target `785`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Mandate the minimum version of SMB`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-7-7"></a>
### 18.6.7.7 - Ensure 'Set authentication rate limiter delay (milliseconds)' is set to 'Enabled: 2000' or more

Physical PDF page: **524**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanServer` / `InvalidAuthenticationDelayTimeInMs`: `REG_DWORD`, predicate `range`, target `2000 through 4294967295 inclusive; remediation target 2000`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Server\Set authentication rate limiter delay (milliseconds)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-1"></a>
### 18.6.8.1 - Ensure 'Audit insecure guest logon' is set to 'Enabled'

Physical PDF page: **527**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `AuditInsecureGuestLogon`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Audit insecure guest logon`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-2"></a>
### 18.6.8.2 - Ensure 'Audit server does not support encryption' is set to 'Enabled'

Physical PDF page: **529**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `AuditServerDoesNotSupportEncryption`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Audit server does not support encryption`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-3"></a>
### 18.6.8.3 - Ensure 'Audit server does not support signing' is set to 'Enabled'

Physical PDF page: **531**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `AuditServerDoesNotSupportSigning`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Audit server does not support signing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-4"></a>
### 18.6.8.4 - Ensure 'Enable insecure guest logons' is set to 'Disabled'

Physical PDF page: **533**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `AllowInsecureGuestAuth`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Enable insecure guest logons`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-5"></a>
### 18.6.8.5 - Ensure 'Enable remote mailslots' is set to 'Disabled'

Physical PDF page: **535**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider` / `EnableMailslots`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Enable remote mailslots`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-6"></a>
### 18.6.8.6 - Ensure 'Mandate the minimum version of SMB' is set to 'Enabled: 3.1.1'

Physical PDF page: **537**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `MinSmb2Dialect`: `REG_DWORD`, predicate `equal`, target `785`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Mandate the minimum version of SMB`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-8-7"></a>
### 18.6.8.7 - Ensure 'Require Encryption' is set to 'Enabled'

Physical PDF page: **539**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` / `RequireEncryption`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Lanman Workstation\Require Encryption`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-9-1"></a>
### 18.6.9.1 - Ensure 'Turn on Mapper I/O (LLTDIO) driver' is set to 'Disabled'

Physical PDF page: **542**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `AllowLLTDIOOnDomain`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `AllowLLTDIOOnPublicNet`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `EnableLLTDIO`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `ProhibitLLTDIOOnPrivateNet`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Link-Layer Topology Discovery\Turn on Mapper I/O (LLTDIO) driver`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-9-2"></a>
### 18.6.9.2 - Ensure 'Turn on Responder (RSPNDR) driver' is set to 'Disabled'

Physical PDF page: **544**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `AllowRspndrOnDomain`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `AllowRspndrOnPublicNet`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `EnableRspndr`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` / `ProhibitRspndrOnPrivateNet`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Link-Layer Topology Discovery\Turn on Responder (RSPNDR) driver`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-10-2"></a>
### 18.6.10.2 - Ensure 'Turn off Microsoft Peer-to-Peer Networking Services' is set to 'Enabled'

Physical PDF page: **547**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Peernet` / `Disabled`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Microsoft Peer-to- Peer Networking Services\Turn off Microsoft Peer-to-Peer Networking Services`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-11-2"></a>
### 18.6.11.2 - Ensure 'Prohibit installation and configuration of Network Bridge on your DNS domain network' is set to 'Enabled'

Physical PDF page: **550**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` / `NC_AllowNetBridge_NLA`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Network Connections\Prohibit installation and configuration of Network Bridge on your DNS domain network`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-11-3"></a>
### 18.6.11.3 - Ensure 'Prohibit use of Internet Connection Sharing on your DNS domain network' is set to 'Enabled'

Physical PDF page: **552**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` / `NC_ShowSharedAccessUI`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Network Connections\Prohibit use of Internet Connection Sharing on your DNS domain network`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-11-4"></a>
### 18.6.11.4 - Ensure 'Require domain users to elevate when setting a network's location' is set to 'Enabled'

Physical PDF page: **554**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` / `NC_StdDomainUserSetLocation`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Network Connections\Require domain users to elevate when setting a network's location`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-14-1"></a>
### 18.6.14.1 - Ensure 'Hardened UNC Paths' is set to 'Enabled, with "Require Mutual Authentication", "Require Integrity", and "Require Privacy" set for all NETLOGON and SYSVOL shares'

Physical PDF page: **557**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths` / `\\*\NETLOGON`: `REG_SZ`, predicate `unc_flags`, target `"RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths` / `\\*\SYSVOL`: `REG_SZ`, predicate `unc_flags`, target `"RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Network Provider\Hardened UNC Paths`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-19-2-1"></a>
### 18.6.19.2.1 - Disable IPv6 (Ensure TCPIP6 Parameter 'DisabledComponents' is set to '0xff (255)')

Physical PDF page: **563**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters` / `DisabledComponents`: `REG_DWORD`, predicate `equal`, target `255`.

<a id="control-18-6-20-1"></a>
### 18.6.20.1 - Ensure 'Configuration of wireless settings using Windows Connect Now' is set to 'Disabled'

Physical PDF page: **566**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` / `EnableRegistrars`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` / `DisableUPnPRegistrar`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` / `DisableInBand802DOT11Registrar`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` / `DisableFlashConfigRegistrar`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` / `DisableWPDRegistrar`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Windows Connect Now\Configuration of wireless settings using Windows Connect Now`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-20-2"></a>
### 18.6.20.2 - Ensure 'Prohibit access of the Windows Connect Now wizards' is set to 'Enabled'

Physical PDF page: **569**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI` / `DisableWcnUi`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Windows Connect Now\Prohibit access of the Windows Connect Now wizards`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-21-1"></a>
### 18.6.21.1 - Ensure 'Minimize the number of simultaneous connections to the Internet or a Windows Domain' is set to 'Enabled: 3 = Prevent Wi-Fi when on Ethernet'

Physical PDF page: **572**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy` / `fMinimizeConnections`: `REG_DWORD`, predicate `equal`, target `3`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Windows Connection Manager\Minimize the number of simultaneous connections to the Internet or a Windows Domain`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-6-21-2"></a>
### 18.6.21.2 - Ensure 'Prohibit connection to non-domain networks when connected to domain authenticated network' is set to 'Enabled' (MS only)

Physical PDF page: **574**. Publisher assessment: **Automated**. Profiles: Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy` / `fBlockNonDomain`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Network\Windows Connection Manager\Prohibit connection to non-domain networks when connected to domain authenticated network`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-1"></a>
### 18.7.1 - Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled'

Physical PDF page: **577**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers` / `RegisterSpoolerRemoteRpcEndPoint`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers:Allow Print Spooler to accept client connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-2"></a>
### 18.7.2 - Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled'

Physical PDF page: **579**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` / `RedirectionguardPolicy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure Redirection Guard`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-3"></a>
### 18.7.3 - Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP'

Physical PDF page: **581**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` / `RpcUseNamedPipeProtocol`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC connection settings: Protocol to use for outgoing RPC connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-4"></a>
### 18.7.4 - Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default'

Physical PDF page: **583**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` / `RpcAuthentication`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC connection settings: Use authentication for outgoing RPC connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-5"></a>
### 18.7.5 - Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP'

Physical PDF page: **585**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` / `RpcProtocols`: `REG_DWORD`, predicate `equal`, target `5`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC listener settings: Configure protocol options for incoming RPC connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-6"></a>
### 18.7.6 - Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher

Physical PDF page: **587**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` / `ForceKerberosForRpc`: `REG_DWORD`, predicate `one_of`, target `[0, 1]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC listener settings: Configure protocol options for incoming RPC connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-7"></a>
### 18.7.7 - Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0'

Physical PDF page: **589**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` / `RpcTcpPort`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure RPC over TCP port`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-8"></a>
### 18.7.8 - Ensure 'Configure RPC packet level privacy setting for incoming connections' is set to 'Enabled'

Physical PDF page: **591**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Print` / `RpcAuthnLevelPrivacyEnabled`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure RPC packet level privacy setting for incoming connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-9"></a>
### 18.7.9 - Ensure 'Configure Windows protected print' is set to 'Enabled'

Physical PDF page: **593**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\WPP` / `WindowsProtectedPrintGroupPolicyState`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Configure Windows protected print`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-10"></a>
### 18.7.10 - Ensure 'Limits print driver installation to Administrators' is set to 'Enabled'

Physical PDF page: **595**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint` / `RestrictDriverInstallationToAdministrators`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Limits print driver installation to Administrators`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-11"></a>
### 18.7.11 - Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles'

Physical PDF page: **597**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` / `CopyFilesPolicy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Manage processing of Queue-specific files`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-12"></a>
### 18.7.12 - Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt'

Physical PDF page: **599**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint` / `NoWarningNoElevationOnInstall`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Point and Print Restrictions: When installing drivers for a new connection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-13"></a>
### 18.7.13 - Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt'

Physical PDF page: **601**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint` / `UpdatePromptSettings`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Point and Print Restrictions: When updating drivers for an existing connection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-14"></a>
### 18.7.14 - Ensure 'Require IPPS for IPP printers' is set to 'Enabled'

Physical PDF page: **603**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP` / `RequireIpps`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Require IPPS for IPP printers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-15"></a>
### 18.7.15 - Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate authority' is set to 'Enabled: Checked'

Physical PDF page: **605**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP` / `SecurityFlagsBlockUnknownCA`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Set TLS/SSL security policy for IPP printers: Disallow invalid certificate authority`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-16"></a>
### 18.7.16 - Ensure 'Set TLS/SSL security policy for IPP printers: Disallow non-server certificates' is set to 'Enabled: Checked'

Physical PDF page: **607**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP` / `SecurityFlagsBlockCertWrongUsage`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Set TLS/SSL security policy for IPP printers: Disallow non-server certificates`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-17"></a>
### 18.7.17 - Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate common name' is set to 'Enabled: Checked'

Physical PDF page: **609**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP` / `SecurityFlagsBlockCertCNInvalid`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Set TLS/SSL security policy for IPP printers: Disallow invalid certificate common name`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-7-18"></a>
### 18.7.18 - Ensure 'Set TLS/SSL security policy for IPP printers: Disallow invalid certificate date' is set to 'Enabled: Checked'

Physical PDF page: **611**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\IPP` / `SecurityFlagsBlockCertDateInvalid`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Printers\Set TLS/SSL security policy for IPP printers: Disallow invalid certificate date`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-8-1-1"></a>
### 18.8.1.1 - Ensure 'Turn off notifications network usage' is set to 'Enabled'

Physical PDF page: **614**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications` / `NoCloudApplicationNotification`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Start Menu and Taskbar\Turn off notifications network usage`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-3-1"></a>
### 18.9.3.1 - Ensure 'Include command line in process creation events' is set to 'Enabled'

Physical PDF page: **617**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit` / `ProcessCreationIncludeCmdLine_Enabled`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Audit Process Creation\Include command line in process creation events`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-4-1"></a>
### 18.9.4.1 - Ensure 'Encryption Oracle Remediation' is set to 'Enabled: Force Updated Clients'

Physical PDF page: **620**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters` / `AllowEncryptionOracle`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Credentials Delegation\Encryption Oracle Remediation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-4-2"></a>
### 18.9.4.2 - Ensure 'Remote host allows delegation of non-exportable credentials' is set to 'Enabled'

Physical PDF page: **622**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation` / `AllowProtectedCreds`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Credentials Delegation\Remote host allows delegation of non-exportable credentials`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-5-1"></a>
### 18.9.5.1 - Ensure 'Turn On Virtualization Based Security' is set to 'Enabled'

Physical PDF page: **625**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-2"></a>
### 18.9.5.2 - Ensure 'Turn On Virtualization Based Security: Select Platform Security Level' is set to 'Secure Boot' or higher

Physical PDF page: **627**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Select Platform Security Level`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-3"></a>
### 18.9.5.3 - Ensure 'Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity' is set to 'Enabled with UEFI lock'

Physical PDF page: **629**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-4"></a>
### 18.9.5.4 - Ensure 'Turn On Virtualization Based Security: Require UEFI Memory Attributes Table' is set to 'True (checked)'

Physical PDF page: **631**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Require UEFI Memory Attributes Table`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-5"></a>
### 18.9.5.5 - Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Enabled with UEFI lock' (MS Only)

Physical PDF page: **633**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Credential Guard Configuration`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-6"></a>
### 18.9.5.6 - Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only)

Physical PDF page: **636**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Credential Guard Configuration`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-5-7"></a>
### 18.9.5.7 - Ensure 'Turn On Virtualization Based Security: Secure Launch Configuration' is set to 'Enabled'

Physical PDF page: **638**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Secure Launch Configuration`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-7-2"></a>
### 18.9.7.2 - Ensure 'Prevent automatic download of applications associated with device metadata' is set to 'Enabled'

Physical PDF page: **641**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceMetadata` / `PreventDeviceMetadataFromNetwork`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Device Installation\Prevent automatic download of applications associated with device metadata`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-13-1"></a>
### 18.9.13.1 - Ensure 'Boot-Start Driver Initialization Policy' is set to 'Enabled: Good, unknown and bad but critical'

Physical PDF page: **645**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch` / `DriverLoadPolicy`: `REG_DWORD`, predicate `equal`, target `3`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Early Launch Antimalware\Boot-Start Driver Initialization Policy`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-17-1"></a>
### 18.9.17.1 - Ensure 'Enable / disable CLFS logfile authentication' is set to 'Enabled'

Physical PDF page: **648**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SYSTEM\CurrentControlSet\Policies` / `ClfsAuthenticationChecking`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Filesystem\Enable / disable CLFS logfile authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-19-2"></a>
### 18.9.19.2 - Ensure 'Configure security policy processing: Do not apply during periodic background processing' is set to 'Enabled: FALSE'

Physical PDF page: **651**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}` / `NoBackgroundPolicy`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Group Policy\Configure security policy processing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-19-3"></a>
### 18.9.19.3 - Ensure 'Configure security policy processing: Process even if the Group Policy objects have not changed' is set to 'Enabled: TRUE'

Physical PDF page: **653**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}` / `NoGPOListChanges`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Group Policy\Configure security policy processing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-19-4"></a>
### 18.9.19.4 - Ensure 'Continue experiences on this device' is set to 'Disabled'

Physical PDF page: **655**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `EnableCdp`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Group Policy\Continue experiences on this device`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-19-5"></a>
### 18.9.19.5 - Ensure 'Turn off background refresh of Group Policy' is set to 'Disabled'

Physical PDF page: **657**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `DisableBkGndGroupPolicy`: `REG_DWORD`, predicate `absent`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Group Policy\Turn off background refresh of Group Policy`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-1"></a>
### 18.9.20.1.1 - Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled'

Physical PDF page: **660**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` / `DisableWebPnPDownload`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off downloading of print drivers over HTTP`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-2"></a>
### 18.9.20.1.2 - Ensure 'Turn off handwriting personalization data sharing' is set to 'Enabled'

Physical PDF page: **662**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\TabletPC` / `PreventHandwritingDataSharing`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off handwriting personalization data sharing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-3"></a>
### 18.9.20.1.3 - Ensure 'Turn off handwriting recognition error reporting' is set to 'Enabled'

Physical PDF page: **664**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports` / `PreventHandwritingErrorReports`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off handwriting recognition error reporting`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-4"></a>
### 18.9.20.1.4 - Ensure 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com' is set to 'Enabled'

Physical PDF page: **666**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Internet Connection Wizard` / `ExitOnMSICW`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-5"></a>
### 18.9.20.1.5 - Ensure 'Turn off Internet download for Web publishing and online ordering wizards' is set to 'Enabled'

Physical PDF page: **668**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoWebServices`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Internet download for Web publishing and online ordering wizards`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-6"></a>
### 18.9.20.1.6 - Ensure 'Turn off printing over HTTP' is set to 'Enabled'

Physical PDF page: **670**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` / `DisableHTTPPrinting`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off printing over HTTP`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-7"></a>
### 18.9.20.1.7 - Ensure 'Turn off Registration if URL connection is referring to Microsoft.com' is set to 'Enabled'

Physical PDF page: **672**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Registration Wizard Control` / `NoRegistration`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Registration if URL connection is referring to Microsoft.com`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-8"></a>
### 18.9.20.1.8 - Ensure 'Turn off Search Companion content file updates' is set to 'Enabled'

Physical PDF page: **674**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\SearchCompanion` / `DisableContentFileUpdates`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Search Companion content file updates`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-9"></a>
### 18.9.20.1.9 - Ensure 'Turn off the "Order Prints" picture task' is set to 'Enabled'

Physical PDF page: **676**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoOnlinePrintsWizard`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off the "Order Prints" picture task`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-10"></a>
### 18.9.20.1.10 - Ensure 'Turn off the "Publish to Web" task for files and folders' is set to 'Enabled'

Physical PDF page: **678**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoPublishingWizard`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off the "Publish to Web" task for files and folders`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-11"></a>
### 18.9.20.1.11 - Ensure 'Turn off the Windows Messenger Customer Experience Improvement Program' is set to 'Enabled'

Physical PDF page: **680**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client` / `CEIP`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off the Windows Messenger Customer Experience Improvement Program`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-12"></a>
### 18.9.20.1.12 - Ensure 'Turn off Windows Customer Experience Improvement Program' is set to 'Enabled'

Physical PDF page: **682**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows` / `CEIPEnable`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Windows Customer Experience Improvement Program`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-20-1-13"></a>
### 18.9.20.1.13 - Ensure 'Turn off Windows Error Reporting' is set to 'Enabled'

Physical PDF page: **684**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting` / `Disabled`: `REG_DWORD`, predicate `equal`, target `1`.
- `HKLM:\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting` / `DoReport`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication settings\Turn off Windows Error Reporting`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-23-1"></a>
### 18.9.23.1 - Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic'

Physical PDF page: **687**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters` / `DevicePKInitBehavior`: `REG_DWORD`, predicate `equal`, target `0`.
- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters` / `DevicePKInitEnabled`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Kerberos\Support device authentication using certificate`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-24-1"></a>
### 18.9.24.1 - Ensure 'Enumeration policy for external devices incompatible with Kernel DMA Protection' is set to 'Enabled: Block All'

Physical PDF page: **690**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection` / `DeviceEnumerationPolicy`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Kernel DMA Protection\Enumeration policy for external devices incompatible with Kernel DMA Protection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-26-1"></a>
### 18.9.26.1 - Ensure 'Configure password backup directory' is set to 'Enabled: Active Directory' or 'Enabled: Azure Active Directory' (MS only)

Physical PDF page: **693**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Configure password backup directory`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-2"></a>
### 18.9.26.2 - Ensure 'Do not allow password expiration time longer than required by policy' is set to 'Enabled' (MS only)

Physical PDF page: **695**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Do not allow password expiration time longer than required by policy`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-3"></a>
### 18.9.26.3 - Ensure 'Enable password encryption' is set to 'Enabled' (MS only)

Physical PDF page: **697**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Enable password encryption`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-4"></a>
### 18.9.26.4 - Ensure 'Password Settings: Password Complexity' is set to 'Enabled: Large letters + small letters + numbers + specials' or higher (MS only)

Physical PDF page: **700**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-5"></a>
### 18.9.26.5 - Ensure 'Password Settings: Password Length' is set to 'Enabled: 15 or more' (MS only)

Physical PDF page: **703**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-6"></a>
### 18.9.26.6 - Ensure 'Password Settings: Password Age (Days)' is set to 'Enabled: 30 or fewer' (MS only)

Physical PDF page: **706**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-7"></a>
### 18.9.26.7 - Ensure 'Post-authentication actions: Grace period (hours)' is set to 'Enabled: 8 or fewer hours, but not 0' (MS only)

Physical PDF page: **708**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Post- authentication actions: Grace period (hours)`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-26-8"></a>
### 18.9.26.8 - Ensure 'Post-authentication actions: Actions' is set to 'Enabled: Reset the password and logoff the managed account' or higher (MS only)

Physical PDF page: **710**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Manual disposition - `deployment_prerequisites`.** Deployment depends on hardware/firmware support, domain or Entra enrollment, recovery and password-backup prerequisites. A local registry write cannot establish those conditions. The platform/identity owner must validate them, deploy the documented GPO in a maintenance window and verify operational enforcement.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\LAPS\Post- authentication actions: Actions`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

The identity owner must confirm directory/Entra join, LAPS schema/permissions, authorized recovery readers, successful password backup and client processing before rollout. Verify successful password rotation and protected recovery access using the organization's approved LAPS process. Keep passwords out of reports and CI logs.

<a id="control-18-9-27-1"></a>
### 18.9.27.1 - Ensure 'Allow Custom SSPs and APs to be loaded into LSASS' is set to 'Disabled' (DC only)

Physical PDF page: **714**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Local Security Authority\Allow Custom SSPs and APs to be loaded into LSASS`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-27-2"></a>
### 18.9.27.2 - Ensure 'Configures LSASS to run as a protected process' is set to 'Enabled: Enabled with UEFI Lock'

Physical PDF page: **716**. Publisher assessment: **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Local Security Authority\Configures LSASS to run as a protected process`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-28-1"></a>
### 18.9.28.1 - Ensure 'Disallow copying of user input methods to the system account for sign-in' is set to 'Enabled'

Physical PDF page: **720**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Control Panel\International` / `BlockUserInputMethodsForSignIn`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Locale Services\Disallow copying of user input methods to the system account for sign-in`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-1"></a>
### 18.9.29.1 - Ensure 'Block user from showing account details on sign-in' is set to 'Enabled'

Physical PDF page: **723**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `BlockUserFromShowingAccountDetailsOnSignin`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Block user from showing account details on sign-in`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-2"></a>
### 18.9.29.2 - Ensure 'Do not display network selection UI' is set to 'Enabled'

Physical PDF page: **725**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `DontDisplayNetworkSelectionUI`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Do not display network selection UI`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-3"></a>
### 18.9.29.3 - Ensure 'Do not enumerate connected users on domain- joined computers' is set to 'Enabled'

Physical PDF page: **727**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `DontEnumerateConnectedUsers`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Do not enumerate connected users on domain-joined computers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-4"></a>
### 18.9.29.4 - Ensure 'Enumerate local users on domain-joined computers' is set to 'Disabled' (MS only)

Physical PDF page: **729**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `EnumerateLocalUsers`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Enumerate local users on domain-joined computers`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-5"></a>
### 18.9.29.5 - Ensure 'Turn off app notifications on the lock screen' is set to 'Enabled'

Physical PDF page: **731**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `DisableLockScreenAppNotifications`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Turn off app notifications on the lock screen`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-29-6"></a>
### 18.9.29.6 - Ensure 'Turn on convenience PIN sign-in' is set to 'Disabled'

Physical PDF page: **733**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `AllowDomainPINLogon`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Logon\Turn on convenience PIN sign-in`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-31-1-1"></a>
### 18.9.31.1.1 - Ensure 'Block NetBIOS-based discovery for domain controller location' is set to 'Enabled'

Physical PDF page: **736**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Netlogon\Parameters` / `BlockNetbiosDiscovery`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Net Logon\DC Locator DNS Records\Block NetBIOS-based discovery for domain controller location`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-33-1"></a>
### 18.9.33.1 - Ensure 'Allow Clipboard synchronization across devices' is set to 'Disabled'

Physical PDF page: **739**. Publisher assessment: **Automated**. Profiles: Level 2 - Member Server, Level 2 - Domain Controller.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `AllowCrossDeviceClipboard`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\OS Policies\Allow Clipboard synchronization across devices`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-33-2"></a>
### 18.9.33.2 - Ensure 'Allow upload of User Activities' is set to 'Disabled'

Physical PDF page: **741**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `UploadUserActivities`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\OS Policies\Allow upload of User Activities`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-35-6-1"></a>
### 18.9.35.6.1 - Ensure 'Allow network connectivity during connected- standby (on battery)' is set to 'Disabled'

Physical PDF page: **745**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9` / `DCSettingIndex`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Allow network connectivity during connected-standby (on battery)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-35-6-2"></a>
### 18.9.35.6.2 - Ensure 'Allow network connectivity during connected- standby (plugged in)' is set to 'Disabled'

Physical PDF page: **747**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9` / `ACSettingIndex`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Allow network connectivity during connected-standby (plugged in)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-35-6-3"></a>
### 18.9.35.6.3 - Ensure 'Require a password when a computer wakes (on battery)' is set to 'Enabled'

Physical PDF page: **749**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51` / `DCSettingIndex`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Require a password when a computer wakes (on battery)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-35-6-4"></a>
### 18.9.35.6.4 - Ensure 'Require a password when a computer wakes (plugged in)' is set to 'Enabled'

Physical PDF page: **751**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51` / `ACSettingIndex`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Power Management\Sleep Settings\Require a password when a computer wakes (plugged in)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-37-1"></a>
### 18.9.37.1 - Ensure 'Configure Offer Remote Assistance' is set to 'Disabled'

Physical PDF page: **754**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fAllowUnsolicited`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Remote Assistance\Configure Offer Remote Assistance`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-37-2"></a>
### 18.9.37.2 - Ensure 'Configure Solicited Remote Assistance' is set to 'Disabled'

Physical PDF page: **756**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fAllowToGetHelp`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Remote Assistance\Configure Solicited Remote Assistance`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-38-1"></a>
### 18.9.38.1 - Ensure 'Enable RPC Endpoint Mapper Client Authentication' is set to 'Enabled' (MS only)

Physical PDF page: **759**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc` / `EnableAuthEpResolution`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Remote Procedure Call\Enable RPC Endpoint Mapper Client Authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-38-2"></a>
### 18.9.38.2 - Ensure 'Restrict Unauthenticated RPC clients' is set to 'Enabled: Authenticated' (MS only)

Physical PDF page: **761**. Publisher assessment: **Automated**. Profiles: Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc` / `RestrictRemoteClients`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Remote Procedure Call\Restrict Unauthenticated RPC clients`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-41-1"></a>
### 18.9.41.1 - Ensure 'Configure SAM change password RPC methods policy' is set to 'Enabled: Allow strong encryption change password RPC method only' (DC only)

Physical PDF page: **764**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Security Account Manager\Configure SAM change password RPC methods policy`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-41-2"></a>
### 18.9.41.2 - Ensure 'Configure SAM change password RPC methods policy' is set to 'Enabled: Block all change password RPC methods' (MS only)

Physical PDF page: **766**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\SAM` / `SamrChangeUserPasswordApiPolicy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Security Account Manager\Configure SAM change password RPC methods policy`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-41-3"></a>
### 18.9.41.3 - Ensure 'Configure validation of ROCA-vulnerable WHfB keys during authentication' is set to 'Enabled: Block' (DC only)

Physical PDF page: **768**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller.

**Manual disposition - `outside_member_profile`.** This recommendation belongs to a Domain Controller or optional NG profile. The Member Server role cannot safely enforce that profile; the matching profile owner must assess and apply the documented GPO.

Policy location: `Computer Configuration\Policies\Administrative Templates\System\Security Account Manager\Configure validation of ROCA-vulnerable WHfB keys during authentication`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

<a id="control-18-9-49-5-1"></a>
### 18.9.49.5.1 - Ensure 'Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support provider' is set to 'Disabled'

Physical PDF page: **774**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy` / `DisableQueryRemoteServer`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Troubleshooting and Diagnostics\Microsoft Support Diagnostic Tool\Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support provider`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-49-11-1"></a>
### 18.9.49.11.1 - Ensure 'Enable/Disable PerfTrack' is set to 'Disabled'

Physical PDF page: **778**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WDI\{9c5a40da-b965-4fc3-8781-88dd50a6299d}` / `ScenarioExecutionEnabled`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Troubleshooting and Diagnostics\Windows Performance PerfTrack\Enable/Disable PerfTrack`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-51-1"></a>
### 18.9.51.1 - Ensure 'Turn off the advertising ID' is set to 'Enabled'

Physical PDF page: **781**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo` / `DisabledByGroupPolicy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\User Profiles\Turn off the advertising ID`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-53-1-1"></a>
### 18.9.53.1.1 - Ensure 'Enable Windows NTP Client' is set to 'Enabled'

Physical PDF page: **784**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient` / `Enabled`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Windows Time Service\Time Providers\Enable Windows NTP Client`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-9-53-1-2"></a>
### 18.9.53.1.2 - Ensure 'Enable Windows NTP Server' is set to 'Disabled' (MS only)

Physical PDF page: **786**. Publisher assessment: **Automated**. Profiles: Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpServer` / `Enabled`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\System\Windows Time Service\Time Providers\Enable Windows NTP Server`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-4-1"></a>
### 18.10.4.1 - Ensure 'Allow a Windows app to share application data between users' is set to 'Disabled'

Physical PDF page: **789**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\AppModel\StateManager` / `AllowSharedLocalAppData`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\App Package Deployment\Allow a Windows app to share application data between users`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-4-2"></a>
### 18.10.4.2 - Ensure 'Not allow per-user unsigned packages to install by default (requires explicitly allow per install)' is set to 'Enabled'

Physical PDF page: **791**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Appx` / `DisablePerUserUnsignedPackagesByDefault`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\App Package Deployment\Not allow per-user unsigned packages to install by default (requires explicitly allow per install)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-6-1"></a>
### 18.10.6.1 - Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled'

Physical PDF page: **794**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `MSAOptional`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\App runtime\Allow Microsoft accounts to be optional`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-8-1"></a>
### 18.10.8.1 - Ensure 'Disallow Autoplay for non-volume devices' is set to 'Enabled'

Physical PDF page: **797**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` / `NoAutoplayfornonVolume`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\AutoPlay Policies\Disallow Autoplay for non-volume devices`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-8-2"></a>
### 18.10.8.2 - Ensure 'Set the default behavior for AutoRun' is set to 'Enabled: Do not execute any autorun commands'

Physical PDF page: **799**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoAutorun`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\AutoPlay Policies\Set the default behavior for AutoRun`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-8-3"></a>
### 18.10.8.3 - Ensure 'Turn off Autoplay' is set to 'Enabled: All drives'

Physical PDF page: **801**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `NoDriveTypeAutoRun`: `REG_DWORD`, predicate `equal`, target `255`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\AutoPlay Policies\Turn off Autoplay`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-9-1-1"></a>
### 18.10.9.1.1 - Ensure 'Configure enhanced anti-spoofing' is set to 'Enabled'

Physical PDF page: **804**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures` / `EnhancedAntiSpoofing`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Biometrics\Facial Features\Configure enhanced anti-spoofing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-11-1"></a>
### 18.10.11.1 - Ensure 'Allow Use of Camera' is set to 'Disabled'

Physical PDF page: **807**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Camera` / `AllowCamera`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Camera\Allow Use of Camera`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-13-1"></a>
### 18.10.13.1 - Ensure 'Turn off cloud consumer account state content' is set to 'Enabled'

Physical PDF page: **810**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent` / `DisableConsumerAccountStateContent`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off cloud consumer account state content`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-13-2"></a>
### 18.10.13.2 - Ensure 'Turn off cloud optimized content' is set to 'Enabled'

Physical PDF page: **812**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent` / `DisableCloudOptimizedContent`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off cloud optimized content`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-14-1"></a>
### 18.10.14.1 - Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always'

Physical PDF page: **815**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Connect` / `RequirePinForPairing`: `REG_DWORD`, predicate `one_of`, target `[1, 2]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Connect\Require pin for pairing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-15-1"></a>
### 18.10.15.1 - Ensure 'Do not display the password reveal button' is set to 'Enabled'

Physical PDF page: **818**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI` / `DisablePasswordReveal`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Credential User Interface\Do not display the password reveal button`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-15-2"></a>
### 18.10.15.2 - Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled'

Physical PDF page: **820**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI` / `EnumerateAdministrators`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Credential User Interface\Enumerate administrator accounts on elevation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-1"></a>
### 18.10.16.1 - Ensure 'Allow Diagnostic Data' is set to 'Enabled: Diagnostic data off (not recommended)' or 'Enabled: Send required diagnostic data'

Physical PDF page: **823**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `AllowTelemetry`: `REG_DWORD`, predicate `one_of`, target `[0, 1]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Allow Diagnostic Data`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-2"></a>
### 18.10.16.2 - Ensure 'Configure Authenticated Proxy usage for the Connected User Experience and Telemetry service' is set to 'Enabled: Disable Authenticated Proxy usage'

Physical PDF page: **826**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `DisableEnterpriseAuthProxy`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Configure Authenticated Proxy usage for the Connected User Experience and Telemetry service`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-3"></a>
### 18.10.16.3 - Ensure 'Do not show feedback notifications' is set to 'Enabled'

Physical PDF page: **828**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `DoNotShowFeedbackNotifications`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Do not show feedback notifications`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-4"></a>
### 18.10.16.4 - Ensure 'Enable OneSettings Auditing' is set to 'Enabled'

Physical PDF page: **830**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `EnableOneSettingsAuditing`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Enable OneSettings Auditing`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-5"></a>
### 18.10.16.5 - Ensure 'Limit Diagnostic Log Collection' is set to 'Enabled'

Physical PDF page: **832**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `LimitDiagnosticLogCollection`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Limit Diagnostic Log Collection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-16-6"></a>
### 18.10.16.6 - Ensure 'Limit Dump Collection' is set to 'Enabled'

Physical PDF page: **834**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` / `LimitDumpCollection`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Data Collection and Preview Builds\Limit Dump Collection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-1"></a>
### 18.10.18.1 - Ensure 'Enable App Installer' is set to 'Disabled'

Physical PDF page: **837**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableAppInstaller`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-2"></a>
### 18.10.18.2 - Ensure 'Enable App Installer Experimental Features' is set to 'Disabled'

Physical PDF page: **839**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableExperimentalFeatures`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer Experimental Features`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-3"></a>
### 18.10.18.3 - Ensure 'Enable App Installer Hash Override' is set to 'Disabled'

Physical PDF page: **841**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableHashOverride`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer Hash Override`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-4"></a>
### 18.10.18.4 - Ensure 'Enable App Installer Local Archive Malware Scan Override' is set to 'Disabled'

Physical PDF page: **843**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableLocalArchiveMalwareScanOverride`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer Local Archive Malware Scan Override`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-5"></a>
### 18.10.18.5 - Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled'

Physical PDF page: **845**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableBypassCertificatePinningForMicrosoftStore`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer Microsoft Store Source Certificate Validation Bypass`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-6"></a>
### 18.10.18.6 - Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled'

Physical PDF page: **847**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableMSAppInstallerProtocol`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable App Installer ms-appinstaller protocol`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-18-7"></a>
### 18.10.18.7 - Ensure 'Enable Windows Package Manager command line interfaces' is set to 'Disabled'

Physical PDF page: **849**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` / `EnableWindowsPackageManagerCommandLineInterfaces`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Desktop App Installer\Enable Windows Package Manager command line interfaces`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-1-1"></a>
### 18.10.26.1.1 - Ensure 'Application: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Physical PDF page: **853**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application` / `Retention`: `REG_SZ`, predicate `equal`, target `"0"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Application\Control Event Log behavior when the log file reaches its maximum size`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-1-2"></a>
### 18.10.26.1.2 - Ensure 'Application: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Physical PDF page: **855**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application` / `MaxSize`: `REG_DWORD`, predicate `range`, target `32768 through 4294967295 inclusive; remediation target 32768`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Application\Specify the maximum log file size (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-2-1"></a>
### 18.10.26.2.1 - Ensure 'Security: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Physical PDF page: **858**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security` / `Retention`: `REG_SZ`, predicate `equal`, target `"0"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Security\Control Event Log behavior when the log file reaches its maximum size`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-2-2"></a>
### 18.10.26.2.2 - Ensure 'Security: Specify the maximum log file size (KB)' is set to 'Enabled: 196,608 or greater'

Physical PDF page: **860**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security` / `MaxSize`: `REG_DWORD`, predicate `range`, target `196608 through 4294967295 inclusive; remediation target 196608`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Security\Specify the maximum log file size (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-3-1"></a>
### 18.10.26.3.1 - Ensure 'Setup: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Physical PDF page: **863**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup` / `Retention`: `REG_SZ`, predicate `equal`, target `"0"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Setup\Control Event Log behavior when the log file reaches its maximum size`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-3-2"></a>
### 18.10.26.3.2 - Ensure 'Setup: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Physical PDF page: **865**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup` / `MaxSize`: `REG_DWORD`, predicate `range`, target `32768 through 4294967295 inclusive; remediation target 32768`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\Setup\Specify the maximum log file size (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-4-1"></a>
### 18.10.26.4.1 - Ensure 'System: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Physical PDF page: **868**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System` / `Retention`: `REG_SZ`, predicate `equal`, target `"0"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\System\Control Event Log behavior when the log file reaches its maximum size`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-26-4-2"></a>
### 18.10.26.4.2 - Ensure 'System: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Physical PDF page: **870**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System` / `MaxSize`: `REG_DWORD`, predicate `range`, target `32768 through 4294967295 inclusive; remediation target 32768`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Event Log Service\System\Specify the maximum log file size (KB)`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-29-2"></a>
### 18.10.29.2 - Ensure 'Do not apply the Mark of the Web tag to files copied from insecure sources' is set to 'Disabled'

Physical PDF page: **873**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` / `DisableMotWOnInsecurePathCopy`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\File Explorer\Do not apply the Mark of the Web tag to files copied from insecure sources`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-29-3"></a>
### 18.10.29.3 - Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled'

Physical PDF page: **875**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` / `NoDataExecutionPrevention`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\File Explorer\Turn off Data Execution Prevention for Explorer`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-29-4"></a>
### 18.10.29.4 - Ensure 'Turn off heap termination on corruption' is set to 'Disabled'

Physical PDF page: **877**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` / `NoHeapTerminationOnCorruption`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\File Explorer\Turn off heap termination on corruption`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-29-5"></a>
### 18.10.29.5 - Ensure 'Turn off shell protocol protected mode' is set to 'Disabled'

Physical PDF page: **879**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` / `PreXPSP2ShellProtocolBehavior`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\File Explorer\Turn off shell protocol protected mode`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-36-1"></a>
### 18.10.36.1 - Ensure 'Turn off location' is set to 'Enabled'

Physical PDF page: **883**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors` / `DisableLocation`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Location and Sensors\Turn off location`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-40-1"></a>
### 18.10.40.1 - Ensure 'Allow Message Service Cloud Sync' is set to 'Disabled'

Physical PDF page: **886**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Messaging` / `AllowMessageSync`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Messaging\Allow Message Service Cloud Sync`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-41-1"></a>
### 18.10.41.1 - Ensure 'Block all consumer Microsoft account user authentication' is set to 'Enabled'

Physical PDF page: **889**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftAccount` / `DisableUserAuth`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Microsoft accounts\Block all consumer Microsoft account user authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-2-2"></a>
### 18.10.57.2.2 - Ensure 'Do not allow passwords to be saved' is set to 'Enabled'

Physical PDF page: **896**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `DisablePasswordSaving`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Connection Client\Do not allow passwords to be saved`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-2-1"></a>
### 18.10.57.3.2.1 - Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled'

Physical PDF page: **899**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fSingleSessionPerUser`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Connections\Restrict Remote Desktop Services users to a single Remote Desktop Services session`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-1"></a>
### 18.10.57.3.3.1 - Ensure 'Allow UI Automation redirection' is set to 'Disabled'

Physical PDF page: **902**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `EnableUiaRedirection`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Allow UI Automation redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-2"></a>
### 18.10.57.3.3.2 - Ensure 'Do not allow COM port redirection' is set to 'Enabled'

Physical PDF page: **904**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisableCcm`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow COM port redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-3"></a>
### 18.10.57.3.3.3 - Ensure 'Do not allow drive redirection' is set to 'Enabled'

Physical PDF page: **906**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisableCdm`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow drive redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-4"></a>
### 18.10.57.3.3.4 - Ensure 'Do not allow location redirection' is set to 'Enabled'

Physical PDF page: **908**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisableLocationRedir`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow location redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-5"></a>
### 18.10.57.3.3.5 - Ensure 'Do not allow LPT port redirection' is set to 'Enabled'

Physical PDF page: **910**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisableLPT`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow LPT port redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-6"></a>
### 18.10.57.3.3.6 - Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled'

Physical PDF page: **912**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisablePNPRedir`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow supported Plug and Play device redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-7"></a>
### 18.10.57.3.3.7 - Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled'

Physical PDF page: **914**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fDisableWebAuthn`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Do not allow WebAuthn redirection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-3-8"></a>
### 18.10.57.3.3.8 - Ensure 'Restrict clipboard transfer from server to client' is set to 'Enabled: Disable clipboard transfers from server to client'

Physical PDF page: **916**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `SCClipLevel`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Device and Resource Redirection\Restrict clipboard transfer from server to client`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-9-1"></a>
### 18.10.57.3.9.1 - Ensure 'Always prompt for password upon connection' is set to 'Enabled'

Physical PDF page: **920**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fPromptForPassword`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Security\Always prompt for password upon connection`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-9-2"></a>
### 18.10.57.3.9.2 - Ensure 'Require secure RPC communication' is set to 'Enabled'

Physical PDF page: **922**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `fEncryptRPCTraffic`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Security\Require secure RPC communication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-9-3"></a>
### 18.10.57.3.9.3 - Ensure 'Require use of specific security layer for remote (RDP) connections' is set to 'Enabled: SSL'

Physical PDF page: **924**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `SecurityLayer`: `REG_DWORD`, predicate `equal`, target `2`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Security\Require use of specific security layer for remote (RDP) connections`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-9-4"></a>
### 18.10.57.3.9.4 - Ensure 'Require user authentication for remote connections by using Network Level Authentication' is set to 'Enabled'

Physical PDF page: **926**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `UserAuthentication`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Security\Require user authentication for remote connections by using Network Level Authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-9-5"></a>
### 18.10.57.3.9.5 - Ensure 'Set client connection encryption level' is set to 'Enabled: High Level'

Physical PDF page: **928**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `MinEncryptionLevel`: `REG_DWORD`, predicate `equal`, target `3`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Security\Set client connection encryption level`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-10-1"></a>
### 18.10.57.3.10.1 - Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)'

Physical PDF page: **931**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `MaxIdleTime`: `REG_DWORD`, predicate `range`, target `1 through 900000 inclusive; remediation target 900000`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Session Time Limits\Set time limit for active but idle Remote Desktop Services sessions`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-11-1"></a>
### 18.10.57.3.11.1 - Ensure 'Do not delete temp folders upon exit' is set to 'Disabled'

Physical PDF page: **935**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `DeleteTempDirsOnExit`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Temporary Folders\Do not delete temp folders upon exit`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-57-3-11-2"></a>
### 18.10.57.3.11.2 - Ensure 'Do not use temporary folders per session' is set to 'Disabled'

Physical PDF page: **937**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` / `PerSessionTempDir`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Remote Desktop Services\Remote Desktop Session Host\Temporary Folders\Do not use temporary folders per session`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-58-1"></a>
### 18.10.58.1 - Ensure 'Prevent downloading of enclosures' is set to 'Enabled'

Physical PDF page: **940**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds` / `DisableEnclosureDownload`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\RSS Feeds\Prevent downloading of enclosures`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-59-2"></a>
### 18.10.59.2 - Ensure 'Allow Cloud Search' is set to 'Enabled: Disable Cloud Search'

Physical PDF page: **943**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` / `AllowCloudSearch`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Search\Allow Cloud Search`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-59-3"></a>
### 18.10.59.3 - Ensure 'Allow indexing of encrypted files' is set to 'Disabled'

Physical PDF page: **945**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` / `AllowIndexingEncryptedStoresOrItems`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Search\Allow indexing of encrypted files`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-59-4"></a>
### 18.10.59.4 - Ensure 'Allow search highlights' is set to 'Disabled'

Physical PDF page: **947**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` / `EnableDynamicContentInWSB`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Search\Allow search highlights`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-63-1"></a>
### 18.10.63.1 - Ensure 'Turn off KMS Client Online AVS Validation' is set to 'Enabled'

Physical PDF page: **950**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform` / `NoGenTicket`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Software Protection Platform\Turn off KMS Client Online AVS Validation`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-77-2-1"></a>
### 18.10.77.2.1 - Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass'

Physical PDF page: **955**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `EnableSmartScreen`: `REG_DWORD`, predicate `equal`, target `1`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` / `ShellSmartScreenLevel`: `REG_SZ`, predicate `equal`, target `"Block"`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Defender SmartScreen\Explorer\Configure Windows Defender SmartScreen`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-81-1"></a>
### 18.10.81.1 - Ensure 'Allow suggested apps in Windows Ink Workspace' is set to 'Disabled'

Physical PDF page: **958**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace` / `AllowSuggestedAppsInWindowsInkWorkspace`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Ink Workspace\Allow suggested apps in Windows Ink Workspace`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-81-2"></a>
### 18.10.81.2 - Ensure 'Allow Windows Ink Workspace' is set to 'Enabled: On, but disallow access above lock' OR 'Enabled: Disabled'

Physical PDF page: **960**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace` / `AllowWindowsInkWorkspace`: `REG_DWORD`, predicate `one_of`, target `[0, 1]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Ink Workspace\Allow Windows Ink Workspace`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-82-1"></a>
### 18.10.82.1 - Ensure 'Allow user control over installs' is set to 'Disabled'

Physical PDF page: **963**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` / `EnableUserControl`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Installer\Allow user control over installs`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-82-2"></a>
### 18.10.82.2 - Ensure 'Always install with elevated privileges' is set to 'Disabled'

Physical PDF page: **965**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` / `AlwaysInstallElevated`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Installer\Always install with elevated privileges`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-82-3"></a>
### 18.10.82.3 - Ensure 'Prevent Internet Explorer security prompt for Windows Installer scripts' is set to 'Disabled'

Physical PDF page: **967**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` / `SafeForScripting`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Installer\Prevent Internet Explorer security prompt for Windows Installer scripts`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-83-1"></a>
### 18.10.83.1 - Ensure 'Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.' is set to 'Disabled'

Physical PDF page: **970**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `EnableMPR`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Logon Options\Configure the transmission of the user's password in the content of MPR notifications sent by winlogon.`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-83-2"></a>
### 18.10.83.2 - Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled'

Physical PDF page: **972**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` / `DisableAutomaticRestartSignOn`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Logon Options\Sign-in and lock last interactive user automatically after a restart`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-88-1"></a>
### 18.10.88.1 - Ensure 'Turn on PowerShell Script Block Logging' is set to 'Enabled'

Physical PDF page: **975**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` / `EnableScriptBlockLogging`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows PowerShell\Turn on PowerShell Script Block Logging`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-88-2"></a>
### 18.10.88.2 - Ensure 'Turn on PowerShell Transcription' is set to 'Enabled'

Physical PDF page: **977**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription` / `EnableTranscripting`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows PowerShell\Turn on PowerShell Transcription`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-1-1"></a>
### 18.10.90.1.1 - Ensure 'Allow Basic authentication' is set to 'Disabled'

Physical PDF page: **980**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` / `AllowBasic`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Client\Allow Basic authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-1-2"></a>
### 18.10.90.1.2 - Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Physical PDF page: **982**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` / `AllowUnencryptedTraffic`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Client\Allow unencrypted traffic`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-1-3"></a>
### 18.10.90.1.3 - Ensure 'Disallow Digest authentication' is set to 'Enabled'

Physical PDF page: **984**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` / `AllowDigest`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Client\Disallow Digest authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-2-1"></a>
### 18.10.90.2.1 - Ensure 'Allow Basic authentication' is set to 'Disabled'

Physical PDF page: **987**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` / `AllowBasic`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Service\Allow Basic authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-2-2"></a>
### 18.10.90.2.2 - Ensure 'Allow remote server management through WinRM' is set to 'Disabled'

Physical PDF page: **989**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` / `AllowAutoConfig`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Service\Allow remote server management through WinRM`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-2-3"></a>
### 18.10.90.2.3 - Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Physical PDF page: **991**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` / `AllowUnencryptedTraffic`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Service\Allow unencrypted traffic`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-90-2-4"></a>
### 18.10.90.2.4 - Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled'

Physical PDF page: **993**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` / `DisableRunAs`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Management (WinRM)\WinRM Service\Disallow WinRM from storing RunAs credentials`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-91-1"></a>
### 18.10.91.1 - Ensure 'Allow Remote Shell Access' is set to 'Disabled'

Physical PDF page: **996**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS` / `AllowRemoteShellAccess`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Remote Shell\Allow Remote Shell Access`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-93-2-1"></a>
### 18.10.93.2.1 - Ensure 'Prevent users from modifying settings' is set to 'Enabled'

Physical PDF page: **999**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection` / `DisallowExploitProtectionOverride`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Security\App and browser protection\Prevent users from modifying settings`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-94-1-1"></a>
### 18.10.94.1.1 - Ensure 'No auto-restart with logged on users for scheduled automatic updates installations' is set to 'Disabled'

Physical PDF page: **1002**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `NoAutoRebootWithLoggedOnUsers`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Legacy Policies\No auto-restart with logged on users for scheduled automatic updates installations`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-94-2-1"></a>
### 18.10.94.2.1 - Ensure 'Configure Automatic Updates' is set to 'Enabled'

Physical PDF page: **1005**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `NoAutoUpdate`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Manage end user experience\Configure Automatic Updates`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-94-2-2"></a>
### 18.10.94.2.2 - Ensure 'Configure Automatic Updates: Scheduled install day' is set to '0 - Every day'

Physical PDF page: **1008**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` / `ScheduledInstallDay`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Manage end user experience\Configure Automatic Updates: Scheduled install day`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-94-4-1"></a>
### 18.10.94.4.1 - Ensure 'Manage preview builds' is set to 'Disabled'

Physical PDF page: **1011**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` / `ManagePreviewBuildsPolicyValue`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Manage updates offered from Windows Update\Manage preview builds`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-10-94-4-2"></a>
### 18.10.94.4.2 - Ensure 'Select when Quality Updates are received' is set to 'Enabled: 0 days'

Physical PDF page: **1013**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` / `DeferQualityUpdates`: `REG_DWORD`, predicate `equal`, target `1`.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` / `DeferQualityUpdatesPeriodInDays`: `REG_DWORD`, predicate `equal`, target `0`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Windows Components\Windows Update\Manage updates offered from Windows Update\Select when Quality Updates are received`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-11-1"></a>
### 18.11.1 - Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked'

Physical PDF page: **1016**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp` / `DisableWpad`: `REG_DWORD`, predicate `equal`, target `1`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Center for Internet Security (CIS)\Additional Benchmark Settings\Disable HTTP proxy features: Disable WPAD`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-18-11-2"></a>
### 18.11.2 - Ensure 'Disable HTTP proxy features: Disable proxy authentication' is set to 'Enabled: Disable authentication over loopback interfaces' or higher

Physical PDF page: **1018**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Automated configuration handler:** `registry_policy` using `ansible.windows.win_reg_stat / win_regedit`. Audit reads this setting without modification; remediation writes only a selected noncompliant approved value, followed by independent read-back.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings` / `DisableProxyAuthenticationSchemes`: `REG_DWORD`, predicate `one_of`, target `[256, 287]`.

GPO remediation and persistence check: `Computer Configuration\Policies\Administrative Templates\Center for Internet Security (CIS)\Additional Benchmark Settings\Disable HTTP proxy features: Disable proxy authentication`. Compare the effective result after policy refresh/restart in the deployment window.

<a id="control-19-5-1-1"></a>
### 19.5.1.1 - Ensure 'Turn off toast notifications on the lock screen' is set to 'Enabled'

Physical PDF page: **1023**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Start Menu and Taskbar\Notifications\Turn off toast notifications on the lock screen`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-6-6-1-1"></a>
### 19.6.6.1.1 - Ensure 'Turn off Help Experience Improvement Program' is set to 'Enabled'

Physical PDF page: **1027**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication Settings\Turn off Help Experience Improvement Program`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-5-1"></a>
### 19.7.5.1 - Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled'

Physical PDF page: **1031**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\Do not preserve zone information in file attachments`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-5-2"></a>
### 19.7.5.2 - Ensure 'Notify antivirus programs when opening attachments' is set to 'Enabled'

Physical PDF page: **1033**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\Notify antivirus programs when opening attachments`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-8-1"></a>
### 19.7.8.1 - Ensure 'Configure Windows spotlight on lock screen' is set to 'Disabled'

Physical PDF page: **1036**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Configure Windows spotlight on lock screen`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-8-2"></a>
### 19.7.8.2 - Ensure 'Do not suggest third-party content in Windows spotlight' is set to 'Enabled'

Physical PDF page: **1038**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Do not suggest third-party content in Windows spotlight`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-8-3"></a>
### 19.7.8.3 - Ensure 'Do not use diagnostic data for tailored experiences' is set to 'Enabled'

Physical PDF page: **1040**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Do not use diagnostic data for tailored experiences`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-8-4"></a>
### 19.7.8.4 - Ensure 'Turn off all Windows spotlight features' is set to 'Enabled'

Physical PDF page: **1042**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off all Windows spotlight features`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-8-5"></a>
### 19.7.8.5 - Ensure 'Turn off Spotlight collection on Desktop' is set to 'Enabled'

Physical PDF page: **1044**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off Spotlight collection on Desktop`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-26-1"></a>
### 19.7.26.1 - Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled'

Physical PDF page: **1050**. Publisher assessment: **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Network Sharing\Prevent users from sharing files within their profile.`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

<a id="control-19-7-46-2-1"></a>
### 19.7.46.2.1 - Ensure 'Prevent Codec Download' is set to 'Enabled'

Physical PDF page: **1057**. Publisher assessment: **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Manual disposition - `user_gpo_scope`.** This is a user policy. The machine connection identity is not the assessed user population. A domain administrator must deploy and verify the documented User Configuration GPO for every in-scope user; writing HKCU for the connection account cannot establish coverage.

Policy location: `User Configuration\Policies\Administrative Templates\Windows Components\Windows Media Player\Playback\Prevent Codec Download`.

Audit: inspect this exact policy for the stated profile and compare it with the recommendation in the heading. Retain its resultant-policy value and applicability evidence. Remediation: have the designated owner configure that policy to the stated target, then independently inspect the effective value and retain the evidence described above.

Deploy through **User Configuration** to all intended user OUs, including users who have not yet logged on. Check resultant policy in representative user sessions. Do not use the automation connection account's HKCU as evidence for other users.

## Workload-dependent user rights

The reader detects IIS Web Services, ADFS, SQL Server and SQL Integration Services for affected source recommendations. Required IIS_IUSRS membership for 2.2.32 and Hyper-V membership for 2.2.18 are added from native role applicability. RDP recommendation 2.2.10 is a whitelist; valid stricter subsets are preserved, and Connection Broker permits Authenticated Users.

IIS application pools, SQL service identities and ADFS identities need an approved per-rule exception review. Without that review, the affected recommendation remains unscored MANUAL/UNASSESSED and no rights are changed. Configure `windows_manage_cis_user_right_exceptions` as a mapping from exact rule ID to approved additional principal names or SIDs. An explicit empty list confirms that review found no additional identities. The role never treats every existing principal as approved. For example:

```yaml
windows_manage_cis_user_right_exceptions:
  '2.2.30': ['IIS APPPOOL\MyApplication']
  '2.2.44': ['IIS APPPOOL\MyApplication']
```

Validate the governing GPO and required workload operation after remediation. Static handler counts describe available implementations; runtime coverage separately counts findings awaiting workload review.
