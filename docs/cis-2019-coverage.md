# Windows Server 2019 CIS v5.0.1 coverage

This register covers all **400** source recommendations. The executable profiles select **297 L1 Member Server** or **366 L2 Member Server including L1**. Domain Controller and Next Generation recommendations are documented separately below and are never silently substituted for Member Server controls.

Source: the supplied CIS Microsoft Windows Server 2019 Benchmark v5.0.1, dated 2026-11-19; SHA-256 `5c692f002082e5d5b4dbdec810c6cfd4ab331fa3744f8f71151d4afa83850e6a`. Page references are physical PDF pages. Obtain the publisher PDF separately; it is not redistributed here.

Coverage means every source ID has a reviewed disposition and a way to complete assessment. It does **not** mean every server is compliant or every recommendation can be safely changed without environment inputs. Operator workflows are not automatic passes. The role retains their MANUAL findings in the full denominator. The publisher assessment label remains separate from the collection implementation.

| Disposition | All source IDs | L1 Member | L2 Member including L1 |
| --- | ---: | ---: | ---: |
| account_policy | 9 | 9 | 9 |
| audit_policy | 27 | 27 | 27 |
| registry_policy | 255 | 191 | 255 |
| manual | 109 | 70 | 75 |

## Execution and acceptance

Start with `windows_manage_cis_audit_only: true`. Use exact IDs, categories and skip rules. Registry writes additionally require `windows_manage_cis_allow_disruptive: true`, since authentication, networking, firewall and remote-shell policies can remove access. Verify a recovery path and stage those changes in a maintenance window. Check mode always prevents policy writes. No automatic reboot is performed.

Registry source bounds are pinned to this catalog. The public registry variables listed in the role README are resolved before execution and must satisfy the selected recommendation. For example, requesting a 65,536 KB application log makes 65,536 KB the minimum target; an existing 32,768 KB value is no longer accepted for that request. Account-policy overrides remain supported within source bounds.

The registry handler checks the native 64-bit machine hive, including every value of multi-value recommendations, validates types and source bounds, preserves compliant stricter values, and reads back after application. A missing value fails assessment even if an OS default may be equivalent. Registry PASS means configured policy matches: it does not establish service state, feature availability, active protections, GPO persistence or certification. Hardware, directory and per-user requirements use operator workflows for those reasons.

For a domain member, apply persistent changes in the winning GPO and collect resultant policy after a refresh. Local values can be overwritten by domain policy. Account-policy evidence from a member does not verify domain-user password policy or PSOs. Standalone results remain unscored configuration evidence.

For each operator workflow, retain the required value, actual evidence, scope, owner, date and result. Never mark an item compliant just because the procedure is documented. An exclusion needs an applicability explanation approved by the policy owner. Source-manual labels do not prove that automation is technically impossible; the boundary here is safe, fully scoped execution with the available inputs.

## Source comparison

Compared the supplied PDF identities, assessment labels, profiles and physical pages with the committed catalog and compressed source index. Compared the older local research inventories against that source: their L1/L2 ID sets match 297/366, but their gap summaries still describe the previous 36-handler implementation. This committed register supersedes those local gap summaries for this PR. In particular, administrator lockout is 1.2.3 and reset-counter duration is 1.2.4; Level 2 inherits Level 1. Source recommendations 2.2.32/2.2.33 prescribe different exact assignments for the same Member Server privilege. Both remain unresolved operator workflows pending an accepted interpretation, including IIS and SQL service exceptions. No other Windows release supplies recommendation IDs or values for this register.

## Per-control register

<a id="control-1-1-1"></a>
### 1.1.1

Ensure 'Enforce password history' is set to '24 or more password(s)'

Source: physical PDF page **33**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-1-2"></a>
### 1.1.2

Ensure 'Maximum password age' is set to '365 or fewer days, but not 0'

Source: physical PDF page **35**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-1-3"></a>
### 1.1.3

Ensure 'Minimum password age' is set to '1 or more day(s)'

Source: physical PDF page **37**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-1-4"></a>
### 1.1.4

Ensure 'Minimum password length' is set to '14 or more character(s)'

Source: physical PDF page **39**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-1-5"></a>
### 1.1.5

Ensure 'Password must meet complexity requirements' is set to 'Enabled'

Source: physical PDF page **42**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-1-6"></a>
### 1.1.6

Ensure 'Store passwords using reversible encryption' is set to 'Disabled'

Source: physical PDF page **46**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-2-1"></a>
### 1.2.1

Ensure 'Account lockout duration' is set to '15 or more minute(s)'

Source: physical PDF page **49**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-2-2"></a>
### 1.2.2

Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s), but not 0'

Source: physical PDF page **51**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-1-2-3"></a>
### 1.2.3

Ensure 'Allow Administrator account lockout' is set to 'Enabled' (MS only)

Source: physical PDF page **53**; publisher assessment **Manual**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** The publisher requires manual assessment, and availability depends on the installed servicing level and recovery access for the built-in Administrator.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Account Policies\Account Lockout Policies\Allow Administrator account lockout`.

**Procedure:** Verify the prerequisite servicing update and a tested recovery account. Enable Allow Administrator account lockout in the governing account-lockout policy. Refresh policy and inspect the effective setting without intentionally locking out the management account.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-1-2-4"></a>
### 1.2.4

Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)'

Source: physical PDF page **55**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/account.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-2-2-1"></a>
### 2.2.1

Ensure 'Access Credential Manager as a trusted caller' is set to 'No One'

Source: physical PDF page **58**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access Credential Manager as a trusted caller`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-2"></a>
### 2.2.2

Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Source: physical PDF page **60**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access this computer from the network`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-3"></a>
### 2.2.3

Ensure 'Access this computer from the network' is set to 'Administrators, Authenticated Users' (MS only)

Source: physical PDF page **62**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Access this computer from the network`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-4"></a>
### 2.2.4

Ensure 'Act as part of the operating system' is set to 'No One'

Source: physical PDF page **64**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Act as part of the operating system`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-5"></a>
### 2.2.5

Ensure 'Add workstations to domain' is set to 'Administrators' (DC only)

Source: physical PDF page **66**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Add workstations to domain`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-6"></a>
### 2.2.6

Ensure 'Adjust memory quotas for a process' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE'

Source: physical PDF page **68**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Adjust memory quotas for a process`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-7"></a>
### 2.2.7

Ensure 'Allow log on locally' is set to 'Administrators, ENTERPRISE DOMAIN CONTROLLERS' (DC only)

Source: physical PDF page **70**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on locally`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-8"></a>
### 2.2.8

Ensure 'Allow log on locally' is set to 'Administrators' (MS only)

Source: physical PDF page **72**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on locally`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-9"></a>
### 2.2.9

Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators' (DC only)

Source: physical PDF page **74**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on through Remote Desktop Services`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-10"></a>
### 2.2.10

Ensure 'Allow log on through Remote Desktop Services' is set to 'Administrators, Remote Desktop Users' (MS only)

Source: physical PDF page **76**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Allow log on through Remote Desktop Services`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-11"></a>
### 2.2.11

Ensure 'Back up files and directories' is set to 'Administrators'

Source: physical PDF page **78**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Back up files and directories`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-12"></a>
### 2.2.12

Ensure 'Change the system time' is set to 'Administrators, LOCAL SERVICE'

Source: physical PDF page **80**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Change the system time`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-13"></a>
### 2.2.13

Ensure 'Create a pagefile' is set to 'Administrators'

Source: physical PDF page **83**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a pagefile`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-14"></a>
### 2.2.14

Ensure 'Create a token object' is set to 'No One'

Source: physical PDF page **85**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create a token object`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-15"></a>
### 2.2.15

Ensure 'Create global objects' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE'

Source: physical PDF page **87**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create global objects`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-16"></a>
### 2.2.16

Ensure 'Create permanent shared objects' is set to 'No One'

Source: physical PDF page **89**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create permanent shared objects`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-17"></a>
### 2.2.17

Ensure 'Create symbolic links' is set to 'Administrators' (DC only)

Source: physical PDF page **91**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create symbolic links`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-18"></a>
### 2.2.18

Ensure 'Create symbolic links' is set to 'Administrators, NT VIRTUAL MACHINE\Virtual Machines' (MS only)

Source: physical PDF page **93**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Create symbolic links`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-19"></a>
### 2.2.19

Ensure 'Debug programs' is set to 'Administrators'

Source: physical PDF page **95**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Debug programs`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-20"></a>
### 2.2.20

Ensure 'Deny access to this computer from the network' to include 'Guests' (DC only)

Source: physical PDF page **97**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny access to this computer from the network`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-21"></a>
### 2.2.21

Ensure 'Deny access to this computer from the network' to include 'Guests, Local account and member of Administrators group' (MS only)

Source: physical PDF page **99**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny access to this computer from the network`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-22"></a>
### 2.2.22

Ensure 'Deny log on as a batch job' to include 'Guests'

Source: physical PDF page **101**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a batch job`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-23"></a>
### 2.2.23

Ensure 'Deny log on as a service' to include 'Guests'

Source: physical PDF page **103**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on as a service`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-24"></a>
### 2.2.24

Ensure 'Deny log on locally' to include 'Guests'

Source: physical PDF page **105**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on locally`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-25"></a>
### 2.2.25

Ensure 'Deny log on through Remote Desktop Services' to include 'Guests' (DC only)

Source: physical PDF page **107**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on through Remote Desktop Services`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-26"></a>
### 2.2.26

Ensure 'Deny log on through Remote Desktop Services' is set to 'Guests, Local account' (MS only)

Source: physical PDF page **109**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Deny log on through Remote Desktop Services`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-27"></a>
### 2.2.27

Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'Administrators' (DC only)

Source: physical PDF page **111**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Enable computer and user accounts to be trusted for delegation`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-28"></a>
### 2.2.28

Ensure 'Enable computer and user accounts to be trusted for delegation' is set to 'No One' (MS only)

Source: physical PDF page **113**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Enable computer and user accounts to be trusted for delegation`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-29"></a>
### 2.2.29

Ensure 'Force shutdown from a remote system' is set to 'Administrators'

Source: physical PDF page **115**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Force shutdown from a remote system`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-30"></a>
### 2.2.30

Ensure 'Generate security audits' is set to 'LOCAL SERVICE, NETWORK SERVICE'

Source: physical PDF page **117**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Generate security audits`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-31"></a>
### 2.2.31

Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (DC only)

Source: physical PDF page **119**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Impersonate a client after authentication`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-32"></a>
### 2.2.32

Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE' (MS only)

Source: physical PDF page **121**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** The source contains different exact assignments for this same privilege in 2.2.32 and 2.2.33; the role cannot choose a publisher interpretation or workload-specific service principals.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Impersonate a client after authentication`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon. The publisher lists 2.2.32 and 2.2.33 for the same Member Server privilege with different exact principal sets. Obtain and record the policy owner or publisher interpretation; do not automatically apply both. Include IIS_IUSRS when the IIS Web Services role service is installed and review the documented SQL Server Integration Services exception.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-33"></a>
### 2.2.33

Ensure 'Impersonate a client after authentication' is set to 'Administrators, LOCAL SERVICE, NETWORK SERVICE, SERVICE, RESTRICTED SERVICES\PrintSpoolerService' (MS only)

Source: physical PDF page **123**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** The source contains different exact assignments for this same privilege in 2.2.32 and 2.2.33; the role cannot choose a publisher interpretation or workload-specific service principals.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Impersonate a client after authentication`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon. The publisher lists 2.2.32 and 2.2.33 for the same Member Server privilege with different exact principal sets. Obtain and record the policy owner or publisher interpretation; do not automatically apply both. Include IIS_IUSRS when the IIS Web Services role service is installed and review the documented SQL Server Integration Services exception.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-34"></a>
### 2.2.34

Ensure 'Increase scheduling priority' is set to 'Administrators, Window Manager\Window Manager Group'

Source: physical PDF page **125**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Increase scheduling priority`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-35"></a>
### 2.2.35

Ensure 'Load and unload device drivers' is set to 'Administrators'

Source: physical PDF page **127**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Load and unload device drivers`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-36"></a>
### 2.2.36

Ensure 'Lock pages in memory' is set to 'No One'

Source: physical PDF page **129**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Lock pages in memory`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-37"></a>
### 2.2.37

Ensure 'Log on as a batch job' is set to 'Administrators' (DC Only)

Source: physical PDF page **131**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Log on as a batch job`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-38"></a>
### 2.2.38

Ensure 'Manage auditing and security log' is set to 'Administrators' (DC only)

Source: physical PDF page **133**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Manage auditing and security log`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-39"></a>
### 2.2.39

Ensure 'Manage auditing and security log' is set to 'Administrators' (MS only)

Source: physical PDF page **135**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Manage auditing and security log`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-40"></a>
### 2.2.40

Ensure 'Modify an object label' is set to 'No One'

Source: physical PDF page **137**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify an object label`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-41"></a>
### 2.2.41

Ensure 'Modify firmware environment values' is set to 'Administrators'

Source: physical PDF page **139**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Modify firmware environment values`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-42"></a>
### 2.2.42

Ensure 'Perform volume maintenance tasks' is set to 'Administrators'

Source: physical PDF page **141**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Perform volume maintenance tasks`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-43"></a>
### 2.2.43

Ensure 'Profile single process' is set to 'Administrators'

Source: physical PDF page **143**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile single process`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-44"></a>
### 2.2.44

Ensure 'Profile system performance' is set to 'Administrators, NT SERVICE\WdiServiceHost'

Source: physical PDF page **145**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Profile system performance`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-45"></a>
### 2.2.45

Ensure 'Replace a process level token' is set to 'LOCAL SERVICE, NETWORK SERVICE'

Source: physical PDF page **147**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Replace a process level token`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-46"></a>
### 2.2.46

Ensure 'Restore files and directories' is set to 'Administrators'

Source: physical PDF page **149**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Restore files and directories`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-47"></a>
### 2.2.47

Ensure 'Shut down the system' is set to 'Administrators'

Source: physical PDF page **151**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Shut down the system`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-48"></a>
### 2.2.48

Ensure 'Synchronize directory service data' is set to 'No One' (DC only)

Source: physical PDF page **153**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Synchronize directory service data`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-2-49"></a>
### 2.2.49

Ensure 'Take ownership of files or other objects' is set to 'Administrators'

Source: physical PDF page **155**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** Replacing logon and privilege assignments requires the workload owner to resolve service identities and access dependencies. A fixed principal list can remove management or application access.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\User Rights Assignment\Take ownership of files or other objects`.

**Procedure:** Export the existing privilege assignment and map its principals to SIDs. Review the required identities against installed roles, especially IIS and Print Spooler for 2.2.32/2.2.33. Set the named right in the governing GPO, retaining additional identities only where the recommendation says include. Refresh policy and export the effective assignment again; verify application and administrative logon.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-1-1"></a>
### 2.3.1.1

Ensure 'Accounts: Guest account status' is set to 'Disabled' (MS only)

Source: physical PDF page **158**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** The source uses native security-account policy rather than a verified registry setting; assessment must use the effective security policy and the governing GPO.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Guest account status`.

**Procedure:** Export the effective security policy, inspect the named setting and compare it with the stated requirement. Configure it in the governing GPO, refresh policy and repeat the independent export. Retain before/after values and confirm that the required behavior is effective.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-1-2"></a>
### 2.3.1.2

Ensure 'Accounts: Limit local account use of blank passwords to console logon only' is set to 'Enabled'

Source: physical PDF page **160**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `LimitBlankPasswordUse` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-1-3"></a>
### 2.3.1.3

Configure 'Accounts: Rename administrator account'

Source: physical PDF page **162**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Rename administrator account`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-1-4"></a>
### 2.3.1.4

Configure 'Accounts: Rename guest account'

Source: physical PDF page **164**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Accounts: Rename guest account`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-2-1"></a>
### 2.3.2.1

Ensure 'Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings' is set to 'Enabled'

Source: physical PDF page **167**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `SCENoApplyLegacyAuditPolicy` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-2-2"></a>
### 2.3.2.2

Ensure 'Audit: Shut down system immediately if unable to log security audits' is set to 'Disabled'

Source: physical PDF page **169**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `CrashOnAuditFail` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-4-1"></a>
### 2.3.4.1

Ensure 'Devices: Prevent users from installing printer drivers' is set to 'Enabled'

Source: physical PDF page **172**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers` → `AddPrinterDrivers` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-5-1"></a>
### 2.3.5.1

Ensure 'Domain controller: Allow server operators to schedule tasks' is set to 'Disabled' (DC only)

Source: physical PDF page **175**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Allow server operators to schedule tasks`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-5-2"></a>
### 2.3.5.2

Ensure 'Domain controller: Allow vulnerable Netlogon secure channel connections' is set to 'Not Configured' (DC Only)

Source: physical PDF page **177**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Allow vulnerable Netlogon secure channel connections`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-5-3"></a>
### 2.3.5.3

Ensure 'Domain controller: LDAP server channel binding token requirements' is set to 'Always' (DC Only)

Source: physical PDF page **179**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: LDAP server channel binding token requirements`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-5-4"></a>
### 2.3.5.4

Ensure 'Domain controller: LDAP server signing requirements' is set to 'Require signing' (DC only)

Source: physical PDF page **182**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: LDAP server signing requirements`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-5-5"></a>
### 2.3.5.5

Ensure 'Domain controller: Refuse machine account password changes' is set to 'Disabled' (DC only)

Source: physical PDF page **185**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Domain controller: Refuse machine account password changes`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-6-1"></a>
### 2.3.6.1

Ensure 'Domain member: Digitally encrypt or sign secure channel data (always)' is set to 'Enabled'

Source: physical PDF page **188**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` → `RequireSignOrSeal` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-6-2"></a>
### 2.3.6.2

Ensure 'Domain member: Digitally encrypt secure channel data (when possible)' is set to 'Enabled'

Source: physical PDF page **190**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` → `SealSecureChannel` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-6-3"></a>
### 2.3.6.3

Ensure 'Domain member: Digitally sign secure channel data (when possible)' is set to 'Enabled'

Source: physical PDF page **192**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` → `SignSecureChannel` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-6-4"></a>
### 2.3.6.4

Ensure 'Domain member: Disable machine account password changes' is set to 'Disabled'

Source: physical PDF page **194**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` → `DisablePasswordChange` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-6-5"></a>
### 2.3.6.5

Ensure 'Domain member: Maximum machine account password age' is set to '30 or fewer days, but not 0'

Source: physical PDF page **196**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\System\CurrentControlSet\Services\Netlogon\Parameters` → `MaximumPasswordAge` (`dword`): maximum 30; minimum 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-6-6"></a>
### 2.3.6.6

Ensure 'Domain member: Require strong (Windows 2000 or later) session key' is set to 'Enabled'

Source: physical PDF page **198**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` → `RequireStrongKey` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-1"></a>
### 2.3.7.1

Ensure 'Interactive logon: Do not require CTRL+ALT+DEL' is set to 'Disabled'

Source: physical PDF page **201**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `DisableCAD` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-2"></a>
### 2.3.7.2

Ensure 'Interactive logon: Don't display last signed-in' is set to 'Enabled'

Source: physical PDF page **203**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `DontDisplayLastUserName` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-3"></a>
### 2.3.7.3

Ensure 'Interactive logon: Machine inactivity limit' is set to '900 or fewer second(s), but not 0'

Source: physical PDF page **205**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `InactivityTimeoutSecs` (`dword`): maximum 900; minimum 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-4"></a>
### 2.3.7.4

Configure 'Interactive logon: Message text for users attempting to log on'

Source: physical PDF page **207**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Message text for users attempting to log on`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-7-5"></a>
### 2.3.7.5

Configure 'Interactive logon: Message title for users attempting to log on'

Source: physical PDF page **209**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Interactive logon: Message title for users attempting to log on`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-7-6"></a>
### 2.3.7.6

Ensure 'Interactive logon: Number of previous logons to cache (in case domain controller is not available)' is set to '4 or fewer logon(s)' (MS only)

Source: physical PDF page **211**; publisher assessment **Automated**. Profiles: Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` → `CachedLogonsCount` (`string`): maximum 4; minimum 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-7"></a>
### 2.3.7.7

Ensure 'Interactive logon: Prompt user to change password before expiration' is set to 'between 5 and 14 days'

Source: physical PDF page **213**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` → `PasswordExpiryWarning` (`dword`): range 14; minimum 5.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-8"></a>
### 2.3.7.8

Ensure 'Interactive logon: Require Domain Controller Authentication to unlock workstation' is set to 'Enabled' (MS only)

Source: physical PDF page **215**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` → `ForceUnlockLogon` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-7-9"></a>
### 2.3.7.9

Ensure 'Interactive logon: Smart card removal behavior' is set to 'Lock Workstation' or higher

Source: physical PDF page **217**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` → `ScRemoveOption` (`string`): allowed ['1', '2', '3'].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-8-1"></a>
### 2.3.8.1

Ensure 'Microsoft network client: Digitally sign communications (always)' is set to 'Enabled'

Source: physical PDF page **220**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` → `RequireSecuritySignature` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-8-2"></a>
### 2.3.8.2

Ensure 'Microsoft network client: Send unencrypted password to third-party SMB servers' is set to 'Disabled'

Source: physical PDF page **222**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` → `EnablePlainTextPassword` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-9-1"></a>
### 2.3.9.1

Ensure 'Microsoft network server: Amount of idle time required before suspending session' is set to '15 or fewer minute(s)'

Source: physical PDF page **225**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` → `AutoDisconnect` (`dword`): maximum 15; minimum 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-9-2"></a>
### 2.3.9.2

Ensure 'Microsoft network server: Digitally sign communications (always)' is set to 'Enabled'

Source: physical PDF page **227**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` → `RequireSecuritySignature` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-9-3"></a>
### 2.3.9.3

Ensure 'Microsoft network server: Disconnect clients when logon hours expire' is set to 'Enabled'

Source: physical PDF page **229**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` → `enableforcedlogoff` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-9-4"></a>
### 2.3.9.4

Ensure 'Microsoft network server: Server SPN target name validation level' is set to 'Accept if provided by client' or higher (MS only)

Source: physical PDF page **231**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` → `SMBServerNameHardeningLevel` (`dword`): allowed [1, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-1"></a>
### 2.3.10.1

Ensure 'Network access: Allow anonymous SID/Name translation' is set to 'Disabled'

Source: physical PDF page **235**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The source uses native security-account policy rather than a verified registry setting; assessment must use the effective security policy and the governing GPO.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Allow anonymous SID/Name translation`.

**Procedure:** Export the effective security policy, inspect the named setting and compare it with the stated requirement. Configure it in the governing GPO, refresh policy and repeat the independent export. Retain before/after values and confirm that the required behavior is effective.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-2"></a>
### 2.3.10.2

Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts' is set to 'Enabled' (MS only)

Source: physical PDF page **237**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `RestrictAnonymousSAM` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-3"></a>
### 2.3.10.3

Ensure 'Network access: Do not allow anonymous enumeration of SAM accounts and shares' is set to 'Enabled' (MS only)

Source: physical PDF page **239**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `RestrictAnonymous` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-4"></a>
### 2.3.10.4

Ensure 'Network access: Do not allow storage of passwords and credentials for network authentication' is set to 'Enabled'

Source: physical PDF page **241**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `DisableDomainCreds` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-5"></a>
### 2.3.10.5

Ensure 'Network access: Let Everyone permissions apply to anonymous users' is set to 'Disabled'

Source: physical PDF page **243**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `EveryoneIncludesAnonymous` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-6"></a>
### 2.3.10.6

Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (DC only)

Source: physical PDF page **245**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Named Pipes that can be accessed anonymously`.

**Procedure:** Required named-pipe list: LSARPC, NETLOGON, SAMR (multi-string list). Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-7"></a>
### 2.3.10.7

Ensure 'Network access: Named Pipes that can be accessed anonymously' is configured (MS only)

Source: physical PDF page **247**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** The allowed named-pipe, share or remote-registry list requires application inventory and exact multi-string semantics. Blind replacement can break the server workload.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Named Pipes that can be accessed anonymously`.

**Required value:** `Empty list; BROWSER is permitted only when the legacy Computer Browser service is enabled.`.

**Procedure:** Inventory consumers, compare the complete effective multi-string list with the source requirement, and configure the approved list in the governing GPO. Preserve only source-permitted exceptions, refresh policy, reread every list member and test the affected applications.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-8"></a>
### 2.3.10.8

Ensure 'Network access: Remotely accessible registry paths' is configured

Source: physical PDF page **249**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The allowed named-pipe, share or remote-registry list requires application inventory and exact multi-string semantics. Blind replacement can break the server workload.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Remotely accessible registry paths`.

**Required value:** `System\CurrentControlSet\Control\ProductOptions; System\CurrentControlSet\Control\Server Applications; Software\Microsoft\Windows NT\CurrentVersion`.

**Procedure:** Inventory consumers, compare the complete effective multi-string list with the source requirement, and configure the approved list in the governing GPO. Preserve only source-permitted exceptions, refresh policy, reread every list member and test the affected applications.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-9"></a>
### 2.3.10.9

Ensure 'Network access: Remotely accessible registry paths and sub-paths' is configured

Source: physical PDF page **251**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The allowed named-pipe, share or remote-registry list requires application inventory and exact multi-string semantics. Blind replacement can break the server workload.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Remotely accessible registry paths and sub-paths`.

**Required value:** `System\CurrentControlSet\Control\Print\Printers; System\CurrentControlSet\Services\Eventlog; Software\Microsoft\OLAP Server; Software\Microsoft\Windows NT\CurrentVersion\Print; Software\Microsoft\Windows NT\CurrentVersion\Windows; System\CurrentControlSet\Control\ContentIndex; System\CurrentControlSet\Control\Terminal Server; System\CurrentControlSet\Control\Terminal Server\UserConfig; System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration; Software\Microsoft\Windows NT\CurrentVersion\Perflib; System\CurrentControlSet\Services\SysmonLog; System\CurrentControlSet\Services\CertSvc; System\CurrentControlSet\Services\WINS`.

**Procedure:** Inventory consumers, compare the complete effective multi-string list with the source requirement, and configure the approved list in the governing GPO. Preserve only source-permitted exceptions, refresh policy, reread every list member and test the affected applications.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-10"></a>
### 2.3.10.10

Ensure 'Network access: Restrict anonymous access to Named Pipes and Shares' is set to 'Enabled'

Source: physical PDF page **255**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters` → `RestrictNullSessAccess` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-11"></a>
### 2.3.10.11

Ensure 'Network access: Restrict clients allowed to make remote calls to SAM' is set to 'Administrators: Remote Access: Allow' (MS only)

Source: physical PDF page **258**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `restrictremotesam` (`string`): equal O:BAG:BAD:(A;;RC;;;BA).

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-10-12"></a>
### 2.3.10.12

Ensure 'Network access: Shares that can be accessed anonymously' is set to 'None'

Source: physical PDF page **260**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The allowed named-pipe, share or remote-registry list requires application inventory and exact multi-string semantics. Blind replacement can break the server workload.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network access: Shares that can be accessed anonymously`.

**Required value:** `Empty multi-string list: no anonymously accessible shares.`.

**Procedure:** Inventory consumers, compare the complete effective multi-string list with the source requirement, and configure the approved list in the governing GPO. Preserve only source-permitted exceptions, refresh policy, reread every list member and test the affected applications.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-10-13"></a>
### 2.3.10.13

Ensure 'Network access: Sharing and security model for local accounts' is set to 'Classic - local users authenticate as themselves'

Source: physical PDF page **262**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `ForceGuest` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-1"></a>
### 2.3.11.1

Ensure 'Network security: Allow Local System to use computer identity for NTLM' is set to 'Enabled'

Source: physical PDF page **265**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `UseMachineId` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-2"></a>
### 2.3.11.2

Ensure 'Network security: Allow LocalSystem NULL session fallback' is set to 'Disabled'

Source: physical PDF page **267**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` → `AllowNullSessionFallback` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-3"></a>
### 2.3.11.3

Ensure 'Network Security: Allow PKU2U authentication requests to this computer to use online identities' is set to 'Disabled'

Source: physical PDF page **269**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u` → `AllowOnlineID` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-4"></a>
### 2.3.11.4

Ensure 'Network security: Configure encryption types allowed for Kerberos' is set to 'AES128_HMAC_SHA1, AES256_HMAC_SHA1, Future encryption types'

Source: physical PDF page **271**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters` → `SupportedEncryptionTypes` (`dword`): equal 2147483640.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-5"></a>
### 2.3.11.5

Ensure 'Network security: Do not store LAN Manager hash value on next password change' is set to 'Enabled'

Source: physical PDF page **273**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `NoLMHash` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-6"></a>
### 2.3.11.6

Ensure 'Network security: Force logoff when logon hours expire' is set to 'Enabled'

Source: physical PDF page **275**; publisher assessment **Manual**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The source uses native security-account policy rather than a verified registry setting; assessment must use the effective security policy and the governing GPO.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Force logoff when logon hours expire`.

**Procedure:** Export the effective security policy, inspect the named setting and compare it with the stated requirement. Configure it in the governing GPO, refresh policy and repeat the independent export. Retain before/after values and confirm that the required behavior is effective.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-11-7"></a>
### 2.3.11.7

Ensure 'Network security: LAN Manager authentication level' is set to 'Send NTLMv2 response only. Refuse LM & NTLM'

Source: physical PDF page **277**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `LmCompatibilityLevel` (`dword`): equal 5.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-8"></a>
### 2.3.11.8

Ensure 'Network security: LDAP client signing requirements' is set to 'Negotiate signing' or higher

Source: physical PDF page **280**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\LDAP` → `LDAPClientIntegrity` (`dword`): allowed [1, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-9"></a>
### 2.3.11.9

Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) clients' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Source: physical PDF page **282**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` → `NTLMMinClientSec` (`dword`): equal 537395200.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-10"></a>
### 2.3.11.10

Ensure 'Network security: Minimum session security for NTLM SSP based (including secure RPC) servers' is set to 'Require NTLMv2 session security, Require 128-bit encryption'

Source: physical PDF page **284**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` → `NTLMMinServerSec` (`dword`): equal 537395200.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-11"></a>
### 2.3.11.11

Ensure 'Network security: Restrict NTLM: Audit Incoming NTLM Traffic' is set to 'Enable auditing for all accounts'

Source: physical PDF page **286**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` → `AuditReceivingNTLMTraffic` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-11-12"></a>
### 2.3.11.12

Ensure 'Network security: Restrict NTLM: Audit NTLM authentication in this domain' is set to 'Enable all' (DC only)

Source: physical PDF page **288**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Local Policies\Security Options\Network security: Restrict NTLM: Audit NTLM authentication in this domain`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-2-3-11-13"></a>
### 2.3.11.13

Ensure 'Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers' is set to 'Audit all' or higher

Source: physical PDF page **290**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0` → `RestrictSendingNTLMTraffic` (`dword`): allowed [1, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-13-1"></a>
### 2.3.13.1

Ensure 'Shutdown: Allow system to be shut down without having to log on' is set to 'Disabled'

Source: physical PDF page **293**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `ShutdownWithoutLogon` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-15-1"></a>
### 2.3.15.1

Ensure 'System objects: Require case insensitivity for non-Windows subsystems' is set to 'Enabled'

Source: physical PDF page **296**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel` → `ObCaseInsensitive` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-15-2"></a>
### 2.3.15.2

Ensure 'System objects: Strengthen default permissions of internal system objects (e.g. Symbolic Links)' is set to 'Enabled'

Source: physical PDF page **298**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager` → `ProtectionMode` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-1"></a>
### 2.3.17.1

Ensure 'User Account Control: Admin Approval Mode for the Built-in Administrator account' is set to 'Enabled'

Source: physical PDF page **301**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `FilterAdministratorToken` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-2"></a>
### 2.3.17.2

Ensure 'User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode' is set to 'Prompt for consent on the secure desktop' or higher

Source: physical PDF page **303**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `ConsentPromptBehaviorAdmin` (`dword`): allowed [1, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-3"></a>
### 2.3.17.3

Ensure 'User Account Control: Behavior of the elevation prompt for standard users' is set to 'Automatically deny elevation requests'

Source: physical PDF page **305**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `ConsentPromptBehaviorUser` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-4"></a>
### 2.3.17.4

Ensure 'User Account Control: Detect application installations and prompt for elevation' is set to 'Enabled'

Source: physical PDF page **307**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableInstallerDetection` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-5"></a>
### 2.3.17.5

Ensure 'User Account Control: Only elevate UIAccess applications that are installed in secure locations' is set to 'Enabled'

Source: physical PDF page **309**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableSecureUIAPaths` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-6"></a>
### 2.3.17.6

Ensure 'User Account Control: Run all administrators in Admin Approval Mode' is set to 'Enabled'

Source: physical PDF page **311**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableLUA` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-7"></a>
### 2.3.17.7

Ensure 'User Account Control: Switch to the secure desktop when prompting for elevation' is set to 'Enabled'

Source: physical PDF page **313**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `PromptOnSecureDesktop` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-2-3-17-8"></a>
### 2.3.17.8

Ensure 'User Account Control: Virtualize file and registry write failures to per-user locations' is set to 'Enabled'

Source: physical PDF page **315**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `EnableVirtualization` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-5-1"></a>
### 5.1

Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (DC only)

Source: physical PDF page **318**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Print Spooler`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-5-2"></a>
### 5.2

Ensure 'Print Spooler (Spooler)' is set to 'Disabled' (MS only)

Source: physical PDF page **320**; publisher assessment **Automated**. Profiles: Level 2 - Member Server.

**Disposition: operator workflow.** The service or SMB component must be reconciled with installed workloads and restarted or removed deliberately; its startup registry value alone does not establish the required runtime state.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\System Services\Print Spooler`.

**Procedure:** Inventory dependent applications and services, obtain a maintenance window, set the source service/component policy, and stop or remove the component as appropriate. Restart if required, verify actual running and installed state, and test dependent workloads.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-9-1-1"></a>
### 9.1.1

Ensure 'Windows Firewall: Domain: Firewall state' is set to 'On (recommended)'

Source: physical PDF page **323**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` → `EnableFirewall` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-1-2"></a>
### 9.1.2

Ensure 'Windows Firewall: Domain: Inbound connections' is set to 'Block (default)'

Source: physical PDF page **325**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` → `DefaultInboundAction` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-1-3"></a>
### 9.1.3

Ensure 'Windows Firewall: Domain: Settings: Display a notification' is set to 'No'

Source: physical PDF page **327**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile` → `DisableNotifications` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-1-4"></a>
### 9.1.4

Ensure 'Windows Firewall: Domain: Logging: Name' is configured

Source: physical PDF page **329**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Domain Profile\Logging Customize\Name`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-9-1-5"></a>
### 9.1.5

Ensure 'Windows Firewall: Domain: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Source: physical PDF page **331**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` → `LogFileSize` (`dword`): minimum 16384.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-1-6"></a>
### 9.1.6

Ensure 'Windows Firewall: Domain: Logging: Log dropped packets' is set to 'Yes'

Source: physical PDF page **333**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` → `LogDroppedPackets` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-1-7"></a>
### 9.1.7

Ensure 'Windows Firewall: Domain: Logging: Log successful connections' is set to 'Yes'

Source: physical PDF page **335**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging` → `LogSuccessfulConnections` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-1"></a>
### 9.2.1

Ensure 'Windows Firewall: Private: Firewall state' is set to 'On (recommended)'

Source: physical PDF page **338**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` → `EnableFirewall` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-2"></a>
### 9.2.2

Ensure 'Windows Firewall: Private: Inbound connections' is set to 'Block (default)'

Source: physical PDF page **340**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` → `DefaultInboundAction` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-3"></a>
### 9.2.3

Ensure 'Windows Firewall: Private: Settings: Display a notification' is set to 'No'

Source: physical PDF page **342**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile` → `DisableNotifications` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-4"></a>
### 9.2.4

Ensure 'Windows Firewall: Private: Logging: Name' is configured

Source: physical PDF page **344**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Private Profile\Logging Customize\Name`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-9-2-5"></a>
### 9.2.5

Ensure 'Windows Firewall: Private: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Source: physical PDF page **346**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` → `LogFileSize` (`dword`): minimum 16384.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-6"></a>
### 9.2.6

Ensure 'Windows Firewall: Private: Logging: Log dropped packets' is set to 'Yes'

Source: physical PDF page **348**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` → `LogDroppedPackets` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-2-7"></a>
### 9.2.7

Ensure 'Windows Firewall: Private: Logging: Log successful connections' is set to 'Yes'

Source: physical PDF page **350**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging` → `LogSuccessfulConnections` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-1"></a>
### 9.3.1

Ensure 'Windows Firewall: Public: Firewall state' is set to 'On (recommended)'

Source: physical PDF page **353**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` → `EnableFirewall` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-2"></a>
### 9.3.2

Ensure 'Windows Firewall: Public: Inbound connections' is set to 'Block (default)'

Source: physical PDF page **355**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` → `DefaultInboundAction` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-3"></a>
### 9.3.3

Ensure 'Windows Firewall: Public: Settings: Display a notification' is set to 'No'

Source: physical PDF page **357**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` → `DisableNotifications` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-4"></a>
### 9.3.4

Ensure 'Windows Firewall: Public: Settings: Apply local firewall rules' is set to 'No'

Source: physical PDF page **359**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` → `AllowLocalPolicyMerge` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-5"></a>
### 9.3.5

Ensure 'Windows Firewall: Public: Settings: Apply local connection security rules' is set to 'No'

Source: physical PDF page **361**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile` → `AllowLocalIPsecPolicyMerge` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-6"></a>
### 9.3.6

Ensure 'Windows Firewall: Public: Logging: Name' is configured

Source: physical PDF page **363**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The required account name, legal notice or logging destination is organization-defined; the role cannot invent an approved value or its operational dependencies.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Windows Defender Firewall with Advanced Security\Windows Defender Firewall with Advanced Security\Windows Defender Firewall Properties\Public Profile\Logging Customize\Name`.

**Procedure:** Have the policy owner supply the approved value, set it at the named policy, and verify the resulting account identity, displayed notice or writable firewall log destination. Retain the approved value and independent verification; do not use placeholder text or a sample path.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-9-3-7"></a>
### 9.3.7

Ensure 'Windows Firewall: Public: Logging: Size limit (KB)' is set to '16,384 KB or greater'

Source: physical PDF page **365**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` → `LogFileSize` (`dword`): minimum 16384.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-8"></a>
### 9.3.8

Ensure 'Windows Firewall: Public: Logging: Log dropped packets' is set to 'Yes'

Source: physical PDF page **367**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` → `LogDroppedPackets` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-9-3-9"></a>
### 9.3.9

Ensure 'Windows Firewall: Public: Logging: Log successful connections' is set to 'Yes'

Source: physical PDF page **369**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging` → `LogSuccessfulConnections` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-17-1-1"></a>
### 17.1.1

Ensure 'Audit Credential Validation' is set to 'Success and Failure'

Source: physical PDF page **372**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-1-2"></a>
### 17.1.2

Ensure 'Audit Kerberos Authentication Service' is set to 'Success and Failure' (DC Only)

Source: physical PDF page **374**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos Authentication Service`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-1-3"></a>
### 17.1.3

Ensure 'Audit Kerberos Service Ticket Operations' is set to 'Success and Failure' (DC Only)

Source: physical PDF page **376**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Logon\Audit Kerberos Service Ticket Operations`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-2-1"></a>
### 17.2.1

Ensure 'Audit Application Group Management' is set to 'Success and Failure'

Source: physical PDF page **379**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-2-2"></a>
### 17.2.2

Ensure 'Audit Computer Account Management' is set to include 'Success' (DC only)

Source: physical PDF page **381**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Computer Account Management`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-2-3"></a>
### 17.2.3

Ensure 'Audit Distribution Group Management' is set to include 'Success' (DC only)

Source: physical PDF page **383**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Distribution Group Management`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-2-4"></a>
### 17.2.4

Ensure 'Audit Other Account Management Events' is set to include 'Success' (DC only)

Source: physical PDF page **385**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\Account Management\Audit Other Account Management Events`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-2-5"></a>
### 17.2.5

Ensure 'Audit Security Group Management' is set to include 'Success'

Source: physical PDF page **387**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-2-6"></a>
### 17.2.6

Ensure 'Audit User Account Management' is set to 'Success and Failure'

Source: physical PDF page **389**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-3-1"></a>
### 17.3.1

Ensure 'Audit PNP Activity' is set to include 'Success'

Source: physical PDF page **392**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-3-2"></a>
### 17.3.2

Ensure 'Audit Process Creation' is set to include 'Success'

Source: physical PDF page **394**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-4-1"></a>
### 17.4.1

Ensure 'Audit Directory Service Access' is set to include 'Failure' (DC only)

Source: physical PDF page **397**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service Access`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-4-2"></a>
### 17.4.2

Ensure 'Audit Directory Service Changes' is set to include 'Success' (DC only)

Source: physical PDF page **399**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Windows Settings\Security Settings\Advanced Audit Policy Configuration\Audit Policies\DS Access\Audit Directory Service Changes`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-17-5-1"></a>
### 17.5.1

Ensure 'Audit Account Lockout' is set to include 'Failure'

Source: physical PDF page **402**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-5-2"></a>
### 17.5.2

Ensure 'Audit Group Membership' is set to include 'Success'

Source: physical PDF page **404**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-5-3"></a>
### 17.5.3

Ensure 'Audit Logoff' is set to include 'Success'

Source: physical PDF page **406**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-5-4"></a>
### 17.5.4

Ensure 'Audit Logon' is set to 'Success and Failure'

Source: physical PDF page **408**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-5-5"></a>
### 17.5.5

Ensure 'Audit Other Logon/Logoff Events' is set to 'Success and Failure'

Source: physical PDF page **410**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-5-6"></a>
### 17.5.6

Ensure 'Audit Special Logon' is set to include 'Success'

Source: physical PDF page **412**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-6-1"></a>
### 17.6.1

Ensure 'Audit Detailed File Share' is set to include 'Failure'

Source: physical PDF page **415**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-6-2"></a>
### 17.6.2

Ensure 'Audit File Share' is set to 'Success and Failure'

Source: physical PDF page **417**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-6-3"></a>
### 17.6.3

Ensure 'Audit Other Object Access Events' is set to 'Success and Failure'

Source: physical PDF page **419**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-6-4"></a>
### 17.6.4

Ensure 'Audit Removable Storage' is set to 'Success and Failure'

Source: physical PDF page **421**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-7-1"></a>
### 17.7.1

Ensure 'Audit Audit Policy Change' is set to include 'Success'

Source: physical PDF page **424**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-7-2"></a>
### 17.7.2

Ensure 'Audit Authentication Policy Change' is set to include 'Success'

Source: physical PDF page **426**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-7-3"></a>
### 17.7.3

Ensure 'Audit Authorization Policy Change' is set to include 'Success'

Source: physical PDF page **428**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-7-4"></a>
### 17.7.4

Ensure 'Audit MPSSVC Rule-Level Policy Change' is set to 'Success and Failure'

Source: physical PDF page **430**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-7-5"></a>
### 17.7.5

Ensure 'Audit Other Policy Change Events' is set to include 'Failure'

Source: physical PDF page **433**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-8-1"></a>
### 17.8.1

Ensure 'Audit Sensitive Privilege Use' is set to 'Success'

Source: physical PDF page **436**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-9-1"></a>
### 17.9.1

Ensure 'Audit IPsec Driver' is set to 'Success and Failure'

Source: physical PDF page **439**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-9-2"></a>
### 17.9.2

Ensure 'Audit Other System Events' is set to 'Success and Failure'

Source: physical PDF page **443**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-9-3"></a>
### 17.9.3

Ensure 'Audit Security State Change' is set to include 'Success'

Source: physical PDF page **445**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-9-4"></a>
### 17.9.4

Ensure 'Audit Security System Extension' is set to include 'Success'

Source: physical PDF page **447**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-17-9-5"></a>
### 17.9.5

Ensure 'Audit System Integrity' is set to 'Success and Failure'

Source: physical PDF page **449**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/audit.yml`.

**Evidence:** effective policy before/after, source comparison and actual mutation result. Confirm governing domain policy and applicability independently.

<a id="control-18-1-1-1"></a>
### 18.1.1.1

Ensure 'Prevent enabling lock screen camera' is set to 'Enabled'

Source: physical PDF page **452**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization` → `NoLockScreenCamera` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-1-1-2"></a>
### 18.1.1.2

Ensure 'Prevent enabling lock screen slide show' is set to 'Enabled'

Source: physical PDF page **454**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization` → `NoLockScreenSlideshow` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-1-2-2"></a>
### 18.1.2.2

Ensure 'Allow users to enable online speech recognition services' is set to 'Disabled'

Source: physical PDF page **457**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\InputPersonalization` → `AllowInputPersonalization` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-1-3"></a>
### 18.1.3

Ensure 'Allow Online Tips' is set to 'Disabled'

Source: physical PDF page **459**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `AllowOnlineTips` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-1"></a>
### 18.4.1

Ensure 'Apply UAC restrictions to local accounts on network logons' is set to 'Enabled' (MS only)

Source: physical PDF page **462**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `LocalAccountTokenFilterPolicy` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-2"></a>
### 18.4.2

Ensure 'Configure SMB v1 client driver' is set to 'Enabled: Disable driver (recommended)'

Source: physical PDF page **464**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The service or SMB component must be reconciled with installed workloads and restarted or removed deliberately; its startup registry value alone does not establish the required runtime state.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 client driver`.

**Procedure:** Inventory dependent applications and services, obtain a maintenance window, set the source service/component policy, and stop or remove the component as appropriate. Restart if required, verify actual running and installed state, and test dependent workloads.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-4-3"></a>
### 18.4.3

Ensure 'Configure SMB v1 server' is set to 'Disabled'

Source: physical PDF page **466**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The service or SMB component must be reconciled with installed workloads and restarted or removed deliberately; its startup registry value alone does not establish the required runtime state.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\MS Security Guide\Configure SMB v1 server`.

**Procedure:** Inventory dependent applications and services, obtain a maintenance window, set the source service/component policy, and stop or remove the component as appropriate. Restart if required, verify actual running and installed state, and test dependent workloads.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-4-4"></a>
### 18.4.4

Ensure 'Enable Certificate Padding' is set to 'Enabled'

Source: physical PDF page **468**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config` → `EnableCertPaddingCheck` (`dword` or `string`): equal 1.
- `HKLM:\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config` → `EnableCertPaddingCheck` (`dword` or `string`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-5"></a>
### 18.4.5

Ensure 'Enable Structured Exception Handling Overwrite Protection (SEHOP)' is set to 'Enabled'

Source: physical PDF page **470**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\kernel` → `DisableExceptionChainValidation` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-6"></a>
### 18.4.6

Ensure 'LSA Protection' is set to 'Enabled'

Source: physical PDF page **472**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa` → `RunAsPPL` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-7"></a>
### 18.4.7

Ensure 'NetBT NodeType configuration' is set to 'Enabled: P-node (recommended)'

Source: physical PDF page **474**; publisher assessment **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` → `NodeType` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-4-8"></a>
### 18.4.8

Ensure 'WDigest Authentication' is set to 'Disabled'

Source: physical PDF page **476**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest` → `UseLogonCredential` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-1"></a>
### 18.5.1

Ensure 'MSS: (AutoAdminLogon) Enable Automatic Logon' is set to 'Disabled'

Source: physical PDF page **479**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` → `AutoAdminLogon` (`string`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-2"></a>
### 18.5.2

Ensure 'MSS: (DisableIPSourceRouting IPv6) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Source: physical PDF page **481**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters` → `DisableIPSourceRouting` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-3"></a>
### 18.5.3

Ensure 'MSS: (DisableIPSourceRouting) IP source routing protection level' is set to 'Enabled: Highest protection, source routing is completely disabled'

Source: physical PDF page **483**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` → `DisableIPSourceRouting` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-4"></a>
### 18.5.4

Ensure 'MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes' is set to 'Disabled'

Source: physical PDF page **485**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` → `EnableICMPRedirect` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-5"></a>
### 18.5.5

Ensure 'MSS: (KeepAliveTime) How often keep-alive packets are sent in milliseconds' is set to 'Enabled: 300,000 or 5 minutes'

Source: physical PDF page **487**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` → `KeepAliveTime` (`dword`): equal 300000.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-6"></a>
### 18.5.6

Ensure 'MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers' is set to 'Enabled'

Source: physical PDF page **489**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters` → `NoNameReleaseOnDemand` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-7"></a>
### 18.5.7

Ensure 'MSS: (PerformRouterDiscovery) Allow IRDP to detect and configure Default Gateway addresses' is set to 'Disabled'

Source: physical PDF page **491**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` → `PerformRouterDiscovery` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-8"></a>
### 18.5.8

Ensure 'MSS: (SafeDllSearchMode) Enable Safe DLL search mode' is set to 'Enabled'

Source: physical PDF page **493**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager` → `SafeDllSearchMode` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-9"></a>
### 18.5.9

Ensure 'MSS: (TcpMaxDataRetransmissions IPv6) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Source: physical PDF page **495**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters` → `TcpMaxDataRetransmissions` (`dword`): equal 3.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-10"></a>
### 18.5.10

Ensure 'MSS: (TcpMaxDataRetransmissions) How many times unacknowledged data is retransmitted' is set to 'Enabled: 3'

Source: physical PDF page **497**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` → `TcpMaxDataRetransmissions` (`dword`): equal 3.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-5-11"></a>
### 18.5.11

Ensure 'MSS: (WarningLevel) Percentage threshold for the security event log at which the system will generate a warning' is set to 'Enabled: 90% or less'

Source: physical PDF page **499**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\Eventlog\Security` → `WarningLevel` (`dword`): maximum 90; minimum 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-4-1"></a>
### 18.6.4.1

Ensure 'Configure multicast DNS (mDNS) protocol' is set to 'Disabled'

Source: physical PDF page **502**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `EnableMDNS` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-4-2"></a>
### 18.6.4.2

Ensure 'Configure NetBIOS settings' is set to 'Enabled: Disable NetBIOS name resolution on public networks'

Source: physical PDF page **504**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `EnableNetbios` (`dword`): allowed [0, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-4-3"></a>
### 18.6.4.3

Ensure 'Turn off default IPv6 DNS Servers' is set to 'Enabled'

Source: physical PDF page **506**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `DisableIPv6DefaultDnsServers` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-4-4"></a>
### 18.6.4.4

Ensure 'Turn off multicast name resolution' is set to 'Enabled'

Source: physical PDF page **508**; publisher assessment **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient` → `EnableMulticast` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-5-1"></a>
### 18.6.5.1

Ensure 'Enable Font Providers' is set to 'Disabled'

Source: physical PDF page **511**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `EnableFontProviders` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-8-1"></a>
### 18.6.8.1

Ensure 'Enable insecure guest logons' is set to 'Disabled'

Source: physical PDF page **514**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation` → `AllowInsecureGuestAuth` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-9-1"></a>
### 18.6.9.1

Ensure 'Turn on Mapper I/O (LLTDIO) driver' is set to 'Disabled'

Source: physical PDF page **517**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `AllowLLTDIOOnDomain` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `AllowLLTDIOOnPublicNet` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `EnableLLTDIO` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `ProhibitLLTDIOOnPrivateNet` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-9-2"></a>
### 18.6.9.2

Ensure 'Turn on Responder (RSPNDR) driver' is set to 'Disabled'

Source: physical PDF page **519**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `AllowRspndrOnDomain` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `AllowRspndrOnPublicNet` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `EnableRspndr` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LLTD` → `ProhibitRspndrOnPrivateNet` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-10-2"></a>
### 18.6.10.2

Ensure 'Turn off Microsoft Peer-to-Peer Networking Services' is set to 'Enabled'

Source: physical PDF page **522**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Peernet` → `Disabled` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-11-2"></a>
### 18.6.11.2

Ensure 'Prohibit installation and configuration of Network Bridge on your DNS domain network' is set to 'Enabled'

Source: physical PDF page **525**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` → `NC_AllowNetBridge_NLA` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-11-3"></a>
### 18.6.11.3

Ensure 'Prohibit use of Internet Connection Sharing on your DNS domain network' is set to 'Enabled'

Source: physical PDF page **527**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` → `NC_ShowSharedAccessUI` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-11-4"></a>
### 18.6.11.4

Ensure 'Require domain users to elevate when setting a network's location' is set to 'Enabled'

Source: physical PDF page **529**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Network Connections` → `NC_StdDomainUserSetLocation` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-14-1"></a>
### 18.6.14.1

Ensure 'Hardened UNC Paths' is set to 'Enabled, with "Require Mutual Authentication", "Require Integrity", and "Require Privacy" set for all NETLOGON and SYSVOL shares'

Source: physical PDF page **532**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths` → `\\*\NETLOGON` (`string`): hardened_unc RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths` → `\\*\SYSVOL` (`string`): hardened_unc RequireMutualAuthentication=1, RequireIntegrity=1, RequirePrivacy=1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

The three UNC flags are compared by name, independent of order, case and surrounding spaces. Missing, disabled and duplicate flags fail assessment.

<a id="control-18-6-19-2-1"></a>
### 18.6.19.2.1

Disable IPv6 (Ensure TCPIP6 Parameter 'DisabledComponents' is set to '0xff (255)')

Source: physical PDF page **538**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters` → `DisabledComponents` (`dword`): equal 255.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-20-1"></a>
### 18.6.20.1

Ensure 'Configuration of wireless settings using Windows Connect Now' is set to 'Disabled'

Source: physical PDF page **541**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` → `EnableRegistrars` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` → `DisableUPnPRegistrar` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` → `DisableInBand802DOT11Registrar` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` → `DisableFlashConfigRegistrar` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars` → `DisableWPDRegistrar` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-20-2"></a>
### 18.6.20.2

Ensure 'Prohibit access of the Windows Connect Now wizards' is set to 'Enabled'

Source: physical PDF page **544**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WCN\UI` → `DisableWcnUi` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-21-1"></a>
### 18.6.21.1

Ensure 'Minimize the number of simultaneous connections to the Internet or a Windows Domain' is set to 'Enabled: 3 = Prevent Wi-Fi when on Ethernet'

Source: physical PDF page **547**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy` → `fMinimizeConnections` (`dword`): equal 3.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-6-21-2"></a>
### 18.6.21.2

Ensure 'Prohibit connection to non-domain networks when connected to domain authenticated network' is set to 'Enabled' (MS only)

Source: physical PDF page **549**; publisher assessment **Automated**. Profiles: Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy` → `fBlockNonDomain` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-1"></a>
### 18.7.1

Ensure 'Allow Print Spooler to accept client connections' is set to 'Disabled'

Source: physical PDF page **552**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers` → `RegisterSpoolerRemoteRpcEndPoint` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-2"></a>
### 18.7.2

Ensure 'Configure Redirection Guard' is set to 'Enabled: Redirection Guard Enabled'

Source: physical PDF page **554**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` → `RedirectionguardPolicy` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-3"></a>
### 18.7.3

Ensure 'Configure RPC connection settings: Protocol to use for outgoing RPC connections' is set to 'Enabled: RPC over TCP'

Source: physical PDF page **556**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` → `RpcUseNamedPipeProtocol` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-4"></a>
### 18.7.4

Ensure 'Configure RPC connection settings: Use authentication for outgoing RPC connections' is set to 'Enabled: Default'

Source: physical PDF page **558**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` → `RpcAuthentication` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-5"></a>
### 18.7.5

Ensure 'Configure RPC listener settings: Protocols to allow for incoming RPC connections' is set to 'Enabled: RPC over TCP'

Source: physical PDF page **560**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` → `RpcProtocols` (`dword`): equal 5.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-6"></a>
### 18.7.6

Ensure 'Configure RPC listener settings: Authentication protocol to use for incoming RPC connections:' is set to 'Enabled: Negotiate' or higher

Source: physical PDF page **562**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` → `ForceKerberosForRpc` (`dword`): allowed [0, 1].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-7"></a>
### 18.7.7

Ensure 'Configure RPC over TCP port' is set to 'Enabled: 0'

Source: physical PDF page **564**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC` → `RpcTcpPort` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-8"></a>
### 18.7.8

Ensure 'Configure RPC packet level privacy setting for incoming connections' is set to 'Enabled'

Source: physical PDF page **566**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Control\Print` → `RpcAuthnLevelPrivacyEnabled` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-9"></a>
### 18.7.9

Ensure 'Limits print driver installation to Administrators' is set to 'Enabled'

Source: physical PDF page **568**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint` → `RestrictDriverInstallationToAdministrators` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-10"></a>
### 18.7.10

Ensure 'Manage processing of Queue-specific files' is set to 'Enabled: Limit Queue-specific files to Color profiles'

Source: physical PDF page **570**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` → `CopyFilesPolicy` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-11"></a>
### 18.7.11

Ensure 'Point and Print Restrictions: When installing drivers for a new connection' is set to 'Enabled: Show warning and elevation prompt'

Source: physical PDF page **572**; publisher assessment **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint` → `NoWarningNoElevationOnInstall` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-7-12"></a>
### 18.7.12

Ensure 'Point and Print Restrictions: When updating drivers for an existing connection' is set to 'Enabled: Show warning and elevation prompt'

Source: physical PDF page **574**; publisher assessment **Automated**. Profiles: Level 1 - Member Server, Level 1 - Domain Controller.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\Software\Policies\Microsoft\Windows NT\Printers\PointAndPrint` → `UpdatePromptSettings` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-8-1-1"></a>
### 18.8.1.1

Ensure 'Turn off notifications network usage' is set to 'Enabled'

Source: physical PDF page **577**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications` → `NoCloudApplicationNotification` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-3-1"></a>
### 18.9.3.1

Ensure 'Include command line in process creation events' is set to 'Enabled'

Source: physical PDF page **580**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit` → `ProcessCreationIncludeCmdLine_Enabled` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-4-1"></a>
### 18.9.4.1

Ensure 'Encryption Oracle Remediation' is set to 'Enabled: Force Updated Clients'

Source: physical PDF page **583**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters` → `AllowEncryptionOracle` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-4-2"></a>
### 18.9.4.2

Ensure 'Remote host allows delegation of non-exportable credentials' is set to 'Enabled'

Source: physical PDF page **585**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation` → `AllowProtectedCreds` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-5-1"></a>
### 18.9.5.1

Ensure 'Turn On Virtualization Based Security' is set to 'Enabled'

Source: physical PDF page **588**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-2"></a>
### 18.9.5.2

Ensure 'Turn On Virtualization Based Security: Select Platform Security Level' is set to 'Secure Boot' or higher

Source: physical PDF page **590**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Select Platform Security Level`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-3"></a>
### 18.9.5.3

Ensure 'Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity' is set to 'Enabled with UEFI lock'

Source: physical PDF page **592**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Virtualization Based Protection of Code Integrity`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-4"></a>
### 18.9.5.4

Ensure 'Turn On Virtualization Based Security: Require UEFI Memory Attributes Table' is set to 'True (checked)'

Source: physical PDF page **594**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Require UEFI Memory Attributes Table`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-5"></a>
### 18.9.5.5

Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Enabled with UEFI lock' (MS Only)

Source: physical PDF page **596**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Credential Guard Configuration`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-6"></a>
### 18.9.5.6

Ensure 'Turn On Virtualization Based Security: Credential Guard Configuration' is set to 'Disabled' (DC Only)

Source: physical PDF page **599**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Credential Guard Configuration`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-5-7"></a>
### 18.9.5.7

Ensure 'Turn On Virtualization Based Security: Secure Launch Configuration' is set to 'Enabled'

Source: physical PDF page **601**; publisher assessment **Automated**. Profiles: Next Generation Windows Security - Domain Controller, Next Generation Windows Security - Member Server.

**Disposition: operator workflow.** This recommendation belongs only to a Domain Controller or Next Generation profile; applying it through the Member Server entry point would change the wrong profile.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Device Guard\Turn On Virtualization Based Security: Secure Launch Configuration`.

**Procedure:** Have the domain or platform owner assess this recommendation in its stated profile. Configure the source policy in a GPO scoped only to that profile, then retain resultant-policy and functional evidence.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-7-2"></a>
### 18.9.7.2

Ensure 'Prevent automatic download of applications associated with device metadata' is set to 'Enabled'

Source: physical PDF page **604**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Device Metadata` → `PreventDeviceMetadataFromNetwork` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-13-1"></a>
### 18.9.13.1

Ensure 'Boot-Start Driver Initialization Policy' is set to 'Enabled: Good, unknown and bad but critical'

Source: physical PDF page **608**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Policies\EarlyLaunch` → `DriverLoadPolicy` (`dword`): equal 3.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-17-1"></a>
### 18.9.17.1

Ensure 'Enable / disable CLFS logfile authentication' is set to 'Enabled'

Source: physical PDF page **611**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SYSTEM\CurrentControlSet\Policies` → `ClfsAuthenticationChecking` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-19-2"></a>
### 18.9.19.2

Ensure 'Configure security policy processing: Do not apply during periodic background processing' is set to 'Enabled: FALSE'

Source: physical PDF page **614**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}` → `NoBackgroundPolicy` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-19-3"></a>
### 18.9.19.3

Ensure 'Configure security policy processing: Process even if the Group Policy objects have not changed' is set to 'Enabled: TRUE'

Source: physical PDF page **616**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}` → `NoGPOListChanges` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-19-4"></a>
### 18.9.19.4

Ensure 'Continue experiences on this device' is set to 'Disabled'

Source: physical PDF page **618**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `EnableCdp` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-19-5"></a>
### 18.9.19.5

Ensure 'Turn off background refresh of Group Policy' is set to 'Disabled'

Source: physical PDF page **620**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The source requires an absent policy value. Removing a local value cannot prove that an upstream GPO will not restore it.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\Group Policy\Turn off background refresh of Group Policy`.

**Procedure:** Set the named policy to Disabled in the governing GPO, refresh policy and verify that DisableBkGndGroupPolicy is absent. Check resultant policy and repeat after the next refresh to exclude an upstream override.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-20-1-1"></a>
### 18.9.20.1.1

Ensure 'Turn off downloading of print drivers over HTTP' is set to 'Enabled'

Source: physical PDF page **623**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` → `DisableWebPnPDownload` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-2"></a>
### 18.9.20.1.2

Ensure 'Turn off handwriting personalization data sharing' is set to 'Enabled'

Source: physical PDF page **625**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\TabletPC` → `PreventHandwritingDataSharing` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-3"></a>
### 18.9.20.1.3

Ensure 'Turn off handwriting recognition error reporting' is set to 'Enabled'

Source: physical PDF page **627**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports` → `PreventHandwritingErrorReports` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-4"></a>
### 18.9.20.1.4

Ensure 'Turn off Internet Connection Wizard if URL connection is referring to Microsoft.com' is set to 'Enabled'

Source: physical PDF page **629**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Internet Connection Wizard` → `ExitOnMSICW` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-5"></a>
### 18.9.20.1.5

Ensure 'Turn off Internet download for Web publishing and online ordering wizards' is set to 'Enabled'

Source: physical PDF page **631**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoWebServices` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-6"></a>
### 18.9.20.1.6

Ensure 'Turn off printing over HTTP' is set to 'Enabled'

Source: physical PDF page **633**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers` → `DisableHTTPPrinting` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-7"></a>
### 18.9.20.1.7

Ensure 'Turn off Registration if URL connection is referring to Microsoft.com' is set to 'Enabled'

Source: physical PDF page **635**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Registration Wizard Control` → `NoRegistration` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-8"></a>
### 18.9.20.1.8

Ensure 'Turn off Search Companion content file updates' is set to 'Enabled'

Source: physical PDF page **637**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\SearchCompanion` → `DisableContentFileUpdates` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-9"></a>
### 18.9.20.1.9

Ensure 'Turn off the "Order Prints" picture task' is set to 'Enabled'

Source: physical PDF page **639**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoOnlinePrintsWizard` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-10"></a>
### 18.9.20.1.10

Ensure 'Turn off the "Publish to Web" task for files and folders' is set to 'Enabled'

Source: physical PDF page **641**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoPublishingWizard` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-11"></a>
### 18.9.20.1.11

Ensure 'Turn off the Windows Messenger Customer Experience Improvement Program' is set to 'Enabled'

Source: physical PDF page **643**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client` → `CEIP` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-12"></a>
### 18.9.20.1.12

Ensure 'Turn off Windows Customer Experience Improvement Program' is set to 'Enabled'

Source: physical PDF page **645**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\SQMClient\Windows` → `CEIPEnable` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-20-1-13"></a>
### 18.9.20.1.13

Ensure 'Turn off Windows Error Reporting' is set to 'Enabled'

Source: physical PDF page **647**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting` → `Disabled` (`dword`): equal 1.
- `HKLM:\SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting` → `DoReport` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-23-1"></a>
### 18.9.23.1

Ensure 'Support device authentication using certificate' is set to 'Enabled: Automatic'

Source: physical PDF page **650**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters` → `DevicePKInitBehavior` (`dword`): equal 0.
- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters` → `DevicePKInitEnabled` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-24-1"></a>
### 18.9.24.1

Ensure 'Enumeration policy for external devices incompatible with Kernel DMA Protection' is set to 'Enabled: Block All'

Source: physical PDF page **653**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection` → `DeviceEnumerationPolicy` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-26-1"></a>
### 18.9.26.1

Ensure 'Configure password backup directory' is set to 'Enabled: Active Directory' or 'Enabled: Azure Active Directory'

Source: physical PDF page **656**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Configure password backup directory`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-2"></a>
### 18.9.26.2

Ensure 'Do not allow password expiration time longer than required by policy' is set to 'Enabled'

Source: physical PDF page **658**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Do not allow password expiration time longer than required by policy`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-3"></a>
### 18.9.26.3

Ensure 'Enable password encryption' is set to 'Enabled'

Source: physical PDF page **660**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Enable password encryption`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-4"></a>
### 18.9.26.4

Ensure 'Password Settings: Password Complexity' is set to 'Enabled: Large letters + small letters + numbers + specials' or higher

Source: physical PDF page **663**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-5"></a>
### 18.9.26.5

Ensure 'Password Settings: Password Length' is set to 'Enabled: 15 or more'

Source: physical PDF page **666**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-6"></a>
### 18.9.26.6

Ensure 'Password Settings: Password Age (Days)' is set to 'Enabled: 30 or fewer'

Source: physical PDF page **669**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Password Settings`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-7"></a>
### 18.9.26.7

Ensure 'Post-authentication actions: Grace period (hours)' is set to 'Enabled: 8 or fewer hours, but not 0'

Source: physical PDF page **671**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Post- authentication actions: Grace period (hours)`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-26-8"></a>
### 18.9.26.8

Ensure 'Post-authentication actions: Actions' is set to 'Enabled: Reset the password and logoff the managed account' or higher

Source: physical PDF page **673**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: operator workflow.** LAPS requires an approved backup directory, schema/tenant permissions and a managed account. A registry-only change can leave password rotation or recovery unusable.

**Required policy:** `Computer Configuration\Policies\Administrative Templates\System\LAPS\Post- authentication actions: Actions`.

**Procedure:** Have the identity owner choose the directory and managed account, complete LAPS prerequisites, and apply the named LAPS policy. Verify successful password backup, authorized recovery, rotation and the required post-authentication action. Retain evidence without recording the password.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-18-9-28-1"></a>
### 18.9.28.1

Ensure 'Disallow copying of user input methods to the system account for sign-in' is set to 'Enabled'

Source: physical PDF page **677**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Control Panel\International` → `BlockUserInputMethodsForSignIn` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-1"></a>
### 18.9.29.1

Ensure 'Block user from showing account details on sign-in' is set to 'Enabled'

Source: physical PDF page **680**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `BlockUserFromShowingAccountDetailsOnSignin` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-2"></a>
### 18.9.29.2

Ensure 'Do not display network selection UI' is set to 'Enabled'

Source: physical PDF page **682**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `DontDisplayNetworkSelectionUI` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-3"></a>
### 18.9.29.3

Ensure 'Do not enumerate connected users on domain- joined computers' is set to 'Enabled'

Source: physical PDF page **684**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `DontEnumerateConnectedUsers` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-4"></a>
### 18.9.29.4

Ensure 'Enumerate local users on domain-joined computers' is set to 'Disabled' (MS only)

Source: physical PDF page **686**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `EnumerateLocalUsers` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-5"></a>
### 18.9.29.5

Ensure 'Turn off app notifications on the lock screen' is set to 'Enabled'

Source: physical PDF page **688**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `DisableLockScreenAppNotifications` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-29-6"></a>
### 18.9.29.6

Ensure 'Turn on convenience PIN sign-in' is set to 'Disabled'

Source: physical PDF page **690**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `AllowDomainPINLogon` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-33-1"></a>
### 18.9.33.1

Ensure 'Allow Clipboard synchronization across devices' is set to 'Disabled'

Source: physical PDF page **693**; publisher assessment **Automated**. Profiles: Level 2 - Member Server, Level 2 - Domain Controller.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `AllowCrossDeviceClipboard` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-33-2"></a>
### 18.9.33.2

Ensure 'Allow upload of User Activities' is set to 'Disabled'

Source: physical PDF page **695**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `UploadUserActivities` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-35-6-1"></a>
### 18.9.35.6.1

Ensure 'Allow network connectivity during connected- standby (on battery)' is set to 'Disabled'

Source: physical PDF page **699**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9` → `DCSettingIndex` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-35-6-2"></a>
### 18.9.35.6.2

Ensure 'Allow network connectivity during connected- standby (plugged in)' is set to 'Disabled'

Source: physical PDF page **701**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9` → `ACSettingIndex` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-35-6-3"></a>
### 18.9.35.6.3

Ensure 'Require a password when a computer wakes (on battery)' is set to 'Enabled'

Source: physical PDF page **703**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51` → `DCSettingIndex` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-35-6-4"></a>
### 18.9.35.6.4

Ensure 'Require a password when a computer wakes (plugged in)' is set to 'Enabled'

Source: physical PDF page **705**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51` → `ACSettingIndex` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-37-1"></a>
### 18.9.37.1

Ensure 'Configure Offer Remote Assistance' is set to 'Disabled'

Source: physical PDF page **708**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fAllowUnsolicited` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-37-2"></a>
### 18.9.37.2

Ensure 'Configure Solicited Remote Assistance' is set to 'Disabled'

Source: physical PDF page **710**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fAllowToGetHelp` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-38-1"></a>
### 18.9.38.1

Ensure 'Enable RPC Endpoint Mapper Client Authentication' is set to 'Enabled' (MS only)

Source: physical PDF page **713**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc` → `EnableAuthEpResolution` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-38-2"></a>
### 18.9.38.2

Ensure 'Restrict Unauthenticated RPC clients' is set to 'Enabled: Authenticated' (MS only)

Source: physical PDF page **715**; publisher assessment **Automated**. Profiles: Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Rpc` → `RestrictRemoteClients` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-49-5-1"></a>
### 18.9.49.5.1

Ensure 'Microsoft Support Diagnostic Tool: Turn on MSDT interactive communication with support provider' is set to 'Disabled'

Source: physical PDF page **720**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy` → `DisableQueryRemoteServer` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-49-11-1"></a>
### 18.9.49.11.1

Ensure 'Enable/Disable PerfTrack' is set to 'Disabled'

Source: physical PDF page **724**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WDI\{9c5a40da-b965-4fc3-8781-88dd50a6299d}` → `ScenarioExecutionEnabled` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-51-1"></a>
### 18.9.51.1

Ensure 'Turn off the advertising ID' is set to 'Enabled'

Source: physical PDF page **727**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo` → `DisabledByGroupPolicy` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-53-1-1"></a>
### 18.9.53.1.1

Ensure 'Enable Windows NTP Client' is set to 'Enabled'

Source: physical PDF page **730**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient` → `Enabled` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-9-53-1-2"></a>
### 18.9.53.1.2

Ensure 'Enable Windows NTP Server' is set to 'Disabled' (MS only)

Source: physical PDF page **732**; publisher assessment **Automated**. Profiles: Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpServer` → `Enabled` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-4-1"></a>
### 18.10.4.1

Ensure 'Allow a Windows app to share application data between users' is set to 'Disabled'

Source: physical PDF page **735**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\AppModel\StateManager` → `AllowSharedLocalAppData` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-6-1"></a>
### 18.10.6.1

Ensure 'Allow Microsoft accounts to be optional' is set to 'Enabled'

Source: physical PDF page **738**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `MSAOptional` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-8-1"></a>
### 18.10.8.1

Ensure 'Disallow Autoplay for non-volume devices' is set to 'Enabled'

Source: physical PDF page **741**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` → `NoAutoplayfornonVolume` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-8-2"></a>
### 18.10.8.2

Ensure 'Set the default behavior for AutoRun' is set to 'Enabled: Do not execute any autorun commands'

Source: physical PDF page **743**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoAutorun` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-8-3"></a>
### 18.10.8.3

Ensure 'Turn off Autoplay' is set to 'Enabled: All drives'

Source: physical PDF page **745**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `NoDriveTypeAutoRun` (`dword`): equal 255.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-9-1-1"></a>
### 18.10.9.1.1

Ensure 'Configure enhanced anti-spoofing' is set to 'Enabled'

Source: physical PDF page **748**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures` → `EnhancedAntiSpoofing` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-11-1"></a>
### 18.10.11.1

Ensure 'Allow Use of Camera' is set to 'Disabled'

Source: physical PDF page **751**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Camera` → `AllowCamera` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-13-1"></a>
### 18.10.13.1

Ensure 'Turn off cloud consumer account state content' is set to 'Enabled'

Source: physical PDF page **754**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent` → `DisableConsumerAccountStateContent` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-14-1"></a>
### 18.10.14.1

Ensure 'Require pin for pairing' is set to 'Enabled: First Time' OR 'Enabled: Always'

Source: physical PDF page **757**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Connect` → `RequirePinForPairing` (`dword`): allowed [1, 2].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-15-1"></a>
### 18.10.15.1

Ensure 'Do not display the password reveal button' is set to 'Enabled'

Source: physical PDF page **760**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\CredUI` → `DisablePasswordReveal` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-15-2"></a>
### 18.10.15.2

Ensure 'Enumerate administrator accounts on elevation' is set to 'Disabled'

Source: physical PDF page **762**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI` → `EnumerateAdministrators` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-1"></a>
### 18.10.16.1

Ensure 'Allow Diagnostic Data' is set to 'Enabled: Diagnostic data off (not recommended)' or 'Enabled: Send required diagnostic data'

Source: physical PDF page **765**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `AllowTelemetry` (`dword`): allowed [0, 1].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-2"></a>
### 18.10.16.2

Ensure 'Configure Authenticated Proxy usage for the Connected User Experience and Telemetry service' is set to 'Enabled: Disable Authenticated Proxy usage'

Source: physical PDF page **768**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `DisableEnterpriseAuthProxy` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-3"></a>
### 18.10.16.3

Ensure 'Do not show feedback notifications' is set to 'Enabled'

Source: physical PDF page **770**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `DoNotShowFeedbackNotifications` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-4"></a>
### 18.10.16.4

Ensure 'Enable OneSettings Auditing' is set to 'Enabled'

Source: physical PDF page **772**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `EnableOneSettingsAuditing` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-5"></a>
### 18.10.16.5

Ensure 'Limit Diagnostic Log Collection' is set to 'Enabled'

Source: physical PDF page **774**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `LimitDiagnosticLogCollection` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-16-6"></a>
### 18.10.16.6

Ensure 'Limit Dump Collection' is set to 'Enabled'

Source: physical PDF page **776**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection` → `LimitDumpCollection` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-1"></a>
### 18.10.18.1

Ensure 'Enable App Installer' is set to 'Disabled'

Source: physical PDF page **779**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableAppInstaller` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-2"></a>
### 18.10.18.2

Ensure 'Enable App Installer Experimental Features' is set to 'Disabled'

Source: physical PDF page **781**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableExperimentalFeatures` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-3"></a>
### 18.10.18.3

Ensure 'Enable App Installer Hash Override' is set to 'Disabled'

Source: physical PDF page **783**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableHashOverride` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-4"></a>
### 18.10.18.4

Ensure 'Enable App Installer Local Archive Malware Scan Override' is set to 'Disabled'

Source: physical PDF page **785**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableLocalArchiveMalwareScanOverride` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-5"></a>
### 18.10.18.5

Ensure 'Enable App Installer Microsoft Store Source Certificate Validation Bypass' is set to 'Disabled'

Source: physical PDF page **787**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableBypassCertificatePinningForMicrosoftStore` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-6"></a>
### 18.10.18.6

Ensure 'Enable App Installer ms-appinstaller protocol' is set to 'Disabled'

Source: physical PDF page **789**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableMSAppInstallerProtocol` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-18-7"></a>
### 18.10.18.7

Ensure 'Enable Windows Package Manager command line interfaces' is set to 'Disabled'

Source: physical PDF page **791**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppInstaller` → `EnableWindowsPackageManagerCommandLineInterfaces` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-1-1"></a>
### 18.10.26.1.1

Ensure 'Application: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Source: physical PDF page **795**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application` → `Retention` (`string`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-1-2"></a>
### 18.10.26.1.2

Ensure 'Application: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Source: physical PDF page **797**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application` → `MaxSize` (`dword`): minimum 32768.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-2-1"></a>
### 18.10.26.2.1

Ensure 'Security: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Source: physical PDF page **800**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security` → `Retention` (`string`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-2-2"></a>
### 18.10.26.2.2

Ensure 'Security: Specify the maximum log file size (KB)' is set to 'Enabled: 196,608 or greater'

Source: physical PDF page **802**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security` → `MaxSize` (`dword`): minimum 196608.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-3-1"></a>
### 18.10.26.3.1

Ensure 'Setup: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Source: physical PDF page **805**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup` → `Retention` (`string`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-3-2"></a>
### 18.10.26.3.2

Ensure 'Setup: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Source: physical PDF page **807**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup` → `MaxSize` (`dword`): minimum 32768.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-4-1"></a>
### 18.10.26.4.1

Ensure 'System: Control Event Log behavior when the log file reaches its maximum size' is set to 'Disabled'

Source: physical PDF page **810**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System` → `Retention` (`string`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-26-4-2"></a>
### 18.10.26.4.2

Ensure 'System: Specify the maximum log file size (KB)' is set to 'Enabled: 32,768 or greater'

Source: physical PDF page **812**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System` → `MaxSize` (`dword`): minimum 32768.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-29-2"></a>
### 18.10.29.2

Ensure 'Do not apply the Mark of the Web tag to files copied from insecure sources' is set to 'Disabled'

Source: physical PDF page **815**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` → `DisableMotWOnInsecurePathCopy` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-29-3"></a>
### 18.10.29.3

Ensure 'Turn off Data Execution Prevention for Explorer' is set to 'Disabled'

Source: physical PDF page **817**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` → `NoDataExecutionPrevention` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-29-4"></a>
### 18.10.29.4

Ensure 'Turn off heap termination on corruption' is set to 'Disabled'

Source: physical PDF page **819**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer` → `NoHeapTerminationOnCorruption` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-29-5"></a>
### 18.10.29.5

Ensure 'Turn off shell protocol protected mode' is set to 'Disabled'

Source: physical PDF page **821**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer` → `PreXPSP2ShellProtocolBehavior` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-36-1"></a>
### 18.10.36.1

Ensure 'Turn off location' is set to 'Enabled'

Source: physical PDF page **825**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors` → `DisableLocation` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-40-1"></a>
### 18.10.40.1

Ensure 'Allow Message Service Cloud Sync' is set to 'Disabled'

Source: physical PDF page **828**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Messaging` → `AllowMessageSync` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-41-1"></a>
### 18.10.41.1

Ensure 'Block all consumer Microsoft account user authentication' is set to 'Enabled'

Source: physical PDF page **831**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\MicrosoftAccount` → `DisableUserAuth` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-56-1"></a>
### 18.10.56.1

Ensure 'Turn off Push To Install service' is set to 'Enabled'

Source: physical PDF page **837**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\PushToInstall` → `DisablePushToInstall` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-2-2"></a>
### 18.10.57.2.2

Ensure 'Do not allow passwords to be saved' is set to 'Enabled'

Source: physical PDF page **840**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `DisablePasswordSaving` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-2-1"></a>
### 18.10.57.3.2.1

Ensure 'Restrict Remote Desktop Services users to a single Remote Desktop Services session' is set to 'Enabled'

Source: physical PDF page **843**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fSingleSessionPerUser` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-3-1"></a>
### 18.10.57.3.3.1

Ensure 'Do not allow COM port redirection' is set to 'Enabled'

Source: physical PDF page **846**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fDisableCcm` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-3-2"></a>
### 18.10.57.3.3.2

Ensure 'Do not allow drive redirection' is set to 'Enabled'

Source: physical PDF page **848**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fDisableCdm` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-3-3"></a>
### 18.10.57.3.3.3

Ensure 'Do not allow LPT port redirection' is set to 'Enabled'

Source: physical PDF page **850**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fDisableLPT` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-3-4"></a>
### 18.10.57.3.3.4

Ensure 'Do not allow supported Plug and Play device redirection' is set to 'Enabled'

Source: physical PDF page **852**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fDisablePNPRedir` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-3-5"></a>
### 18.10.57.3.3.5

Ensure 'Do not allow WebAuthn redirection' is set to 'Enabled'

Source: physical PDF page **854**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fDisableWebAuthn` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-9-1"></a>
### 18.10.57.3.9.1

Ensure 'Always prompt for password upon connection' is set to 'Enabled'

Source: physical PDF page **858**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fPromptForPassword` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-9-2"></a>
### 18.10.57.3.9.2

Ensure 'Require secure RPC communication' is set to 'Enabled'

Source: physical PDF page **860**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `fEncryptRPCTraffic` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-9-3"></a>
### 18.10.57.3.9.3

Ensure 'Require use of specific security layer for remote (RDP) connections' is set to 'Enabled: SSL'

Source: physical PDF page **862**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `SecurityLayer` (`dword`): equal 2.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-9-4"></a>
### 18.10.57.3.9.4

Ensure 'Require user authentication for remote connections by using Network Level Authentication' is set to 'Enabled'

Source: physical PDF page **864**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `UserAuthentication` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-9-5"></a>
### 18.10.57.3.9.5

Ensure 'Set client connection encryption level' is set to 'Enabled: High Level'

Source: physical PDF page **866**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `MinEncryptionLevel` (`dword`): equal 3.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-10-1"></a>
### 18.10.57.3.10.1

Ensure 'Set time limit for active but idle Remote Desktop Services sessions' is set to 'Enabled: 15 minutes or less, but not Never (0)'

Source: physical PDF page **869**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `MaxIdleTime` (`dword`): maximum 900000; minimum 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-11-1"></a>
### 18.10.57.3.11.1

Ensure 'Do not delete temp folders upon exit' is set to 'Disabled'

Source: physical PDF page **873**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `DeleteTempDirsOnExit` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-57-3-11-2"></a>
### 18.10.57.3.11.2

Ensure 'Do not use temporary folders per session' is set to 'Disabled'

Source: physical PDF page **875**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` → `PerSessionTempDir` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-58-1"></a>
### 18.10.58.1

Ensure 'Prevent downloading of enclosures' is set to 'Enabled'

Source: physical PDF page **878**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds` → `DisableEnclosureDownload` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-58-2"></a>
### 18.10.58.2

Ensure 'Turn on Basic feed authentication over HTTP' is set to 'Disabled'

Source: physical PDF page **880**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\Software\Policies\Microsoft\Internet Explorer\Feeds` → `AllowBasicAuthInClear` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-59-2"></a>
### 18.10.59.2

Ensure 'Allow Cloud Search' is set to 'Enabled: Disable Cloud Search'

Source: physical PDF page **883**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` → `AllowCloudSearch` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-59-3"></a>
### 18.10.59.3

Ensure 'Allow indexing of encrypted files' is set to 'Disabled'

Source: physical PDF page **885**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` → `AllowIndexingEncryptedStoresOrItems` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-59-4"></a>
### 18.10.59.4

Ensure 'Allow search highlights' is set to 'Disabled'

Source: physical PDF page **887**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Windows Search` → `EnableDynamicContentInWSB` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-63-1"></a>
### 18.10.63.1

Ensure 'Turn off KMS Client Online AVS Validation' is set to 'Enabled'

Source: physical PDF page **890**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform` → `NoGenTicket` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-77-2-1"></a>
### 18.10.77.2.1

Ensure 'Configure Windows Defender SmartScreen' is set to 'Enabled: Warn and prevent bypass'

Source: physical PDF page **895**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `EnableSmartScreen` (`dword`): equal 1.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\System` → `ShellSmartScreenLevel` (`string`): equal Block.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-81-1"></a>
### 18.10.81.1

Ensure 'Allow suggested apps in Windows Ink Workspace' is set to 'Disabled'

Source: physical PDF page **898**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace` → `AllowSuggestedAppsInWindowsInkWorkspace` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-81-2"></a>
### 18.10.81.2

Ensure 'Allow Windows Ink Workspace' is set to 'Enabled: On, but disallow access above lock' OR 'Enabled: Disabled'

Source: physical PDF page **900**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace` → `AllowWindowsInkWorkspace` (`dword`): allowed [0, 1].

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-82-1"></a>
### 18.10.82.1

Ensure 'Allow user control over installs' is set to 'Disabled'

Source: physical PDF page **903**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` → `EnableUserControl` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-82-2"></a>
### 18.10.82.2

Ensure 'Always install with elevated privileges' is set to 'Disabled'

Source: physical PDF page **905**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` → `AlwaysInstallElevated` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-82-3"></a>
### 18.10.82.3

Ensure 'Prevent Internet Explorer security prompt for Windows Installer scripts' is set to 'Disabled'

Source: physical PDF page **907**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer` → `SafeForScripting` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-83-1"></a>
### 18.10.83.1

Ensure 'Sign-in and lock last interactive user automatically after a restart' is set to 'Disabled'

Source: physical PDF page **910**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` → `DisableAutomaticRestartSignOn` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-88-1"></a>
### 18.10.88.1

Ensure 'Turn on PowerShell Script Block Logging' is set to 'Enabled'

Source: physical PDF page **913**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` → `EnableScriptBlockLogging` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-88-2"></a>
### 18.10.88.2

Ensure 'Turn on PowerShell Transcription' is set to 'Enabled'

Source: physical PDF page **915**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription` → `EnableTranscripting` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-1-1"></a>
### 18.10.90.1.1

Ensure 'Allow Basic authentication' is set to 'Disabled'

Source: physical PDF page **918**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` → `AllowBasic` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-1-2"></a>
### 18.10.90.1.2

Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Source: physical PDF page **920**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` → `AllowUnencryptedTraffic` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-1-3"></a>
### 18.10.90.1.3

Ensure 'Disallow Digest authentication' is set to 'Enabled'

Source: physical PDF page **922**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client` → `AllowDigest` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-2-1"></a>
### 18.10.90.2.1

Ensure 'Allow Basic authentication' is set to 'Disabled'

Source: physical PDF page **925**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` → `AllowBasic` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-2-2"></a>
### 18.10.90.2.2

Ensure 'Allow remote server management through WinRM' is set to 'Disabled'

Source: physical PDF page **927**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` → `AllowAutoConfig` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-2-3"></a>
### 18.10.90.2.3

Ensure 'Allow unencrypted traffic' is set to 'Disabled'

Source: physical PDF page **929**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` → `AllowUnencryptedTraffic` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-90-2-4"></a>
### 18.10.90.2.4

Ensure 'Disallow WinRM from storing RunAs credentials' is set to 'Enabled'

Source: physical PDF page **931**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service` → `DisableRunAs` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-91-1"></a>
### 18.10.91.1

Ensure 'Allow Remote Shell Access' is set to 'Disabled'

Source: physical PDF page **934**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS` → `AllowRemoteShellAccess` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-93-2-1"></a>
### 18.10.93.2.1

Ensure 'Prevent users from modifying settings' is set to 'Enabled'

Source: physical PDF page **937**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection` → `DisallowExploitProtectionOverride` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-94-1-1"></a>
### 18.10.94.1.1

Ensure 'No auto-restart with logged on users for scheduled automatic updates installations' is set to 'Disabled'

Source: physical PDF page **940**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` → `NoAutoRebootWithLoggedOnUsers` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-94-2-1"></a>
### 18.10.94.2.1

Ensure 'Configure Automatic Updates' is set to 'Enabled'

Source: physical PDF page **943**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` → `NoAutoUpdate` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-94-2-2"></a>
### 18.10.94.2.2

Ensure 'Configure Automatic Updates: Scheduled install day' is set to '0 - Every day'

Source: physical PDF page **946**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU` → `ScheduledInstallDay` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-94-4-1"></a>
### 18.10.94.4.1

Ensure 'Manage preview builds' is set to 'Disabled'

Source: physical PDF page **949**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` → `ManagePreviewBuildsPolicyValue` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-10-94-4-2"></a>
### 18.10.94.4.2

Ensure 'Select when Quality Updates are received' is set to 'Enabled: 0 days'

Source: physical PDF page **951**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` → `DeferQualityUpdates` (`dword`): equal 1.
- `HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate` → `DeferQualityUpdatesPeriodInDays` (`dword`): equal 0.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-18-11-1"></a>
### 18.11.1

Ensure 'Disable HTTP proxy features: Disable WPAD' is set to 'Enabled: Checked'

Source: physical PDF page **954**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: automated configuration assessment/remediation.** Handler: `roles/windows_manage_cis/tasks/2019/registry.yml`.

- `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp` → `DisableWpad` (`dword`): equal 1.

**Evidence:** native registry value and type before/after; configuration result, audit/check mode and actual changed state. Validate workload behavior and governing GPO after refresh before accepting host compliance.

<a id="control-19-5-1-1"></a>
### 19.5.1.1

Ensure 'Turn off toast notifications on the lock screen' is set to 'Enabled'

Source: physical PDF page **959**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Start Menu and Taskbar\Notifications\Turn off toast notifications on the lock screen`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-6-6-1-1"></a>
### 19.6.6.1.1

Ensure 'Turn off Help Experience Improvement Program' is set to 'Enabled'

Source: physical PDF page **963**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\System\Internet Communication Management\Internet Communication Settings\Turn off Help Experience Improvement Program`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-5-1"></a>
### 19.7.5.1

Ensure 'Do not preserve zone information in file attachments' is set to 'Disabled'

Source: physical PDF page **967**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\Do not preserve zone information in file attachments`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-5-2"></a>
### 19.7.5.2

Ensure 'Notify antivirus programs when opening attachments' is set to 'Enabled'

Source: physical PDF page **969**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Attachment Manager\Notify antivirus programs when opening attachments`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-8-1"></a>
### 19.7.8.1

Ensure 'Configure Windows spotlight on lock screen' is set to 'Disabled'

Source: physical PDF page **972**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Configure Windows spotlight on lock screen`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-8-2"></a>
### 19.7.8.2

Ensure 'Do not suggest third-party content in Windows spotlight' is set to 'Enabled'

Source: physical PDF page **974**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Do not suggest third-party content in Windows spotlight`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-8-3"></a>
### 19.7.8.3

Ensure 'Do not use diagnostic data for tailored experiences' is set to 'Enabled'

Source: physical PDF page **976**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Do not use diagnostic data for tailored experiences`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-8-4"></a>
### 19.7.8.4

Ensure 'Turn off all Windows spotlight features' is set to 'Enabled'

Source: physical PDF page **978**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off all Windows spotlight features`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-8-5"></a>
### 19.7.8.5

Ensure 'Turn off Spotlight collection on Desktop' is set to 'Enabled'

Source: physical PDF page **980**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Cloud Content\Turn off Spotlight collection on Desktop`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-26-1"></a>
### 19.7.26.1

Ensure 'Prevent users from sharing files within their profile.' is set to 'Enabled'

Source: physical PDF page **986**; publisher assessment **Automated**. Profiles: Level 1 - Domain Controller, Level 1 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Network Sharing\Prevent users from sharing files within their profile.`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.

<a id="control-19-7-46-2-1"></a>
### 19.7.46.2.1

Ensure 'Prevent Codec Download' is set to 'Enabled'

Source: physical PDF page **993**; publisher assessment **Automated**. Profiles: Level 2 - Domain Controller, Level 2 - Member Server.

**Disposition: operator workflow.** The target is every applicable user SID, including unloaded and future profiles. The connection account HKCU cannot represent the user population.

**Required policy:** `User Configuration\Policies\Administrative Templates\Windows Components\Windows Media Player\Playback\Prevent Codec Download`.

**Procedure:** Apply the named setting in a user GPO linked and filtered to the intended user population. Sign in as representative users, refresh user policy and inspect the corresponding HKEY_USERS SID values. Retain scope, SID list and resultant-policy evidence; include new-user coverage.

**Evidence:** Record server build, source profile, GPO scope, actual value, reviewer and date. Compare with the required value and keep FAIL or MANUAL until independently verified.
