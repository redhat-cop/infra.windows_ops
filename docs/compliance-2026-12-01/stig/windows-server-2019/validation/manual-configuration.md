# Windows Server 2019 V3R9 manual configuration and verification

These are the exact official check and fix instructions for all 282 rules, with implementation limits recorded separately. A manual procedure is not proof of compliance or proof that automation is impossible.

Source XML SHA-256: `8e9ccd5082eb47f0cf094cbcf525df826e5c18ecebac6d9e9d800b7bb34e8231`. [Official DISA archive](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_Server_2019_V3R9_STIG.zip).

Apply only the requirements for the actual host role, installation, classification and documented source exceptions. Record the operator, change/evidence reference, observed result and independent read-back. Do not mark a control PASS solely because this document exists.

<a id="v-205624"></a>
## V-205624 — Windows Server 2019 must automatically remove or disable temporary user accounts after 72 hours.

Source rule: `SV-205624r958364_rule` / `WN19-00-000300`; severity: CAT II.

Implementation: `lifecycle_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review temporary user accounts for expiration dates.

Determine if temporary user accounts are used and identify any that exist. If none exist, this is NA.

Domain Controllers:

Open "PowerShell".

Enter "Search-ADAccount -AccountExpiring | FT Name, AccountExpirationDate".

If "AccountExpirationDate" has not been defined within 72 hours for any temporary user account, this is a finding.

Member servers and standalone or nondomain-joined systems:

Open "Command Prompt".

Run "Net user [username]", where [username] is the name of the temporary user account.

If "Account expires" has not been defined within 72 hours for any temporary user account, this is a finding.
````

### Official fix

````text
Configure temporary user accounts to automatically expire within 72 hours.

Domain accounts can be configured with an account expiration date, under "Account" properties.

Local accounts can be configured to expire with the command "Net user [username] /expires:[mm/dd/yyyy]", where username is the name of the temporary user account.

Delete any temporary user accounts that are no longer necessary.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205625"></a>
## V-205625 — Windows Server 2019 must be configured to audit Account Management - Security Group Management successes.

Source rule: `SV-205625r958368_rule` / `WN19-AU-000100`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> Security Group Management - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> "Audit Security Group Management" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205626"></a>
## V-205626 — Windows Server 2019 must be configured to audit Account Management - User Account Management successes.

Source rule: `SV-205626r958368_rule` / `WN19-AU-000110`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> User Account Management - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> "Audit User Account Management" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205627"></a>
## V-205627 — Windows Server 2019 must be configured to audit Account Management - User Account Management failures.

Source rule: `SV-205627r958368_rule` / `WN19-AU-000120`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> User Account Management - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> "Audit User Account Management" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205628"></a>
## V-205628 — Windows Server 2019 must be configured to audit Account Management - Computer Account Management successes.

Source rule: `SV-205628r958368_rule` / `WN19-DC-000230`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> Computer Account Management - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> "Audit Computer Account Management" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205629"></a>
## V-205629 — Windows Server 2019 must have the number of allowed bad logon attempts configured to three or less.

Source rule: `SV-205629r958388_rule` / `WN19-AC-000020`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Account lockout threshold" is "0" or more than "3" attempts, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "LockoutBadCount" equals "0" or is greater than "3" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> "Account lockout threshold" to "3" or fewer invalid logon attempts (excluding "0", which is unacceptable).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205630"></a>
## V-205630 — Windows Server 2019 must have the period of time before the bad logon counter is reset configured to 15 minutes or greater.

Source rule: `SV-205630r958388_rule` / `WN19-AC-000030`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Reset account lockout counter after" value is less than "15" minutes, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "ResetLockoutCount" is less than "15" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> "Reset account lockout counter after" to at least "15" minutes.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205631"></a>
## V-205631 — Windows Server 2019 required legal notice must be configured to display before console logon.

Source rule: `SV-205631r958390_rule` / `WN19-SO-000130`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: LegalNoticeText

Value Type: REG_SZ
Value: See message text below

You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.

By using this IS (which includes any device attached to this IS), you consent to the following conditions:

-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.

-At any time, the USG may inspect and seize data stored on this IS.

-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.

-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.

-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Interactive Logon: Message text for users attempting to log on" to the following:

You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.

By using this IS (which includes any device attached to this IS), you consent to the following conditions:

-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.

-At any time, the USG may inspect and seize data stored on this IS.

-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.

-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.

-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205632"></a>
## V-205632 — Windows Server 2019 title for legal banner dialog box must be configured with the appropriate text.

Source rule: `SV-205632r958390_rule` / `WN19-SO-000140`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: LegalNoticeCaption

Value Type: REG_SZ
Value: Refer to message title options below

"DoD Notice and Consent Banner", "US Department of Defense Warning Statement", or an organization-defined equivalent. 

If an organization-defined title is used, it can in no case contravene or modify the language of the banner text required in WN19-SO-000130.

Automated tools may only search for the titles defined above. If an organization-defined title is used, a manual review will be required.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Interactive Logon: Message title for users attempting to log on" to "DoD Notice and Consent Banner", "US Department of Defense Warning Statement", or an organization-defined equivalent. 

If an organization-defined title is used, it can in no case contravene or modify the language of the message text required in WN19-SO-000130.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205633"></a>
## V-205633 — Windows Server 2019 machine inactivity limit must be set to 15 minutes or less, locking the system with the screen saver.

Source rule: `SV-205633r958400_rule` / `WN19-SO-000120`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: InactivityTimeoutSecs

Value Type: REG_DWORD
Value: 0x00000384 (900) (or less, excluding "0" which is effectively disabled)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Interactive logon: Machine inactivity limit" to "900" seconds or less, excluding "0" which is effectively disabled.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205634"></a>
## V-205634 — Windows Server 2019 must be configured to audit logon successes.

Source rule: `SV-205634r958406_rule` / `WN19-AU-000190`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logon - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Logon" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205635"></a>
## V-205635 — Windows Server 2019 must be configured to audit logon failures.

Source rule: `SV-205635r958406_rule` / `WN19-AU-000200`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logon - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Logon" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205636"></a>
## V-205636 — Windows Server 2019 Remote Desktop Services must require secure Remote Procedure Call (RPC) communications.

Source rule: `SV-205636r958408_rule` / `WN19-CC-000370`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fEncryptRPCTraffic

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> "Require secure RPC communication" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205637"></a>
## V-205637 — Windows Server 2019 Remote Desktop Services must be configured with the client connection encryption set to High Level.

Source rule: `SV-205637r958408_rule` / `WN19-CC-000380`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: MinEncryptionLevel

Type: REG_DWORD
Value: 0x00000003 (3)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> "Set client connection encryption level" to "Enabled" with "High Level" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205638"></a>
## V-205638 — Windows Server 2019 command line data must be included in process creation events.

Source rule: `SV-205638r958422_rule` / `WN19-CC-000090`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\

Value Name: ProcessCreationIncludeCmdLine_Enabled

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Audit Process Creation >> "Include command line in process creation events" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205639"></a>
## V-205639 — Windows Server 2019 PowerShell script block logging must be enabled.

Source rule: `SV-205639r958422_rule` / `WN19-CC-000460`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\

Value Name: EnableScriptBlockLogging

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows PowerShell >> "Turn on PowerShell Script Block Logging" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205640"></a>
## V-205640 — Windows Server 2019 permissions for the Application event log must prevent access by non-privileged accounts.

Source rule: `SV-205640r958434_rule` / `WN19-AU-000030`; severity: CAT II.

Implementation: `event_file_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Navigate to the Application event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "Application.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control
````

### Official fix

````text
Configure the permissions on the Application event log file (Application.evtx) to prevent access by non-privileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205641"></a>
## V-205641 — Windows Server 2019 permissions for the Security event log must prevent access by non-privileged accounts.

Source rule: `SV-205641r958434_rule` / `WN19-AU-000040`; severity: CAT II.

Implementation: `event_file_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Navigate to the Security event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "Security.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control
````

### Official fix

````text
Configure the permissions on the Security event log file (Security.evtx) to prevent access by non-privileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205642"></a>
## V-205642 — Windows Server 2019 permissions for the System event log must prevent access by non-privileged accounts.

Source rule: `SV-205642r958434_rule` / `WN19-AU-000050`; severity: CAT II.

Implementation: `event_file_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Navigate to the System event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "System.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control
````

### Official fix

````text
Configure the permissions on the System event log file (System.evtx) to prevent access by non-privileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205643"></a>
## V-205643 — Windows Server 2019 Manage auditing and security log user right must only be assigned to the Administrators group.

Source rule: `SV-205643r958434_rule` / `WN19-UR-000170`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Manage auditing and security log" user right, this is a finding.

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeSecurityPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If the organization has an Auditors group, the assignment of this group to the user right would not be a finding.

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Manage auditing and security log" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205644"></a>
## V-205644 — Windows Server 2019 must force audit policy subcategory settings to override audit policy category settings.

Source rule: `SV-205644r958442_rule` / `WN19-SO-000050`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: SCENoApplyLegacyAuditPolicy

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205645"></a>
## V-205645 — Windows Server 2019 domain controllers must have a PKI server certificate.

Source rule: `SV-205645r958448_rule` / `WN19-DC-000280`; severity: CAT II.

Implementation: `dc_certificate_2019`. Inspect actual DC server identity/private-key/validity and import only the pinned issued PFX; PKI issuance and protected key delivery remain owner inputs.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Run "MMC".

Select "Add/Remove Snap-in" from the "File" menu.

Select "Certificates" in the left pane and click the "Add >" button.

Select "Computer Account" and click "Next".

Select the appropriate option for "Select the computer you want this snap-in to manage" and click "Finish".

Click "OK".

Select and expand the Certificates (Local Computer) entry in the left pane.

Select and expand the Personal entry in the left pane.

Select the Certificates entry in the left pane.

If no certificate for the domain controller exists in the right pane, this is a finding.
````

### Official fix

````text
Obtain a server certificate for the domain controller.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205646"></a>
## V-205646 — Windows Server 2019 domain controller PKI certificates must be issued by the DOD PKI or an approved External Certificate Authority (ECA).

Source rule: `SV-205646r1153437_rule` / `WN19-DC-000290`; severity: CAT I.

Implementation: `dc_certificate_2019`. Validate the selected DC identity and actual chain against reviewed DoD/ECA roots; Component-CIO-only authority remains a CAT II finding.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Run "MMC".

Select "Add/Remove Snap-in" from the "File" menu.

Select "Certificates" in the left pane, and then click "Add >".

Select "Computer Account", and then click "Next".

Select the appropriate option for "Select the computer you want this snap-in to manage", and then click "Finish".

Click "OK".

Select and expand the "Certificates (Local Computer)" entry in the left pane.

Select and expand the "Personal" entry in the left pane.

Select the "Certificates" entry in the left pane.

In the right pane, examine the "Issued By" field for the certificate to determine the issuing CA.

If the "Issued By" field of the PKI certificate being used by the domain controller does not indicate the issuing CA is part of the DOD PKI or an approved ECA, this is a finding.

If the certificates in use are issued by a CA authorized by the Component's CIO, this is a CAT II finding.

There are multiple sources from which lists of valid DOD CAs and approved ECAs can be obtained: 

The Global Directory Service (GDS) website provides an online source. The address for this site is https://crl.gds.disa.mil.

DOD Public Key Enablement (PKE) Engineering Support maintains the InstallRoot utility to manage DOD supported root certificates on Windows computers, which includes a list of authorized CAs. The utility package can be downloaded from the PKI and PKE Tools page on Cyber Exchange:
https://www.cyber.mil/pki-pke/tools-configuration-files.
````

### Official fix

````text
Obtain a server certificate for the domain controller issued by the DOD PKI or an approved ECA.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205647"></a>
## V-205647 — Windows Server 2019 PKI certificates associated with user accounts must be issued by a DoD PKI or an approved External Certificate Authority (ECA).

Source rule: `SV-205647r958448_rule` / `WN19-DC-000300`; severity: CAT I.

Implementation: `user_pki_2019`. Review a certificate profile for every SID; enforce standard NIPR format or the reviewed alternate-token format and retain the Component-CIO CAT II finding. Legacy UPN mappings alone remain unresolved.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review user account mappings to PKI certificates.

Open "Windows PowerShell".

Enter "Get-ADUser -Filter * | FT Name, UserPrincipalName, Enabled".

Exclude disabled accounts (e.g., DefaultAccount, Guest) and the krbtgt account.

If the User Principal Name (UPN) is not in the format of an individual's identifier for the certificate type and for the appropriate domain suffix, this is a finding.

For standard NIPRNet certificates, the individual's identifier is in the format of an Electronic Data Interchange - Personnel Identifier (EDI-PI).

Alt Tokens and other certificates may use a different UPN format than the EDI-PI which vary by organization. Verified these with the organization.

NIPRNet Example:

Name - User Principal Name
User1 - 1234567890@mil

See PKE documentation for other network domain suffixes.

If the mappings are to certificates issued by a CA authorized by the Component's CIO, this is a CAT II finding.
````

### Official fix

````text
Map user accounts to PKI certificates using the appropriate User Principal Name (UPN) for the network. See PKE documentation for details.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205648"></a>
## V-205648 — Windows Server 2019 must have the DoD Root Certificate Authority (CA) certificates installed in the Trusted Root Store.

Source rule: `SV-205648r958448_rule` / `WN19-PK-000010`; severity: CAT II.

Implementation: `certificates_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Certificates and thumbprints referenced below apply to unclassified systems; refer to PKE documentation for other networks.

Open "Windows PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\root | Where Subject -Like "*DoD*" | FL Subject, Thumbprint, NotAfter

If the following certificate "Subject" and "Thumbprint" information is not displayed, this is a finding. 

Subject: CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: D73CA91102A2204A36459ED32213B467D7CE97FB
NotAfter: 12/30/2029

Subject: CN=DoD Root CA 4, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: B8269F25DBD937ECAFD4C35A9838571723F2D026
NotAfter: 7/25/2032

Subject: CN=DoD Root CA 5, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: 4ECB5CC3095670454DA1CBD410FC921F46B8564B
NotAfter: 6/14/2041

Subject: CN=DoD Root CA 6, OU=PKI, OU=DoD, O=U.S. Government, C=US 
Thumbprint: D37ECF61C0B4ED88681EF3630C4E2FC787B37AEF
NotAfter: 1/24/2053 11:36:17 AM

Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File", "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to "Trusted Root Certification Authorities >> Certificates".

Expand "Certificates" and navigate to "Trusted Root Certification Authorities >> Certificates".

For each of the DoD Root CA certificates noted below:

Right-click on the certificate and select "Open".

Select the "Details" tab.

Scroll to the bottom and select "Thumbprint".

If the DoD Root CA certificates below are not listed or the value for the "Thumbprint" field is not as noted, this is a finding.

DoD Root CA 3
Thumbprint: D73CA91102A2204A36459ED32213B467D7CE97FB
Valid to: Sunday, December 30, 2029

DoD Root CA 4
Thumbprint: B8269F25DBD937ECAFD4C35A9838571723F2D026
Valid to: Sunday, July 25, 2032

DoD Root CA 5
Thumbprint: 4ECB5CC3095670454DA1CBD410FC921F46B8564B
Valid to: Friday, June 14, 2041

DoD Root CA 6
Thumbprint: D37ECF61C0B4ED88681EF3630C4E2FC787B37AEFB
Valid to: Friday, January 24, 2053
````

### Official fix

````text
Install the DoD Root CA certificates:
DoD Root CA 3
DoD Root CA 4
DoD Root CA 5
DoD Root CA 6

The InstallRoot tool is available on Cyber Exchange at https://cyber.mil/pki-pke/tools-configuration-files. Certificate bundles published by the PKI can be found at https://crl.gds.disa.mil/.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205649"></a>
## V-205649 — Windows Server 2019 must have the DoD Interoperability Root Certificate Authority (CA) cross-certificates installed in the Untrusted Certificates Store on unclassified systems.

Source rule: `SV-205649r958448_rule` / `WN19-PK-000020`; severity: CAT II.

Implementation: `fbca_certificates_2019`. Pinned certificate imports and dual-context FBCA execution exist; approved signed artifacts and target-profile validation are required.

### Official check

````text
This is applicable to unclassified systems. It is NA for others.

Open "PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\disallowed | Where {$_.Issuer -Like "*DoD Interoperability*" -and $_.Subject -Like "*DoD*"} | FL Subject, Issuer, Thumbprint, NotAfter

If the following certificate "Subject", "Issuer", and "Thumbprint" information is not displayed, this is a finding. 

Subject: CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US
Issuer: CN=DoD Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: 49CBE933151872E17C8EAE7F0ABA97FB610F6477
NotAfter: 11/16/2024 9:57:16 AM

Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File", "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to Untrusted Certificates >> Certificates.

For each certificate with "DoD Root CA..." under "Issued To" and "DoD Interoperability Root CA..." under "Issued By":

Right-click on the certificate and select "Open".

Select the "Details" tab.

Scroll to the bottom and select "Thumbprint".

If the certificate below is not listed or the value for the "Thumbprint" field is not as noted, this is a finding. 

Issued to: DoD Root CA 3
Issued By: DoD Interoperability Root CA 2
Thumbprint: 49CBE933151872E17C8EAE7F0ABA97FB610F6477
Valid to:  11/16/2024 9:57:16 AM
````

### Official fix

````text
Install the DoD Interoperability Root CA cross-certificates on unclassified systems.

Issued To - Issued By - Thumbprint

DoD Root CA 3 - DoD Interoperability Root CA 2 - 49CBE933151872E17C8EAE7F0ABA97FB610F6477

Administrators should run the Federal Bridge Certification Authority (FBCA) Cross-Certificate Removal Tool once as an administrator and once as the current user.

The FBCA Cross-Certificate Remover Tool and User Guide are available on Cyber Exchange at https://cyber.mil/pki-pke/tools-configuration-files.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205650"></a>
## V-205650 — Windows Server 2019 must have the US DoD CCEB Interoperability Root CA cross-certificates in the Untrusted Certificates Store on unclassified systems.

Source rule: `SV-205650r1107646_rule` / `WN19-PK-000030`; severity: CAT II.

Implementation: `fbca_certificates_2019`. Pinned certificate imports and dual-context FBCA execution exist; approved signed artifacts and target-profile validation are required.

### Official check

````text
This is applicable to unclassified systems. It is NA for others.

Open "PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\disallowed | Where Issuer -Like "*CCEB Interoperability*" | FL Subject, Issuer, Thumbprint, NotAfter

If the following certificate "Subject", "Issuer", and "Thumbprint" information is not displayed, this is a finding. 

Subject: CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US
Issuer: CN=US DoD CCEB Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: 9B74964506C7ED9138070D08D5F8B969866560C8
NotAfter: 7/18/2025 9:56:22 AM     

Subject: CN=DoD Root CA 6, OU=PKI, OU=DoD, O=U.S. Government, C=US
Issuer: CN=US DoD CCEB Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: D471CA32F7A692CE6CBB6196BD3377FE4DBCD106
NotAfter: 7/18/2026 12:15:05 PM                                                                                                                                                                                                                                                 
Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File", "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to Untrusted Certificates >> Certificates.

For each certificate with "US DoD CCEB Interoperability Root CA ..." under "Issued By":

Right-click on the certificate and select "Open".

Select the "Details" tab.

Scroll to the bottom and select "Thumbprint".

If the certificate below is not listed or the value for the "Thumbprint" field is not as noted, this is a finding.

Subject: CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US
Issuer: CN=US DoD CCEB Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: 9B74964506C7ED9138070D08D5F8B969866560C8
NotAfter: 7/18/2025 9:56:22 AM

Subject: CN=DoD Root CA 6, OU=PKI, OU=DoD, O=U.S. Government, C=US
Issuer: CN=US DoD CCEB Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
Thumbprint: D471CA32F7A692CE6CBB6196BD3377FE4DBCD106
NotAfter: 7/18/2026 12:15:05 PM
````

### Official fix

````text
Install the US DoD CCEB Interoperability Root CA cross-certificate on unclassified systems.

Issued To - Issued By - Thumbprint

DoD Root CA 3 - US DoD CCEB Interoperability Root CA 2 - 9B74964506C7ED9138070D08D5F8B969866560C8                 
DoD Root CA 6 - US DOD CCEB Interoperability Root CA 2 -D471CA32F7A692CE6CBB6196BD3377FE4DBCD106              

Administrators should run the Federal Bridge Certification Authority (FBCA) Cross-Certificate Removal Tool once as an administrator and once as the current user.

The FBCA Cross-Certificate Remover Tool and User Guide are available on Cyber Exchange at https://dl.cyber.mil/pki-pke/msi/InstallRoot_5.6x32.msi. Certificate bundles published by the PKI can be found at https://crl.gds.disa.mil/.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205651"></a>
## V-205651 — Windows Server 2019 users must be required to enter a password to access private keys stored on the computer.

Source rule: `SV-205651r958450_rule` / `WN19-SO-000350`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Policies\Microsoft\Cryptography\

Value Name:  ForceKeyProtection

Type:  REG_DWORD
Value:  0x00000002 (2)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "System cryptography: Force strong key protection for user keys stored on the computer" to "User must enter a password each time they use a key".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205652"></a>
## V-205652 — Windows Server 2019 must have the built-in Windows password complexity policy enabled.

Source rule: `SV-205652r1051061_rule` / `WN19-AC-000080`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Password must meet complexity requirements" is not set to "Enabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "PasswordComplexity" equals "0" in the file, this is a finding.

Note: If an external password filter is in use that enforces all four character types and requires this setting to be set to "Disabled", this would not be considered a finding. If this setting does not affect the use of an external password filter, it must be enabled for fallback purposes.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Password must meet complexity requirements" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205653"></a>
## V-205653 — Windows Server 2019 reversible password encryption must be disabled.

Source rule: `SV-205653r1051062_rule` / `WN19-AC-000090`; severity: CAT I.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Store passwords using reversible encryption" is not set to "Disabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "ClearTextPassword" equals "1" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Store passwords using reversible encryption" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205654"></a>
## V-205654 — Windows Server 2019 must be configured to prevent the storage of the LAN Manager hash of passwords.

Source rule: `SV-205654r1051063_rule` / `WN19-SO-000300`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: NoLMHash

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Do not store LAN Manager hash value on next password change" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205655"></a>
## V-205655 — Windows Server 2019 unencrypted passwords must not be sent to third-party Server Message Block (SMB) servers.

Source rule: `SV-205655r987796_rule` / `WN19-SO-000180`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name:  EnablePlainTextPassword

Value Type:  REG_DWORD
Value:  0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Microsoft Network Client: Send unencrypted password to third-party SMB servers" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205656"></a>
## V-205656 — Windows Server 2019 minimum password age must be configured to at least one day.

Source rule: `SV-205656r1051064_rule` / `WN19-AC-000060`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Minimum password age" is set to "0" days ("Password can be changed immediately"), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MinimumPasswordAge" equals "0" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Minimum password age" to at least "1" day.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205657"></a>
## V-205657 — Windows Server 2019 passwords for the built-in Administrator account must be changed at least every 60 days.

Source rule: `SV-205657r1153431_rule` / `WN19-00-000020`; severity: CAT II.

Implementation: `passwords_2019`. Enforce 60-day native SID-500 age plus approved AD-backed Windows LAPS policy and successful operational processing on domain members; standalone local rotation and DC applicability remain explicit.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If there are no enabled local Administrator accounts, this is Not Applicable.

Review the password last set date for the enabled local Administrator account.

On the stand alone or domain-joined server:

Open "PowerShell".

Enter "Get-LocalUser | Where-Object {$_.SID -like "*500"} | ForEach-Object ($_.PasswordLastSet){"$($_.Name) password is: $([int]((Get-Date) - $_.PasswordLastSet).TotalDays) days old"}".

If the "PasswordLastSet" date is greater than "60" days old for the local Administrator account for administering the computer, this is a finding.

Verify LAPS is configured and operational.

If the system is a stand alone member server, the LAPS portion of this requirement is Not Applicable.

Navigate to Local Computer Policy >> Computer Configuration >> Administrative Templates >> System >> LAPS >> Password Settings >> Set to enabled. Password Complexity, large letters + small letters + numbers + special, Password Length 14, Password Age 60. If not configured as shown, this is a finding.

Verify LAPS Operational logs >> Event Viewer >> Applications and Services Logs >> Microsoft >> Windows >> LAPS >> Operational. Verify LAPS policy process is completing. If it is not, this is a finding.
````

### Official fix

````text
Change the enabled local Administrator account password at least every 60 days. For domain-joined systems, Windows LAPS must be used to change the built-in Administrator account password.

More information is available at:
https://techcommunity.microsoft.com/t5/windows-it-pro-blog/by-popular-demand-windows-laps-available-now/ba-p/3788747
https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview#windows-laps-supported-platforms-and-azure-ad-laps-preview-status
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205658"></a>
## V-205658 — Windows Server 2019 passwords must be configured to expire.

Source rule: `SV-205658r1051066_rule` / `WN19-00-000210`; severity: CAT II.

Implementation: `account_flags`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review the password never expires status for enabled user accounts.

Open "PowerShell".

Domain Controllers:

Enter "Search-ADAccount -PasswordNeverExpires -UsersOnly | FT Name, PasswordNeverExpires, Enabled".

Exclude application accounts, disabled accounts (e.g., DefaultAccount, Guest) and the krbtgt account.

If any enabled user accounts are returned with a "PasswordNeverExpires" status of "True", this is a finding.

Member servers and standalone or nondomain-joined systems:

Enter 'Get-CimInstance -Class Win32_Useraccount -Filter "PasswordExpires=False and LocalAccount=True" | FT Name, PasswordExpires, Disabled, LocalAccount'.

Exclude application accounts and disabled accounts (e.g., DefaultAccount, Guest).

If any enabled user accounts are returned with a "PasswordExpires" status of "False", this is a finding.
````

### Official fix

````text
Configure all enabled user account passwords to expire.

Uncheck "Password never expires" for all enabled user accounts in Active Directory Users and Computers for domain accounts and Users in Computer Management for member servers and standalone or nondomain-joined systems. Document any exceptions with the ISSO.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205659"></a>
## V-205659 — Windows Server 2019 maximum password age must be configured to 60 days or less.

Source rule: `SV-205659r1051067_rule` / `WN19-AC-000050`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Maximum password age" is greater than "60" days, this is a finding.

If the value is set to "0" (never expires), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MaximumPasswordAge" is greater than "60" or equal to "0" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Maximum password age" to "60" days or less (excluding "0", which is unacceptable).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205660"></a>
## V-205660 — Windows Server 2019 password history must be configured to 24 passwords remembered.

Source rule: `SV-205660r1000129_rule` / `WN19-AC-000040`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Enforce password history" is less than "24" passwords remembered, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "PasswordHistorySize" is less than "24" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Enforce password history" to "24" passwords remembered.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205661"></a>
## V-205661 — Windows Server 2019 manually managed application account passwords must be at least 14 characters in length.

Source rule: `SV-205661r1051068_rule` / `WN19-00-000050`; severity: CAT II.

Implementation: `passwords_2019`. Local and domain SID-bound password rotation and approved local Windows-service dependency updates exist; complete owner inventory/policy, non-Windows dependencies and other hosts remain integration responsibilities.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Determine if manually managed application/service accounts exist. If none exist, this is NA.

Verify the organization has a policy to ensure passwords for manually managed application/service accounts are at least 14 characters in length.

If such a policy does not exist or has not been implemented, this is a finding.
````

### Official fix

````text
Establish a policy that requires application/service account passwords that are manually managed to be at least 14 characters in length. Ensure the policy is enforced.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205662"></a>
## V-205662 — Windows Server 2019 minimum password length must be configured to 14 characters.

Source rule: `SV-205662r1051069_rule` / `WN19-AC-000070`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Minimum password length," is less than "14" characters, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MinimumPasswordLength" is less than "14" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Minimum password length" to "14" characters.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205663"></a>
## V-205663 — Windows Server 2019 local volumes must use a format that supports NTFS attributes.

Source rule: `SV-205663r1137691_rule` / `WN19-00-000130`; severity: CAT I.

Implementation: `volumes_2019`. Approved nonboot FAT/FAT32 conversion exists; other filesystems and boot-volume migration need a recovery/migration plan.

### Official check

````text
Open "Computer Management".

Select "Disk Management" under "Storage".

For each local volume, if the file system does not indicate "NTFS", this is a finding.

Resilient file system (ReFS) and Cluster Shared Volumes (CSV) are also acceptable and are not findings. 

This does not apply to system partitions such the Recovery and EFI System Partition.
````

### Official fix

````text
Format volumes to use NTFS, ReFS, or CSV.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205664"></a>
## V-205664 — Windows Server 2019 non-administrative accounts or groups must only have print permissions on printer shares.

Source rule: `SV-205664r1137691_rule` / `WN19-00-000180`; severity: CAT III.

Implementation: `printers_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Open "Printers & scanners" in "Settings".

If there are no printers configured, this is NA. (Exclude Microsoft Print to PDF and Microsoft XPS Document Writer, which do not support sharing.)

For each printer:

Select the printer and "Manage". 

Select "Printer Properties". 

Select the "Sharing" tab. 

If "Share this printer" is checked, select the "Security" tab.

If any standard user accounts or groups have permissions other than "Print", this is a finding.

The default is for the "Everyone" group to be given "Print" permission.

"All APPLICATION PACKAGES" and "CREATOR OWNER" are not standard user accounts.
````

### Official fix

````text
Configure the permissions on shared printers to restrict standard users to only have Print permissions.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205665"></a>
## V-205665 — Windows Server 2019 Access this computer from the network user right must only be assigned to the Administrators, Authenticated Users, and 
Enterprise Domain Controllers groups on domain controllers.

Source rule: `SV-205665r1137691_rule` / `WN19-DC-000340`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Access this computer from the network" right, this is a finding.

- Administrators
- Authenticated Users
- Enterprise Domain Controllers

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeNetworkLogonRight" user right, this is a finding.

S-1-5-32-544 (Administrators)
S-1-5-11 (Authenticated Users)
S-1-5-9 (Enterprise Domain Controllers)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Access this computer from the network" to include only the following accounts or groups:

- Administrators
- Authenticated Users
- Enterprise Domain Controllers
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205666"></a>
## V-205666 — Windows Server 2019 Allow log on through Remote Desktop Services user right must only be assigned to the Administrators group on domain controllers.

Source rule: `SV-205666r1137691_rule` / `WN19-DC-000360`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers, it is NA for other systems.

Verify the effective setting in Local Group Policy Editor.
Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Allow log on through Remote Desktop Services" user right, this is a finding.

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeRemoteInteractiveLogonRight" user right, this is a finding.

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Allow log on through Remote Desktop Services" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205667"></a>
## V-205667 — Windows Server 2019 Deny access to this computer from the network user right on domain controllers must be configured to prevent unauthenticated access.

Source rule: `SV-205667r1137691_rule` / `WN19-DC-000370`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny access to this computer from the network" user right, this is a finding:

- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyNetworkLogonRight" user right, this is a finding.

S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny access to this computer from the network" to include the following:

- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205668"></a>
## V-205668 — Windows Server 2019 Deny log on as a batch job user right on domain controllers must be configured to prevent unauthenticated access.

Source rule: `SV-205668r1137691_rule` / `WN19-DC-000380`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on as a batch job" user right, this is a finding:

- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SID(s) are not defined for the "SeDenyBatchLogonRight" user right, this is a finding:

S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on as a batch job" to include the following:

- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205669"></a>
## V-205669 — Windows Server 2019 Deny log on as a service user right must be configured to include no accounts or groups (blank) on domain controllers.

Source rule: `SV-205669r1137691_rule` / `WN19-DC-000390`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are defined for the "Deny log on as a service" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeDenyServiceLogonRight" user right, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on as a service" to include no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205670"></a>
## V-205670 — Windows Server 2019 Deny log on locally user right on domain controllers must be configured to prevent unauthenticated access.

Source rule: `SV-205670r1137691_rule` / `WN19-DC-000400`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on locally" user right, this is a finding:

- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SID(s) are not defined for the "SeDenyInteractiveLogonRight" user right, this is a finding:

S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on locally" to include the following:

- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205671"></a>
## V-205671 — Windows Server 2019 "Access this computer from the network" user right must only be assigned to the Administrators and Authenticated Users groups on domain-joined member servers and standalone or nondomain-joined systems.

Source rule: `SV-205671r1137691_rule` / `WN19-MS-000070`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Access this computer from the network" user right, this is a finding:

- Administrators
- Authenticated Users

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeNetworkLogonRight" user right, this is a finding:

S-1-5-32-544 (Administrators)
S-1-5-11 (Authenticated Users)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Access this computer from the network" to include only the following accounts or groups:

- Administrators
- Authenticated Users
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205672"></a>
## V-205672 — Windows Server 2019 "Deny access to this computer from the network" user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and local accounts and from unauthenticated access on all systems.

Source rule: `SV-205672r1137691_rule` / `WN19-MS-000080`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny access to this computer from the network" user right, this is a finding:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- "Local account and member of Administrators group" or "Local account" (see Note below)

All Systems:
- Guests group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyNetworkLogonRight" user right, this is a finding.

Domain Systems Only:
S-1-5-root domain-519 (Enterprise Admins)
S-1-5-domain-512 (Domain Admins)
S-1-5-114 ("Local account and member of Administrators group") or S-1-5-113 ("Local account")

All Systems:
S-1-5-32-546 (Guests)

Note: These are built-in security groups. "Local account" is more restrictive but may cause issues on servers such as systems that provide failover clustering.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny access to this computer from the network" to include the following:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- "Local account and member of Administrators group" or "Local account" (see Note below)

All Systems:
- Guests group

Note: These are built-in security groups. "Local account" is more restrictive but may cause issues on servers such as systems that provide failover clustering.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205673"></a>
## V-205673 — Windows Server 2019 "Deny log on as a batch job" user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and from unauthenticated access on all systems.

Source rule: `SV-205673r1137691_rule` / `WN19-MS-000090`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on as a batch job" user right, this is a finding:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyBatchLogonRight" user right, this is a finding.

Domain Systems Only:
S-1-5-root domain-519 (Enterprise Admins)
S-1-5-domain-512 (Domain Admins)

All Systems:
S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on as a batch job" to include the following:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205674"></a>
## V-205674 — Windows Server 2019 "Deny log on as a service" user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts. No other groups or accounts must be assigned this right.

Source rule: `SV-205674r1137691_rule` / `WN19-MS-000100`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers only. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on as a service" user right on domain-joined systems, this is a finding:

- Enterprise Admins Group
- Domain Admins Group

If any accounts or groups are defined for the "Deny log on as a service" user right on nondomain-joined systems, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyServiceLogonRight" user right on domain-joined systems, this is a finding:

S-1-5-root domain-519 (Enterprise Admins)
S-1-5-domain-512 (Domain Admins)

If any SIDs are defined for the user right, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on as a service" to include the following:

Domain systems:
- Enterprise Admins Group
- Domain Admins Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205675"></a>
## V-205675 — Windows Server 2019 "Deny log on locally" user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and from unauthenticated access on all systems.

Source rule: `SV-205675r1137691_rule` / `WN19-MS-000110`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on locally" user right, this is a finding:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyInteractiveLogonRight" user right, this is a finding:

Domain Systems Only:
S-1-5-root domain-519 (Enterprise Admins)
S-1-5-domain-512 (Domain Admins)

All Systems:
S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on locally" to include the following:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205676"></a>
## V-205676 — Windows Server 2019 Allow log on locally user right must only be assigned to the Administrators group.

Source rule: `SV-205676r1137691_rule` / `WN19-UR-000030`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Allow log on locally" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeInteractiveLogonRight" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Allow log on locally" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205677"></a>
## V-205677 — Windows Server 2019 must have the roles and features required by the system documented.

Source rule: `SV-205677r1186380_rule` / `WN19-00-000270`; severity: CAT II.

Implementation: `features_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Required roles and features will vary based on the function of the individual system.

Roles and features specifically required to be disabled per the STIG are identified in separate requirements.

If the organization has not documented the roles and features required for the system(s), this is a finding.

The PowerShell command "Get-WindowsFeature | Where-Object {$_. installstate -eq "Installed"} | Format-List Displayname, Name, Featuretype" will list all roles and features with an "Installed" state.
````

### Official fix

````text
Document the roles and features required for the system to operate. Uninstall any that are not required.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205678"></a>
## V-205678 — Windows Server 2019 must not have the Fax Server role installed.

Source rule: `SV-205678r958478_rule` / `WN19-00-000320`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Fax".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "Fax Server" role.

Start "Server Manager".

Select the server with the role.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Fax Server" on the "Roles" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205679"></a>
## V-205679 — Windows Server 2019 must not have the Peer Name Resolution Protocol installed.

Source rule: `SV-205679r958478_rule` / `WN19-00-000340`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq PNRP".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "Peer Name Resolution Protocol" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Peer Name Resolution Protocol" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205680"></a>
## V-205680 — Windows Server 2019 must not have Simple TCP/IP Services installed.

Source rule: `SV-205680r958478_rule` / `WN19-00-000350`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Simple-TCPIP".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "Simple TCP/IP Services" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Simple TCP/IP Services" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205681"></a>
## V-205681 — Windows Server 2019 must not have the TFTP Client installed.

Source rule: `SV-205681r958478_rule` / `WN19-00-000370`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq TFTP-Client".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "TFTP Client" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "TFTP Client" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205682"></a>
## V-205682 — Windows Server 2019 must not have the Server Message Block (SMB) v1 protocol installed.

Source rule: `SV-205682r958478_rule` / `WN19-00-000380`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Different methods are available to disable SMBv1 on Windows Server 2019. This is the preferred method; however, if WN19-00-000390 and WN19-00-000400 are configured, this is NA.

Open "Windows PowerShell" with elevated privileges (run as administrator).

Enter "Get-WindowsFeature -Name FS-SMB1".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the SMBv1 protocol.

Open "Windows PowerShell" with elevated privileges (run as administrator).

Enter "Uninstall-WindowsFeature -Name FS-SMB1 -Restart".
(Omit the Restart parameter if an immediate restart of the system cannot be done.)

Alternately:

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "SMB 1.0/CIFS File Sharing Support" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205683"></a>
## V-205683 — Windows Server 2019 must have the Server Message Block (SMB) v1 protocol disabled on the SMB server.

Source rule: `SV-205683r958478_rule` / `WN19-00-000390`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Different methods are available to disable SMBv1 on Windows Server 2019, if WN19-00-000380 is configured, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\

Value Name: SMB1

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> "Configure SMBv1 Server" to "Disabled".

The system must be restarted for the change to take effect.

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and "SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205684"></a>
## V-205684 — Windows Server 2019 must have the Server Message Block (SMB) v1 protocol disabled on the SMB client.

Source rule: `SV-205684r958478_rule` / `WN19-00-000400`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Different methods are available to disable SMBv1 on Windows Server 2019, if WN19-00-000380 is configured, this is NA.

If the following registry value is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\mrxsmb10\

Value Name: Start

Type: REG_DWORD
Value: 0x00000004 (4)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> "Configure SMBv1 client driver" to "Enabled" with "Disable driver (recommended)" selected for "Configure MrxSmb10 driver".

The system must be restarted for the changes to take effect.

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and "SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205685"></a>
## V-205685 — Windows Server 2019 must not have Windows PowerShell 2.0 installed.

Source rule: `SV-205685r958478_rule` / `WN19-00-000410`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq PowerShell-v2".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "Windows PowerShell 2.0 Engine".

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Windows PowerShell 2.0 Engine" under "Windows PowerShell" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205686"></a>
## V-205686 — Windows Server 2019 must prevent the display of slide shows on the lock screen.

Source rule: `SV-205686r958478_rule` / `WN19-CC-000010`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the registry value below. 

If it does not exist or is not configured as specified, this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Personalization\

Value Name: NoLockScreenSlideshow

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Control Panel >> Personalization >> "Prevent enabling lock screen slide show" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205687"></a>
## V-205687 — Windows Server 2019 must have WDigest Authentication disabled.

Source rule: `SV-205687r958478_rule` / `WN19-CC-000020`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest\

Value Name:  UseLogonCredential

Type:  REG_DWORD
Value:  0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> "WDigest Authentication (disabling may require KB2871997)" to "Disabled".

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and " SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205688"></a>
## V-205688 — Windows Server 2019 downloading print driver packages over HTTP must be turned off.

Source rule: `SV-205688r958478_rule` / `WN19-CC-000150`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Printers\

Value Name: DisableWebPnPDownload

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Internet Communication Management >> Internet Communication settings >> "Turn off downloading of print drivers over HTTP" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205689"></a>
## V-205689 — Windows Server 2019 printing over HTTP must be turned off.

Source rule: `SV-205689r958478_rule` / `WN19-CC-000160`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Printers\

Value Name: DisableHTTPPrinting

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Internet Communication Management >> Internet Communication settings >> "Turn off printing over HTTP" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205690"></a>
## V-205690 — Windows Server 2019 network selection user interface (UI) must not be displayed on the logon screen.

Source rule: `SV-205690r958478_rule` / `WN19-CC-000170`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the registry value below. If it does not exist or is not configured as specified, this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: DontDisplayNetworkSelectionUI

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Logon >> "Do not display network selection UI" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205691"></a>
## V-205691 — Windows Server 2019 Application Compatibility Program Inventory must be prevented from collecting data and sending the information to Microsoft.

Source rule: `SV-205691r958478_rule` / `WN19-CC-000200`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\AppCompat\

Value Name: DisableInventory

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Application Compatibility >> "Turn off Inventory Collector" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205692"></a>
## V-205692 — Windows Server 2019 Windows Defender SmartScreen must be enabled.

Source rule: `SV-205692r958478_rule` / `WN19-CC-000300`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This is applicable to unclassified systems; for other systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: EnableSmartScreen

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> "Configure Windows Defender SmartScreen" to "Enabled" with either option "Warn" or "Warn and prevent bypass" selected.

Windows 2019 includes duplicate policies for this setting. It can also be configured under Computer Configuration >> Administrative Templates >> Windows Components >> Windows Defender SmartScreen >> Explorer.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205693"></a>
## V-205693 — Windows Server 2019 must disable Basic authentication for RSS feeds over HTTP.

Source rule: `SV-205693r958478_rule` / `WN19-CC-000400`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for the Windows RSS platform to not use Basic authentication over HTTP connections.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\

Value Name: AllowBasicAuthInClear

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for the Windows RSS platform to not use Basic authentication over HTTP connections.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> RSS Feeds >> "Turn on Basic feed authentication over HTTP" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205694"></a>
## V-205694 — Windows Server 2019 must prevent Indexing of encrypted files.

Source rule: `SV-205694r958478_rule` / `WN19-CC-000410`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Windows Search\

Value Name: AllowIndexingEncryptedStoresOrItems

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Search >> "Allow indexing of encrypted files" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205695"></a>
## V-205695 — Windows Server 2019 domain controllers must run on a machine dedicated to that function.

Source rule: `SV-205695r958478_rule` / `WN19-DC-000130`; severity: CAT II.

Implementation: `dc_dedicated_2019`. Inventory actual roles and uninstall records; remove only explicitly approved unnecessary noncore roles/products and independently reread inventory.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers, it is NA for other systems.

Review the installed roles the domain controller is supporting.

Start "Server Manager".

Select "AD DS" in the left pane and the server name under "Servers" to the right.

Select "Add (or Remove) Roles and Features" from "Tasks" in the "Roles and Features" section. (Cancel before any changes are made.)

Determine if any additional server roles are installed. A basic domain controller setup will include the following:

- Active Directory Domain Services
- DNS Server
- File and Storage Services

If any roles not requiring installation on a domain controller are installed, this is a finding. 

A Domain Name System (DNS) server integrated with the directory server (e.g., AD-integrated DNS) is an acceptable application. However, the DNS server must comply with the DNS STIG security requirements.

Run "Programs and Features".

Review installed applications.

If any applications are installed that are not required for the domain controller, this is a finding.
````

### Official fix

````text
Remove additional roles or applications such as web, database, and email from the domain controller.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205696"></a>
## V-205696 — Windows Server 2019 local users on domain-joined member servers must not be enumerated.

Source rule: `SV-205696r958478_rule` / `WN19-MS-000030`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: EnumerateLocalUsers

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Logon >> "Enumerate local users on domain-joined computers" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205697"></a>
## V-205697 — Windows Server 2019 must not have the Microsoft FTP service installed unless required by the organization.

Source rule: `SV-205697r958480_rule` / `WN19-00-000330`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
If the server has the role of an FTP server, this is NA.

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Web-Ftp-Service".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

If the system has the role of an FTP server, this must be documented with the ISSO.
````

### Official fix

````text
Uninstall the "FTP Server" role.

Start "Server Manager".

Select the server with the role.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "FTP Server" under "Web Server (IIS)" on the "Roles" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205698"></a>
## V-205698 — Windows Server 2019 must not have the Telnet Client installed.

Source rule: `SV-205698r958480_rule` / `WN19-00-000360`; severity: CAT II.

Implementation: `feature`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Telnet-Client".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.
````

### Official fix

````text
Uninstall the "Telnet Client" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Telnet Client" on the "Features" page.

Click "Next" and "Remove" as prompted.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205699"></a>
## V-205699 — Windows Server 2019 shared user accounts must not be permitted.

Source rule: `SV-205699r958482_rule` / `WN19-00-000070`; severity: CAT II.

Implementation: `identity_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Determine whether any shared accounts exist. If no shared accounts exist, this is NA.

Shared accounts, such as required by an application, may be approved by the organization.  This must be documented with the ISSO. Documentation must include the reason for the account, who has access to the account, and how the risk of using the shared account is mitigated to include monitoring account activity.

If unapproved shared accounts exist, this is a finding.
````

### Official fix

````text
Remove unapproved shared accounts from the system.

Document required shared accounts with the ISSO. Documentation must include the reason for the account, who has access to the account, and how the risk of using the shared account is mitigated to include monitoring account activity.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205700"></a>
## V-205700 — Windows Server 2019 accounts must require passwords.

Source rule: `SV-205700r958482_rule` / `WN19-00-000200`; severity: CAT II.

Implementation: `account_flags`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review the password required status for enabled user accounts.

Open "PowerShell".

Domain Controllers:

Enter "Get-Aduser -Filter * -Properties Passwordnotrequired |FT Name, Passwordnotrequired, Enabled".

Exclude disabled accounts (e.g., DefaultAccount, Guest) and Trusted Domain Objects (TDOs).

If "Passwordnotrequired" is "True" or blank for any enabled user account, this is a finding.

Member servers and standalone or nondomain-joined systems:

Enter 'Get-CimInstance -Class Win32_Useraccount -Filter "PasswordRequired=False and LocalAccount=True" | FT Name, PasswordRequired, Disabled, LocalAccount'.

Exclude disabled accounts (e.g., DefaultAccount, Guest).

If any enabled user accounts are returned with a "PasswordRequired" status of "False", this is a finding.
````

### Official fix

````text
Configure all enabled accounts to require passwords.

The password required flag can be set by entering the following on a command line: "Net user [username] /passwordreq:yes", substituting [username] with the name of the user account.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205701"></a>
## V-205701 — Windows Server 2019 Active Directory user accounts, including administrators, must be configured to require the use of a Common Access Card (CAC), Personal Identity Verification (PIV)-compliant hardware token, or Alternate Logon Token (ALT) for user authentication.

Source rule: `SV-205701r1051070_rule` / `WN19-DC-000310`; severity: CAT II.

Implementation: `user_pki_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Open "PowerShell".

Enter the following:

"Get-ADUser -Filter {(Enabled -eq $True) -and (SmartcardLogonRequired -eq $False)} | FT Name"
("DistinguishedName" may be substituted for "Name" for more detailed output.)

If any user accounts, including administrators, are listed, this is a finding.


Alternately:

To view sample accounts in "Active Directory Users and Computers" (available from various menus or run "dsa.msc"):

Select the Organizational Unit (OU) where the user accounts are located. (By default, this is the Users node; however, accounts may be under other organization-defined OUs.)

Right-click the sample user account and select "Properties".

Select the "Account" tab.

If any user accounts, including administrators, do not have "Smart card is required for interactive logon" checked in the "Account Options" area, this is a finding.
````

### Official fix

````text
Configure all user accounts, including administrator accounts, in Active Directory to enable the option "Smart card is required for interactive logon".

Run "Active Directory Users and Computers" (available from various menus or run "dsa.msc"):

Select the OU where the user accounts are located. (By default this is the Users node; however, accounts may be under other organization-defined OUs.)

Right-click the user account and select "Properties".

Select the "Account" tab.

Check "Smart card is required for interactive logon" in the "Account Options" area.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205702"></a>
## V-205702 — Windows Server 2019 Kerberos user logon restrictions must be enforced.

Source rule: `SV-205702r1051071_rule` / `WN19-DC-000020`; severity: CAT II.

Implementation: `kerberos_gpo_2019`. Existing-template Kerberos GPO automation exists; empty-template bootstrap, RODC routing, replication and native domain qualification remain pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain). 

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Enforce user logon restrictions" is not set to "Enabled", this is a finding.
````

### Official fix

````text
Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> "Enforce user logon restrictions" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205703"></a>
## V-205703 — Windows Server 2019 Kerberos service ticket maximum lifetime must be limited to 600 minutes or less.

Source rule: `SV-205703r1051072_rule` / `WN19-DC-000030`; severity: CAT II.

Implementation: `kerberos_gpo_2019`. Existing-template Kerberos GPO automation exists; empty-template bootstrap, RODC routing, replication and native domain qualification remain pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain). 

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the value for "Maximum lifetime for service ticket" is "0" or greater than "600" minutes, this is a finding.
````

### Official fix

````text
Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> "Maximum lifetime for service ticket" to a maximum of "600" minutes, but not "0", which equates to "Ticket doesn't expire".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205704"></a>
## V-205704 — Windows Server 2019 Kerberos user ticket lifetime must be limited to 10 hours or less.

Source rule: `SV-205704r1051073_rule` / `WN19-DC-000040`; severity: CAT II.

Implementation: `kerberos_gpo_2019`. Existing-template Kerberos GPO automation exists; empty-template bootstrap, RODC routing, replication and native domain qualification remain pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the value for "Maximum lifetime for user ticket" is "0" or greater than "10" hours, this is a finding.
````

### Official fix

````text
Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> "Maximum lifetime for user ticket" to a maximum of "10" hours but not "0", which equates to "Ticket doesn't expire".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205705"></a>
## V-205705 — Windows Server 2019 Kerberos policy user ticket renewal maximum lifetime must be limited to seven days or less.

Source rule: `SV-205705r1051074_rule` / `WN19-DC-000050`; severity: CAT II.

Implementation: `kerberos_gpo_2019`. Existing-template Kerberos GPO automation exists; empty-template bootstrap, RODC routing, replication and native domain qualification remain pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).
 
Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Maximum lifetime for user ticket renewal" is greater than "7" days, this is a finding.
````

### Official fix

````text
Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> "Maximum lifetime for user ticket renewal" to a maximum of "7" days or less.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205706"></a>
## V-205706 — Windows Server 2019 computer clock synchronization tolerance must be limited to five minutes or less.

Source rule: `SV-205706r1051075_rule` / `WN19-DC-000060`; severity: CAT II.

Implementation: `kerberos_gpo_2019`. Existing-template Kerberos GPO automation exists; empty-template bootstrap, RODC routing, replication and native domain qualification remain pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).
 
Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Maximum tolerance for computer clock synchronization" is greater than "5" minutes, this is a finding.
````

### Official fix

````text
Configure the policy value in the Default Domain Policy for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> "Maximum tolerance for computer clock synchronization" to a maximum of "5" minutes or less.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205707"></a>
## V-205707 — Windows Server 2019 outdated or unused accounts must be removed or disabled.

Source rule: `SV-205707r1051076_rule` / `WN19-00-000190`; severity: CAT II.

Implementation: `lifecycle_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Open "Windows PowerShell".

Domain Controllers:

Enter "Search-ADAccount -AccountInactive -UsersOnly -TimeSpan 35.00:00:00"

This will return accounts that have not been logged on to for 35 days, along with various attributes such as the Enabled status and LastLogonDate.

Member servers and standalone or nondomain-joined systems:

Copy or enter the lines below to the PowerShell window and enter. (Entering twice may be required. Do not include the quotes at the beginning and end of the query.)

"([ADSI]('WinNT://{0}' -f $env:COMPUTERNAME)).Children | Where { $_.SchemaClassName -eq 'user' } | ForEach {
 $user = ([ADSI]$_.Path)
 $lastLogin = $user.Properties.LastLogin.Value
 $enabled = ($user.Properties.UserFlags.Value -band 0x2) -ne 0x2
 if ($lastLogin -eq $null) {
 $lastLogin = 'Never'
 }
 Write-Host $user.Name $lastLogin $enabled 
}"

This will return a list of local accounts with the account name, last logon, and if the account is enabled (True/False).
For example: User1 10/31/2015 5:49:56 AM True

Review the list of accounts returned by the above queries to determine the finding validity for each account reported.

Exclude the following accounts:

- Built-in administrator account (Renamed, SID ending in 500)
- Built-in guest account (Renamed, Disabled, SID ending in 501)
- Application accounts

If any enabled accounts have not been logged on to within the past 35 days, this is a finding.

Inactive accounts that have been reviewed and deemed to be required must be documented with the information system security officer (ISSO).
````

### Official fix

````text
Regularly review accounts to determine if they are still active. Remove or disable accounts that have not been used in the last 35 days.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205708"></a>
## V-205708 — Windows Server 2019 Kerberos encryption types must be configured to prevent the use of DES and RC4 encryption suites.

Source rule: `SV-205708r971535_rule` / `WN19-SO-000290`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\

Value Name: SupportedEncryptionTypes

Value Type: REG_DWORD
Value: 0x7ffffff8 (2147483640)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Configure encryption types allowed for Kerberos" to "Enabled" with only the following selected:

AES128_HMAC_SHA1
AES256_HMAC_SHA1
Future encryption types

Note: Organizations with domain controllers running earlier versions of Windows where RC4 encryption is enabled, selecting "The other domain supports Kerberos AES Encryption" on domain trusts, may be required to allow client communication across the trust relationship.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205709"></a>
## V-205709 — Windows Server 2019 must have the built-in guest account disabled.

Source rule: `SV-205709r958504_rule` / `WN19-SO-000010`; severity: CAT II.

Implementation: `probe`. Native handler exists; source variants and mutation behavior require matching execution evidence.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Guest account status" is not set to "Disabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "EnableGuestAccount" equals "1" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Accounts: Guest account status" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205710"></a>
## V-205710 — Windows Server 2019 must automatically remove or disable emergency accounts after the crisis is resolved or within 72 hours.

Source rule: `SV-205710r958508_rule` / `WN19-00-000310`; severity: CAT II.

Implementation: `lifecycle_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Determine if emergency administrator accounts are used and identify any that exist. If none exist, this is NA.

If emergency administrator accounts cannot be configured with an expiration date due to an ongoing crisis, the accounts must be disabled or removed when the crisis is resolved.

If emergency administrator accounts have not been configured with an expiration date or have not been disabled or removed following the resolution of a crisis, this is a finding.

Domain Controllers:

Open "PowerShell".

Enter "Search-ADAccount -AccountExpiring | FT Name, AccountExpirationDate".

If "AccountExpirationDate" has been defined and is not within 72 hours for an emergency administrator account, this is a finding.

Member servers and standalone or nondomain-joined systems:

Open "Command Prompt".

Run "Net user [username]", where [username] is the name of the emergency account.

If "Account expires" has been defined and is not within 72 hours for an emergency administrator account, this is a finding.
````

### Official fix

````text
Remove emergency administrator accounts after a crisis has been resolved or configure the accounts to automatically expire within 72 hours.

Domain accounts can be configured with an account expiration date, under "Account" properties.

Local accounts can be configured to expire with the command "Net user [username] /expires:[mm/dd/yyyy]", where username is the name of the temporary user account.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205711"></a>
## V-205711 — Windows Server 2019 Windows Remote Management (WinRM) client must not use Basic authentication.

Source rule: `SV-205711r958510_rule` / `WN19-CC-000470`; severity: CAT I.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowBasic

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> "Allow Basic authentication" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205712"></a>
## V-205712 — Windows Server 2019 Windows Remote Management (WinRM) client must not use Digest authentication.

Source rule: `SV-205712r958510_rule` / `WN19-CC-000490`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowDigest

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> "Disallow Digest authentication" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205713"></a>
## V-205713 — Windows Server 2019 Windows Remote Management (WinRM) service must not use Basic authentication.

Source rule: `SV-205713r958510_rule` / `WN19-CC-000500`; severity: CAT I.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: AllowBasic

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> "Allow Basic authentication" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205714"></a>
## V-205714 — Windows Server 2019 administrator accounts must not be enumerated during elevation.

Source rule: `SV-205714r958518_rule` / `WN19-CC-000240`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI\

Value Name: EnumerateAdministrators

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Credential User Interface >> "Enumerate administrator accounts on elevation" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205715"></a>
## V-205715 — Windows Server 2019 local administrator accounts must have their privileged token filtered to prevent elevated privileges from being used over the network on domain-joined member servers.

Source rule: `SV-205715r958518_rule` / `WN19-MS-000020`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System

Value Name:  LocalAccountTokenFilterPolicy

Type:  REG_DWORD
Value: 0x00000000 (0)

This setting may cause issues with some network scanning tools if local administrative accounts are used remotely. Scans should use domain accounts where possible. If a local administrative account must be used, temporarily enabling the privileged token by configuring the registry value to "1" may be required.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> "Apply UAC restrictions to local accounts on network logons" to "Enabled".

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and "SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205716"></a>
## V-205716 — Windows Server 2019 UIAccess applications must not be allowed to prompt for elevation without using the secure desktop.

Source rule: `SV-205716r958518_rule` / `WN19-SO-000390`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableUIADesktopToggle

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Allow UIAccess applications to prompt for elevation without using the secure desktop" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205717"></a>
## V-205717 — Windows Server 2019 User Account Control must, at a minimum, prompt administrators for consent on the secure desktop.

Source rule: `SV-205717r958518_rule` / `WN19-SO-000400`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: ConsentPromptBehaviorAdmin

Value Type: REG_DWORD
Value: 0x00000002 (2) (Prompt for consent on the secure desktop)
0x00000001 (1) (Prompt for credentials on the secure desktop)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode" to "Prompt for consent on the secure desktop".

The more secure option for this setting, "Prompt for credentials on the secure desktop", would also be acceptable.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205718"></a>
## V-205718 — Windows Server 2019 User Account Control must be configured to detect application installations and prompt for elevation.

Source rule: `SV-205718r958518_rule` / `WN19-SO-000420`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableInstallerDetection

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Detect application installations and prompt for elevation" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205719"></a>
## V-205719 — Windows Server 2019 User Account Control (UAC) must only elevate UIAccess applications that are installed in secure locations.

Source rule: `SV-205719r958518_rule` / `WN19-SO-000430`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableSecureUIAPaths

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Only elevate UIAccess applications that are installed in secure locations" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205720"></a>
## V-205720 — Windows Server 2019 User Account Control (UAC) must virtualize file and registry write failures to per-user locations.

Source rule: `SV-205720r958518_rule` / `WN19-SO-000450`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableVirtualization

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Virtualize file and registry write failures to per-user locations" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205721"></a>
## V-205721 — Windows Server 2019 non-system-created file shares must limit access to groups that require it.

Source rule: `SV-205721r1137695_rule` / `WN19-00-000230`; severity: CAT II.

Implementation: `shares_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
If only system-created shares such as "ADMIN$", "C$", and "IPC$" exist on the system, this is NA. (System-created shares will display a message that it has been shared for administrative purposes when "Properties" is selected.)

Run "Computer Management".

Navigate to System Tools >> Shared Folders >> Shares.

Right-click any non-system-created shares.

Select "Properties".

Select the "Share Permissions" tab.

If the file shares have not been configured to restrict permissions to the specific groups or accounts that require access, this is a finding.

Select the "Security" tab.

If the permissions have not been configured to restrict permissions to the specific groups or accounts that require access, this is a finding.
````

### Official fix

````text
If a non-system-created share is required on a system, configure the share and NTFS permissions to limit access to the specific groups or accounts that require it.

Remove any unnecessary non-system-created shares.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205722"></a>
## V-205722 — Windows Server 2019 Remote Desktop Services must prevent drive redirection.

Source rule: `SV-205722r1137695_rule` / `WN19-CC-000350`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fDisableCdm

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Device and Resource Redirection >> "Do not allow drive redirection" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205723"></a>
## V-205723 — Windows Server 2019 data files owned by users must be on a different logical partition from the directory server data files.

Source rule: `SV-205723r1137695_rule` / `WN19-DC-000120`; severity: CAT II.

Implementation: `dc_storage_2019`. Inspect actual AD/data-share volume identities including hidden user shares; approved ordinary-share relocation preserves and verifies content/security before deleting the original. Clustered/reparse/overlapping storage remains a separate workflow.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Run "Regedit".

Navigate to "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters".

Note the directory locations in the values for "DSA Database file".

Open "Command Prompt".

Enter "net share".

Note the logical drive(s) or file system partition for any organization-created data shares.

Ignore system shares (e.g., NETLOGON, SYSVOL, and administrative shares ending in $). User shares that are hidden (ending with $) should not be ignored.

If user shares are located on the same logical partition as the directory server data files, this is a finding.
````

### Official fix

````text
Move shares used to store files owned by users to a different logical partition than the directory server data files.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205724"></a>
## V-205724 — Windows Server 2019 must not allow anonymous enumeration of shares.

Source rule: `SV-205724r1137695_rule` / `WN19-SO-000230`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictAnonymous

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Do not allow anonymous enumeration of SAM accounts and shares" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205725"></a>
## V-205725 — Windows Server 2019 must restrict anonymous access to Named Pipes and Shares.

Source rule: `SV-205725r1137695_rule` / `WN19-SO-000250`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: RestrictNullSessAccess

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Restrict anonymous access to Named Pipes and Shares" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205726"></a>
## V-205726 — Windows Server 2019 directory service must be configured to terminate LDAP-based network connections to the directory server after five minutes of inactivity.

Source rule: `SV-205726r970703_rule` / `WN19-DC-000160`; severity: CAT III.

Implementation: `ldap_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Open an elevated "Command Prompt" (run as administrator).

Enter "ntdsutil".

At the "ntdsutil:" prompt, enter "LDAP policies".

At the "ldap policy:" prompt, enter "connections".

At the "server connections:" prompt, enter "connect to server [host-name]"
(where [host-name] is the computer name of the domain controller).

At the "server connections:" prompt, enter "q".

At the "ldap policy:" prompt, enter "show values". 

If the value for MaxConnIdleTime is greater than "300" (5 minutes) or is not specified, this is a finding.

Enter "q" at the "ldap policy:" and "ntdsutil:" prompts to exit.

Alternately, Dsquery can be used to display MaxConnIdleTime:

Open "Command Prompt (Admin)".
Enter the following command (on a single line).

dsquery * "cn=Default Query Policy,cn=Query-Policies,cn=Directory Service, cn=Windows NT,cn=Services,cn=Configuration,dc=[forest-name]" -attr LDAPAdminLimits 

The quotes are required and dc=[forest-name] is the fully qualified LDAP name of the domain being reviewed (e.g., dc=disaost,dc=mil).

If the results do not specify a "MaxConnIdleTime" or it has a value greater than "300" (5 minutes), this is a finding.
````

### Official fix

````text
Configure the directory service to terminate LDAP-based network connections to the directory server after 5 minutes of inactivity.

Open an elevated "Command prompt" (run as administrator).

Enter "ntdsutil".

At the "ntdsutil:" prompt, enter "LDAP policies".

At the "ldap policy:" prompt, enter "connections".

At the "server connections:" prompt, enter "connect to server [host-name]" (where [host-name] is the computer name of the domain controller).

At the "server connections:" prompt, enter "q".

At the "ldap policy:" prompt, enter "Set MaxConnIdleTime to 300".

Enter "Commit Changes" to save.

Enter "Show values" to verify changes.

Enter "q" at the "ldap policy:" and "ntdsutil:" prompts to exit.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205727"></a>
## V-205727 — Windows Server 2019 systems requiring data at rest protections must employ cryptographic mechanisms to prevent unauthorized disclosure and modification of the information at rest.

Source rule: `SV-205727r958552_rule` / `WN19-00-000250`; severity: CAT I.

Implementation: `bitlocker_2019`. BitLocker backend exists for supported volumes with approved recovery escrow; other encryption products/volume types need a selected backend.

### Official check

````text
Verify systems that require additional protections due to factors such as inadequate physical protection or sensitivity of the data employ encryption to protect the confidentiality and integrity of all information at rest.

If they do not, this is a finding.
````

### Official fix

````text
Configure systems that require additional protections due to factors such as inadequate physical protection or sensitivity of the data to employ encryption to protect the confidentiality and integrity of all information at rest.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205730"></a>
## V-205730 — Windows Server 2019 must be configured to audit Logon/Logoff - Account Lockout failures.

Source rule: `SV-205730r991552_rule` / `WN19-AU-000160`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Account Lockout - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Account Lockout" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205731"></a>
## V-205731 — Windows Server 2019 Event Viewer must be protected from unauthorized modification and deletion.

Source rule: `SV-205731r991558_rule` / `WN19-AU-000060`; severity: CAT II.

Implementation: `event_file_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
This is not applicable for Windows Core Editions

Navigate to "%SystemRoot%\System32".

View the permissions on "Eventvwr.exe".

If any groups or accounts other than TrustedInstaller have "Full control" or "Modify" permissions, this is a finding.

The default permissions below satisfy this requirement:

TrustedInstaller - Full Control
Administrators, SYSTEM, Users, ALL APPLICATION PACKAGES, ALL RESTRICTED APPLICATION PACKAGES - Read & Execute
````

### Official fix

````text
Configure the permissions on the "Eventvwr.exe" file to prevent modification by any groups or accounts other than TrustedInstaller. The default permissions listed below satisfy this requirement:

TrustedInstaller - Full Control
Administrators, SYSTEM, Users, ALL APPLICATION PACKAGES, ALL RESTRICTED APPLICATION PACKAGES - Read & Execute

The default location is the "%SystemRoot%\System32" folder.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205732"></a>
## V-205732 — Windows Server 2019 Deny log on through Remote Desktop Services user right on domain controllers must be configured to prevent unauthenticated access.

Source rule: `SV-205732r958672_rule` / `WN19-DC-000410`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on through Remote Desktop Services" user right, this is a finding:

- Guests Group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SID(s) are not defined for the "SeDenyRemoteInteractiveLogonRight" user right, this is a finding.

S-1-5-32-546 (Guests)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on through Remote Desktop Services" to include the following:

- Guests Group
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205733"></a>
## V-205733 — Windows Server 2019 "Deny log on through Remote Desktop Services" user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and all local accounts and from unauthenticated access on all systems.

Source rule: `SV-205733r958672_rule` / `WN19-MS-000120`; severity: CAT II.

Implementation: `user_right`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If the following accounts or groups are not defined for the "Deny log on through Remote Desktop Services" user right, this is a finding:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- Local account (see Note below)

All Systems:
- Guests group

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If the following SIDs are not defined for the "SeDenyRemoteInteractiveLogonRight" user right, this is a finding.

Domain Systems Only:
S-1-5-root domain-519 (Enterprise Admins)
S-1-5-domain-512 (Domain Admins)
S-1-5-113 ("Local account")

All Systems:
S-1-5-32-546 (Guests)

Note: "Local account" is referring to the Windows built-in security group.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Deny log on through Remote Desktop Services" to include the following:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- Local account (see Note below)

All Systems:
- Guests group

Note: "Local account" is referring to the Windows built-in security group.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205734"></a>
## V-205734 — Windows Server 2019 permissions for the system drive root directory (usually C:\) must conform to minimum requirements.

Source rule: `SV-205734r958702_rule` / `WN19-00-000140`; severity: CAT II.

Implementation: `filesystem_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN19-SO-000240).

Review the permissions for the system drive's root directory (usually C:\). Non-privileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions except where noted as defaults. Individual accounts must not be used to assign permissions.

If permissions are not as restrictive as the default permissions listed below, this is a finding.

Viewing in File Explorer:

View the Properties of the system drive's root directory.

Select the "Security" tab, and the "Advanced" button.

Default permissions:
C:\
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

SYSTEM - Full control - This folder, subfolders, and files
Administrators - Full control - This folder, subfolders, and files
Users - Read & execute - This folder, subfolders, and files
Users - Create folders/append data - This folder and subfolders
Users - Create files/write data - Subfolders only
CREATOR OWNER - Full Control - Subfolders and files only

Alternately, use icacls:

Open "Command Prompt (Admin)".

Enter "icacls" followed by the directory:

"icacls c:\"

The following results should be displayed:

c:\
NT AUTHORITY\SYSTEM:(OI)(CI)(F)
BUILTIN\Administrators:(OI)(CI)(F)
BUILTIN\Users:(OI)(CI)(RX)
BUILTIN\Users:(CI)(AD)
BUILTIN\Users:(CI)(IO)(WD)
CREATOR OWNER:(OI)(CI)(IO)(F)
Successfully processed 1 files; Failed processing 0 files
````

### Official fix

````text
Maintain the default permissions for the system drive's root directory and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN19-SO-000240).

Default Permissions
C:\
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

SYSTEM - Full control - This folder, subfolders, and files
Administrators - Full control - This folder, subfolders, and files
Users - Read & execute - This folder, subfolders, and files
Users - Create folders/append data - This folder and subfolders
Users - Create files/write data - Subfolders only
CREATOR OWNER - Full Control - Subfolders and files only
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205735"></a>
## V-205735 — Windows Server 2019 permissions for program file directories must conform to minimum requirements.

Source rule: `SV-205735r958702_rule` / `WN19-00-000150`; severity: CAT II.

Implementation: `filesystem_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN19-SO-000240).

Review the permissions for the program file directories (Program Files and Program Files [x86]). Non-privileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions. Individual accounts must not be used to assign permissions.

If permissions are not as restrictive as the default permissions listed below, this is a finding.

Viewing in File Explorer:

For each folder, view the Properties.

Select the "Security" tab, and the "Advanced" button.

Default permissions:
\Program Files and \Program Files (x86)
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

TrustedInstaller - Full control - This folder and subfolders
SYSTEM - Modify - This folder only
SYSTEM - Full control - Subfolders and files only
Administrators - Modify - This folder only
Administrators - Full control - Subfolders and files only
Users - Read & execute - This folder, subfolders and files
CREATOR OWNER - Full control - Subfolders and files only
ALL APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
ALL RESTRICTED APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files

Alternately, use icacls:

Open a Command prompt (admin).

Enter "icacls" followed by the directory:

'icacls "c:\program files"'
'icacls "c:\program files (x86)"'

The following results should be displayed for each when entered:

c:\program files (c:\program files (x86))
NT SERVICE\TrustedInstaller:(F)
NT SERVICE\TrustedInstaller:(CI)(IO)(F)
NT AUTHORITY\SYSTEM:(M)
NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)
BUILTIN\Administrators:(M)
BUILTIN\Administrators:(OI)(CI)(IO)(F)
BUILTIN\Users:(RX)
BUILTIN\Users:(OI)(CI)(IO)(GR,GE)
CREATOR OWNER:(OI)(CI)(IO)(F)
APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(RX)
APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(OI)(CI)(IO)(GR,GE)
APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES:(RX)
APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES:(OI)(CI)(IO)(GR,GE)
Successfully processed 1 files; Failed processing 0 files
````

### Official fix

````text
Maintain the default permissions for the program file directories and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN19-SO-000240).

Default permissions:
\Program Files and \Program Files (x86)
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

TrustedInstaller - Full control - This folder and subfolders
SYSTEM - Modify - This folder only
SYSTEM - Full control - Subfolders and files only
Administrators - Modify - This folder only
Administrators - Full control - Subfolders and files only
Users - Read & execute - This folder, subfolders, and files
CREATOR OWNER - Full control - Subfolders and files only
ALL APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
ALL RESTRICTED APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205736"></a>
## V-205736 — Windows Server 2019 permissions for the Windows installation directory must conform to minimum requirements.

Source rule: `SV-205736r1016383_rule` / `WN19-00-000160`; severity: CAT II.

Implementation: `filesystem_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN19-SO-000240).

Review the permissions for the Windows installation directory (usually C:\Windows). Non-privileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions. Individual accounts must not be used to assign permissions.

If permissions are not as restrictive as the default permissions listed below, this is a finding:


For each folder, view the Properties.

Select the "Security" tab and the "Advanced" button.

Default permissions:
\Windows
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

TrustedInstaller - Full control - This folder and subfolders
SYSTEM - Modify - This folder only
SYSTEM - Full control - Subfolders and files only
Administrators - Modify - This folder only
Administrators - Full control - Subfolders and files only
Users - Read & execute - This folder, subfolders, and files
CREATOR OWNER - Full control - Subfolders and files only
ALL APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
ALL RESTRICTED APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files

Alternately, use icacls:

Open a Command prompt (admin).

Enter "icacls" followed by the directory:

"icacls c:\windows"

The following results should be displayed for each when entered:

c:\windows
NT SERVICE\TrustedInstaller:(F)
NT SERVICE\TrustedInstaller:(CI)(IO)(F)
NT AUTHORITY\SYSTEM:(M)
NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)
BUILTIN\Administrators:(M)
BUILTIN\Administrators:(OI)(CI)(IO)(F)
BUILTIN\Users:(RX)
BUILTIN\Users:(OI)(CI)(IO)(GR,GE)
CREATOR OWNER:(OI)(CI)(IO)(F)
APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(RX)
APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(OI)(CI)(IO)(GR,GE)
APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES:(RX)
APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES:(OI)(CI)(IO)(GR,GE)
Successfully processed 1 files; Failed processing 0 files
````

### Official fix

````text
Maintain the default file ACLs and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN19-SO-000240).

Default permissions:
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

TrustedInstaller - Full control - This folder and subfolders
SYSTEM - Modify - This folder only
SYSTEM - Full control - Subfolders and files only
Administrators - Modify - This folder only
Administrators - Full control - Subfolders and files only
Users - Read & execute - This folder, subfolders, and files
CREATOR OWNER - Full control - Subfolders and files only
ALL APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
ALL RESTRICTED APPLICATION PACKAGES - Read & execute - This folder, subfolders, and files
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205737"></a>
## V-205737 — Windows Server 2019 default permissions for the HKEY_LOCAL_MACHINE registry hive must be maintained.

Source rule: `SV-205737r1153434_rule` / `WN19-00-000170`; severity: CAT II.

Implementation: `registry_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review the registry permissions for the keys of the HKEY_LOCAL_MACHINE hive noted below.

If any nonprivileged groups such as Everyone, Users, or Authenticated Users have greater than Read permission, this is a finding.

If permissions are not as restrictive as the default permissions listed below, this is a finding:

Run "Regedit".

Right-click on the registry areas noted below.

Select "Permissions" and "Advanced".

HKEY_LOCAL_MACHINE\SECURITY

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
SYSTEM - Full Control - This key and subkeys
Administrators - Special - This key and subkeys

HKEY_LOCAL_MACHINE\SOFTWARE

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
Users - Read - This key and subkeys
Administrators - Full Control - This key and subkeys
SYSTEM - Full Control - This key and subkeys
CREATOR OWNER - Full Control - This key and subkeys
ALL APPLICATION PACKAGES - Read - This key and subkeys

HKEY_LOCAL_MACHINE\SYSTEM

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
Authenticated Users - Read - This key and subkeys
Administrators - Full Control - This key and subkeys
SYSTEM - Full Control - This key and subkeys
CREATOR OWNER - Full Control - Subkeys only
ALL APPLICATION PACKAGES - Read - This key and subkeys
Server Operators – Read – This Key and subkeys    (Domain controllers only)

Other examples under the noted keys may also be sampled. There may be some instances where non-privileged groups have greater than Read permission.

Microsoft has given Read permission to the SOFTWARE and SYSTEM registry keys in Windows Server 2019 to the following SID, this is currently not a finding.
S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681

If the defaults have not been changed, these are not a finding.
````

### Official fix

````text
Maintain the default permissions for the HKEY_LOCAL_MACHINE registry hive.

The default permissions of the higher-level keys are noted below.

HKEY_LOCAL_MACHINE\SECURITY

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
SYSTEM - Full Control - This key and subkeys
Administrators - Special - This key and subkeys

HKEY_LOCAL_MACHINE\SOFTWARE

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
Users - Read - This key and subkeys
Administrators - Full Control - This key and subkeys
SYSTEM - Full Control - This key and subkeys
CREATOR OWNER - Full Control - This key and subkeys
ALL APPLICATION PACKAGES - Read - This key and subkeys

HKEY_LOCAL_MACHINE\SYSTEM

Type - "Allow" for all
Inherited from - "None" for all
Principal - Access - Applies to
Authenticated Users - Read - This key and subkeys
Administrators - Full Control - This key and subkeys
SYSTEM - Full Control - This key and subkeys
CREATOR OWNER - Full Control - Subkeys only
ALL APPLICATION PACKAGES - Read - This key and subkeys
Server Operators – Read – This Key and subkeys    (Domain controllers only)

Microsoft has also given Read permission to the SOFTWARE and SYSTEM registry keys in Windows Server 2019 to the following SID:
S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205738"></a>
## V-205738 — Windows Server 2019 must only allow administrators responsible for the domain controller to have Administrator rights on the system.

Source rule: `SV-205738r958726_rule` / `WN19-DC-000010`; severity: CAT I.

Implementation: `administrators_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Review the Administrators group. Only the appropriate administrator groups or accounts responsible for administration of the system may be members of the group.

Standard user accounts must not be members of the local administrator group.

If prohibited accounts are members of the local administrators group, this is a finding.

If the built-in Administrator account or other required administrative accounts are found on the system, this is not a finding.
````

### Official fix

````text
Configure the Administrators group to include only administrator groups or accounts that are responsible for the system.

Remove any standard user accounts.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205739"></a>
## V-205739 — Windows Server 2019 permissions on the Active Directory data files must only allow System and Administrators access.

Source rule: `SV-205739r958726_rule` / `WN19-DC-000070`; severity: CAT I.

Implementation: `filesystem_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Run "Regedit".

Navigate to "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters".

Note the directory locations in the values for:

Database log files path
DSA Database file

By default, they will be \Windows\NTDS.

If the locations are different, the following will need to be run for each.

Open "Command Prompt (Admin)".

Navigate to the NTDS directory (\Windows\NTDS by default).

Run "icacls *.*".

If the permissions on each file are not as restrictive as the following, this is a finding:

NT AUTHORITY\SYSTEM:(I)(F)
BUILTIN\Administrators:(I)(F)

(I) - permission inherited from parent container
(F) - full access
````

### Official fix

````text
Maintain the permissions on NTDS database and log files as follows:

NT AUTHORITY\SYSTEM:(I)(F)
BUILTIN\Administrators:(I)(F)

(I) - permission inherited from parent container
(F) - full access
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205740"></a>
## V-205740 — Windows Server 2019 Active Directory SYSVOL directory must have the proper access control permissions.

Source rule: `SV-205740r958726_rule` / `WN19-DC-000080`; severity: CAT I.

Implementation: `filesystem_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Open a command prompt.

Run "net share".

Make note of the directory location of the SYSVOL share.

By default, this will be \Windows\SYSVOL\sysvol. For this requirement, permissions will be verified at the first SYSVOL directory level.

If any standard user accounts or groups have greater than "Read & execute" permissions, this is a finding. 

The default permissions noted below meet this requirement:

Open "Command Prompt".

Run "icacls c:\Windows\SYSVOL".

The following results should be displayed:

NT AUTHORITY\Authenticated Users:(RX)
NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(GR,GE)
BUILTIN\Server Operators:(RX)
BUILTIN\Server Operators:(OI)(CI)(IO)(GR,GE)
BUILTIN\Administrators:(M,WDAC,WO)
BUILTIN\Administrators:(OI)(CI)(IO)(F)
NT AUTHORITY\SYSTEM:(F)
NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)
CREATOR OWNER:(OI)(CI)(IO)(F)

(RX) - Read & execute 

Run "icacls /help" to view definitions of other permission codes.
````

### Official fix

````text
Maintain the permissions on the SYSVOL directory. Do not allow greater than "Read & execute" permissions for standard user accounts or groups. The defaults below meet this requirement:

C:\Windows\SYSVOL
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

Authenticated Users - Read & execute - This folder, subfolder, and files
Server Operators - Read & execute- This folder, subfolder, and files
Administrators - Special - This folder only (Special = Basic Permissions: all selected except Full control)
CREATOR OWNER - Full control - Subfolders and files only
Administrators - Full control - Subfolders and files only
SYSTEM - Full control - This folder, subfolders, and files
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205741"></a>
## V-205741 — Windows Server 2019 Active Directory Group Policy objects must have proper access control permissions.

Source rule: `SV-205741r1081998_rule` / `WN19-DC-000090`; severity: CAT I.

Implementation: `directory_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the permissions on Group Policy objects.

Open "Group Policy Management" (available from various menus or run "gpmc.msc").

Navigate to "Group Policy Objects" in the domain being reviewed (Forest >> Domains >> Domain).

For each Group Policy object:

Select the Group Policy object item in the left pane.

Select the "Delegation" tab in the right pane.

Select "Advanced".

Select each Group or user name.

View the permissions.

If any standard user accounts or groups have "Allow" permissions greater than "Read" and "Apply group policy", this is a finding.

Other access permissions that allow the objects to be updated are considered findings unless specifically documented by the ISSO.

The default permissions noted below satisfy this requirement. 

The permissions shown are at the summary level. To view more detailed permissions, select the next "Advanced" button, the desired Permission entry, and then click "Edit".

Authenticated Users - Read, Apply group policy, Special permissions

The special permissions for Authenticated Users are for Read-type Properties. If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

The special permissions for the following default groups are not the focus of this requirement and may include a wide range of permissions and properties:

CREATOR OWNER - Special permissions
SYSTEM - Read, Write, Create all child objects, Delete all child objects, Special permissions
Domain Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
Enterprise Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions
````

### Official fix

````text
Maintain the permissions on Group Policy objects to not allow greater than "Read" and "Apply group policy" for standard user accounts or groups. The default permissions below meet this requirement:

Authenticated Users - Read, Apply group policy, Special permissions

The special permissions for Authenticated Users are for Read-type Properties.

CREATOR OWNER - Special permissions
SYSTEM - Read, Write, Create all child objects, Delete all child objects, Special permissions
Domain Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
Enterprise Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions

Document any other access permissions that allow the objects to be updated with the ISSO.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205742"></a>
## V-205742 — Windows Server 2019 Active Directory Domain Controllers Organizational Unit (OU) object must have the proper access control permissions.

Source rule: `SV-205742r958726_rule` / `WN19-DC-000100`; severity: CAT I.

Implementation: `directory_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the permissions on the Domain Controllers OU.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" in the "View" menu if not previously selected.

Select the "Domain Controllers" OU (folder in folder icon).

Right-click and select "Properties".

Select the "Security" tab.

If the permissions on the Domain Controllers OU do not restrict changes to System, Domain Admins, Enterprise Admins and Administrators, this is a finding.

The default permissions listed below satisfy this requirement.

Domains supporting Microsoft Exchange will have additional Exchange related permissions on the Domain Controllers OU.  These may include some change related permissions and are not a finding.

The permissions shown are at the summary level. More detailed permissions can be viewed by selecting the "Advanced" button, the desired Permission entry, and the "View" or "Edit" button.

Except where noted otherwise, the special permissions may include a wide range of permissions and properties and are acceptable for this requirement.

CREATOR OWNER - Special permissions

SELF - Special permissions

Authenticated Users - Read, Special permissions

The special permissions for Authenticated Users are Read types.

If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

SYSTEM - Full Control

Domain Admins - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Enterprise Admins - Full Control

Key Admins - Special permissions

Enterprise Key Admins - Special permissions

Administrators - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Pre-Windows 2000 Compatible Access - Special permissions

The Special permissions for Pre-Windows 2000 Compatible Access are Read types.

If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions
````

### Official fix

````text
Limit the permissions on the Domain Controllers OU to restrict changes to System, Domain Admins, Enterprise Admins and Administrators.

The default permissions listed below satisfy this requirement.

Domains supporting Microsoft Exchange will have additional Exchange related permissions on the Domain Controllers OU.  These may include some change related permissions.

CREATOR OWNER - Special permissions

SELF - Special permissions

Authenticated Users - Read, Special permissions

The special permissions for Authenticated Users are Read types.

SYSTEM - Full Control

Domain Admins - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Enterprise Admins - Full Control

Key Admins - Special permissions

Enterprise Key Admins - Special permissions

Administrators - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Pre-Windows 2000 Compatible Access - Special permissions

The special permissions for Pre-Windows 2000 Compatible Access are Read types.

ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205743"></a>
## V-205743 — Windows Server 2019 organization created Active Directory Organizational Unit (OU) objects must have proper access control permissions.

Source rule: `SV-205743r958726_rule` / `WN19-DC-000110`; severity: CAT I.

Implementation: `directory_acl_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the permissions on domain-defined OUs.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

For each OU that is defined (folder in folder icon) excluding the Domain Controllers OU:

Right-click the OU and select "Properties".

Select the "Security" tab.

If the Allow type permissions on the OU are not at least as restrictive as those below, this is a finding.

The permissions shown are at the summary level. More detailed permissions can be viewed by selecting the "Advanced" button, the desired Permission entry, and the "Edit" or "View" button.

Except where noted otherwise, the special permissions may include a wide range of permissions and properties and are acceptable for this requirement.

CREATOR OWNER - Special permissions

Self - Special permissions

Authenticated Users - Read, Special permissions

The Special permissions for Authenticated Users are Read type. If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

SYSTEM - Full Control

Domain Admins - Full Control

Enterprise Admins - Full Control

Key Admins - Special permissions

Enterprise Key Admins - Special permissions

Administrators - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Pre-Windows 2000 Compatible Access - Special permissions

The Special permissions for Pre-Windows 2000 Compatible Access are for Read types. If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions

If an ISSO-approved distributed administration model (help desk or other user support staff) is implemented, permissions above Read may be allowed for groups documented by the ISSO.

If any OU with improper permissions includes identification or authentication data (e.g., accounts, passwords, or password hash data) used by systems to determine access control, the severity is CAT I (e.g., OUs that include user accounts, including service/application accounts).

If an OU with improper permissions does not include identification and authentication data used by systems to determine access control, the severity is CAT II (e.g., Workstation, Printer OUs).
````

### Official fix

````text
Maintain the Allow type permissions on domain-defined OUs to be at least as restrictive as the defaults below.

Document any additional permissions above Read with the ISSO if an approved distributed administration model (help desk or other user support staff) is implemented.

CREATOR OWNER - Special permissions

Self - Special permissions

Authenticated Users - Read, Special permissions

The special permissions for Authenticated Users are Read type.

SYSTEM - Full Control

Domain Admins - Full Control

Enterprise Admins - Full Control

Key Admins - Special permissions

Enterprise Key Admins - Special permissions

Administrators - Read, Write, Create all child objects, Generate resultant set of policy (logging), Generate resultant set of policy (planning), Special permissions

Pre-Windows 2000 Compatible Access - Special permissions

The special permissions for Pre-Windows 2000 Compatible Access are for Read types.

ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205744"></a>
## V-205744 — Windows Server 2019 Add workstations to domain user right must only be assigned to the Administrators group on domain controllers.

Source rule: `SV-205744r958726_rule` / `WN19-DC-000350`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Add workstations to domain" right, this is a finding.

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeMachineAccountPrivilege" user right, this is a finding.

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Add workstations to domain" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205745"></a>
## V-205745 — Windows Server 2019 Enable computer and user accounts to be trusted for delegation user right must only be assigned to the Administrators group on domain controllers.

Source rule: `SV-205745r958726_rule` / `WN19-DC-000420`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Enable computer and user accounts to be trusted for delegation" user right, this is a finding.

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeEnableDelegationPrivilege" user right, this is a finding.

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Enable computer and user accounts to be trusted for delegation" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205746"></a>
## V-205746 — Windows Server 2019 must only allow Administrators responsible for the member server or standalone or nondomain-joined system to have Administrator rights on the system.

Source rule: `SV-205746r958726_rule` / `WN19-MS-000010`; severity: CAT I.

Implementation: `administrators_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Open "Computer Management".

Navigate to "Groups" under "Local Users and Groups".

Review the local "Administrators" group.

Only administrator groups or accounts responsible for administration of the system may be members of the group.

For domain-joined member servers, the Domain Admins group must be replaced by a domain member server administrator group.

Standard user accounts must not be members of the local Administrator group.

If accounts that do not have responsibility for administration of the system are members of the local Administrators group, this is a finding.

If the built-in Administrator account or other required administrative accounts are found on the system, this is not a finding.
````

### Official fix

````text
Configure the local "Administrators" group to include only administrator groups or accounts responsible for administration of the system.

For domain-joined member servers, replace the Domain Admins group with a domain member server administrator group. 

Remove any standard user accounts.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205747"></a>
## V-205747 — Windows Server 2019 must restrict remote calls to the Security Account Manager (SAM) to Administrators on domain-joined member servers and standalone or nondomain-joined systems.

Source rule: `SV-205747r1106518_rule` / `WN19-MS-000060`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. It is NA for domain controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictRemoteSAM

Value Type: REG_SZ
Value: O:BAG:BAD:(A;;RC;;;BA)
````

### Official fix

````text
Navigate to the policy Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Restrict clients allowed to make remote calls to SAM". 

Select "Edit Security" to configure the "Security descriptor:".

Add "Administrators" in "Group or user names:" if it is not already listed (this is the default).

Select "Administrators" in "Group or user names:".

Select "Allow" for "Remote Access" in "Permissions for "Administrators".

Click "OK".

The "Security descriptor:" must be populated with "O:BAG:BAD:(A;;RC;;;BA) for the policy to be enforced. If an application requires this user right, this is not a finding. Vendor documentation must support the requirement for having the user right. The requirement must be documented and approved by the information system security officer (ISSO).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205748"></a>
## V-205748 — Windows Server 2019 "Enable computer and user accounts to be trusted for delegation" user right must not be assigned to any groups or accounts on domain-joined member servers and standalone or nondomain-joined systems.

Source rule: `SV-205748r958726_rule` / `WN19-MS-000130`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Enable computer and user accounts to be trusted for delegation" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeEnableDelegationPrivilege" user right, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Enable computer and user accounts to be trusted for delegation" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205749"></a>
## V-205749 — Windows Server 2019 Access Credential Manager as a trusted caller user right must not be assigned to any groups or accounts.

Source rule: `SV-205749r958726_rule` / `WN19-UR-000010`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Access Credential Manager as a trusted caller" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeTrustedCredManAccessPrivilege" user right, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Access Credential Manager as a trusted caller" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205750"></a>
## V-205750 — Windows Server 2019 Act as part of the operating system user right must not be assigned to any groups or accounts.

Source rule: `SV-205750r958726_rule` / `WN19-UR-000020`; severity: CAT I.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups (to include administrators), are granted the "Act as part of the operating system" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeTcbPrivilege" user right, this is a finding.

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).

Passwords for accounts with this user right must be protected as highly privileged accounts.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Act as part of the operating system" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205751"></a>
## V-205751 — Windows Server 2019 Back up files and directories user right must only be assigned to the Administrators group.

Source rule: `SV-205751r958726_rule` / `WN19-UR-000040`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Back up files and directories" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeBackupPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Back up files and directories" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205752"></a>
## V-205752 — Windows Server 2019 Create a pagefile user right must only be assigned to the Administrators group.

Source rule: `SV-205752r958726_rule` / `WN19-UR-000050`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Create a pagefile" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeCreatePagefilePrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Create a pagefile" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205753"></a>
## V-205753 — Windows Server 2019 Create a token object user right must not be assigned to any groups or accounts.

Source rule: `SV-205753r958726_rule` / `WN19-UR-000060`; severity: CAT I.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Create a token object" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeCreateTokenPrivilege" user right, this is a finding.

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).

Passwords for application accounts with this user right must be protected as highly privileged accounts.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Create a token object" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205754"></a>
## V-205754 — Windows Server 2019 Create global objects user right must only be assigned to Administrators, Service, Local Service, and Network Service.

Source rule: `SV-205754r958726_rule` / `WN19-UR-000070`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Create global objects" user right, this is a finding:

- Administrators
- Service
- Local Service
- Network Service

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeCreateGlobalPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
S-1-5-6 (Service)
S-1-5-19 (Local Service)
S-1-5-20 (Network Service)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Create global objects" to include only the following accounts or groups:

- Administrators
- Service
- Local Service
- Network Service
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205755"></a>
## V-205755 — Windows Server 2019 Create permanent shared objects user right must not be assigned to any groups or accounts.

Source rule: `SV-205755r958726_rule` / `WN19-UR-000080`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Create permanent shared objects" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeCreatePermanentPrivilege" user right, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Create permanent shared objects" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205756"></a>
## V-205756 — Windows Server 2019 Create symbolic links user right must only be assigned to the Administrators group.

Source rule: `SV-205756r958726_rule` / `WN19-UR-000090`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Create symbolic links" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeCreateSymbolicLinkPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

Systems that have the Hyper-V role will also have "Virtual Machines" given this user right (this may be displayed as "NT Virtual Machine\Virtual Machines", SID S-1-5-83-0). This is not a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Create symbolic links" to include only the following accounts or groups:

- Administrators

Systems that have the Hyper-V role will also have "Virtual Machines" given this user right. If this needs to be added manually, enter it as "NT Virtual Machine\Virtual Machines".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205757"></a>
## V-205757 — Windows Server 2019 Debug programs: user right must only be assigned to the Administrators group.

Source rule: `SV-205757r958726_rule` / `WN19-UR-000100`; severity: CAT I.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Debug programs" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeDebugPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).

Passwords for application accounts with this user right must be protected as highly privileged accounts.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Debug programs" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205758"></a>
## V-205758 — Windows Server 2019 Force shutdown from a remote system user right must only be assigned to the Administrators group.

Source rule: `SV-205758r958726_rule` / `WN19-UR-000110`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Force shutdown from a remote system" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeRemoteShutdownPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Force shutdown from a remote system" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205759"></a>
## V-205759 — Windows Server 2019 Generate security audits user right must only be assigned to Local Service and Network Service.

Source rule: `SV-205759r958726_rule` / `WN19-UR-000120`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Generate security audits" user right, this is a finding:

- Local Service
- Network Service

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeAuditPrivilege" user right, this is a finding:

S-1-5-19 (Local Service)
S-1-5-20 (Network Service)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Generate security audits" to include only the following accounts or groups:

- Local Service
- Network Service
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205760"></a>
## V-205760 — Windows Server 2019 Impersonate a client after authentication user right must only be assigned to Administrators, Service, Local Service, and Network Service.

Source rule: `SV-205760r958726_rule` / `WN19-UR-000130`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Impersonate a client after authentication" user right, this is a finding:

- Administrators
- Service
- Local Service
- Network Service

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeImpersonatePrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
S-1-5-6 (Service)
S-1-5-19 (Local Service)
S-1-5-20 (Network Service)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Impersonate a client after authentication" to include only the following accounts or groups:

- Administrators
- Service
- Local Service
- Network Service
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205761"></a>
## V-205761 — Windows Server 2019 Increase scheduling priority: user right must only be assigned to the Administrators group.

Source rule: `SV-205761r958726_rule` / `WN19-UR-000140`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Increase scheduling priority" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeIncreaseBasePriorityPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Increase scheduling priority" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205762"></a>
## V-205762 — Windows Server 2019 Load and unload device drivers user right must only be assigned to the Administrators group.

Source rule: `SV-205762r958726_rule` / `WN19-UR-000150`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Load and unload device drivers" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeLoadDriverPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Load and unload device drivers" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205763"></a>
## V-205763 — Windows Server 2019 Lock pages in memory user right must not be assigned to any groups or accounts.

Source rule: `SV-205763r958726_rule` / `WN19-UR-000160`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Lock pages in memory" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeLockMemoryPrivilege" user right, this is a finding.

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Lock pages in memory" to be defined but containing no entries (blank).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205764"></a>
## V-205764 — Windows Server 2019 Modify firmware environment values user right must only be assigned to the Administrators group.

Source rule: `SV-205764r958726_rule` / `WN19-UR-000180`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Modify firmware environment values" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeSystemEnvironmentPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Modify firmware environment values" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205765"></a>
## V-205765 — Windows Server 2019 Perform volume maintenance tasks user right must only be assigned to the Administrators group.

Source rule: `SV-205765r958726_rule` / `WN19-UR-000190`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Perform volume maintenance tasks" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeManageVolumePrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Perform volume maintenance tasks" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205766"></a>
## V-205766 — Windows Server 2019 Profile single process user right must only be assigned to the Administrators group.

Source rule: `SV-205766r958726_rule` / `WN19-UR-000200`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Profile single process" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeProfileSingleProcessPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Profile single process" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205767"></a>
## V-205767 — Windows Server 2019 Restore files and directories user right must only be assigned to the Administrators group.

Source rule: `SV-205767r958726_rule` / `WN19-UR-000210`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Restore files and directories" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeRestorePrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Restore files and directories" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205768"></a>
## V-205768 — Windows Server 2019 Take ownership of files or other objects user right must only be assigned to the Administrators group.

Source rule: `SV-205768r958726_rule` / `WN19-UR-000220`; severity: CAT II.

Implementation: `user_right`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups other than the following are granted the "Take ownership of files or other objects" user right, this is a finding:

- Administrators

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs other than the following are granted the "SeTakeOwnershipPrivilege" user right, this is a finding:

S-1-5-32-544 (Administrators)

If an application requires this user right, this would not be a finding.

Vendor documentation must support the requirement for having the user right.

The requirement must be documented with the ISSO.

The application account must meet requirements for application account passwords, such as length (WN19-00-000050) and required frequency of changes (WN19-00-000060).
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> "Take ownership of files or other objects" to include only the following accounts or groups:

- Administrators
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205769"></a>
## V-205769 — Windows Server 2019 must be configured to audit Account Management - Other Account Management Events successes.

Source rule: `SV-205769r958732_rule` / `WN19-AU-000090`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding:

Account Management >> Other Account Management Events - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> "Audit Other Account Management Events" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205770"></a>
## V-205770 — Windows Server 2019 must be configured to audit Detailed Tracking - Process Creation successes.

Source rule: `SV-205770r958732_rule` / `WN19-AU-000140`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Detailed Tracking >> Process Creation - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Detailed Tracking >> "Audit Process Creation" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205771"></a>
## V-205771 — Windows Server 2019 must be configured to audit Policy Change - Audit Policy Change successes.

Source rule: `SV-205771r958732_rule` / `WN19-AU-000260`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Audit Policy Change - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> "Audit Audit Policy Change" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205772"></a>
## V-205772 — Windows Server 2019 must be configured to audit Policy Change - Audit Policy Change failures.

Source rule: `SV-205772r958732_rule` / `WN19-AU-000270`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Audit Policy Change - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> "Audit Audit Policy Change" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205773"></a>
## V-205773 — Windows Server 2019 must be configured to audit Policy Change - Authentication Policy Change successes.

Source rule: `SV-205773r958732_rule` / `WN19-AU-000280`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Authentication Policy Change - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> "Audit Authentication Policy Change" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205774"></a>
## V-205774 — Windows Server 2019 must be configured to audit Policy Change - Authorization Policy Change successes.

Source rule: `SV-205774r958732_rule` / `WN19-AU-000290`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Authorization Policy Change - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> "Audit Authorization Policy Change" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205775"></a>
## V-205775 — Windows Server 2019 must be configured to audit Privilege Use - Sensitive Privilege Use successes.

Source rule: `SV-205775r958732_rule` / `WN19-AU-000300`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Privilege Use >> Sensitive Privilege Use - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> "Audit Sensitive Privilege Use" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205776"></a>
## V-205776 — Windows Server 2019 must be configured to audit Privilege Use - Sensitive Privilege Use failures.

Source rule: `SV-205776r958732_rule` / `WN19-AU-000310`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Privilege Use >> Sensitive Privilege Use - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> "Audit Sensitive Privilege Use" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205777"></a>
## V-205777 — Windows Server 2019 must be configured to audit System - IPsec Driver successes.

Source rule: `SV-205777r958732_rule` / `WN19-AU-000320`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> IPsec Driver - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit IPsec Driver" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205778"></a>
## V-205778 — Windows Server 2019 must be configured to audit System - IPsec Driver failures.

Source rule: `SV-205778r958732_rule` / `WN19-AU-000330`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> IPsec Driver - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit IPsec Driver" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205779"></a>
## V-205779 — Windows Server 2019 must be configured to audit System - Other System Events successes.

Source rule: `SV-205779r958732_rule` / `WN19-AU-000340`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Other System Events - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit Other System Events" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205780"></a>
## V-205780 — Windows Server 2019 must be configured to audit System - Other System Events failures.

Source rule: `SV-205780r958732_rule` / `WN19-AU-000350`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Other System Events - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit Other System Events" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205781"></a>
## V-205781 — Windows Server 2019 must be configured to audit System - Security State Change successes.

Source rule: `SV-205781r958732_rule` / `WN19-AU-000360`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Security State Change - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit Security State Change" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205782"></a>
## V-205782 — Windows Server 2019 must be configured to audit System - Security System Extension successes.

Source rule: `SV-205782r958732_rule` / `WN19-AU-000370`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Security System Extension - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit Security System Extension" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205783"></a>
## V-205783 — Windows Server 2019 must be configured to audit System - System Integrity successes.

Source rule: `SV-205783r958732_rule` / `WN19-AU-000380`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> System Integrity - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit System Integrity" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205784"></a>
## V-205784 — Windows Server 2019 must be configured to audit System - System Integrity failures.

Source rule: `SV-205784r958732_rule` / `WN19-AU-000390`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> System Integrity - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> "Audit System Integrity" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205785"></a>
## V-205785 — Windows Server 2019 Active Directory Group Policy objects must be configured with proper audit settings.

Source rule: `SV-205785r958732_rule` / `WN19-DC-000170`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for all Group Policy objects.

Open "Group Policy Management" (available from various menus or run "gpmc.msc").

Navigate to "Group Policy Objects" in the domain being reviewed (Forest >> Domains >> Domain).

For each Group Policy object:

Select the Group Policy object item in the left pane.

Select the "Delegation" tab in the right pane.

Select the "Advanced" button.

Select the "Advanced" button again and then the "Auditing" tab.

If the audit settings for any Group Policy object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Applies to - This object and all descendant objects or Descendant groupPolicyContainer objects

The three Success types listed below are defaults inherited from the Parent Object. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference.

Type - Success
Principal - Everyone
Access - Special (Permissions: Write all properties, Modify permissions; Properties: all "Write" type selected)
Inherited from - Parent Object
Applies to - Descendant groupPolicyContainer objects

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - blank (Permissions: none selected; Properties: one instance - Write gPLink, one instance - Write gPOptions)
Inherited from - Parent Object
Applies to - Descendant Organization Unit Objects
````

### Official fix

````text
Configure the audit settings for Group Policy objects to include the following:

This can be done at the Policy level in Active Directory to apply to all group policies.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" from the "View" Menu.

Navigate to [Domain] >> System >> Policies in the left panel.

Right click "Policies", select "Properties".

Select the "Security" tab.

Select the "Advanced" button.

Select the "Auditing" tab.

Type - Fail
Principal - Everyone
Access - Full Control
Applies to - This object and all descendant objects or Descendant groupPolicyContainer objects

The three Success types listed below are defaults inherited from the Parent Object. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference.

Type - Success
Principal - Everyone
Access - Special (Permissions: Write all properties, Modify permissions; Properties: all "Write" type selected)
Inherited from - Parent Object
Applies to - Descendant groupPolicyContainer objects

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - blank (Permissions: none selected; Properties: one instance - Write gPLink, one instance - Write gPOptions)
Inherited from - Parent Object
Applies to - Descendant Organization Unit Objects
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205786"></a>
## V-205786 — Windows Server 2019 Active Directory Domain object must be configured with proper audit settings.

Source rule: `SV-205786r958732_rule` / `WN19-DC-000180`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the Domain object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the domain name and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

If the audit settings on the Domain object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None
Applies to - This object only

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - None
Applies to - Special

Type - Success
Principal - Domain Users
Access - All extended rights
Inherited from - None
Applies to - This object only

Type - Success
Principal - Administrators
Access - All extended rights
Inherited from - None
Applies to - This object only

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Permissions: Write all properties, Modify permissions, Modify owner)
````

### Official fix

````text
Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the domain name and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

Configure the audit settings for Domain object to include the following:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None
Applies to - This object only

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - None
Applies to - Special

Type - Success
Principal - Domain Users
Access - All extended rights
Inherited from - None
Applies to - This object only

Type - Success
Principal - Administrators
Access - All extended rights
Inherited from - None
Applies to - This object only

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Permissions: Write all properties, Modify permissions, Modify owner.)
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205787"></a>
## V-205787 — Windows Server 2019 Active Directory Infrastructure object must be configured with proper audit settings.

Source rule: `SV-205787r958732_rule` / `WN19-DC-000190`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for Infrastructure object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the "Infrastructure" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

If the audit settings on the Infrastructure object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
(Access - Special = Permissions: Write all properties, All extended rights, Change infrastructure master)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
````

### Official fix

````text
Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the "Infrastructure" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

Configure the audit settings for Infrastructure object to include the following:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
(Access - Special = Permissions: Write all properties, All extended rights, Change infrastructure master)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205788"></a>
## V-205788 — Windows Server 2019 Active Directory Domain Controllers Organizational Unit (OU) object must be configured with proper audit settings.

Source rule: `SV-205788r958732_rule` / `WN19-DC-000200`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the Domain Controller OU object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the "Domain Controllers OU" under the domain being reviewed in the left pane.

Right-click the "Domain Controllers OU" object and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

If the audit settings on the Domain Controllers OU object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None
Applies to - This object and all descendant objects

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Permissions: all create, delete and modify permissions)

Type - Success
Principal - Everyone
Access - Write all properties
Inherited from - None
Applies to - This object and all descendant objects

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
Applies to - Descendant Organizational Unit objects
````

### Official fix

````text
Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the "Domain Controllers OU" under the domain being reviewed in the left pane.

Right-click the "Domain Controllers OU" object and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

Configure the audit settings for Domain Controllers OU object to include the following:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Permissions: all create, delete and modify permissions)

Type - Success
Principal - Everyone
Access - Write all properties
Inherited from - None
Applies to - This object and all descendant objects

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
Applies to - Descendant Organizational Unit objects
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205789"></a>
## V-205789 — Windows Server 2019 Active Directory AdminSDHolder object must be configured with proper audit settings.

Source rule: `SV-205789r958732_rule` / `WN19-DC-000210`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the "AdminSDHolder" object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "AdminSDHolder" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

If the audit settings on the "AdminSDHolder" object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None
Applies to - This object only

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Write all properties, Modify permissions, Modify owner)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
Applies to - Descendant Organizational Unit objects
````

### Official fix

````text
Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "AdminSDHolder" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

Configure the audit settings for AdminSDHolder object to include the following:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None
Applies to - This object only

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
Applies to - This object only
(Access - Special = Write all properties, Modify permissions, Modify owner)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
Applies to - Descendant Organizational Unit objects
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205790"></a>
## V-205790 — Windows Server 2019 Active Directory RID Manager$ object must be configured with proper audit settings.

Source rule: `SV-205790r958732_rule` / `WN19-DC-000220`; severity: CAT II.

Implementation: `directory_audit_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the "RID Manager$" object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "RID Manager$" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

If the audit settings on the "RID Manager$" object are not at least as inclusive as those below, this is a finding:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
 (Access - Special = Write all properties, All extended rights, Change RID master)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
````

### Official fix

````text
Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "RID Manager$" object in the right pane and select "Properties".

Select the "Security" tab.

Select the "Advanced" button and then the "Auditing" tab.

Configure the audit settings for RID Manager$ object to include the following:

Type - Fail
Principal - Everyone
Access - Full Control
Inherited from - None

The success types listed below are defaults. Where Special is listed in the summary screens for Access, detailed Permissions are provided for reference. Various Properties selections may also exist by default.

Type - Success
Principal - Everyone
Access - Special
Inherited from - None
 (Access - Special = Write all properties, All extended rights, Change RID master)

Two instances with the following summary information will be listed:

Type - Success
Principal - Everyone
Access - (blank)
Inherited from - (CN of domain)
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205791"></a>
## V-205791 — Windows Server 2019 must be configured to audit DS Access - Directory Service Access successes.

Source rule: `SV-205791r958732_rule` / `WN19-DC-000240`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Access - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> "Directory Service Access" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205792"></a>
## V-205792 — Windows Server 2019 must be configured to audit DS Access - Directory Service Access failures.

Source rule: `SV-205792r958732_rule` / `WN19-DC-000250`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Access - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> "Directory Service Access" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205793"></a>
## V-205793 — Windows Server 2019 must be configured to audit DS Access - Directory Service Changes successes.

Source rule: `SV-205793r958732_rule` / `WN19-DC-000260`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Changes - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> "Directory Service Changes" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205795"></a>
## V-205795 — Windows Server 2019 account lockout duration must be configured to 15 minutes or greater.

Source rule: `SV-205795r958736_rule` / `WN19-AC-000010`; severity: CAT II.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Account lockout duration" is less than "15" minutes (excluding "0"), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "LockoutDuration" is less than "15" (excluding "0") in the file, this is a finding.

Configuring this to "0", requiring an administrator to unlock the account, is more restrictive and is not a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> "Account lockout duration" to "15" minutes or greater.

A value of "0" is also acceptable, requiring an administrator to unlock the account.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205796"></a>
## V-205796 — Windows Server 2019 Application event log size must be configured to 32768 KB or greater.

Source rule: `SV-205796r958752_rule` / `WN19-CC-000270`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the system is configured to write events directly to an audit server, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\

Value Name: MaxSize

Type: REG_DWORD
Value: 0x00008000 (32768) (or greater)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> Application >> "Specify the maximum log file size (KB)" to "Enabled" with a "Maximum Log Size (KB)" of "32768" or greater.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205797"></a>
## V-205797 — Windows Server 2019 security event log size must be configured to a value that holds at least one week's worth of audit records.

Source rule: `SV-205797r1210306_rule` / `WN19-CC-000280`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the system is configured to write events directly to an audit server, this is not applicable.

The registry configuration setting below must be set (at least) to a value equal to the size needed to contain one week's worth of audit records in the security event log. The value used below is an example that assumes a typical week’s log size of 5GB.

If the following registry value does not exist or is not configured as specified, this is a finding:

Note: The following registry entry is an example; the value must equal at least one week's worth of records.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\

Value Name: MaxSize

Type: REG_DWORD
Value:0x49960800 (5120000) (or greater)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> Security >> "Specify the maximum log file size (KB)" to "Enabled" with a "Maximum Log Size (KB)" of a value that will contain one week of audit records or greater.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205798"></a>
## V-205798 — Windows Server 2019 System event log size must be configured to 32768 KB or greater.

Source rule: `SV-205798r958752_rule` / `WN19-CC-000290`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the system is configured to write events directly to an audit server, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\System\

Value Name: MaxSize

Type: REG_DWORD
Value: 0x00008000 (32768) (or greater)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> System >> "Specify the maximum log file size (KB)" to "Enabled" with a "Maximum Log Size (KB)" of "32768" or greater.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205799"></a>
## V-205799 — Windows Server 2019 audit records must be backed up to a different system or media than the system being audited.

Source rule: `SV-205799r958754_rule` / `WN19-AU-000010`; severity: CAT II.

Implementation: `audit_archive_2019`. Standalone HTTPS archive backend exists; destination, credentials, access policy, restore test and other transports need approval.

### Official check

````text
Determine if a process to back up log data to a different system or media than the system being audited has been implemented.

If it has not, this is a finding.
````

### Official fix

````text
Establish and implement a process for backing up log data to another system or media other than the system being audited.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205800"></a>
## V-205800 — The Windows Server 2019 time service must synchronize with an appropriate DOD time source.

Source rule: `SV-205800r1051077_rule` / `WN19-00-000440`; severity: CAT III.

Implementation: `time_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review the Windows time service configuration.

Open an elevated "Command Prompt" (run as administrator).

Enter "W32tm /query /configuration".

Domain-joined systems (excluding the domain controller with the PDC emulator role):

If the value for "Type" under "NTP Client" is not "NT5DS", this is a finding.

Other systems:

If systems are configured with a "Type" of "NTP", including standalone or nondomain-joined systems and the domain controller with the PDC Emulator role, and do not have a DOD time server defined for "NTPServer", this is a finding.

To determine the domain controller with the PDC Emulator role:

Open "PowerShell".

Enter "Get-ADDomain | FT PDCEmulator".
````

### Official fix

````text
Configure the system to synchronize time with an appropriate DOD time source.

Domain-joined systems use NT5DS to synchronize time from other systems in the domain by default.

If the system needs to be configured to an NTP server, configure the system to point to an authorized time server by setting the policy value for Computer Configuration >> Administrative Templates >> System >> Windows Time Service >> Time Providers >> "Configure Windows NTP Client" to "Enabled", and configure the "NtpServer" field to point to an appropriate DOD time server.

The US Naval Observatory operates stratum 1 time servers, which are identified at:
https://www.cnmoc.usff.navy.mil/Our-Commands/United-States-Naval-Observatory/Precise-Time-Department/Network-Time-Protocol-NTP/

Time synchronization will occur through a hierarchy of time servers down to the local level. Clients and lower-level servers will synchronize with an authorized time server in the hierarchy.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205801"></a>
## V-205801 — Windows Server 2019 must prevent users from changing installation options.

Source rule: `SV-205801r1051078_rule` / `WN19-CC-000420`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: EnableUserControl

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> "Allow user control over installs" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205802"></a>
## V-205802 — Windows Server 2019 must disable the Windows Installer Always install with elevated privileges option.

Source rule: `SV-205802r1051079_rule` / `WN19-CC-000430`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: AlwaysInstallElevated

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> "Always install with elevated privileges" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205803"></a>
## V-205803 — Windows Server 2019 system files must be monitored for unauthorized changes.

Source rule: `SV-205803r958794_rule` / `WN19-00-000220`; severity: CAT II.

Implementation: `fim_2019`. Scheduled file-integrity monitoring backend exists; approved scope, baseline ownership and equivalence to the required monitoring must be reviewed.

### Official check

````text
Determine whether the system is monitored for unauthorized changes to system files (e.g., *.exe, *.bat, *.com, *.cmd, and *.dll) against a baseline on a weekly basis.

If system files are not monitored for unauthorized changes, this is a finding.

An approved and properly configured solution will contain both a list of baselines that includes all system file locations and a file comparison task that is scheduled to run at least weekly.
````

### Official fix

````text
Monitor the system for unauthorized changes to system files (e.g., *.exe, *.bat, *.com, *.cmd, and *.dll) against a baseline on a weekly basis. This can be done with the use of various monitoring tools.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205804"></a>
## V-205804 — Windows Server 2019 Autoplay must be turned off for non-volume devices.

Source rule: `SV-205804r958804_rule` / `WN19-CC-000210`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoAutoplayfornonVolume

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> "Disallow Autoplay for non-volume devices" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205805"></a>
## V-205805 — Windows Server 2019 default AutoRun behavior must be configured to prevent AutoRun commands.

Source rule: `SV-205805r958804_rule` / `WN19-CC-000220`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\

Value Name: NoAutorun

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> "Set the default behavior for AutoRun" to "Enabled" with "Do not execute any autorun commands" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205806"></a>
## V-205806 — Windows Server 2019 AutoPlay must be disabled for all drives.

Source rule: `SV-205806r958804_rule` / `WN19-CC-000230`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer\

Value Name: NoDriveTypeAutoRun

Type: REG_DWORD
Value: 0x000000ff (255)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> "Turn off AutoPlay" to "Enabled" with "All Drives" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205807"></a>
## V-205807 — Windows Server 2019 must employ a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

Source rule: `SV-205807r958808_rule` / `WN19-00-000080`; severity: CAT II.

Implementation: `applocker_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Verify the operating system employs a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

If an application allowlisting program is not in use on the system, this is a finding.

Configuration of allowlisting applications will vary by the program.

AppLocker is an allowlisting application built into Windows Server. A deny-by-default implementation is initiated by enabling any AppLocker rules within a category, only allowing what is specified by defined rules.

If AppLocker is used, perform the following to view the configuration of AppLocker:

Open "PowerShell".

If the AppLocker PowerShell module has not been imported previously, execute the following first:

Import-Module AppLocker

Execute the following command, substituting [c:\temp\file.xml] with a location and file name appropriate for the system:

Get-AppLockerPolicy -Effective -XML > c:\temp\file.xml

This will produce an xml file with the effective settings that can be viewed in a browser or opened in a program such as Excel for review.

Implementation guidance for AppLocker is available at the following link:

https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/applocker-policies-deployment-guide
````

### Official fix

````text
Configure an application allowlisting program to employ a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

Configuration of allowlisting applications will vary by the program. AppLocker is an allowlisting application built into Windows Server.

If AppLocker is used, it is configured through group policy in Computer Configuration >> Windows Settings >> Security Settings >> Application Control Policies >> AppLocker.

Implementation guidance for AppLocker is available at the following link:

https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/applocker-policies-deployment-guide
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205808"></a>
## V-205808 — Windows Server 2019 must not save passwords in the Remote Desktop Client.

Source rule: `SV-205808r1051080_rule` / `WN19-CC-000340`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: DisablePasswordSaving

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Connection Client >> "Do not allow passwords to be saved" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205809"></a>
## V-205809 — Windows Server 2019 Remote Desktop Services must always prompt a client for passwords upon connection.

Source rule: `SV-205809r1051081_rule` / `WN19-CC-000360`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fPromptForPassword

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> "Always prompt for password upon connection" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205810"></a>
## V-205810 — Windows Server 2019 Windows Remote Management (WinRM) service must not store RunAs credentials.

Source rule: `SV-205810r1051082_rule` / `WN19-CC-000520`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: DisableRunAs

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> "Disallow WinRM from storing RunAs credentials" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205811"></a>
## V-205811 — Windows Server 2019 User Account Control approval mode for the built-in Administrator must be enabled.

Source rule: `SV-205811r1051083_rule` / `WN19-SO-000380`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: FilterAdministratorToken

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Admin Approval Mode for the Built-in Administrator account" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205812"></a>
## V-205812 — Windows Server 2019 User Account Control must automatically deny standard user requests for elevation.

Source rule: `SV-205812r1051084_rule` / `WN19-SO-000410`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: ConsentPromptBehaviorUser

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Behavior of the elevation prompt for standard users" to "Automatically deny elevation requests".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205813"></a>
## V-205813 — Windows Server 2019 User Account Control must run all administrators in Admin Approval Mode, enabling UAC.

Source rule: `SV-205813r1051085_rule` / `WN19-SO-000440`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2019 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableLUA

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "User Account Control: Run all administrators in Admin Approval Mode" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205814"></a>
## V-205814 — Windows Server 2019 must restrict unauthenticated Remote Procedure Call (RPC) clients from connecting to the RPC server on domain-joined member servers and standalone or nondomain-joined systems.

Source rule: `SV-205814r971545_rule` / `WN19-MS-000040`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers and standalone or nondomain-joined systems. It is NA for domain controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Policies\Microsoft\Windows NT\Rpc\

Value Name:  RestrictRemoteClients

Type:  REG_DWORD
Value:  0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Remote Procedure Call >> "Restrict Unauthenticated RPC clients" to "Enabled" with "Authenticated" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205815"></a>
## V-205815 — Windows Server 2019 computer account password must not be prevented from being reset.

Source rule: `SV-205815r971545_rule` / `WN19-SO-000090`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: DisablePasswordChange

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Disable machine account password changes" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205816"></a>
## V-205816 — Windows Server 2019 Windows Remote Management (WinRM) client must not allow unencrypted traffic.

Source rule: `SV-205816r958848_rule` / `WN19-CC-000480`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowUnencryptedTraffic

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> "Allow unencrypted traffic" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205817"></a>
## V-205817 — Windows Server 2019 Windows Remote Management (WinRM) service must not allow unencrypted traffic.

Source rule: `SV-205817r958848_rule` / `WN19-CC-000510`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: AllowUnencryptedTraffic

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> "Allow unencrypted traffic" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205818"></a>
## V-205818 — Windows Server 2019 must use separate, NSA-approved (Type 1) cryptography to protect the directory data in transit for directory service implementations at a classified confidentiality level when replication data traverses a network cleared to a lower level than the data.

Source rule: `SV-205818r987791_rule` / `WN19-DC-000140`; severity: CAT II.

Implementation: `type1_2019`. Security/network owners establish DC and transit-network classification and select/verify the NSA-approved Type 1 equipment where required. Windows TLS, SMB encryption or BitLocker cannot substitute for Type 1 approval.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Review the organization network diagram(s) or documentation to determine the level of classification for the network(s) over which replication data is transmitted.

Determine the classification level of the Windows domain controller.

If the classification level of the Windows domain controller is higher than the level of the networks, review the organization network diagram(s) and directory implementation documentation to determine if NSA-approved encryption is used to protect the replication network traffic.

If the classification level of the Windows domain controller is higher than the level of the network traversed and NSA-approved encryption is not used, this is a finding.
````

### Official fix

````text
Configure NSA-approved (Type 1) cryptography to protect the directory data in transit for directory service implementations at a classified confidentiality level that transfer replication data through a network cleared to a lower level than the data.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205819"></a>
## V-205819 — Windows Server 2019 must be configured to ignore NetBIOS name release requests except from WINS servers.

Source rule: `SV-205819r958902_rule` / `WN19-CC-000060`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Services\Netbt\Parameters\

Value Name:  NoNameReleaseOnDemand

Value Type:  REG_DWORD
Value:  0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> "MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers" to "Enabled".

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205820"></a>
## V-205820 — Windows Server 2019 domain controllers must require LDAP access signing.

Source rule: `SV-205820r958908_rule` / `WN19-DC-000320`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\NTDS\Parameters\

Value Name: LDAPServerIntegrity

Value Type: REG_DWORD
Value: 0x00000002 (2)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain controller: LDAP server signing requirements" to "Require signing".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205821"></a>
## V-205821 — Windows Server 2019 setting Domain member: Digitally encrypt or sign secure channel data (always) must be configured to Enabled.

Source rule: `SV-205821r958908_rule` / `WN19-SO-000060`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RequireSignOrSeal

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Digitally encrypt or sign secure channel data (always)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205822"></a>
## V-205822 — Windows Server 2019 setting Domain member: Digitally encrypt secure channel data (when possible) must be configured to enabled.

Source rule: `SV-205822r958908_rule` / `WN19-SO-000070`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: SealSecureChannel

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Digitally encrypt secure channel data (when possible)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205823"></a>
## V-205823 — Windows Server 2019 setting Domain member: Digitally sign secure channel data (when possible) must be configured to Enabled.

Source rule: `SV-205823r958908_rule` / `WN19-SO-000080`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: SignSecureChannel

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Digitally sign secure channel data (when possible)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205824"></a>
## V-205824 — Windows Server 2019 must be configured to require a strong session key.

Source rule: `SV-205824r958908_rule` / `WN19-SO-000110`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RequireStrongKey

Value Type: REG_DWORD
Value: 0x00000001 (1)
 
This setting may prevent a system from being joined to a domain if not configured consistently between systems.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Require strong (Windows 2000 or Later) session key" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205825"></a>
## V-205825 — Windows Server 2019 setting Microsoft network client: Digitally sign communications (always) must be configured to Enabled.

Source rule: `SV-205825r958908_rule` / `WN19-SO-000160`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name: RequireSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Microsoft network client: Digitally sign communications (always)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205826"></a>
## V-205826 — Windows Server 2019 setting Microsoft network client: Digitally sign communications (if server agrees) must be configured to Enabled.

Source rule: `SV-205826r958908_rule` / `WN19-SO-000170`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name: EnableSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Microsoft network client: Digitally sign communications (if server agrees)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205827"></a>
## V-205827 — Windows Server 2019 setting Microsoft network server: Digitally sign communications (always) must be configured to Enabled.

Source rule: `SV-205827r958908_rule` / `WN19-SO-000190`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: RequireSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Microsoft network server: Digitally sign communications (always)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205828"></a>
## V-205828 — Windows Server 2019 setting Microsoft network server: Digitally sign communications (if client agrees) must be configured to Enabled.

Source rule: `SV-205828r958908_rule` / `WN19-SO-000200`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: EnableSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Microsoft network server: Digitally sign communications (if client agrees)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205829"></a>
## V-205829 — Windows Server 2019 must implement protection methods such as TLS, encrypted VPNs, or IPsec if the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process.

Source rule: `SV-205829r958912_rule` / `WN19-00-000260`; severity: CAT II.

Implementation: `transport_2019`. SMB encryption backend exists; TLS/VPN/IPsec and non-SMB data paths need a chosen integration and transfer validation.

### Official check

````text
If the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process, verify protection methods such as TLS, encrypted VPNs, or IPsec have been implemented.

If protection methods have not been implemented, this is a finding.
````

### Official fix

````text
Configure protection methods such as TLS, encrypted VPNs, or IPsec when the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205830"></a>
## V-205830 — Windows Server 2019 Explorer Data Execution Prevention must be enabled.

Source rule: `SV-205830r958928_rule` / `WN19-CC-000310`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for Data Execution Prevention to be turned on for File Explorer.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoDataExecutionPrevention

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for data execution prevention to be turned on for File Explorer.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> "Turn off Data Execution Prevention for Explorer" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205832"></a>
## V-205832 — Windows Server 2019 must be configured to audit Account Logon - Credential Validation successes.

Source rule: `SV-205832r991578_rule` / `WN19-AU-000070`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Logon >> Credential Validation - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Logon >> "Audit Credential Validation" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205833"></a>
## V-205833 — Windows Server 2019 must be configured to audit Account Logon - Credential Validation failures.

Source rule: `SV-205833r991578_rule` / `WN19-AU-000080`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Logon >> Credential Validation - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Logon >> "Audit Credential Validation" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205834"></a>
## V-205834 — Windows Server 2019 must be configured to audit Logon/Logoff - Group Membership successes.

Source rule: `SV-205834r991578_rule` / `WN19-AU-000170`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Group Membership - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Group Membership" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205835"></a>
## V-205835 — Windows Server 2019 must be configured to audit Logon/Logoff - Special Logon successes.

Source rule: `SV-205835r991578_rule` / `WN19-AU-000210`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Special Logon - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Special Logon" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205836"></a>
## V-205836 — Windows Server 2019 must be configured to audit Object Access - Other Object Access Events successes.

Source rule: `SV-205836r991578_rule` / `WN19-AU-000220`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective.

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Other Object Access Events - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Other Object Access Events" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205837"></a>
## V-205837 — Windows Server 2019 must be configured to audit Object Access - Other Object Access Events failures.

Source rule: `SV-205837r991578_rule` / `WN19-AU-000230`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective.

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Other Object Access Events - Failure
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Other Object Access Events" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205838"></a>
## V-205838 — Windows Server 2019 must be configured to audit logoff successes.

Source rule: `SV-205838r991581_rule` / `WN19-AU-000180`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logoff - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> "Audit Logoff" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205839"></a>
## V-205839 — Windows Server 2019 must be configured to audit Detailed Tracking - Plug and Play Events successes.

Source rule: `SV-205839r991583_rule` / `WN19-AU-000130`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Detailed Tracking >> Plug and Play Events - Success
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Detailed Tracking >> "Audit PNP Activity" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205840"></a>
## V-205840 — Windows Server 2019 must be configured to audit Object Access - Removable Storage successes.

Source rule: `SV-205840r991583_rule` / `WN19-AU-000240`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Removable Storage - Success

Virtual machines or systems that use network attached storage may generate excessive audit events for secondary virtual drives or the network attached storage when this setting is enabled. This may be set to Not Configured in such cases and would not be a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Removable Storage" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205841"></a>
## V-205841 — Windows Server 2019 must be configured to audit Object Access - Removable Storage failures.

Source rule: `SV-205841r991583_rule` / `WN19-AU-000250`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN19-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Removable Storage - Failure

Virtual machines or systems that use network attached storage may generate excessive audit events for secondary virtual drives or the network attached storage when this setting is enabled. This may be set to Not Configured in such cases and would not be a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Removable Storage" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205842"></a>
## V-205842 — Windows Server 2019 must be configured to use FIPS-compliant algorithms for encryption, hashing, and signing.

Source rule: `SV-205842r1137699_rule` / `WN19-SO-000360`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This is NA if the host is running SharePoint.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy\

Value Name: Enabled

Value Type: REG_DWORD
Value: 0x00000001 (1)
 
Clients with this setting enabled will not be able to communicate via digitally encrypted or signed protocols with servers that do not support these algorithms. Both the browser and web server must be configured to use TLS; otherwise. the browser will not be able to connect to a secure site.

If the server is hosting SharePoint, this is not applicable.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205843"></a>
## V-205843 — Windows Server 2019 must, at a minimum, offload audit records of interconnected systems in real time and offload standalone or nondomain-joined systems weekly.

Source rule: `SV-205843r959008_rule` / `WN19-AU-000020`; severity: CAT II.

Implementation: `audit_archive_2019`. Standalone weekly HTTPS backup and approved domain HTTPS WEF with exact-source subscription/runtime checks and real off-host probe delivery are implemented; collector PKI/retention and live qualification remain required.

### Official check

````text
Verify the audit records, at a minimum, are offloaded for interconnected systems in real time and offloaded for standalone or nondomain-joined systems weekly. 

If they are not, this is a finding.
````

### Official fix

````text
Configure the system to, at a minimum, offload audit records of interconnected systems in real time and offload standalone or nondomain-joined systems weekly.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205844"></a>
## V-205844 — Windows Server 2019 users with Administrative privileges must have separate accounts for administrative duties and normal operational tasks.

Source rule: `SV-205844r991589_rule` / `WN19-00-000010`; severity: CAT I.

Implementation: `identity_2019`. Account creation/mapping is implemented; owner attestation and correction of existing privileged ordinary identities still require review.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify each user with administrative privileges has been assigned a unique administrative account separate from their standard user account. 

If users with administrative privileges do not have separate accounts for administrative functions and standard user functions, this is a finding.
````

### Official fix

````text
Ensure each user with administrative privileges has a separate account for user duties and one for privileged duties.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205845"></a>
## V-205845 — Windows Server 2019 administrative accounts must not be used with applications that access the Internet, such as web browsers, or with potential Internet sources, such as email.

Source rule: `SV-205845r991589_rule` / `WN19-00-000030`; severity: CAT I.

Implementation: `applocker_2019`. Application enforcement can be configured; policy issuance and actual administrator usage remain an organizational review.

### Official check

````text
Determine whether organization policy, at a minimum, prohibits administrative accounts from using applications that access the Internet, such as web browsers, or with potential Internet sources, such as email, except as necessary for local service administration.

If it does not, this is a finding.

The organization may use technical means such as whitelisting to prevent the use of browsers and mail applications to enforce this requirement.
````

### Official fix

````text
Establish a policy, at minimum, to prohibit administrative accounts from using applications that access the Internet, such as web browsers, or with potential Internet sources, such as email. Ensure the policy is enforced.

The organization may use technical means such as whitelisting to prevent the use of browsers and mail applications to enforce this requirement.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205846"></a>
## V-205846 — Windows Server 2019 members of the Backup Operators group must have separate accounts for backup duties and normal operational tasks.

Source rule: `SV-205846r991589_rule` / `WN19-00-000040`; severity: CAT II.

Implementation: `identity_2019`. Backup/ordinary identity separation is implemented for approved mappings; existing privileged ordinary memberships and domain variants require review.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If no accounts are members of the Backup Operators group, this is NA.

Verify users with accounts in the Backup Operators group have a separate user account for backup functions and for performing normal user tasks.

If users with accounts in the Backup Operators group do not have separate accounts for backup functions and standard user functions, this is a finding.
````

### Official fix

````text
Ensure each member of the Backup Operators group has separate accounts for backup functions and standard user functions.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205847"></a>
## V-205847 — Windows Server 2019 manually managed application account passwords must be changed at least annually or when a system administrator with knowledge of the password leaves the organization.

Source rule: `SV-205847r991589_rule` / `WN19-00-000060`; severity: CAT II.

Implementation: `passwords_2019`. Local/domain annual and departure-event password rotation plus approved host Windows-service dependencies exist; departure authority, remote-host/non-Windows dependencies and live domain qualification remain required.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Determine if manually managed application/service accounts exist. If none exist, this is NA.

If passwords for manually managed application/service accounts are not changed at least annually or when an administrator with knowledge of the password leaves the organization, this is a finding.

Identify manually managed application/service accounts.

To determine the date a password was last changed:

Domain controllers:

Open "PowerShell".

Enter "Get-AdUser -Identity [application account name] -Properties PasswordLastSet | FT Name, PasswordLastSet", where [application account name] is the name of the manually managed application/service account.

If the "PasswordLastSet" date is more than one year old, this is a finding.

Member servers and standalone or nondomain-joined systems:

Open "Command Prompt".

Enter 'Net User [application account name] | Find /i "Password Last Set"', where [application account name] is the name of the manually managed application/service account.

If the "Password Last Set" date is more than one year old, this is a finding.
````

### Official fix

````text
Change passwords for manually managed application/service accounts at least annually or when an administrator with knowledge of the password leaves the organization.

It is recommended that system-managed service accounts be used whenever possible.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205848"></a>
## V-205848 — Windows Server 2019 domain-joined systems must have a Trusted Platform Module (TPM) enabled and ready for use.

Source rule: `SV-205848r991589_rule` / `WN19-00-000090`; severity: CAT II.

Implementation: `tpm`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
For standalone or nondomain-joined systems, this is NA.

Verify the system has a TPM and it is ready for use.

Run "tpm.msc".

Review the sections in the center pane.

"Status" must indicate it has been configured with a message such as "The TPM is ready for use" or "The TPM is on and ownership has been taken".

TPM Manufacturer Information - Specific Version = 2.0 or 1.2

If a TPM is not found or is not ready for use, this is a finding.
````

### Official fix

````text
Ensure domain-joined systems have a TPM that is configured for use. (Versions 2.0 or 1.2 support Credential Guard.)

The TPM must be enabled in the firmware.

Run "tpm.msc" for configuration options in Windows.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205849"></a>
## V-205849 — Windows Server 2019 must be maintained at a supported servicing level.

Source rule: `SV-205849r1210247_rule` / `WN19-00-000100`; severity: CAT I.

Implementation: `support_2019`. Servicing checks and supported updates exist; an unsupported release requires a separately approved upgrade/migration workflow.

### Official check

````text
Open "Command Prompt".

Enter "winver.exe".

If the "About Windows" dialog box does not display a version supported by the vendor, this is a finding.
````

### Official fix

````text
Upgrade to a supported version of the operating system.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205850"></a>
## V-205850 — Windows Server 2019 must use an anti-virus program.

Source rule: `SV-205850r991589_rule` / `WN19-00-000110`; severity: CAT I.

Implementation: `antivirus`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

### Official check

````text
Verify an anti-virus solution is installed on the system. The anti-virus solution may be bundled with an approved host-based security solution.

If there is no anti-virus solution installed on the system, this is a finding.

Verify if Windows Defender is in use or enabled:

Open "PowerShell".

Enter “get-service | where {$_.DisplayName -Like "*Defender*"} | Select Status,DisplayName”

Verify if third-party anti-virus is in use or enabled:

Open "PowerShell".

Enter "get-service | where {$_.DisplayName -Like "*mcafee*"} | Select Status,DisplayName”

Enter "get-service | where {$_.DisplayName -Like "*symantec*"} | Select Status,DisplayName”
````

### Official fix

````text
If no anti-virus software is in use, install Windows Defender or third-party anti-virus.

Open "PowerShell".

Enter "Install-WindowsFeature -Name Windows-Defender”.

For third-party anti-virus, install per anti-virus instructions and disable Windows Defender.

Open "PowerShell".

Enter "Uninstall-WindowsFeature -Name Windows-Defender”.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205851"></a>
## V-205851 — Windows Server 2019 must have a host-based intrusion detection and prevention service installed.

Source rule: `SV-205851r1186378_rule` / `WN19-00-000120`; severity: CAT II.

Implementation: `endpoint_2019`. Approved agent deployment/service checks exist; product selection and independent proof of HIDS/HIPS function need an integration.

### Official check

````text
Determine if there is a HIDS and HIPS on each server. 

A HIDS device is not required on a system that has the role as the Network Intrusion Device (NID). However, this exception needs to be documented with the information system security officer (ISSO).

If a HIDS and HIPS are not installed on the system, this is a finding.
````

### Official fix

````text
Install a HIDS and HIPS on each server.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205852"></a>
## V-205852 — Windows Server 2019 must have software certificate installation files removed.

Source rule: `SV-205852r991589_rule` / `WN19-00-000240`; severity: CAT II.

Implementation: `certificate_files_2019`. Privileged local-volume certificate-file scanning and hash-bound removals exist; inaccessible roots, unresolved links and unsupported volume access remain open. Remote links are never followed with the privileged token.

### Official check

````text
Search all drives for *.p12 and *.pfx files.

If any files with these extensions exist, this is a finding.

This does not apply to server-based applications that have a requirement for .p12 certificate files or Adobe PreFlight certificate files. Some applications create files with extensions of .p12 that are not certificate installation files. Removal of non-certificate installation files from systems is not required. These must be documented with the ISSO.
````

### Official fix

````text
Remove any certificate installation files (*.p12 and *.pfx) found on a system.

Note: This does not apply to server-based applications that have a requirement for .p12 certificate files or Adobe PreFlight certificate files.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205853"></a>
## V-205853 — Windows Server 2019 FTP servers must be configured to prevent anonymous logons.

Source rule: `SV-205853r991589_rule` / `WN19-00-000420`; severity: CAT II.

Implementation: `ftp_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
If FTP is not installed on the system, this is NA.

Open "Internet Information Services (IIS) Manager".

Select the server.

Double-click "FTP Authentication".

If the "Anonymous Authentication" status is "Enabled", this is a finding.
````

### Official fix

````text
Configure the FTP service to prevent anonymous logons.

Open "Internet Information Services (IIS) Manager".

Select the server.

Double-click "FTP Authentication".

Select "Anonymous Authentication".

Select "Disabled" under "Actions".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205854"></a>
## V-205854 — Windows Server 2019 FTP servers must be configured to prevent access to the system drive.

Source rule: `SV-205854r991589_rule` / `WN19-00-000430`; severity: CAT II.

Implementation: `ftp_2019`. Installed FTP ACL/backend exists; UNC/reparse-path storage variants need an approved backend and test.

### Official check

````text
If FTP is not installed on the system, this is NA.

Open "Internet Information Services (IIS) Manager".

Select "Sites" under the server name.

For any sites with a Binding that lists FTP, right-click the site and select "Explore".

If the site is not defined to a specific folder for shared FTP resources, this is a finding.

If the site includes any system areas such as root of the drive, Program Files, or Windows directories, this is a finding.
````

### Official fix

````text
Configure the FTP sites to allow access only to specific FTP shared resources. Do not allow access to other areas of the system.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205855"></a>
## V-205855 — Windows Server 2019 must have orphaned security identifiers (SIDs) removed from user rights.

Source rule: `SV-205855r991589_rule` / `WN19-00-000450`; severity: CAT II.

Implementation: `orphan_rights_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Review the effective User Rights setting in Local Group Policy Editor.
Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

Review each User Right listed for any unresolved SIDs to determine whether they are valid, such as due to being temporarily disconnected from the domain. (Unresolved SIDs have the format that begins with "*S-1-".)

If any unresolved SIDs exist and are not for currently valid accounts or groups, this is a finding.

For server core installations, run the following command:

Secedit /export /areas USER_RIGHTS /cfg c:\path\UserRights.txt

The results in the file identify user right assignments by SID instead of group name. Review the SIDs for unidentified ones. A list of typical SIDs \ Groups is below, search Microsoft for articles on well-known SIDs for others. 

If any unresolved SIDs exist and are not for currently valid accounts or groups, this is a finding.

SID - Group
S-1-5-11 - Authenticated Users
S-1-5-113 - Local account
S-1-5-114 - Local account and member of Administrators group
S-1-5-19 - Local Service
S-1-5-20 - Network Service
S-1-5-32-544 - Administrators
S-1-5-32-546 - Guests
S-1-5-6 - Service
S-1-5-9 - Enterprise Domain Controllers
S-1-5-domain-512 - Domain Admins
S-1-5-root domain-519 - Enterprise Admins
S-1-5-80-3139157870-2983391045-3678747466-658725712-1809340420 - NT Service\WdiServiceHost
````

### Official fix

````text
Remove any unresolved SIDs found in User Rights assignments and determined to not be for currently valid accounts or groups by removing the accounts or groups from the appropriate group policy.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205856"></a>
## V-205856 — Windows Server 2019 systems must have Unified Extensible Firmware Interface (UEFI) firmware and be configured to run in UEFI mode, not Legacy BIOS.

Source rule: `SV-205856r991589_rule` / `WN19-00-000460`; severity: CAT III.

Implementation: `firmware_2019`. Identity-bound Redfish backend exists for supported boot layouts; VM firmware and MBR-to-GPT/boot migration need a platform workflow.

### Official check

````text
Some older systems may not have UEFI firmware. This is currently a CAT III; it will be raised in severity at a future date when broad support of Windows hardware and firmware requirements are expected to be met. Devices that have UEFI firmware must run in "UEFI" mode.

Verify the system firmware is configured to run in "UEFI" mode, not "Legacy BIOS".

Run "System Information".

Under "System Summary", if "BIOS Mode" does not display "UEFI", this is a finding.
````

### Official fix

````text
Configure UEFI firmware to run in "UEFI" mode, not "Legacy BIOS" mode.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205857"></a>
## V-205857 — Windows Server 2019 must have Secure Boot enabled.

Source rule: `SV-205857r991589_rule` / `WN19-00-000470`; severity: CAT III.

Implementation: `firmware_2019`. Identity-bound Redfish backend exists; VM Secure Boot, key enrollment and provider-specific settings need a platform workflow.

### Official check

````text
Some older systems may not have UEFI firmware. This is currently a CAT III; it will be raised in severity at a future date when broad support of Windows hardware and firmware requirements are expected to be met. Devices that have UEFI firmware must have Secure Boot enabled.  

Run "System Information".

Under "System Summary", if "Secure Boot State" does not display "On", this is a finding.

On server core installations, run the following PowerShell command:

Confirm-SecureBootUEFI

If a value of "True" is not returned, this is a finding.
````

### Official fix

````text
Enable Secure Boot in the system firmware.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205858"></a>
## V-205858 — Windows Server 2019 Internet Protocol version 6 (IPv6) source routing must be configured to the highest protection level to prevent IP source routing.

Source rule: `SV-205858r991589_rule` / `WN19-CC-000030`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\

Value Name: DisableIPSourceRouting

Type: REG_DWORD
Value: 0x00000002 (2)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> "MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing)" to "Enabled" with "Highest protection, source routing is completely disabled" selected.

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205859"></a>
## V-205859 — Windows Server 2019 source routing must be configured to the highest protection level to prevent Internet Protocol (IP) source routing.

Source rule: `SV-205859r991589_rule` / `WN19-CC-000040`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\

Value Name: DisableIPSourceRouting

Value Type: REG_DWORD
Value: 0x00000002 (2)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> "MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing)" to "Enabled" with "Highest protection, source routing is completely disabled" selected.

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205860"></a>
## V-205860 — Windows Server 2019 must be configured to prevent Internet Control Message Protocol (ICMP) redirects from overriding Open Shortest Path First (OSPF)-generated routes.

Source rule: `SV-205860r991589_rule` / `WN19-CC-000050`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\

Value Name: EnableICMPRedirect

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> "MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes" to "Disabled".

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205861"></a>
## V-205861 — Windows Server 2019 insecure logons to an SMB server must be disabled.

Source rule: `SV-205861r991589_rule` / `WN19-CC-000070`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\

Value Name: AllowInsecureGuestAuth

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Network >> Lanman Workstation >> "Enable insecure guest logons" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205862"></a>
## V-205862 — Windows Server 2019 hardened Universal Naming Convention (UNC) paths must be defined to require mutual authentication and integrity for at least the \\*\SYSVOL and \\*\NETLOGON shares.

Source rule: `SV-205862r991589_rule` / `WN19-CC-000080`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This requirement is applicable to domain-joined systems. For standalone or nondomain-joined systems, this is NA.

If the following registry values do not exist or are not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths\

Value Name: \\*\NETLOGON
Value Type: REG_SZ
Value: RequireMutualAuthentication=1, RequireIntegrity=1

Value Name: \\*\SYSVOL
Value Type: REG_SZ
Value: RequireMutualAuthentication=1, RequireIntegrity=1

Additional entries would not be a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Network >> Network Provider >> "Hardened UNC Paths" to "Enabled" with at least the following configured in "Hardened UNC Paths" (click the "Show" button to display):

Value Name: \\*\SYSVOL
Value: RequireMutualAuthentication=1, RequireIntegrity=1

Value Name: \\*\NETLOGON
Value: RequireMutualAuthentication=1, RequireIntegrity=1
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205863"></a>
## V-205863 — Windows Server 2019 must be configured to enable Remote host allows delegation of non-exportable credentials.

Source rule: `SV-205863r991589_rule` / `WN19-CC-000100`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\

Value Name: AllowProtectedCreds

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Credentials Delegation >> "Remote host allows delegation of non-exportable credentials" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205864"></a>
## V-205864 — Windows Server 2019 virtualization-based security must be enabled with the platform security level configured to Secure Boot or Secure Boot with DMA Protection.

Source rule: `SV-205864r991589_rule` / `WN19-CC-000110`; severity: CAT II.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
For standalone or nondomain-joined systems, this is NA.

Open "PowerShell" with elevated privileges (run as administrator).

Enter the following:

"Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard"

If "RequiredSecurityProperties" does not include a value of "2" indicating "Secure Boot" (e.g., "{1, 2}"), this is a finding.

If "Secure Boot and DMA Protection" is configured, "3" will also be displayed in the results (e.g., "{1, 2, 3}").

If "VirtualizationBasedSecurityStatus" is not a value of "2" indicating "Running", this is a finding.

Alternately:

Run "System Information".

Under "System Summary", verify the following:

If "Virtualization based security" does not display "Running", this is a finding.

If "Virtualization based Required security Properties" does not display "Base Virtualization Support, Secure Boot", this is a finding.

If "Secure Boot and DMA Protection" is configured, "DMA Protection" will also be displayed (e.g., "Base Virtualization Support, Secure Boot, DMA Protection").

The policy settings referenced in the Fix section will configure the following registry values. However, due to hardware requirements, the registry values alone do not ensure proper function.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\

Value Name: EnableVirtualizationBasedSecurity
Value Type: REG_DWORD
Value: 0x00000001 (1)

Value Name: RequirePlatformSecurityFeatures
Value Type: REG_DWORD
Value: 0x00000001 (1) (Secure Boot only) or 0x00000003 (3) (Secure Boot and DMA Protection)

A Microsoft TechNet article on Credential Guard, including system requirement details, can be found at the following link:

https://technet.microsoft.com/itpro/windows/keep-secure/credential-guard
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Device Guard >> "Turn On Virtualization Based Security" to "Enabled" with "Secure Boot" or "Secure Boot and DMA Protection" selected.

A Microsoft TechNet article on Credential Guard, including system requirement details, can be found at the following link:

https://technet.microsoft.com/itpro/windows/keep-secure/credential-guard
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205865"></a>
## V-205865 — Windows Server 2019 Early Launch Antimalware, Boot-Start Driver Initialization Policy must prevent boot drivers identified as bad.

Source rule: `SV-205865r991589_rule` / `WN19-CC-000130`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for Early Launch Antimalware - Boot-Start Driver Initialization policy to enforce "Good, unknown and bad but critical" (preventing "bad").

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0x00000007 (7)", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Policies\EarlyLaunch\

Value Name: DriverLoadPolicy

Value Type: REG_DWORD
Value: 0x00000001 (1), 0x00000003 (3), or 0x00000008 (8) (or if the Value Name does not exist)

Possible values for this setting are:
8 - Good only
1 - Good and unknown
3 - Good, unknown and bad but critical
7 - All (which includes "bad" and would be a finding)
````

### Official fix

````text
The default behavior is for Early Launch Antimalware - Boot-Start Driver Initialization policy to enforce "Good, unknown and bad but critical" (preventing "bad").

If this needs to be corrected or a more secure setting is desired, configure the policy value for Computer Configuration >> Administrative Templates >> System >> Early Launch Antimalware >> "Boot-Start Driver Initialization Policy" to "Not Configured" or "Enabled" with any option other than "All" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205866"></a>
## V-205866 — Windows Server 2019 group policy objects must be reprocessed even if they have not changed.

Source rule: `SV-205866r1135352_rule` / `WN19-CC-000140`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This requirement is not applicable for Domain Controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\

Value Name: NoGPOListChanges

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Group Policy >> "Configure registry policy processing" to "Enabled" with the option "Process even if the Group Policy objects have not changed" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205867"></a>
## V-205867 — Windows Server 2019 users must be prompted to authenticate when the system wakes from sleep (on battery).

Source rule: `SV-205867r991589_rule` / `WN19-CC-000180`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\

Value Name: DCSettingIndex

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Power Management >> Sleep Settings >> "Require a password when a computer wakes (on battery)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205868"></a>
## V-205868 — Windows Server 2019 users must be prompted to authenticate when the system wakes from sleep (plugged in).

Source rule: `SV-205868r991589_rule` / `WN19-CC-000190`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\

Value Name: ACSettingIndex

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Power Management >> Sleep Settings >> "Require a password when a computer wakes (plugged in)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205869"></a>
## V-205869 — Windows Server 2019 Telemetry must be configured to Security or Basic.

Source rule: `SV-205869r991589_rule` / `WN19-CC-000250`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DataCollection\

Value Name: AllowTelemetry

Type: REG_DWORD
Value: 0x00000000 (0) (Security), 0x00000001 (1) (Basic)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Data Collection >> "Allow Telemetry" to "Enabled" with "0 - Security [Enterprise Only]" or "1 - Basic" selected in "Options".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205870"></a>
## V-205870 — Windows Server 2019 Windows Update must not obtain updates from other PCs on the Internet.

Source rule: `SV-205870r991589_rule` / `WN19-CC-000260`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\

Value Name: DODownloadMode

Value Type: REG_DWORD
Value: 0x00000000 (0) - No peering (HTTP Only)
0x00000001 (1) - Peers on same NAT only (LAN)
0x00000002 (2) - Local Network / Private group peering (Group)
0x00000063 (99) - Simple download mode, no peering (Simple)
0x00000064 (100) - Bypass mode, Delivery Optimization not used (Bypass)

A value of 0x00000003 (3), Internet, is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Delivery Optimization >> "Download Mode" to "Enabled" with any option except "Internet" selected.

Acceptable selections include:

Bypass (100)
Group (2)
HTTP only (0)
LAN (1)
Simple (99)
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205871"></a>
## V-205871 — Windows Server 2019 Turning off File Explorer heap termination on corruption must be disabled.

Source rule: `SV-205871r991589_rule` / `WN19-CC-000320`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for File Explorer heap termination on corruption to be enabled.

If the registry Value Name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoHeapTerminationOnCorruption

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for File Explorer heap termination on corruption to be disabled.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> "Turn off heap termination on corruption" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205872"></a>
## V-205872 — Windows Server 2019 File Explorer shell protocol must run in protected mode.

Source rule: `SV-205872r991589_rule` / `WN19-CC-000330`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for shell protected mode to be turned on for File Explorer.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\

Value Name: PreXPSP2ShellProtocolBehavior

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for shell protected mode to be turned on for File Explorer.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> "Turn off shell protocol protected mode" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205873"></a>
## V-205873 — Windows Server 2019 must prevent attachments from being downloaded from RSS feeds.

Source rule: `SV-205873r991589_rule` / `WN19-CC-000390`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\

Value Name: DisableEnclosureDownload

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> RSS Feeds >> "Prevent downloading of enclosures" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205874"></a>
## V-205874 — Windows Server 2019 users must be notified if a web-based program attempts to install software.

Source rule: `SV-205874r991589_rule` / `WN19-CC-000440`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
The default behavior is for Internet Explorer to warn users and select whether to allow or refuse installation when a web-based program attempts to install software on the system.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: SafeForScripting

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for Internet Explorer to warn users and select whether to allow or refuse installation when a web-based program attempts to install software on the system.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> "Prevent Internet Explorer security prompt for Windows Installer scripts" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205875"></a>
## V-205875 — Windows Server 2019 directory data (outside the root DSE) of a non-public directory must be configured to prevent anonymous access.

Source rule: `SV-205875r991589_rule` / `WN19-DC-000150`; severity: CAT I.

Implementation: `ldap_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

Open "Command Prompt" (not elevated).

Run "ldp.exe".

From the "Connection menu", select "Bind".

Clear the User, Password, and Domain fields.

Select "Simple bind" for the Bind type and click "OK".

Confirmation of anonymous access will be displayed at the end:

res = ldap_simple_bind_s
Authenticated as: 'NT AUTHORITY\ANONYMOUS LOGON'

From the "Browse" menu, select "Search".

In the Search dialog, enter the DN of the domain naming context (generally something like "dc=disaost,dc=mil") in the Base DN field.

Clear the Attributes field and select "Run".

Error messages should display related to Bind and user not authenticated.

If attribute data is displayed, anonymous access is enabled to the domain naming context and this is a finding.

The following network controls allow the finding severity to be downgraded to a CAT II since these measures lower the risk associated with anonymous access.

Network hardware ports at the site are subject to 802.1x authentication or MAC address restrictions. 

Premise firewall or host restrictions prevent access to ports 389, 636, 3268, and 3269 from client hosts not explicitly identified by domain (.mil) or IP address.
````

### Official fix

````text
Configure directory data (outside the root DSE) of a non-public directory to prevent anonymous access.

For AD, there are multiple configuration items that could enable anonymous access.

Changing the access permissions on the domain naming context object (from the secure defaults) could enable anonymous access. If the check procedures indicate this is the cause, the process that was used to change the permissions should be reversed. This could have been through the Windows Support Tools ADSI Edit console (adsiedit.msc).

The dsHeuristics option is used. This is addressed in check V-8555 in the AD Forest STIG.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205876"></a>
## V-205876 — Windows Server 2019 domain controllers must be configured to allow reset of machine account passwords.

Source rule: `SV-205876r991589_rule` / `WN19-DC-000330`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. It is NA for other systems.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RefusePasswordChange

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain controller: Refuse machine account password changes" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205877"></a>
## V-205877 — The password for the krbtgt account on a domain must be reset at least every 180 days.

Source rule: `SV-205877r991589_rule` / `WN19-DC-000430`; severity: CAT II.

Implementation: `krbtgt_2019`. Protected PDC directory state coordinates two explicit reset phases across controllers, verifies writable-DC replication and ticket timing, and preserves interrupted reset intent; native multi-DC qualification remains pending.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

Manual sequence: confirm writable-DC ownership and healthy replication; record the existing PasswordLastSet and incident/change context; use a reviewed Microsoft-supported reset procedure; verify first-reset replication on all applicable DCs; observe the approved ticket/replication interval; perform the second reset; independently verify replication and authentication. RODC krbtgt accounts need their own approved procedure. Record both reset events. No reset occurs without explicit allow_disruptive, phase and approval inputs; unavailable live fixtures remain unqualified.

### Official check

````text
This requirement is applicable to domain controllers; it is NA for other systems. 

Open "Windows PowerShell".

Enter "Get-ADUser krbtgt -Property PasswordLastSet".

If the "PasswordLastSet" date is more than 180 days old, this is a finding.
````

### Official fix

````text
Reset the password for the krbtgt account a least every 180 days. The password must be changed twice to effectively remove the password history. Changing once, waiting for replication to complete and changing again reduces the risk of issues. Changing twice in rapid succession forces clients to reauthenticate (including application services) but is desired if a compromise is suspected.

PowerShell scripts are available to accomplish this such as at the following link:

https://docs.microsoft.com/en-us/answers/questions/97108/resetting-the-krbtgt-account-password-in-a-domain.html

All scripts should be tested.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" in the "View" menu if not previously selected.

Select the "Users" node.

Right-click on the krbtgt account and select "Reset password".

Enter a password that meets password complexity requirements.

Clear the "User must change password at next logon" check box.

The system will automatically change this to a system-generated complex password.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205906"></a>
## V-205906 — Windows Server 2019 must limit the caching of logon credentials to four or less on domain-joined member servers.

Source rule: `SV-205906r991589_rule` / `WN19-MS-000050`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\

Value Name:  CachedLogonsCount

Value Type:  REG_SZ
Value:  4 (or less)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Interactive Logon: Number of previous logons to cache (in case Domain Controller is not available)" to "4" logons or less.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205907"></a>
## V-205907 — Windows Server 2019 must be running Credential Guard on domain-joined member servers.

Source rule: `SV-205907r991589_rule` / `WN19-MS-000140`; severity: CAT I.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
For domain controllers and standalone or nondomain-joined systems, this is NA.

Open "PowerShell" with elevated privileges (run as administrator).

Enter the following:

"Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard"

If "SecurityServicesRunning" does not include a value of "1" (e.g., "{1, 2}"), this is a finding.

Alternately:

Run "System Information".

Under "System Summary", verify the following:

If "Device Guard Security Services Running" does not list "Credential Guard", this is a finding.

The policy settings referenced in the Fix section will configure the following registry value. However, due to hardware requirements, the registry value alone does not ensure proper function.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DeviceGuard\

Value Name: LsaCfgFlags
Value Type: REG_DWORD
Value: 0x00000001 (1) (Enabled with UEFI lock)

A Microsoft article on Credential Guard system requirement can be found at the following link:

https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-requirements
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Device Guard >> "Turn On Virtualization Based Security" to "Enabled" with "Enabled with UEFI lock" selected for "Credential Guard Configuration".

A Microsoft article on Credential Guard system requirement can be found at the following link:

https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-requirements

Severity Override Guidance: The AO can allow the severity override if they have reviewed the overall protection provided to the affected servers that are not capable of complying with the Credential Guard requirement. Items that should be reviewed/considered for compliance or mitigation for non-Credential Guard compliance are:

The use of Microsoft Local Administrator Password Solution (LAPS) or similar products to control different local administrative passwords for all affected servers. This is to include a strict password change requirement (60 days or less).
….
Strict separation of roles and duties. Server administrator credentials cannot be used on Windows 10 desktop to administer it. Documentation of all exceptions should be supplied.
….
Use of a Privileged Access Workstation (PAW) and adherence to the Clean Source principle for administering affected servers. 
….
Boundary Protection that is currently in place to protect from vulnerabilities in the network/servers.
….
Windows Defender rule block credential stealing from LSASS.exe is applied.  This rule can only be applied if Windows Defender is in use.
….
The overall number of vulnerabilities that are unmitigated on the network/servers.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205908"></a>
## V-205908 — Windows Server 2019 must prevent local accounts with blank passwords from being used from the network.

Source rule: `SV-205908r991589_rule` / `WN19-SO-000020`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: LimitBlankPasswordUse

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Accounts: Limit local account use of blank passwords to console logon only" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205909"></a>
## V-205909 — Windows Server 2019 built-in administrator account must be renamed.

Source rule: `SV-205909r991589_rule` / `WN19-SO-000030`; severity: CAT II.

Implementation: `rename_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Rename administrator account" is not set to a value other than "Administrator", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "NewAdministratorName" is not something other than "Administrator" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Accounts: Rename administrator account" to a name other than "Administrator".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205910"></a>
## V-205910 — Windows Server 2019 built-in guest account must be renamed.

Source rule: `SV-205910r991589_rule` / `WN19-SO-000040`; severity: CAT II.

Implementation: `rename_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Rename guest account" is not set to a value other than "Guest", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "NewGuestName" is not something other than "Guest" in the file, this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Accounts: Rename guest account" to a name other than "Guest".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205911"></a>
## V-205911 — Windows Server 2019 maximum age for machine account passwords must be configured to 30 days or less.

Source rule: `SV-205911r991589_rule` / `WN19-SO-000100`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This is the default configuration for this setting (30 days).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: MaximumPasswordAge

Value Type: REG_DWORD
Value: 0x0000001e (30) (or less, but not 0)
````

### Official fix

````text
This is the default configuration for this setting (30 days).

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Domain member: Maximum machine account password age" to "30" or less (excluding "0", which is unacceptable).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205912"></a>
## V-205912 — Windows Server 2019 Smart Card removal option must be configured to Force Logoff or Lock Workstation.

Source rule: `SV-205912r991589_rule` / `WN19-SO-000150`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\
 
Value Name: scremoveoption

Value Type: REG_SZ
Value: 1 (Lock Workstation) or 2 (Force Logoff)

If configuring this on servers causes issues, such as terminating users' remote sessions, and the organization has a policy in place that any other sessions on the servers, such as administrative console logons, are manually locked or logged off when unattended or not in use, this would be acceptable. This must be documented with the ISSO.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Interactive logon: Smart card removal behavior" to "Lock Workstation" or "Force Logoff".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205913"></a>
## V-205913 — Windows Server 2019 must not allow anonymous SID/Name translation.

Source rule: `SV-205913r991589_rule` / `WN19-SO-000210`; severity: CAT I.

Implementation: `account_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Network access: Allow anonymous SID/Name translation" is not set to "Disabled", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Allow anonymous SID/Name translation" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205914"></a>
## V-205914 — Windows Server 2019 must not allow anonymous enumeration of Security Account Manager (SAM) accounts.

Source rule: `SV-205914r991589_rule` / `WN19-SO-000220`; severity: CAT I.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictAnonymousSAM

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Do not allow anonymous enumeration of SAM accounts" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205915"></a>
## V-205915 — Windows Server 2019 must be configured to prevent anonymous users from having the same permissions as the Everyone group.

Source rule: `SV-205915r991589_rule` / `WN19-SO-000240`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: EveryoneIncludesAnonymous

Value Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network access: Let Everyone permissions apply to anonymous users" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205916"></a>
## V-205916 — Windows Server 2019 services using Local System that use Negotiate when reverting to NTLM authentication must use the computer identity instead of authenticating anonymously.

Source rule: `SV-205916r991589_rule` / `WN19-SO-000260`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\

Value Name: UseMachineId

Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Allow Local System to use computer identity for NTLM" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205917"></a>
## V-205917 — Windows Server 2019 must prevent NTLM from falling back to a Null session.

Source rule: `SV-205917r991589_rule` / `WN19-SO-000270`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\MSV1_0\

Value Name: allownullsessionfallback

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Allow LocalSystem NULL session fallback" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205918"></a>
## V-205918 — Windows Server 2019 must prevent PKU2U authentication using online identities.

Source rule: `SV-205918r991589_rule` / `WN19-SO-000280`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\pku2u\

Value Name: AllowOnlineID

Type: REG_DWORD
Value: 0x00000000 (0)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Allow PKU2U authentication requests to this computer to use online identities" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205919"></a>
## V-205919 — Windows Server 2019 LAN Manager authentication level must be configured to send NTLMv2 response only and to refuse LM and NTLM.

Source rule: `SV-205919r991589_rule` / `WN19-SO-000310`; severity: CAT I.

Implementation: `registry`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: LmCompatibilityLevel

Value Type: REG_DWORD
Value: 0x00000005 (5)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205920"></a>
## V-205920 — Windows Server 2019 must be configured to at least negotiate signing for LDAP client signing.

Source rule: `SV-205920r991589_rule` / `WN19-SO-000320`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LDAP\

Value Name: LDAPClientIntegrity

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: LDAP client signing requirements" to "Negotiate signing" at a minimum.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205921"></a>
## V-205921 — Windows Server 2019 session security for NTLM SSP-based clients must be configured to require NTLMv2 session security and 128-bit encryption.

Source rule: `SV-205921r991589_rule` / `WN19-SO-000330`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\

Value Name: NTLMMinClientSec

Value Type: REG_DWORD
Value: 0x20080000 (537395200)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Minimum session security for NTLM SSP based (including secure RPC) clients" to "Require NTLMv2 session security" and "Require 128-bit encryption" (all options selected).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205922"></a>
## V-205922 — Windows Server 2019 session security for NTLM SSP-based servers must be configured to require NTLMv2 session security and 128-bit encryption.

Source rule: `SV-205922r991589_rule` / `WN19-SO-000340`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\

Value Name: NTLMMinServerSec

Value Type: REG_DWORD
Value: 0x20080000 (537395200)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "Network security: Minimum session security for NTLM SSP based (including secure RPC) servers" to "Require NTLMv2 session security" and "Require 128-bit encryption" (all options selected).
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205923"></a>
## V-205923 — Windows Server 2019 default permissions of global system objects must be strengthened.

Source rule: `SV-205923r991589_rule` / `WN19-SO-000370`; severity: CAT III.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Session Manager\

Value Name: ProtectionMode

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> "System objects: Strengthen default permissions of internal system objects (e.g., Symbolic Links)" to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205924"></a>
## V-205924 — Windows Server 2019 must preserve zone information when saving attachments.

Source rule: `SV-205924r991589_rule` / `WN19-UC-000010`; severity: CAT II.

Implementation: `zone_2019`. Supply reviewed typed configuration/evidence for this source-specific backend; do not use placeholders as compliance evidence.

### Official check

````text
The default behavior is for Windows to mark file attachments with their zone information.

If the registry Value Name below does not exist, this is not a finding.

If it exists and is configured with a value of "2", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_CURRENT_USER
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments\

Value Name: SaveZoneInformation

Value Type: REG_DWORD
Value: 0x00000002 (2) (or if the Value Name does not exist)
````

### Official fix

````text
The default behavior is for Windows to mark file attachments with their zone information.

If this needs to be corrected, configure the policy value for User Configuration >> Administrative Templates >> Windows Components >> Attachment Manager >> "Do not preserve zone information in file attachments" to "Not Configured" or "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-205925"></a>
## V-205925 — Windows Server 2019 must disable automatically signing in the last interactive user after a system-initiated restart.

Source rule: `SV-205925r991591_rule` / `WN19-CC-000450`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify the registry value below. If it does not exist or is not configured as specified, this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: DisableAutomaticRestartSignOn

Value Type: REG_DWORD
Value: 0x00000001 (1)
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Logon Options >> "Sign-in last interactive user automatically after a system-initiated restart" to "Disabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-214936"></a>
## V-214936 — Windows Server 2019 must have a host-based firewall installed and enabled.

Source rule: `SV-214936r991589_rule` / `WN19-00-000280`; severity: CAT II.

Implementation: `firewall`. Approve a deployment window and verify management access before enabling this guarded control; native and domain qualification remain separate requirements.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Determine if a host-based firewall is installed and enabled on the system.

If a host-based firewall is not installed and enabled on the system, this is a finding.

The configuration requirements will be determined by the applicable firewall STIG.
````

### Official fix

````text
Install and enable a host-based firewall on the system.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-257503"></a>
## V-257503 — Windows Server 2019 must have PowerShell Transcription enabled.

Source rule: `SV-257503r958420_rule` / `WN19-CC-000530`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\

Value Name: EnableTranscripting

Value Type: REG_DWORD
Value: 1
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows PowerShell >> "Turn on PowerShell Transcription" to "Enabled".

Specify the Transcript output directory to point to a Central Log Server or another secure location to prevent user access.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-271428"></a>
## V-271428 — Windows Server 2019 must be configured for certificate-based authentication for domain controllers.

Source rule: `SV-271428r1137691_rule` / `WN19-DC-000391`; severity: CAT II.

Implementation: `registry`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. This is not applicable for member servers.

If the following registry value does not exist or is not configured as specified, this is a finding:
Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: SYSTEM\CurrentControlSet\Services\Kdc
 
Value Name: StrongCertificateBindingEnforcement
 
Value Type: REG_DWORD
Value: 0x00000001 (1) or 0x00000002 (2)
````

### Official fix

````text
Configure the registry value.
Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: SYSTEM\CurrentControlSet\Services\Kdc
 
Value Name: StrongCertificateBindingEnforcement
 
Value Type: REG_DWORD
Value: 0x00000001 (1) or 0x00000002 (2)
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-271429"></a>
## V-271429 — Windows Server 2019 must be configured for named-based strong mappings for certificates.

Source rule: `SV-271429r1137691_rule` / `WN19-DC-000401`; severity: CAT II.

Implementation: `registry`. The literal 2019 registry-enablement check is implemented; effective KDC policy, approved mapping definitions and target ADMX/domain behavior need PKI review and domain qualification. This does not certify end-to-end certificate authentication.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
This applies to domain controllers. This is not applicable for member servers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".
Or
Using the registry, check HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters, Key: UseStrongNameMatches.                      
Or
Using GPRESULT, check the applicable GPO for "Allow name-based strong mappings for certificates".

Navigate to Local Computer Policy >> Computer Configuration >> Administrative Template >> System >> KDC >> Allow name-based strong mappings for certificates.

If "Allow name-based strong mappings for certificates" is not "Enabled", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Administrative Template >> System >> KDC >> Allow name-based strong mappings for certificates to "Enabled".
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278934"></a>
## V-278934 — Windows Server 2019 must be configured to audit file system failures.

Source rule: `SV-278934r1135330_rule` / `WN19-AU-000581`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit File System auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit File System.

If "Audit File System" is not set to "Failure", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit File System" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278935"></a>
## V-278935 — Windows Server 2019 must be configured to audit file system successes.

Source rule: `SV-278935r1135333_rule` / `WN19-AU-000582`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit File System auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit File System. 

If "Audit File System" is not set to "Success", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit File System" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278936"></a>
## V-278936 — Windows Server 2019 must be configured to audit handle manipulation failures.

Source rule: `SV-278936r1135336_rule` / `WN19-AU-000583`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Handle Manipulation auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Handle Manipulation. 

If "Audit Handle Manipulation" is not set to "Failure", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Handle Manipulation" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278937"></a>
## V-278937 — Windows Server 2019 must be configured to audit handle manipulation successes.

Source rule: `SV-278937r1135339_rule` / `WN19-AU-000584`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Handle Manipulation auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Handle Manipulation. 

If "Audit Handle Manipulation" is not set to "Success", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Handle Manipulation" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278938"></a>
## V-278938 — Windows Server 2019 must be configured to audit registry failures.

Source rule: `SV-278938r1135342_rule` / `WN19-AU-000585`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Registry auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Registry. 

If "Audit Registry" is not set to "Failure", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Registry" with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278939"></a>
## V-278939 — Windows Server 2019 must be configured to audit registry successes.

Source rule: `SV-278939r1135345_rule` / `WN19-AU-000586`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Registry auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Registry. 

If "Audit Registry" is not set to "Success", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Registry" with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278940"></a>
## V-278940 — Windows Server 2019 must be configured to audit sensitive privilege use successes.

Source rule: `SV-278940r1141922_rule` / `WN19-AU-000587`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Sensitive Privilege Use auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use. 

If "Audit Sensitive Privilege Use" is not set to "Success", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Success" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

<a id="v-278941"></a>
## V-278941 — Windows Server 2019 must be configured to audit sensitive privilege use failures.

Source rule: `SV-278941r1141925_rule` / `WN19-AU-000588`; severity: CAT II.

Implementation: `audit_policy`. Native handler exists; source variants and mutation behavior require matching execution evidence.

Domain evidence: **PENDING CONTEXT QUALIFICATION**. Focused native fixtures do not establish every domain/DC or winning-domain-GPO behavior. For machine policies, configure the approved winning domain GPO and verify effective values after policy refresh; a local registry/template write alone does not qualify GPO persistence. Obtain the correct disposable 2019 member/DC context; retain read-back, check-mode, idempotence, replication/ownership evidence and recovery results before closure.

### Official check

````text
Verify that Audit Sensitive Privilege Use auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use. 

If "Audit Sensitive Privilege Use" is not set to "Failure", this is a finding.
````

### Official fix

````text
Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Failure" selected.
````

Evidence to retain: observed configuration before/after, the independent read-back result, source applicability/exception justification, and the change/approval reference. Missing external inputs or unavailable domain fixtures remain open; they are not passes.

