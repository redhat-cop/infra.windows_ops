# Windows Server 2022 V2R11 manual responsibilities and exact procedures

This guide is specific to the 277-rule Windows Server 2022 V2R11 benchmark. Automatable Windows actions have native handlers. Human authorization, account/data classification, certificate issuance and physical equipment work remain explicit below. Missing inputs or fixtures do not mean the rule cannot be automated and do not count as compliance.

For every rule: obtain the stated authority inputs, run its 2022 automation path on a matching fixture/host, perform the human/physical steps where listed, then retain independent evidence from the official check. Do not treat a MANUAL, FAIL, ERROR or untested domain path as PASS.

Approved input examples and operating boundaries: [automation-inputs.md](automation-inputs.md).

<a id="v-254238"></a>
## V-254238 — Windows Server 2022 users with Administrative privileges must have separate accounts for administrative duties and normal operational tasks.

Official identity: `SV-254238r991589_rule` / `WN22-00-000010`. Severity: CAT II.

Automation: [`identity_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/identity_2022.yml).

**Human/physical responsibilities and operating inputs:** Account owners identify actual people, duties and application-sharing exceptions. The ISSO approves necessary shared application access, mitigation and monitoring. Machine identity creation/removal, recursive privilege discovery and separation checks are automated.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Verify each user with administrative privileges has been assigned a unique administrative account separate from their standard user account. 

If users with administrative privileges do not have separate accounts for administrative functions and standard user functions, this is a finding.

### Official remediation

Ensure each user with administrative privileges has a separate account for user duties and one for privileged duties.

<a id="v-254239"></a>
## V-254239 — Windows Server 2022 passwords for the built-in Administrator account must be changed at least every 180 days.

Official identity: `SV-254239r1260014_rule` / `WN22-00-000020`. Severity: CAT II.

Automation: [`passwords_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/passwords_2022.yml).

**Human/physical responsibilities and operating inputs:** Owners classify application accounts, supply departure events and approve credential dependency coordination and Vault secrets. Forest administrators authorize LAPS schema, OU self-permissions and recovery delegation; the member policy, operational checks and local/domain password changes are automated. Retain secret-free SID/version/PasswordLastSet receipts, never a plaintext password-length assertion. Review the actual organizational 14-character application-password policy; Windows-service dependencies can be selected by exact SID-bound service names for automatic credential updates, while external application owners coordinate their own credential consumers.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

If there are no enabled local Administrator accounts, this is Not Applicable.

Review the password last set date for the enabled local Administrator account.

On the stand alone or domain-joined server:

Open "PowerShell".

Enter "Get-LocalUser | Where-Object {$_.SID -like "*500"} | ForEach-Object ($_.PasswordLastSet){"$($_.Name) password is: $([int]((Get-Date) - $_.PasswordLastSet).TotalDays) days old"}".

If the "PasswordLastSet" date is greater than "180" days old for the local Administrator account for administering the computer, this is a finding.

Verify LAPS is configured and operational.

If the system is a stand alone member server, the LAPS portion of this requirement is Not Applicable.

Navigate to Local Computer Policy >> Computer Configuration >> Administrative Templates >> System >> LAPS >> Password Settings >> Set to enabled. Password Complexity, large letters + small letters + numbers + special, Password Length 14, Password Age 180. If not configured as shown, this is a finding.

Verify LAPS Operational logs >> Event Viewer >> Applications and Services Logs >> Microsoft >> Windows >> LAPS >> Operational. Verify LAPS policy process is completing. If it is not, this is a finding.

### Official remediation

Change the enabled local Administrator account password at least every 180 days. Windows LAPS, must be used on domain-joined member servers to accomplish this for the builtin Admnistrator account. The AO still has the overall authority to use another equivalent capability to accomplish the check.

More information is available at:
https://techcommunity.microsoft.com/t5/windows-it-pro-blog/by-popular-demand-windows-laps-available-now/ba-p/3788747
https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview#windows-laps-supported-platforms-and-azure-ad-laps-preview-status

<a id="v-254240"></a>
## V-254240 — Windows Server 2022 administrative accounts must not be used with applications that access the internet, such as web browsers, or with potential internet sources, such as email.

Official identity: `SV-254240r1210253_rule` / `WN22-00-000030`. Severity: CAT I.

Automation: [`applocker_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/applocker_2022.yml).

**Human/physical responsibilities and operating inputs:** The policy owner defines authorized software, applications reaching public networks and specific local-administration exceptions. Publish and review that organizational policy with ISSO/AO approval. Approve the pinned application policy and allow/deny cases. Windows policy deployment, effective enforcement and actual hash-bound administrator denials are automated; V-254240 retains human policy/usage review.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Determine whether organization policy, at a minimum, prohibits administrative accounts from using applications that access the internet or other public-facing networks. These applications include web browsers or applications with potential internet sources, such as email, except as necessary for local service administration.

The policy must define specific exceptions for local service administration. These exceptions may include HTTP(S)-based tools that are used for the administration of the local system, services, or attached devices.

Determine whether the organization uses technical means, such as allow listing via AppLocker or Software Restriction Policies (SRPs), to prevent administrative accounts' use of browsers and email applications. 

Note: Allow list tools facilitate defining rules that explicitly permit approved applications to run while blocking all others by default.

Administrative accounts that do not have technical restrictions to applications that access public-facing networks must be documented and approved by the information system security officer (ISSO) or AO.

If administrative access to applications that access public-facing networks is not blocked by technical means (except as approved by the AO), this is a finding.

### Official remediation

Establish a policy, at minimum, to prohibit administrative accounts from using applications that access public-facing networks or the internet, such as web browsers, or applications with potential internet sources, such as email. 

Ensure the policy is enforced by technical means, such as allow listing via AppLocker or SRPs.

Document any exceptions to technical enforcement with the ISSO.

<a id="v-254241"></a>
## V-254241 — Windows Server 2022 members of the Backup Operators group must have separate accounts for backup duties and normal operational tasks.

Official identity: `SV-254241r991589_rule` / `WN22-00-000040`. Severity: CAT II.

Automation: [`identity_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/identity_2022.yml).

**Human/physical responsibilities and operating inputs:** Account owners identify actual people, duties and application-sharing exceptions. The ISSO approves necessary shared application access, mitigation and monitoring. Machine identity creation/removal, recursive privilege discovery and separation checks are automated.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

If no accounts are members of the Backup Operators group, this is NA.

Verify users with accounts in the Backup Operators group have a separate user account for backup functions and for performing normal user tasks.

If users with accounts in the Backup Operators group do not have separate accounts for backup functions and standard user functions, this is a finding.

### Official remediation

Ensure each member of the Backup Operators group has separate accounts for backup functions and standard user functions.

<a id="v-254242"></a>
## V-254242 — Windows Server 2022 manually managed application account passwords must be at least 14 characters in length.

Official identity: `SV-254242r1051087_rule` / `WN22-00-000050`. Severity: CAT II.

Automation: [`passwords_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/passwords_2022.yml).

**Human/physical responsibilities and operating inputs:** Owners classify application accounts, supply departure events and approve credential dependency coordination and Vault secrets. Forest administrators authorize LAPS schema, OU self-permissions and recovery delegation; the member policy, operational checks and local/domain password changes are automated. Retain secret-free SID/version/PasswordLastSet receipts, never a plaintext password-length assertion. Review the actual organizational 14-character application-password policy; Windows-service dependencies can be selected by exact SID-bound service names for automatic credential updates, while external application owners coordinate their own credential consumers.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Determine if manually managed application/service accounts exist. If none exist, this is NA.

Verify the organization has a policy to ensure passwords for manually managed application/service accounts are at least 14 characters in length.

If such a policy does not exist or has not been implemented, this is a finding.

### Official remediation

Establish a policy that requires application/service account passwords that are manually managed to be at least 14 characters in length. Ensure the policy is enforced.

<a id="v-254243"></a>
## V-254243 — Windows Server 2022 manually managed application account passwords must be changed at least annually or when a system administrator with knowledge of the password leaves the organization.

Official identity: `SV-254243r991589_rule` / `WN22-00-000060`. Severity: CAT II.

Automation: [`passwords_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/passwords_2022.yml).

**Human/physical responsibilities and operating inputs:** Owners classify application accounts, supply departure events and approve credential dependency coordination and Vault secrets. Forest administrators authorize LAPS schema, OU self-permissions and recovery delegation; the member policy, operational checks and local/domain password changes are automated. Retain secret-free SID/version/PasswordLastSet receipts, never a plaintext password-length assertion. Review the actual organizational 14-character application-password policy; Windows-service dependencies can be selected by exact SID-bound service names for automatic credential updates, while external application owners coordinate their own credential consumers.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Change passwords for manually managed application/service accounts at least annually or when an administrator with knowledge of the password leaves the organization.

It is recommended that system-managed service accounts be used whenever possible.

<a id="v-254244"></a>
## V-254244 — Windows Server 2022 shared user accounts must not be permitted.

Official identity: `SV-254244r958482_rule` / `WN22-00-000070`. Severity: CAT II.

Automation: [`identity_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/identity_2022.yml).

**Human/physical responsibilities and operating inputs:** Account owners identify actual people, duties and application-sharing exceptions. The ISSO approves necessary shared application access, mitigation and monitoring. Machine identity creation/removal, recursive privilege discovery and separation checks are automated.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Determine whether any shared accounts exist. If no shared accounts exist, this is NA.

Shared accounts, such as required by an application, may be approved by the organization. This must be documented with the Information System Security Officer (ISSO). Documentation must include the reason for the account, who has access to the account, and how the risk of using the shared account is mitigated to include monitoring account activity.

If unapproved shared accounts exist, this is a finding.

### Official remediation

Remove unapproved shared accounts from the system.

Document required shared accounts with the ISSO. Documentation must include the reason for the account, who has access to the account, and how the risk of using the shared account is mitigated to include monitoring account activity.

<a id="v-254245"></a>
## V-254245 — Windows Server 2022 must employ a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

Official identity: `SV-254245r958808_rule` / `WN22-00-000080`. Severity: CAT II.

Automation: [`applocker_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/applocker_2022.yml).

**Human/physical responsibilities and operating inputs:** The policy owner defines authorized software, applications reaching public networks and specific local-administration exceptions. Publish and review that organizational policy with ISSO/AO approval. Approve the pinned application policy and allow/deny cases. Windows policy deployment, effective enforcement and actual hash-bound administrator denials are automated; V-254240 retains human policy/usage review.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the operating system employs a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

If an application allowlisting program is not in use on the system, this is a finding.

Configuration of allowlisting applications will vary by the program.

AppLocker is an allowlisting application built in to Windows Server. A deny-by-default implementation is initiated by enabling any AppLocker rules within a category, only allowing what is specified by defined rules.

If AppLocker is used, perform the following to view the configuration of AppLocker:

Open "PowerShell".

If the AppLocker PowerShell module has not been imported previously, execute the following first:

Import-Module AppLocker

Execute the following command, substituting [c:\temp\file.xml] with a location and file name appropriate for the system:

Get-AppLockerPolicy -Effective -XML > c:\temp\file.xml

This will produce an xml file with the effective settings that can be viewed in a browser or opened in a program such as Excel for review.

Implementation guidance for AppLocker is available at the following link:

https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/applocker-policies-deployment-guide

### Official remediation

Configure an application allowlisting program to employ a deny-all, permit-by-exception policy to allow the execution of authorized software programs.

Configuration of allowlisting applications will vary by the program. AppLocker is an allowlisting application built in to Windows Server.

If AppLocker is used, it is configured through group policy in Computer Configuration >> Windows Settings >> Security Settings >> Application Control Policies >> AppLocker.

Implementation guidance for AppLocker is available at the following link:

https://docs.microsoft.com/en-us/windows/security/threat-protection/windows-defender-application-control/applocker/applocker-policies-deployment-guide

<a id="v-254246"></a>
## V-254246 — Windows Server 2022 systems must have a Trusted Platform Module (TPM) enabled and ready for use.

Official identity: `SV-254246r1210256_rule` / `WN22-00-000090`. Severity: CAT II.

Automation: [`tpm`](../../../../../roles/windows_manage_stig/tasks/2022/checks/tpm.yml).

**Human/physical responsibilities and operating inputs:** Existing source-compatible TPM initialization and explicitly enabled reboot are automated. Qualified hardware/virtualization personnel provision absent TPM 2.0 hardware, fulfill physical-presence/clearing requirements, and handle recovery-key/firmware custody. No TPM is cleared by this role.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the system has a TPM and it is ready for use.

Run "tpm.msc".

Review the sections in the center pane.

"Status" must indicate it has been configured with a message such as "The TPM is ready for use" or "The TPM is on and ownership has been taken".

TPM Manufacturer Information - Specific Version = 2.0

If a TPM is not found or is not ready for use, this is a finding.

### Official remediation

Ensure systems have a TPM that is configured for use. (Version 2.0 supports Credential Guard.)

The TPM must be enabled in the firmware.

Run "tpm.msc" for configuration options in Windows.

<a id="v-254247"></a>
## V-254247 — Windows Server 2022 must be maintained at a supported servicing level.

Official identity: `SV-254247r1260017_rule` / `WN22-00-000100`. Severity: CAT II.

Automation: [`support_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/support_2022.yml).

**Human/physical responsibilities and operating inputs:** The platform owner schedules supported servicing/upgrade, validates Microsoft support dates and approves any justified patch delay. Actual 2022 build/edition and published extended-support expiration are checked automatically; the role does not silently replace the OS while auditing it.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

1. Determine the system's OS version:
a. Open "Command Prompt".
b. Run "winver.exe". The "About Windows" dialog box will display the system’s version and OS build. For example, "Microsoft Windows Server Version 21H2 (Build 20348.5499)". 
c. Record the numbers for the system.

2. Determine Microsoft's support stance for Windows 2022: 
As of this writing, the published guidance (at  https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022) states that Mainstream Support ends on 10/14/2026 and Extended Support ends on 10/15/2031. Visit the site to determine the latest support date guidance.

3. Determine Microsoft's latest available Windows 2022 OS version and Security Patch:
a. Access Microsoft’s Lifecycle & Build History website at https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info. 
b. Review the Windows 2022 table (under heading of "Windows Server release history"). To view the table, expand heading of "Windows Server 2022 (OS build 20348)". 
c. Compare the system’s OS build and KB # with those listed to determine how many (if any) newer patches are available for the system’s OS version. It is strongly recommended that the latest security patch be installed, unless there is a valid operational reason to delay installing it.

If the end-of-support date (which includes the "Extended End Date") for the system’s OS version is a past date, this is a finding.

Note: Preview versions must not be used in a production environment.

### Official remediation

Ensure the system is at Version 21H2 (Build 20348.xxx) or greater. 
Determine if the end-of-support date for the system’s OS build is a past date. 
If the end-of-support date for the system’s OS build is in the past, perform an update to an OS build whose end-of-support date is a future date.

<a id="v-254248"></a>
## V-254248 — Windows Server 2022 must use an antivirus program.

Official identity: `SV-254248r991589_rule` / `WN22-00-000110`. Severity: CAT II.

Automation: [`antivirus`](../../../../../roles/windows_manage_stig/tasks/2022/checks/antivirus.yml).

**Human/physical responsibilities and operating inputs:** The security authority approves the antivirus product and deployment artifacts. Provider-specific licensing/enrollment credentials come from Vault. Native Defender and approved external installation/start/read-back are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify an antivirus solution is installed on the system. The antivirus solution may be bundled with an approved host-based security solution.

If there is no antivirus solution installed on the system, this is a finding.

Verify if Microsoft Defender antivirus is in use or enabled:

Open "PowerShell".

Enter "get-service | where {$_.DisplayName -Like "*Defender*"} | Select Status,DisplayName"

Verify if third-party antivirus is in use or enabled:

Open "PowerShell".

Enter "get-service | where {$_.DisplayName -Like "*mcafee*"} | Select Status,DisplayName

Enter "get-service | where {$_.DisplayName -Like "*symantec*"} | Select Status,DisplayName

### Official remediation

If no antivirus software is in use, install Microsoft Defender or third-party antivirus.

Open "PowerShell".

Enter "Install-WindowsFeature -Name Windows-Defender".

For third-party antivirus, install per antivirus instructions and disable Windows Defender.

Open "PowerShell".

Enter "Uninstall-WindowsFeature -Name Windows-Defender".

<a id="v-254249"></a>
## V-254249 — Windows Server 2022 must have a host-based intrusion detection and prevention service installed.

Official identity: `SV-254249r1186387_rule` / `WN22-00-000120`. Severity: CAT II.

Automation: [`endpoint_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/endpoint_2022.yml).

**Human/physical responsibilities and operating inputs:** The security authority selects an approved product and attests HIDS/HIPS capabilities; an installed NID replaces HIDS only with the source-required ISSO documentation. Supply the approved installer and actual service/driver binary identities. Deployment, service activation and binary/running-state inspection are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Determine if there is a HIDS and HIPS on each server. 

A HIDS device is not required on a system that has the role as the Network Intrusion Device (NID). However, this exception needs to be documented with the information system security officer (ISSO).

If a HIDS and HIPS are not installed on the system, this is a finding.

### Official remediation

Install a HIDS and HIPS on each server.

<a id="v-254250"></a>
## V-254250 — Windows Server 2022 local volumes must use a format that supports NTFS attributes.

Official identity: `SV-254250r1137691_rule` / `WN22-00-000130`. Severity: CAT I.

Automation: [`volumes_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/volumes_2022.yml).

**Human/physical responsibilities and operating inputs:** The data owner approves a recoverable backup, downtime and any deletion of retained data. Physical media replacement and decisions about data retention require that owner. Approved FAT/FAT32 conversion and explicitly approved disposal/reformatting of nonboot data volumes are automated. Inaccessible or unknown local-volume scope remains unresolved.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "Computer Management".

Select "Disk Management" under "Storage".

For each local volume, if the file system does not indicate "NTFS", this is a finding.

"ReFS" (resilient file system) is also acceptable and is not a finding.
CSV ( Cluster Shared Volumes) is not a finding.

This does not apply to system partitions such the Recovery and EFI System Partition.

### Official remediation

Format volumes to use NTFS, ReFS, or CSVFS.

<a id="v-254251"></a>
## V-254251 — Windows Server 2022 permissions for the system drive root directory (usually C:\) must conform to minimum requirements.

Official identity: `SV-254251r1260020_rule` / `WN22-00-000140`. Severity: CAT II.

Automation: [`filesystem_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/filesystem_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN22-SO-000240).

Review the permissions for the system drive's root directory (usually C:\). Nonprivileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions except where noted as defaults. Individual accounts must not be used to assign permissions.

If permissions are not as restrictive as the default permissions listed below, this is a finding.

Viewing in File Explorer:

1. View the Properties of the system drive's root directory.
2. Select the "Security" tab, and then click "Advanced".

Default permissions:
C:\
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

SYSTEM - Full control - This folder, subfolders, and files
Administrators - Full control - This folder, subfolders, and files
Users - Read & execute - This folder, subfolders, and files
Users - Create folders/append data - This folder and subfolders  (Note: "Authenticated Users" is acceptable)
Users - Create files/write data - Subfolders only  (Note: "Authenticated Users" is acceptable)
CREATOR OWNER - Full Control - Subfolders and files only

Alternately, use icacls:

1. Open "Command Prompt (Admin)".
2. Enter "icacls" followed by the directory:

"icacls c:\"

The following results must be displayed:

c:\
NT AUTHORITY\SYSTEM:(OI)(CI)(F)
BUILTIN\Administrators:(OI)(CI)(F)
BUILTIN\Users:(OI)(CI)(RX)
BUILTIN\Users:(CI)(AD)
BUILTIN\Users:(CI)(IO)(WD)
*NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)
*NT AUTHORITY\Authenticated Users:(AD)
CREATOR OWNER:(OI)(CI)(IO)(F)
**Mandatory Label\High Mandatory Level:(OI)(NP)(IO)(NW)
Successfully processed 1 files; Failed processing 0 files

* - Some system's configurations managed via a CSP (e.g. via Azure) may display minor differences (more restrictive) for Users or Authenticated Users.
** - Mandatory Label is part of the system access control list (SACL) and may not display for some (nonstandard) implementations.

### Official remediation

Maintain the default permissions for the system drive's root directory and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN22-SO-000240).

Default Permissions
C:\
Type - "Allow" for all
Inherited from - "None" for all

Principal - Access - Applies to

SYSTEM - Full control - This folder, subfolders, and files
Administrators - Full control - This folder, subfolders, and files
Users - Read & execute - This folder, subfolders, and files
Users - Create folders/append data - This folder and subfolders (or Authenticated Users)
Users - Create files/write data - Subfolders only (or Authenticated Users)
CREATOR OWNER - Full Control - Subfolders and files only

<a id="v-254252"></a>
## V-254252 — Windows Server 2022 permissions for program file directories must conform to minimum requirements.

Official identity: `SV-254252r958702_rule` / `WN22-00-000150`. Severity: CAT II.

Automation: [`filesystem_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/filesystem_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN22-SO-000240).

Review the permissions for the program file directories (Program Files and Program Files [x86]). Nonprivileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions. Individual accounts must not be used to assign permissions.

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

The following results must be displayed for each when entered:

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

### Official remediation

Maintain the default permissions for the program file directories and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN22-SO-000240).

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

<a id="v-254253"></a>
## V-254253 — Windows Server 2022 permissions for the Windows installation directory must conform to minimum requirements.

Official identity: `SV-254253r958702_rule` / `WN22-00-000160`. Severity: CAT II.

Automation: [`filesystem_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/filesystem_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default permissions are adequate when the Security Option "Network access: Let Everyone permissions apply to anonymous users" is set to "Disabled" (WN22-SO-000240).

Review the permissions for the Windows installation directory (usually C:\Windows). Nonprivileged groups such as Users or Authenticated Users must not have greater than "Read & execute" permissions. Individual accounts must not be used to assign permissions.

If permissions are not as restrictive as the default permissions listed below, this is a finding:

Viewing in File Explorer:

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

The following results must be displayed for each when entered:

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

### Official remediation

Maintain the default file ACLs and configure the Security Option "Network access: Let Everyone permissions apply to anonymous users" to "Disabled" (WN22-SO-000240).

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

<a id="v-254254"></a>
## V-254254 — Windows Server 2022 default permissions for the HKEY_LOCAL_MACHINE registry hive must be maintained.

Official identity: `SV-254254r1210473_rule` / `WN22-00-000170`. Severity: CAT II.

Automation: [`registry_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve any source-permitted additional application/operational principals and retain the responsibility review. Registry ownership, DACL enumeration and bounded excessive-right removal are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Review the registry permissions for the keys of the HKEY_LOCAL_MACHINE hive noted below.

If any nonprivileged groups such as Everyone, Users, or Authenticated Users have greater than Read permission, this is a finding.

If permissions are not as restrictive as the default permissions listed below, this is a finding:

Note: “Authenticated Users” is default on Domain Controllers, and “Users” is default on member servers and stand-alone servers. Revise expected response based on the system context.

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
CREATOR OWNER - Full Control - This key and Subkeys
ALL APPLICATION PACKAGES - Read - This key and subkeys
Server Operators - Read - This Key and subkeys (Domain controllers only)

Other examples under the noted keys may also be sampled. There may be some instances in which nonprivileged groups have greater than Read permission.

Microsoft has given Read permission to the SOFTWARE and SYSTEM registry keys in Windows Server 2022 to the following SID. This is currently not a finding.
S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681

If the defaults have not been changed, these are not a finding.

### Official remediation

Maintain the default permissions for the HKEY_LOCAL_MACHINE registry hive.

The default permissions of the higher-level keys are noted below.

Note: “Authenticated Users” is default on Domain Controllers, and “Users” is default on member servers and stand-alone servers. Revise expected response based on the system context.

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
CREATOR OWNER - Full Control - This key and subkeys
ALL APPLICATION PACKAGES - Read - This key and subkeys
Server Operators - Read - This Key and subkeys (Domain controllers only)

Microsoft has also given Read permission to the SOFTWARE and SYSTEM registry keys in Windows Server 2022 to the following SID:
S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681

<a id="v-254255"></a>
## V-254255 — Windows Server 2022 nonadministrative accounts or groups must only have print permissions on printer shares.

Official identity: `SV-254255r1137691_rule` / `WN22-00-000180`. Severity: CAT III.

Automation: [`printers_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/printers_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve any additional printer administrators and their responsibilities. The role inventories actual shared queues and reconciles excessive standard-user rights. A stopped Spooler is checked against stored shared-queue configuration; configured but unreadable queues require printer-owner maintenance and verification.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the permissions on shared printers to restrict standard users to only have Print permissions.

<a id="v-254256"></a>
## V-254256 — Windows Server 2022 outdated or unused accounts must be removed or disabled.

Official identity: `SV-254256r1260022_rule` / `WN22-00-000190`. Severity: CAT II.

Automation: [`lifecycle_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/lifecycle_2022.yml).

**Human/physical responsibilities and operating inputs:** Personnel and account owners provide account purpose, issue/crisis/departure dates and ISSO retention approvals. Machine age/state evaluation and approved local/domain account disabling are automated. The machine cannot determine whether a real crisis ended.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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
For example: User1 10/31/2025 5:49:56 AM True

Review the list of accounts returned by the above queries to determine the finding validity for each account reported.

Exclude the following accounts:

- Built-in administrator account (Renamed, SID ending in 500)
- Built-in guest account (Renamed, Disabled, SID ending in 501)
- Application accounts

If any enabled accounts have not been logged on to within the past 35 days, this is a finding.

Inactive accounts that have been reviewed and deemed to be required must be documented with the Information System Security Officer (ISSO).

### Official remediation

Regularly review accounts to determine if they are still active. Remove or disable accounts that have not been used in the last 35 days.

<a id="v-254257"></a>
## V-254257 — Windows Server 2022 accounts must require passwords.

Official identity: `SV-254257r958482_rule` / `WN22-00-000200`. Severity: CAT II.

Automation: [`account_flags`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_flags.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure all enabled accounts to require passwords.

The password required flag can be set by entering the following on a command line: "Net user [username] /passwordreq:yes", substituting [username] with the name of the user account.

<a id="v-254258"></a>
## V-254258 — Windows Server 2022 passwords must be configured to expire.

Official identity: `SV-254258r1051089_rule` / `WN22-00-000210`. Severity: CAT II.

Automation: [`account_flags`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_flags.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure all enabled user account passwords to expire.

Uncheck "Password never expires" for all enabled user accounts in Active Directory Users and Computers for domain accounts and Users in Computer Management for member servers and standalone or nondomain-joined systems. Document any exceptions with the  information system security officer (ISSO).

<a id="v-254259"></a>
## V-254259 — Windows Server 2022 system files must be monitored for unauthorized changes.

Official identity: `SV-254259r958794_rule` / `WN22-00-000220`. Severity: CAT II.

Automation: [`fim_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/fim_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve the complete critical-file scope and the initial known-good baseline. Investigate each unexpected change and authorize baseline replacement only after incident/change review. Protected worker deployment, scheduled hashing and actual change evidence are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Determine whether the system is monitored for unauthorized changes to system files (e.g., *.exe, *.bat, *.com, *.cmd, and *.dll) against a baseline on a weekly basis.

If system files are not monitored for unauthorized changes, this is a finding.

An approved and properly configured solution will contain both a list of baselines that includes all system file locations and a file comparison task that is scheduled to run at least weekly.

### Official remediation

Monitor the system for unauthorized changes to system files (e.g., *.exe, *.bat, *.com, *.cmd, and *.dll) against a baseline on a weekly basis. This can be done with the use of various monitoring tools.

<a id="v-254260"></a>
## V-254260 — Windows Server 2022 nonsystem-created file shares must limit access to groups that require it.

Official identity: `SV-254260r1137695_rule` / `WN22-00-000230`. Severity: CAT II.

Automation: [`shares_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/shares_2022.yml).

**Human/physical responsibilities and operating inputs:** Data owners identify the exact shares and SID/right limits required for each business function. The role verifies and reconciles actual share and filesystem permissions. Approving access necessity remains an owner decision.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If only system-created shares such as "ADMIN$", "C$", and "IPC$" exist on the system, this is NA. (System-created shares will display a message that it has been shared for administrative purposes when "Properties" is selected.)

Run "Computer Management".

Navigate to System Tools >> Shared Folders >> Shares.

Right-click any nonsystem-created shares.

Select "Properties".

Select the "Share Permissions" tab.

If the file shares have not been configured to restrict permissions to the specific groups or accounts that require access, this is a finding.

Select the "Security" tab.

If the permissions have not been configured to restrict permissions to the specific groups or accounts that require access, this is a finding.

### Official remediation

If a nonsystem-created share is required on a system, configure the share and NTFS permissions to limit access to the specific groups or accounts that require it.

Remove any unnecessary nonsystem-created shares.

<a id="v-254261"></a>
## V-254261 — Windows Server 2022 must have software certificate installation files removed.

Official identity: `SV-254261r1210262_rule` / `WN22-00-000240`. Severity: CAT II.

Automation: [`certificate_files_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/certificate_files_2022.yml).

**Human/physical responsibilities and operating inputs:** The owner/ISSO determines whether a .p12 file is required or is a noncertificate application file and documents the source-permitted exception. Select exact path/hash identities for deletion; .pfx has no blanket exception. Local-volume scanning, hash verification and approved deletion are automated. Investigate every denied/unresolved location; do not count an incomplete scan as clean.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Search all drives for *.p12 and *.pfx files.

If any files with these extensions exist, this is a finding.

This does not apply to server-based applications that have a requirement for .p12 or .pfx certificate files. Some applications create files with extensions of .p12 or .pfx that are not certificate installation files. Removal of noncertificate installation files from systems is not required. These must be documented with the information system security officer (ISSO).

### Official remediation

Remove any certificate installation files (*.p12 and *.pfx) found on a system.

Note: This does not apply to server-based applications that have a requirement for .p12 or .pfx certificate files.

<a id="v-254262"></a>
## V-254262 — Windows Server 2022 systems requiring data-at-rest protections must employ cryptographic mechanisms to prevent unauthorized disclosure and modification of the information at rest.

Official identity: `SV-254262r1210265_rule` / `WN22-00-000250`. Severity: CAT I.

Automation: [`bitlocker_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/bitlocker_2022.yml).

**Human/physical responsibilities and operating inputs:** The data owner classifies all persistent data and approves source-permitted physical/external-encryption exceptions. Recovery personnel approve escrow readers, an off-host recoverable key and maintenance. Actual encryption assessment, native feature installation, guarded encryption/resume and approved temporary drive-letter handling are automated. Physical recovery, external appliance/hypervisor assurance and deciding to destroy/recover data require the owner.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify systems that require additional protections due to factors such as inadequate physical protection or sensitivity of the data employ encryption to protect the confidentiality and integrity of all information at rest.

Note: If there is a documented and approved reason to omit data-at-rest encryption at the operating system level, such as encryption provided by a hypervisor or a disk storage array in a virtualized environment, this requirement is not applicable.

If there is no evidence that persistent user-generated data and operating system-specific configuration data are encrypted, this is a finding.

### Official remediation

Configure systems that require data-at-rest protections to employ encryption to protect the confidentiality and integrity of all persistent user-generated data and operating system-specific configuration data.

The encryption method implemented must use FIPS-compliant algorithms.

<a id="v-254263"></a>
## V-254263 — Windows Server 2022 must implement protection methods such as TLS, encrypted VPNs, or IPsec if the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process.

Official identity: `SV-254263r958912_rule` / `WN22-00-000260`. Severity: CAT II.

Automation: [`transport_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/transport_2022.yml).

**Human/physical responsibilities and operating inputs:** The data owner identifies confidentiality/integrity needs and the complete data-flow inventory, including every hop. Approve endpoint authentication/trust material. SMB encryption and exact Windows IPsec flow enforcement are automated; actual encrypted SAs are inspected. Application owners exercise representative transfers and external appliance owners configure their own protected boundaries.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process, verify protection methods such as TLS, encrypted VPNs, or IPsec have been implemented.

If protection methods have not been implemented, this is a finding.

### Official remediation

Configure protection methods such as TLS, encrypted VPNs, or IPsec when the data owner has a strict requirement for ensuring data integrity and confidentiality is maintained at every step of the data transfer and handling process.

<a id="v-254264"></a>
## V-254264 — Windows Server 2022 must have the roles and features required by the system documented.

Official identity: `SV-254264r1186389_rule` / `WN22-00-000270`. Severity: CAT II.

Automation: [`features_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/features_2022.yml).

**Human/physical responsibilities and operating inputs:** The system owner decides and documents the server business function and necessary Windows features, including dependencies/management tools. Native feature inventory, the requirements document and approved unnecessary-feature removal are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Required roles and features will vary based on the function of the individual system.

Roles and features specifically required to be disabled per the STIG are identified in separate requirements.

If the organization has not documented the roles and features required for the system(s), this is a finding.

The PowerShell command "Get-WindowsFeature | Where-Object {$_. installstate -eq "Installed"} | Format-List Displayname, Name, Featuretype" will list all roles and features with an "Installed" state.

### Official remediation

Document the roles and features required for the system to operate. Uninstall any that are not required.

<a id="v-254265"></a>
## V-254265 — Windows Server 2022 must have a host-based firewall installed and enabled.

Official identity: `SV-254265r991589_rule` / `WN22-00-000280`. Severity: CAT II.

Automation: [`firewall`](../../../../../roles/windows_manage_stig/tasks/2022/checks/firewall.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual Windows configuration: the role reconciles the service and every effective firewall profile. Any source exception requires its actual authority decision and review; it is never inferred from a stopped service.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Determine if a host-based firewall is installed and enabled on the system.

If a host-based firewall is not installed and enabled on the system, this is a finding.

The configuration requirements will be determined by the applicable firewall STIG.

### Official remediation

Install and enable a host-based firewall on the system.

<a id="v-254267"></a>
## V-254267 — Windows Server 2022 must automatically remove or disable temporary user accounts after 72 hours.

Official identity: `SV-254267r1256686_rule` / `WN22-00-000300`. Severity: CAT II.

Automation: [`lifecycle_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/lifecycle_2022.yml).

**Human/physical responsibilities and operating inputs:** Personnel and account owners provide account purpose, issue/crisis/departure dates and ISSO retention approvals. Machine age/state evaluation and approved local/domain account disabling are automated. The machine cannot determine whether a real crisis ended.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure temporary user accounts to automatically expire within 72 hours.

Domain accounts can be configured with an account expiration date, under "Account" properties.

Local accounts can be configured to expire with the command "Net user [username] /expires:[mm/dd/yyyy]", where [username] is the name of the temporary user account.

Delete any temporary user accounts that are no longer necessary.

<a id="v-254268"></a>
## V-254268 — Windows Server 2022 must automatically remove or disable emergency accounts after the crisis is resolved or within 72 hours.

Official identity: `SV-254268r958508_rule` / `WN22-00-000310`. Severity: CAT II.

Automation: [`lifecycle_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/lifecycle_2022.yml).

**Human/physical responsibilities and operating inputs:** Personnel and account owners provide account purpose, issue/crisis/departure dates and ISSO retention approvals. Machine age/state evaluation and approved local/domain account disabling are automated. The machine cannot determine whether a real crisis ended.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Remove emergency administrator accounts after a crisis has been resolved or configure the accounts to automatically expire within 72 hours.

Domain accounts can be configured with an account expiration date, under "Account" properties.

Local accounts can be configured to expire with the command "Net user [username] /expires:[mm/dd/yyyy]", where [username] is the name of the temporary user account.

<a id="v-254269"></a>
## V-254269 — Windows Server 2022 must not have the Fax Server role installed.

Official identity: `SV-254269r958478_rule` / `WN22-00-000320`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Fax".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "Fax Server" role.

Start "Server Manager".

Select the server with the role.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Fax Server" on the "Roles" page.

Click "Next" and "Remove" as prompted.

<a id="v-254270"></a>
## V-254270 — Windows Server 2022 must not have the Microsoft FTP service installed unless required by the organization.

Official identity: `SV-254270r958480_rule` / `WN22-00-000330`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the server has the role of an FTP server, this is NA.

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Web-Ftp-Service".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

If the system has the role of an FTP server, this must be documented with the Information System Security Officer (ISSO).

### Official remediation

Uninstall the "FTP Server" role.

Start "Server Manager".

Select the server with the role.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "FTP Server" under "Web Server (IIS)" on the "Roles" page.

Click "Next" and "Remove" as prompted.

<a id="v-254271"></a>
## V-254271 — Windows Server 2022 must not have the Peer Name Resolution Protocol installed.

Official identity: `SV-254271r958478_rule` / `WN22-00-000340`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq PNRP".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "Peer Name Resolution Protocol" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Peer Name Resolution Protocol" on the "Features" page.

Click "Next" and "Remove" as prompted.

<a id="v-254272"></a>
## V-254272 — Windows Server 2022 must not have Simple TCP/IP Services installed.

Official identity: `SV-254272r958478_rule` / `WN22-00-000350`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Simple-TCPIP".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "Simple TCP/IP Services" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Simple TCP/IP Services" on the "Features" page.

Click "Next" and "Remove" as prompted.

<a id="v-254273"></a>
## V-254273 — Windows Server 2022 must not have the Telnet Client installed.

Official identity: `SV-254273r958480_rule` / `WN22-00-000360`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq Telnet-Client".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "Telnet Client" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Telnet Client" on the "Features" page.

Click "Next" and "Remove" as prompted.

<a id="v-254274"></a>
## V-254274 — Windows Server 2022 must not have the TFTP Client installed.

Official identity: `SV-254274r958478_rule` / `WN22-00-000370`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq TFTP-Client".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "TFTP Client" feature.

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "TFTP Client" on the "Features" page.

Click "Next" and "Remove" as prompted.

<a id="v-254275"></a>
## V-254275 — Windows Server 2022 must not the Server Message Block (SMB) v1 protocol installed.

Official identity: `SV-254275r958478_rule` / `WN22-00-000380`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Different methods are available to disable SMBv1 on Windows Server 2022. This is the preferred method, however if WN22-00-000390 and WN22-00-000400 are configured, this is NA.

Open "Windows PowerShell" with elevated privileges (run as administrator).

Enter "Get-WindowsFeature -Name FS-SMB1".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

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

<a id="v-254276"></a>
## V-254276 — Windows Server 2022 must have the Server Message Block (SMB) v1 protocol disabled on the SMB server.

Official identity: `SV-254276r958478_rule` / `WN22-00-000390`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Different methods are available to disable SMBv1 on Windows Server 2022, if WN22-00-000380 is configured, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\

Value Name: SMB1

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> Configure SMBv1 Server to "Disabled".

The system must be restarted for the change to take effect.

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and "SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254277"></a>
## V-254277 — Windows Server 2022 must have the Server Message Block (SMB) v1 protocol disabled on the SMB client.

Official identity: `SV-254277r958478_rule` / `WN22-00-000400`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Different methods are available to disable SMBv1 on Windows Server 2022, if WN22-00-000380 is configured, this is NA.

If the following registry value is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\mrxsmb10\

Value Name: Start

Type: REG_DWORD
Value: 0x00000004 (4)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> Configure SMBv1 client driver to "Enabled" with "Disable driver (recommended)" selected for "Configure MrxSmb10 driver".

The system must be restarted for the changes to take effect.

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and "SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254278"></a>
## V-254278 — Windows Server 2022 must not have Windows PowerShell 2.0 installed.

Official identity: `SV-254278r958478_rule` / `WN22-00-000410`. Severity: CAT II.

Automation: [`feature`](../../../../../roles/windows_manage_stig/tasks/2022/checks/feature.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Open "PowerShell".

Enter "Get-WindowsFeature | Where Name -eq PowerShell-v2".

If "Installed State" is "Installed", this is a finding.

An Installed State of "Available" or "Removed" is not a finding.

### Official remediation

Uninstall the "Windows PowerShell 2.0 Engine".

Start "Server Manager".

Select the server with the feature.

Scroll down to "ROLES AND FEATURES" in the right pane.

Select "Remove Roles and Features" from the drop-down "TASKS" list.

Select the appropriate server on the "Server Selection" page and click "Next".

Deselect "Windows PowerShell 2.0 Engine" under "Windows PowerShell" on the "Features" page.

Click "Next" and "Remove" as prompted.

<a id="v-254279"></a>
## V-254279 — Windows Server 2022 FTP servers must be configured to prevent anonymous logons.

Official identity: `SV-254279r991589_rule` / `WN22-00-000420`. Severity: CAT II.

Automation: [`ftp_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/ftp_2022.yml).

**Human/physical responsibilities and operating inputs:** The system owner decides whether FTP is required, approves the IIS FTP site/data scope, permitted identities and private-directory policy, and supplies any source-required exception. Unneeded native FTP features and supported site/permission reconciliation are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If FTP is not installed on the system, this is NA.

Open "Internet Information Services (IIS) Manager".

Select the server.

Double-click "FTP Authentication".

If the "Anonymous Authentication" status is "Enabled", this is a finding.

### Official remediation

Configure the FTP service to prevent anonymous logons.

Open "Internet Information Services (IIS) Manager".

Select the server.

Double-click "FTP Authentication".

Select "Anonymous Authentication".

Select "Disabled" under "Actions".

<a id="v-254280"></a>
## V-254280 — Windows Server 2022 FTP servers must be configured to prevent access to the system drive.

Official identity: `SV-254280r991589_rule` / `WN22-00-000430`. Severity: CAT II.

Automation: [`ftp_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/ftp_2022.yml).

**Human/physical responsibilities and operating inputs:** The system owner decides whether FTP is required, approves the IIS FTP site/data scope, permitted identities and private-directory policy, and supplies any source-required exception. Unneeded native FTP features and supported site/permission reconciliation are automated.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If FTP is not installed on the system, this is NA.

Open "Internet Information Services (IIS) Manager".

Select "Sites" under the server name.

For any sites with a Binding that lists FTP, right-click the site and select "Explore".

If the site is not defined to a specific folder for shared FTP resources, this is a finding.

If the site includes any system areas such as root of the drive, Program Files, or Windows directories, this is a finding.

### Official remediation

Configure the FTP sites to allow access only to specific FTP shared resources. Do not allow access to other areas of the system.

<a id="v-254281"></a>
## V-254281 — The Windows Server 2022 time service must synchronize with an appropriate DoW time source.

Official identity: `SV-254281r1256689_rule` / `WN22-00-000440`. Severity: CAT III.

Automation: [`time_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/time_2022.yml).

**Human/physical responsibilities and operating inputs:** The time authority identifies approved external time sources for standalone systems and the forest-root PDC. Native hierarchy/peer configuration and effective W32Time verification are automated.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Review the Windows time service configuration.

Open an elevated "Command Prompt" (run as administrator).

Enter "W32tm /query /configuration".

Domain-joined systems (excluding the domain controller with the PDC emulator role):

If the value for "Type" under "NTP Client" is not "NT5DS", this is a finding.

Other systems:

If systems are configured with a "Type" of "NTP", including standalone or nondomain-joined systems and the domain controller with the PDC Emulator role, and do not have a DoW time server defined for "NTPServer", this is a finding.

To determine the domain controller with the PDC Emulator role:

Open "PowerShell".

Enter "Get-ADDomain | FT PDCEmulator".

### Official remediation

Configure the system to synchronize time with an appropriate DoW time source.

Domain-joined systems use NT5DS to synchronize time from other systems in the domain by default.

If the system needs to be configured to an NTP server, configure the system to point to an authorized time server by setting the policy value for Computer Configuration >> Administrative Templates >> System >> Windows Time Service >> Time Providers. Change "Configure Windows NTP Client" to "Enabled", and configure the "NtpServer" field to point to an appropriate DoW time server.

The US Naval Observatory operates stratum 1 time servers, identified at https://www.cnmoc.usff.navy.mil/Our-Commands/United-States-Naval-Observatory/Precise-Time-Department/Network-Time-Protocol-NTP/. Time synchronization will occur through a hierarchy of time servers down to the local level. Clients and lower-level servers will synchronize with an authorized time server in the hierarchy.

<a id="v-254282"></a>
## V-254282 — Windows Server 2022 must have orphaned security identifiers (SIDs) removed from user rights.

Official identity: `SV-254282r991589_rule` / `WN22-00-000450`. Severity: CAT II.

Automation: [`orphan_rights_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/orphan_rights_2022.yml).

**Human/physical responsibilities and operating inputs:** The identity owner reviews unresolved SIDs and approves removal after validating trust/replication availability. Native assignment enumeration and expressly approved orphan-SID removal are automated; a transient lookup failure is not permission to remove a principal.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Review the effective User Rights setting in Local Group Policy Editor.
Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

Review each User Right listed for any unresolved SIDs to determine whether they are valid, such as due to being temporarily disconnected from the domain. (Unresolved SIDs have the format that begins with "*S-1-".)

If any unresolved SIDs exist and are not for currently valid accounts or groups, this is a finding.

For server core installations, run the following command:

Secedit /export /areas USER_RIGHTS /cfg c:\path\UserRights.txt

The results in the file identify user right assignments by SID instead of group name. Review the SIDs for unidentified ones. A list of typical SIDs \ Groups is below, search Microsoft for articles on well known SIDs for others. 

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

### Official remediation

Remove any unresolved SIDs found in User Rights assignments and determined to not be for currently valid accounts or groups by removing the accounts or groups from the appropriate group policy.

<a id="v-254283"></a>
## V-254283 — Windows Server 2022 systems must have Unified Extensible Firmware Interface (UEFI) firmware and be configured to run in UEFI mode, not Legacy BIOS.

Official identity: `SV-254283r991589_rule` / `WN22-00-000460`. Severity: CAT II.

Automation: [`firmware_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/firmware_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve platform identity, maintenance, recovery and remote-management credentials. The supported identity-bound Redfish path applies firmware settings and verifies actual boot state. Physical hardware installation, console-only firmware operations, key custody/enrollment and vendor-required migrations/rebuilds require qualified personnel and the matching platform procedure. Do not replace UEFI/TPM hardware evidence with a BIOS job acknowledgement.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Devices that have UEFI firmware must run in "UEFI" mode.

Verify the system firmware is configured to run in "UEFI" mode, not "Legacy BIOS".

Run "System Information".

Under "System Summary", if "BIOS Mode" does not display "UEFI", this is a finding.

### Official remediation

Configure UEFI firmware to run in "UEFI" mode, not "Legacy BIOS" mode.

<a id="v-254284"></a>
## V-254284 — Windows Server 2022 must have Secure Boot enabled.

Official identity: `SV-254284r991589_rule` / `WN22-00-000470`. Severity: CAT II.

Automation: [`firmware_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/firmware_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve platform identity, maintenance, recovery and remote-management credentials. The supported identity-bound Redfish path applies firmware settings and verifies actual boot state. Physical hardware installation, console-only firmware operations, key custody/enrollment and vendor-required migrations/rebuilds require qualified personnel and the matching platform procedure. Do not replace UEFI/TPM hardware evidence with a BIOS job acknowledgement.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Devices that have UEFI firmware must have Secure Boot enabled.

Run "System Information".

Under "System Summary", if "Secure Boot State" does not display "On", this is a finding.

On server core installations, run the following PowerShell command:

Confirm-SecureBootUEFI

If a value of "True" is not returned, this is a finding.

### Official remediation

Enable Secure Boot in the system firmware.

<a id="v-254285"></a>
## V-254285 — Windows Server 2022 account lockout duration must be configured to 15 minutes or greater.

Official identity: `SV-254285r958736_rule` / `WN22-AC-000010`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Account lockout duration" is less than "15" minutes (excluding "0"), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "LockoutDuration" is less than "15" (excluding "0") in the file, this is a finding.

Configuring this to "0", requiring an administrator to unlock the account, is more restrictive and is not a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> Account lockout duration to "15" minutes or greater.

A value of "0" is also acceptable, requiring an administrator to unlock the account.

<a id="v-254286"></a>
## V-254286 — Windows Server 2022 must have the number of allowed bad logon attempts configured to three or less.

Official identity: `SV-254286r958388_rule` / `WN22-AC-000020`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Account lockout threshold" is "0" or more than "3" attempts, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "LockoutBadCount" equals "0" or is greater than "3" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> Account lockout threshold to "3" or fewer invalid logon attempts (excluding "0", which is unacceptable).

<a id="v-254287"></a>
## V-254287 — Windows Server 2022 must have the period of time before the bad logon counter is reset configured to 15 minutes or greater.

Official identity: `SV-254287r958388_rule` / `WN22-AC-000030`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy.

If the "Reset account lockout counter after" value is less than "15" minutes, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "ResetLockoutCount" is less than "15" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Account Lockout Policy >> Reset account lockout counter after to at least "15" minutes.

<a id="v-254288"></a>
## V-254288 — Windows Server 2022 password history must be configured to 24 passwords remembered.

Official identity: `SV-254288r1256690_rule` / `WN22-AC-000040`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Enforce password history" is less than "24" passwords remembered, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "PasswordHistorySize" is less than "24" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> Enforce password history to "24" passwords remembered.

<a id="v-254289"></a>
## V-254289 — Windows Server 2022 maximum password age must be configured to 180 days or less.

Official identity: `SV-254289r1260025_rule` / `WN22-AC-000050`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Maximum password age" is greater than "180" days, this is a finding.

If the value is set to "0" (never expires), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MaximumPasswordAge" is greater than "180" or equal to "0" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> Maximum password age to "180" days or less (excluding "0", which is unacceptable).

<a id="v-254290"></a>
## V-254290 — Windows Server 2022 minimum password age must be configured to at least one day.

Official identity: `SV-254290r1051092_rule` / `WN22-AC-000060`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Minimum password age" is set to "0" days ("Password can be changed immediately"), this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MinimumPasswordAge" equals "0" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> Minimum password age to at least "1" day.

<a id="v-254291"></a>
## V-254291 — Windows Server 2022 minimum password length must be configured to 14 characters.

Official identity: `SV-254291r1051093_rule` / `WN22-AC-000070`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for the "Minimum password length," is less than "14" characters, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "MinimumPasswordLength" is less than "14" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> "Minimum password length" to "14" characters.

<a id="v-254292"></a>
## V-254292 — Windows Server 2022 must have the built-in Windows password complexity policy enabled.

Official identity: `SV-254292r1051094_rule` / `WN22-AC-000080`. Severity: CAT II.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Password must meet complexity requirements" is not set to "Enabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "PasswordComplexity" equals "0" in the file, this is a finding.

Note: If an external password filter is in use that enforces all four character types and requires this setting to be set to "Disabled", this would not be considered a finding. If this setting does not affect the use of an external password filter, it must be enabled for fallback purposes.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> Password must meet complexity requirements to "Enabled".

<a id="v-254293"></a>
## V-254293 — Windows Server 2022 reversible password encryption must be disabled.

Official identity: `SV-254293r1051095_rule` / `WN22-AC-000090`. Severity: CAT I.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy.

If the value for "Store passwords using reversible encryption" is not set to "Disabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "ClearTextPassword" equals "1" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Password Policy >> Store passwords using reversible encryption to "Disabled".

<a id="v-254294"></a>
## V-254294 — Windows Server 2022 audit records must be backed up to a different system or media than the system being audited.

Official identity: `SV-254294r958754_rule` / `WN22-AU-000010`. Severity: CAT II.

Automation: [`audit_archive_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_archive_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve the audit-retention/restore policy, complete channel scope, off-host destination, TLS and recovery credentials. Native scheduled EVTX export plus off-host PUT/GET/hash verification implements weekly backup. The HTTPS WEF adapter configures exact-source real-time delivery and independently checks destination events and fresh collector heartbeats. Review destination protection, legal retention and restore exercises with the audit owner.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Determine if a process to back up log data to a different system or media than the system being audited has been implemented.

If it has not, this is a finding.

### Official remediation

Establish and implement a process for backing up log data to another system or media other than the system being audited.

<a id="v-254295"></a>
## V-254295 — Windows Server 2022 must, at a minimum, offload audit records of interconnected systems in real time and offload standalone or nondomain-joined systems weekly.

Official identity: `SV-254295r959008_rule` / `WN22-AU-000020`. Severity: CAT II.

Automation: [`audit_archive_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_archive_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve the audit-retention/restore policy, complete channel scope, off-host destination, TLS and recovery credentials. Native scheduled EVTX export plus off-host PUT/GET/hash verification implements weekly backup. The HTTPS WEF adapter configures exact-source real-time delivery and independently checks destination events and fresh collector heartbeats. Review destination protection, legal retention and restore exercises with the audit owner.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Verify the audit records, at a minimum, are offloaded for interconnected systems in real time and offloaded for standalone or nondomain-joined systems weekly. 

If they are not, this is a finding.

### Official remediation

Configure the system to, at a minimum, offload audit records of interconnected systems in real time and offload standalone or nondomain-joined systems weekly.

<a id="v-254296"></a>
## V-254296 — Windows Server 2022 permissions for the Application event log must prevent access by nonprivileged accounts.

Official identity: `SV-254296r958434_rule` / `WN22-AU-000030`. Severity: CAT II.

Automation: [`event_file_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/event_file_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review any source-prescribed application dependency or additional privileged identity. The role discovers actual event-log file locations and applies the source file/directory access limits.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Navigate to the Application event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "Application.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

### Official remediation

Configure the permissions on the Application event log file (Application.evtx) to prevent access by nonprivileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".

<a id="v-254297"></a>
## V-254297 — Windows Server 2022 permissions for the Security event log must prevent access by nonprivileged accounts.

Official identity: `SV-254297r958434_rule` / `WN22-AU-000040`. Severity: CAT II.

Automation: [`event_file_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/event_file_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review any source-prescribed application dependency or additional privileged identity. The role discovers actual event-log file locations and applies the source file/directory access limits.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Navigate to the Security event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "Security.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

### Official remediation

Configure the permissions on the Security event log file (Security.evtx) to prevent access by nonprivileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".

<a id="v-254298"></a>
## V-254298 — Windows Server 2022 permissions for the System event log must prevent access by nonprivileged accounts.

Official identity: `SV-254298r958434_rule` / `WN22-AU-000050`. Severity: CAT II.

Automation: [`event_file_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/event_file_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review any source-prescribed application dependency or additional privileged identity. The role discovers actual event-log file locations and applies the source file/directory access limits.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Navigate to the System event log file.

The default location is the "%SystemRoot%\System32\winevt\Logs" folder. However, the logs may have been moved to another folder.

If the permissions for the "System.evtx" file are not as restrictive as the default permissions listed below, this is a finding:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

### Official remediation

Configure the permissions on the System event log file (System.evtx) to prevent access by nonprivileged accounts. The default permissions listed below satisfy this requirement:

Eventlog - Full Control
SYSTEM - Full Control
Administrators - Full Control

The default location is the "%SystemRoot%\System32\winevt\Logs" folder.

If the location of the logs has been changed, when adding Eventlog to the permissions, it must be entered as "NT Service\Eventlog".

<a id="v-254299"></a>
## V-254299 — Windows Server 2022 Event Viewer must be protected from unauthorized modification and deletion.

Official identity: `SV-254299r991558_rule` / `WN22-AU-000060`. Severity: CAT II.

Automation: [`event_file_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/event_file_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review any source-prescribed application dependency or additional privileged identity. The role discovers actual event-log file locations and applies the source file/directory access limits.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is not applicable for Windows Core Edition.

Navigate to "%SystemRoot%\System32".

View the permissions on "Eventvwr.exe".

If any groups or accounts other than TrustedInstaller have "Full control" or "Modify" permissions, this is a finding.

The default permissions below satisfy this requirement:

TrustedInstaller - Full Control
Administrators, SYSTEM, Users, ALL APPLICATION PACKAGES, ALL RESTRICTED APPLICATION PACKAGES - Read & Execute

### Official remediation

Configure the permissions on the "Eventvwr.exe" file to prevent modification by any groups or accounts other than TrustedInstaller. The default permissions listed below satisfy this requirement:

TrustedInstaller - Full Control
Administrators, SYSTEM, Users, ALL APPLICATION PACKAGES, ALL RESTRICTED APPLICATION PACKAGES - Read & Execute

The default location is the "%SystemRoot%\System32" folder.

<a id="v-254300"></a>
## V-254300 — Windows Server 2022 must be configured to audit Account Logon - Credential Validation successes.

Official identity: `SV-254300r991578_rule` / `WN22-AU-000070`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Logon >> Credential Validation - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Logon >> Audit Credential Validation with "Success" selected.

<a id="v-254301"></a>
## V-254301 — Windows Server 2022 must be configured to audit Account Logon - Credential Validation failures.

Official identity: `SV-254301r991578_rule` / `WN22-AU-000080`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Logon >> Credential Validation - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Logon >> Audit Credential Validation with "Failure" selected.

<a id="v-254302"></a>
## V-254302 — Windows Server 2022 must be configured to audit Account Management - Other Account Management Events successes.

Official identity: `SV-254302r958732_rule` / `WN22-AU-000090`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding:

Account Management >> Other Account Management Events - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> Audit Other Account Management Events with "Success" selected.

<a id="v-254303"></a>
## V-254303 — Windows Server 2022 must be configured to audit Account Management - Security Group Management successes.

Official identity: `SV-254303r958368_rule` / `WN22-AU-000100`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> Security Group Management - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >>  Audit Security Group Management with "Success" selected.

<a id="v-254304"></a>
## V-254304 — Windows Server 2022 must be configured to audit Account Management - User Account Management successes.

Official identity: `SV-254304r958368_rule` / `WN22-AU-000110`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> User Account Management - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> Audit User Account Management with "Success" selected.

<a id="v-254305"></a>
## V-254305 — Windows Server 2022 must be configured to audit Account Management - User Account Management failures.

Official identity: `SV-254305r958368_rule` / `WN22-AU-000120`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> User Account Management - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> Audit User Account Management with "Failure" selected.

<a id="v-254306"></a>
## V-254306 — Windows Server 2022 must be configured to audit Detailed Tracking - Plug and Play Events successes.

Official identity: `SV-254306r991583_rule` / `WN22-AU-000130`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Detailed Tracking >> Plug and Play Events - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Detailed Tracking >> Audit PNP Activity with "Success" selected.

<a id="v-254307"></a>
## V-254307 — Windows Server 2022 must be configured to audit Detailed Tracking - Process Creation successes.

Official identity: `SV-254307r958732_rule` / `WN22-AU-000140`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Detailed Tracking >> Process Creation - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Detailed Tracking >> Audit Process Creation with "Success" selected.

<a id="v-254309"></a>
## V-254309 — Windows Server 2022 must be configured to audit Logon/Logoff - Account Lockout failures.

Official identity: `SV-254309r991552_rule` / `WN22-AU-000160`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Account Lockout - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Account Lockout with "Failure" selected.

<a id="v-254310"></a>
## V-254310 — Windows Server 2022 must be configured to audit Logon/Logoff - Group Membership successes.

Official identity: `SV-254310r991578_rule` / `WN22-AU-000170`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Group Membership - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Group Membership with "Success" selected.

<a id="v-254311"></a>
## V-254311 — Windows Server 2022 must be configured to audit logoff successes.

Official identity: `SV-254311r991581_rule` / `WN22-AU-000180`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logoff - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Logoff with "Success" selected.

<a id="v-254312"></a>
## V-254312 — Windows Server 2022 must be configured to audit logon successes.

Official identity: `SV-254312r958406_rule` / `WN22-AU-000190`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logon - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Logon with "Success" selected.

<a id="v-254313"></a>
## V-254313 — Windows Server 2022 must be configured to audit logon failures.

Official identity: `SV-254313r958406_rule` / `WN22-AU-000200`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Logon - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Logon with "Failure" selected.

<a id="v-254314"></a>
## V-254314 — Windows Server 2022 must be configured to audit Logon/Logoff - Special Logon successes.

Official identity: `SV-254314r991578_rule` / `WN22-AU-000210`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Logon/Logoff >> Special Logon - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Logon/Logoff >> Audit Special Logon with "Success" selected.

<a id="v-254315"></a>
## V-254315 — Windows Server 2022 must be configured to audit Object Access - Other Object Access Events successes.

Official identity: `SV-254315r991578_rule` / `WN22-AU-000220`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective.

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Other Object Access Events - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Other Object Access Events with "Success" selected.

<a id="v-254316"></a>
## V-254316 — Windows Server 2022 must be configured to audit Object Access - Other Object Access Events failures.

Official identity: `SV-254316r991578_rule` / `WN22-AU-000230`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective.

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Other Object Access Events - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Other Object Access Events with "Failure" selected.

<a id="v-254317"></a>
## V-254317 — Windows Server 2022 must be configured to audit Object Access - Removable Storage successes.

Official identity: `SV-254317r991583_rule` / `WN22-AU-000240`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Removable Storage - Success

Virtual machines or systems that use network attached storage may generate excessive audit events for secondary virtual drives or the network attached storage when this setting is enabled. This may be set to Not Configured in such cases and would not be a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Removable Storage with "Success" selected.

<a id="v-254318"></a>
## V-254318 — Windows Server 2022 must be configured to audit Object Access - Removable Storage failures.

Official identity: `SV-254318r991583_rule` / `WN22-AU-000250`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Object Access >> Removable Storage - Failure

Virtual machines or systems that use network attached storage may generate excessive audit events for secondary virtual drives or the network attached storage when this setting is enabled. This may be set to Not Configured in such cases and would not be a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Removable Storage with "Failure" selected.

<a id="v-254319"></a>
## V-254319 — Windows Server 2022 must be configured to audit Policy Change - Audit Policy Change successes.

Official identity: `SV-254319r958732_rule` / `WN22-AU-000260`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Audit Audit Policy Change - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> Audit Audit Policy Change with "Success" selected.

<a id="v-254320"></a>
## V-254320 — Windows Server 2022 must be configured to audit Policy Change - Audit Policy Change failures.

Official identity: `SV-254320r958732_rule` / `WN22-AU-000270`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Audit Audit Policy Change - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> Audit Audit Policy Change with "Failure" selected.

<a id="v-254321"></a>
## V-254321 — Windows Server 2022 must be configured to audit Policy Change - Authentication Policy Change successes.

Official identity: `SV-254321r958732_rule` / `WN22-AU-000280`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Authentication Policy Change - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> Audit Authentication Policy Change with "Success" selected.

<a id="v-254322"></a>
## V-254322 — Windows Server 2022 must be configured to audit Policy Change - Authorization Policy Change successes.

Official identity: `SV-254322r958732_rule` / `WN22-AU-000290`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Policy Change >> Authorization Policy Change - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Policy Change >> Audit Authorization Policy Change with "Success" selected.

<a id="v-254323"></a>
## V-254323 — Windows Server 2022 must be configured to audit Privilege Use - Sensitive Privilege Use successes.

Official identity: `SV-254323r958732_rule` / `WN22-AU-000300`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Privilege Use >> Sensitive Privilege Use - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Success" selected.

<a id="v-254324"></a>
## V-254324 — Windows Server 2022 must be configured to audit Privilege Use - Sensitive Privilege Use failures.

Official identity: `SV-254324r958732_rule` / `WN22-AU-000310`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Privilege Use >> Sensitive Privilege Use - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Failure" selected.

<a id="v-254325"></a>
## V-254325 — Windows Server 2022 must be configured to audit System - IPsec Driver successes.

Official identity: `SV-254325r958732_rule` / `WN22-AU-000320`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> IPsec Driver - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit IPsec Driver with "Success" selected.

<a id="v-254326"></a>
## V-254326 — Windows Server 2022 must be configured to audit System - IPsec Driver failures.

Official identity: `SV-254326r958732_rule` / `WN22-AU-000330`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> IPsec Driver - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit IPsec Driver with "Failure" selected.

<a id="v-254327"></a>
## V-254327 — Windows Server 2022 must be configured to audit System - Other System Events successes.

Official identity: `SV-254327r958732_rule` / `WN22-AU-000340`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Other System Events - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit Other System Events with "Success" selected.

<a id="v-254328"></a>
## V-254328 — Windows Server 2022 must be configured to audit System - Other System Events failures.

Official identity: `SV-254328r958732_rule` / `WN22-AU-000350`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Other System Events - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit Other System Events with "Failure" selected.

<a id="v-254329"></a>
## V-254329 — Windows Server 2022 must be configured to audit System - Security State Change successes.

Official identity: `SV-254329r958732_rule` / `WN22-AU-000360`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Security State Change - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit Security State Chang with "Success" selected.

<a id="v-254330"></a>
## V-254330 — Windows Server 2022 must be configured to audit System - Security System Extension successes.

Official identity: `SV-254330r958732_rule` / `WN22-AU-000370`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> Security System Extension - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit Security System Extension with "Success" selected.

<a id="v-254331"></a>
## V-254331 — Windows Server 2022 must be configured to audit System - System Integrity successes.

Official identity: `SV-254331r958732_rule` / `WN22-AU-000380`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> System Integrity - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit System Integrity with "Success" selected.

<a id="v-254332"></a>
## V-254332 — Windows Server 2022 must be configured to audit System - System Integrity failures.

Official identity: `SV-254332r958732_rule` / `WN22-AU-000390`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

System >> System Integrity - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> System >> Audit System Integrity with "Failure" selected.

<a id="v-254333"></a>
## V-254333 — Windows Server 2022 must prevent the display of slide shows on the lock screen.

Official identity: `SV-254333r958478_rule` / `WN22-CC-000010`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the registry value below. 

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Personalization\

Value Name: NoLockScreenSlideshow

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Control Panel >> Personalization >> Prevent enabling lock screen slide show to "Enabled".

<a id="v-254334"></a>
## V-254334 — Windows Server 2022 must have WDigest Authentication disabled.

Official identity: `SV-254334r958478_rule` / `WN22-CC-000020`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Control\SecurityProviders\Wdigest\

Value Name:  UseLogonCredential

Type:  REG_DWORD
Value:  0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide . Set "WDigest Authentication (disabling may require KB2871997)" to "Disabled".

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and " SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254335"></a>
## V-254335 — Windows Server 2022 Internet Protocol version 6 (IPv6) source routing must be configured to the highest protection level to prevent IP source routing.

Official identity: `SV-254335r991589_rule` / `WN22-CC-000030`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\

Value Name: DisableIPSourceRouting

Type: REG_DWORD
Value: 0x00000002 (2)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> MSS: (DisableIPSourceRouting IPv6) IP source routing protection level (protects against packet spoofing) to "Enabled" with "Highest protection, source routing is completely disabled" selected.

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254336"></a>
## V-254336 — Windows Server 2022 source routing must be configured to the highest protection level to prevent Internet Protocol (IP) source routing.

Official identity: `SV-254336r991589_rule` / `WN22-CC-000040`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\

Value Name: DisableIPSourceRouting

Value Type: REG_DWORD
Value: 0x00000002 (2)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> MSS: (DisableIPSourceRouting) IP source routing protection level (protects against packet spoofing) to "Enabled" with "Highest protection, source routing is completely disabled" selected.

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254337"></a>
## V-254337 — Windows Server 2022 must be configured to prevent Internet Control Message Protocol (ICMP) redirects from overriding Open Shortest Path First (OSPF)-generated routes.

Official identity: `SV-254337r991589_rule` / `WN22-CC-000050`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\

Value Name: EnableICMPRedirect

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> MSS: (EnableICMPRedirect) Allow ICMP redirects to override OSPF generated routes to "Disabled".

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254338"></a>
## V-254338 — Windows Server 2022 must be configured to ignore NetBIOS name release requests except from WINS servers.

Official identity: `SV-254338r958902_rule` / `WN22-CC-000060`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Services\Netbt\Parameters\

Value Name:  NoNameReleaseOnDemand

Value Type:  REG_DWORD
Value:  0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MSS (Legacy) >> MSS: (NoNameReleaseOnDemand) Allow the computer to ignore NetBIOS name release requests except from WINS servers to "Enabled".

This policy setting requires the installation of the MSS-Legacy custom templates included with the STIG package. "MSS-Legacy.admx" and "MSS-Legacy.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254339"></a>
## V-254339 — Windows Server 2022 insecure logons to an SMB server must be disabled.

Official identity: `SV-254339r991589_rule` / `WN22-CC-000070`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation\

Value Name: AllowInsecureGuestAuth

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Network >> Lanman Workstation >> Enable insecure guest logons to "Disabled".

<a id="v-254340"></a>
## V-254340 — Windows Server 2022 hardened Universal Naming Convention (UNC) paths must be defined to require mutual authentication and integrity for at least the \\*\SYSVOL and \\*\NETLOGON shares.

Official identity: `SV-254340r991589_rule` / `WN22-CC-000080`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Network >> Network Provider >> Hardened UNC Paths" to "Enabled" with at least the following configured in "Hardened UNC Paths" (click the "Show" button to display):

Value Name: \\*\SYSVOL
Value: RequireMutualAuthentication=1, RequireIntegrity=1

Value Name: \\*\NETLOGON
Value: RequireMutualAuthentication=1, RequireIntegrity=1

<a id="v-254341"></a>
## V-254341 — Windows Server 2022 command line data must be included in process creation events.

Official identity: `SV-254341r958422_rule` / `WN22-CC-000090`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\

Value Name: ProcessCreationIncludeCmdLine_Enabled

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Audit Process Creation >> Include command line in process creation events to "Enabled".

<a id="v-254342"></a>
## V-254342 — Windows Server 2022 must be configured to enable Remote host allows delegation of nonexportable credentials.

Official identity: `SV-254342r991589_rule` / `WN22-CC-000100`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation\

Value Name: AllowProtectedCreds

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Credentials Delegation >> Remote host allows delegation of nonexportable credentials to "Enabled".

<a id="v-254343"></a>
## V-254343 — Windows Server 2022 virtualization-based security must be enabled with the platform security level configured to Secure Boot or Secure Boot with DMA Protection.

Official identity: `SV-254343r991589_rule` / `WN22-CC-000110`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

If "Device Guard Virtualization based security" does not display "Running", this is a finding.

If "Device Guard Required Security Properties" does not display "Base Virtualization Support, Secure Boot", this is a finding.

If "Secure Boot and DMA Protection" is configured, "DMA Protection" will also be displayed (e.g., "Base Virtualization Support, Secure Boot, DMA Protection").

The policy settings referenced in the Fix section will configure the following registry values; however, due to hardware requirements, the registry values alone do not ensure proper function.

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

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Device Guard >> Turn On Virtualization Based Security to "Enabled" with "Secure Boot" or "Secure Boot and DMA Protection" selected.

A Microsoft TechNet article on Credential Guard, including system requirement details, can be found at the following link:

https://technet.microsoft.com/itpro/windows/keep-secure/credential-guard

<a id="v-254344"></a>
## V-254344 — Windows Server 2022 Early Launch Antimalware, Boot-Start Driver Initialization Policy must prevent boot drivers identified as bad.

Official identity: `SV-254344r991589_rule` / `WN22-CC-000130`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

The default behavior is for Early Launch Antimalware - Boot-Start Driver Initialization policy to enforce "Good, unknown and bad but critical" (preventing "bad").

If this needs to be corrected or a more secure setting is desired, configure the policy value for Computer Configuration >> Administrative Templates >> System >> Early Launch Antimalware >> Boot-Start Driver Initialization Policy to "Not Configured" or "Enabled" with any option other than "All" selected.

<a id="v-254345"></a>
## V-254345 — Windows Server 2022 group policy objects must be reprocessed even if they have not changed.

Official identity: `SV-254345r1135378_rule` / `WN22-CC-000140`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is not applicable for Domain Controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}\

Value Name: NoGPOListChanges

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Group Policy >> Configure registry policy processing to "Enabled" with the option "Process even if the Group Policy objects have not changed" selected.

<a id="v-254346"></a>
## V-254346 — Windows Server 2022 downloading print driver packages over HTTP must be turned off.

Official identity: `SV-254346r958478_rule` / `WN22-CC-000150`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Printers\

Value Name: DisableWebPnPDownload

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Internet Communication Management >> Internet Communication settings >> Turn off downloading of print drivers over HTTP to "Enabled".

<a id="v-254347"></a>
## V-254347 — Windows Server 2022 printing over HTTP must be turned off.

Official identity: `SV-254347r958478_rule` / `WN22-CC-000160`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Printers\

Value Name: DisableHTTPPrinting

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Internet Communication Management >> Internet Communication settings >> Turn off printing over HTTP to "Enabled".

<a id="v-254348"></a>
## V-254348 — Windows Server 2022 network selection user interface (UI) must not be displayed on the logon screen.

Official identity: `SV-254348r958478_rule` / `WN22-CC-000170`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the registry value below. If it does not exist or is not configured as specified, this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: DontDisplayNetworkSelectionUI

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Logon >> Do not display network selection UI to "Enabled".

<a id="v-254349"></a>
## V-254349 — Windows Server 2022 users must be prompted to authenticate when the system wakes from sleep (on battery).

Official identity: `SV-254349r991589_rule` / `WN22-CC-000180`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\

Value Name: DCSettingIndex

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Power Management >> Sleep Settings >> Require a password when a computer wakes (on battery) to "Enabled".

<a id="v-254350"></a>
## V-254350 — Windows Server 2022 users must be prompted to authenticate when the system wakes from sleep (plugged in).

Official identity: `SV-254350r991589_rule` / `WN22-CC-000190`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51\

Value Name: ACSettingIndex

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Power Management >> Sleep Settings >> Require a password when a computer wakes (plugged in) to "Enabled".

<a id="v-254351"></a>
## V-254351 — Windows Server 2022 Application Compatibility Program Inventory must be prevented from collecting data and sending the information to Microsoft.

Official identity: `SV-254351r958478_rule` / `WN22-CC-000200`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\AppCompat\

Value Name: DisableInventory

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Application Compatibility >> Turn off Inventory Collector to "Enabled".

<a id="v-254352"></a>
## V-254352 — Windows Server 2022 Autoplay must be turned off for nonvolume devices.

Official identity: `SV-254352r958804_rule` / `WN22-CC-000210`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoAutoplayfornonVolume

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> Disallow Autoplay for nonvolume devices to "Enabled".

<a id="v-254353"></a>
## V-254353 — Windows Server 2022 default AutoRun behavior must be configured to prevent AutoRun commands.

Official identity: `SV-254353r958804_rule` / `WN22-CC-000220`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\

Value Name: NoAutorun

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> Set the default behavior for AutoRun to "Enabled" with "Do not execute any autorun commands" selected.

<a id="v-254354"></a>
## V-254354 — Windows Server 2022 AutoPlay must be disabled for all drives.

Official identity: `SV-254354r958804_rule` / `WN22-CC-000230`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows\CurrentVersion\policies\Explorer\

Value Name: NoDriveTypeAutoRun

Type: REG_DWORD
Value: 0x000000ff (255)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> AutoPlay Policies >> Turn off AutoPlay to "Enabled" with "All Drives" selected.

<a id="v-254355"></a>
## V-254355 — Windows Server 2022 administrator accounts must not be enumerated during elevation.

Official identity: `SV-254355r958518_rule` / `WN22-CC-000240`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI\

Value Name: EnumerateAdministrators

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Credential User Interface >> Enumerate administrator accounts on elevation to "Disabled".

<a id="v-254356"></a>
## V-254356 — Windows Server 2022 Diagnostic Data must be configured to send "required diagnostic data" or "optional diagnostic data".

Official identity: `SV-254356r991589_rule` / `WN22-CC-000250`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DataCollection\

Value Name: AllowTelemetry

Type: REG_DWORD
Value:  0x00000001 (1), 0x00000003 (3)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Data Collection and Preview Build >> Allow Diagnostic Data to "Enabled" with "Send required diagnostic data" selected or "Send optional diagnostic data".

<a id="v-254357"></a>
## V-254357 — Windows Server 2022 Windows Update must not obtain updates from other PCs on the internet.

Official identity: `SV-254357r991589_rule` / `WN22-CC-000260`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization\

Value Name: DODownloadMode

Value Type: REG_DWORD
Value: 0x00000000 (0) - No peering (HTTP Only)
0x00000001 (1) - Peers on same NAT only (LAN)
0x00000002 (2) - Local Network / Private group peering (Group)
0x00000063 (99) - Simple download mode, no peering (Simple)

A value of 0x00000003 (3), Internet, is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Delivery Optimization >> Download Mode to "Enabled" with any option except "Internet" selected.

Acceptable selections include:

HTTP only (0)
LAN (1)
Group (2)
Internet (3)
Simple (99)

<a id="v-254358"></a>
## V-254358 — Windows Server 2022 Application event log size must be configured to 32768 KB or greater.

Official identity: `SV-254358r958752_rule` / `WN22-CC-000270`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the system is configured to write events directly to an audit server, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\Application\

Value Name: MaxSize

Type: REG_DWORD
Value: 0x00008000 (32768) (or greater)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> Application >> Specify the maximum log file size (KB) to "Enabled" with a "Maximum Log Size (KB)" of "32768" or greater.

<a id="v-254359"></a>
## V-254359 — The Windows Server 2022 security event log size must be configured to a value that holds at least one week's worth of audit records.

Official identity: `SV-254359r1210268_rule` / `WN22-CC-000280`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the system is configured to write events directly to an audit server, this is not applicable.

The registry configuration setting below must be set (at least) to a value equal to the size needed to contain one week's worth of audit records in the security event log. 

The value used below is an example that assumes a typical week’s log size of 5GB.

If a registry value does not exist or is not configured to hold one week of records, this is a finding.

Note: The following registry entry is an example; the value must equal at least one week's worth of records in the environment.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\Security\

Value Name: MaxSize

Type: REG_DWORD
Value:0x4E2000 (5120000) (or greater)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> Security >> Specify the maximum log file size (KB) to "Enabled" with a "Maximum Log Size (KB)" of a value that will contain one week of audit records or greater.

Note: The registry entry value in the Check Text is an example; the value must equal at least one week's worth of records in the environment.

<a id="v-254360"></a>
## V-254360 — Windows Server 2022 System event log size must be configured to 32768 KB or greater.

Official identity: `SV-254360r958752_rule` / `WN22-CC-000290`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the system is configured to write events directly to an audit server, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\EventLog\System\

Value Name: MaxSize

Type: REG_DWORD
Value: 0x00008000 (32768) (or greater)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Event Log Service >> System >> Specify the maximum log file size (KB) to "Enabled" with a "Maximum Log Size (KB)" of "32768" or greater.

<a id="v-254361"></a>
## V-254361 — Windows Server 2022 Microsoft Defender antivirus SmartScreen must be enabled.

Official identity: `SV-254361r958478_rule` / `WN22-CC-000300`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is applicable to unclassified systems; for other systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: EnableSmartScreen

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> Configure Windows Defender SmartScreen to "Enabled" with either option "Warn" or "Warn and prevent bypass" selected.

Windows Server 2022 includes duplicate policies for this setting. It can also be configured under Computer Configuration >> Administrative Templates >> Windows Components >> Windows Defender SmartScreen >> Explorer.

<a id="v-254362"></a>
## V-254362 — Windows Server 2022 Explorer Data Execution Prevention must be enabled.

Official identity: `SV-254362r958928_rule` / `WN22-CC-000310`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default behavior is for Data Execution Prevention to be turned on for File Explorer.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoDataExecutionPrevention

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)

### Official remediation

The default behavior is for data execution prevention to be turned on for File Explorer.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> Turn off Data Execution Prevention for Explorer to "Not Configured" or "Disabled".

<a id="v-254363"></a>
## V-254363 — Windows Server 2022 Turning off File Explorer heap termination on corruption must be disabled.

Official identity: `SV-254363r991589_rule` / `WN22-CC-000320`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default behavior is for File Explorer heap termination on corruption to be enabled.

If the registry Value Name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Explorer\

Value Name: NoHeapTerminationOnCorruption

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)

### Official remediation

The default behavior is for File Explorer heap termination on corruption to be disabled.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> Turn off heap termination on corruption to "Not Configured" or "Disabled".

<a id="v-254364"></a>
## V-254364 — Windows Server 2022 File Explorer shell protocol must run in protected mode.

Official identity: `SV-254364r991589_rule` / `WN22-CC-000330`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default behavior is for shell protected mode to be turned on for File Explorer.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\

Value Name: PreXPSP2ShellProtocolBehavior

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)

### Official remediation

The default behavior is for shell protected mode to be turned on for File Explorer.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> File Explorer >> Turn off shell protocol protected mode to "Not Configured" or "Disabled".

<a id="v-254365"></a>
## V-254365 — Windows Server 2022 must not save passwords in the Remote Desktop Client.

Official identity: `SV-254365r1051096_rule` / `WN22-CC-000340`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: DisablePasswordSaving

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Connection Client >> Do not allow passwords to be saved to "Enabled".

<a id="v-254366"></a>
## V-254366 — Windows Server 2022 Remote Desktop Services must prevent drive redirection.

Official identity: `SV-254366r1137695_rule` / `WN22-CC-000350`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fDisableCdm

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Device and Resource Redirection >> Do not allow drive redirection to "Enabled".

<a id="v-254367"></a>
## V-254367 — Windows Server 2022 Remote Desktop Services must always prompt a client for passwords upon connection.

Official identity: `SV-254367r1051097_rule` / `WN22-CC-000360`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fPromptForPassword

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> Always prompt for password upon connection to "Enabled".

<a id="v-254368"></a>
## V-254368 — Windows Server 2022 Remote Desktop Services must require secure Remote Procedure Call (RPC) communications.

Official identity: `SV-254368r958408_rule` / `WN22-CC-000370`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: fEncryptRPCTraffic

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> Require secure RPC communication to "Enabled".

<a id="v-254369"></a>
## V-254369 — Windows Server 2022 Remote Desktop Services must be configured with the client connection encryption set to High Level.

Official identity: `SV-254369r958408_rule` / `WN22-CC-000380`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services\

Value Name: MinEncryptionLevel

Type: REG_DWORD
Value: 0x00000003 (3)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Remote Desktop Services >> Remote Desktop Session Host >> Security >> Set client connection encryption level to "Enabled" with "High Level" selected.

<a id="v-254370"></a>
## V-254370 — Windows Server 2022 must prevent attachments from being downloaded from RSS feeds.

Official identity: `SV-254370r991589_rule` / `WN22-CC-000390`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\

Value Name: DisableEnclosureDownload

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> RSS Feeds >> Prevent downloading of enclosures to "Enabled".

<a id="v-254371"></a>
## V-254371 — Windows Server 2022 must disable Basic authentication for RSS feeds over HTTP.

Official identity: `SV-254371r958478_rule` / `WN22-CC-000400`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default behavior is for the Windows RSS platform to not use Basic authentication over HTTP connections.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds\

Value Name: AllowBasicAuthInClear

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)

### Official remediation

The default behavior is for the Windows RSS platform to not use Basic authentication over HTTP connections.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> RSS Feeds >> Turn on Basic feed authentication over HTTP to "Not Configured" or "Disabled".

<a id="v-254372"></a>
## V-254372 — Windows Server 2022 must prevent Indexing of encrypted files.

Official identity: `SV-254372r958478_rule` / `WN22-CC-000410`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Windows Search\

Value Name: AllowIndexingEncryptedStoresOrItems

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Search >> Allow indexing of encrypted files to "Disabled".

<a id="v-254373"></a>
## V-254373 — Windows Server 2022 must prevent users from changing installation options.

Official identity: `SV-254373r1051098_rule` / `WN22-CC-000420`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: EnableUserControl

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> Allow user control over installs to "Disabled".

<a id="v-254374"></a>
## V-254374 — Windows Server 2022 must disable the Windows Installer Always install with elevated privileges option.

Official identity: `SV-254374r1051099_rule` / `WN22-CC-000430`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: AlwaysInstallElevated

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> Always install with elevated privileges to "Disabled".

<a id="v-254375"></a>
## V-254375 — Windows Server 2022 users must be notified if a web-based program attempts to install software.

Official identity: `SV-254375r991589_rule` / `WN22-CC-000440`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

The default behavior is for Internet Explorer to warn users and select whether to allow or refuse installation when a web-based program attempts to install software on the system.

If the registry value name below does not exist, this is not a finding.

If it exists and is configured with a value of "0", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Installer\

Value Name: SafeForScripting

Value Type: REG_DWORD
Value: 0x00000000 (0) (or if the Value Name does not exist)

### Official remediation

The default behavior is for Internet Explorer to warn users and select whether to allow or refuse installation when a web-based program attempts to install software on the system.

If this needs to be corrected, configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Installer >> Prevent Internet Explorer security prompt for Windows Installer scripts to "Not Configured" or "Disabled".

<a id="v-254376"></a>
## V-254376 — Windows Server 2022 must disable automatically signing in the last interactive user after a system-initiated restart.

Official identity: `SV-254376r991591_rule` / `WN22-CC-000450`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the registry value below. If it does not exist or is not configured as specified, this is a finding.

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: DisableAutomaticRestartSignOn

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Logon Options >> Sign-in and lock last interactive user automatically after a restart to "Disabled".

<a id="v-254377"></a>
## V-254377 — Windows Server 2022 PowerShell script block logging must be enabled.

Official identity: `SV-254377r958422_rule` / `WN22-CC-000460`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\

Value Name: EnableScriptBlockLogging

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows PowerShell >> Turn on PowerShell Script Block Logging to "Enabled".

<a id="v-254378"></a>
## V-254378 — Windows Server 2022 Windows Remote Management (WinRM) client must not use Basic authentication.

Official identity: `SV-254378r958510_rule` / `WN22-CC-000470`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowBasic

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> Allow Basic authentication to "Disabled".

<a id="v-254379"></a>
## V-254379 — Windows Server 2022 Windows Remote Management (WinRM) client must not allow unencrypted traffic.

Official identity: `SV-254379r958848_rule` / `WN22-CC-000480`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowUnencryptedTraffic

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> Allow unencrypted traffic to "Disabled".

<a id="v-254380"></a>
## V-254380 — Windows Server 2022 Windows Remote Management (WinRM) client must not use Digest authentication.

Official identity: `SV-254380r958510_rule` / `WN22-CC-000490`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Client\

Value Name: AllowDigest

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Client >> Disallow Digest authentication to "Enabled".

<a id="v-254381"></a>
## V-254381 — Windows Server 2022 Windows Remote Management (WinRM) service must not use Basic authentication.

Official identity: `SV-254381r958510_rule` / `WN22-CC-000500`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: AllowBasic

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> Allow Basic authentication to "Disabled".

<a id="v-254382"></a>
## V-254382 — Windows Server 2022 Windows Remote Management (WinRM) service must not allow unencrypted traffic.

Official identity: `SV-254382r958848_rule` / `WN22-CC-000510`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: AllowUnencryptedTraffic

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> Allow unencrypted traffic to "Disabled".

<a id="v-254383"></a>
## V-254383 — Windows Server 2022 Windows Remote Management (WinRM) service must not store RunAs credentials.

Official identity: `SV-254383r1051100_rule` / `WN22-CC-000520`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\

Value Name: DisableRunAs

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows Remote Management (WinRM) >> WinRM Service >> Disallow WinRM from storing RunAs credentials to "Enabled".

<a id="v-254384"></a>
## V-254384 — Windows Server 2022 must have PowerShell Transcription enabled.

Official identity: `SV-254384r1260028_rule` / `WN22-CC-000530`. Severity: CAT II.

Automation: [`transcription_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/transcription_2022.yml).

**Human/physical responsibilities and operating inputs:** The owner approves the secure output location and standard-writer identities. Network storage and authentication must allow independent ACL inspection. The role sets enablement/location and reconciles write-only standard access plus Administrator/SYSTEM full control on the directory and every existing transcript. Historical-location retention and source-policy exceptions require owner review.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription\

Value Name: EnableTranscripting

Value Type: REG_DWORD
Value: 1

The location used for log storage must be a write-only, restricted directory (preferably a network share) that security personnel can access. The registry value setting for "Transcript output directory" is set by the GPO to "C:\ProgramData\PS_Transcript". That directory allows Read, Modify and Delete access by standard (non-privileged) user accounts. Either a different directory that has appropriate access permissions must be configured, or the permissions for the Transcript output directory must be configured appropriately.

If the directory used to store the PowerShell transcription log files (Transcript output directory) permits read or modify access by non-privileged users, this is a finding.

If the output directory set by the GPO is preferred, the access permissions must be revised to ensure the PowerShell Transcription log files are accessible only to Administrator and System accounts. 
To review permissions of the output directory, enter the following commands. 
Open "Command Prompt (Admin)".

[Enter "icacls" followed by the directory configured to store PowerShell Transcription logs:]
icacls C:\ProgramData\PS_Transcript

If log files currently reside in the output directory, issue the following:
icacls C:\ProgramData\PS_Transcript\*.*

The results must be displayed as below:
NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)
BUILTIN\Administrators:(OI)(CI)(IO)(F)
*NT AUTHORITY\Authenticated Users:(OI)(CI)(WD,AD)
*BUILTIN\Users:(OI)(CI)(WD,AD)
*Note: The standard user accounts may differ based on the system's purpose/role and Active Directory structure.

If the directory used to store PowerShell Transcription logs is not configured to provide Full Control access to Administrative and System accounts while permitting write-only access for standard user accounts, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> Windows Components >> Windows PowerShell >> "Turn on PowerShell Transcription" to "Enabled".

If a centralized (versus local) Transcript output directory is preferred, configure the Transcript output directory to point to a Central Log Server or another secure location to prevent user Read, Modify and Delete access by non-privileged accounts.
Ensure the directory is write-only with Full Control access by Administrator and System accounts.

Enter the following registry value:
Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription
*Value Name: OutputDirectory
Value Type: REG_SZ (String Value)
*Note: “OutputDirectory” value should be: “[Your custom directory path (e.g., I:\UserX_PowerShellTranscripts)]”
If the folder configured (in the registry) as the Transcript output directory is not configured to provide Full Control access to Administrative and System accounts, while permitting WD, AD access for standard user accounts, Issue the following commands: 
Open "Command Prompt (Admin)".
1) If the directory configured to store PowerShell Transcription logs does not exist:
mkdir C:\ProgramData\PS_Transcript

2) Assign appropriate permissions to Administrators group and System account:
icacls "C:\ProgramData\PS_Transcript" /inheritance:r /grant:r "Administrators:(OI)(CI)(F)" /grant:r "SYSTEM":(OI)(CI)(F)

3) Assign appropriate permissions to user groups:
icacls "C:\ProgramData\PS_Transcript" /grant:r "Users":(OI)(CI)(WD,AD) /t /c
icacls "C:\ProgramData\PS_Transcript" /grant:r "Authenticated Users":(OI)(CI)(WD,AD) /t /c

<a id="v-254385"></a>
## V-254385 — Windows Server 2022 must only allow administrators responsible for the domain controller to have Administrator rights on the system.

Official identity: `SV-254385r958726_rule` / `WN22-DC-000010`. Severity: CAT I.

Automation: [`administrators_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/administrators_2022.yml).

**Human/physical responsibilities and operating inputs:** The system/domain owner decides which exact SIDs are responsible administrators and approves the member-server administration group. Actual membership and approved additions/removals are automated; the active connection identity remains protected. Review nested membership and role ownership, not just display names.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. A separate version applies to other systems.

Review the Administrators group. Only the appropriate administrator groups or accounts responsible for administration of the system may be members of the group.

Standard user accounts must not be members of the local administrator group.

If prohibited accounts are members of the local administrators group, this is a finding.

If the built-in Administrator account or other required administrative accounts are found on the system, this is not a finding.

### Official remediation

Configure the Administrators group to include only administrator groups or accounts that are responsible for the system.

Remove any standard user accounts.

<a id="v-254386"></a>
## V-254386 — Windows Server 2022 Kerberos user logon restrictions must be enforced.

Official identity: `SV-254386r1051101_rule` / `WN22-DC-000020`. Severity: CAT II.

Automation: [`kerberos_gpo_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/kerberos_gpo_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain). 

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Enforce user logon restrictions" is not set to "Enabled", this is a finding.

### Official remediation

Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> Enforce user logon restrictions to "Enabled".

<a id="v-254387"></a>
## V-254387 — Windows Server 2022 Kerberos service ticket maximum lifetime must be limited to 600 minutes or less.

Official identity: `SV-254387r1051102_rule` / `WN22-DC-000030`. Severity: CAT II.

Automation: [`kerberos_gpo_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/kerberos_gpo_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain). 

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the value for "Maximum lifetime for service ticket" is "0" or greater than "600" minutes, this is a finding.

### Official remediation

Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> Maximum lifetime for service ticket to a maximum of "600" minutes, but not "0", which equates to "Ticket doesn't expire".

<a id="v-254388"></a>
## V-254388 — Windows Server 2022 Kerberos user ticket lifetime must be limited to 10 hours or less.

Official identity: `SV-254388r1051103_rule` / `WN22-DC-000040`. Severity: CAT II.

Automation: [`kerberos_gpo_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/kerberos_gpo_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).

Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the value for "Maximum lifetime for user ticket" is "0" or greater than "10" hours, this is a finding.

### Official remediation

Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> Maximum lifetime for user ticket to a maximum of "10" hours but not "0", which equates to "Ticket doesn't expire".

<a id="v-254389"></a>
## V-254389 — Windows Server 2022 Kerberos policy user ticket renewal maximum lifetime must be limited to seven days or less.

Official identity: `SV-254389r1051104_rule` / `WN22-DC-000050`. Severity: CAT II.

Automation: [`kerberos_gpo_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/kerberos_gpo_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).
 
Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Maximum lifetime for user ticket renewal" is greater than "7" days, this is a finding.

### Official remediation

Configure the policy value in the Default Domain Policy for Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> Maximum lifetime for user ticket renewal to a maximum of "7" days or less.

<a id="v-254390"></a>
## V-254390 — Windows Server 2022 computer clock synchronization tolerance must be limited to five minutes or less.

Official identity: `SV-254390r1051105_rule` / `WN22-DC-000060`. Severity: CAT II.

Automation: [`kerberos_gpo_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/kerberos_gpo_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Verify the following is configured in the Default Domain Policy:

Open "Group Policy Management".

Navigate to "Group Policy Objects" in the Domain being reviewed (Forest >> Domains >> Domain).
 
Right-click on the "Default Domain Policy".

Select "Edit".

Navigate to Computer Configuration >> Policies >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy.

If the "Maximum tolerance for computer clock synchronization" is greater than "5" minutes, this is a finding.

### Official remediation

Configure the policy value in the Default Domain Policy for Computer Configuration >> Windows Settings >> Security Settings >> Account Policies >> Kerberos Policy >> Maximum tolerance for computer clock synchronization to a maximum of "5" minutes or less.

<a id="v-254391"></a>
## V-254391 — Windows Server 2022 permissions on the Active Directory data files must only allow System and Administrators access.

Official identity: `SV-254391r958726_rule` / `WN22-DC-000070`. Severity: CAT I.

Automation: [`filesystem_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/filesystem_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Maintain the permissions on NTDS database and log files as follows:

NT AUTHORITY\SYSTEM:(I)(F)
BUILTIN\Administrators:(I)(F)

(I) - permission inherited from parent container
(F) - full access

<a id="v-254392"></a>
## V-254392 — Windows Server 2022 Active Directory SYSVOL directory must have the proper access control permissions.

Official identity: `SV-254392r958726_rule` / `WN22-DC-000080`. Severity: CAT I.

Automation: [`filesystem_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/filesystem_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Open a command prompt.

Run "net share".

Make note of the directory location of the SYSVOL share.

By default, this will be \Windows\SYSVOL\sysvol. For this requirement, permissions will be verified at the first SYSVOL directory level.

If any standard user accounts or groups have greater than "Read & execute" permissions, this is a finding. 

The default permissions noted below meet this requirement:

Open "Command Prompt".

Run "icacls c:\Windows\SYSVOL".

The following results must be displayed:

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

### Official remediation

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

<a id="v-254393"></a>
## V-254393 — Windows Server 2022 Active Directory Group Policy objects must have proper access control permissions.

Official identity: `SV-254393r1081073_rule` / `WN22-DC-000090`. Severity: CAT I.

Automation: [`directory_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve any documented additional AD delegation and its business necessity. The role enumerates source GPO/OU targets and reconciles prohibited ACE rights without replacing unrelated delegation. Domain fixtures must verify inheritance and forest contexts.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

Other access permissions that allow the objects to be updated are considered findings unless specifically documented by the Information System Security Officer (ISSO).

The default permissions noted below satisfy this requirement. 

The permissions shown are at the summary level. More detailed permissions can be viewed by selecting the next "Advanced" button, the desired Permission entry, and the "Edit" button.

Authenticated Users - Read, Apply group policy, Special permissions

The special permissions for Authenticated Users are for Read-type Properties. If detailed permissions include any Create, Delete, Modify, or Write Permissions or Properties, this is a finding.

The special permissions for the following default groups are not the focus of this requirement and may include a wide range of permissions and properties:

CREATOR OWNER - Special permissions
SYSTEM - Read, Write, Create all child objects, Delete all child objects, Special permissions
Domain Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
Enterprise Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions

### Official remediation

Maintain the permissions on Group Policy objects to not allow greater than "Read" and "Apply group policy" for standard user accounts or groups. The default permissions below meet this requirement:

Authenticated Users - Read, Apply group policy, Special permissions

The special permissions for Authenticated Users are for Read-type Properties.

CREATOR OWNER - Special permissions
SYSTEM - Read, Write, Create all child objects, Delete all child objects, Special permissions
Domain Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
Enterprise Admins - Read, Write, Create all child objects, Delete all child objects, Special permissions
ENTERPRISE DOMAIN CONTROLLERS - Read, Special permissions

Document any other access permissions that allow the objects to be updated with the ISSO.

<a id="v-254394"></a>
## V-254394 — Windows Server 2022 Active Directory Domain Controllers Organizational Unit (OU) object must have the proper access control permissions.

Official identity: `SV-254394r958726_rule` / `WN22-DC-000100`. Severity: CAT I.

Automation: [`directory_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve any documented additional AD delegation and its business necessity. The role enumerates source GPO/OU targets and reconciles prohibited ACE rights without replacing unrelated delegation. Domain fixtures must verify inheritance and forest contexts.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the permissions on the Domain Controllers OU.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" in the "View" menu if not previously selected.

Select the "Domain Controllers" OU (folder in folder icon).

Right-click and select "Properties".

Select the "Security" tab.

If the permissions on the Domain Controllers OU do not restrict changes to System, Domain Admins, Enterprise Admins and Administrators, this is a finding.

The default permissions listed below satisfy this requirement.

Domains supporting Microsoft Exchange will have additional Exchange related permissions on the Domain Controllers OU. These may include some change related permissions and are not a finding.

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

### Official remediation

Limit the permissions on the Domain Controllers OU to restrict changes to System, Domain Admins, Enterprise Admins and Administrators.

The default permissions listed below satisfy this requirement.

Domains supporting Microsoft Exchange will have additional Exchange related permissions on the Domain Controllers OU. These may include some change related permissions.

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

<a id="v-254395"></a>
## V-254395 — Windows Server 2022 organization created Active Directory Organizational Unit (OU) objects must have proper access control permissions.

Official identity: `SV-254395r958726_rule` / `WN22-DC-000110`. Severity: CAT I.

Automation: [`directory_acl_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_acl_2022.yml).

**Human/physical responsibilities and operating inputs:** Approve any documented additional AD delegation and its business necessity. The role enumerates source GPO/OU targets and reconciles prohibited ACE rights without replacing unrelated delegation. Domain fixtures must verify inheritance and forest contexts.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

If an Information System Security Officer (ISSO)-approved distributed administration model (help desk or other user support staff) is implemented, permissions above Read may be allowed for groups documented by the ISSO.

If any OU with improper permissions includes identification or authentication data (e.g., accounts, passwords, or password hash data) used by systems to determine access control, the severity is CAT I (e.g., OUs that include user accounts, including service/application accounts).

If an OU with improper permissions does not include identification and authentication data used by systems to determine access control, the severity is CAT II (e.g., Workstation, Printer OUs).

### Official remediation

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

<a id="v-254396"></a>
## V-254396 — Windows Server 2022 data files owned by users must be on a different logical partition from the directory server data files.

Official identity: `SV-254396r1137695_rule` / `WN22-DC-000120`. Severity: CAT II.

Automation: [`dc_storage_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/dc_storage_2022.yml).

**Human/physical responsibilities and operating inputs:** The storage owner supplies a recoverable backup, exclusive maintenance and an approved separate-volume destination. The native ordinary-share migration preserves and verifies every file hash and security descriptor before approved original-data deletion. Clustered storage, overlapping shares and reparse-point applications require their platform-specific coordinated migration plan; approve and qualify that plan with the storage owner.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Run "Regedit".

Navigate to "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\NTDS\Parameters".

Note the directory locations in the values for "DSA Database file".

Open "Command Prompt".

Enter "net share".

Note the logical drive(s) or file system partition for any organization-created data shares.

Ignore system shares (e.g., NETLOGON, SYSVOL, and administrative shares ending in $). User shares that are hidden (ending with $) must not be ignored.

If user shares are located on the same logical partition as the directory server data files, this is a finding.

### Official remediation

Move shares used to store files owned by users to a different logical partition than the directory server data files.

<a id="v-254397"></a>
## V-254397 — Windows Server 2022 domain controllers must run on a machine dedicated to that function.

Official identity: `SV-254397r958478_rule` / `WN22-DC-000130`. Severity: CAT II.

Automation: [`dc_dedicated_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/dc_dedicated_2022.yml).

**Human/physical responsibilities and operating inputs:** The DC owner classifies every installed role and product as necessary/unnecessary, reviews dependencies/data and approves removal/reboots. Native discovery and expressly approved role/product uninstall are automated. A name-based software allowlist does not decide business necessity.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Remove additional roles or applications such as web, database, and email from the domain controller.

<a id="v-254398"></a>
## V-254398 — Windows Server 2022 must use separate, NSA-approved (Type 1) cryptography to protect the directory data in transit for directory service implementations at a classified confidentiality level when replication data traverses a network cleared to a lower level than the data.

Official identity: `SV-254398r987791_rule` / `WN22-DC-000140`. Severity: CAT II.

Automation: [`type1_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/type1_2022.yml).

**Human/physical responsibilities and operating inputs:** Classification authorities compare DC and replication-network classification and review the network diagram. Qualified personnel install, authorize and physically verify approved NSA Type 1 cryptographic equipment on every required lower-classification replication path. Windows TLS/IPsec is not a substitute. Replication partner discovery is automated; physical Type 1 assurance remains MANUAL and is never promoted to PASS by an evidence string.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the organization network diagram(s) or documentation to determine the level of classification for the network(s) over which replication data is transmitted.

Determine the classification level of the Windows domain controller.

If the classification level of the Windows domain controller is higher than the level of the networks, review the organization network diagram(s) and directory implementation documentation to determine if NSA-approved encryption is used to protect the replication network traffic.

If the classification level of the Windows domain controller is higher than the level of the network traversed and NSA-approved encryption is not used, this is a finding.

### Official remediation

Configure NSA-approved (Type 1) cryptography to protect the directory data in transit for directory service implementations at a classified confidentiality level that transfer replication data through a network cleared to a lower level than the data.

<a id="v-254399"></a>
## V-254399 — Windows Server 2022 directory data (outside the root DSE) of a nonpublic directory must be configured to prevent anonymous access.

Official identity: `SV-254399r991589_rule` / `WN22-DC-000150`. Severity: CAT I.

Automation: [`ldap_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/ldap_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain/PKI owner issues the LDAPS certificate and approves interoperability dependencies. Native source LDAP/LDAPS policy and transport validation are automated where configured. Certificate issuance/authorization and infrastructure dependency approval remain manual owner responsibilities.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

Error messages must display related to Bind and user not authenticated.

If attribute data is displayed, anonymous access is enabled to the domain naming context and this is a finding.

The following network controls allow the finding severity to be downgraded to a CAT II since these measures lower the risk associated with anonymous access.

Network hardware ports at the site are subject to 802.1x authentication or MAC address restrictions. 

Premise firewall or host restrictions prevent access to ports 389, 636, 3268, and 3269 from client hosts not explicitly identified by domain (.mil) or IP address.

### Official remediation

Configure directory data (outside the root DSE) of a nonpublic directory to prevent anonymous access.

For AD, there are multiple configuration items that could enable anonymous access.

Changing the access permissions on the domain naming context object (from the secure defaults) could enable anonymous access. If the check procedures indicate this is the cause, the process that was used to change the permissions must be reversed. This could have been through the Windows Support Tools ADSI Edit console (adsiedit.msc).

The dsHeuristics option is used. This is addressed in check V-8555 in the AD Forest STIG.

<a id="v-254400"></a>
## V-254400 — Windows Server 2022 directory service must be configured to terminate LDAP-based network connections to the directory server after five minutes of inactivity.

Official identity: `SV-254400r970703_rule` / `WN22-DC-000160`. Severity: CAT III.

Automation: [`ldap_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/ldap_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain/PKI owner issues the LDAPS certificate and approves interoperability dependencies. Native source LDAP/LDAPS policy and transport validation are automated where configured. Certificate issuance/authorization and infrastructure dependency approval remain manual owner responsibilities.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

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

<a id="v-254401"></a>
## V-254401 — Windows Server 2022 Active Directory Group Policy objects must be configured with proper audit settings.

Official identity: `SV-254401r958732_rule` / `WN22-DC-000170`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for all Group Policy objects.

Open "Group Policy Management" (available from various menus or run "gpmc.msc").

Navigate to "Group Policy Objects" in the domain being reviewed (Forest >> Domains >> Domain).

For each Group Policy object:

Select the Group Policy object item in the left pane.

Select the "Delegation" tab in the right pane.

Select "Advanced".

Select "Advanced" again and then the "Auditing" tab.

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

### Official remediation

Configure the audit settings for Group Policy objects to include the following:

This can be done at the Policy level in Active Directory to apply to all group policies.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" from the "View" Menu.

Navigate to [Domain] >> System >> Policies in the left panel.

Right-click "Policies", select "Properties".

Select the "Security" tab.

Select "Advanced".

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

<a id="v-254402"></a>
## V-254402 — Windows Server 2022 Active Directory Domain object must be configured with proper audit settings.

Official identity: `SV-254402r958732_rule` / `WN22-DC-000180`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the Domain object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the domain name and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

### Official remediation

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the domain name and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

<a id="v-254403"></a>
## V-254403 — Windows Server 2022 Active Directory Infrastructure object must be configured with proper audit settings.

Official identity: `SV-254403r1210271_rule` / `WN22-DC-000190`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for Infrastructure object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the "Infrastructure" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

Note: If only one success instance is listed (matching the values above), it is permissible to enter a second (identical) audit entry for the Infrastructure object.

### Official remediation

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the domain being reviewed in the left pane.

Right-click the "Infrastructure" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

Note: If only one success instance is listed (matching the values above), enter a second (identical) audit entry for the Infrastructure object.

<a id="v-254404"></a>
## V-254404 — Windows Server 2022 Active Directory Domain Controllers Organizational Unit (OU) object must be configured with proper audit settings.

Official identity: `SV-254404r958732_rule` / `WN22-DC-000200`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the Domain Controller OU object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the "Domain Controllers OU" under the domain being reviewed in the left pane.

Right-click the "Domain Controllers OU" object and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

### Official remediation

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select the "Domain Controllers OU" under the domain being reviewed in the left pane.

Right-click the "Domain Controllers OU" object and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

<a id="v-254405"></a>
## V-254405 — Windows Server 2022 Active Directory AdminSDHolder object must be configured with proper audit settings.

Official identity: `SV-254405r1210274_rule` / `WN22-DC-000210`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the "AdminSDHolder" object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "AdminSDHolder" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

Note: If only one success instance is listed (matching the values above), it is valid to enter a second (identical) audit entry for the object.

### Official remediation

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "AdminSDHolder" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

Note: If only one success instance is listed (matching the values above), enter a second (identical) audit entry for the object.

<a id="v-254406"></a>
## V-254406 — Windows Server 2022 Active Directory RID Manager$ object must be configured with proper audit settings.

Official identity: `SV-254406r958732_rule` / `WN22-DC-000220`. Severity: CAT II.

Automation: [`directory_audit_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/directory_audit_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Review the auditing configuration for the "RID Manager$" object.

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "RID Manager$" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

### Official remediation

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Ensure "Advanced Features" is selected in the "View" menu.

Select "System" under the domain being reviewed in the left pane.

Right-click the "RID Manager$" object in the right pane and select "Properties".

Select the "Security" tab.

Select "Advanced" and then the "Auditing" tab.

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

<a id="v-254407"></a>
## V-254407 — Windows Server 2022 must be configured to audit Account Management - Computer Account Management successes.

Official identity: `SV-254407r958368_rule` / `WN22-DC-000230`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

Account Management >> Computer Account Management - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Account Management >> Audit Computer Account Management with Success selected.

<a id="v-254408"></a>
## V-254408 — Windows Server 2022 must be configured to audit DS Access - Directory Service Access successes.

Official identity: `SV-254408r958732_rule` / `WN22-DC-000240`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Access - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> Directory Service Access with Success selected.

<a id="v-254409"></a>
## V-254409 — Windows Server 2022 must be configured to audit DS Access - Directory Service Access failures.

Official identity: `SV-254409r958732_rule` / `WN22-DC-000250`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Access - Failure

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> Directory Service Access with "Failure" selected.

<a id="v-254410"></a>
## V-254410 — Windows Server 2022 must be configured to audit DS Access - Directory Service Changes successes.

Official identity: `SV-254410r958732_rule` / `WN22-DC-000260`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Security Option "Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings" must be set to "Enabled" (WN22-SO-000050) for the detailed auditing subcategories to be effective. 

Use the "AuditPol" tool to review the current Audit Policy configuration:

Open "PowerShell" or a "Command Prompt" with elevated privileges ("Run as administrator").

Enter "AuditPol /get /category:*"

Compare the "AuditPol" settings with the following:

If the system does not audit the following, this is a finding.

DS Access >> Directory Service Changes - Success

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> DS Access >> Directory Service Changes with "Success" selected.

<a id="v-254412"></a>
## V-254412 — Windows Server 2022 domain controllers must have a PKI server certificate.

Official identity: `SV-254412r958448_rule` / `WN22-DC-000280`. Severity: CAT II.

Automation: [`dc_certificate_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/dc_certificate_2022.yml).

**Human/physical responsibilities and operating inputs:** The authorized DoW/ECA PKI issues the DC certificate and approves trust anchors. The role validates and imports a hash-pinned issued PFX, checks server identity/private key/validity and the approved chain. For V-254413, a Component CIO-only certificate exception retains the source-required CAT II finding. Review service selection when multiple usable server certificates exist.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

Run "MMC".

Select "Add/Remove Snap-in" from the "File" menu.

Select "Certificates" in the left pane and click "Add >".

Select "Computer Account" and click "Next".

Select the appropriate option for "Select the computer you want this snap-in to manage" and click "Finish".

Click "OK".

Select and expand the Certificates (Local Computer) entry in the left pane.

Select and expand the Personal entry in the left pane.

Select the Certificates entry in the left pane.

If no certificate for the domain controller exists in the right pane, this is a finding.

### Official remediation

Obtain a server certificate for the domain controller.

<a id="v-254413"></a>
## V-254413 — Windows Server 2022 domain controller PKI certificates must be issued by the DoW PKI or an approved External Certificate Authority (ECA).

Official identity: `SV-254413r1256693_rule` / `WN22-DC-000290`. Severity: CAT I.

Automation: [`dc_certificate_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/dc_certificate_2022.yml).

**Human/physical responsibilities and operating inputs:** The authorized DoW/ECA PKI issues the DC certificate and approves trust anchors. The role validates and imports a hash-pinned issued PFX, checks server identity/private key/validity and the approved chain. For V-254413, a Component CIO-only certificate exception retains the source-required CAT II finding. Review service selection when multiple usable server certificates exist.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

If the "Issued By" field of the PKI certificate being used by the domain controller does not indicate the issuing CA is part of the DoW PKI or an approved ECA, this is a finding.

If the certificates in use are issued by a CA authorized by the Component's CIO, this is a CAT II finding.

There are multiple sources from which lists of valid DoW CAs and approved ECAs can be obtained: 

The Global Directory Service (GDS) website provides an online source. The address for this site is https://crl.gds.disa.mil.

DoW Public Key Enablement (PKE) Engineering Support maintains the InstallRoot utility to manage DoW supported root certificates on Windows computers, which includes a list of authorized CAs. The utility package can be downloaded from the PKI and PKE Tools page on Cyber Exchange: https://www.cyber.mil/pki-pke/tools-configuration-files.

### Official remediation

Obtain a server certificate for the domain controller issued by the DoW PKI or an approved ECA.

<a id="v-254414"></a>
## V-254414 — Windows Server 2022 PKI certificates associated with user accounts must be issued by a DoW PKI or an approved External Certificate Authority (ECA).

Official identity: `SV-254414r1256694_rule` / `WN22-DC-000300`. Severity: CAT I.

Automation: [`user_pki_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_pki_2022.yml).

**Human/physical responsibilities and operating inputs:** The authorized PKI issues/links each user certificate and the personnel/security owner classifies privileged/smartcard obligations and exceptions. Native user PKI attributes, certificate identity and smartcard-related configuration are automated from the approved SID-bound inventory. Classify each certificate profile and issuing authority explicitly; Component CIO-only authority retains the CAT II finding and standard NIPR identities require the ten-digit EDI-PI at mil.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Map user accounts to PKI certificates using the appropriate User Principal Name (UPN) for the network. See PKE documentation for details.

<a id="v-254415"></a>
## V-254415 — Windows Server 2022 Active Directory user accounts, including administrators, must be configured to require the use of a Common Access Card (CAC), Personal Identity Verification (PIV)-compliant hardware token, or Alternate Logon Token (ALT) for user authentication.

Official identity: `SV-254415r1210275_rule` / `WN22-DC-000310`. Severity: CAT II.

Automation: [`user_pki_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_pki_2022.yml).

**Human/physical responsibilities and operating inputs:** The authorized PKI issues/links each user certificate and the personnel/security owner classifies privileged/smartcard obligations and exceptions. Native user PKI attributes, certificate identity and smartcard-related configuration are automated from the approved SID-bound inventory. Classify each certificate profile and issuing authority explicitly; Component CIO-only authority retains the CAT II finding and standard NIPR identities require the ten-digit EDI-PI at mil.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure all user accounts, including administrator accounts, in Active Directory to enable the option "Smart card is required for interactive logon".

Run "Active Directory Users and Computers" (available from various menus or run "dsa.msc"):

Select the OU where the user accounts are located. (By default this is the Users node; however, accounts may be under other organization-defined OUs.)

Right-click the user account and select "Properties".

Select the "Account" tab.

Check "Smart card is required for interactive logon" in the "Account Options" area.

<a id="v-254416"></a>
## V-254416 — Windows Server 2022 domain controllers must require LDAP access signing.

Official identity: `SV-254416r958908_rule` / `WN22-DC-000320`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\NTDS\Parameters\

Value Name: LDAPServerIntegrity

Value Type: REG_DWORD
Value: 0x00000002 (2)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain controller: LDAP server signing requirements to "Require signing".

<a id="v-254417"></a>
## V-254417 — Windows Server 2022 domain controllers must be configured to allow reset of machine account passwords.

Official identity: `SV-254417r991589_rule` / `WN22-DC-000330`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. It is NA for other systems.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RefusePasswordChange

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain controller: Refuse machine account password changes to "Disabled".

<a id="v-254418"></a>
## V-254418 — Windows Server 2022 Access this computer from the network user right must only be assigned to the Administrators, Authenticated Users, and 
Enterprise Domain Controllers groups on domain controllers.

Official identity: `SV-254418r1137691_rule` / `WN22-DC-000340`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Access this computer from the network to include only the following accounts or groups:

- Administrators
- Authenticated Users
- Enterprise Domain Controllers

<a id="v-254419"></a>
## V-254419 — Windows Server 2022 Add workstations to domain user right must only be assigned to the Administrators group on domain controllers.

Official identity: `SV-254419r958726_rule` / `WN22-DC-000350`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Add workstations to domain to include only the following accounts or groups:

- Administrators

<a id="v-254420"></a>
## V-254420 — Windows Server 2022 Allow log on through Remote Desktop Services user right must only be assigned to the Administrators group on domain controllers.

Official identity: `SV-254420r1137691_rule` / `WN22-DC-000360`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Allow log on through Remote Desktop Services to include only the following accounts or groups:

- Administrators

<a id="v-254421"></a>
## V-254421 — Windows Server 2022 Deny access to this computer from the network user right on domain controllers must be configured to prevent unauthenticated access.

Official identity: `SV-254421r1137691_rule` / `WN22-DC-000370`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny access to this computer from the network to include the following:

- Guests Group

<a id="v-254422"></a>
## V-254422 — Windows Server 2022 Deny log on as a batch job user right on domain controllers must be configured to prevent unauthenticated access.

Official identity: `SV-254422r1137691_rule` / `WN22-DC-000380`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on as a batch job to include the following:

- Guests Group

<a id="v-254423"></a>
## V-254423 — Windows Server 2022 Deny log on as a service user right must be configured to include no accounts or groups (blank) on domain controllers.

Official identity: `SV-254423r1137691_rule` / `WN22-DC-000390`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. A separate version applies to other systems.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are defined for the "Deny log on as a service" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeDenyServiceLogonRight" user right, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on as a service to include no entries (blank).

<a id="v-254424"></a>
## V-254424 — Windows Server 2022 Deny log on locally user right on domain controllers must be configured to prevent unauthenticated access.

Official identity: `SV-254424r1137691_rule` / `WN22-DC-000400`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on locally to include the following:

- Guests Group

<a id="v-254425"></a>
## V-254425 — Windows Server 2022 Deny log on through Remote Desktop Services user right on domain controllers must be configured to prevent unauthenticated access.

Official identity: `SV-254425r958672_rule` / `WN22-DC-000410`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on through Remote Desktop Services to include the following:

- Guests Group

<a id="v-254426"></a>
## V-254426 — Windows Server 2022 Enable computer and user accounts to be trusted for delegation user right must only be assigned to the Administrators group on domain controllers.

Official identity: `SV-254426r1256695_rule` / `WN22-DC-000420`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Enable computer and user accounts to be trusted for delegation to include only the following accounts or groups:

- Administrators

<a id="v-254427"></a>
## V-254427 — The password for the krbtgt account on a domain must be reset at least every 180 days.

Official identity: `SV-254427r991589_rule` / `WN22-DC-000430`. Severity: CAT II.

Automation: [`krbtgt_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/krbtgt_2022.yml).

**Human/physical responsibilities and operating inputs:** The domain owner schedules and approves the two reset phases and retains the actual first-reset timestamp. Run phase 2 only after the effective ticket lifetime and healthy writable-DC replication. The role pins RID 502/PDC, generates secrets internally, performs each selected reset and verifies native state; it never waits synchronously for hours or skips the source-required second phase.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This requirement is applicable to domain controllers; it is NA for other systems. 

Open "Windows PowerShell".

Enter "Get-ADUser krbtgt -Property PasswordLastSet".

If the "PasswordLastSet" date is more than 180 days old, this is a finding.

### Official remediation

Reset the password for the krbtgt account a least every 180 days. The password must be changed twice to effectively remove the password history. Changing once, waiting for replication to complete and changing again reduces the risk of issues. Changing twice in rapid succession forces clients to re-authenticate (including application services) but is desired if a compromise is suspected.

PowerShell scripts are available to accomplish this such as at the following link:

https://gallery.technet.microsoft.com/Reset-the-krbtgt-account-581a9e51

Open "Active Directory Users and Computers" (available from various menus or run "dsa.msc").

Select "Advanced Features" in the "View" menu if not previously selected.

Select the "Users" node.

Right-click on the krbtgt account and select "Reset password".

Enter a password that meets password complexity requirements.

Clear the "User must change password at next logon" check box.

The system will automatically change this to a system-generated complex password.

<a id="v-254428"></a>
## V-254428 — Windows Server 2022 must only allow administrators responsible for the member server or standalone or nondomain-joined system to have Administrator rights on the system.

Official identity: `SV-254428r958726_rule` / `WN22-MS-000010`. Severity: CAT I.

Automation: [`administrators_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/administrators_2022.yml).

**Human/physical responsibilities and operating inputs:** The system/domain owner decides which exact SIDs are responsible administrators and approves the member-server administration group. Actual membership and approved additions/removals are automated; the active connection identity remains protected. Review nested membership and role ownership, not just display names.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Open "Computer Management".

Navigate to "Groups" under "Local Users and Groups".

Review the local "Administrators" group.

Only administrator groups or accounts responsible for administration of the system may be members of the group.

For domain-joined member servers, the Domain Admins group must be replaced by a domain member server administrator group.

Standard user accounts must not be members of the local Administrator group.

If accounts that do not have responsibility for administration of the system are members of the local Administrators group, this is a finding.

If the built-in Administrator account or other required administrative accounts are found on the system, this is not a finding.

### Official remediation

Configure the local "Administrators" group to include only administrator groups or accounts responsible for administration of the system.

For domain-joined member servers, replace the Domain Admins group with a domain member server administrator group. 

Remove any standard user accounts.

<a id="v-254429"></a>
## V-254429 — Windows Server 2022 local administrator accounts must have their privileged token filtered to prevent elevated privileges from being used over the network on domain-joined member servers.

Official identity: `SV-254429r958518_rule` / `WN22-MS-000020`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System

Value Name:  LocalAccountTokenFilterPolicy

Type:  REG_DWORD
Value: 0x00000000 (0)

This setting may cause issues with some network scanning tools if local administrative accounts are used remotely. Scans must use domain accounts where possible. If a local administrative account must be used, temporarily enabling the privileged token by configuring the registry value to "1" may be required.

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> MS Security Guide >> Apply UAC restrictions to local accounts on network logons to "Enabled".

This policy setting requires the installation of the SecGuide custom templates included with the STIG package. "SecGuide.admx" and " SecGuide.adml" must be copied to the \Windows\PolicyDefinitions and \Windows\PolicyDefinitions\en-US directories respectively.

<a id="v-254430"></a>
## V-254430 — Windows Server 2022 local users on domain-joined member servers must not be enumerated.

Official identity: `SV-254430r958478_rule` / `WN22-MS-000030`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\System\

Value Name: EnumerateLocalUsers

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Logon >> Enumerate local users on domain-joined computers to "Disabled".

<a id="v-254431"></a>
## V-254431 — Windows Server 2022 must restrict unauthenticated Remote Procedure Call (RPC) clients from connecting to the RPC server on domain-joined member servers and standalone or nondomain-joined systems.

Official identity: `SV-254431r971545_rule` / `WN22-MS-000040`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This applies to member servers and standalone or nondomain-joined systems, it is NA for domain controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Policies\Microsoft\Windows NT\Rpc\

Value Name:  RestrictRemoteClients

Type:  REG_DWORD
Value:  0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Remote Procedure Call >> Restrict Unauthenticated RPC clients to "Enabled" with "Authenticated" selected.

<a id="v-254432"></a>
## V-254432 — Windows Server 2022 must limit the caching of logon credentials to four or less on domain-joined member servers.

Official identity: `SV-254432r991589_rule` / `WN22-MS-000050`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to member servers. For domain controllers and standalone or nondomain-joined systems, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\

Value Name:  CachedLogonsCount

Value Type:  REG_SZ
Value:  4 (or less)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Interactive Logon: Number of previous logons to cache (in case Domain Controller is not available) to "4" logons or less.

<a id="v-254433"></a>
## V-254433 — Windows Server 2022 must restrict remote calls to the Security Account Manager (SAM) to Administrators on domain-joined member servers and standalone or nondomain-joined systems.

Official identity: `SV-254433r1106522_rule` / `WN22-MS-000060`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This applies to member servers and standalone or nondomain-joined systems; it is NA for domain controllers.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictRemoteSAM

Value Type: REG_SZ
Value: O:BAG:BAD:(A;;RC;;;BA)

### Official remediation

Navigate to the policy Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Restrict clients allowed to make remote calls to SAM. 

Select "Edit Security" to configure the "Security descriptor:".

Add "Administrators" in "Group or user names:" if it is not already listed (this is the default).

Select "Administrators" in "Group or user names:".

Select "Allow" for "Remote Access" in "Permissions for "Administrators".

Click "OK".

The "Security descriptor:" must be populated with "O:BAG:BAD:(A;;RC;;;BA) for the policy to be enforced.

If an application requires this user right, this would not be a finding. Vendor documentation must support the requirement for having the user right. The requirement must be documented and approved by the information system security officer (ISSO).

<a id="v-254434"></a>
## V-254434 — Windows Server 2022 Access this computer from the network user right must only be assigned to the Administrators and Authenticated Users groups on domain-joined member servers and standalone or nondomain-joined systems.

Official identity: `SV-254434r1137691_rule` / `WN22-MS-000070`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Access this computer from the network to include only the following accounts or groups:

- Administrators
- Authenticated Users

<a id="v-254435"></a>
## V-254435 — Windows Server 2022 Deny access to this computer from the network user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and local accounts and from unauthenticated access on all systems.

Official identity: `SV-254435r1137691_rule` / `WN22-MS-000080`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny access to this computer from the network to include the following:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- "Local account and member of Administrators group" or "Local account" (see Note below)

All Systems:
- Guests group

Note: These are built-in security groups. "Local account" is more restrictive but may cause issues on servers such as systems that provide failover clustering.

<a id="v-254436"></a>
## V-254436 — Windows Server 2022 Deny log on as a batch job user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and from unauthenticated access on all systems.

Official identity: `SV-254436r1137691_rule` / `WN22-MS-000090`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on as a batch job to include the following:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group

<a id="v-254437"></a>
## V-254437 — Windows Server 2022 Deny log on as a service user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts. No other groups or accounts must be assigned this right.

Official identity: `SV-254437r1137691_rule` / `WN22-MS-000100`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This applies to member servers. A separate version applies to domain controllers.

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

If any SIDs are defined for the user right on nondomain-joined systems, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on as a service to include the following:

Domain systems:
- Enterprise Admins Group
- Domain Admins Group

<a id="v-254438"></a>
## V-254438 — Windows Server 2022 Deny log on locally user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and from unauthenticated access on all systems.

Official identity: `SV-254438r1137691_rule` / `WN22-MS-000110`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on locally to include the following:

Domain Systems Only:
- Enterprise Admins Group
- Domain Admins Group

All Systems:
- Guests Group

<a id="v-254439"></a>
## V-254439 — Windows Server 2022 Deny log on through Remote Desktop Services user right on domain-joined member servers must be configured to prevent access from highly privileged domain accounts and all local accounts and from unauthenticated access on all systems.

Official identity: `SV-254439r958672_rule` / `WN22-MS-000120`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Deny log on through Remote Desktop Services to include the following:

Domain Systems Only:
- Enterprise Admins group
- Domain Admins group
- Local account (see Note below)

All Systems:
- Guests group

Note: "Local account" is referring to the Windows built-in security group.

<a id="v-254440"></a>
## V-254440 — Windows Server 2022 Enable computer and user accounts to be trusted for delegation user right must not be assigned to any groups or accounts on domain-joined member servers and standalone or nondomain-joined systems.

Official identity: `SV-254440r958726_rule` / `WN22-MS-000130`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This applies to member servers and standalone or nondomain-joined systems. A separate version applies to domain controllers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Enable computer and user accounts to be trusted for delegation" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeEnableDelegationPrivilege" user right, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Enable computer and user accounts to be trusted for delegation to be defined but containing no entries (blank).

<a id="v-254441"></a>
## V-254441 — Windows Server 2022 must be running Credential Guard on domain-joined member servers.

Official identity: `SV-254441r1260031_rule` / `WN22-MS-000140`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

For domain controllers and standalone or nondomain-joined systems, this is NA.
If the system is being used as an Exchange server, this requirement is not applicable.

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

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Templates >> System >> Device Guard >> Turn On Virtualization Based Security to "Enabled" with "Enabled with UEFI lock" selected for "Credential Guard Configuration".

A Microsoft article on Credential Guard system requirement can be found at the following link:

https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-requirements

Severity Override Guidance: The AO can allow the severity override if they have reviewed the overall protection provided to the affected servers that are not capable of complying with the Credential Guard requirement. Items that must be reviewed/considered for compliance or mitigation for non-Credential Guard compliance are:

The use of Microsoft Local Administrator Password Solution (LAPS) or similar products to control different local administrative passwords for all affected servers. This is to include a strict password change requirement (180 days or less).
....
Strict separation of roles and duties. Server administrator credentials cannot be used on Windows 10 desktop to administer it. Documentation of all exceptions must be supplied.
....
Use of a Privileged Access Workstation (PAW) and adherence to the Clean Source principle for administering affected servers. 
....
Boundary Protection that is currently in place to protect from vulnerabilities in the network/servers.
....
Windows Defender rule block credential stealing from LSASS.exe is applied. This rule can only be applied if Windows Defender is in use.
....
The overall number of vulnerabilities that are unmitigated on the network/servers.

<a id="v-254442"></a>
## V-254442 — Windows Server 2022 must have the DoW Root Certificate Authority (CA) certificates installed in the Trusted Root Store.

Official identity: `SV-254442r1256698_rule` / `WN22-PK-000010`. Severity: CAT II.

Automation: [`certificates_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/certificates_2022.yml).

**Human/physical responsibilities and operating inputs:** The PKI authority approves a complete current certificate manifest; the 2022 common-name examples are explicitly non-exhaustive. Obtain authentic public artifacts and the approved FBCA tool/signer/current-user context. Import, approved retirement, validity/class/store inspection and both FBCA contexts are automated. Classified/other-network PKI decisions and issuance remain manual authority responsibilities.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the DoW Root CA certificates are installed as Trusted Root Certification Authorities.

The certificates referenced below apply to unclassified systems; refer to PKE documentation for other networks.

Run "PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\root | Where Subject -Like "*DoD*" | FL Subject, NotAfter

If valid (and unexpired) DoW Root CA certificates (like those below) are not listed, this is a finding. 

Note: The Common Names (CN) below are examples. Verify that the "CN" displayed is a DoW Root CA and is not expired. 

Subject: CN=DoD Root CA 3, OU=PKI, OU=DoD, O=U.S. Government, C=US
NotAfter: 12/30/2029

Subject: CN=DoD Root CA 5, OU=PKI, OU=DoD, O=U.S. Government, C=US
NotAfter: 6/14/2041

Subject: CN=DoD Root CA 6 OU=PKI, OU=DoD, O=U.S. Government, C=US
NotAfter: 1/24/2053

Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File" and "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to Trusted Root Certification Authorities >> Certificates.

For each of the DoW Root CA certificates noted below:

Right-click on the certificate and select "Open".

Select the "Details" tab.

Verify that the Expiration Date is a future date.

Scroll to the bottom and select "Subject".

If valid (and unexpired) DoW Root CA certificates (such as those below) are not listed, this is a finding.
  
DoD Root CA 3 
DoD Root CA 5 
DoD Root CA 6

### Official remediation

Install valid and unexpired DoW Root CA certificates.

The list below is not to be treated as exhaustive. The STIG should not be used as a definitive resource for the organizationally approved certificates for the systems.

DoD Root CA 3
DoD Root CA 5                                               
DoD Root CA 6

The InstallRoot tool is available on Cyber Exchange at https://cyber.mil/pki-pke/tools-configuration-files. Certificate bundles published by the PKI can be found at https://crl.gds.disa.mil/.

<a id="v-254443"></a>
## V-254443 — Windows Server 2022 must have the DoW Interoperability Root Certificate Authority (CA) cross-certificates installed in the Untrusted Certificates Store on unclassified systems.

Official identity: `SV-254443r1256701_rule` / `WN22-PK-000020`. Severity: CAT II.

Automation: [`certificates_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/certificates_2022.yml).

**Human/physical responsibilities and operating inputs:** The PKI authority approves a complete current certificate manifest; the 2022 common-name examples are explicitly non-exhaustive. Obtain authentic public artifacts and the approved FBCA tool/signer/current-user context. Import, approved retirement, validity/class/store inspection and both FBCA contexts are automated. Classified/other-network PKI decisions and issuance remain manual authority responsibilities.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is applicable to unclassified systems. It is not applicable for others.

Open "PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\disallowed | Where {$_.Issuer -Like "*DoD Interoperability*" -and $_.Subject -Like "*DoD*"} | FL Subject, NotAfter

If valid (and unexpired) DoW Interoperability cross-certificates (such as those below) are not listed, this is a finding. 

Subject: CN=DoD Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
NotAfter: 11/24/2030 

Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File", "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to Untrusted Certificates >> Certificates.

For each DoW Interoperability Root CA certificate displayed:

Right-click on the certificate and select "Open".

Select the "Details" tab.

Verify that the Expiration Date is a future date.

Scroll to the bottom and select "Subject".

If any of the certificates listed do not include "DoD Interoperability Root CA" in the Subject (CN) name or are expired, this is a finding.

Note: The list below should not be relied upon as a complete set of possible DoW Interoperability Root CA cross-certificates.

DoD Interoperability Root CA 2

Note: Interoperability cross-certificates will have a different value (such as "...Root CA 6") in the 'Issued To'  field than in the 'Subject' and 'Issuer' fields.

### Official remediation

Install valid and unexpired DoW Interoperability Root CA cross-certificates on unclassified systems.

The list below is not to be treated as exhaustive. The STIG should not be used as a definitive resource for the organizationally approved certificates for the systems.

DoD Interoperability Root CA 2          

Administrators must run the Federal Bridge Certification Authority (FBCA) Cross-Certificate Removal Tool once as an administrator and once as the current user.

The FBCA Cross-Certificate Remover Tool and User Guide are available on Cyber Exchange at https://cyber.mil/pki-pke/tools-configuration-files. Certificate bundles published by the PKI can be found at https://crl.gds.disa.mil/.

<a id="v-254444"></a>
## V-254444 — Windows Server 2022 must have the US DoW CCEB Interoperability Root CA cross-certificates in the Untrusted Certificates Store on unclassified systems.

Official identity: `SV-254444r1256704_rule` / `WN22-PK-000030`. Severity: CAT II.

Automation: [`certificates_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/certificates_2022.yml).

**Human/physical responsibilities and operating inputs:** The PKI authority approves a complete current certificate manifest; the 2022 common-name examples are explicitly non-exhaustive. Obtain authentic public artifacts and the approved FBCA tool/signer/current-user context. Import, approved retirement, validity/class/store inspection and both FBCA contexts are automated. Classified/other-network PKI decisions and issuance remain manual authority responsibilities.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is applicable to unclassified systems. It is not applicable for others.

Open "PowerShell" as an administrator.

Execute the following command:

Get-ChildItem -Path Cert:Localmachine\disallowed | Where Issuer -Like "*CCEB Interoperability*" | FL Subject, NotAfter

If valid (and unexpired) US DoW CCEB Interoperability Root CA certificates (such as those below) are not displayed, this is a finding. 

Note: The Common Names (CN) below are examples. Verify the "CN" displayed is a DoW CCEB Interoperability Root CA and is not expired.

Subject: CN=US DoD CCEB Interoperability Root CA 2, OU=PKI, OU=DoD, O=U.S. Government, C=US
NotAfter: 12/30/2030 

Alternately, use the Certificates MMC snap-in:

Run "MMC".

Select "File", "Add/Remove Snap-in".

Select "Certificates" and click "Add".

Select "Computer account" and click "Next".

Select "Local computer: (the computer this console is running on)" and click "Finish".

Click "OK".

Expand "Certificates" and navigate to Untrusted Certificates >> Certificates.

For each US DoW CCEB Interoperability Root CA certificate displayed:

Right-click on the certificate and select "Open".

Select the "Details" tab.

Verify that the Expiration Date is a future date.

Scroll to the bottom and select "Subject".

If any of the certificates listed do not include "DoD Interoperability Root CA" in the Subject (CN) name or are expired, this is a finding.

US DoD CCEB Interoperability Root CA 2   

Note: Interoperability cross-certificates will have a different value (such as "...Root CA 6") in the 'Issued To'  field than in the 'Subject' and 'Issuer' fields.

### Official remediation

Install valid and unexpired US DoW CCEB Interoperability Root CA cross-certificate on unclassified systems.

The list below is not to be treated as exhaustive. The STIG should not be used as a definitive resource for the organizationally approved certificates for the systems.

US DOD CCEB Interoperability Root CA 2

Administrators must run the Federal Bridge Certification Authority (FBCA) Cross-Certificate Removal Tool once as an administrator and once as the current user.

The FBCA Cross-Certificate Remover Tool and User Guide are available on Cyber Exchange at https://cyber.mil/pki-pke/tools-configuration-files. Certificate bundles published by the PKI can be found at https://crl.gds.disa.mil/.

<a id="v-254445"></a>
## V-254445 — Windows Server 2022 must have the built-in guest account disabled.

Official identity: `SV-254445r958504_rule` / `WN22-SO-000010`. Severity: CAT II.

Automation: [`probe`](../../../../../roles/windows_manage_stig/tasks/2022/checks/probe.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Guest account status" is not set to "Disabled", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "EnableGuestAccount" equals "1" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Accounts: Guest account status to "Disabled".

<a id="v-254446"></a>
## V-254446 — Windows Server 2022 must prevent local accounts with blank passwords from being used from the network.

Official identity: `SV-254446r991589_rule` / `WN22-SO-000020`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: LimitBlankPasswordUse

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Accounts: Limit local account use of blank passwords to console logon only to "Enabled".

<a id="v-254447"></a>
## V-254447 — Windows Server 2022 built-in administrator account must be renamed.

Official identity: `SV-254447r991589_rule` / `WN22-SO-000030`. Severity: CAT II.

Automation: [`rename_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/rename_2022.yml).

**Human/physical responsibilities and operating inputs:** The system/domain owner chooses a nondefault built-in account name and approves downstream identity dependencies. SID-bound local/domain renaming and effective policy/identity verification are automated; the active connection identity is protected.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Rename administrator account" is not set to a value other than "Administrator", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "NewAdministratorName" is not something other than "Administrator" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Accounts: Rename administrator account to a name other than "Administrator".

<a id="v-254448"></a>
## V-254448 — Windows Server 2022 built-in guest account must be renamed.

Official identity: `SV-254448r991589_rule` / `WN22-SO-000040`. Severity: CAT II.

Automation: [`rename_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/rename_2022.yml).

**Human/physical responsibilities and operating inputs:** The system/domain owner chooses a nondefault built-in account name and approves downstream identity dependencies. SID-bound local/domain renaming and effective policy/identity verification are automated; the active connection identity is protected.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Accounts: Rename guest account" is not set to a value other than "Guest", this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas SecurityPolicy /CFG C:\Path\FileName.Txt

If "NewGuestName" is not something other than "Guest" in the file, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Accounts: Rename guest account to a name other than "Guest".

<a id="v-254449"></a>
## V-254449 — Windows Server 2022 must force audit policy subcategory settings to override audit policy category settings.

Official identity: `SV-254449r958442_rule` / `WN22-SO-000050`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: SCENoApplyLegacyAuditPolicy

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Audit: Force audit policy subcategory settings (Windows Vista or later) to override audit policy category settings to "Enabled".

<a id="v-254450"></a>
## V-254450 — Windows Server 2022 setting Domain member: Digitally encrypt or sign secure channel data (always) must be configured to Enabled.

Official identity: `SV-254450r958908_rule` / `WN22-SO-000060`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RequireSignOrSeal

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Digitally encrypt or sign secure channel data (always) to "Enabled".

<a id="v-254451"></a>
## V-254451 — Windows Server 2022 setting Domain member: Digitally encrypt secure channel data (when possible) must be configured to Enabled.

Official identity: `SV-254451r958908_rule` / `WN22-SO-000070`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: SealSecureChannel

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Digitally encrypt secure channel data (when possible) to "Enabled".

<a id="v-254452"></a>
## V-254452 — Windows Server 2022 setting Domain member: Digitally sign secure channel data (when possible) must be configured to Enabled.

Official identity: `SV-254452r958908_rule` / `WN22-SO-000080`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: SignSecureChannel

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Digitally sign secure channel data (when possible) to "Enabled".

<a id="v-254453"></a>
## V-254453 — Windows Server 2022 computer account password must not be prevented from being reset.

Official identity: `SV-254453r971545_rule` / `WN22-SO-000090`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: DisablePasswordChange

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Disable machine account password changes to "Disabled".

<a id="v-254454"></a>
## V-254454 — Windows Server 2022 maximum age for machine account passwords must be configured to 30 days or less.

Official identity: `SV-254454r991589_rule` / `WN22-SO-000100`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is the default configuration for this setting (30 days).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: MaximumPasswordAge

Value Type: REG_DWORD
Value: 0x0000001e (30) (or less, but not 0)

### Official remediation

This is the default configuration for this setting (30 days).

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Maximum machine account password age to "30" or less (excluding "0", which is unacceptable).

<a id="v-254455"></a>
## V-254455 — Windows Server 2022 must be configured to require a strong session key.

Official identity: `SV-254455r958908_rule` / `WN22-SO-000110`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\Netlogon\Parameters\

Value Name: RequireStrongKey

Value Type: REG_DWORD
Value: 0x00000001 (1)
 
This setting may prevent a system from being joined to a domain if not configured consistently between systems.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Domain member: Require strong (Windows 2000 or Later) session key to "Enabled".

<a id="v-254456"></a>
## V-254456 — Windows Server 2022 machine inactivity limit must be set to 15 minutes or less, locking the system with the screen saver.

Official identity: `SV-254456r958400_rule` / `WN22-SO-000120`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: InactivityTimeoutSecs

Value Type: REG_DWORD
Value: 0x00000384 (900) (or less, excluding "0" which is effectively disabled)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Interactive logon: Machine inactivity limit to "900" seconds or less, excluding "0" which is effectively disabled.

<a id="v-254457"></a>
## V-254457 — Windows Server 2022 required legal notice must be configured to display before console logon.

Official identity: `SV-254457r958390_rule` / `WN22-SO-000130`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Interactive Logon: Message text for users attempting to log on to the following:

You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.

By using this IS (which includes any device attached to this IS), you consent to the following conditions:

-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.

-At any time, the USG may inspect and seize data stored on this IS.

-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.

-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.

-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details.

<a id="v-254459"></a>
## V-254459 — Windows Server 2022 Smart Card removal option must be configured to Force Logoff or Lock Workstation.

Official identity: `SV-254459r991589_rule` / `WN22-SO-000150`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\
 
Value Name: scremoveoption

Value Type: REG_SZ
Value: 1 (Lock Workstation) or 2 (Force Logoff)

If configuring this on servers causes issues, such as terminating users' remote sessions, and the organization has a policy in place that any other sessions on the servers, such as administrative console logons, are manually locked or logged off when unattended or not in use, this would be acceptable. This must be documented with the Information System Security Officer (ISSO).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Interactive logon: Smart card removal behavior to "Lock Workstation" or "Force Logoff".

<a id="v-254460"></a>
## V-254460 — Windows Server 2022 setting Microsoft network client: Digitally sign communications (always) must be configured to Enabled.

Official identity: `SV-254460r958908_rule` / `WN22-SO-000160`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name: RequireSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Microsoft network client: Digitally sign communications (always) to "Enabled".

<a id="v-254461"></a>
## V-254461 — Windows Server 2022 setting Microsoft network client: Digitally sign communications (if server agrees) must be configured to Enabled.

Official identity: `SV-254461r958908_rule` / `WN22-SO-000170`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name: EnableSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Microsoft network client: Digitally sign communications (if server agrees) to "Enabled".

<a id="v-254462"></a>
## V-254462 — Windows Server 2022 unencrypted passwords must not be sent to third-party Server Message Block (SMB) servers.

Official identity: `SV-254462r987796_rule` / `WN22-SO-000180`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters\

Value Name:  EnablePlainTextPassword

Value Type:  REG_DWORD
Value:  0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Microsoft Network Client: Send unencrypted password to third-party SMB servers to "Disabled".

<a id="v-254463"></a>
## V-254463 — Windows Server 2022 setting Microsoft network server: Digitally sign communications (always) must be configured to Enabled.

Official identity: `SV-254463r958908_rule` / `WN22-SO-000190`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: RequireSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Microsoft network server: Digitally sign communications (always) to "Enabled".

<a id="v-254464"></a>
## V-254464 — Windows Server 2022 setting Microsoft network server: Digitally sign communications (if client agrees) must be configured to Enabled.

Official identity: `SV-254464r958908_rule` / `WN22-SO-000200`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: EnableSecuritySignature

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Microsoft network server: Digitally sign communications (if client agrees) to "Enabled".

<a id="v-254465"></a>
## V-254465 — Windows Server 2022 must not allow anonymous SID/Name translation.

Official identity: `SV-254465r991589_rule` / `WN22-SO-000210`. Severity: CAT I.

Automation: [`account_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/account_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options.

If the value for "Network access: Allow anonymous SID/Name translation" is not set to "Disabled", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Allow anonymous SID/Name translation to "Disabled".

<a id="v-254466"></a>
## V-254466 — Windows Server 2022 must not allow anonymous enumeration of Security Account Manager (SAM) accounts.

Official identity: `SV-254466r991589_rule` / `WN22-SO-000220`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictAnonymousSAM

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Do not allow anonymous enumeration of SAM accounts to "Enabled".

<a id="v-254467"></a>
## V-254467 — Windows Server 2022 must not allow anonymous enumeration of shares.

Official identity: `SV-254467r1137695_rule` / `WN22-SO-000230`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: RestrictAnonymous

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Do not allow anonymous enumeration of SAM accounts and shares to "Enabled".

<a id="v-254468"></a>
## V-254468 — Windows Server 2022 must be configured to prevent anonymous users from having the same permissions as the Everyone group.

Official identity: `SV-254468r991589_rule` / `WN22-SO-000240`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: EveryoneIncludesAnonymous

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Let Everyone permissions apply to anonymous users to "Disabled".

<a id="v-254469"></a>
## V-254469 — Windows Server 2022 must restrict anonymous access to Named Pipes and Shares.

Official identity: `SV-254469r1137695_rule` / `WN22-SO-000250`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LanManServer\Parameters\

Value Name: RestrictNullSessAccess

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network access: Restrict anonymous access to Named Pipes and Shares to "Enabled".

<a id="v-254470"></a>
## V-254470 — Windows Server 2022 services using Local System that use Negotiate when reverting to NTLM authentication must use the computer identity instead of authenticating anonymously.

Official identity: `SV-254470r991589_rule` / `WN22-SO-000260`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\

Value Name: UseMachineId

Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Allow Local System to use computer identity for NTLM to "Enabled".

<a id="v-254471"></a>
## V-254471 — Windows Server 2022 must prevent NTLM from falling back to a Null session.

Official identity: `SV-254471r991589_rule` / `WN22-SO-000270`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\MSV1_0\

Value Name: allownullsessionfallback

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Allow LocalSystem NULL session fallback to "Disabled".

<a id="v-254472"></a>
## V-254472 — Windows Server 2022 must prevent PKU2U authentication using online identities.

Official identity: `SV-254472r991589_rule` / `WN22-SO-000280`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\LSA\pku2u\

Value Name: AllowOnlineID

Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Allow PKU2U authentication requests to this computer to use online identities to "Disabled".

<a id="v-254473"></a>
## V-254473 — Windows Server 2022 Kerberos encryption types must be configured to prevent the use of DES and RC4 encryption suites.

Official identity: `SV-254473r971535_rule` / `WN22-SO-000290`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters\

Value Name: SupportedEncryptionTypes

Value Type: REG_DWORD
Value: 0x7ffffff8 (2147483640)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Configure encryption types allowed for Kerberos to "Enabled" with only the following selected:

AES128_HMAC_SHA1
AES256_HMAC_SHA1
Future encryption types

Note: Organizations with domain controllers running earlier versions of Windows where RC4 encryption is enabled, selecting "The other domain supports Kerberos AES Encryption" on domain trusts, may be required to allow client communication across the trust relationship.

<a id="v-254474"></a>
## V-254474 — Windows Server 2022 must be configured to prevent the storage of the LAN Manager hash of passwords.

Official identity: `SV-254474r1051107_rule` / `WN22-SO-000300`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: NoLMHash

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Do not store LAN Manager hash value on next password change to "Enabled".

<a id="v-254475"></a>
## V-254475 — Windows Server 2022 LAN Manager authentication level must be configured to send NTLMv2 response only and to refuse LM and NTLM.

Official identity: `SV-254475r991589_rule` / `WN22-SO-000310`. Severity: CAT I.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\

Value Name: LmCompatibilityLevel

Value Type: REG_DWORD
Value: 0x00000005 (5)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: LAN Manager authentication level to "Send NTLMv2 response only. Refuse LM & NTLM".

<a id="v-254476"></a>
## V-254476 — Windows Server 2022 must be configured to at least negotiate signing for LDAP client signing.

Official identity: `SV-254476r991589_rule` / `WN22-SO-000320`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Services\LDAP\

Value Name: LDAPClientIntegrity

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: LDAP client signing requirements to "Negotiate signing" at a minimum.

<a id="v-254477"></a>
## V-254477 — Windows Server 2022 session security for NTLM SSP-based clients must be configured to require NTLMv2 session security and 128-bit encryption.

Official identity: `SV-254477r991589_rule` / `WN22-SO-000330`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\

Value Name: NTLMMinClientSec

Value Type: REG_DWORD
Value: 0x20080000 (537395200)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Minimum session security for NTLM SSP based (including secure RPC) clients to "Require NTLMv2 session security" and "Require 128-bit encryption" (all options selected).

<a id="v-254478"></a>
## V-254478 — Windows Server 2022 session security for NTLM SSP-based servers must be configured to require NTLMv2 session security and 128-bit encryption.

Official identity: `SV-254478r991589_rule` / `WN22-SO-000340`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0\

Value Name: NTLMMinServerSec

Value Type: REG_DWORD
Value: 0x20080000 (537395200)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> Network security: Minimum session security for NTLM SSP based (including secure RPC) servers to "Require NTLMv2 session security" and "Require 128-bit encryption" (all options selected).

<a id="v-254479"></a>
## V-254479 — Windows Server 2022 users must be required to enter a password to access private keys stored on the computer.

Official identity: `SV-254479r958450_rule` / `WN22-SO-000350`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive:  HKEY_LOCAL_MACHINE
Registry Path:  \SOFTWARE\Policies\Microsoft\Cryptography\

Value Name:  ForceKeyProtection

Type:  REG_DWORD
Value:  0x00000002 (2)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> System cryptography: Force strong key protection for user keys stored on the computer to "User must enter a password each time they use a key".

<a id="v-254480"></a>
## V-254480 — Windows Server 2022 must be configured to use FIPS-compliant algorithms for encryption, hashing, and signing.

Official identity: `SV-254480r1137699_rule` / `WN22-SO-000360`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

This is NA if the host is running SharePoint.                                                                               If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SYSTEM\CurrentControlSet\Control\Lsa\FIPSAlgorithmPolicy\

Value Name: Enabled

Value Type: REG_DWORD
Value: 0x00000001 (1)
 
Clients with this setting enabled will not be able to communicate via digitally encrypted or signed protocols with servers that do not support these algorithms. Both the browser and web server must be configured to use TLS; otherwise the browser will not be able to connect to a secure site.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> System cryptography: Use FIPS compliant algorithms for encryption, hashing, and signing to "Enabled".

<a id="v-254481"></a>
## V-254481 — Windows Server 2022 default permissions of global system objects must be strengthened.

Official identity: `SV-254481r991589_rule` / `WN22-SO-000370`. Severity: CAT III.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SYSTEM\CurrentControlSet\Control\Session Manager\

Value Name: ProtectionMode

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> System objects: Strengthen default permissions of internal system objects (e.g., Symbolic Links) to "Enabled".

<a id="v-254482"></a>
## V-254482 — Windows Server 2022 User Account Control (UAC) approval mode for the built-in Administrator must be enabled.

Official identity: `SV-254482r1051108_rule` / `WN22-SO-000380`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: FilterAdministratorToken

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Admin Approval Mode for the Built-in Administrator account to "Enabled".

<a id="v-254483"></a>
## V-254483 — Windows Server 2022 UIAccess applications must not be allowed to prompt for elevation without using the secure desktop.

Official identity: `SV-254483r958518_rule` / `WN22-SO-000390`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableUIADesktopToggle

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Allow UIAccess applications to prompt for elevation without using the secure desktop to "Disabled".

<a id="v-254484"></a>
## V-254484 — Windows Server 2022 User Account Control (UAC) must, at a minimum, prompt administrators for consent on the secure desktop.

Official identity: `SV-254484r958518_rule` / `WN22-SO-000400`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: ConsentPromptBehaviorAdmin

Value Type: REG_DWORD
Value: 0x00000002 (2) (Prompt for consent on the secure desktop)
0x00000001 (1) (Prompt for credentials on the secure desktop)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Behavior of the elevation prompt for administrators in Admin Approval Mode to "Prompt for consent on the secure desktop".

The more secure option for this setting, "Prompt for credentials on the secure desktop", would also be acceptable.

<a id="v-254485"></a>
## V-254485 — Windows Server 2022 User Account Control (UAC) must automatically deny standard user requests for elevation.

Official identity: `SV-254485r1051109_rule` / `WN22-SO-000410`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: ConsentPromptBehaviorUser

Value Type: REG_DWORD
Value: 0x00000000 (0)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Behavior of the elevation prompt for standard users to "Automatically deny elevation requests".

<a id="v-254486"></a>
## V-254486 — Windows Server 2022 User Account Control (UAC) must be configured to detect application installations and prompt for elevation.

Official identity: `SV-254486r958518_rule` / `WN22-SO-000420`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableInstallerDetection

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Detect application installations and prompt for elevation to "Enabled".

<a id="v-254487"></a>
## V-254487 — Windows Server 2022 User Account Control (UAC) must only elevate UIAccess applications that are installed in secure locations.

Official identity: `SV-254487r958518_rule` / `WN22-SO-000430`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableSecureUIAPaths

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Only elevate UIAccess applications that are installed in secure locations to "Enabled".

<a id="v-254488"></a>
## V-254488 — Windows Server 2022 User Account Control (UAC) must run all administrators in Admin Approval Mode, enabling UAC.

Official identity: `SV-254488r1051110_rule` / `WN22-SO-000440`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableLUA

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Run all administrators in Admin Approval Mode to "Enabled".

<a id="v-254489"></a>
## V-254489 — Windows Server 2022 User Account Control (UAC) must virtualize file and registry write failures to per-user locations.

Official identity: `SV-254489r958518_rule` / `WN22-SO-000450`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

UAC requirements are NA for Server Core installations (this is the default installation option for Windows Server 2022 versus Server with Desktop Experience).

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE 
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\

Value Name: EnableVirtualization

Value Type: REG_DWORD
Value: 0x00000001 (1)

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> Security Options >> User Account Control: Virtualize file and registry write failures to per-user locations to "Enabled".

<a id="v-254490"></a>
## V-254490 — Windows Server 2022 must preserve zone information when saving attachments.

Official identity: `SV-254490r1260035_rule` / `WN22-UC-000010`. Severity: CAT II.

Automation: [`zone_2022`](../../../../../roles/windows_manage_stig/tasks/2022/checks/zone_2022.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual Windows configuration: discover loaded/unloaded/default profiles, read private disposable copies for audit, and remove only a source-violating SaveZoneInformation value. Investigate any inaccessible profile; do not exempt it or call it compliant.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Note: This Check must be performed for each interactive user profile on the system.
 
The default behavior is for Windows to mark file attachments with their zone information.

If the registry Value Name below does not exist, this is not a finding.

If it exists and is configured with a value of "2", this is not a finding.

If it exists and is configured with a value of "1", this is a finding.

Registry Hive: HKEY_CURRENT_USER
Registry Path: \SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments\

Value Name: SaveZoneInformation

Value Type: REG_DWORD
Value: 0x00000002 (2) (or if the Value Name does not exist)

Note: This requirement is applicable to profiles for interactive logins. It is not applicable for Service accounts.

To determine the system's enabled user profiles:
Run "PowerShell" as an administrator.

Execute the following command:
Get-LocalUser | Where-Object {$_.Enabled -eq $true}

### Official remediation

The default behavior is for Windows to mark file attachments with their zone information.

If this needs to be corrected, for each user profile on the system configure the policy value for User Configuration >> Administrative Templates >> Windows Components >> Attachment Manager >> Do not preserve zone information in file attachments to "Not Configured" or "Disabled".

<a id="v-254491"></a>
## V-254491 — Windows Server 2022 Access Credential Manager as a trusted caller user right must not be assigned to any groups or accounts.

Official identity: `SV-254491r958726_rule` / `WN22-UR-000010`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Access Credential Manager as a trusted caller" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeTrustedCredManAccessPrivilege" user right, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Access Credential Manager as a trusted caller to be defined but containing no entries (blank).

<a id="v-254492"></a>
## V-254492 — Windows Server 2022 Act as part of the operating system user right must not be assigned to any groups or accounts.

Official identity: `SV-254492r958726_rule` / `WN22-UR-000020`. Severity: CAT I.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

Passwords for accounts with this user right must be protected as highly privileged accounts.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Act as part of the operating system to be defined but containing no entries (blank).

<a id="v-254493"></a>
## V-254493 — Windows Server 2022 Allow log on locally user right must only be assigned to the Administrators group.

Official identity: `SV-254493r1137691_rule` / `WN22-UR-000030`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Allow log on locally to include only the following accounts or groups:

- Administrators

<a id="v-254494"></a>
## V-254494 — Windows Server 2022 back up files and directories user right must only be assigned to the Administrators group.

Official identity: `SV-254494r958726_rule` / `WN22-UR-000040`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Back up files and directories to include only the following accounts or groups:

- Administrators

<a id="v-254495"></a>
## V-254495 — Windows Server 2022 create a pagefile user right must only be assigned to the Administrators group.

Official identity: `SV-254495r958726_rule` / `WN22-UR-000050`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Create a pagefile to include only the following accounts or groups:

- Administrators

<a id="v-254496"></a>
## V-254496 — Windows Server 2022 create a token object user right must not be assigned to any groups or accounts.

Official identity: `SV-254496r958726_rule` / `WN22-UR-000060`. Severity: CAT I.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

Passwords for application accounts with this user right must be protected as highly privileged accounts.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Create a token object to be defined but containing no entries (blank).

<a id="v-254497"></a>
## V-254497 — Windows Server 2022 create global objects user right must only be assigned to Administrators, Service, Local Service, and Network Service.

Official identity: `SV-254497r958726_rule` / `WN22-UR-000070`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Create global objects to include only the following accounts or groups:

- Administrators
- Service
- Local Service
- Network Service

<a id="v-254498"></a>
## V-254498 — Windows Server 2022 create permanent shared objects user right must not be assigned to any groups or accounts.

Official identity: `SV-254498r958726_rule` / `WN22-UR-000080`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment.

If any accounts or groups are granted the "Create permanent shared objects" user right, this is a finding.

For server core installations, run the following command:

Secedit /Export /Areas User_Rights /cfg c:\path\filename.txt

Review the text file.

If any SIDs are granted the "SeCreatePermanentPrivilege" user right, this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Create permanent shared objects to be defined but containing no entries (blank).

<a id="v-254499"></a>
## V-254499 — Windows Server 2022 create symbolic links user right must only be assigned to the Administrators group.

Official identity: `SV-254499r958726_rule` / `WN22-UR-000090`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Create symbolic links to include only the following accounts or groups:

- Administrators

Systems that have the Hyper-V role will also have "Virtual Machines" given this user right. If this needs to be added manually, enter it as "NT Virtual Machine\Virtual Machines".

<a id="v-254500"></a>
## V-254500 — Windows Server 2022 debug programs user right must only be assigned to the Administrators group.

Official identity: `SV-254500r958726_rule` / `WN22-UR-000100`. Severity: CAT I.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

Passwords for application accounts with this user right must be protected as highly privileged accounts.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Debug programs to include only the following accounts or groups:

- Administrators

<a id="v-254501"></a>
## V-254501 — Windows Server 2022 force shutdown from a remote system user right must only be assigned to the Administrators group.

Official identity: `SV-254501r958726_rule` / `WN22-UR-000110`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Force shutdown from a remote system to include only the following accounts or groups:

- Administrators

<a id="v-254502"></a>
## V-254502 — Windows Server 2022 generate security audits user right must only be assigned to Local Service and Network Service.

Official identity: `SV-254502r958726_rule` / `WN22-UR-000120`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Generate security audits to include only the following accounts or groups:

- Local Service
- Network Service

<a id="v-254503"></a>
## V-254503 — Windows Server 2022 impersonate a client after authentication user right must only be assigned to Administrators, Service, Local Service, and Network Service.

Official identity: `SV-254503r958726_rule` / `WN22-UR-000130`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Impersonate a client after authentication to include only the following accounts or groups:

- Administrators
- Service
- Local Service
- Network Service

<a id="v-254504"></a>
## V-254504 — Windows Server 2022 increase scheduling priority: user right must only be assigned to the Administrators group.

Official identity: `SV-254504r958726_rule` / `WN22-UR-000140`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Increase scheduling priority to include only the following accounts or groups:

- Administrators

<a id="v-254505"></a>
## V-254505 — Windows Server 2022 load and unload device drivers user right must only be assigned to the Administrators group.

Official identity: `SV-254505r958726_rule` / `WN22-UR-000150`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Load and unload device drivers to include only the following accounts or groups:

- Administrators

<a id="v-254506"></a>
## V-254506 — Windows Server 2022 lock pages in memory user right must not be assigned to any groups or accounts.

Official identity: `SV-254506r958726_rule` / `WN22-UR-000160`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Lock pages in memory to be defined but containing no entries (blank).

<a id="v-254507"></a>
## V-254507 — Windows Server 2022 manage auditing and security log user right must only be assigned to the Administrators group.

Official identity: `SV-254507r958434_rule` / `WN22-UR-000170`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Manage auditing and security log to include only the following accounts or groups:

- Administrators

<a id="v-254508"></a>
## V-254508 — Windows Server 2022 modify firmware environment values user right must only be assigned to the Administrators group.

Official identity: `SV-254508r958726_rule` / `WN22-UR-000180`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Modify firmware environment values to include only the following accounts or groups:

- Administrators

<a id="v-254509"></a>
## V-254509 — Windows Server 2022 perform volume maintenance tasks user right must only be assigned to the Administrators group.

Official identity: `SV-254509r958726_rule` / `WN22-UR-000190`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Perform volume maintenance tasks to include only the following accounts or groups:

- Administrators

<a id="v-254510"></a>
## V-254510 — Windows Server 2022 profile single process user right must only be assigned to the Administrators group.

Official identity: `SV-254510r958726_rule` / `WN22-UR-000200`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Profile single process to include only the following accounts or groups:

- Administrators

<a id="v-254511"></a>
## V-254511 — Windows Server 2022 restore files and directories user right must only be assigned to the Administrators group.

Official identity: `SV-254511r958726_rule` / `WN22-UR-000210`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Restore files and directories to include only the following accounts or groups:

- Administrators

<a id="v-254512"></a>
## V-254512 — Windows Server 2022 take ownership of files or other objects user right must only be assigned to the Administrators group.

Official identity: `SV-254512r958726_rule` / `WN22-UR-000220`. Severity: CAT II.

Automation: [`user_right`](../../../../../roles/windows_manage_stig/tasks/2022/checks/user_right.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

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

The requirement must be documented with the Information System Security Officer (ISSO).

The application account must meet requirements for application account passwords, such as length (WN22-00-000050) and required frequency of changes (WN22-00-000060).

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Local Policies >> User Rights Assignment >> Take ownership of files or other objects to include only the following accounts or groups:

- Administrators

<a id="v-271427"></a>
## V-271427 — Windows Server 2022 must be configured for name-based strong mappings for certificates.

Official identity: `SV-271427r1137691_rule` / `WN22-DC-000406`. Severity: CAT II.

Automation: [`registry`](../../../../../roles/windows_manage_stig/tasks/2022/checks/registry.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** Matching domain/DC fixture required; the current server stays standalone.

### Official check

This applies to domain controllers. This is not applicable for member servers.

Verify the effective setting in Local Group Policy Editor.

Run "gpedit.msc".

Navigate to Local Computer Policy >> Computer Configuration >> Administrative Template >> System >> KDC >> Allow name-based strong mappings for certificates.

If "Allow name-based strong mappings for certificates" is not "Enabled", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Administrative Template >> System >> KDC >> Allow name-based strong mappings for certificates to "Enabled".

<a id="v-278944"></a>
## V-278944 — Windows Server 2022 must be configured to audit handle manipulation failures.

Official identity: `SV-278944r1135361_rule` / `WN22-AU-000583`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify that Audit Handle Manipulation auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Handle Manipulation. 

If "Audit Handle Manipulation" is not set to "Failure", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Handle Manipulation" with "Failure" selected.

<a id="v-278946"></a>
## V-278946 — Windows Server 2022 must be configured to audit registry failures.

Official identity: `SV-278946r1135367_rule` / `WN22-AU-000585`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify that Audit Registry auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Registry. 

If "Audit Registry" is not set to "Failure", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Registry" with "Failure" selected.

<a id="v-278947"></a>
## V-278947 — Windows Server 2022 must be configured to audit registry successes.

Official identity: `SV-278947r1135370_rule` / `WN22-AU-000586`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify that Audit Registry auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> Audit Registry. 

If "Audit Registry" is not set to "Success", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Object Access >> "Audit Registry" with "Success" selected.

<a id="v-278948"></a>
## V-278948 — Windows Server 2022 must be configured to audit sensitive privilege use successes.

Official identity: `SV-278948r1141928_rule` / `WN22-AU-000587`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify that Audit Sensitive Privilege Use auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use. 

If "Audit Sensitive Privilege Use" is not set to "Success", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Success" selected.

<a id="v-278949"></a>
## V-278949 — Windows Server 2022 must be configured to audit sensitive privilege use failures.

Official identity: `SV-278949r1141931_rule` / `WN22-AU-000588`. Severity: CAT II.

Automation: [`audit_policy`](../../../../../roles/windows_manage_stig/tasks/2022/checks/audit_policy.yml).

**Human/physical responsibilities and operating inputs:** No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

**Qualification:** See execution.json for current-implementation qualification.

### Official check

Verify that Audit Sensitive Privilege Use auditing has been enabled: 

Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use. 

If "Audit Sensitive Privilege Use" is not set to "Failure", this is a finding.

### Official remediation

Configure the policy value for Computer Configuration >> Windows Settings >> Security Settings >> Advanced Audit Policy Configuration >> System Audit Policies >> Privilege Use >> Audit Sensitive Privilege Use with "Failure" selected.
