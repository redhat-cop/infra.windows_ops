# Windows Server 2022 STIG manual responsibilities

This guide records human actions, approved inputs and physical responsibilities. Machine-remediable requirements retain their automation; missing inputs are unresolved, not an exemption from automation.

The [277-rule table](RESULTS.md) links every rule to its implementation, test scope and responsibilities below. The complete official check/fix text is maintained in the [V2R11 catalog](../../../../../roles/windows_manage_stig/vars/stig_2022_v2r11.yml), validated against the independent DISA XML fixture. It is not duplicated here.

Never treat an implemented path, supplied evidence, MANUAL or NOT_APPLICABLE outcome as proof of compliance. Domain qualification and external/physical verification remain separate.

<a id="v-254238"></a>
<a id="v-254241"></a>
<a id="v-254244"></a>
## identity_2022

**Rules:** `V-254238`, `V-254241`, `V-254244`

Account owners identify actual people, duties and application-sharing exceptions. The ISSO approves necessary shared application access, mitigation and monitoring. Machine identity creation/removal, recursive privilege discovery and separation checks are automated.

<a id="v-254239"></a>
<a id="v-254242"></a>
<a id="v-254243"></a>
## passwords_2022

**Rules:** `V-254239`, `V-254242`, `V-254243`

Owners classify application accounts, supply departure events and approve credential dependency coordination and Vault secrets. Forest administrators authorize LAPS schema, OU self-permissions and recovery delegation; the member policy, operational checks and local/domain password changes are automated. Retain secret-free SID/version/PasswordLastSet receipts, never a plaintext password-length assertion. Review the actual organizational 14-character application-password policy; Windows-service dependencies can be selected by exact SID-bound service names for automatic credential updates, while external application owners coordinate their own credential consumers.

<a id="v-254240"></a>
<a id="v-254245"></a>
## applocker_2022

**Rules:** `V-254240`, `V-254245`

The policy owner defines authorized software, applications reaching public networks and specific local-administration exceptions. Publish and review that organizational policy with ISSO/AO approval. Approve the pinned application policy and allow/deny cases. Windows policy deployment, effective enforcement and actual hash-bound administrator denials are automated; V-254240 retains human policy/usage review.

<a id="v-254246"></a>
## tpm

**Rules:** `V-254246`

Existing source-compatible TPM initialization and explicitly enabled reboot are automated. Qualified hardware/virtualization personnel provision absent TPM 2.0 hardware, fulfill physical-presence/clearing requirements, and handle recovery-key/firmware custody. No TPM is cleared by this role.

<a id="v-254247"></a>
## support_2022

**Rules:** `V-254247`

The platform owner schedules supported servicing/upgrade, validates Microsoft support dates and approves any justified patch delay. Actual 2022 build/edition and published extended-support expiration are checked automatically; the role does not silently replace the OS while auditing it.

<a id="v-254248"></a>
## antivirus

**Rules:** `V-254248`

The security authority approves the antivirus product and deployment artifacts. Provider-specific licensing/enrollment credentials come from Vault. Native Defender and approved external installation/start/read-back are automated.

<a id="v-254249"></a>
## endpoint_2022

**Rules:** `V-254249`

The security authority selects an approved product and attests HIDS/HIPS capabilities; an installed NID replaces HIDS only with the source-required ISSO documentation. Supply the approved installer and actual service/driver binary identities. Deployment, service activation and binary/running-state inspection are automated.

<a id="v-254250"></a>
## volumes_2022

**Rules:** `V-254250`

The data owner approves a recoverable backup, downtime and any deletion of retained data. Physical media replacement and decisions about data retention require that owner. Approved FAT/FAT32 conversion and explicitly approved disposal/reformatting of nonboot data volumes are automated. Inaccessible or unknown local-volume scope remains unresolved.

<a id="v-254251"></a>
<a id="v-254252"></a>
<a id="v-254253"></a>
<a id="v-254391"></a>
<a id="v-254392"></a>
## filesystem_acl_2022

**Rules:** `V-254251`, `V-254252`, `V-254253`, `V-254391`, `V-254392`

Review documented exceptions and approved application/storage dependencies before a protected-path permission change. The role reads and reconciles the source ACL scope, including inherited/generic rights, through the Windows security APIs.

<a id="v-254254"></a>
## registry_acl_2022

**Rules:** `V-254254`

Approve any source-permitted additional application/operational principals and retain the responsibility review. Registry ownership, DACL enumeration and bounded excessive-right removal are automated.

<a id="v-254255"></a>
## printers_2022

**Rules:** `V-254255`

Approve any additional printer administrators and their responsibilities. The role inventories actual shared queues and reconciles excessive standard-user rights. A stopped Spooler is checked against stored shared-queue configuration; configured but unreadable queues require printer-owner maintenance and verification.

<a id="v-254256"></a>
<a id="v-254267"></a>
<a id="v-254268"></a>
## lifecycle_2022

**Rules:** `V-254256`, `V-254267`, `V-254268`

Personnel and account owners provide account purpose, issue/crisis/departure dates and ISSO retention approvals. Machine age/state evaluation and approved local/domain account disabling are automated. The machine cannot determine whether a real crisis ended.

<a id="v-254257"></a>
<a id="v-254258"></a>
<a id="v-254269"></a>
<a id="v-254270"></a>
<a id="v-254271"></a>
<a id="v-254272"></a>
<a id="v-254273"></a>
<a id="v-254274"></a>
<a id="v-254275"></a>
<a id="v-254276"></a>
<a id="v-254277"></a>
<a id="v-254278"></a>
<a id="v-254285"></a>
<a id="v-254286"></a>
<a id="v-254287"></a>
<a id="v-254288"></a>
<a id="v-254289"></a>
<a id="v-254290"></a>
<a id="v-254291"></a>
<a id="v-254292"></a>
<a id="v-254293"></a>
<a id="v-254300"></a>
<a id="v-254301"></a>
<a id="v-254302"></a>
<a id="v-254303"></a>
<a id="v-254304"></a>
<a id="v-254305"></a>
<a id="v-254306"></a>
<a id="v-254307"></a>
<a id="v-254309"></a>
<a id="v-254310"></a>
<a id="v-254311"></a>
<a id="v-254312"></a>
<a id="v-254313"></a>
<a id="v-254314"></a>
<a id="v-254315"></a>
<a id="v-254316"></a>
<a id="v-254317"></a>
<a id="v-254318"></a>
<a id="v-254319"></a>
<a id="v-254320"></a>
<a id="v-254321"></a>
<a id="v-254322"></a>
<a id="v-254323"></a>
<a id="v-254324"></a>
<a id="v-254325"></a>
<a id="v-254326"></a>
<a id="v-254327"></a>
<a id="v-254328"></a>
<a id="v-254329"></a>
<a id="v-254330"></a>
<a id="v-254331"></a>
<a id="v-254332"></a>
<a id="v-254333"></a>
<a id="v-254334"></a>
<a id="v-254335"></a>
<a id="v-254336"></a>
<a id="v-254337"></a>
<a id="v-254338"></a>
<a id="v-254339"></a>
<a id="v-254340"></a>
<a id="v-254341"></a>
<a id="v-254342"></a>
<a id="v-254343"></a>
<a id="v-254344"></a>
<a id="v-254345"></a>
<a id="v-254346"></a>
<a id="v-254347"></a>
<a id="v-254348"></a>
<a id="v-254349"></a>
<a id="v-254350"></a>
<a id="v-254351"></a>
<a id="v-254352"></a>
<a id="v-254353"></a>
<a id="v-254354"></a>
<a id="v-254355"></a>
<a id="v-254356"></a>
<a id="v-254357"></a>
<a id="v-254358"></a>
<a id="v-254359"></a>
<a id="v-254360"></a>
<a id="v-254361"></a>
<a id="v-254362"></a>
<a id="v-254363"></a>
<a id="v-254364"></a>
<a id="v-254365"></a>
<a id="v-254366"></a>
<a id="v-254367"></a>
<a id="v-254368"></a>
<a id="v-254369"></a>
<a id="v-254370"></a>
<a id="v-254371"></a>
<a id="v-254372"></a>
<a id="v-254373"></a>
<a id="v-254374"></a>
<a id="v-254375"></a>
<a id="v-254376"></a>
<a id="v-254377"></a>
<a id="v-254378"></a>
<a id="v-254379"></a>
<a id="v-254380"></a>
<a id="v-254381"></a>
<a id="v-254382"></a>
<a id="v-254383"></a>
<a id="v-254407"></a>
<a id="v-254408"></a>
<a id="v-254409"></a>
<a id="v-254410"></a>
<a id="v-254416"></a>
<a id="v-254417"></a>
<a id="v-254418"></a>
<a id="v-254419"></a>
<a id="v-254420"></a>
<a id="v-254421"></a>
<a id="v-254422"></a>
<a id="v-254423"></a>
<a id="v-254424"></a>
<a id="v-254425"></a>
<a id="v-254426"></a>
<a id="v-254429"></a>
<a id="v-254430"></a>
<a id="v-254431"></a>
<a id="v-254432"></a>
<a id="v-254433"></a>
<a id="v-254434"></a>
<a id="v-254435"></a>
<a id="v-254436"></a>
<a id="v-254437"></a>
<a id="v-254438"></a>
<a id="v-254439"></a>
<a id="v-254440"></a>
<a id="v-254441"></a>
<a id="v-254445"></a>
<a id="v-254446"></a>
<a id="v-254449"></a>
<a id="v-254450"></a>
<a id="v-254451"></a>
<a id="v-254452"></a>
<a id="v-254453"></a>
<a id="v-254454"></a>
<a id="v-254455"></a>
<a id="v-254456"></a>
<a id="v-254457"></a>
<a id="v-254459"></a>
<a id="v-254460"></a>
<a id="v-254461"></a>
<a id="v-254462"></a>
<a id="v-254463"></a>
<a id="v-254464"></a>
<a id="v-254465"></a>
<a id="v-254466"></a>
<a id="v-254467"></a>
<a id="v-254468"></a>
<a id="v-254469"></a>
<a id="v-254470"></a>
<a id="v-254471"></a>
<a id="v-254472"></a>
<a id="v-254473"></a>
<a id="v-254474"></a>
<a id="v-254475"></a>
<a id="v-254476"></a>
<a id="v-254477"></a>
<a id="v-254478"></a>
<a id="v-254479"></a>
<a id="v-254480"></a>
<a id="v-254481"></a>
<a id="v-254482"></a>
<a id="v-254483"></a>
<a id="v-254484"></a>
<a id="v-254485"></a>
<a id="v-254486"></a>
<a id="v-254487"></a>
<a id="v-254488"></a>
<a id="v-254489"></a>
<a id="v-254491"></a>
<a id="v-254492"></a>
<a id="v-254493"></a>
<a id="v-254494"></a>
<a id="v-254495"></a>
<a id="v-254496"></a>
<a id="v-254497"></a>
<a id="v-254498"></a>
<a id="v-254499"></a>
<a id="v-254500"></a>
<a id="v-254501"></a>
<a id="v-254502"></a>
<a id="v-254503"></a>
<a id="v-254504"></a>
<a id="v-254505"></a>
<a id="v-254506"></a>
<a id="v-254507"></a>
<a id="v-254508"></a>
<a id="v-254509"></a>
<a id="v-254510"></a>
<a id="v-254511"></a>
<a id="v-254512"></a>
<a id="v-271427"></a>
<a id="v-278944"></a>
<a id="v-278946"></a>
<a id="v-278947"></a>
<a id="v-278948"></a>
<a id="v-278949"></a>
## account_flags, feature, registry, account_policy, audit_policy, user_right, probe

**Rules:** `V-254257`, `V-254258`, `V-254269`, `V-254270`, `V-254271`, `V-254272`, `V-254273`, `V-254274`, `V-254275`, `V-254276`, `V-254277`, `V-254278`, `V-254285`, `V-254286`, `V-254287`, `V-254288`, `V-254289`, `V-254290`, `V-254291`, `V-254292`, `V-254293`, `V-254300`, `V-254301`, `V-254302`, `V-254303`, `V-254304`, `V-254305`, `V-254306`, `V-254307`, `V-254309`, `V-254310`, `V-254311`, `V-254312`, `V-254313`, `V-254314`, `V-254315`, `V-254316`, `V-254317`, `V-254318`, `V-254319`, `V-254320`, `V-254321`, `V-254322`, `V-254323`, `V-254324`, `V-254325`, `V-254326`, `V-254327`, `V-254328`, `V-254329`, `V-254330`, `V-254331`, `V-254332`, `V-254333`, `V-254334`, `V-254335`, `V-254336`, `V-254337`, `V-254338`, `V-254339`, `V-254340`, `V-254341`, `V-254342`, `V-254343`, `V-254344`, `V-254345`, `V-254346`, `V-254347`, `V-254348`, `V-254349`, `V-254350`, `V-254351`, `V-254352`, `V-254353`, `V-254354`, `V-254355`, `V-254356`, `V-254357`, `V-254358`, `V-254359`, `V-254360`, `V-254361`, `V-254362`, `V-254363`, `V-254364`, `V-254365`, `V-254366`, `V-254367`, `V-254368`, `V-254369`, `V-254370`, `V-254371`, `V-254372`, `V-254373`, `V-254374`, `V-254375`, `V-254376`, `V-254377`, `V-254378`, `V-254379`, `V-254380`, `V-254381`, `V-254382`, `V-254383`, `V-254407`, `V-254408`, `V-254409`, `V-254410`, `V-254416`, `V-254417`, `V-254418`, `V-254419`, `V-254420`, `V-254421`, `V-254422`, `V-254423`, `V-254424`, `V-254425`, `V-254426`, `V-254429`, `V-254430`, `V-254431`, `V-254432`, `V-254433`, `V-254434`, `V-254435`, `V-254436`, `V-254437`, `V-254438`, `V-254439`, `V-254440`, `V-254441`, `V-254445`, `V-254446`, `V-254449`, `V-254450`, `V-254451`, `V-254452`, `V-254453`, `V-254454`, `V-254455`, `V-254456`, `V-254457`, `V-254459`, `V-254460`, `V-254461`, `V-254462`, `V-254463`, `V-254464`, `V-254465`, `V-254466`, `V-254467`, `V-254468`, `V-254469`, `V-254470`, `V-254471`, `V-254472`, `V-254473`, `V-254474`, `V-254475`, `V-254476`, `V-254477`, `V-254478`, `V-254479`, `V-254480`, `V-254481`, `V-254482`, `V-254483`, `V-254484`, `V-254485`, `V-254486`, `V-254487`, `V-254488`, `V-254489`, `V-254491`, `V-254492`, `V-254493`, `V-254494`, `V-254495`, `V-254496`, `V-254497`, `V-254498`, `V-254499`, `V-254500`, `V-254501`, `V-254502`, `V-254503`, `V-254504`, `V-254505`, `V-254506`, `V-254507`, `V-254508`, `V-254509`, `V-254510`, `V-254511`, `V-254512`, `V-271427`, `V-278944`, `V-278946`, `V-278947`, `V-278948`, `V-278949`

No inherent manual configuration for this mapped setting. The role reads actual source-applicable state, applies the selected native setting and reads it back. Owner-defined retention/banner/exception portions remain explicit in the exact source instructions and findings; an evidence note alone does not establish PASS.

<a id="v-254259"></a>
## fim_2022

**Rules:** `V-254259`

Approve the complete critical-file scope and the initial known-good baseline. Investigate each unexpected change and authorize baseline replacement only after incident/change review. Protected worker deployment, scheduled hashing and actual change evidence are automated.

<a id="v-254260"></a>
## shares_2022

**Rules:** `V-254260`

Data owners identify the exact shares and SID/right limits required for each business function. The role verifies and reconciles actual share and filesystem permissions. Approving access necessity remains an owner decision.

<a id="v-254261"></a>
## certificate_files_2022

**Rules:** `V-254261`

The owner/ISSO determines whether a .p12 file is required or is a noncertificate application file and documents the source-permitted exception. Select exact path/hash identities for deletion; .pfx has no blanket exception. Local-volume scanning, hash verification and approved deletion are automated. Investigate every denied/unresolved location; do not count an incomplete scan as clean.

<a id="v-254262"></a>
## bitlocker_2022

**Rules:** `V-254262`

The data owner classifies all persistent data and approves source-permitted physical/external-encryption exceptions. Recovery personnel approve escrow readers, an off-host recoverable key and maintenance. Actual encryption assessment, native feature installation, guarded encryption/resume and approved temporary drive-letter handling are automated. Physical recovery, external appliance/hypervisor assurance and deciding to destroy/recover data require the owner.

<a id="v-254263"></a>
## transport_2022

**Rules:** `V-254263`

The data owner identifies confidentiality/integrity needs and the complete data-flow inventory, including every hop. Approve endpoint authentication/trust material. SMB encryption and exact Windows IPsec flow enforcement are automated; actual encrypted SAs are inspected. Application owners exercise representative transfers and external appliance owners configure their own protected boundaries.

<a id="v-254264"></a>
## features_2022

**Rules:** `V-254264`

The system owner decides and documents the server business function and necessary Windows features, including dependencies/management tools. Native feature inventory, the requirements document and approved unnecessary-feature removal are automated.

<a id="v-254265"></a>
## firewall

**Rules:** `V-254265`

No inherent manual Windows configuration: the role reconciles the service and every effective firewall profile. Any source exception requires its actual authority decision and review; it is never inferred from a stopped service.

<a id="v-254279"></a>
<a id="v-254280"></a>
## ftp_2022

**Rules:** `V-254279`, `V-254280`

The system owner decides whether FTP is required, approves the IIS FTP site/data scope, permitted identities and private-directory policy, and supplies any source-required exception. Unneeded native FTP features and supported site/permission reconciliation are automated.

<a id="v-254281"></a>
## time_2022

**Rules:** `V-254281`

The time authority identifies approved external time sources for standalone systems and the forest-root PDC. Native hierarchy/peer configuration and effective W32Time verification are automated.

<a id="v-254282"></a>
## orphan_rights_2022

**Rules:** `V-254282`

The identity owner reviews unresolved SIDs and approves removal after validating trust/replication availability. Native assignment enumeration and expressly approved orphan-SID removal are automated; a transient lookup failure is not permission to remove a principal.

<a id="v-254283"></a>
<a id="v-254284"></a>
## firmware_2022

**Rules:** `V-254283`, `V-254284`

Approve platform identity, maintenance, recovery and remote-management credentials. The supported identity-bound Redfish path applies firmware settings and verifies actual boot state. Physical hardware installation, console-only firmware operations, key custody/enrollment and vendor-required migrations/rebuilds require qualified personnel and the matching platform procedure. Do not replace UEFI/TPM hardware evidence with a BIOS job acknowledgement.

<a id="v-254294"></a>
<a id="v-254295"></a>
## audit_archive_2022

**Rules:** `V-254294`, `V-254295`

Approve the audit-retention/restore policy, complete channel scope, off-host destination, TLS and recovery credentials. Native scheduled EVTX export plus off-host PUT/GET/hash verification implements weekly backup. The HTTPS WEF adapter configures exact-source real-time delivery and independently checks destination events and fresh collector heartbeats. Review destination protection, legal retention and restore exercises with the audit owner.

<a id="v-254296"></a>
<a id="v-254297"></a>
<a id="v-254298"></a>
<a id="v-254299"></a>
## event_file_acl_2022

**Rules:** `V-254296`, `V-254297`, `V-254298`, `V-254299`

Review any source-prescribed application dependency or additional privileged identity. The role discovers actual event-log file locations and applies the source file/directory access limits.

<a id="v-254384"></a>
## transcription_2022

**Rules:** `V-254384`

The owner approves the secure output location and standard-writer identities. Network storage and authentication must allow independent ACL inspection. The role sets enablement/location and reconciles write-only standard access plus Administrator/SYSTEM full control on the directory and every existing transcript. Historical-location retention and source-policy exceptions require owner review.

<a id="v-254385"></a>
<a id="v-254428"></a>
## administrators_2022

**Rules:** `V-254385`, `V-254428`

The system/domain owner decides which exact SIDs are responsible administrators and approves the member-server administration group. Actual membership and approved additions/removals are automated; the active connection identity remains protected. Review nested membership and role ownership, not just display names.

<a id="v-254386"></a>
<a id="v-254387"></a>
<a id="v-254388"></a>
<a id="v-254389"></a>
<a id="v-254390"></a>
## kerberos_gpo_2022

**Rules:** `V-254386`, `V-254387`, `V-254388`, `V-254389`, `V-254390`

The domain owner approves domain-policy maintenance and recovery of any damaged/missing Default Domain Policy security template. For a healthy template, the role backs up/imports only the selected source field and verifies Default Domain Policy plus effective DC policy. Run writes with authorized writable-DC/GPO credentials; validate RODC/replication convergence with domain fixtures.

<a id="v-254393"></a>
<a id="v-254394"></a>
<a id="v-254395"></a>
## directory_acl_2022

**Rules:** `V-254393`, `V-254394`, `V-254395`

Approve any documented additional AD delegation and its business necessity. The role enumerates source GPO/OU targets and reconciles prohibited ACE rights without replacing unrelated delegation. Domain fixtures must verify inheritance and forest contexts.

<a id="v-254396"></a>
## dc_storage_2022

**Rules:** `V-254396`

The storage owner supplies a recoverable backup, exclusive maintenance and an approved separate-volume destination. The native ordinary-share migration preserves and verifies every file hash and security descriptor before approved original-data deletion. Clustered storage, overlapping shares and reparse-point applications require their platform-specific coordinated migration plan; approve and qualify that plan with the storage owner.

<a id="v-254397"></a>
## dc_dedicated_2022

**Rules:** `V-254397`

The DC owner classifies every installed role and product as necessary/unnecessary, reviews dependencies/data and approves removal/reboots. Native discovery and expressly approved role/product uninstall are automated. A name-based software allowlist does not decide business necessity.

<a id="v-254398"></a>
## type1_2022

**Rules:** `V-254398`

Classification authorities compare DC and replication-network classification and review the network diagram. Qualified personnel install, authorize and physically verify approved NSA Type 1 cryptographic equipment on every required lower-classification replication path. Windows TLS/IPsec is not a substitute. Replication partner discovery is automated; physical Type 1 assurance remains MANUAL and is never promoted to PASS by an evidence string.

<a id="v-254399"></a>
<a id="v-254400"></a>
## ldap_2022

**Rules:** `V-254399`, `V-254400`

The domain/PKI owner issues the LDAPS certificate and approves interoperability dependencies. Native source LDAP/LDAPS policy and transport validation are automated where configured. Certificate issuance/authorization and infrastructure dependency approval remain manual owner responsibilities.

<a id="v-254401"></a>
<a id="v-254402"></a>
<a id="v-254403"></a>
<a id="v-254404"></a>
<a id="v-254405"></a>
<a id="v-254406"></a>
## directory_audit_2022

**Rules:** `V-254401`, `V-254402`, `V-254403`, `V-254404`, `V-254405`, `V-254406`

The domain audit/security owner reviews approved audit scope and protected delegation. Source object SACL inspection and source audit ACE configuration are automated. Domain fixtures must validate inheritance, effective policy and privilege requirements.

<a id="v-254412"></a>
<a id="v-254413"></a>
## dc_certificate_2022

**Rules:** `V-254412`, `V-254413`

The authorized DoW/ECA PKI issues the DC certificate and approves trust anchors. The role validates and imports a hash-pinned issued PFX, checks server identity/private key/validity and the approved chain. For V-254413, a Component CIO-only certificate exception retains the source-required CAT II finding. Review service selection when multiple usable server certificates exist.

<a id="v-254414"></a>
<a id="v-254415"></a>
## user_pki_2022

**Rules:** `V-254414`, `V-254415`

The authorized PKI issues/links each user certificate and the personnel/security owner classifies privileged/smartcard obligations and exceptions. Native user PKI attributes, certificate identity and smartcard-related configuration are automated from the approved SID-bound inventory. Classify each certificate profile and issuing authority explicitly; Component CIO-only authority retains the CAT II finding and standard NIPR identities require the ten-digit EDI-PI at mil.

<a id="v-254427"></a>
## krbtgt_2022

**Rules:** `V-254427`

The domain owner schedules and approves the two reset phases and retains the actual first-reset timestamp. Run phase 2 only after the effective ticket lifetime and healthy writable-DC replication. The role pins RID 502/PDC, generates secrets internally, performs each selected reset and verifies native state; it never waits synchronously for hours or skips the source-required second phase.

<a id="v-254442"></a>
<a id="v-254443"></a>
<a id="v-254444"></a>
## certificates_2022

**Rules:** `V-254442`, `V-254443`, `V-254444`

The PKI authority approves a complete current certificate manifest; the 2022 common-name examples are explicitly non-exhaustive. Obtain authentic public artifacts and the approved FBCA tool/signer/current-user context. Import, approved retirement, validity/class/store inspection and both FBCA contexts are automated. Classified/other-network PKI decisions and issuance remain manual authority responsibilities.

<a id="v-254447"></a>
<a id="v-254448"></a>
## rename_2022

**Rules:** `V-254447`, `V-254448`

The system/domain owner chooses a nondefault built-in account name and approves downstream identity dependencies. SID-bound local/domain renaming and effective policy/identity verification are automated; the active connection identity is protected.

<a id="v-254490"></a>
## zone_2022

**Rules:** `V-254490`

No inherent manual Windows configuration: discover loaded/unloaded/default profiles, read private disposable copies for audit, and remove only a source-violating SaveZoneInformation value. Investigate any inaccessible profile; do not exempt it or call it compliant.
