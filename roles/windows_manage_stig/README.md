windows_manage_stig
===================

A role to enforce DISA STIG (Security Technical Implementation Guide) compliance controls for Windows Server with automated hardening, security validation, and comprehensive audit reporting. Supports Windows Server 2019, 2022, and 2025 with version-specific feature detection.

Requirements
------------

* Windows Server 2019, 2022, or 2025
* PowerShell 5.1 or higher
* Administrative privileges on target systems
* Collection dependencies (see `galaxy.yml` and `meta/runtime.yml` for version requirements)

**Supported STIG Versions:**
* Windows Server 2019: V3R9 (282 source rules; DISA sunset publication)
* Windows Server 2022: V2R11 (277 canonical source rules)
* Windows Server 2025: V1R4 (291 source rules)

Role Variables
--------------

### Execution Controls

* **windows_manage_stig_generate_report**: Enable/disable compliance report generation. Default: **true**
* **windows_manage_stig_report_format**: Report output format. Valid values: **json**, **html**, **yaml**. Default: **json**
* **windows_manage_stig_report_path**: Directory path for report output. Default: **C:\temp\stig_compliance_report.json**
* **windows_manage_stig_fail_on_non_compliance**: Fail playbook if compliance threshold not met. Default: **false**
* **windows_manage_stig_compliance_threshold**: Minimum compliance percentage required. Default: **95**

### Benchmark Configuration

* **windows_manage_stig_benchmark_version**: DISA STIG version. Default: **V2R11** for Windows Server 2022; automatically loaded by OS
* **windows_manage_stig_profile**: STIG compliance profile. Default: **STIG**
* **windows_manage_stig_skip_rules**: List of STIG rule IDs to skip (e.g., ["V-254238", "V-254292"]). Default: **[]**
* **windows_manage_stig_only_rules**: List of specific STIG rule IDs to run (empty = run all). Default: **[]**

### Policy Controls (STIG Defaults)

* **windows_manage_stig_password_history_size**: Enforce password history. Default: **24**
* **windows_manage_stig_maximum_password_age**: Maximum password age in days. Default: **180 for 2022 V2R11; 60 for other versions**
* **windows_manage_stig_minimum_password_age**: Minimum password age in days. Default: **1**
* **windows_manage_stig_minimum_password_length**: Minimum password length. Default: **14**
* **windows_manage_stig_password_complexity**: Require complex passwords. Default: **true**
* **windows_manage_stig_account_lockout_threshold**: Failed login attempts before lockout. Default: **3**
* **windows_manage_stig_account_lockout_duration**: Account lockout duration in minutes. Default: **15**

### Category Controls

* **windows_manage_stig_categories**: List of STIG control categories to execute. Default includes:
  - account_policies (Password and lockout policies)
  - audit_policies (Audit configuration)
  - user_rights (User rights and privileges)
  - security_options (Security policy settings)
  - registry_settings (Registry-based controls)
  - system_services (Windows service hardening)
  - manual_controls (Source instructions and unresolved manual evidence)

### Windows Server 2022 V2R11

The 2022 workflow uses its own complete 277-rule DISA V2R11 catalog and the
2022-specific assessment and remediation helpers. Every finding retains the exact 2022
rule revision, severity, CCI, check/fix text and references, benchmark and source
hash. Source inventory counts are separate from applicable or automated coverage.

Previous 2022 releases assigned some IDs to unrelated settings and emitted
custom/suffixed IDs. Review existing selectors against V2R11 canonical V-IDs.
Unknown and noncanonical selections fail validation; no sequence-based aliases
are applied. The old custom DoH/SMB-QUIC/TLS/LAPS extra-hardening path is outside
the official 2022 workflow. Edition/build-dependent capability flags are null
until independently qualified; they do not establish compliance outcomes.

Account lockout duration `0` requests administrator unlock. Windows security
templates store that value as `-1` ([MS-GPSB](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpsb/2cd39c97-97cd-4859-a7b4-1229dad5f53d));
the role translates the requested value and recognizes existing indefinite
lockout without repeated changes.

Account-policy remediation imports a single selected `System Access` entry into
a fresh security database. It does not reimport the complete exported policy,
which can truncate unrelated multiline legal-notice text. Native fixtures verify
that quoted, comma-containing multiline text and its registry type are preserved.

V2R11 permits a maximum password age of 180 days. The default is 180 on 2022;
explicit stricter overrides remain supported. The telemetry rule permits DWORD
values 1 or 3. Delivery Optimization permits 0, 1, 2 or 99; Internet mode 3
fails. The administrator UAC prompt permits 1 or 2; valid existing alternatives
are preserved. Transcription automation verifies enablement, output-directory and
existing-log ACLs; its enable bit alone cannot establish PASS. The old
separate banner-caption requirement is absent; the
source-prescribed full banner body remains required.

Windows Server 2022 execution and evidence options:

| Purpose | Windows Server 2022 options |
| --- | --- |
| Read-only assessment | `windows_manage_stig_2022_audit_only: true` |
| Potential disruption | `windows_manage_stig_2022_allow_disruptive: false` by default |
| Measured one-week retention | `windows_manage_stig_2022_security_log_size_kb` and `windows_manage_stig_2022_security_log_sizing_evidence`; zero retains MANUAL |
| Direct audit-server forwarding | `windows_manage_stig_2022_direct_audit_forwarding` and `windows_manage_stig_2022_forwarding_evidence` |
| Documented FTP requirement | `windows_manage_stig_2022_ftp_required` and `windows_manage_stig_2022_ftp_approval` |
| SharePoint applicability | `windows_manage_stig_2022_sharepoint_host` and `windows_manage_stig_2022_sharepoint_evidence` |
| Approved full banner | `windows_manage_stig_2022_legal_notice_text` |
| Evidence and explicit manual review | `windows_manage_stig_2022_manual_evidence` and `windows_manage_stig_2022_manual_review_rules` |

Explicit manual-review IDs require nonempty evidence and retain MANUAL rather
than automatically passing or changing settings. Use this for organizational,
application-account, Exchange/Credential Guard or external password-filter
exceptions requiring independent review. A disabled password-complexity input
is accepted only when its canonical rule is explicitly retained for manual
review with evidence. Domain/DC automation is implemented but requires matching
fixtures for execution qualification; DC-only rules are NOT_APPLICABLE on
member/standalone systems. Domain-member, writable-DC, multi-DC and RODC
qualification requires matching disposable fixtures.

```yaml
- name: Assess Windows Server 2022 without security changes
  ansible.builtin.include_role:
    name: infra.windows_ops.windows_manage_stig
  vars:
    windows_manage_stig_2022_audit_only: true
```

Run the controller target with `ansible-test integration
windows_ops_test_stig_2022_catalog --docker default`. The Windows target dispatches
by actual OS. Use an absolute inventory path and `--tags stig_2022_focused` for
focused 2022 apply/read-back/idempotence
and restoration checks, or `--tags stig_report_fixture` for unresolved-report
fixtures. Without tags, the 2022 branch runs the full source audit/report/safety
and focused mutation scenarios. These tests do not replace qualification of
other applicable rule variants, domain/Core, exceptions or disruptive behavior.

The 2022 engine, source catalog and tests are isolated under 2022-specific paths.
Windows Server 2019 and 2025 retain their existing implementations and defaults.
Rule and severity tags are not selectors for this workflow; use the selection
variables above. Run the indefinite-lockout fixture with `--tags stig_2022_lockout`.

The seven files under `tasks/2022/` contain the category implementations.
`main.yml` keeps security prerequisites ahead of audit policy assessment;
`rule.yml` applies source applicability, error handling and one-result-per-rule
reporting. Shared comparisons and operations stay under `checks/`.

Existing `ansible.windows`, `community.windows` and `microsoft.ad` modules perform
supported changes, including identities, services, registry values and user
rights. Native PowerShell helpers remain for independent effective-state reads,
SID-bound operations, exact ACL/PKI/firmware semantics, GPO propagation and
bounded operations without an equivalent module interface. Their successful
execution alone never substitutes for read-back or owner-supplied inputs.

Each finding includes its official check/fix instructions, source identity and
operational impact. Source instructions are maintained in the catalog and
validated against an independent XML fixture. Internal planning and host-audit
notes under the repository root `docs/` directory are not required at runtime.

#### Windows Server 2022 operating inputs and manual responsibilities

##### Execution

The existing role selects Windows Server 2022 from native OS identity. Set `windows_manage_stig_only_rules` to exact V2R11 IDs. Leave `windows_manage_stig_skip_rules` empty when validating complete coverage. Select all seven categories for the complete catalog: `account_policies`, `audit_policies`, `user_rights`, `security_options`, `registry_settings`, `system_services`, `manual_controls`.

`windows_manage_stig_2022_audit_only: true` reads actual configuration. Actual Ansible check mode also avoids security mutations and reports observed noncompliance rather than a predicted PASS. Apply uses `windows_manage_stig_2022_audit_only: false`; controls marked disruptive additionally require `windows_manage_stig_2022_allow_disruptive: true`. A withheld remediation still assesses actual state and explains the guard.

Expanded configuration lives under `windows_manage_stig_2022_rule_options`, keyed by exact rule ID. Options are typed mappings, reject unknown keys, and never accept arbitrary remediation commands. Target-accessible artifact paths must refer to approved files. Secrets belong in Vault/inventory secret stores, not committed examples.

| Rules / mechanism | Required configuration | Automated actions | Human/physical remainder |
|---|---|---|---|
| V-254238 / V-254241 duty separation | `pairs` with `privileged_sid`, `ordinary_name`, `owner_reference`; `inventory_reference`; optional `ordinary_accounts` with approved `name`/Vault `password` | Recursive privilege and SID inventory, missing ordinary-account creation, actual separation checks; local and AD account backends | Actual person/role ownership and use review |
| V-254244 shared identities | Complete `accounts` with `sid`, `owners` and any source-complete `application_exception`; `inventory_reference`; exact reviewed `remove_sids` | Discover actual users and remove only explicitly reviewed unapproved shared identities; protect active/built-in identities | ISSO sharing necessity, accessor list, mitigation and monitoring approval |
| V-254239 / V-254242 / V-254243 password lifecycle | Classified `accounts`, `inventory_reference`; SID-keyed `rotations` containing Vault `password`, `version`, `approval_reference`; application `dependency_review_reference`, applicable `departure_utc`, and V-254242 `password_policy_reference` | Native age checks, local/AD rotation, protected length/version receipt bound to actual PasswordLastSet | Classification, personnel events, credential dependency and recovery ownership |
| V-254239 Windows LAPS member portion | `laps` with `approval_reference`, `domain_preparation_reference`, optional `process_policy: true`; alternate administrator | AD backup, SID-500 policy, 14-character/complexity-4/180-day bounds, native processing and actual successful operational events | Forest/OU preparation, recovery delegation and approval of domain-wide changes |
| V-254240 / V-254245 AppLocker | Approved target `policy_path`, `sha256`, `approval_reference`, positive and negative `tests` (`path`, `user`, `decision`); V-254240 also `admin_policy_reference`, complete application inventory reference and `restricted_applications` (`path`, `sha256`, `kind: browser/mail`) | Pinned policy preflight/deployment, effective collection enforcement, Application Identity service; actual administrator-group SHA256 denial checks | Organizational policy issuance, actual use and specific ISSO/AO exception review; V-254240 retains MANUAL for this human portion |
| V-254246 TPM | Existing source-compatible TPM; public `windows_manage_stig_2022_reboot` and timeout if activation is approved | Initialize TPM 2.0 without clear/physical-presence requests, optional reboot, actual readiness read-back | Absent hardware/vTPM provisioning, physical presence, key custody and platform-only actions |
| V-254248 antivirus | Public `windows_manage_stig_2022_antivirus_*` inputs: provider, exact services/approval, optional pinned package path/SHA256/arguments | Native Defender or approved external installation/start and observed protection | Product selection, licensing/enrollment and authority approval |
| V-254249 HIDS/HIPS | `providers` with actual capabilities, services/drivers and `binary_sha256`; `approval_reference`; optional pinned `package`; source-complete NID exception inputs | Approved product installation, binary verification and service activation/read-back | Security authority confirms capabilities; ISSO documents the NID exception, which never removes HIPS |
| V-254250 filesystems | `conversions`: exact `volume_id`, `backup_reference`, `maintenance_reference`; or `reformats`: exact volume, `expected_filesystem`, `expected_size`, desired `filesystem`, `discard_existing_data: true`, backup/maintenance references | All-local-volume enumeration including removable/unknown/unlettered volumes; NTFS/ReFS/CSV checks; only recovery/EFI exclusions; approved nonboot FAT conversion or explicit disposable-data reformat | Recoverable backup, downtime/data-discard approval, physical replacement or retained-data migration/restore ownership |
| V-254251-V-254254 / V-254391-V-254395 ACLs | Optional source-permitted additional SID/delegation approvals supported by the specific reader | Discover source filesystem/registry/GPO/OU scope; decode inherited/generic rights; reconcile bounded prohibited ACEs | Necessity of additional application/delegated access; owner-approved recovery for damaged/inaccessible stores |
| V-254255 printers | Optional `privileged_sids` plus responsibility `approval_reference`; offline queues may use `start_spooler: true` with `maintenance_reference` | Enumerate shared queues, verify DACLs, restrict excessive standard-user rights; inspect stored queues when Spooler is stopped | Additional administrator responsibility and offline queue maintenance |
| V-254256 / V-254267 / V-254268 lifecycle | Source-specific account classifications, UTC issue/crisis dates and approved retained/disabled SIDs | Age/state assessment and approved local/domain disabling | Personnel/account purpose, crisis resolution and ISSO retention decisions |
| V-254257 / V-254258 account flags | Optional public application-account SID exemptions with approval evidence for expiration only | Enforce password-required and expiration flags on existing source-eligible local/AD users; preserve source exclusions | Application-purpose and ISSO exception decisions |
| V-254259 integrity monitoring | Approved complete path scope and known-good baseline inputs supported by the FIM handler | Deploy protected worker, schedule actual hashes, verify fresh execution and changes | Baseline approval, incident investigation and authorized replacement |
| V-254260 shares | `shares` with exact `name`, `path` and SID/right-bound `principals`; data-owner `approval_reference` | Inspect and reconcile actual share plus underlying filesystem rights | Business/data access necessity |
| V-254261 installation certificates | Exact path/SHA256 `remove` list and `approval_reference`; source-permitted `.p12` `exceptions` with reason/ISSO reference | Scan local filesystems including unlettered paths, verify actual hashes and delete only approved identities; reparse/denied scope remains unresolved | Required/noncertificate `.p12` classification, ISSO approval and inaccessible-store investigation |
| V-254262 data at rest | Complete volume decisions and `data_owner_reference`; required-volume recovery/escrow/SID/maintenance inputs plus Vault `recovery_passwords`; optional `install_feature`; unlettered remediation may need approved `temporary_drive_letter`; excluded volumes need `not_required_reason` and `exception_approval_reference` | Actual local-volume encryption/activation inspection, native tooling and software encryption/resume, off-host recovery verification, temporary-letter cleanup; preserve already approved AES/XTS-AES 128/256 encryption | Data sensitivity, source-approved external/physical exception, key custody, recovery exercise and external platform assurance |
| V-254263 data in transit | `required`, `data_owner_reference`, complete flow inventory; exact SMB `shares` and/or `ipsec_flows` with literal endpoints, exact ports, TCP/UDP, machine Kerberos or pinned CA certificate authentication | Enforce SMB encryption or exact Windows IPsec ESP AES256/SHA256; read effective policies and actual encrypted SAs | Complete multi-hop inventory, authentication/trust approval and application exercise; external network equipment ownership |
| V-254264 unnecessary features | `required_features`, `approval_reference` | Inventory/document required features and remove unapproved installed features | Actual business function and dependency decisions |
| V-254265 firewall | Native source state; disruptive guard as recorded | Start/enable service and required profiles, independently read effective policy | Only genuine authority-approved exceptions |
| V-254279 / V-254280 FTP | Source required/unrequired decision, approved site/user/path/permission inputs when retained | Remove unnecessary FTP or configure supported IIS FTP site/security scope | Required functionality and exception approval |
| V-254281 time | Approved external peer list for standalone/PDC; domain hierarchy otherwise | Native W32Time reconciliation and effective configuration query | Time-source authority and dependency approval |
| V-254282 orphan rights | Exact reviewed orphan SID removal approvals | Enumerate actual rights and resolve identities, remove only approved orphan entries | Verify trust/replication is healthy before declaring a SID orphaned |
| V-254283 / V-254284 firmware | Exact UUID-bound `redfish` endpoint/credentials, backup/maintenance reference and explicit reboot choice | Supported remote BIOS/Secure Boot changes; validate actual post-boot UEFI/GPT/EFI/Secure Boot evidence | Vendor-console-only changes, physical/VM provisioning, signing-key custody and required migration/rebuild |
| V-254294 / V-254295 audit offload | HTTPS archive `base_uri`, mTLS `client_thumbprint`, complete `channels`, approval/scope references; or V-254295 `realtime` with existing inventory `collector`, actual `collector_fqdn`, channels/approval and optional issued collector certificate thumbprint | Weekly actual EVTX export with destination PUT/GET/hash; exact-source HTTPS WEF configuration, channel access and actual off-host event plus fresh heartbeat verification | Retention/destination protection, PKI issuance, restore exercises and approved network/collector access |
| V-254296-V-254299 event log ACLs | Source-permitted operational/privileged exceptions only | Discover actual files and reconcile source file/directory DACL limits | Necessity of additional access |
| V-254359 retention capacity | Existing public `windows_manage_stig_2022_security_log_size_kb` and measured sizing evidence | Read/configure actual source log capacity | Measure/approve the required retention rate and review destination/restore policy |
| V-254384 transcription | `directory`, `approval_reference`, optional standard `writer_sids` | Enable actual policy/location, secure directory and every existing transcript with standard write-only and Admin/SYSTEM full control | Location/identity approval, remote storage authentication and historical-log retention ownership |
| V-254385 / V-254428 administrators | `approved_sids`, responsibility `approval_reference` | Actual local/AD group reconciliation; require a member-server admin group and prohibit Domain Admins on domain members | Who is responsible for system administration |
| V-254386-V-254390 Kerberos | Healthy Default Domain Policy, authorized writable-domain/GPO credentials and appropriate approved maintenance | Exact source key/unit/bounds, backup/import preserving unrelated settings, concurrent-version check and effective DC read-back | Domain-wide change approval; damaged-policy recovery and replication/RODC qualification |
| V-254396 DC data partitions | Approved ordinary-share `relocations` with exact source/destination, backup/maintenance and explicit original-data deletion | Compare actual volume IDs, quiesce, preserve share settings/security, copy and verify every file/security descriptor, recreate share, delete verified approved original | Backup/maintenance/storage ownership; coordinated clustered/reparse/overlapping application migration plan |
| V-254397 dedicated DC | Complete required role/product IDs, approved removal lists and approval reference | Native role/product inventory and explicit unnecessary-role/product uninstall | Business necessity, dependency/data and reboot review |
| V-254398 Type 1 | Network classification decision/reference; actual equipment/diagram review | Discover DC replication partners; never accept Windows TLS/IPsec as Type 1 | Classification authority and physical approved NSA Type 1 equipment installation/verification |
| V-254399-V-254406 LDAP and AD SACLs | Source-specific LDAP/LDAPS certificate/authority and AD audit/delegation inputs | Native policy/transport validation and source object audit ACE reconciliation | PKI issuance, interoperability and delegation approval |
| V-254412 / V-254413 DC PKI | Issued identity `thumbprint`, approved DoW/ECA `approved_root_thumbprints`, approval reference; optional pinned PFX path/SHA256/Vault password | Validate actual server identity/private key/validity/chain and import only approved issued artifact | Authorized CA issuance and trust decisions; Component CIO-only exception retains source finding |
| V-254414 / V-254415 user PKI | Exact SID-to-UPN `upns`, global PKI `approval_reference`, and SID-keyed `certificate_profiles` with actual `kind`, `authority` and `review_reference`; standard NIPR identities require ten-digit EDI-PI at mil; Component CIO-only authority retains CAT II | Actual user PKI/smartcard-related attribute assessment and approved reconciliation | Personnel/PKI issuance and source exception decisions |
| V-254427 krbtgt | Approved phase 1; phase 2 additionally exact returned `first_reset_utc`; approval reference | Pin domain RID 502/PDC, check every writable DC's replication and PasswordLastSet, share protected domain-directory receipts across controllers, persist reset intent before changing the password, enforce ticket-lifetime wait, perform each explicit reset with generated secrets, repeat no-op | Domain maintenance scheduling and recording the first native timestamp; no rapid second reset |
| V-254442-V-254444 trust stores | Complete current `required_thumbprints`, PKI approval, hash-pinned public `certificate_files`; exact optional retirement; FBCA pinned tool/signer and limited current-user credentials; source-permitted classified alternate network needs its authority reference | Validate/import actual non-exhaustive 2022 identities, expiry/class/stores, approved retirement and administrator/current-user FBCA runs, independently reread both stores | PKI authority determines complete current manifest and issues artifacts; current-user authorization and genuine network/classification decisions |
| V-254447 / V-254448 built-in names | Exact approved nondefault `name` | SID-bound local/AD account/policy rename and read-back | Downstream account-name dependency approval; active connection protection |
| V-254490 zone information | No profile exclusions or arbitrary hive inputs | Loaded/unloaded/default-profile discovery, private audit hive copies and source-violating value removal | Investigate inaccessible profile evidence |
| V-271427 KDC certificate mapping | Actual DC; no arbitrary registry override | Apply Enabled=1 for `UseStrongNameMatches`, independently bound to Microsoft's ADMX fixture and official named policy | Matching DC/GPO fixture qualification |

Windows Server 2022 recovery-escrow verification requires an unused drive letter
between D and Z. The role opens an owned, nonpersistent SMB mapping with
[`RequirePrivacy`](https://learn.microsoft.com/en-us/powershell/module/smbshare/new-smbmapping?view=windowsserver2022-ps#-requireprivacy),
checks actual SMB encryption and approved file permissions before reading the
recovery file, and removes only that mapping in `finally`. Existing mappings are
preserved. Check mode creates no mapping and reads no recovery file; escrow
verification remains pending until apply mode. Reports contain protector IDs and
types, never recovery passwords, including for unlettered data volumes.

The Windows Server 2022 forwarding adapter preserves other subscription-manager
entries and reuses an existing match. When `Application` is absent from the
approved `channels`, its subscription selects only the owned verification
provider and event ID, rather than all Application events. Review and remove
obsolete collector entries separately. Windows LAPS repairs only failed settings;
already compliant longer passwords and shorter password ages are preserved.

V-254437 has a discrepancy in the pinned [official DISA V2R11 source](https://dl.dod.cyber.mil/wp-content/uploads/stigs/zip/U_MS_Windows_Server_2022_V2R11_STIG.zip):
its title prohibits additional service-logon deny entries, while check C-57922r890546
and fix F-57873r849126 require the inclusion of Domain Admins and Enterprise Admins
on domain members. The role adds missing required domain groups without removing
other deny entries. Additional domain entries produce `MANUAL` pending source-owner
clarification; missing required groups produce `FAIL`. Standalone systems require
an exactly empty assignment. Findings preserve the unaltered source title, check
and fix, including their original references and SHA256.

Krbtgt rotation state is stored in the owned
`CN=InfraWindowsOpsSTIG2022KrbtgtRotationState,CN=System,<domain DN>` container.
Every controller reads it directly from the current PDC. Its owner and write ACEs
must be limited to SYSTEM, Administrators, Domain Admins and forest Enterprise Admins.
The executing directory identity needs permission to create this container and the
existing rotation lock. An interrupted reset leaves a pending intent and cannot
pass or reset again until the domain owner reconciles the actual password state.
Receipts from the former per-DC local-file implementation are not imported: reconcile
any outstanding local first-reset receipt before adopting this version.

##### Example: one bounded rule

```yaml
- name: Reconcile an explicitly approved Windows Server 2022 filesystem conversion
  ansible.builtin.include_role:
    name: infra.windows_ops.windows_manage_stig
  vars:
    windows_manage_stig_only_rules: [V-254250]
    windows_manage_stig_skip_rules: []
    windows_manage_stig_categories: [system_services]
    windows_manage_stig_2022_audit_only: false
    windows_manage_stig_2022_allow_disruptive: true
    windows_manage_stig_2022_rule_options:
      V-254250:
        conversions:
          - volume_id: "{{ approved_native_data_volume_id }}"
            backup_reference: "{{ approved_recoverable_backup_reference }}"
            maintenance_reference: "{{ approved_maintenance_reference }}"
```

Use actual discovered volume identities. The converter refuses boot/system volumes, does not authorize forced dismount or schedule boot conversion, and independently rereads the filesystem. Destructive reformatting requires its separate explicit disposable-data approval fields.

##### Domain and physical qualification

Qualify domain members, writable DCs, multiple-DC replication and RODCs separately. Do not join/promote the existing standalone fixtures. An untested domain path remains pending until actual apply, effective read-back, idempotence, source applicability and cleanup are demonstrated on the matching domain/DC/forest/RODC contexts.

The 2022 benchmark's certificate examples are **not** an exhaustive pinned list. Never substitute the 2019 thumbprints or obsolete root examples. The approved complete current manifest comes from the PKI authority. FBCA documented command options and dual-context requirements are described in the [DoD PKE user guide](https://dl.dod.cyber.mil/wp-content/uploads/pki-pke/pdf/unclass-fbca_crosscert_remover_user_guide_115.pdf). Obtain and approve the current authentic tool rather than assuming the old guide's executable is current.

### Windows Server 2019 V3R9

The 2019 implementation uses the complete, versioned DISA V3R9 source catalog.
Each selected V-ID produces one finding carrying the exact source title,
severity, rule revision, CCI references, check/fix references and source hash.
Source inventory, applicability, assessed findings and compliance are separate
counts; a catalog entry is not evidence that its control passed.

V3R9 is a **sunset DISA publication**. This role retains that baseline for
Windows Server 2019; it does not claim ongoing DISA updates or formal scanner
certification. Downloaded manual XCCDF rule definitions are not an executable
SCC/SCAP benchmark.

For Windows Server 2019:

* `windows_manage_stig_2019_audit_only: true` reads security state without
  remediation. Actual Ansible `--check` also preserves security state. Reports
  and temporary assessment exports may still be created and cleaned.
* `windows_manage_stig_only_rules`, `windows_manage_stig_skip_rules` and
  `windows_manage_stig_categories` apply before rule execution. Skip takes
  precedence; excluded rules produce no finding. Empty `only_rules` retains the
  role's intentional run-all default. A selective-remediation caller must reject
  an empty selection before invoking that default.
* Select canonical V3R9 vulnerability IDs such as `V-205660`. Removed IDs such as
  `V-205728`, fabricated suffixes and unknown IDs fail validation. They are not
  silently translated to a different requirement. Use `user_rights` for the
  user-rights category.
* Automated paths read actual state after remediation. Check-mode predictions
  are never promoted to PASS. Audit success/failure controls preserve the paired
  flag; source-permitted ranges, absent values and principal-set alternatives
  are assessed explicitly.
  A finding's `changed` value requires both a module change indication and an
  independently observed before/after state difference. Firmware findings
  also report independently verified pending settings as changes while
  retaining FAIL until the effective post-boot state is compliant.
* Account-policy and user-right findings record `policy_scope`. Standalone
  servers use the local security-policy export; domain-joined servers require
  merged domain/local evidence. A missing export section remains an error.
* Registry configuration does not by itself establish running VBS/Credential
  Guard. Those checks also query effective runtime state. Server Core,
  domain/member and feature-removal applicability are evaluated explicitly.
* `MANUAL`, `ERROR` and `NOT_APPLICABLE` are distinct from PASS. Manual findings
  retain the complete authoritative check/fix instructions, including servicing
  support review, application/organizational evidence and all-user policy/ACL
  verification. Domain/DC backends and procedures are included where supported;
  their execution and winning-GPO persistence require separate domain fixtures.
  A standalone NOT_APPLICABLE result does not qualify a domain control.
  `windows_manage_stig_2019_manual_evidence` accepts a mapping from canonical
  V-ID to operator evidence notes/references. The finding retains that evidence
  for review; supplying it never automatically changes MANUAL to PASS.
* `windows_manage_stig_2019_allow_disruptive` defaults to `false`. Rules that
  may interrupt AAP/WinRM, authentication or hardware-backed protection are
  assessed with remediation withheld until explicitly approved. Audit and
  check-mode reads remain available. Before opting in, review the reported impact and arrange an
  independent recovery path; the role does not reboot automatically.
* Set `windows_manage_stig_2019_security_log_size_kb` to the capacity measured to
  hold at least one week of the system's audit records, and supply the supporting
  measurement in `windows_manage_stig_2019_security_log_sizing_evidence`.
  The default `0` requests
  manual review and makes no retention-capacity change. DISA's 5120000 KB example
  is not an unconditional minimum. Registry readback validates the supplied
  capacity; the operator must retain the audit-volume evidence supporting it.
* `windows_manage_stig_2019_direct_audit_forwarding: true` requires nonempty
  `windows_manage_stig_2019_forwarding_evidence`. It records the documented
  direct-audit-server applicability exception for event-log capacity rules.
* `windows_manage_stig_2019_ftp_required: true` requires
  `windows_manage_stig_2019_ftp_approval` documenting the ISSO-approved FTP role;
  the role then preserves the FTP service. The normal path targets the source's
  `Web-Ftp-Service` feature.
* `windows_manage_stig_2019_sharepoint_host: true` requires
  `windows_manage_stig_2019_sharepoint_evidence` and records the source FIPS
  applicability exception. These evidence inputs are explicit operator
  attestations, not automatic detection of organizational approval.
* The complete USG banner is the default for
  `windows_manage_stig_2019_legal_notice_text`. The legacy
  `windows_manage_stig_legal_notice_text` override remains recognized. Abbreviated
  text cannot pass the source comparison. The caption default is
  `DoD Notice and Consent Banner`; source-equivalent organization-defined
  captions require manual review.

The [2019 validation table](../../docs/compliance-2026-12-01/stig/windows-server-2019/validation/RESULTS.md)
accounts for all 282 rules, with per-rule code paths, source check/fix procedures,
main audit outcomes, pending domain tests, and explicit owner decisions. Code
presence and a documented procedure do not establish successful remediation.

`windows_manage_stig_2019_rule_options` maps canonical 2019 V-IDs to the typed,
source-specific inputs consumed by their handler. Unknown IDs, non-mapping
options and unrecognized fields fail validation. Omitted organization-dependent
inputs produce unresolved findings; the role does not invent credentials,
certificate approvals, recovery escrow, allowlists, endpoints or ownership.

For V-205647, approved SID-to-UPN mappings require a reviewed certificate profile
for each enabled user before the assessment is complete. Standard NIPR identities
use the source's ten-digit EDI-PI with `@mil`; alternate certificate identities
use the reviewed certificate-specific UPN. Component-CIO-only CA authorization
remains a CAT II finding. A matching UPN or approval note alone is insufficient.
See [2019 domain integrations](../../docs/compliance-2026-12-01/stig/windows-server-2019/validation/DOMAIN_AUTOMATION.md)
for the typed DC certificate, dedicated-host, share relocation, password/LAPS,
forwarding and phased krbtgt interfaces and their prerequisites.

Keep passwords, tokens and private keys in Ansible Vault or an approved secret
store. `windows_manage_stig_2019_manual_review_rules` explicitly selects rules for
operator review. Evidence notes alone never convert a manual finding into PASS.
See [decisions](../../docs/compliance-2026-12-01/stig/windows-server-2019/validation/decisions.md)
and [domain validation](../../docs/compliance-2026-12-01/stig/windows-server-2019/validation/domain-validation.md)
for required integration choices and the source procedures to follow meanwhile.

The 2019 extension test tags are `stig_2019_extensions`,
`stig_2019_standalone`, `stig_2019_coverage` and `stig_2019_domain`. They exercise owned fixtures with
check mode, native read-back, idempotence and verified restoration; they do not
qualify unexecuted domain, firmware, encryption or external-provider paths.
Account-policy writes use a single-entry template and fresh security database;
built-in local account renames bind to the original SID. Neither operation
reimports the complete security-policy export.

JSON reports include canonical findings, benchmark provenance and observed
outcome counts. The compliance score uses applicable selected rules, includes
unresolved manual/error outcomes in that denominator and never counts them as
passes. No fixed implementation-coverage percentage is advertised.

Run the controller source/selection/comparison suite with
`ansible-test integration windows_ops_test_stig_2019_catalog --docker default`.
Run the existing Windows target with
`ansible-test windows-integration windows_ops_test_windows_manage_stig --docker default --inventory /absolute/path/to/tests/integration/inventory.winrm`
against a disposable host. Its 2019 branch performs a full audit-only/check-mode
assessment and focused registry, account-policy and paired-audit remediation,
with independent state reads, emitted JSON/HTML report assertions and verified
restoration. Use an absolute inventory path across supported controller versions.
It does not run blanket
hardening before the focused fixtures. Passing these cases does not replace
separate domain/Core, disruptive-control, all-rule and product-level qualification.
Use `--tags stig_2019_focused` to rerun the focused fixtures with independent
security snapshots, or `--tags stig_report_fixture` for synthetic unresolved
report outcomes. Both fixtures verify their cleanup.

Run the read-only feature-handler regression fixtures with the Windows
integration target and `--tags stig_feature_info`. These cover installed, absent
and unknown feature queries, check mode and installation-state nonmutation
on the available Windows Server fixture; they do not qualify its whole benchmark.

### STIG Control Metadata

* **windows_manage_stig_classification**: Security classification level. Default: **Unclassified**
* **windows_manage_stig_organization**: Organization name for audit trails. Default: **Organization Name**

### Version-Specific Features

The role automatically detects the Windows Server version and applies appropriate controls. Version-specific variables:

**Windows Server 2019:**
* **windows_manage_stig_laps_msi_path**: Path to LAPS MSI installer. Default: **C:\\temp\\LAPS.x64.msi**

**Optional hardening outside the canonical STIG workflows:**
* **windows_manage_stig_dns_over_https_enabled**: Enable DNS-over-HTTPS. Default: **true**
* **windows_manage_stig_dns_over_https_mode**: DoH mode (2=automatic, 3=enforce). Default: **2**
* **windows_manage_stig_smb_over_quic_required**: Enable SMB over QUIC (edge scenarios). Default: **false**

**Windows Server 2025 V1R4:**

The independent 291-rule catalog uses `tasks/2025/` and `files/2025/`. Native
Server product type and build 26100 select this implementation. Existing
2019/2022 implementations retain their own catalogs and handlers.

* **windows_manage_stig_2025_audit_only**: Assess selected rules without security writes. Default: **false**. Ansible check mode also prevents remediation.
* **windows_manage_stig_2025_allow_disruptive**: Approve supported disruptive actions explicitly. Default: **false**.
* **windows_manage_stig_2025_manual_evidence**: Map rule IDs to review references. Evidence remains unverified and never establishes PASS by itself.
* **windows_manage_stig_2025_manual_review_rules**: Request manual review for specified rules with nonempty evidence. Default: **[]**.
* **windows_manage_stig_2025_security_log_size_kb**: Supply measured retention capacity with **windows_manage_stig_2025_security_log_sizing_evidence**. Zero retains manual sizing review.
* **windows_manage_stig_2025_legal_notice_text**: Preserve the complete source USG banner; organization-defined captions retain manual equivalence review.

Source check/fix instructions and applicability accompany every finding. Domain,
physical and organization-owned requirements retain explicit MANUAL or
NOT_APPLICABLE outcomes according to the selected source and host context.
Transcription ACLs and SSH configuration/ACL requirements require the documented
source procedures. VBS/Credential Guard require coherent runtime evidence as well
as compliant configuration.

**Note:** Version selection follows the native OS context. Review each finding's source instructions and unresolved manual requirements before claiming compliance.

Tags
----

Windows Server 2019 selection uses the `only_rules`, `skip_rules` and category
variables documented above. AAP `job_tags` integration must translate and
validate its rule selection at the caller boundary and qualify the full
assess/remediate/verify path. The historical tag examples below require
qualification against the selected OS implementation.

### Category Tags

* **account_policies**: Password and account lockout policies
* **audit_policies**: Audit policy configuration
* **user_rights_assignment**: User rights and privilege assignment
* **security_options**: Security policy settings
* **registry_settings**: Registry-based security controls
* **system_services**: Windows service configuration

### Execution Control Tags

* **setup**: Variable and configuration initialization
* **audit**: Audit-only tasks (no changes)
* **hardened**: Apply hardening changes
* **compliance**: Compliance validation tasks

### STIG Rule ID Tags

Individual STIG controls can be targeted using tags like **stig_V-254238**, **stig_V-254292**, etc.

### Severity Tags

* **cat_i**: CAT I (High severity) controls
* **cat_ii**: CAT II (Medium severity) controls
* **cat_iii**: CAT III (Low severity) controls

### Example Tag Usage

Run only account policies:
```bash
ansible-playbook playbook.yml --tags account_policies
```

Run only CAT I (high severity) controls:
```bash
ansible-playbook playbook.yml --tags cat_i
```

Skip registry settings:
```bash
ansible-playbook playbook.yml --skip-tags registry_settings
```

Run specific STIG control:
```bash
ansible-playbook playbook.yml --tags stig_V-254238
```

Dependencies
------------

- NA

Example Playbook
----------------

### Basic STIG Hardening

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply DISA STIG hardening
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_generate_report: true
        windows_manage_stig_report_format: "html"
        windows_manage_stig_organization: "My Organization"
```

### STIG Compliance Validation (Check Mode)

```yaml
- hosts: windows_servers
  tasks:
    - name: Validate STIG compliance
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_generate_report: true
        windows_manage_stig_report_format: "json"
        windows_manage_stig_fail_on_non_compliance: true
        windows_manage_stig_compliance_threshold: 95
      check_mode: true
```

### High Severity Controls Only

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply CAT I controls
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      tags:
        - cat_i
```

### Selective Control Application

```yaml
- hosts: windows_servers
  tasks:
    - name: Apply specific STIG controls
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_only_rules:
          - "V-254288"  # Password history
          - "V-254289"  # Maximum password age
          - "V-254290"  # Minimum password age
```

### Windows Server 2025 source-bound audit

```yaml
- hosts: windows_2025_servers
  tasks:
    - name: Assess the Windows Server 2025 source catalog
      ansible.builtin.include_role:
        name: infra.windows_ops.windows_manage_stig
      vars:
        windows_manage_stig_generate_report: true
        windows_manage_stig_2025_audit_only: true
```

License
-------

GNU General Public License v3.0 or later

See [LICENCE](https://github.com/redhat-cop/infra.windows_ops/blob/main/LICENSE) to see the full text.

Author Information
------------------

- Ansible Ecosystem Engineering team (@eco-ansible-content)
