# Windows Server 2019 domain integrations

These interfaces implement the pinned DISA V3R9 source. Select canonical V-IDs
with `windows_manage_stig_only_rules`, and pass their inputs under
`windows_manage_stig_2019_rule_options`. Audit mode and check mode read actual
state without applying changes. Disruptive handlers additionally require
`windows_manage_stig_2019_allow_disruptive: true`. Approvals identify an actual
owner decision; they do not create certificate, replication or equipment proof.
Store passwords and private keys in Vault or an approved secret store.

AD Web Services operations require a credential-bearing domain logon. Use an
approved delegated connection or `become_method: runas` with a protected domain
credential; a default NTLM network logon can lack credentials for AD access.
Prepare and verify this connection before enabling domain mutations.

## DC certificates: V-205645 and V-205646

The handler reads LocalMachine/My, the actual private key, validity period,
Server Authentication EKU, DC DNS identity, certificate chain and online
revocation state. For issuer verification, supply all of:

```yaml
windows_manage_stig_2019_rule_options:
  V-205646:
    thumbprint: "<40 hex characters of the selected DC certificate>"
    approved_root_thumbprints: ["<40 hex characters of the approved root>"]
    issuer_authority: dod  # dod, eca or component_cio
    approval_reference: "<PKI owner selection and issuer review>"
```

Optional `pfx_path`, `pfx_sha256` and protected `pfx_password` import a previously
issued certificate only when the selected identity is absent. The import checks
the artifact digest, thumbprint and private key. It does not request issuance
from an unspecified CA. The owner reviews certificate selection and service
binding where several usable certificates exist. A Component CIO authorized
issuer alone retains the source CAT II finding; an invalid certificate cannot
use that severity reduction. Without complete issuer inputs the result remains
unresolved. The presence rule can assess an existing valid DC identity.

## User certificate identities: V-205647

```yaml
windows_manage_stig_2019_rule_options:
  V-205647:
    approval_reference: "<PKI identity authority change approval>"
    upns:
      S-1-5-21-111-222-333-1101: 1234567890@mil
    certificate_profiles:
      S-1-5-21-111-222-333-1101:
        kind: standard_nipr  # standard_nipr or alternate
        authority: dod       # dod, eca or component_cio
        review_reference: "<actual certificate/type/network/issuer review>"
```

Every enabled user except krbtgt requires classification. A standard NIPR UPN
must have exactly ten digits and `@mil`; an alternate certificate uses its
reviewed certificate-specific identity. The handler independently reads actual
AD UPNs and applies only approved exact SID mappings. Legacy mappings without
profiles remain MANUAL. A reviewed CIO-only issuer retains a finding, never PASS.
The profile records an external PKI review; it does not parse a user's token.

## Dedicated DC inventory: V-205695

Supply complete `required_roles` (Windows feature Role names),
`required_products` (uninstall registry product IDs), and `approval_reference`.
The native installed inventory is compared to these lists. Optional
`remove_roles` and `remove_products` select only exact unnecessary items for
removal. Core AD DS, DNS and file/storage roles cannot be removed. Empty removal
lists make no changes. Product identity, business necessity, application data,
backups and reboots remain explicit owner responsibilities.

## User data share separation: V-205723

Actual volume UniqueIds, including mounted volumes and hidden user shares,
determine separation from the AD database. System shares are excluded.
A relocation is opt-in for each ordinary, nonclustered, persistent share:

```yaml
windows_manage_stig_2019_rule_options:
  V-205723:
    relocations:
      - share: ApplicationData
        source: 'C:\ApplicationData'
        destination: 'E:\ApplicationData'
        delete_original: true
        backup_reference: "<verified recoverable backup>"
        maintenance_reference: "<exclusive maintenance and local writer stop>"
```

The destination must exist, be empty and reside on a different native volume
from AD. Overlapping shares, open SMB handles and reparse-point data are rejected.
The handler quiesces the share, copies all data/security, compares content hashes
and SDDL, recreates the share with its original properties/security, then deletes
the approved original. Copy/verification failure preserves the original data and
attempts to restore its share. Local writers must be stopped by the owner before
applying. Clustered storage, reparse variants and backup/restore orchestration
remain outside this adapter. The AD database is never relocated.

## Passwords and Windows LAPS: V-205657, V-205661 and V-205847

For application accounts, pass a complete `accounts` list with exact `sid` and
`kind` (`ordinary`, `application` or `managed_service`), plus
`inventory_reference`. An application record requires
`dependency_review_reference` and an explicit `services` list of approved Windows
service names; no services is `[]`. Classify every discovered local user, or
every domain user when running on a DC. `password_policy_reference` is required
for the V-205661 policy decision. V-205847 additionally uses an optional
`departure_utc` UTC event per application record.

`rotations` maps an approved account SID to protected `password` (at least 14
characters), nonempty `version`, and `approval_reference`. Only existing selected
identities are rotated; the current connection identity is rejected. Matching
service credentials are updated and running/stopped state preserved. Password
length is established only by a protected receipt bound to actual PasswordLastSet,
not inferred from a hash. Changed versions and external password changes
invalidate stale receipts. Non-Windows or remote application dependencies need
their owning integration before rotation.

On a domain member, V-205657 also accepts:

```yaml
windows_manage_stig_2019_rule_options:
  V-205657:
    laps:
      approval_reference: "<approved Windows LAPS deployment>"
      domain_preparation_reference: "<schema, computer self-permissions, recovery delegation>"
      process_policy: true
```

Use a different management identity from the local SID-500 account. Supported
Windows LAPS updates and prepared AD are prerequisites. The adapter configures
AD backup, a maximum **60-day** password age, at least 14 characters and the
source complexity. It requires current native PasswordLastSet and successful
processing/backup/reset events; an old successful event cannot conceal an expired
password. Verify recovery permissions and winning GPO/reboot persistence in the
actual environment. Local password rotation cannot substitute for domain LAPS.

## Real-time event forwarding: V-205843

Set `realtime` to a mapping with `collector` (an existing distinct inventory host),
`collector_fqdn`, `collector_certificate_thumbprint`, `channels` (Security plus
optional System/Application), and `approval_reference`. Both hosts must support
domain Kerberos, DNS and the approved HTTPS certificate trust path. The collector
must be reachable on TCP 5986 under the environment's scoped firewall policy.

The adapter starts native services, creates an absent approved HTTPS listener,
authorizes the exact source computer SID, preserves unrelated channel ACEs and
sets immediate batching. PASS requires actual off-host delivery of an owned test
event, an exact native Security event (matched by provider, ID, computer, timestamp
and payload digest), and a healthy per-source runtime heartbeat. The destination
channel and approved HTTPS listener must remain enabled. Security payload is not
written to the report. A local receipt or subscription
alone is insufficient. Audit/check mode emit no test event. Collector storage,
retention, restore tests and transport qualification remain owner responsibilities.

## Coordinated krbtgt rotation: V-205877

Run against the target domain using its PDC. An approved due rotation begins with
`phase: 1` and `approval_reference`. The handler persists protected domain-bound
intent before changing the native RID-502 account and records its actual UTC
PasswordLastSet. Resume with `phase: 2`, the exact recorded `first_reset_utc`, and
approval after every writable DC has converged and the longest effective ticket/service
lifetime has elapsed (at least ten hours). The handler reads each writable DC's
merged security policy through authenticated domain PowerShell remoting; every
DC must be reachable and report finite native lifetimes. The default GPO file
alone is insufficient. Rapid consecutive resets are rejected.

The protected shared directory receipt and GUID-bound lock coordinate controllers;
read-back validates its owner and write permissions. An interrupted reset remains
blocked for owner reconciliation, never blindly repeated. A fresh account below
180 days is a no-op; one recent timestamp during a pending two-phase rotation
cannot PASS. Native two-phase qualification requires a due account, replication
and the real waiting period. Mocked phase tests do not replace that evidence.

## Classified replication: V-205818

`lower_classified_network` is an explicit boolean and `classification_reference`
records the reviewed network classification. A documented false value establishes
the source's NOT_APPLICABLE case. A required or unknown Type 1 path remains
MANUAL. `equipment_review_reference` can record the owning equipment review, but
never converts it to machine-verified PASS. The handler discovers replication
peers; software TLS/IPsec is not a substitute for approved NSA Type 1 equipment.

## Native fixture

The `stig_2019_domain` tag requires `stig_2019_domain_fixture: true` and the exact
`stig_2019_domain_fixture_dns_name` of a fresh disposable writable 2019 domain.
It never promotes or joins a shared server. It rejects existing nonbuiltin users,
creates uniquely marked OU/account resources, exercises check/apply/no-op,
authenticates the new credential independently and verifies cleanup plus unchanged
built-in password timestamps. This fixture covers owned application credentials;
it does not claim LAPS, PKI, GPO or two-phase krbtgt qualification.

The `stig_2019_domain_assessments` tag uses the same explicit disposable-domain
inputs. It exercises actual certificate, user PKI, dedicated-host, share-volume,
Type 1 and krbtgt providers in audit/check mode. It requires a fresh krbtgt
account, rejects fabricated issuer/equipment/necessity compliance and compares
the actual krbtgt timestamp before/after. It does not qualify certificate import,
role/product removal, data migration or either password-reset phase.

The `stig_2019_domain_pki` tag uses the same disposable-domain inputs. It creates
an encrypted temporary PFX for a synthetic certificate, checks nonmutation,
imports the pinned server identity, verifies private-key presence and no-op
behavior, and restores the exact prior machine store while deleting its owned
key and artifact directory. It tests import mechanics and V-205645 presence;
it does not establish DoD/ECA issuance or a real organizational issuer approval.

The `stig_2019_domain_laps` tag additionally requires
`stig_2019_laps_fixture: true`, a native 2019 member of the designated disposable
domain and `stig_2019_wef_collector` naming its prepared recovery DC in inventory.
It intentionally rotates that owned member's local SID-500 credential, verifies
check-mode policy/password nonmutation and actual no-op behavior, recovers the
AD-backed password without logging it and authenticates the exact local SID.
It restores the original LAPS policy values. The password rotation is retained
until the disposable VM is destroyed; this is never a shared-server fixture.

The disposable LAPS fixture requests a current rotation through
`Set-LapsADPasswordExpirationTime`, so it can be rerun after a previous owned
rotation. It still requires the handler to perform a real local password reset,
AD backup and recovered-password authentication. It does not alter
`PasswordLastSet` or manufacture backup/reset events. The new credential and
its AD expiry metadata remain in the disposable lab until VM destruction.

Forwarding accepts `realtime.refresh_source_policy: true` only as an explicit
owner request to run `gpupdate.exe /target:computer /force /wait:60` after
configuration when registration is absent. The default is false. A machine-policy
refresh can apply other winning computer policies; the domain owner must approve
that scope. Audit and check mode never refresh policy, and an already healthy
no-op does not refresh it. A refresh command alone never establishes delivery or
a changed security finding. Actual registration, Application and Security event
delivery remain required. See [Microsoft's source-initiated setup procedure](https://learn.microsoft.com/en-us/windows/win32/wec/setting-up-a-source-initiated-subscription).
