# Windows Server 2022 domain qualification

The approved existing VMs remain standalone. Do not join or promote them for these tests. Domain-only outcomes on those VMs are source NOT_APPLICABLE and do not qualify the domain implementation.

| Context | Automation to exercise | Required validation | State |
|---|---|---|---|
| Domain member | Windows LAPS, account ownership/lifecycle, replacement admin group, domain user-right principals, time hierarchy, runtime/GPO settings, real-time WEF | Apply/read-back/idempotence, alternate credentials, successful LAPS backup/process events, actual collector delivery and fresh heartbeat | [ ] Matching fixture |
| Writable DC | Five Default Domain Policy Kerberos settings, AD object/file ACLs and SACLs, LDAP/LDAPS, SID-bound AD accounts, DC certificates, dedicated roles/products, data-share separation | Effective and authoritative policy parity, exact source scopes, independent ACL/chain/storage read-back, original-state/owned-resource restoration | [ ] Matching fixture |
| Multiple writable DCs | krbtgt two-phase rotation and domain policy propagation | RID-502/PDC identity, every writable DC's PasswordLastSet/replication status, longer-than-ticket-lifetime wait, phase 2, repeat no-op | [ ] Matching fixtures |
| RODC / child domain | Read-only policy propagation and forest/domain principal resolution | Use a writable authority for domain writes; independently verify effective RODC state and root/child SID scopes | [ ] Matching fixtures |
| Classified replication path | Type 1 hardware | Partner inventory plus classification authority and physical approved-equipment verification; Windows IPsec cannot substitute | [ ] Owner/physical review |

The removed dispatcher block no longer turns every DC automation path into MANUAL. New paths are code-reviewed and controller-checked but require the matching native fixtures above before claiming execution qualification.
