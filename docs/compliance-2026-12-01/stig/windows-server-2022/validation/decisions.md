# Windows Server 2022 owner decisions and qualification

The role must not decide organizational account ownership, business-required software, data sensitivity, PKI authority or network classification. These are manual owner responsibilities, with per-rule instructions in manual-configuration.md. Missing inputs remain unresolved; they are not an automation exemption.

| Decision | Affected rules | Needed from the owner |
|---|---|---|
| Account ownership, duties, lifecycle and credential dependencies | V-254238-V-254244, V-254256-V-254258, V-254267-V-254268 | Complete SID inventory, actual owners/classification, approved rotations and departure events |
| Approved software and technical exceptions | V-254240, V-254245, V-254248-V-254249, V-254264, V-254397 | Approved pinned policies/packages/products, complete functional requirements and exception decisions |
| Data classification, access and recovery | V-254250, V-254260-V-254263, V-254396 | Exact native volume/share/flow inventory, approved rights, recoverable backups, encryption keys/escrow and maintenance |
| Audit destinations and retention | V-254294-V-254295, V-254359, V-254384 | Off-host HTTPS archive or approved WEC collector, complete scope, measured capacity and protected transcript location |
| PKI authority and physical platform | V-254246, V-254283-V-254284, V-254398, V-254412-V-254415, V-254442-V-254444 | Issued identities/artifacts, authorized trust anchors, actual hardware/platform interface and Type 1 assurance where required |
| Domain execution qualification | Domain/DC rows in [RESULTS.md](RESULTS.md) | Approved disposable domain-member/DC fixtures, writable-DC/GPO privileges and replication/RODC contexts |

No rule is intentionally omitted from the treatment table. Native/organization qualification remains explicitly pending until its actual test and evidence exist. Repairing a corrupt domain policy or an interrupted storage migration requires the owning recovery plan; source compliance must not silently trigger an unrelated AD rebuild or destructive data recovery.
