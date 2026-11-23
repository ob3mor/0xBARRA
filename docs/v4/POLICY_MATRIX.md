# Policy and capability matrix

| Capability | Basic | Balanced | Strict |
| --- | --- | --- | --- |
| Windows posture | Read-only inventory | Read-only inventory | Read-only inventory |
| Signed local SHA-256 | Preview | Review-only guard if opted in | Review-only guard if opted in |
| Signed IPv4 or narrow CIDR | Preview | Candidate for lab firewall transaction | Candidate for lab firewall transaction |
| Domains and publishers | Advisory | Advisory | Advisory |
| AppLocker | Inventory and native AuditOnly XML preview | Inventory and native AuditOnly XML preview | Inventory and native AuditOnly XML preview |
| App Control | Capability inventory | Capability inventory | Capability inventory |

The selected profile governs preview behavior. A separate elevated action is required to install an approved batch. Pre-launch executable enforcement, GPO changes and guard termination need further adapter implementation and VM acceptance. The runtime review window can miss short-lived processes.
