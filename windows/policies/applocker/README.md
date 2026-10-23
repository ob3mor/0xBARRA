# AppLocker AuditOnly and narrow enforcement — Hager, CS-14/21

The executable implementation is ../Invoke-PolicyLab.ps1. XML is generated only after baseline export, using that invocation's actual temporary standard-user SID and exact copied marker path. There is deliberately no deployable blanket-deny template.

Audit requires allowed execution and a matching 8003 record. Narrow enforcement requires denied target execution plus matching 8004 and allowed ordinary CMD. AppID conversion/runtime refresh and exact effective/local baseline restoration are verified separately. The original administrator is never the denied SID. See [policy runbook](../README.md) and [rollback](../../../docs/rollback.md).

Actual successful hosted execution is linked in [verification](../../../docs/verification.md). Neither a static policy decision nor an error launching a process without a corresponding event proves prevention. Windows snapshot recovery remains unavailable on hosted runners.
