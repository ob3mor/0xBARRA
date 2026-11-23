# 0xBΛRRΛ architecture

```mermaid
flowchart LR
    A[Signed local IOC package] --> B[Strict parser and expiry]
    B --> C[Profile and policy preview]
    C --> J[AppLocker AuditOnly XML preview]
    C --> D[Elevated lab provisioning]
    D --> E[Owned Windows Firewall rules]
    B --> F[Optional process snapshot review]
    E --> G[Windows Service]
    F --> G
    G --> H[Local read-only named pipe]
    H --> I[CLI and TUI]
```

| Component | Responsibility |
| --- | --- |
| `src/Barra.Core` | Versioned state, bounded IPC framing, signed feed validation and deterministic policy preview |
| `src/Barra.Service` | SCM worker, local pipe ACL, Windows posture and transient review counters |
| `src/Barra.Cli` | Status, diagnostics, local feed inspection and terminal views |
| `packaging` | Isolated lab installation and elevated native firewall transaction and recovery |
| `tests/Barra.Tests` | Contract, feed and compiler tests |

The pipe accepts a versioned status request and returns a bounded snapshot. Policy mutation uses a separate elevated lab entry point. The service holds only current counters, current posture and policy metadata in memory. Its configuration directory is administrator-controlled.
