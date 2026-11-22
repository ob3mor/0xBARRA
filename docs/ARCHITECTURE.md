# Architecture

## Local Group Policy runtime

Local Group Policy stores the AppLocker rules. The built-in Windows Application Identity service evaluates them locally. Windows Event Viewer provides the result for the configured rule collection. See the [standalone AppLocker runbook](../windows/policies/applocker/README.md) for setup, reboot verification and rollback.

## Historical investigation integration

The architecture below describes the previous integration and the environment used by its retained evidence.

```mermaid
flowchart LR
  subgraph W[Isolated Windows lab]
    P[Local GPO / AppLocker / Defender ASR]
    E[Security / PowerShell / Sysmon / policy events]
    C[Elastic collector]
    P --> E
    E --> C
  end
  subgraph L[Local Linux container host]
    T[Private tunnel terminating on loopback]
    ES[Authenticated TLS Elasticsearch Basic]
    K[HTTPS Kibana]
    T --> ES
    ES --> K
  end
  C -->|Verified TLS over private path| T
  A[Individual investigators] -->|Local browser or private tunnel| K
```

Local policies continue to act without Elastic, the network or the collector. Elastic does not act as a remote command-blocking control. Active Directory is optional and outside the baseline.

## Trust boundaries

The Windows test VM is disposable and isolated. Its standard test account is separate from its recovery administrator. The container host is trusted by the operator; Docker administrators can access all volumes and secrets. Elasticsearch and Kibana publish only 127.0.0.1 ports. No 9300 transport, Fleet Server, RDP or SSH ports are added by Compose. No cloud resources are created.

For a separate Windows VM, use an existing authorized SSH endpoint or equivalent private tunnel. Forward endpoint localhost:9200 to container-host localhost:9200, then use https://localhost:9200 with the public CA. The certificate SAN supports localhost/127.0.0.1. Do not change published addresses to 0.0.0.0 just to make onboarding work. Direct private-IP access needs a separately reviewed firewall design and reissued matching certificates.

## Services and persistence

The certificates setup container has no network and creates a local CA plus distinct Elasticsearch/Kibana leaf keys in a named volume. Private keys remain in that volume. The same isolated root setup stages private host secrets into a separate runtime volume owned by root:0 with 0750 directories and 0640 files; application containers mount it read-only and use their existing group 0 access. Elasticsearch forces Basic licensing and authenticated HTTPS. A bounded initialization container configures kibana_system. Kibana imports sensitive settings through its keystore, avoiding Docker's environment-to-command-line translation for passwords and encryption keys. Named volumes persist Elasticsearch and Kibana data. Setup is idempotent; it refuses partial certificate state rather than silently rotating trust.

Passwords are generated on the host into ignored files before startup. Re-running initialization never rotates them. Replacing an elastic password file does not change a password already stored in Elasticsearch. See the recovery runbook before changing credentials or deleting volumes.

## Data contracts

For process events: @timestamp (timezone-aware), host.name, event.code (string), event.kind, winlog.channel, user.name, process.name, process.command_line and process.parent when supplied by the source/pipeline. Script and policy events have different available fields. Preserve event.original only in protected lab evidence where justified. Missing fields are explicit findings, not guessed values.

Synthetic fixtures use commandshield.synthetic=true and must not be mixed into production data or claimed as endpoint evidence. A raw collector configuration alone does not guarantee ECS process mappings; install compatible integration assets or pipelines and validate actual events under CS-13/CS-16.

## Integration ownership

Omar maintains local infrastructure and interfaces; Hager exports/reverts policy; Rawda supplies actual source telemetry; Arwa validates mappings and detection queries; Mariam checks evidence, benign cases and outcome semantics. Shared contracts change through PR review. `dashboards/provision.py` creates native 9.5 dashboards, exports actual persisted objects and verifies import into a separate space. API success and browser rendering remain separate recorded checks; see [verification](verification.md).

## Failure modes

Host memory pressure, expired certificates, mismatched secrets, unavailable Docker, disk watermarks, collector buffering loss and incorrect Windows provider configuration are expected failure classes. Never infer successful prevention from an absent log. Record source event, forwarded event, query result and enforcement independently.
