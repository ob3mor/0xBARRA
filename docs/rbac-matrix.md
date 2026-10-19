# Elastic roles and private access

Status: design ready; no live identities, API keys or role assignments are claimed.

| Persona | Intended access | Must not receive |
|---|---|---|
| Omar administrator | Local setup, user/role and lab lifecycle administration | Shared long-lived superuser credentials for everyone |
| Arwa detection editor | Required Security rule editing and read access to reviewed telemetry | Unrelated index writes, user administration |
| Rawda investigator | Discover and relevant telemetry inspection | Security administration |
| Hager/Mariam reviewer | Read-only investigation/evidence access | Rule edits or account administration |
| Collector ingest identity | Minimal writes to approved event indices/data streams | Interactive Kibana or user management |
| Collector setup identity | Required pipeline/template setup only during controlled setup | Permanent broad runtime use |

Verify exact Kibana feature/index privileges for the installed release and Basic license. Use individual identities and a dedicated Kibana space where appropriate. Detection rule execution privileges may differ from UI editing; test both. Record positive and forbidden-operation checks per identity. Do not paste created credentials into evidence.

All administration is loopback/private-tunnel only. Keep data retention based on observed volume, disk limits and snapshot requirements. A proposed role matrix is not proof that users or enforcement exist.
