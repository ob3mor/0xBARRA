# Scope and acceptance contract

CommandShield investigates PowerShell, CMD, WMI and PsExec behavior in an isolated Windows lab. Legitimate administrators use these tools; their presence alone is not malicious. Prevention is a local Windows responsibility, while Elastic collects and analyzes evidence.

## Included

- Local GPO and advanced audit policy; AppLocker and Defender ASR start in Audit.
- Security 4688, PowerShell 4104, Sysmon process/registry telemetry and relevant policy audit/block events.
- Verified TLS event delivery, ECS quality checks, hypotheses, rules, investigation dashboard and playbooks.
- Controlled enforcement on a disposable lab only, with legitimate-operation and rollback tests.
- Honest fixture/static checks and a separate live validation matrix.

## Excluded

Universal command blocking, malware execution, kernel drivers, custom ML, Wazuh integration, mandatory Active Directory, paid Elastic features and mandatory cloud. Azure remains an optional cost-approved demonstration. This is not a production endpoint management product.

## Scenario success criteria

| Family | Telemetry | Detection proof | Prevention proof |
|---|---|---|---|
| PowerShell | 4688 + 4104, Sysmon 1 where configured | Reviewed hypothesis with benign negative and synthetic positive; real Kibana rule result separately | Only a reviewed applicable AppLocker/ASR lab case; do not claim every script is blocked |
| CMD | 4688/Sysmon 1 with parent and command line | Contextual parent-child query plus negative admin case | Limited approved application-control case and recovery |
| WMI | Process ancestry and applicable service/WMI provider records | WMI behavior evidence, not just wmic.exe string matching | Applicable ASR rule result verified on the lab OS |
| PsExec | Process/service evidence, with actual available channels recorded | Service/process correlation and legitimate admin alternative | Applicable ASR/AppLocker behavior proven with actual policy events |

Data ingestion, rule execution and local enforcement are distinct acceptance claims. Each requires its own evidence. See tests/test-matrix.md. Scope and architecture require peer review; foundation publication is not peer sign-off.
