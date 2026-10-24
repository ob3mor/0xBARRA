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

## Optional cloud

The selected delivery uses local self-managed Basic and disposable GitHub-hosted runners. Azure is deferred, with no approved subscription, region, SKU, resource scope or cost cap; no cloud resource has been provisioned. CS-32 records that decision, while CS-33/34 remain blocked.

Before any future Azure provisioning, obtain explicit approval of an exact scope and capped compute, disk, network/IP and egress cost. Verify eligibility and current pricing from the account and official sources. Student credit and budget alerts do not guarantee a spending cap. Reuse the validated Basic stack through private TLS, retain an offline fallback and account for residual costs after deallocation. Destructive resource cleanup requires an explicit decision.
