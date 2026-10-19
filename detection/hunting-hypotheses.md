# Draft hunting hypotheses

Status: implementation contract for Arwa; no live detection rule execution is claimed.

| Family | Hypothesis | Candidate source/context | Benign alternative |
|---|---|---|---|
| PowerShell | Unusual interpreter parameters plus parent/user context warrant investigation | 4688, 4104, Sysmon 1; process command line and parent | Authorized automation and administrative scripts |
| CMD | Unexpected parent launching CMD is more useful than cmd.exe presence alone | Process ancestry, host and account | Installers and approved enterprise software |
| WMI | WMI provider ancestry and execution context may expose unusual execution | Sysmon process tree and available WMI/provider data | Inventory and administration |
| PsExec | New service/process behavior plus unusual account/host context may warrant investigation | Service installation and process telemetry | Authorized remote management |

For each rule define actual target dataset, ECS prerequisites, KQL/EQL query, severity, positive/negative cases, blind spots and measured false positives. Verify ATT&CK mapping against current MITRE primary sources when implementing CS-06. Do not treat a string match as universal detection. No production-ready rules are included in the foundation.
