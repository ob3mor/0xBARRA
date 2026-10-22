# PsExec and service execution investigation

Apply the [shared workflow](README.md) and [H-SVC](../../detection/hunting-hypotheses.md). Candidate pivots: `event.code : ("7045" or "4697")` for available service-install records and `process.parent.name : "psexesvc.exe"` for a process lead. Select a data view that actually contains those sources; current collector delivery is not proved by these queries.

Record host/time/channel/provider/record ID and inspect the exact service name, image path, start type and account fields supplied by the real pipeline. Correlate the service observation to Sysmon 1/4688 and the shell child using entity IDs when available. Collect actual source/destination identity from authorized additional logs before claiming remote movement. Do not assume every services.exe child is PsExec or that the service binary always uses its default name.

Compare against support tickets, software deployment, service installation and approved maintenance windows. An account or host label match alone is too broad an allowlist. Escalate unapproved temporary services plus unexplained shell execution or corroborating remote access. If service telemetry is missing, preserve a process-only finding and flag collection coverage; do not invent a service correlation.

SYNTHETIC sample decision: PSEXEC-POS-01 supplies a psexesvc.exe parent and harmless CMD child only. No service-install event, remote caller or real block is supplied. Disposition: needs more evidence; service correlation is unproven. PSEXEC-NEG-01 illustrates a reviewed ordinary service context but contains no actual authorization record. T09 must validate both query outcomes and any service correlation on actual installed mappings.
