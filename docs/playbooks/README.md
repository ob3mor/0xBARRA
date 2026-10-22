# Investigation playbooks (CS-24)

Use [PowerShell](powershell.md), [CMD](cmd.md), [WMI](wmi.md) or [PsExec/service](psexec.md) after verifying the alert's source. Owner: Mariam. These are reviewable analyst procedures, not evidence of an incident or a tested rule. Dependencies CS-17/18/19 are not live-validated; queries below are investigation pivots to validate against actual mappings, not exported detection rules.

## Shared triage and preservation

1. Record UTC alert time, rule ID/version, tested commit, index/document ID, synthetic flag and investigator. Verify the rule actually ran successfully. If an alert came from fixture data, label the entire case SYNTHETIC.
2. Confirm host and user using stable lab pseudonyms. Record the available provider/channel/event.code/record ID. Compare the original Windows event to the indexed document; a missing field may be a pipeline issue. Use a five-minute window on either side initially; expand only with a stated reason and record clock skew.
3. Reconstruct the parent/child chain from entity IDs where available, otherwise PID plus host and time. Parent names alone are weaker evidence. Record executable path, signer/hash, command-line context, session/account and relevant authorization ticket when available. Never invent unavailable fields.
4. Separate observations from inference: an encoded command, office parent, WMI provider or service name is an investigation lead. Verify whether the action was approved and whether it was actually allowed/audited/blocked/detected. Do not infer a block from an absent event.
5. Keep original exports in restricted ignored storage. Make a manually reviewed redacted copy preserving IDs and chronology with stable pseudonyms. Remove secrets, unrelated script text, personal paths and addresses; hash the redacted copy and list its relative path/SHA256 in the evidence record. Use [evidence contract](../../tests/evidence/README.md). Share only redacted artifacts.
6. Record disposition as benign verified, needs more evidence, or escalated for authorized investigation, with facts, missing context, rationale and reviewer. Escalate unexplained execution, unauthorized account activity, corroborating persistence or remote movement, or a failed recovery control. Tool presence alone does not establish compromise.

Containment is a separate reviewed lab action. No automatic isolate/disable/block commands are included. Obtain the already-defined lab authorization and baseline/recovery procedure in [rollback](../rollback.md) before a change. Investigation and telemetry failures should be routed to their owners; preserve the failed evidence rather than closing as benign.

Every sample decision in this directory is SYNTHETIC and must not be presented as a real analyst sign-off. Missing context remains explicit. These read-only procedures do not change policy; rollback applies only to separately approved containment. Peer review is still required before Done.
