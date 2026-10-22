# Disabled EQL candidates (CS-17 / CS-18 / CS-19)

[candidates.json](candidates.json) contains four rule-create payloads: encoded PowerShell from an office parent, office-parented CMD, a WMI provider shell child, and named service installation followed by a service-parented shell. All are disabled and scoped to `commandshield-rule-test-*`. They are reviewable candidate payloads, not a Kibana export. They have medium severity/risk 47, no actions or containment, documented false positives and ATT&CK references. No broad exclusion has been introduced; CS-26 needs real benign alerts before tuning.

Required mapped fields: @timestamp date, host.name/event.code/winlog.channel/process.name/process.parent.name/process.command_line as keyword-compatible fields, and event.category as process for process observations. The service sequence also requires mapped service.name and System 7045; its second event must occur on the same host within one minute. It is a temporal heuristic, not proof that those two events share causal identity. The default service-name test misses renamed services. All candidates miss alternate parents/parameter spellings and require legitimate-admin context before an incident verdict.

The ten documents in [scenarios.ndjson](../scenarios.ndjson) are entirely synthetic: eight process positive/negative cases and two service-install positive/negative cases. [expectations.json](expectations.json) lists exact fixture IDs that should match each query. No Python predicate substitutes for EQL validation.

```text
# After starting the disposable Basic stack and exporting its public CA with smoke_local.py:
python scripts/check_rules_live.py --run
```

The opt-in script connects only to verified `https://localhost:9200`, requires active Basic, creates a unique random `commandshield-rule-test-*` index with explicit mappings, indexes only labelled fixtures, and calls the real `_eql/search` API for each candidate. It rejects incomplete searches and any unexpected positive/negative match. Cleanup deletes only the created index. It uses ignored local smoke-test administrator credentials; an eventual operational rule needs its own reviewed least-privilege identity. Do not use this fixture harness as an ingestion pipeline.

The Local stack smoke workflow executes this check on a disposable Linux runner. Its actual result must be linked in the implementation evidence before a runtime pass is claimed. Unit tests only check payload/fixture/result parsing contracts. Neither query execution nor synthetic index mappings proves CS-13 Windows delivery, real endpoint ECS quality, installed Kibana rules, scheduling, alert creation or completed T05-T09 acceptance.

Before operational use, Arwa must review real CS-13/16 mappings, select the actual dataset, adjust hypotheses based on missing fields and false positives, import/create a disabled rule through the installed release's supported API/UI, run reviewed positive/negative scheduled tests, export the real saved rule and attach redacted evidence. Do not rename this candidate file to imply an export. CS-17/18/19 and their prerequisites remain open until that evidence and independent review exist.

Rollback: no persisted rules are created by the harness. If interrupted, identify the exact generated test index in the disposable environment before manual cleanup; never delete a wildcard or endpoint dataset. The CI teardown destroys only its isolated runner's stack/volumes.

Primary API reference checked 2026-10-23: [Elasticsearch EQL search API](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-eql-search). Technique sources and investigation context are in [hunting hypotheses](../hunting-hypotheses.md).
