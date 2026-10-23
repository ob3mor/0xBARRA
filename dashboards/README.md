# Kibana investigation dashboard — Omar, CS-20

`provision.py` creates actual saved objects on the installed Kibana release, preserving API-returned IDs. It is invoked by the opt-in disposable integration lab; it does not run against an arbitrary production space.

Five inline Discover sessions cover PowerShell, CMD, WMI provider ancestry, service execution and audited/blocked policy outcomes. Rows expose event codes, timestamps, record IDs, process/parent and synthetic labels; identities/commands in the public evidence are redacted. Four native ES|QL count tables show hosts, policy outcomes, synthetic versus actual source, and scheduled-alert severity. Nine panels query the exact telemetry or space-scoped alert index. Synthetic detection data remains explicitly labelled; no production incident is implied.

The harness deep-exports the real dashboard plus references to dashboard.ndjson, rejects unresolved references, imports into a separate restore space and reads back the restored dashboard. Native 9.5 panels are stored inline, so a valid export can contain only one dashboard object. Creation/export/import passed in run 39881370269; browser rendering is a separate check.

`check_kibana_browser.py` performs an actual Chromium login using private local credentials, verifies trusted TLS without a bypass, opens the actual dashboard, checks rendered titles/errors and saves kibana-dashboard.png only after authentication. Browser-summary.json must say PASS before a usable screenshot/render claim is made. The workflow trusts only the generated public CA in system/NSS stores. No invented screenshot or hand-authored export is supplied.

To reuse a successful export on the same compatible release, create a dedicated space, import dashboard.ndjson through Saved Objects and include all references. Configure the data views to actual authorized datasets and time range; exported test index/space names belong to a disposable run and do not create data on another host. Rule exports in rules.ndjson use the Security detection-rule import flow, not Saved Objects. Review enabled/index scope before importing. Never import generated secret-containing files.

Current exports/screenshots and API/browser results are attached to the actual [PR checks](https://github.com/ob3mor/Threate-WIN-Hunter/pull/4). A workflow failure is not proof that every downstream panel was checked.

Full current proof: [39982987869](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987869) passed native creation/export/import and trusted-TLS Chromium dashboard/count-panel/Discover checks. The [retained package](../tests/evidence/runs/integration-39982987869/README.md) includes real exports and three screenshots. Discover slugs use `/s/<space>/app/r/s/<slug>`; the legacy `/goto/<id>` route expects an ID rather than a slug. The actual screenshot query restricts source observations to `commandshield.synthetic : false`.

The severity table counts records in the isolated lab alert index, including sequence building-block records and before/after tuning alerts. Its nine medium records in the screenshot are not nine production incidents or nine distinct detection rules. Final visible-alert counts require excluding records with `kibana.alert.building_block_type`; the scheduled-rule assertion performs that exclusion separately.
