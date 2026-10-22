# Kibana investigation dashboard — Omar, CS-20

`provision.py` creates actual saved objects on the installed Kibana release, preserving API-returned IDs. It is invoked by the opt-in disposable integration lab; it does not run against an arbitrary production space.

Five saved searches cover PowerShell, CMD, WMI provider ancestry, service execution and audited/blocked policy outcomes. Rows expose original event codes, timestamps, record IDs, process/parent and synthetic labels. Four native count visualizations show hosts, policy outcomes, synthetic versus real source, and actual scheduled-alert severity. Nine panels use separate telemetry/alert data views. Synthetic detection data remains explicitly labelled; no production incident is implied.

The harness deep-exports the real dashboard plus references to dashboard.ndjson, rejects unresolved references, imports into a separate restore space and reads back the restored dashboard. Creation/export/import is an API check; browser rendering is a separate check.

`check_kibana_browser.py` performs an actual Chromium login using private local credentials, verifies trusted TLS without a bypass, opens the actual dashboard, checks rendered titles/errors and saves kibana-dashboard.png only after authentication. Browser-summary.json must say PASS before a usable screenshot/render claim is made. The workflow trusts only the generated public CA in system/NSS stores. No invented screenshot or hand-authored export is supplied.

To reuse a successful export on the same compatible release, create a dedicated space, import dashboard.ndjson through Saved Objects and include all references. Configure the data views to actual authorized datasets and time range; exported test index/space names belong to a disposable run and do not create data on another host. Rule exports in rules.ndjson use the Security detection-rule import flow, not Saved Objects. Review enabled/index scope before importing. Never import generated secret-containing files.

Current exports/screenshots and API/browser results are attached to the actual [PR checks](https://github.com/ob3mor/Threate-WIN-Hunter/pull/4). A workflow failure is not proof that every downstream panel was checked.
