# Controlled performance observations — Mariam, CS-27

The source run [39868655195](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39868655195) observed a 29.6-second benign marker sample on Windows Server 2022, with 8 source records (4688/4104/Sysmon 1 including PowerShell Core), nine total Sysmon process events, CPU 1%, total RAM 8,584,425,472 and free RAM 6,220,783,616 bytes. These are short point/window observations, not a baseline distribution or throughput benchmark.

The Linux integration harness measures actual primary index store bytes, document count, bytes/document, Elasticsearch process CPU and JVM heap. It reads back the applied seven-day ILM policy. Consult the invocation's integration-summary.json/performance check for actual values; no placeholder measurement is called PASS.

The collector outage test stops Elasticsearch, verifies queued record count, restarts it, compares indexed content and replays after lost acknowledgement. Earlier verified samples delivered 8 records with zero duplicates. This explicitly tests a durable batch pipeline, not a direct Windows network agent. Service restart with populated data is a separate check.

For a rough storage scenario, daily observed records multiplied by measured bytes/document and retention days estimates primary data only. Add Lucene/segment overhead, replicas, snapshots, source logs, SQLite/WAL and disk headroom. This tiny sample does not establish a production daily event rate, so no credible production capacity or retention budget is claimed.

T14 remains NOT RUN: concurrent local enforcement during the same Elastic outage has not been jointly demonstrated. Windows policy execution is independent by architecture, but architecture alone is not a measured T14 result. Windows snapshot recovery and direct 120-second delivery also remain outside this evidence. Peer review is still required for acceptance.
