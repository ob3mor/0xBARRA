# Controlled performance observations — Mariam, CS-27

The source run [39868655195](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39868655195) observed a 29.6-second benign marker sample on Windows Server 2022, with 8 source records (4688/4104/Sysmon 1 including PowerShell Core), nine total Sysmon process events, CPU 1%, total RAM 8,584,425,472 and free RAM 6,220,783,616 bytes. These are short point/window observations, not a baseline distribution or throughput benchmark.

The Linux integration harness measures actual primary index store bytes, document count, bytes/document, Elasticsearch process CPU and JVM heap. It reads back the applied seven-day ILM policy. Consult the invocation's integration-summary.json/performance check for actual values; no placeholder measurement is called PASS.

The collector outage test stops Elasticsearch, verifies queued record count, restarts it, compares indexed content and replays after lost acknowledgement. Earlier verified samples delivered 8 records with zero duplicates. This explicitly tests a durable batch pipeline, not a direct Windows network agent. Service restart with populated data is a separate check.

For a rough storage scenario, daily observed records multiplied by measured bytes/document and retention days estimates primary data only. Add Lucene/segment overhead, replicas, snapshots, source logs, SQLite/WAL and disk headroom. This tiny sample does not establish a production daily event rate, so no credible production capacity or retention budget is claimed.

[Native run 39881370276](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39881370276) separately executed the full Windows collector CLI: eight actual records matched within a measured maximum of 110.94 seconds. Its Windows sample lasted 129.63 seconds, with 38 total Sysmon process events, CPU 0% at sampling, RAM 8,584,425,472 bytes (5,241,978,880 free), and system disk 274,284,392,448 bytes (88,722,169,856 free). These are controlled observations, not an idle-versus-enabled performance comparison or remote-network SLA.

The same run jointly demonstrated T14 execution: actual narrow AppLocker block 8004 while native Elasticsearch was stopped, ordinary CMD allowed, one policy record buffered/recovered, zero replay duplicates, exact source/index content and verified policy rollback. Original redacted artifacts and hashes are retained in `tests/evidence/runs/native-39881370276/`. Windows snapshot recovery remains NOT RUN. Peer review is still required for acceptance.

[Linux integration 39881370269](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39881370269) measured 20 documents, 245,941 primary store bytes, 12,297.05 bytes/document, Elasticsearch CPU 8% and JVM heap 528,436,688 bytes; seven-day ILM configuration/readback passed. That overall run failed snapshot recovery and populated-stack restart, so these measurements do not establish full operational acceptance.
