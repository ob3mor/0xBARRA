# Disposable lab inventory — CS-03 (Rawda)

The owner selected GitHub-hosted runners on 2026-10-23 because no isolated Windows VM with tested snapshot recovery was available. No policy is applied to the developer workstation. Hosted runners are transient test machines, not persistent project endpoints.

Observed source run: [39868655195](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39868655195). Its policy job failed; later policy results must be assessed independently.

| Item | Recorded observation |
|---|---|
| Image | GitHub windows-2022; Windows Server 2022 Datacenter 10.0.20348 |
| Memory | 8,584,425,472 bytes total; 6,220,783,616 bytes free at sample time |
| Providers | Windows PowerShell and installed PowerShell Core; actual 4104 from each |
| Sources | Actual Security 4688, PowerShell 4104, Sysmon 1 |
| Sysmon | Valid Microsoft Authenticode signature; binary reports schema 4.91 |
| Sysmon SHA-256, this run | 83d31f2478dc6716cfdbf69e5c384bf043072b5f0d8d7b2eea365f709fda4352 |
| Source sample | 8 marker records; 29.6-second collection window |
| AppLocker | Audit 8003 and block 8004 observed in run 39869304301; its rollback failed |
| Defender ASR | Two rule states read back as Audit; applicable 1122 behavior unproven |
| Recovery identity | Runner administrator retained; deny targets a temporary standard SID and copied marker executable only |
| Clock | Source UTC timestamps retained and compared; independent time-sync/skew measurement NOT RUN |
| Connectivity | TLS loopback Elasticsearch on Linux; redacted artifact transfer from Windows |
| Windows snapshot recovery | NOT RUN: no project-controlled recovery/snapshot workflow on the hosted VM |

Measurements describe a tiny sample, not guaranteed runner capacity or production performance. The Linux Elasticsearch index snapshot does not replace Windows VM recovery. For a future isolated VM, follow the machine-bound attestation in [policy instructions](../windows/policies/README.md), verify a separate recovery administrator and test a snapshot outside the guest.
