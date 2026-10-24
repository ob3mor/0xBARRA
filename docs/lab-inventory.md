# Disposable lab inventory — CS-03 (Rawda)

The owner selected GitHub-hosted runners on 2026-10-23 because no isolated Windows VM with tested snapshot recovery was available. No policy is applied to the developer workstation. Hosted runners are transient test machines, not persistent project endpoints.

Observed full native source/policy run: [39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945), tested merge `b7eb2b014c0a7d6bae352d4208149ea9701c8cc0`. This complete run passed with the explicit ASR behavior and snapshot limits below. [Original redacted bytes and hashes](../tests/evidence/runs/native-39982987945/README.md) are retained.

| Item | Recorded observation |
|---|---|
| Image | GitHub windows-2022; Windows Server 2022 Datacenter 10.0.20348 |
| Memory | 8,584,425,472 bytes total; 5,145,788,416 bytes free at sample time |
| System disk | 274,284,392,448 bytes total; 87,655,997,440 bytes free |
| Local policy tools | gpedit and secpol present; these presence checks alone do not prove effective policy |
| Providers | Windows PowerShell and installed PowerShell Core; actual 4104 from each |
| Sources | Actual Security 4688, PowerShell 4104, Sysmon 1 |
| Sysmon | Valid Microsoft Authenticode signature; file version 15.22, binary reports schema 4.91 |
| Sysmon SHA-256, this run | 83d31f2478dc6716cfdbf69e5c384bf043072b5f0d8d7b2eea365f709fda4352 |
| Source sample | 8 marker records; 50.66-second observation window, CPU 0% at sample, 21 total Sysmon process events |
| AppLocker | Audit 8003, narrow block 8004, ordinary allowed CMD, simultaneous native Elastic outage and exact rollback passed |
| Defender ASR | Two rule states read back as Audit; applicable 1122 behavior unproven |
| Recovery identity | Runner administrator retained; deny targets a temporary standard SID and copied marker executable only |
| Clock | Source UTC timestamps retained and compared; independent time-sync/skew measurement NOT RUN |
| Connectivity | Same-Windows-VM native Basic Elasticsearch, verified loopback TLS and full collector CLI; separate Linux run uses redacted artifact/batch transfer |
| Windows snapshot recovery | NOT RUN: no project-controlled recovery/snapshot workflow on the hosted VM |

Measurements describe a tiny sample, not guaranteed runner capacity or production performance. The Linux Elasticsearch index snapshot does not replace Windows VM recovery. For a future isolated VM, follow the machine-bound attestation in [policy instructions](../windows/policies/README.md), verify a separate recovery administrator and test a snapshot outside the guest.
