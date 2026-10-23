# Actual Windows collector CLI and outage evidence

Source: [GitHub run 39881370276](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39881370276), implementation head `42fc756bee47afc0d0a649c7572e1b6653fad14b`, tested merge `3e87b7d9158195349211907a929c35b1c0619852`.

The entire disposable Windows Server 2022 job passed. Unlike the earlier native archive, this run executes the actual `windows_collector.py --once` CLI with private ACL/checkpoint/API-key files. Eight actual benign source records matched indexed content over verified TLS in at most 110.94 seconds. Narrow AppLocker block 8004 and ordinary allowed CMD were observed while Elasticsearch was stopped; the pending policy record recovered without duplication, followed by exact policy rollback.

Original allowlist-redacted artifact bytes are preserved. `manifest.json` records their SHA-256 hashes; the cross-platform archive test verifies them. Source command/script text and identities are replaced; `commandshield.synthetic=false` identifies actual observed source events. No private source exports, credentials, TLS private keys or machine names are retained.

ASR configuration/readback/restoration passed but behavior 1122 was not observed. Windows snapshot recovery and independent review are not claimed. This same-VM loopback measurement is not a remote-network latency SLA, production sizing result or Linux Compose test.
