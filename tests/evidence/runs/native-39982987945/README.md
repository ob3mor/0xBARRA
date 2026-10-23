# Actual Windows-native delivery, outage and rollback — PASS

[GitHub run 39982987945](https://github.com/ob3mor/Threate-WIN-Hunter/actions/runs/39982987945), implementation head `c84c762808a7c5771e5f0c9a75478549fb9b7969`, tested merge `b7eb2b014c0a7d6bae352d4208149ea9701c8cc0`.

The whole disposable Windows Server 2022 job passed. The actual collector CLI used private ACL/key/checkpoint files, concurrent read-only channel export, bounded durable create-only bulk delivery and verified loopback TLS to official SHA-512-verified native Elasticsearch 9.5.5 Basic. All eight marker records matched their full source identity/content within **32.11 seconds**. The collector delivered 32 total events, including background observations; pre-CLI time was 11.53 seconds and CLI time was 20.58 seconds. These are controlled same-VM observations, not a remote-network SLA or sustained benchmark.

Actual AppLocker AuditOnly 8003 preceded a narrow standard-user block 8004; ordinary CMD stayed allowed. The block persisted while Elasticsearch was stopped. Its queued policy event recovered with exact source content and zero replay duplicates, followed by verified local/effective AppLocker and original ASR-state rollback. Original logging settings were restored.

Original allowlist-redacted artifact bytes and SHA-256 hashes are retained. Marker commands/scripts and identities are replaced in the exported source records. Raw endpoint data, credentials, private keys and machine names remain excluded. ASR behavior 1122, Windows VM snapshot recovery and independent QA acceptance are not claimed.
