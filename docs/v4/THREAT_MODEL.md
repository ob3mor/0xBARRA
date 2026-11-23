# Threat model and privacy

The endpoint is a standalone Windows 11 lab VM. An elevated administrator controls the installed binaries, trusted RSA key and local settings. A standard local user can read aggregate status. Feed files, terminal content and pipe requests are untrusted input.

Feed verification authenticates the exact bytes using a pinned RSA public key. A feed approval is an administrator decision. Validate sources independently before signing. Feed trust depends on private key custody. Do not copy a private signing key to an endpoint.

The service uses process snapshots only in review mode. It compares the SHA-256 of an on-disk file behind a candidate image path. This is a review signal with races and scanning limits. It cannot verify what code is mapped into the live process. The service emits aggregate counters and has no process-event collector, history database or external connections.

An attacker with elevated administrator or kernel access is outside this trust boundary. Windows keeps its native event logging.
