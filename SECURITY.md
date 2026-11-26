# Security

## Reporting

Report a vulnerability privately to the repository owner through an agreed private channel. Do not open a public issue for it, and do not post real credentials, file paths from a real endpoint, quarantined samples or private keys anywhere in this repository.

Reports that matter most are ones where a standard user can make the LocalSystem service act outside a watched folder, read another user's data through it, stop it, or get a file restored somewhere it should not go. The [threat model](docs/THREAT_MODEL.md) lists the defences that such a report would be breaking.

## Handling this project safely

- Apply policy changes only on a disposable Windows virtual machine with a snapshot and a recovery administrator. The administration scripts enforce this. Start in Audit, and confirm rollback before Enforce. [Operations guide](docs/OPERATIONS.md)
- Test with inert files. A deceptive name on a text file triggers the shield. Real malware is never needed and must not be added to the repository or its tests.
- Keep the feed signing key offline. Only the public key belongs on an endpoint.
- Builds from this repository are unsigned. Sign the executables and scripts and verify their checksums before distributing them.
- Quarantined files are real suspect files. Treat the quarantine folder as hazardous and do not copy items out of it except through `quarantine restore`.
