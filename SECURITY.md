# Security and data handling

Report sensitive findings privately to the repository owner through an agreed private channel. Do not post real credentials, endpoint command lines or private event exports in issues. No reporting email address is assumed.

## 0xBΛRRΛ

Run native policy experiments on disposable Windows VMs. Preserve a baseline and recovery access, confirm the audit path where supported, and verify rollback. Follow the [lab operations guide](docs/v4/OPERATIONS.md) and [privacy model](docs/v4/THREAT_MODEL.md).

## CommandShield lab archive

The archived collector and Elastic stack have their own lab controls.

Bind ports to loopback. Use verified TLS and a private tunnel for separate endpoint VMs. The generated CA key remains inside the Docker certificate volume; host-exported certs contain only the public CA. Local Compose file secrets are ordinary host files, not an encrypted secret store: protect host permissions, disk encryption and backups. Docker administrators can read container secrets.

Use dedicated ingest and individual investigator accounts. Do not share the elastic administrator or kibana_system credential. Do not enable trial licensing. Check upstream security advisories before changing pinned versions and rerun integration checks for both products together.
