# 0xBΛRRΛ

<img src="docs/assets/barra-logo.png" width="88" alt="0xBΛRRΛ shield">

An offline file shield for Windows 11. It stops a suspicious file before anyone runs it, using a Windows service and native Windows policy. There is no EDR agent, no kernel driver and no cloud, and it never executes or uploads the file it is judging.

## How it protects

| Layer | What it does | Where |
| --- | --- | --- |
| File shield | A Windows service watches the folders where files land (Downloads, Desktop, Documents, Temp, Startup). It inspects each new file and moves a suspicious one into an administrator-only quarantine. | [src/Barra.Service](src/Barra.Service/) |
| Policy hardening | One script applies AppLocker, Defender attack surface reduction and registry policy, so standard users cannot run programs or scripts from user-writable folders at all. Every change has an exact rollback. | [packaging/Harden.ps1](packaging/Harden.ps1) |
| Signed blocklist | An administrator-signed list of SHA-256 hashes and addresses. A matching file is quarantined, and a matching address can be blocked in Windows Firewall. | [examples](examples/) |

The shield scores a file from evidence it can read without running it:

- a name that hides the real type, such as `invoice.pdf.exe`, right-to-left override characters or padding spaces
- a Windows program stored under a document or picture extension
- the Mark of the Web combined with a missing, untrusted or broken signature
- script and shortcut content that downloads and runs code, hides its window, tampers with Defender or AMSI, or deletes shadow copies
- packer sections, and placement in a Startup folder

A score of 70 or more is a block-level verdict and 40 or more is suspicious. The profile decides what happens next: Basic only records, Balanced quarantines block-level files, Strict also quarantines suspicious ones. [Policy matrix](docs/POLICY_MATRIX.md)

## Try it without installing anything

The scan command inspects files in place. It moves nothing and needs no service or administrator rights.

```powershell
dotnet run --project src/Barra.Cli -- scan $env:USERPROFILE\Downloads
```

To see the service quarantine a file, run the end-to-end check. It uses a temporary folder and an inert text sample, and does not touch your own files or any Windows policy.

```powershell
./packaging/Verify-Console.ps1
```

## Build

Windows 11 with the .NET 10 SDK, from the repository root.

```powershell
dotnet restore 0xBARRA.sln --locked-mode
```

```powershell
dotnet build 0xBARRA.sln --no-restore
```

```powershell
dotnet test 0xBARRA.sln --no-build
```

`./packaging/Publish-Executable.ps1` builds one self-contained `artifacts/win-x64/0xBARRA.exe`. Double-clicking it opens the dashboard, and `0xBARRA.exe --extract DIRECTORY` unpacks the service, CLI and administration scripts for installation.

## Install and operate

Installation, enforcement and rollback are in the [operations guide](docs/OPERATIONS.md). The service and every policy change are currently gated to a disposable virtual machine, because that is the only place enforcement has been exercised. Read [what is and is not verified](docs/VERIFICATION.md) before relying on it.

## Limits you should know

- The shield reacts to a file arriving. It is a user-mode watcher, so a file that is created and launched within the same second can run before it is inspected. Policy hardening closes that gap, because AppLocker decides at launch time.
- A static verdict can be wrong in both directions. Quarantine is reversible: `0xBARRA quarantine restore` puts a file back and allowlists it.
- An attacker who is already an administrator can stop the service and change policy. [Threat model](docs/THREAT_MODEL.md)

## Layout

| Path | Contents |
| --- | --- |
| [src/Barra.Core](src/Barra.Core/) | File inspector, quarantine store, signed feed, settings and IPC contracts |
| [src/Barra.Service](src/Barra.Service/) | Windows service: shield, posture inventory, firewall expiry, status pipe |
| [src/Barra.Cli](src/Barra.Cli/) | `0xBARRA.exe`: scan, quarantine, status and the terminal dashboard |
| [packaging](packaging/) | Install, settings, hardening, firewall and publish scripts |
| [tests/Barra.Tests](tests/Barra.Tests/) | Unit tests and real file-system tests |
| [docs](docs/) | [Architecture](docs/ARCHITECTURE.md) · [Operations](docs/OPERATIONS.md) · [Threat model](docs/THREAT_MODEL.md) · [Verification](docs/VERIFICATION.md) |

This repository previously also held the CommandShield telemetry lab (Elastic, Sysmon, EQL rules). It was removed in version 5.0.0. Its policy rollback code, attack surface reduction rule set and hunting patterns were carried into the shield and the hardening script. The lab itself remains in Git history at commit `aa230dc`.
