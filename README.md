<p align="center">
  <img src="docs/assets/barra-logo.png" width="110" alt="0xBΛRRΛ shield">
</p>

<h1 align="center">0xBΛRRΛ</h1>

<p align="center">
  <b>An offline file shield for Windows 11.</b><br>
  It removes a suspicious file before anyone runs it, and can stop unknown programs from starting at all.<br>
  A Windows service and native Windows policy. No EDR agent, no kernel driver, no cloud.
</p>

---

## What it is

Most infections on a Windows PC start the same way: a file lands in Downloads, on the Desktop or in Temp, and someone double-clicks it. 0xBΛRRΛ works at that point, with two independent layers.

```mermaid
flowchart LR
    A[File arrives<br>Downloads · Desktop · Temp · Startup] --> B{File shield<br>Windows service}
    B -->|looks fine| C[Left in place]
    B -->|suspicious| D[Quarantine<br>administrators only]
    D -->|admin restores| C
    C --> E{User runs it}
    E -->|policy hardening on| F[AppLocker and Defender ASR<br>block unknown programs]
    E -->|hardening off| G[Runs]
```

| | File shield | Policy hardening |
| --- | --- | --- |
| **What** | Inspects each new file and quarantines the suspicious ones | Stops standard users running anything from user-writable folders |
| **When** | One to three seconds after the file arrives | At the moment of launch |
| **How** | `0xBARRASvc`, a Windows service running as LocalSystem | `Harden.ps1`: AppLocker, nine Defender ASR rules, SmartScreen, AutoRun and Script Host policy |
| **Style** | Selective: takes what looks wrong | Strict: only Windows, Program Files and Microsoft-signed programs run |
| **Undo** | `quarantine restore` puts the file back | `Harden.ps1 -Action Restore` puts every setting back exactly |

The file being judged is never executed, emulated or uploaded. Nothing leaves the computer.

## What the shield catches

It reads a file's name, its first bytes, its download mark and its signature, and adds up the evidence.

| Evidence | Example |
| --- | --- |
| A name that hides the real type | `invoice.pdf.exe`, right-to-left override characters, spaces padding the extension |
| A program in disguise | Windows program content saved as `.jpg` or `.pdf` |
| An untrusted download | Marked as from the internet, with no trusted signature |
| A loader script or shortcut | Downloads and runs code, hides its window, uses an encoded command, tampers with Defender, deletes shadow copies |
| A hash you have listed | A SHA-256 in a blocklist you sign yourself |

A score of 70 or more is **block-level**, 40 or more is **suspicious**. A profile decides what happens:

| Profile | Block-level file | Suspicious file |
| --- | --- | --- |
| **Basic** | Recorded | Recorded |
| **Balanced** | Quarantined | Recorded |
| **Strict** | Quarantined | Quarantined |

A new installation starts in Basic, so you can see what it would take before it takes anything. All findings and scores are in the [policy matrix](docs/POLICY_MATRIX.md).

## Tested, not assumed

Version 5.0.0 was installed on an isolated Windows 11 Pro virtual machine and put through 60 checks. All 60 passed.

| Question | Result |
| --- | --- |
| Does it catch a deceptive file? | Quarantined 0.6 to 2.6 seconds after arriving, in three different user locations |
| Does it leave normal files alone? | A Microsoft-signed download and ordinary `.exe`, `.txt` and `.cmd` files were kept |
| Does hardening really block? | Windows refused an unsigned program for a standard user: "This program is blocked by group policy" |
| Does rollback really undo? | Registry, ASR rules and AppLocker returned to the exact baseline, twice |
| Does it survive abuse? | Restarted 7 seconds after being killed, ignored malformed requests, started by itself after a reboot |
| False positives? | 2 of 19,452 installed program and script files flagged, none at block level |
| Under load? | 6,000 files in 4 seconds with 100 deceptive ones: all 100 taken, 5 seconds of CPU, 75 MB |

The same testing found defects that unit tests could not reach, and they are fixed. The full record, including what has **not** been tested, is in [VERIFICATION.md](docs/VERIFICATION.md), with the raw output in [docs/evidence](docs/evidence/vm-acceptance.txt).

## Quick start

You need Windows 11 and the [.NET 10 SDK](https://dotnet.microsoft.com/download).

**Scan a folder.** Reads files in place and moves nothing. No installation, no administrator rights.

```powershell
dotnet run --project src/Barra.Cli -- scan $env:USERPROFILE\Downloads
```

**Watch it quarantine a file.** Runs the real service against a temporary folder with a harmless text sample. Your files and Windows policy are not touched.

```powershell
./packaging/Verify-Console.ps1
```

**Build the single-file program.** Produces `artifacts/win-x64/0xBARRA.exe`, which contains the service, the CLI, the dashboard and the administration scripts.

```powershell
./packaging/Publish-Executable.ps1
```

## Install

```powershell
.\0xBARRA.exe --extract C:\Barra
```

```powershell
C:\Barra\admin\Install.ps1 -ConfirmIsolatedLab -LabAttestation C:\private\lab-attestation.json
```

Then turn it on in steps: read what audit flagged, enforce the shield, and apply hardening in Audit before Enforce. The [operations guide](docs/OPERATIONS.md) walks through each one and its rollback.

> **The install and policy scripts currently run only on a virtual machine.** They require an attestation file and refuse a physical computer. That restriction was put in while nothing had been tested. The VM acceptance above is the first evidence for lifting it, and lifting it is the repository owner's decision.

## Everyday commands

| Command | What it does |
| --- | --- |
| `0xBARRA` | Opens the dashboard |
| `0xBARRA scan PATH` | Inspects a file or folder in place |
| `0xBARRA status` | Service health, profile and shield mode |
| `0xBARRA shield log` | What was flagged and why *(administrator)* |
| `0xBARRA quarantine list` | Files being held *(administrator)* |
| `0xBARRA quarantine restore --id ID` | Puts a file back and allowlists it *(administrator)* |
| `admin\Set-Settings.ps1` | Chooses the profile and shield mode |
| `admin\Harden.ps1` | Previews, applies or restores policy hardening |
| `admin\Stage-Feed.ps1`, `admin\Firewall.ps1` | Signed blocklist and firewall blocks |

## Know the limits

- **There is a one-second window.** The shield hears about a file from Windows and waits for writing to finish. A program launched in the same instant it is written does run. This was measured, not guessed. Enforced hardening closes the gap.
- **It reads files, it does not detonate them.** Malware that looks like an ordinary program is caught only if its hash is on your signed list.
- **It will sometimes be wrong.** A legitimate tool that matches a pattern gets flagged. Quarantine is reversible for that reason.
- **Enforced hardening is strict.** Software installed per user under AppData and not signed by Microsoft stops working for standard users. Run Audit first.
- **Administrators are trusted.** Someone who is already an administrator can stop the service and change policy.
- **Not yet tried:** a physical computer, a real browser download, and days of everyday use.

The [threat model](docs/THREAT_MODEL.md) explains each of these and how the service protects itself while working in folders that users control.

## Documentation

| Guide | Read it for |
| --- | --- |
| [Operations](docs/OPERATIONS.md) | Installing, enforcing, restoring quarantined files, hardening, rollback, troubleshooting |
| [Policy matrix](docs/POLICY_MATRIX.md) | Profiles, every finding and its score, what hardening changes |
| [Architecture](docs/ARCHITECTURE.md) | Components, how one file is handled, state on disk, failure behaviour |
| [Threat model](docs/THREAT_MODEL.md) | Trust boundaries, self-protection, limits, privacy |
| [Verification](docs/VERIFICATION.md) | What was run, where, with what result, and what was not |
| [Security](SECURITY.md) | Reporting a vulnerability and handling the project safely |

## Repository

| Path | Contents |
| --- | --- |
| `src/Barra.Core` | File inspector, quarantine store, signed feed, settings, IPC contracts |
| `src/Barra.Service` | The Windows service: shield, posture inventory, firewall expiry, status pipe |
| `src/Barra.Cli` | `0xBARRA.exe`: scan, quarantine, status, dashboard |
| `packaging` | Install, settings, hardening, firewall, publish and verification scripts |
| `tests/Barra.Tests` | 134 tests, including real file operations and a real junction |
| `examples` | Settings profiles, a feed sample and its schema |

Contributor rules are in [AGENTS.md](AGENTS.md). Builds are unsigned: sign the executables and scripts before distributing them.
