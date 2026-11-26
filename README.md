# 0xBΛRRΛ

<img src="docs/assets/barra-logo.png" width="88" alt="0xBΛRRΛ shield">

An offline file shield for Windows 11. It takes a suspicious file away before anyone runs it, and it can stop unknown programs from starting at all. It uses a Windows service and native Windows policy: no EDR agent, no kernel driver, no cloud. The file being judged is never executed or uploaded.

## Two layers

| Layer | What it does | How |
| --- | --- | --- |
| **File shield** | Watches the folders where files land: every user's Downloads, Desktop, Documents, Temp and Startup. A suspicious new file is moved to a quarantine only administrators can open, one to three seconds after it arrives. | The `0xBARRASvc` Windows service, running as LocalSystem |
| **Policy hardening** | Standard users can run programs, installers and scripts only from Windows, Program Files or a Microsoft-signed publisher. Nothing in Downloads, Desktop, Temp or AppData starts. Also turns on nine Defender attack surface reduction rules, SmartScreen blocking, and turns off AutoRun and Windows Script Host. | `Harden.ps1`, using AppLocker, Defender and registry policy, with an exact rollback |

The shield is the fast, selective layer: it removes what looks wrong. Hardening is the strict layer: it blocks at the moment of launch, so it also covers the second or so before the shield has inspected a new file. Each works without the other.

## What the shield looks for

It scores a file from evidence it can read without running it.

- **A name that hides the type**: `invoice.pdf.exe`, right-to-left override characters, or spaces padding out the real extension.
- **A program in disguise**: Windows program content saved under a `.jpg`, `.pdf` or other document extension.
- **An untrusted download**: the Mark of the Web with a missing, untrusted or broken signature.
- **A loader script or shortcut**: content that downloads and runs code, hides its window, uses an encoded command, tampers with Defender or AMSI, or deletes shadow copies.
- **A known-bad hash** from a list you sign yourself.

A score of 70 or more is block-level, 40 or more is suspicious. You choose how strict to be:

| Profile | Shield behaviour |
| --- | --- |
| Basic | Records what it would take. Moves nothing. |
| Balanced | Quarantines block-level files. Records suspicious ones. |
| Strict | Quarantines suspicious files too, which includes every unsigned program downloaded from the internet. |

Quarantine is reversible. `0xBARRA quarantine restore` puts a file back with its Mark of the Web and allowlists that exact file. Every finding and its score is in the [policy matrix](docs/POLICY_MATRIX.md).

## Does it work

Version 5.0.0 was installed and exercised on an isolated Windows 11 Pro virtual machine. All checks passed.

- **Shield.** Deceptive files were quarantined 0.6 to 2.6 seconds after arriving, in the administrator's profile, in a second user's profile, on the Public Desktop, and when written by a standard user. A Microsoft-signed download and ordinary files were left alone.
- **Hardening.** With Enforce applied, Windows refused an unsigned program for a standard user ("This program is blocked by group policy", AppLocker event 8004) while Windows programs and administrators kept working. Rollback restored every registry value, ASR rule and the AppLocker policy exactly.
- **Resilience.** The service started by itself after a reboot, restarted 7 seconds after being killed, and ignored malformed requests from a standard user.
- **False positives.** A scan of installed software covered 19,452 program, script and installer files. It flagged 2, both scripts that really do download and run code, and none at block level.
- **Load.** 6,000 files written in four seconds, 100 of them deceptive: all 100 quarantined, using 5 seconds of CPU and 70 MB of memory.

The same testing found and fixed defects that unit tests had not, including an installer and a settings script that could never have run. The full record, with what is still untested, is in [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Limits

- **A one-second window.** The shield learns of a file when Windows reports it and waits for writing to finish. A program launched in the same instant it is written does run: this was measured. Enforced hardening closes that gap.
- **It reads, it does not detonate.** Malware that looks like an ordinary unremarkable program is caught only if its hash is in your signed list. A legitimate tool that matches a pattern is flagged: restore it.
- **Hardening is strict.** Under Enforce, software installed per user in AppData and not signed by Microsoft stops working for standard users. Run Audit first and read the events.
- **Administrators are trusted.** Someone who is already an administrator can stop the service and change policy.

More in the [threat model](docs/THREAT_MODEL.md).

## Try it

Scan a folder. This reads files in place, moves nothing, and needs no installation or administrator rights.

```powershell
dotnet run --project src/Barra.Cli -- scan $env:USERPROFILE\Downloads
```

Watch the service quarantine a file. This runs the real service against a temporary folder with a harmless text sample. Your own files and Windows policy are not touched.

```powershell
./packaging/Verify-Console.ps1
```

## Build

Windows 11 with the .NET 10 SDK.

```powershell
dotnet restore 0xBARRA.sln --locked-mode
```

```powershell
dotnet build 0xBARRA.sln --no-restore
```

```powershell
dotnet test 0xBARRA.sln --no-build
```

```powershell
./packaging/Publish-Executable.ps1
```

The last command produces one self-contained `artifacts/win-x64/0xBARRA.exe`. Double-clicking it opens the dashboard. `0xBARRA.exe --extract DIRECTORY` unpacks the service, the CLI and the administration scripts.

## Install

Installing the service and changing policy are done with the scripts in the extracted `admin` folder, described in the [operations guide](docs/OPERATIONS.md).

Those scripts currently run only on a virtual machine with a signed-off attestation file, and refuse a physical computer. That restriction is deliberate. It was put there while nothing had been tested, and the acceptance run above is the first evidence for lifting it. Lifting it is a decision for the repository owner.

## Commands

| Command | Purpose |
| --- | --- |
| `0xBARRA` or `0xBARRA open` | Dashboard |
| `0xBARRA scan PATH` | Inspect a file or folder in place |
| `0xBARRA status` · `shield status` | Service health and shield counters |
| `0xBARRA shield log` | What was flagged and why (administrator) |
| `0xBARRA quarantine list` · `restore --id ID` · `delete --id ID --confirm` | Review held files (administrator) |
| `admin\Set-Settings.ps1` | Profile and shield mode |
| `admin\Harden.ps1 -Action Preview` · `Apply` · `Restore` | Policy hardening |
| `admin\Stage-Feed.ps1` · `admin\Firewall.ps1` | Signed blocklist and firewall blocks |

## Layout

| Path | Contents |
| --- | --- |
| [src/Barra.Core](src/Barra.Core/) | File inspector, quarantine store, signed feed, settings, IPC contracts |
| [src/Barra.Service](src/Barra.Service/) | Windows service: shield, posture inventory, firewall expiry, status pipe |
| [src/Barra.Cli](src/Barra.Cli/) | `0xBARRA.exe`: scan, quarantine, status, dashboard |
| [packaging](packaging/) | Install, settings, hardening, firewall, publish and verification scripts |
| [tests/Barra.Tests](tests/Barra.Tests/) | Rule tests and real file-system tests |
| [examples](examples/) | Settings profiles, feed sample and schema |
| [docs](docs/) | [Architecture](docs/ARCHITECTURE.md) · [Operations](docs/OPERATIONS.md) · [Policy matrix](docs/POLICY_MATRIX.md) · [Threat model](docs/THREAT_MODEL.md) · [Verification](docs/VERIFICATION.md) |
