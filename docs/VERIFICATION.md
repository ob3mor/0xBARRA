# Verification

This page separates what was run from what was not. A unit test or a development-console check is not evidence that the installed service protects a real profile or that Windows enforces a policy, so those are recorded separately from the virtual machine run.

## Version 5.0.0 · 2026-11-26

### 1. Installed on an isolated Windows 11 VM

Environment: VirtualBox guest, Windows 11 Pro build 26200, one virtual CPU, 4 GB RAM, no network adapter, Microsoft Defender active with real-time and tamper protection on, not domain joined. The guest was reset to a snapshot before the run and returned to its prior state afterwards. The run was driven by one script executed as an elevated administrator inside the guest, and its output is kept in [evidence/vm-acceptance.txt](evidence/vm-acceptance.txt).

Every sample was inert: a text file with a deceptive name, or a copy of a Windows system tool. The one unsigned program was the 0xBARRA executable itself. No malware was used.

**Result: 60 checks passed, none failed**, in two runs of the same executable: the full acceptance (47 checks), and a fresh install followed by a reboot and checks after boot (13 checks).

| Area | What was observed |
| --- | --- |
| Install | `Install.ps1` refused without a valid attestation, then installed. Service runs as LocalSystem, automatic start, restart actions set. State directory readable by SYSTEM and Administrators only |
| Coverage | 9 folders watched at start. A new user's profile was picked up 6 seconds after it was created, making 13 |
| Audit | A deceptive file was recorded in the journal and left in place |
| Enforce | The file recorded during audit was taken as soon as enforcement was switched on. New deceptive files were quarantined 0.6 to 2.6 seconds after arriving: in the administrator's Downloads, in another user's Downloads, on the Public Desktop, and when written by the standard user |
| Detection types | A Windows program under a `.jpg` name, and an internet-marked unsigned file, were quarantined. An internet-marked Microsoft-signed file and ordinary `.exe`, `.txt` and `.cmd` files were kept |
| Evasion | A file behind a junction was not touched. A folder moved into Downloads was swept. A Downloads folder that was renamed away and recreated was protected again |
| Quarantine | Receipts carried the right findings. A standard user could read status and could not list or read quarantine. Restore returned the file, kept its Mark of the Web, and the running shield left the restored file alone |
| Event log | Each quarantine wrote a warning to the Application log with no file path in it |
| Robustness | Malformed pipe frames from a standard user did not stop or restart the service. Invalid settings were ignored and the previous ones stayed active. Killing the service process: Windows restarted it in 7 seconds and enforcement resumed |
| Signed feed | A staged feed verified. In Balanced, a file whose hash was listed was quarantined under an ordinary name, and a merely suspicious file was recorded but kept. A tampered feed was rejected within one second and re-staging recovered |
| Firewall | Apply created one outbound block rule, the service read it back as present, and Restore removed it. A batch with a 150-second indicator was removed by the service itself at expiry |
| Hardening, Audit | 6 registry values, 9 ASR rules in audit and AppLocker Exe, Msi and Script rules in AuditOnly. The standard user could still run an unsigned program from a user-writable folder, and AppLocker logged event 8003 for it. Restore returned registry, ASR and AppLocker to the exact baseline |
| Hardening, Enforce | 7 registry values, 9 ASR rules in block and AppLocker rules enabled. Windows refused the same unsigned program for the standard user with "This program is blocked by group policy" and logged event 8004. Windows programs, the 0xBARRA CLI and the administrator still worked. The standard user's PowerShell ran in ConstrainedLanguage mode. Windows Script Host refused to run a script. Restore returned the exact baseline and the program ran again |
| Reboot | The service was running by itself after the reboot, settings and quarantine were intact, and a new deceptive file was quarantined in 1.6 seconds |
| Remove | `Remove.ps1` unregistered the service and kept the state directory |

**Measured, not pass or fail:**

- *The race.* A deceptive program started in the same instant it was written did run, and the file was removed one second later. Started three seconds after being written, it was already gone. This is the known limit of a watcher, and enforced AppLocker is what covers it.
- *Service cost* after the whole run: 7.5 seconds of CPU, 165 MB working set, 17 threads.
- *Install time* on this slow guest: 72 and 84 seconds, most of it the first start of the service.

### 2. On the development workstation

Environment: Windows 11 Pro build 26300, .NET SDK 10.0.300, non-elevated. No service was registered and no policy, firewall rule or Defender setting was changed.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore -warnaserror` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 134 cases, none skipped |
| `packaging/Verify-Console.ps1` | PASS. The real service executable against a temporary folder: status, malformed frames, quarantine, restore with allowlist, journal, scan |
| `packaging/Publish-Executable.ps1` then `Verify-Executable.ps1` | PASS. Single-file build, bundle checksums, extraction, overwrite refusal, packaged service over IPC. Unsigned |
| `packaging/Harden.ps1 -Action Preview -Mode Enforce` | PASS as a read-only preview |

**False positives.** `0xBARRA scan` over `C:\Program Files`, `C:\Program Files (x86)`, `C:\Windows\System32`, the NuGet package cache, the PowerShell modules folder and the VS Code extensions folder. It walked 81,668 files, 19,452 of an inspectable type.

| Rules | Flagged | Block-level |
| --- | --- | --- |
| As first written | 40 | 0 |
| After narrowing three rules | 2 | 0 |

The 40 were web JavaScript files scored as script-host loaders, and libraries such as `Windows.Data.Pdf.dll` scored as double extensions. The remaining 2 are a Node.js installer batch file and a PowerShell script that each really do download and run code. Both score as suspicious, which Balanced records and Strict would quarantine.

**Load.** In the development console, 6,000 files were written into 40 folders in 4 seconds, 100 of them with deceptive names. All 100 were quarantined, the last one 104 seconds after the burst started. The service used 5.1 seconds of CPU and peaked at 75 MB. All 5,900 ordinary files were left in place.

## Defects found and fixed in 5.0.0

Found by the VM run. None of these was reachable by a unit test.

| Defect | Effect |
| --- | --- |
| The script gate took a `[switch]` parameter by position, which PowerShell never binds | Every administration script refused to run, with the correct flags. This predates 5.0.0: the installer had never worked |
| `File.Replace` was passed a PowerShell `$null`, which arrives as an empty path | `Set-Settings.ps1` and every second write of a receipt crashed. Also predates 5.0.0 |
| Windows reports a single firewall address back as a range, `203.0.113.77-203.0.113.77` | The service reported a healthy owned rule as drift |
| The first start of freshly copied files took over 30 seconds on a slow guest | Windows reported that the service failed to start. The installer now retries |
| The AppLocker policy converter was given 30 seconds | On a slow guest Apply failed and rolled back. It now waits up to three minutes |

Found by an independent code review, the false-positive scan and the load test.

| Defect | Effect |
| --- | --- |
| `New-Item -Force` on an existing registry key deletes the key and its values | Hardening would have wiped unrelated policy values under the same keys, and rollback would not have restored them |
| A sweep after a queue overflow re-queued the same first files every time | In the load test 15 of 100 deceptive files were still present after ten minutes |
| A watcher kept following a folder that had been renamed away | Recreating Downloads left the new folder unwatched until restart |
| A missing firewall rule raises `FileNotFoundException`, not `COMException` | Expiry would have removed the rules and then never marked the batch restored |
| An unexpected exception in any worker, or a squatted pipe name, stopped the whole process | A local user could have switched protection off |
| Repeat quarantine of the same file was not journaled. Restore allowlisted the hash before it knew the restore would succeed. A corrupt allowlist stopped all inspection. Shortcut arguments at an odd byte offset were not read | Each fixed with a test |

Found by reading the 4.0.0 code.

| Defect | Effect |
| --- | --- |
| `InvalidDataException` is not an `IOException`, and the filters named only `IOException` | Any local user could stop the service with one malformed pipe frame. A bad settings or feed file stopped the monitor |
| Firewall expiry started `powershell.exe -File` as LocalSystem | Refused by the default execution policy, so expired rules would have stayed. Expiry now runs inside the service |
| Invalid settings were assigned before validation | A rejected file still took effect |

## Not verified

| Item | Status |
| --- | --- |
| A physical computer, or any Windows edition or build other than Windows 11 Pro 26200 | NOT RUN |
| A real browser download. The Mark of the Web was written by the test, not by a browser | NOT RUN |
| OneDrive-redirected Desktop and Documents folders, and cloud placeholder files | NOT RUN |
| Defender ASR rules actually blocking a behaviour. Their configured action was read back, and events 1121 and 1122 were not triggered | NOT RUN |
| More than two user profiles, and an Entra ID account | NOT RUN |
| Days of normal use: false positives on a user's real downloads, and Audit events on a working desktop | NOT RUN |
| A `.lnk` produced by Windows. Shortcut tests use synthetic bytes | NOT RUN |
| Code signing and release provenance. Builds are unsigned | NOT RUN |
| CI. GitHub did not start the workflow because of an account billing block, so the checks have run on one workstation and one VM only | NOT RUN |

The executable used for the VM run was built from the source in this commit before this page and the evidence file were written. The documentation is packed into the bundle, so the committed tree builds an executable with a different hash and the same code and scripts.

Independent peer review by a teammate is pending. The code review mentioned above was done by a second automated reviewer, not a person.
