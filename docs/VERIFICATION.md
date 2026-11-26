# Verification

This page separates what was run from what was not. A unit test or a development-console check is not evidence that Windows enforces a policy or that the installed service protects a real profile.

## Version 5.0.0 · 2026-11-26

Environment: a Windows 11 Pro workstation, build 26300, .NET SDK 10.0.300, non-elevated. No service was registered and no Windows policy, firewall rule or Defender setting was changed on it.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 106 cases, none skipped |
| `packaging/Verify-Console.ps1` | PASS. Details below |
| `packaging/Publish-Executable.ps1` then `packaging/Verify-Executable.ps1` | PASS. Single-file build, 440 bundle checksums, extraction, overwrite refusal and packaged service over IPC. The executable is unsigned |
| `packaging/Harden.ps1 -Action Preview -Mode Enforce` | PASS as a read-only preview. It listed 7 registry values, 9 ASR rules and the AppLocker plan, and changed nothing |
| PowerShell parser over `packaging/*.ps1` and `*.psm1` | PASS, no syntax errors |

### What the tests cover

- **Inspector rules.** Each finding in the [policy matrix](POLICY_MATRIX.md), the thresholds, and the mode and profile decision. Script samples are tested in UTF-8 and UTF-16, including caret and string-concatenation obfuscation. Ordinary names and ordinary administration scripts are tested to stay clean.
- **Real files.** In a temporary folder: quarantine, receipt, journal, restore, allowlisting, delete, refusal to overwrite on restore, detection of a tampered held copy, a locked file reported as busy, journal rotation, and Mark of the Web read, scored and restored.
- **Links.** A real junction inside the watched folder: the file behind it is not touched, the junction is refused as a watch root, and a restore into it is refused.
- **Signature.** The embedded Microsoft signature on the .NET runtime verifies as trusted with no network access. A plain file does not.
- **Feed and settings.** Signature verification, indicator validation, expiry, firewall target limits, and the shipped example files.
- **Pipe.** Framing, strict JSON, and a regression test for the malformed-frame crash described below.

Every sample is synthetic and inert: plain text with a deceptive name, or a header that parses as a Windows program and contains no code. No malware was used.

### What the console check proves

`Verify-Console.ps1` starts the real service executable under the current account against a new temporary state folder, in Strict with the shield enforcing. It then confirms that:

1. status is served over the pipe, repeatedly
2. three malformed frames do not stop the service
3. a file named `invoice.pdf.exe` written into the watched folder is removed and held in quarantine, while a `.txt` file next to it is left alone
4. counters, receipt and journal agree
5. `quarantine restore` returns the file, and the running shield does not take the allowlisted file again
6. `scan` flags the same file, moves nothing and exits 3

This exercises the watcher, inspector, quarantine and CLI together. It runs as an ordinary user on one temporary folder, so it does not prove behaviour as LocalSystem across real profiles.

## Defects fixed in 5.0.0

| Defect | Effect before the fix |
| --- | --- |
| `InvalidDataException` is not an `IOException`, and the exception filters named only `IOException` | Any local user could stop the service by sending one pipe frame with an invalid length. A settings or feed file that failed validation stopped the monitor. The CLI crashed with a stack trace instead of an error message |
| Firewall expiry started `powershell.exe -File Firewall.ps1` as LocalSystem | Under the default client execution policy the script is refused, so expired rules would stay in place. Expiry now runs inside the service |
| Invalid settings were assigned before validation | A rejected file still set the profile shown in status and the loop interval, and an out-of-range interval could crash or spin the monitor |
| One pipe instance with a one-second deadline | One stalled client delayed every other client. There are now four instances |
| Version string duplicated in two places | Service and portable dashboard could report different versions |

## NOT RUN

These need an isolated Windows 11 virtual machine with a snapshot. None has been run for 5.0.0.

| Check | Status |
| --- | --- |
| `Install.ps1`: service under SCM as LocalSystem, automatic start, restart after failure | NOT RUN |
| Shield watching real profile folders, including a second user's profile and a browser download | NOT RUN |
| Shield timing against a fast double-click | NOT RUN. The race is a known limit, not measured |
| `Harden.ps1 -Action Apply` in Audit and Enforce, and `Restore` | NOT RUN. AppLocker events 8003, 8004, 8006, 8007 and ASR events 1121, 1122 are unobserved |
| AppLocker enforcement on Windows 11 Pro | NOT RUN |
| Firewall transaction: block, allow, interruption, restore | NOT RUN |
| In-service firewall expiry through the firewall COM interface | NOT RUN. It compiles and shares the ownership checks used by the read path |
| Shield load during a large build or installer | NOT RUN. Limits exist, impact is unmeasured |
| Code signing and release provenance | NOT RUN |

An [earlier VM run](evidence/README.md) covered the 4.0.0 portable executable at commit `7ee01ec`. It predates the shield and does not apply to 5.0.0.

Independent peer review of 5.0.0 is pending.
