# Windows 11 portable EXE verification (version 4.0.0)

This record covers version 4.0.0. It predates the file shield and the hardening script, so it is not evidence for 5.0.0. Current results are in [VERIFICATION.md](../VERIFICATION.md). Script and test paths below are as they were at that commit.

On 2026-11-25 the local VirtualBox guest ran the Windows x64 release built from `7ee01ec9bce5a1ccb0a0d1624d223e81511ac51a`. The host build, guest optical-media copy and guest Desktop copy had the same SHA-256.

```text
FBE620CD45F93D2C58890BFA2194F5941E6DA9A313B36D6792BA8FB191D26B4C  0xBARRA.exe
```

The unsigned executable is 113,925,426 bytes. The guest ran Windows 11 Pro x64 build 26200.8655 with its network adapter disabled. The package checks ran with a non-elevated token. No .NET CLI was on the guest PATH. The test runner subsequently used .NET SDK 10.0.300 from read-only test media.

| Environment and command | Observed result |
| --- | --- |
| VM · `packaging/Verify-Executable.ps1 -Executable D:\0xBARRA.exe` | PASS. Default dashboard, privacy command, extraction into a path with a space, all 439 file hashes, refusal to overwrite an existing directory, packaged service in console mode, IPC and extracted CLI snapshot. The service was absent from SCM before and after this run. |
| VM · launch the guest Desktop copy with no arguments, press `2`, then `Q` | PASS. Overview displayed live Windows posture, the Policies view opened and the process exited. [Guest screenshot](dashboard.png) |
| VM · `dotnet vstest Barra.Tests.dll --logger:trx` | PASS. Guest TRX recorded 32 passed, zero failed, zero skipped. The test assembly was built from the same revision on the host. |
| Host · locked restore, build, `dotnet test 0xBARRA.sln --no-build`, `packaging/Verify-Console.ps1` | PASS. Zero build warnings and errors, 32 passed, console reconnection, live TUI and privacy report. |
| Host · `packaging/Publish-Executable.ps1` and `packaging/Verify-Executable.ps1` | PASS. Single-file release built and all 439 extracted file hashes matched. |
| Host · isolated `python -m unittest discover -s tests -v` | 52 passed, one Windows symlink-permission skip. |
| Host · `python scripts/validate_samples.py` and `python scripts/validate_repository.py` | PASS. Five labelled synthetic fixtures and the static repository contracts passed. |

An initial guest smoke run timed out after extraction. The operator restored the powered-off **Clean Windows 11 Pro** snapshot and repeated the checks with one virtual CPU. All guest results in the table came from the completed repeat run. The tested EXE remains on the guest Desktop. The guest was shut down and the test medium detached.

**NOT RUN in this session** · SCM installation and automatic startup, native firewall block/allow and rollback, AppLocker enforcement, performance measurement and code signing. Independent review is pending.
