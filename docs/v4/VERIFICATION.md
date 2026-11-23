# 0xBΛRRΛ verification

Validation on 2026-11-22 used a Windows workstation with .NET 10 SDK. The workstation console did not register a service or apply native policies.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 32 cases |
| `packaging/Verify-Console.ps1` | PASS, repeated requests to development pipe, live-state TUI frame and privacy status |
| TUI in a real Windows pseudoconsole | PASS at 80×24 and 120×32. Number keys selected Guard and Diagnostics, H opened help, Q exited while the service continued |
| Native AppLocker XML generation | PASS. Windows generated the executable hash and the script produced an AuditOnly deny preview. Account authorization was simulated for this check |
| Signed feed CLI preview | PASS. A signed synthetic IPv4 candidate compiled, and editing the signed bytes caused verification to fail |
| Self-contained Windows x64 publish | PASS. Verified all 429 file checksums and ran the packaged CLI against the packaged service in console mode. The package is unsigned |
| Isolated Python environment, `python -m unittest discover -s tests -v` | PASS, 64 cases including one skip |
| `python scripts/validate_samples.py` | PASS, 5 labelled fixtures |
| `python scripts/validate_repository.py` | PASS, static contracts |

The [VM acceptance guide](OPERATIONS.md#evidence-and-lab-acceptance) records checks requiring a separate lab. Peer review remains pending.
