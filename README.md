# 0xBΛRRΛ

<img src="docs/assets/barra-logo.png" width="88" alt="0xBΛRRΛ shield">

Offline-first Windows 11 endpoint protection. The .NET service reads Windows security posture and verifies local threat intelligence. The terminal UI shows current status, policy posture, guard counters and recovery state. The CLI generates policy previews.

## Try the terminal UI

Double-click the standalone Windows x64 executable to open the local dashboard. To build the executable with the CLI, service and lab tools embedded, run `./packaging/Publish-Executable.ps1`. The output is `artifacts/win-x64/0xBARRA.exe`. [Usage and extraction](docs/v4/OPERATIONS.md#open-the-standalone-exe)

On Windows 11 with the .NET 10 SDK, build and test from the repository root.

```powershell
dotnet restore 0xBARRA.sln --locked-mode
dotnet build 0xBARRA.sln --no-restore
dotnet test 0xBARRA.sln --no-build
```

Start a development service in one terminal.

```powershell
dotnet run --project src/Barra.Service --no-build -- --console
```

Open the UI from a second terminal in the repository root.

```powershell
dotnet run --project src/Barra.Cli --no-build -- --dev tui
```

Use number keys or arrows to navigate and `Q` to exit the UI. The development service reads Windows posture without registering a Windows service or applying policies.

## Project layout

| Path | Contents |
| --- | --- |
| [src](src/) | Windows service, CLI/TUI and shared contracts |
| [packaging](packaging/) | Windows x64 bundle and lab administration scripts |
| [examples/barra](examples/barra/) | Feed schema, sample indicators and profiles |
| [tests/Barra.Tests](tests/Barra.Tests/) | .NET unit tests |
| [docs](docs/) | Current guides and the CommandShield lab archive |

AppLocker is available as an AuditOnly XML preview. The process guard reports aggregate review counters. Native firewall enforcement and rollback still require isolated Windows VM acceptance. [Operations guide](docs/v4/OPERATIONS.md) · [Verification record](docs/v4/VERIFICATION.md)
