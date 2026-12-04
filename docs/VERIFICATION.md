# Verification

This page separates what was run from what was not. A unit test or a development-console check is not evidence that the installed service protects a real profile or that Windows enforces a policy, so those are recorded separately from the virtual machine run.

## Version 5.1.0 · 2026-12-03

Version 5.1.0 is 5.0.0 with the defects below fixed. A review of 5.0.0 found them, except the last two. Everything from "Version 5.0.0" down this page describes that release as it was tested, and the 5.0.0 download does not have these fixes.

The copy of this page that is packed into the executable was written before that executable was built, so it cannot hold the file's own hash or the result of installing it. Those are in the repository's copy of this page, under "The release executable", and in the release notes.

| Defect in 5.0.0 | What it did | Now | Evidence |
| --- | --- | --- | --- |
| `Set-Settings.ps1` wrote every setting on each run | Leaving out `-ShieldMode` put an enforcing shield back to audit without a word, leaving out `-WatchFolder` removed the extra folders, and `-LeaveRunning` on its own, as the guides advised, asked for `-Profile` and then put the mode back to audit | Only the named settings change. `-RunningPrograms Stop\|Leave` and `-NoWatchFolders` are new. `Fleet.ps1` names only what it changes, and still carries the settings over for a computer that has the 5.0.0 script | VM, and the script's logic on the workstation |
| A full quarantine was silent for the file | A flagged file that did not fit was counted as skipped. It was not journaled, its owner was not told, and it was not tried again. One standard user could fill all 1000 places | Journaled once as `quarantine-full`, shown to its owner, taken when room is made. One user's profile folders may fill 250 places | Unit tests, and the installed service in the domain lab |
| A file over 256 MB was only recorded | Padding a deceptive program past 256 MB kept it in place under its deceptive name | A deceptive name is renamed where it is, to `name.0xBARRA-blocked`, through the open handle. An honest large file is still only recorded | VM, development console, unit tests with a real junction |
| Types that start on a double-click were not inspected | `.msc`, `.settingcontent-ms`, `.application`, `.appref-ms`, `.diagcab`, `.scf`, `.library-ms`, `.search-ms`, `.searchconnector-ms`, and a web page with a deceptive name such as `invoice.pdf.html` | Inspected. A web page is judged by its name alone | Unit tests, and the scan below |
| OneDrive for work or school was not watched | Only a folder named exactly `OneDrive` was looked into, so `OneDrive - Name\Desktop` and `Documents` were not covered | Every folder of the profile whose name starts with `OneDrive`, up to eight | Unit tests, and the domain lab for the folder name |
| The newest file was inspected first | Under a flood the oldest files waited longest, and one folder could hold back the others | Oldest first, and the folders take turns | Unit tests only |
| A watch folder was refused by its text only | `C:\PROGRA~1\...` or `C:\Windows.\...` in `settings.json` was watched | The service reads each folder's real location and leaves out a system folder. `Set-Settings.ps1` refuses those spellings | Unit tests, VM for the script, the domain lab for the service |
| A program header beyond the first 4 KB was missed | A program saved as `.jpg` or `.pdf` with a long DOS stub was not seen as a program | A document-named file that starts like a program is read for 256 KB | Unit tests, and the domain lab |
| A file left in place was counted again on every look | `Flagged` rose on each write and each sweep | Counted, journaled and listed once | Unit tests, and the domain lab for the journal |
| Smaller ones | A sweep skipped files with the System attribute, which any user can set. The Mark of the Web was truncated before the location check. `terminated` was not journaled when the capture after it failed. The Protection page did not offer to save a change of only the running-programs choice. `Barra.Core.dll` and `Barra.Service.exe` carried version 1.0.0. `Set-Notifications.ps1` help said no file is named. `AppLocker-Preview.ps1`, a laboratory helper, was shipped in the bundle | Fixed | Unit tests where one applies |
| The allowlist cache compared only the file's write time | Two writes inside one tick of the clock left the service with the older list. Found when a test failed once in this work, not by the review | The file's length is compared as well | Six runs of the test suite since, none failed |
| `Harden.ps1` gave Windows three minutes to compile AppLocker rules, and did not say why a rollback was incomplete | Found by the acceptance of a first 5.1.0 build, which was not released, not by the review. On the Windows 10 guest `Restore` ended with "Rollback is incomplete: AppLocker local policy" in two runs out of two that evening, once after Audit and once after Enforce. In the guest kept from the first of them the registry values, the ASR rules and the AppLocker rules had been put back, and only the receipt still said applied, so `Remove.ps1` refused. The script hid which step had failed. A diagnostic run with a copy of the script that timed its own steps then measured Windows' converter task at 1 to 79 seconds for one run in a quiet guest, and the task queues behind a run that is already in progress, so the three-minute limit is the likely step. That is an inference: the failing runs did not record it | The script waits for a run in progress and then for its own, ten minutes each, and the message carries the reason | The runs of the release file, under "The release executable" |

AppLocker's scope was a finding too, and it is a limit, not a defect: the rules cover programs, installers and scripts, not libraries, and Windows' own programs stay allowed. It is now stated in the README and the threat model. Nothing was changed in `Harden.ps1` for it.

### The release executable

`0xBARRA.exe` in the v5.1.0 release has SHA-256 `9D34C2B675C9209C30C2DA25CDA4204361C38C18CB02DD391348E04C0EE05404` and is 111,034,237 bytes. It was built on the development workstation from commit `91f4266` with `packaging/Publish-Executable.ps1`, before it was installed anywhere, and it was not rebuilt afterwards: the file that was tested is the file that was published. It is not code-signed. `setup.ps1` is the same bytes as in 5.0.0, SHA-256 `B9C5C0959B58357634C98BDDDC69F909A1EF6084C679446F07222047C197EF5B`.

**On the development workstation.** Windows 11 Pro build 26300, .NET SDK 10.0.300, non-elevated, at commit `91f4266`.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 280 cases |
| `packaging/Verify-Console.ps1` | PASS |
| `packaging/Publish-Executable.ps1` into a new folder, then `Verify-Executable.ps1` on that file | PASS, 448 bundle checksums |

**Installed on the three isolated VMs.** The same VirtualBox guests as for 5.0.0, with no network adapter, one after another on 3 December 2026, each returned to its snapshot afterwards:

```powershell
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win10-QA -Executable <0xBARRA.exe> -PreviousExecutable <the v5.0.0 0xBARRA.exe> -ConsentArrow Left -BootSeconds 200
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win11-QA -Executable <0xBARRA.exe> -PreviousExecutable <the v5.0.0 0xBARRA.exe> -ConsentArrow Right -BootSeconds 240
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Server2022-QA -Executable <0xBARRA.exe> -PreviousExecutable <the v5.0.0 0xBARRA.exe> -ConsentArrow Left -BootSeconds 200
```

The acceptance has three more checks than in "Before the release build" below: the previous release (`526C18B8...`) is installed, its settings are changed by the new `Fleet.ps1`, and it is upgraded the way the operations guide says.

| Guest | Result | `Harden.ps1` Restore after Audit and after Enforce | Upgrade from 5.0.0 |
| --- | --- | --- | --- |
| Windows 10 Enterprise 19045 | 93 passed, none failed | Both returned the exact baseline | 5.0.0 to 5.1.0 in 7 s. Settings, a held file, an allowlisted file and the journal kept |
| Windows 11 Pro 26200 | 94 passed, none failed | Both returned the exact baseline | 5.0.0 to 5.1.0 in 18 s, the same kept |
| Windows Server 2022 | 93 passed, none failed | Both returned the exact baseline | 5.0.0 to 5.1.0 in 6 s, the same kept |

A first attempt at the Windows 10 run of this file was stopped by hand about ten minutes into its main phase and the guest returned to its snapshot. It had passed 59 checks and failed none, and had not reached the restore checks. It is not a result. The Windows 10 row is a complete run made afterwards. The cleaned logs of the three runs are in `docs/evidence/5.1.0`, with one notification picture from each guest.

**The first build, which was not released.** An executable built from commit `926a4b5`, SHA-256 `5458AB88FD31F140FA868959C1F054955824B6D232AA22C6E0C062C4C6716796`, went through the same acceptance first. It passed on Windows 11 (94) and Windows Server 2022 (93). On Windows 10 it failed in two runs out of two, at `Harden.ps1 -Action Restore`: the row about `Harden.ps1` in the table above describes what was found and what was changed. Those two logs and the log of the diagnostic run are in `docs/evidence/5.1.0/first-build`. That file was never published, and its results are not results for the release file.

### The domain lab · 3 December 2026

The VirtualBox guests have no network, so they cannot show a domain, a second computer or a download. Those were run on two virtual machines in Azure, in one private network with no public address, which were deleted afterwards:

| Computer | Windows | Role |
| --- | --- | --- |
| `BARRA-DC` | Windows Server 2022 Datacenter Azure Edition, build 20348 | Domain controller of `barra.lab` |
| `BARRA-M1` | Windows Server 2025 Datacenter Azure Edition, build 26100 | Member server. A domain administrator was signed in on its console |

Read these results for what they are:

- **This is not the acceptance.** It is a separate set of scripts, in `tests/lab`, for what the acceptance cannot reach.
- **Each script ran in the guest as SYSTEM**, through the Azure run command, not as an administrator typing in an elevated PowerShell. Remoting between the two computers used the credential of a domain administrator.
- **Both computers are servers.** A Windows 10 or Windows 11 client joined to a domain was not run, and the tray agent is off on Windows Server.
- **Every sample was inert:** plain text with a deceptive name, a header with no code in it, or a copy of `ping.exe` or `cmd.exe` that only pings its own computer.
- **The executable was the release file.** Before the release existed it was fetched from the lab's own private storage and its hash checked in the guest. After the release, the installer downloaded it from GitHub. Each evidence file says which.

The cleaned output of every script is in `docs/evidence/5.1.0/domain-lab`.

| Check | Result |
| --- | --- |
| The one-line installer downloading from GitHub, in its `-ConfirmChange` form, on a computer with no copy installed. Run for v5.0.0 on both computers, before 5.1.0 existed | PASS on both. `setup.ps1` came from `releases/latest/download`, downloaded `0xBARRA.exe` from the release, checked `526C18B8...`, installed in 28 s and 11 s. Service running, automatic, LocalSystem, shield in audit |
| The same for v5.1.0 after it was published, with `-Version v5.1.0` and then with no version, which follows `latest` | PASS, all three, after the release was published. With `-Version v5.1.0` on the member with no copy installed, while v5.1.0 was still a pre-release: downloaded from the release, `9D34C2B6...` checked, installed in 14 s, online, audit. On the domain controller as an upgrade: the installed `Remove.ps1`, then the installer from GitHub, 5.0.0 to 5.1.0 in 30 s, with the settings, a held file and the journal kept, 5 checks. With no version on the member, after v5.1.0 had become the latest: `releases/latest/download/0xBARRA.exe`, the same hash checked, installed in 11 s | |
| Upgrade from the installed 5.0.0 the way the operations guide says: the installed `Remove.ps1`, the new executable extracted, its `Install.ps1`. On the domain controller and on the Server 2025 member | PASS on both, 5 checks each. The 5.0.0 service was put in strict enforce with its own `Set-Settings.ps1` and held a deceptive file. After the upgrade: version 5.1.0, strict, enforce, interval, watch folder and "leave running programs" kept, the held receipt and the journal entry readable, a new sample taken after 1 s, and the file the old service had held restored intact |
| The new `Fleet.ps1` on the domain controller, against the member while it still had 5.0.0 and its 5.0.0 `Set-Settings.ps1` | PASS, 7 checks. Status row matched what the computer said itself, `-ListPath` put both in one table, `-Action Settings` changed the profile and kept the watch folder, the interval and the stopping choice, and was refused without `-ConfirmChange`. Quarantine, Journal and Restore worked on the other computer, and a computer that is not there was reported as `unreachable` |
| `Fleet.ps1` between the two computers with 5.1.0 on both | PASS, the same 7 checks |
| `Harden.ps1` on the domain member, Audit and then Enforce | PASS, 7 checks each. Preview changed nothing. `Apply` without `-AllowManaged` was refused, said the computer is joined to a domain and that nothing was changed, and wrote no receipt. With `-AllowManaged` it warned that central policy may override the settings, committed, and the registry values, the nine ASR actions and the three AppLocker collections read back as applied. `gpupdate /force` from the domain left them in place: this domain has only the two default policies, so no domain policy competed. `Restore` returned the exact baseline |
| Apply and Restore again and again, for the change to `Harden.ps1`: six rounds on the member, alternating Audit and Enforce, and three Audit rounds on the domain controller | PASS, nine rounds. Apply took 11 s on the member and 8 s on the domain controller, Restore 19 s and 13.5 s, and every round ended on the exact baseline with the receipt `restored`. On the domain controller Windows' converter task is disabled, which is the case where the script does not wait for it. None of these rounds met a slow or queued conversion, so they show the changed script working, not the failure it was changed for. That is the Windows 10 row above |

**The changes after 5.0.0 that had unit tests only**, now on the installed service, on the Server 2025 member:

| Check | Result |
| --- | --- |
| A program header beyond the first 4 KB under a picture name | PASS. A 13 KB `.jpg` whose program header is at byte 12288, with no code in it, was taken after 1 s with the finding `masquerade`. The same file without the header signature was left alone |
| A work or school OneDrive folder | PASS, for the folder name only. A folder `OneDrive - Barra Lab\Documents` was made in a user's profile, the watched roots went from 14 to 15, and a deceptive text file in it was taken after 1.5 s. No OneDrive client and no account were involved, so syncing and cloud placeholder files are still NOT RUN |
| A watch folder in `settings.json` that is really a system folder | PASS. `Set-Settings.ps1` refused `C:\PROGRA~1\...`. Written into `settings.json` by hand, the service started, reported `degraded` with "A watch folder in settings is Windows, Program Files or ProgramData, or inside one of them, and is not watched", did not add a root, left a deceptive text file there alone, and went on taking files in the ordinary watch folder |
| One user's share of 250 | PASS. Of 255 deceptive text files in one profile's Downloads, 250 were held and 5 left in place. Several looks later it was still 250 and 5, each of the 5 was in the journal as `quarantine-full` exactly once, and status said "5 flagged file(s) could not be quarantined: one user's share of the quarantine is full". A file in the administrator's watch folder was still taken. When an administrator deleted five held items, the five waiting files were taken 1 s later and the status line cleared |
| A full quarantine of 1000, and the retry | PASS, on the domain controller. Of 1003 deceptive text files in the watch folder, 1000 were held after 36 s and 3 left in place, each journaled `quarantine-full` exactly once, and status said "Quarantine is full. Nothing more can be taken until held items are reviewed". When three held items were deleted, the three waiting files were taken 2 s later |
| A deceptive file over 256 MB that is already running | PASS, and it behaves as documented. A copy of `ping.exe` padded to 257 MB, running, was moved into the watch folder as `archive.pdf.exe`. It was renamed to `archive.pdf.exe.0xBARRA-blocked` after 1 s, journaled `renamed`, no receipt, and the program was still running afterwards: the name is defused, the program is not ended |
| Programs that a standard user started | PASS. A local user who is not an administrator, started by a scheduled task and not signed in at the console, started a copy of `ping.exe` and a copy of `cmd.exe` under `.pdf.exe` names, and the `cmd` copy had started Windows' own `ping.exe`. Both were ended, the child with them, journaled `terminated`, and both files held |

Not run there: the order in which waiting files are taken under a flood, which still has unit tests only, and the new double-click types other than a deceptive web page, which have unit tests and were not put in front of an installed service.

**A real browser download.** Microsoft Edge 158 on the Server 2025 member, started in the signed-in administrator's console session with an address in the lab's own storage and nothing else. Nobody clicked anything, so this covers only downloads that Edge completes by itself. Four files, each inert:

| Download | Shield | Result |
| --- | --- | --- |
| `invoice.pdf.html`, plain text | Strict, enforce | Held. Edge saved it to Downloads and the shield took it, with a receipt. The journal, read afterwards, has it as `quarantine`, `double-extension`, score 60. The receipt has no zone: the shield took the file before Edge had written the Mark of the Web on it. The lab script expected zone 3 in the receipt and prints FAIL for that line. Its next line, "nothing was held", is a second FAIL that only follows from the first: the file was held. The output is kept as it came, and `browser-journal-readback.txt` is the journal read afterwards |
| `holiday.jpg`, a program header with no code | Strict, audit | Recorded 0.5 s after Edge saved it, as `masquerade`, score 70. A moment later the file carried zone 3. The journal keeps that first entry: a file that is left in place is inspected again when it is written, and is journaled once. `0xBARRA scan` on the file afterwards gave `masquerade` and `internet-unsigned`, score 100 |
| `report-addin.wll`, plain text, a name with nothing wrong in it | Strict, audit | Recorded 1.3 s after Edge saved it, as `internet-unsigned`, score 40. The only evidence against this file is the mark that the browser wrote, so the shield did see a browser's own Mark of the Web |
| `invoice.pdf.exe`, plain text | Strict, enforce | NOT RUN to the end. Edge kept it as `Unconfirmed ... .crdownload` and waited for the user to choose, which is Edge's own protection for program types, and nobody was there to choose. The lab script waited for a held file that could not come, so its output has two FAIL lines. They record that the check did not happen, not that the shield missed a file |

So a real browser download is no longer untried, within these limits: one browser, one Windows version, a server, no person at the keyboard, and no program type carried through Edge's own prompt.

**Found in the lab and not fixed in 5.1.0: a program whose file is renamed while it runs is not ended.** The standard user also started a copy of `ping.exe` under a plain name and renamed its file to `statement.pdf.exe` three seconds later. The shield flagged the file and could not take it, and it did not end the program: 30 seconds later the program was still running, the journal said `in-use`, and status said "A flagged file is in use by a running program. It will be quarantined when the program exits". When the lab script ended the program, the file was taken 10 s later. The cause is in `RunningPrograms.cs`: the service asks Windows for each process's program file in the kernel's form, and for that form Windows answers with the name the file had when the process started, so a file that was renamed or moved since is not found and not matched. This was checked on the workstation with a copy of `ping.exe`: after a rename, `QueryFullProcessImageName` returned the old name in the kernel's form and the new one in the ordinary form. 5.0.0 has the same code. A file that is deceptive when its program starts is matched, which is what the acceptance and the row above run. The limit is stated in the README and the threat model.

**Pictures.** The pictures in `docs/evidence/5.1.0/domain-lab` are captures of the member server's console screen, 1280 by 800, taken inside the signed-in domain administrator's session by `tests/lab/guest-capture.ps1`. The PowerShell windows in them were opened by `tests/lab/guest-show.ps1`, which writes a small script named `show-<what>.ps1` on the guest and runs real commands against the installed product and prints each command before its output. No person typed in them, and the first line of each window says so.

### A physical computer, observed

The repository owner installed the 5.0.0 release on the development laptop on 29 November 2026 and left it running. On 3 December it was looked at without changing anything and without administrator rights: `0xBARRA status`, a dashboard snapshot, and the Windows event logs.

| Observation | Result |
| --- | --- |
| Computer | A laptop, not a virtual machine. Windows 11 Pro build 26300 |
| Installed | Version 5.0.0, Basic profile, shield in audit, tray agent running |
| Since the installation | Seven Windows starts. The service was running, set to start automatically, and status was `online` |
| Service failures | None: the System log has the installation event for the service and no stop, crash or restart event naming it. The Application log has no error naming 0xBARRA |
| Flagged since the last start, as the signed-in user is shown them | 20. The snapshot shows the five most recent. Four are files with `.pdf.exe` and `.docx.exe` names in a temporary folder, which is where this project's own verification script drops its harmless samples. One is a file of the owner's own: a batch file downloaded from the internet, on the Desktop, recorded as suspicious and left in place, as audit does |

This is weak evidence and is recorded as that. It is 5.0.0, not 5.1.0. It is the developer's workstation, where test samples are created every day, so it says little about false positives in ordinary use. It is in audit, so nothing was quarantined. The journal, which only an administrator can read, was not read. Nobody watched the installation. What it does show is that the 5.0.0 service ran on real hardware across seven starts in four days without a failure in the event logs.

**The same laptop, upgraded to 5.1.0 by its owner.** On 4 December 2026 the owner upgraded that installation himself, in his own elevated PowerShell. By his account he ran the installed `admin\Remove.ps1 -ConfirmChange` and then the line `irm https://github.com/ob3mor/0xBARRA/releases/latest/download/setup.ps1 | iex`, and typed YES at its prompt. Nobody watched him do it and the installer's output was not kept. What was read from the computer afterwards, again without administrator rights and without changing anything, is in `docs/evidence/5.1.0/physical-laptop-upgrade-observed.txt`:

| Observation | Result |
| --- | --- |
| While the installer was still running | The service was not registered, the program files were still those of 5.0.0, and a setup folder had appeared in ProgramData a minute before |
| Service | Event 7045 in the System log: the service was installed. Running, automatic, LocalSystem |
| Version | `0xBARRA status` answered `5.1.0`, `online`. The installed CLI carries version `5.1.0+91f4266...`, the commit the release file was built from |
| Settings | Basic and audit, as before the upgrade |
| Tray agent | Started by itself in the signed-in user's session two seconds after the service was installed |
| Left behind | No setup folder in ProgramData, and no error naming 0xBARRA in the Application log |

This is an observation of a real upgrade on real hardware, not a test: one computer, the developer's own, in audit, with nobody else at the keyboard. That the line was typed as `irm ... | iex` and answered with YES is the owner's statement. It was not seen, and the SHA-256 line the installer prints was not captured.

### Before the release build

These runs were made on the fixes before the version number was changed to 5.1.0. They are kept as they were recorded, and they are not the runs of the release file.

**Installed on the three isolated VMs.** The same guests and the same three commands as for 5.0.0 below, one after another, with the executable `11C960E5F59A63EA97D90C86A696246346A8BE2A3D99A9A669CDE785D89DE5B0`, built from the same source while it still carried the number 5.0.0. That file was not released. Each guest was returned to its snapshot. The acceptance has two more checks than for 5.0.0: `Set-Settings.ps1` changes only what is named, and a deceptive file too large to quarantine is renamed where it is. The fleet check now also requires the watch folders to survive `-Action Settings`. The cleaned logs are in `docs/evidence/after-5.0.0`, and the 5.0.0 logs beside that folder are untouched.

| Guest | Result | The two new checks |
| --- | --- | --- |
| Windows 11 Pro 26200 | 91 passed, none failed | Only the interval changed and the profile, mode, watch folder and stopping were kept. A call naming nothing and a short-name folder were refused. The 256 MB file was renamed after 1 second, journaled `renamed`, no receipt |
| Windows Server 2022 | 90 passed, none failed. The loopback remoting check is INFO, as for 5.0.0 | The same, renamed after 1 second |
| Windows 10 Enterprise 19045 | First run: 89 passed, 1 failed. Second run: 90 passed, none failed | The same in both runs, renamed after 1.2 seconds |

The failure on Windows 10 was in the check "Setup.ps1 in its one-line form installs from the release executable": "a fresh install should start in audit, but the shield is starting". The check waited for the status to be online and then read the shield mode once. Health comes from the monitor's first cycle, and the shield reports its mode on its own two-second tick, so for a moment after a start the status is online while the mode still reads `starting`. The code that does this is the same in 5.0.0, so the window was there too, and the check had passed five recorded times by landing after the tick. Whether this build makes the window longer was not measured: with the check as it was, this build passed it on two guests and failed it on one, and 5.0.0 passed it on all three. It now waits for the mode before it compares, and the whole Windows 10 run was repeated with that one change to `Accept.ps1`. The Windows 11 and Server 2022 runs were made before that change, with the same executable, and passed that check as it was. The service was not changed: a status that reads online with the mode `starting` for up to about two seconds after a start is left as it is.

The executable was built before this page and the files in `docs/evidence/after-5.0.0` were written, and before the one-check change to `Accept.ps1`, which is not part of the bundle. `OPERATIONS.md`, `ARCHITECTURE.md` and `THREAT_MODEL.md` were corrected in four sentences after the build as well. The documentation is packed into the bundle, so the committed tree builds an executable with a different hash and the same code and scripts. Any later change to the service, the tray agent, the installer or `Harden.ps1` makes these runs out of date until they are repeated.

**On the development workstation.** Windows 11 Pro build 26300, .NET SDK 10.0.300, non-elevated. No service was registered and no policy, firewall rule or Defender setting was changed. The workstation has an installed 0xBARRA of its own, which was left alone.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 280 cases, none skipped. 240 before this work |
| `packaging/Verify-Console.ps1` | PASS. It now also drops an empty 256 MB file named `archive.pdf.exe` into the watched temporary folder and checks that the service renames it, journals `renamed` and the dashboard shows it |
| `packaging/Publish-Executable.ps1` then `Verify-Executable.ps1` | PASS. SHA-256 `11C960E5F59A63EA97D90C86A696246346A8BE2A3D99A9A669CDE785D89DE5B0`, 448 bundle checksums, one fewer than 5.0.0 because `AppLocker-Preview.ps1` is no longer shipped. Unsigned |
| `Set-Settings.ps1` logic | The script, with `Common.ps1` replaced by stand-ins that point it at a temporary folder and skip the administrator check, under Windows PowerShell 5.1: 27 calls, three of them from a command line with `-File`. Naming one setting kept all the others, `-Profile basic` alone turned an enforcing shield down to audit and said so, a call that names nothing was refused, and so were a short name, a trailing dot, a Windows folder, a missing folder, and an unreadable settings file without both `-Profile` and `-ShieldMode`. This exercises the script's logic, not an installation |

**After those runs, the same day.** Three things changed, none of them in the service, the tray agent, the installer or `Harden.ps1`, so the VM runs above were not repeated.

- `README.md` was brought up to date. It is not packed into the bundle.
- `packaging/Verify-Console.ps1`, which is not packed into the bundle either, had one check that could only pass in a terminal without administrator rights: that the dashboard refuses the settings there. The build runner on GitHub is elevated, and the workflow had failed at that line on `main` since 29 November ("A terminal without administrator rights was offered the settings"). The check now runs only when the terminal is not elevated, and the PASS line says which happened. On an elevated terminal the refusal is therefore NOT RUN.
- The repository had been made public. An anonymous request for the headers of `releases/latest/download/setup.ps1` was answered with 200. That shows the release file can be reached and nothing more: `irm ... | iex` from GitHub, and `setup.ps1` downloading the executable from the real release, are still NOT RUN.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode`, `dotnet build 0xBARRA.sln --no-restore`, `dotnet test 0xBARRA.sln --no-build` | PASS, zero warnings, 280 cases, none skipped |
| `packaging/Verify-Console.ps1`, non-elevated | PASS, with "settings refused to a terminal without administrator rights" in its line |
| `packaging/Publish-Executable.ps1` into a temporary folder, then `Verify-Executable.ps1` on that file | PASS, 448 bundle checksums. The file in `artifacts` that was installed in the VMs was not overwritten. The new file's hash differs because this page is packed into it. It is not a tested build and its hash is not recorded |
| The workflow `.github/workflows/barra.yml` on GitHub, run 47122907966, on the pull request at commit `25a8e88`, runner `windows-2025`, elevated | PASS, the first passing run of this workflow in the repository. Restore, build with warnings as errors, 280 tests, the script parse, and `Verify-Console.ps1`, whose line read "settings-refusal check skipped: this terminal is elevated", "a running program stopped and quarantined" and "a large deceptive file renamed where it is". It is a development-console run on a build machine, not evidence of the installed service. The run was made before this page and the README were committed, and neither is built or tested by the workflow |

**Do the newly inspected types raise false alarms?** `0xBARRA scan`, which only reads, was run over `C:\Program Files`, `C:\Program Files (x86)`, `C:\Windows\System32`, the NuGet package cache and the VS Code extensions folder, once with the build from before this work and once with the new one. A scan stops at 20,000 files per folder, and the workstation's software has changed since 26 November, so these counts stand beside that day's measurement in section 4 and do not replace it.

| Build | Files walked | Of an inspectable type | Flagged | Block-level |
| --- | --- | --- | --- | --- |
| Before this work | 81,525 | 19,713 | 3 | 0 |
| After | 81,525 | 19,755 | 3 | 0 |

The 42 more files are all in `System32`, the management console files and the other types that are now inspected, and none of them was flagged. The same three files were flagged by both builds, all as suspicious: a Node.js installer batch file and a PowerShell script that download and run code, and a PowerShell module script that starts PowerShell with an encoded command.

## Version 5.0.0 · 2026-11-29

The same executable was installed on three isolated VirtualBox guests: Windows 11, Windows Server 2022 and Windows 10. Its SHA-256 is `526C18B85F1BFFD03EB3E83CA52F06206447914BFC020CFF8AE1535B482D651F`, and it is the file published as release v5.0.0. Each guest has one virtual CPU, 4 GB RAM, no network adapter and Microsoft Defender active, and is not domain joined. A temporary snapshot was taken before each run and restored afterwards, so each guest was left as it was found.

The runs are reproducible: `tests/acceptance/Accept.ps1` runs elevated inside the guest, and `tests/acceptance/Run-Acceptance.ps1` drives it from the host, exactly as both are in the repository. The three commands, run one after another on the workstation:

```text
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win11-QA      -Executable artifacts\win-x64\0xBARRA.exe -ConsentArrow Right -BootSeconds 240
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Server2022-QA -Executable artifacts\win-x64\0xBARRA.exe -ConsentArrow Left  -BootSeconds 200
./tests/acceptance/Run-Acceptance.ps1 -Vm Barra-Win10-QA      -Executable artifacts\win-x64\0xBARRA.exe -ConsentArrow Left  -BootSeconds 200
```

`-ConsentArrow` is the side the Yes button of the elevation prompt is on: right on the Arabic Windows 11 guest, left on the two English ones. The guests have no network, so their clocks are not synchronised, and the times in the evidence files disagree with each other and with the host. Every sample was inert: a text file with a deceptive name, a copy of a Windows system tool, or a shortcut whose command only exits. The one unsigned program was the 0xBARRA executable itself, and the running programs were copies of `ping.exe`. No malware was used.

### 1. Installed on an isolated Windows 11 VM

Environment: Windows 11 Pro build 26200, Defender real-time and tamper protection on. Output: [evidence/vm-acceptance-windows11.txt](evidence/vm-acceptance-windows11.txt). The notification: [evidence/notification-windows11.png](evidence/notification-windows11.png).

**Result: 89 checks passed, none failed**, in one run on one guest: the full acceptance (65 checks), a guest restart and the checks after boot (10), then reinstalling, the `.cmd` wrappers, repair, an install as SYSTEM, the one-line installer and full removal (14).

| Area | What was observed |
| --- | --- |
| One-line installer, offline | `setup.ps1` from the repository was run against the release executable on the disc, since the guest has no network. Without a YES and non-interactive it installed nothing and left no folder. With a wrong `-Sha256` it refused and left nothing. In its scripted one-line form, `& ([scriptblock]::Create(...)) -Executable ... -Sha256 ... -ConfirmChange`, it checked the hash, installed in 82 seconds, the service came up online in Basic and audit, the tray agent was registered, and its download folder was gone. Run again over the installed copy it refused, said how to upgrade, and the service stayed online |
| Running program is stopped | A copy of `ping.exe` under a deceptive name was started from Downloads before the shield reached it. The shield ended it one second later, quarantined the file, and journaled `terminated` and `quarantine`. The dashboard listed it as `stopped`. A second copy of `ping.exe` under an ordinary name, running from a folder the shield does not watch, kept running |
| Running program with `-LeaveRunning` | With stopping turned off, the same program was journaled as `in-use`, status went `degraded`, the file stayed while it ran, and it was quarantined half a second after the script ended the process |
| Fleet view | `Fleet.ps1` returned one row for this computer that matched the service's own status, listed all 12 held files, refused to change settings without `-ConfirmChange`, and with it reported `changed` once the service followed. Over PowerShell remoting on the loopback it returned the same row |
| Settings from the dashboard | As administrator, `tui --snapshot --view protection --keys "left enter y"` changed the profile from strict to balanced. The settings file kept its watch folder, process review, interval and stopping, and the service followed in 2.6 seconds |
| Standard user's dashboard | The home menu listed only My files, Scan a folder and Help. The Protection and Hardening pages said they need an administrator, the same save keys saved nothing, and the settings file was byte-identical afterwards |
| Tray agent | The installer registered it in the machine Run key and started it at once for the signed-in user, in that user's session with a limited token, not elevated. After the restart it was running again and Windows had registered its tray icon. `Set-Notifications.ps1 -State Off` removed the registration and ended the agent, `-State On` restored both, and `Install.ps1 -Notifications Off` left neither |
| Notification | With the dashboard closed, a deceptive file written to Downloads was quarantined in 1.3 seconds and Windows showed "delivery-note.pdf.exe was quarantined. Taken from Downloads. Name ends in .pdf.exe. Ask an administrator if you need it back." |
| Whose file names | Three files were quarantined: one in the administrator's Downloads, one in the standard user's Downloads, one on the Public Desktop. The standard user's dashboard listed their own file and the Public Desktop one, did not list the administrator's, and showed no path. The elevated administrator's dashboard listed all three |
| Quarantine from the dashboard | As administrator, `tui --snapshot --view quarantine --keys "enter y"` restored the selected held file: it was back at its path, its receipt read `restored`, and the shield left it alone. The same keys as the standard user changed nothing, and the frame asked for an administrator |
| Reinstall and removal | After an uninstall, `Install.cmd` over the kept folder came back with the same profile, shield mode and 19 held files. `Remove.ps1 -RemoveData` deleted the folder. `Install.ps1` run from the installed folder re-registered that copy |
| Install as SYSTEM | Run by a scheduled task as SYSTEM, the way a deployment tool does, `Install.ps1` finished in 26 seconds with exit code 0. The tray agent it started ran as the signed-in user, not as SYSTEM and not elevated |
| Standard user | Could run the agent's poll and every dashboard view, and could not list quarantine. Under enforced AppLocker the agent and the dashboard still started |
| Shortcut made by Windows | A `.lnk` created through the Windows shell, pointing at PowerShell with a hidden window and an encoded command that only exits, was quarantined by 0xBARRA at block level (score 90) |
| Extracted bundle | After `--extract`, only SYSTEM, administrators and the account that extracted it could write to the bundle folder |
| `Install.cmd`, `Uninstall.cmd` | Answering anything but YES installed nothing. YES installed and started the service. `Uninstall.cmd` removed the service and the tray registration and kept the folder |
| Install | `Install.ps1` refused without `-ConfirmChange`, then installed in 83 seconds, most of it the first start on a freshly booted guest while Defender scanned the new runtime files. Service runs as LocalSystem, automatic start, restart actions set. State directory readable by SYSTEM and Administrators only |
| Coverage | 9 folders watched at start. A new user's profile was picked up within a second, making 13. A folder added with `-WatchFolder` was watched 17 seconds later and a deceptive file in it was quarantined, and a folder inside Windows was refused |
| Audit | A deceptive file was recorded in the journal and left in place |
| Enforce | The file recorded during audit was taken as soon as enforcement was switched on. New deceptive files were quarantined about one second after arriving: in the administrator's Downloads, in another user's Downloads, on the Public Desktop, and when written by the standard user |
| Detection types | A Windows program under a `.jpg` name, and an internet-marked unsigned file, were quarantined. An internet-marked Microsoft-signed file and ordinary `.exe`, `.txt` and `.cmd` files were kept |
| Evasion | A file behind a junction was not touched. A folder moved into Downloads was swept. A Downloads folder that was renamed away and recreated was protected again |
| Quarantine | Receipts carried the right findings. A standard user could read status and could not list or read quarantine. Restore returned the file, kept its Mark of the Web, and the running shield left the restored file alone |
| Event log | Each quarantine wrote a warning to the Application log with no file path in it |
| Robustness | Malformed pipe frames from a standard user did not stop or restart the service. Invalid settings were ignored and the previous ones stayed active. Killing the service process: Windows restarted it in 6 seconds and enforcement resumed |
| Signed feed | A staged feed verified. In Balanced, a file whose hash was listed was quarantined under an ordinary name, and a merely suspicious file was recorded but kept. A tampered feed was rejected and re-staging recovered |
| Firewall | Apply created one outbound block rule, the service read it back as present, and Restore removed it. A batch with a 210-second indicator was removed by the service itself at expiry |
| Hardening, Audit | 6 registry values, 9 ASR rules in audit and AppLocker Exe, Msi and Script rules in AuditOnly. The standard user could still run an unsigned program from a user-writable folder, and AppLocker logged event 8003 for it. Restore returned registry, ASR and AppLocker to the exact baseline |
| Hardening, Enforce | 7 registry values, 9 ASR rules in block and AppLocker rules enabled. Windows refused the same unsigned program for the standard user with "This program is blocked by group policy" and logged event 8004. Windows programs, the 0xBARRA CLI and the administrator still worked. The standard user's PowerShell ran in ConstrainedLanguage mode. Windows Script Host refused to run a script. Restore returned the exact baseline and the program ran again |
| Reboot | The service was running by itself after the reboot, settings and quarantine were intact, and a new deceptive file was quarantined in 1.5 seconds |
| Remove | `Remove.ps1` unregistered the service, removed the tray registration, ended the running agent and kept the state directory |

**Measured, not pass or fail:**

- *The race.* A deceptive program started in the same instant it was written did run, and the file was removed 0.8 seconds later. That sample exits by itself at once, so the shield did not have to end it. Started three seconds after being written, it was already gone. This is the known limit of a watcher. A program that is still running when the shield arrives is ended, and enforced AppLocker stops it from starting at all.
- *Service cost* after the whole run: 5.3 seconds of CPU, 84 MB working set, 14 threads.
- *Status poll.* Every poll by the agent and the dashboard, as administrator and as a standard user, answered on the first try inside its 900 ms limit.

### 2. Installed on an isolated Windows Server 2022 VM

Environment: Windows Server 2022 Standard Evaluation with Desktop Experience, build 20348. Output: [evidence/vm-acceptance-server2022.txt](evidence/vm-acceptance-server2022.txt). The notification: [evidence/notification-server2022.png](evidence/notification-server2022.png).

**Result: 88 checks passed, none failed, and two could not be made.** Everything else in the Windows 11 table held on the server too, including the four one-line installer checks. What differs:

| Area | What was observed |
| --- | --- |
| Fleet view over remoting | NOT RUN on this guest. The check needs a plain remoting session to the loopback, and Windows Server refused that for the local administrator account with "Access is denied", before `Fleet.ps1` was involved. The fleet view of the computer itself passed |
| Notifications default | `Install.ps1`, `Install.cmd` and the install as SYSTEM left the tray agent unregistered and not running, as designed for a server |
| Agent when turned on | `Set-Notifications.ps1 -State On` registered it and started it at once in the signed-in session, not elevated. After the restart it ran again and the quarantine notification named the file |
| Tray icon registration | NOT RUN on this guest. The script reads a list of tray icons that Windows 11 keeps and this Windows does not. The icon is in the tray in the screenshot |
| Hardening | AppLocker and the nine ASR rules applied and enforced. A standard user was refused an unsigned program with "blocked by group policy", and Restore returned the exact baseline |
| Speed | Install took 9 seconds, the one-line installer 22 seconds and the install as SYSTEM 9 seconds. A quarantine took about one second, the running program was ended and taken in one second, a killed service was back in 5.4 seconds, and the service was up 9 seconds after boot. It used 1.6 seconds of CPU and 69 MB after the whole run |

Not covered by this server run: a domain-joined server, Server Core, Remote Desktop Services with several users signed in, server roles with their own service accounts, and `-WatchFolder` on a real share or upload folder (it was tested on a local folder).

A Windows Server difference the acceptance script had to learn, not a product defect: an administrator's ordinary session may not shut the computer down, so the script restarts the guest itself from its elevated process.

### 3. Installed on an isolated Windows 10 VM

Environment: Windows 10 Enterprise Evaluation, build 19045 (version 22H2). Output: [evidence/vm-acceptance-windows10.txt](evidence/vm-acceptance-windows10.txt). The notification: [evidence/notification-windows10.png](evidence/notification-windows10.png).

The guest's evaluation licence has expired. Windows then shuts the computer down about an hour after each boot, and the run fits inside that. It changes nothing the checks look at, and it is one more way this guest is not a licensed office PC.

**Result: 88 checks passed, none failed, and one could not be made.** Everything else in the Windows 11 table held here too, including the fleet view over remoting and the four one-line installer checks. What differs:

| Area | What was observed |
| --- | --- |
| Tray icon registration | NOT RUN on this guest, for the same reason as on the server. The icon is in the tray in the screenshot |
| Notification | Windows 10 showed the same text in its own style, a dark banner above the clock |
| Running program | Ended by the shield and quarantined 0.8 seconds after it was started, and the bystander kept running. With `-LeaveRunning` it was taken half a second after it exited |
| Hardening | AppLocker and the nine ASR rules applied on Enterprise. A standard user was refused an unsigned program with "blocked by group policy", their PowerShell ran in ConstrainedLanguage mode, and Restore returned the exact baseline both times |
| Speed | Install took 15 seconds, the one-line installer 23 seconds and the install as SYSTEM 13 seconds. A new profile was picked up in 7 seconds, a quarantine took about one second, and a killed service was back in 5.5 seconds |
| After the restart | The service started 11 seconds after boot, settings and 17 held files were intact, and a new deceptive file was taken in one second |
| Service cost | 1.5 seconds of CPU, 69 MB working set, 13 threads after the whole run |

Not covered by this run: Windows 10 Pro and Home, an LTSC release, and Windows 10 version 1809, the oldest build the scripts accept. Whether AppLocker enforces on Pro and Home the way it did here on Enterprise was not tried.

Two earlier builds were run on all three guests on 2026-11-28. `DA6744921C16…`, before the dashboard was reworked, passed 83 of 83 on Windows 11 and 82 of 82 on the other two. `D7463630…`, the build merged as 5.0.0 before the one-line installer existed, passed 85, 84 and 84 with no failure. The code under `src` has not changed since `D7463630…`: the build above differs in the documents it carries and in the line endings of seven scripts. Those logs are not in the repository. The figures on this page are from the release build only.

### 4. On the development workstation

Environment: Windows 11 Pro build 26300, .NET SDK 10.0.300, non-elevated. No service was registered and no policy, firewall rule or Defender setting was changed.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore -warnaserror` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 240 cases, none skipped. Two of them start a real program from a temporary folder: one to prove it is ended and taken while a second copy under another name keeps running, one to prove the in-use handling when stopping is off |
| `packaging/Verify-Console.ps1` | PASS. The real service executable against a temporary folder: status, the status file, malformed frames, quarantine, restore with allowlist, journal, scan, the dashboard naming detections without a path, its search, opening Protection with the arrow keys, saving a setting from it, a terminal without administrator rights not being offered the settings, a restore from the dashboard with its yes or no, a running program ended and quarantined, and the agent's poll with the service up and stopped |
| `packaging/Publish-Executable.ps1` then `Verify-Executable.ps1` | PASS on the executable the VMs ran. Single-file build of 105.9 MB, 449 bundle checksums, extraction into a folder other users cannot write, overwrite refusal, packaged service and packaged agent over IPC. Unsigned |
| `packaging/Setup.ps1`, non-elevated, nothing installed | Piped into `Invoke-Expression` it refused with "Run this from an elevated PowerShell" and left the session as it was: no variables, the same error preference, the window still open. `-DownloadOnly` against GitHub got 404, because the repository is private, said that nothing was installed, and left no folder. `-DownloadOnly -Executable` with the right hash kept the checked copy, with a wrong hash it refused and left no folder |
| `setup.ps1` download path, against a local copy of a release | A modified copy of the script, with only its repository address changed to `http://127.0.0.1:8765`, against Python's `http.server` serving the release layout: the release executable and a `SHA256SUMS.txt`. With `-DownloadOnly` it downloaded the latest and a named release, checked the hash and kept the file. With a tampered `SHA256SUMS.txt` it refused, with a release that does not exist it reported the 404, and neither left a folder. Fetched with `irm` and piped into `iex` it ran and stopped at the administrator check, and the scripted form fetched with `irm` downloaded and checked. This exercises the download code, not GitHub |
| Dashboard screenshots | Taken from real Windows Terminal windows: the development console with `--state C:\BarraDemo`, three inert text samples under deceptive names, a running copy of `ping.exe` that the shield ended, and `tui --snapshot` for each page. The folder was deleted afterwards. They are in `docs/assets/screenshots` and show the development console, not the installed service |
| `packaging/Fleet.ps1` on the workstation, where nothing is installed | Reported the computer as `not installed` and an unknown host as `unreachable`, and refused the Settings action without `-ConfirmChange` and without `-ShieldMode` |
| `0xBARRA-notify.exe --dev --check` | PASS on 2026-11-27, not rerun on this build. Exit 0: the workstation's shell accepted the tray icon. A notification was sent there too, and it was not seen. Why was not established, so the visual proof is the VM screenshots only |
| `packaging/Harden.ps1 -Action Preview -Mode Enforce` | PASS as a read-only preview on 2026-11-26, not rerun on this build |

The two measurements below were made on 2026-11-26 with that day's build. They were not repeated on this one, so the counts are that build's. Since then the reading of shortcut arguments was widened (see the defects below), which can only flag more, and the stopping of running programs was added, which neither measurement exercised.

**False positives.** `0xBARRA scan` over `C:\Program Files`, `C:\Program Files (x86)`, `C:\Windows\System32`, the NuGet package cache, the PowerShell modules folder and the VS Code extensions folder. It walked 81,668 files, 19,452 of an inspectable type.

| Rules | Flagged | Block-level |
| --- | --- | --- |
| As first written | 40 | 0 |
| After narrowing three rules | 2 | 0 |

The 40 were web JavaScript files scored as script-host loaders, and libraries such as `Windows.Data.Pdf.dll` scored as double extensions. The remaining 2 are a Node.js installer batch file and a PowerShell script that each really do download and run code. Both score as suspicious, which Balanced records and Strict would quarantine.

**Load.** In the development console, 6,000 files were written into 40 folders in 4 seconds, 100 of them with deceptive names. All 100 were quarantined, the last one 104 seconds after the burst started. The service used 5.1 seconds of CPU and peaked at 75 MB. All 5,900 ordinary files were left in place.

### 5. Terminal dashboard and live alerts · 2026-11-27

The dashboard (`0xBARRA tui`, `0xBARRA open`) gained an Alerts view, a notification banner, summary cards, coloured posture ratings and an optional bell. Alerts come from comparing one status snapshot with the next inside the dashboard (`Barra.Core/Alerts.cs`). They carry counts only, never a path, and exist only while the dashboard is open. The service, the pipe protocol and the installer did not change.

Environment: the development workstation above, non-elevated, the development console service against a new temporary state folder that was deleted afterwards. Samples were inert text files with deceptive names.

| Command or check | Result |
| --- | --- |
| `dotnet restore 0xBARRA.sln --locked-mode` | PASS |
| `dotnet build 0xBARRA.sln --no-restore -warnaserror` | PASS, zero warnings |
| `dotnet test 0xBARRA.sln --no-build` | PASS, 175 cases, 28 of them new for alerts and posture ratings |
| `packaging/Verify-Console.ps1` | PASS |
| `0xBARRA --dev tui` in a 120-column terminal | Observed: "suspicious file recorded" under balanced, "file quarantined" after switching to strict, "Profile changed", "Shield switched to audit", and "Lost contact with the service" when the console process was stopped. The banner showed each alert, and the Alerts entry showed the unread count |
| `0xBARRA --dev tui --snapshot --view policies` / `shield` / `alerts` at 80 columns | Rendered the narrow layout. An unknown view name exits 2 |

The dashboard was rebuilt twice after that, and the table above describes neither of the later versions. The one in this build opens on a menu moved with the arrow keys, with a line saying what needs doing next. An administrator gets Detections, Quarantine, Protection, Hardening, Scan a folder and More. Anyone else gets My files, Scan a folder and Help. Protection saves the profile, the shield mode and what happens to a running program. Hardening starts `admin\Harden.ps1` in its own window.

What was run of it: its key handling through scripted keys (`tui --snapshot --keys`) on the workstation and against the installed service in the three VMs, as an administrator and as a standard user (sections 1 to 3): the home menu, six views opened by the names they had before (`overview`, `detections`, `quarantine`, `alerts`, `policies`, `shield`), restore from Quarantine, a settings change saved from Protection, and a standard user being offered neither.

NOT RUN:

- A person pressing keys in the interactive dashboard on the installed product, and its live alerts there.
- The Hardening page. Nothing started `Harden.ps1` from the dashboard, on a VM or on the workstation. That includes Restore, which was changed after review to pass the snapshot id that `Harden.ps1` requires. The script itself is covered by the hardening checks in sections 1 to 3, started from PowerShell.
- The Scan page on the installed product. In the development console on the workstation it scanned a folder of inert samples for the screenshot and flagged two of four.
- Stepping through Basic on the Protection page, which was changed after review to give enforcement back when another profile is chosen. It has no test.
- `--state` being refused without `--dev`, beyond one try by hand on the workstation.
- The bell's taskbar flash, which depends on the terminal's own setting.

## Defects found and fixed in 5.0.0

Found on 2026-11-29 while adding the one-line installer.

| Defect | Effect |
| --- | --- |
| The new acceptance check for a wrong hash looked for the refusal in the last 600 characters of the output | The first Windows 11 run of this build reported 88 passed and 1 failed although `setup.ps1` had refused the file and installed nothing: the banner printed after the error pushed the message out of that window. A defect in the test, not the product. The three refusal checks now search all of the output, and the runs above are the second, complete runs of the same executable |

Found on 2026-11-28 while adding the stopping of running programs, the fleet script and the menu dashboard. Each was fixed before the VM runs above.

| Defect | Effect |
| --- | --- |
| A flagged program that was running was reported and left running until someone closed it | The shield now ends it and takes the file, unless an administrator turned that off. Proven with a real running program in a unit test and in the VM runs above |
| The first version of the stopper compared only the image path, opened whatever path the process reported, and looked each process up twice by its number | Review found three ways to the wrong target: a process running from a network path would have made the service open that path as LocalSystem, a process number reused between the two lookups could have ended an unrelated program, and a different file at the same path would have counted as the same one. A process is now matched by the file's identity on its volume and by its SHA-256, only local volumes are opened, one handle is held from the comparison to the end, and processes of the system accounts are never ended |
| A flagged file that Windows refused to delete was treated as in use and tried again without end, whether or not a program was running from it | Each try copies the whole file, so one file locked for another reason would have cost disk and CPU for as long as the service ran. Found by review. A file with a running program is still never given up on. Any other refusal is tried for about an hour and then counted as skipped (listed under known and not fixed) |
| `Fleet.ps1 -Action Quarantine` returned one row for a computer with twelve held files | Windows PowerShell 5.1 hands a JSON array over as one object. Found by the first VM run of the fleet check |
| `Fleet.ps1` asked the service for its status over the pipe, and the pipe refuses network logons by design | Over PowerShell remoting every computer answered "Access to the local service is denied". The service now writes its status to a file only administrators can read, and the fleet script reads that |
| `Fleet.ps1 -Action Settings` wrote a whole new settings file | A computer's own watch folders were dropped, and leaving out `-ShieldMode` set the shield to audit. It now changes only what was asked for and requires both the profile and the shield mode |
| The dashboard's Hardening page started Restore without the snapshot id `Harden.ps1` requires | Restore from the dashboard could not have worked. Found by review. It now reads the id of the applied snapshot, or says there is nothing to restore. NOT RUN since (section 5) |
| On the Protection page, passing over Basic turned enforcement off and choosing another profile did not turn it back on | An administrator browsing the profiles could have saved audit mode without meaning to. Found by review. No test covers the fix |
| `tui --state DIRECTORY` worked on an installed copy | It made the dashboard treat any terminal as able to manage quarantine and settings in a folder of the caller's choosing. Windows permissions still decided what could be read or written, so nothing was exposed. It is now refused without `--dev` |

A host event, not a product defect: during one Windows 11 run VirtualBox stopped the guest with a guru meditation while it was restarting. The snapshot was restored and the run repeated from the start. The figures in section 1 are from that complete run.

Found on 2026-11-27 and 28 while adding named notifications, the first new dashboard and the reinstall path. Each was fixed before the VM runs above.

| Defect | Effect |
| --- | --- |
| A flagged program that was running was counted as skipped and not looked at again | A known-bad program stayed on disk for good. It was first made to be journaled as `in-use`, reported to its owner and quarantined when the program exits. That is now what happens only with stopping turned off (see above) |
| `Install.ps1` refused any existing folder, and `Remove.ps1` keeps the folder | Reinstalling after an uninstall always failed until someone deleted the folder by hand. The installer now reuses the kept state, and `Remove.ps1 -RemoveData` deletes it on request |
| The tray agent started only at the next sign-in | Whoever installed saw nothing. It now starts at once for the signed-in user, with that user's rights, also when the installer runs as SYSTEM |
| The installer's "other accounts can write" test counted CREATOR OWNER, which is on every folder under Program Files | Repairing from the installed folder would have been refused. Found by review before the VM run, which then passed |
| A notification's text could exceed the 255 characters Windows shows | A long file name with a long reason was cut mid-sentence. Found by a unit test. The reason now gives way |
| The agent kept one slot for the service's reply | Two replies arriving before the first was handled would have lost the detections in one of them. They are queued now |
| The quarantine view formatted dates with the regional calendar | Under an Arabic regional format a held file's date would have shown a Hijri month and day |
| The acceptance script proved the restart by comparing the boot time with a clock reading | The guest's clock had drifted, and a real restart was reported as none. One false failure in one run. It now compares the boot itself |

Found on 2026-11-27 while writing the acceptance script and the tray agent.

| Defect | Effect |
| --- | --- |
| A shortcut stores each string behind a 16-bit length, and the script rules read that length as a character. Lengths of 38, 59 and 124 are `&`, `;` and `|`, where the rules stop | A shortcut to PowerShell with a hidden window was scored clean when its argument text had one of those lengths. Reproduced with a shortcut made by Windows. The arguments are now also read by structure, with a test for each length |
| `--extract` made the bundle folder with inherited permissions. Under `C:\` that lets every signed-in user write | A standard user could change `Install.ps1` or a program before an administrator ran it elevated. The folder is now created without inheritance, and `Install.ps1` refuses a bundle that other accounts can change |
| `Install.cmd` and `Uninstall.cmd` tested for an administrator with `net session` | On a computer with the Server service stopped, an elevated administrator was told to run as administrator. They now ask `fltmc` |
| `Install.cmd` said "Nothing else was changed" after any failure, and `Uninstall.cmd` ignored the result of `Remove.ps1` | Untrue after a failure that came once the files were copied, and a failed removal ended with exit code 0. Both now report what happened |
| `Remove.ps1` opened a lock file in the state folder before anything else | With the state folder deleted by hand, the service could no longer be removed by the product's own scripts |
| The notification used the red error icon | A successful quarantine looked like a failure. Seen in the first VM screenshot. It is now a warning sign |
| A self-contained tray agent in its own folder carried a third copy of the .NET runtime | 77 MB more in the bundle. It is installed next to the CLI and shares that runtime |

Known and not fixed:

- Stopping has edges. The shield ends a process whose own program file is the flagged one. A flagged file that another program has loaded as a library is not ended: it is reported as in use and taken when that program closes. The whole process tree is ended, so anything the flagged program started goes with it, including an elevated child. A program that was started somewhere else and then moved, while running, into a watched folder was not ended either: the shield did not match the process to the file, reported it as in use, and would take it when it exits. Seen once on the workstation, in the development console, while taking the screenshots, with a copy of `ping.exe`. Why was not established. The likely cause is that the process's image path still names the folder it started from.
- Stopping follows the verdict on the file, so a false positive now costs a running program and not only a file. Renaming a running program's file to a deceptive name inside a watched folder gets it ended. Under Strict, an unsigned download that is already running is ended mid-run.
- `tui --snapshot --keys` presses the keys for real. It is a test hook, and as an administrator it can save settings, start hardening or delete a held file exactly as the interactive dashboard can.
- The dashboard starts `Harden.ps1` in its own window and never reads the result. What happened is in that window and in `0xBARRA.exe policies verify`.
- The Protection page saves what it showed when it was opened. A change made by a script in between is overwritten, and saving Basic turns process review off.
- With several users signed in at once, the installer starts the tray agent through one scheduled task for the Users group. Whether Windows starts it in every session or only one was not tested. The others get it at their next sign-in either way.
- A flagged file that Windows will not delete although no program is running from it is tried for about an hour and then counted as skipped.
- Detections are kept in memory and go back only to the last service start. The journal is the lasting record, and only administrators read it.
- `Fleet.ps1` is a script, not a server. It asks each computer over PowerShell remoting when it is run, and nothing is stored centrally: no history, no alert when a computer stops answering, and no view for anyone without remoting rights on every computer.

Found by the 2026-11-26 VM run. None of these was reachable by a unit test.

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
| Windows Server 2019, Windows 10 version 1809, and Windows 10 Pro and Home. The code and scripts accept build 17763 and later. What the acceptance ran: Windows 11 Pro 26200, Server 2022 with Desktop Experience, and Windows 10 Enterprise 19045. Windows Server 2025 was used in the domain lab only, which is not the acceptance | NOT RUN |
| A physical computer under test. The owner's laptop was looked at with 5.0.0 on it, and again after he upgraded it to 5.1.0 himself. Neither is a test: "A physical computer, observed" | NOT RUN |
| An MDM-managed computer, a Windows 10 or Windows 11 client joined to a domain, and a domain whose own Group Policy sets what `Harden.ps1` sets. A member server, a domain controller and `-AllowManaged` were run in the domain lab, as SYSTEM | NOT RUN |
| The tray agent in the session of a standard user who signs in at the console, several users signed in at once, and Do Not Disturb. It was observed in one administrator's session on each guest. What a standard user is shown was checked through the dashboard, started as that user, not through their own tray icon | NOT RUN |
| A person using the interactive dashboard and the tray menu (Open dashboard, Pause, Exit) on the installed product. Keys were scripted, and the notification was photographed | NOT RUN |
| The dashboard's Hardening page, its Scan page beyond being drawn, and the Basic step on its Protection page (section 5) | NOT RUN |
| The "stopped and quarantined" and "still running" notifications on screen. Both states were observed in status, the journal and the detection list. Only the plain quarantine notification was photographed | NOT RUN |
| `Fleet.ps1` against more than one other computer at once, and against computers that are not in a domain. Between two domain computers it was run in the domain lab, with `-ListPath`, `-Credential`, `-Action Journal` and `-Action Restore` | NOT RUN |
| Stopping a flagged program of a second user who is signed in at the console. A standard user's programs, one of them with a child process, were stopped in the domain lab, where that user was started by a scheduled task and was not signed in at the console. A program whose file is renamed while it runs is not ended, which is a known limit and not an untried case | NOT RUN |
| A browser download that a person completes: a program type that the browser asks about first, a browser other than Microsoft Edge, and a Windows client. Four downloads that Edge completed by itself were run in the domain lab | NOT RUN |
| A OneDrive client with an account: redirected Desktop and Documents folders that sync, and cloud placeholder files. Only a folder with a OneDrive name was run in the domain lab | NOT RUN |
| Defender ASR rules actually blocking a behaviour. Their configured action was read back, and events 1121 and 1122 were not triggered | NOT RUN |
| More than two user profiles, and an Entra ID account | NOT RUN |
| Days of normal use: false positives on a user's real downloads, and Audit events on a working desktop. The four days on the owner's laptop say little about this, for the reasons given there | NOT RUN |
| The one-line installer downloading from GitHub. The guests have no network. What ran is `setup.ps1` handed the release executable offline in each guest, its 404 message on the workstation while the repository was private, and its download code against a local server (section 4). In the domain lab the script was fetched from GitHub and run with `-ConfirmChange`, and it downloaded the release executable and installed it. The literal line `irm ... \| iex`, with a person reading the prompt and typing YES, has not been run where it could be watched: the owner says that is how he upgraded his laptop to 5.1.0, and only the result was seen | NOT RUN |
| Code signing and release provenance. Builds are unsigned, and the hash `setup.ps1` checks comes from the same release as the executable | NOT RUN |
| CI on anything installed. The workflow has passed since 3 December 2026, and it runs the unit tests and the development console on a build machine. It installs nothing and changes no policy | NOT RUN |
| From the changes after 5.0.0, on an installed service: the order in which waiting files are taken under a flood, and the new double-click types (`.msc`, `.diagcab` and the others) apart from a deceptive web page. They have unit tests only. The others were run in the domain lab | NOT RUN |
| The domain lab's checks done by an administrator at a keyboard. Every script there ran as SYSTEM through the Azure run command | NOT RUN |
| The notification for a renamed large file on screen. The rename, the journal entry and the missing receipt were checked in each guest | NOT RUN |

The 5.0.0 executable used for the VM runs in sections 1 to 3 was built from its source tree before this page, the README and the evidence files were written. After it was built, two files outside the bundle changed and nothing inside it: `tests/acceptance/Accept.ps1` got the refusal-check fix described above, before the three complete runs, and `packaging/Setup.ps1` was rewritten with CRLF line endings, which is how a checkout writes it. The `setup.ps1` the guests ran and the one published with the release are the same bytes, SHA-256 `B9C5C0959B58357634C98BDDDC69F909A1EF6084C679446F07222047C197EF5B`. The documentation is packed into the bundle, so the committed tree builds an executable with a different hash and the same code and scripts. Any later change to the service, the tray agent, the installer or `Harden.ps1` makes these runs out of date until they are repeated.

Independent peer review by a teammate is pending. The code review mentioned above was done by a second automated reviewer, not a person.
