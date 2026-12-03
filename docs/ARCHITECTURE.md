# Architecture

```mermaid
flowchart LR
    U[File arrives in a user folder] --> W[Folder watchers]
    W --> I[Static inspector]
    F[Signed local feed] --> I
    I -->|clean| L[Left in place]
    I -->|flagged, audit| J[Admin-only journal]
    I -->|flagged, enforce| Q[Admin-only quarantine]
    Q --> R[quarantine restore]
    subgraph Service [Windows service · LocalSystem]
        W
        I
        M[Monitor: settings, feed, posture, firewall expiry]
    end
    M --> P[Read-only named pipe]
    P --> C[CLI and dashboard]
    P --> T[Tray agent · each signed-in user]
    T --> O[Windows notification]
    H[Harden.ps1 · elevated] --> N[AppLocker · Defender ASR · registry policy]
    N -.blocks at launch.-> U
```

Two independent layers protect the computer. The service removes a suspicious file shortly after it arrives. Windows policy, applied once by `Harden.ps1`, refuses to start programs and scripts from user-writable folders at the moment of launch. Either layer keeps working if the other is absent.

## Components

| Component | Responsibility |
| --- | --- |
| `src/Barra.Core` | Everything that can be tested without a service: the file inspector and its script patterns, the quarantine store, handle-based file access, the Authenticode check, signed feed validation, settings, the IPC contracts and the status client, and the rules that turn two snapshots into alerts and notifications |
| `src/Barra.Service` | Hosts three workers. `ShieldWorker` watches folders and feeds the shield. `MonitorWorker` re-reads settings, feed, Windows posture and firewall state every few seconds. `PipeWorker` serves the status snapshot |
| `src/Barra.Cli` | `scan`, `quarantine`, `shield log`, status commands and the terminal dashboard, which lists the user's detections, says the next step (`Guidance`), and lets an administrator restore or delete held files, save settings (`SettingsStore`) and start `Harden.ps1`. `scan` and the portable dashboard work without the service |
| `src/Barra.Notify` | `0xBARRA-notify.exe`, the tray agent. One per signed-in session, with the user's rights. It polls the status pipe every five seconds and shows a Windows notification when the shield takes a file. Plain Win32, so it ships no desktop framework, and it is installed next to the CLI so the two share one .NET runtime |
| `packaging` | Elevated scripts: install, settings, notifications, feed staging, policy hardening, the firewall transaction, `Fleet.ps1` for one view across many computers, and the publish and verification scripts |
| `tests/Barra.Tests` | Rule and contract tests, plus tests that quarantine and restore real files in a temporary folder |

## How one file is handled

1. A watcher sees a create, rename or write in a watched folder. Only names with a program, script, shortcut, installer or disk-image extension, or a document extension that could hide a program, go further. That includes the less common types that start on a double-click: management console files (`.msc`), settings shortcuts (`.settingcontent-ms`), ClickOnce files (`.application`, `.appref-ms`), troubleshooting packs (`.diagcab`) and the Explorer command and search files (`.scf`, `.library-ms`, `.search-ms`, `.searchconnector-ms`). A web page (`.html`, `.htm`) goes further only when its name is deceptive, and is judged by its name alone. The path waits 0.8 seconds for writing to settle, and never more than 5 seconds. When many files wait, the folders take turns and the longest-waiting file of each goes first, so a flood in one folder does not hold back a file in another.
2. The shield opens the file without following links and reads its real location back from the handle. A file that resolves outside the watched folder is ignored.
3. It reads up to 256 KB, classifies the file and collects findings. A file with a document or picture name is read for 4 KB, and for the full 256 KB when it starts the way a program does, because the program header those first bytes point to can lie further in. The SHA-256 is computed when a feed or allowlist exists, or once something is flagged. The signature is checked only when its result can change the score.
4. `ShieldPolicy` turns the verdict into an action for the active mode and profile.
5. To quarantine, the shield reopens the file with delete access and no write sharing, copies it into `state\shield\quarantine` while hashing, confirms the hash still matches what was inspected, writes a receipt, and deletes the original through that same handle.

Step 5 never trusts a path twice. The copy, the hash and the deletion all act on one open handle, so replacing the file or a parent folder in between changes nothing.

Two cases end differently. A file over 256 MB is not copied. If its verdict includes a deceptive name (`double-extension`, `padded-extension` or `bidi-override`), the shield opens it again without following links, checks that it is still the inspected file, in the same place and of the same size, and renames it through that handle to `name.0xBARRA-blocked`. The rename passes Windows a bare name and no folder, so the file cannot leave the folder it is in, and it never replaces an existing file: if that name is taken, the new name gets a random part, as in `name.3f9c1a2b.0xBARRA-blocked`. It is journaled as `renamed`. Any other large file is journaled as `oversize` and left. And when quarantine has no room, the file stays, is journaled once as `quarantine-full`, and is tried again when held items have been deleted or restored.

## State

Everything lives under `%ProgramFiles%\0xBARRA\state`, readable by Administrators and SYSTEM only.

| File | Written by | Purpose |
| --- | --- | --- |
| `settings.json` | `Set-Settings.ps1`, the Protection page | Profile, shield mode, process review mode, interval, extra watch folders, whether running programs are ended |
| `intel-current`, `intel\<id>\` | `Stage-Feed.ps1` | The active signed feed, switched by one atomic pointer write |
| `shield\quarantine\<id>.bin` and `.json` | Service | Held file and its receipt |
| `shield\allow.json` | `quarantine restore` | Hashes an administrator restored. If it becomes unreadable it counts as empty |
| `shield\journal.jsonl` | Service | Detections, rotated at 1 MB |
| `firewall.json` | `Firewall.ps1`, service on expiry | The one owned firewall batch |
| `hardening.json` | `Harden.ps1` | Baseline of every policy value that was changed |
| `status.json` | Service | The current status snapshot, for `Fleet.ps1`. Rewritten when it changes and at least every 30 seconds |

## Status pipe

The pipe `0xBARRA.v2` accepts one versioned `status` request and returns one bounded snapshot. Authenticated local users can read it, network logons cannot. Four instances serve in parallel, each exchange has a one-second deadline, and malformed input is dropped without affecting the service. Nothing can be changed through the pipe: every change is an elevated script or an elevated CLI command acting on the protected state directory.

The snapshot carries counters and settings, the same for every caller, and never a path or a hash. A request may also carry a sequence number, `after`. The reply then lists the detections after it that this caller may see, at most twenty, each with a file name, a folder label, a level and a reason. The service decides who the caller is by asking Windows, and decides who may see an entry from where the file was: the user whose profile folder it was in, everyone for a Public folder, administrators only for a folder added in settings. An elevated administrator sees all. The two new fields are left out of the JSON when unused, so a client or service from before them still understands the other.

## Alerts and notifications

The service does not push anything. The dashboard and the tray agent each poll the snapshot and compare it with the previous one (`AlertFeed`). The dashboard shows every difference while it is open. The agent passes the same differences through `NotificationGate`, which lets far fewer through: a quarantine, the shield or the service no longer protecting, and a rejected feed.

- A burst is reported once, as a count, with at most one notification every ten seconds.
- A service that is silent for under 30 seconds is not reported, because a restart takes a few seconds. At sign-in the service gets two minutes.
- Files already held when the agent starts are not announced.
- Counters restart from zero when the service restarts. That is recognised and raises nothing.

A quarantine notification is built from the detections the service listed for this user, so it names the user's own file, and another user's quarantine raises nothing. Against a service too old to list detections the agent falls back to the computer-wide count.

## Many computers

There is no management server, and the service opens no network connection. `Fleet.ps1` gives an administrator one table for a whole company anyway by asking each computer over Windows PowerShell remoting, which Windows already provides and domains already manage. On each computer it reads `state\status.json` and runs only the installed 0xBARRA programs and scripts with fixed arguments: `quarantine list`, `shield log`, `Set-Settings.ps1`, `quarantine restore`. The status comes from the file because the status pipe refuses every network logon, and a remote management session is one. The pipe stays closed to the network. Who may do that is decided by Windows: an administrator of that computer. Nothing is stored centrally. Each computer keeps its own settings, journal and quarantine.

## Keeping the watch honest

A change notification is the only thing that tells the shield a file arrived, so the worker also covers the cases where no useful notification comes.

- **Folder replaced.** Every 15 seconds each watched folder's volume and file identity is compared with the one the watcher opened. A folder that was deleted and recreated, or renamed away and replaced, gets a new watcher and a sweep.
- **Folder moved in.** Moving a whole folder into a watched one raises one event for the folder and none for its files, so a new or renamed directory is swept.
- **Policy changed.** Switching audit to enforce, changing the profile or staging a new feed sweeps the watched folders, so a file that audit only recorded is taken once enforcement is on.
- **Queue full or notifications lost.** The affected folder is marked and swept again when the queue has drained.
- **New user.** Profile folders are re-enumerated on the same 15-second cycle. That is also when a OneDrive folder that appeared since is found: `Desktop` and `Documents` inside every folder of the profile whose name starts with `OneDrive`, up to eight of them. Where a user's own registry says their folders are is not used, because the user writes that and could aim the shield at any folder.

A sweep looks at files from the last day, up to eight levels deep. It lists at most 50,000 files of a folder and queues at most 4000 of them, so a very large folder is not covered completely by a sweep. Hidden and system files are included: any user can set those attributes on a file of their own. A moved-in folder is swept without the age limit.

## Failure behaviour

- Settings that fail validation are ignored and the last valid settings stay active.
- A feed that fails signature or schema validation contributes no hashes, and status shows `degraded`.
- A file that is still open is retried five times two seconds apart, then three more times 30 seconds apart, then counted as skipped.
- A flagged file that Windows will not delete because a program started from it is running: the shield ends those processes and takes the file in the same pass, journaling `terminated` and `quarantine`. With `-RunningPrograms Leave`, or when a process cannot be ended, the file is never given up either. After the eight looks above it is looked at every five minutes, and each look costs one refused open, not a copy. It is journaled once as `in-use`, listed for its owner as still running, and status is `degraded` until it is taken.
- A full quarantine or an unreadable allowlist shows as `degraded` with the reason in `issue`. Quarantine is full at 1000 held files, and for one user at 250 files from that user's profile folders, so one user cannot use up the room of everyone else. A file that did not fit is journaled once, shown to its owner as recorded, and taken when there is room again. The files that wait are remembered in memory only: after a restart they are found again by the sweep, which covers the last day.
- A watch folder in settings that really is Windows, Program Files or ProgramData, or inside one of them, is not watched, and status is `degraded` with the reason in `issue`. The other folders are watched as usual.
- No worker runs any work inside service start, because Windows allows a service 30 seconds to report that it started.
- An unexpected error in one pass of a worker is logged and the next pass runs. If the status pipe cannot be created, for example because another process took its name, the shield keeps running and the pipe is retried.
- If the service process dies, Windows restarts it after 5 seconds. Policy hardening does not depend on the service.
