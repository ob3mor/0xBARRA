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
    H[Harden.ps1 · elevated] --> N[AppLocker · Defender ASR · registry policy]
    N -.blocks at launch.-> U
```

Two independent layers protect the computer. The service removes a suspicious file shortly after it arrives. Windows policy, applied once by `Harden.ps1`, refuses to start programs and scripts from user-writable folders at the moment of launch. Either layer keeps working if the other is absent.

## Components

| Component | Responsibility |
| --- | --- |
| `src/Barra.Core` | Everything that can be tested without a service: the file inspector and its script patterns, the quarantine store, handle-based file access, the Authenticode check, signed feed validation, settings and the IPC contracts |
| `src/Barra.Service` | Hosts three workers. `ShieldWorker` watches folders and feeds the shield. `MonitorWorker` re-reads settings, feed, Windows posture and firewall state every few seconds. `PipeWorker` serves the status snapshot |
| `src/Barra.Cli` | `scan`, `quarantine`, `shield log`, status commands and the terminal dashboard. `scan` and the portable dashboard work without the service |
| `packaging` | Elevated scripts: install, settings, feed staging, policy hardening, the firewall transaction, and the publish and verification scripts |
| `tests/Barra.Tests` | Rule and contract tests, plus tests that quarantine and restore real files in a temporary folder |

## How one file is handled

1. A watcher sees a create, rename or write in a watched folder. Only names with a program, script, shortcut, installer or disk-image extension, or a document extension that could hide a program, go further. The path waits 0.8 seconds for writing to settle, and never more than 5 seconds.
2. The shield opens the file without following links and reads its real location back from the handle. A file that resolves outside the watched folder is ignored.
3. It reads up to 256 KB, classifies the file and collects findings. The SHA-256 is computed when a feed or allowlist exists, or once something is flagged. The signature is checked only when its result can change the score.
4. `ShieldPolicy` turns the verdict into an action for the active mode and profile.
5. To quarantine, the shield reopens the file with delete access and no write sharing, copies it into `state\shield\quarantine` while hashing, confirms the hash still matches what was inspected, writes a receipt, and deletes the original through that same handle.

Step 5 never trusts a path twice. The copy, the hash and the deletion all act on one open handle, so replacing the file or a parent folder in between changes nothing.

## State

Everything lives under `%ProgramFiles%\0xBARRA\state`, readable by Administrators and SYSTEM only.

| File | Written by | Purpose |
| --- | --- | --- |
| `settings.json` | `Set-Settings.ps1` | Profile, shield mode, process review mode, interval |
| `intel-current`, `intel\<id>\` | `Stage-Feed.ps1` | The active signed feed, switched by one atomic pointer write |
| `shield\quarantine\<id>.bin` and `.json` | Service | Held file and its receipt |
| `shield\allow.json` | `quarantine restore` | Hashes an administrator restored. If it becomes unreadable it counts as empty |
| `shield\journal.jsonl` | Service | Detections, rotated at 1 MB |
| `firewall.json` | `Firewall.ps1`, service on expiry | The one owned firewall batch |
| `hardening.json` | `Harden.ps1` | Baseline of every policy value that was changed |

## Status pipe

The pipe `0xBARRA.v2` accepts one versioned `status` request and returns one bounded snapshot. Authenticated local users can read it, network logons cannot. It carries counters and settings, never file paths or hashes. Four instances serve in parallel, each exchange has a one-second deadline, and malformed input is dropped without affecting the service. Nothing can be changed through the pipe: every change is an elevated script or an elevated CLI command acting on the protected state directory.

## Keeping the watch honest

A change notification is the only thing that tells the shield a file arrived, so the worker also covers the cases where no useful notification comes.

- **Folder replaced.** Every 15 seconds each watched folder's volume and file identity is compared with the one the watcher opened. A folder that was deleted and recreated, or renamed away and replaced, gets a new watcher and a sweep.
- **Folder moved in.** Moving a whole folder into a watched one raises one event for the folder and none for its files, so a new or renamed directory is swept.
- **Policy changed.** Switching audit to enforce, changing the profile or staging a new feed sweeps the watched folders, so a file that audit only recorded is taken once enforcement is on.
- **Queue full or notifications lost.** The affected folder is marked and swept again when the queue has drained.
- **New user.** Profile folders are re-enumerated on the same 15-second cycle.

A sweep looks at files from the last day, up to eight levels deep and 4000 files per folder. A moved-in folder is swept without the age limit.

## Failure behaviour

- Settings that fail validation are ignored and the last valid settings stay active.
- A feed that fails signature or schema validation contributes no hashes, and status shows `degraded`.
- A file that is still open is retried five times two seconds apart, then three more times 30 seconds apart, then counted as skipped.
- A full quarantine or an unreadable allowlist shows as `degraded` with the reason in `issue`.
- No worker runs any work inside service start, because Windows allows a service 30 seconds to report that it started.
- An unexpected error in one pass of a worker is logged and the next pass runs. If the status pipe cannot be created, for example because another process took its name, the shield keeps running and the pipe is retried.
- If the service process dies, Windows restarts it after 5 seconds. Policy hardening does not depend on the service.
