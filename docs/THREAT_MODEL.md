# Threat model and privacy

## What it defends against

A standard user receives a file and is about to run it: a download, an email attachment saved to disk, a file copied from a USB drive or extracted from an archive. The goal is that a deceptive or script-loader file is gone before the double-click, and that anything unknown in a user-writable folder cannot start once policy hardening is enforced.

## Trust boundaries

| Party | Trust |
| --- | --- |
| Elevated administrator | Trusted. Controls the installed binaries, the state directory, the signing key enrollment and policy |
| LocalSystem service | Trusted code working on untrusted input, inside folders that standard users control |
| Standard local user | Untrusted. Can create, rename, replace and link anything in their own folders, and can talk to the status pipe |
| File contents, file names, feed files, pipe requests | Untrusted input |

An attacker who is already an administrator or runs in the kernel is outside this boundary. They can stop the service, change policy and read quarantine.

## How the service stays safe in user-controlled folders

A privileged process that moves files out of a folder a user controls is a classic privilege-escalation target. These are the specific defences.

- **Links.** A watched folder that is a junction or symbolic link, or sits behind one, is not watched. Each file is opened without following a link, and its real location is read back from the open handle and must be inside the watched folder. Tested with a real junction.
- **Swap between check and use.** Quarantine copies, hashes and deletes through one handle that excludes writers. The copy must hash to what was inspected or the operation is abandoned.
- **Restore.** Restoring creates a new file only: it never overwrites and does not follow a link at the destination. The destination folder must not be a link, and the created file's real location is verified before any content is written. A failed restore is undone through the handle that created the file, and the allowlist entry is withdrawn. The held copy must still match its receipt.
- **Folder swap.** A user can delete or rename a watched folder and put a new one in its place. The shield compares each folder's identity every 15 seconds and starts watching the replacement.
- **Parsing.** Reads are bounded: 256 KB of content per file, 512 KB per feed, 64 KB per pipe reply. All script patterns use the linear-time regular expression engine, so a crafted file cannot stall the service.
- **Resource limits.** At most 4096 pending files, 24 inspections per quarter second, 1000 held items and 256 MB per item. Work a limit pushes out is counted as skipped and the folder is swept again once the queue drains, so flooding a folder delays inspection but does not cancel it. A full quarantine is reported as a degraded status.
- **Pipe.** Read-only, one request type, one-second deadline, strict JSON with unknown fields rejected. The client checks that the pipe is owned by SYSTEM before trusting a reply. If another process takes the pipe name first, status is unavailable and the shield keeps running.
- **Staying up.** An unexpected error in a worker is logged and the worker continues. If the process is killed, Windows restarts it.

One check is weaker than it could be. A watched folder is accepted when no part of its path is a link at the time it is checked, and its real location is then read from a handle. A user who swaps a parent folder for a link in the instant between those two steps could point the shield at another folder. The effect would be that the shield inspects that folder too.

## What it cannot do

- **It can lose a race.** The shield learns about a file from change notifications and waits about a second for writing to finish. A file launched in that window runs. This was measured on the test VM: a deceptive program started in the same instant it was written ran, and the file was removed one second later. Started three seconds after being written, it was already gone. Enforced AppLocker policy is the control that closes this gap, because it decides at launch.
- **A running program cannot be taken.** Windows does not allow the file behind a running process to be deleted. The shield retries for about two minutes and then counts the file as skipped.
- **It reads, it does not understand.** There is no emulation or sandbox. Malware that looks like an ordinary signed or unremarkable program is not flagged unless its hash is in the signed feed. A legitimate tool that matches a pattern is flagged: restore it.
- **Signatures.** Only embedded signatures are checked, with no revocation check and no network. Catalog-signed files count as unsigned. A stolen but valid certificate counts as trusted.
- **Coverage.** Watched folders are each profile's Downloads, Desktop, Documents, OneDrive Desktop and Documents, local Temp and Startup, plus the Public folders and common Startup. A file saved elsewhere is not inspected. Cloud placeholder files are skipped rather than downloaded.
- **Archives and documents.** Contents of zip files, disk images and Office documents are not opened. The extracted or mounted file is inspected when it lands in a watched folder.
- **Process review** compares the on-disk hash behind a named process image under `state\review-images`. It only counts matches and never terminates a process.

## Feed trust

Feed verification authenticates the exact bytes with a pinned RSA public key, PSS padding and SHA-256. A later package must use the key that was first enrolled. Approving an indicator is an administrator decision, so validate sources independently before signing, and never copy the private signing key to an endpoint. Indicators expire within 90 days of issue.

## Privacy

Nothing leaves the computer. The service opens no network connection and has no update channel.

| Data | Where it is kept | Who can read it |
| --- | --- | --- |
| Counters: inspected, flagged, quarantined, skipped | Memory, sent over the status pipe | Any local user |
| Detection journal: path, SHA-256, size, score, finding codes | `state\shield\journal.jsonl`, at most about 2 MB | Administrators |
| Quarantined file and receipt | `state\shield\quarantine` | Administrators |
| Windows event log entry on quarantine | Application log | Any local user. Contains the level and score only, no path |

Clean files leave no record. Script contents, command lines, process events and network activity are never recorded.
