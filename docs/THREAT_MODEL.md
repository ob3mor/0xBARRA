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

## Installing from GitHub

`setup.ps1`, the one-line installer, trusts GitHub and its TLS certificate. It refuses an executable whose SHA-256 differs from the one in `SHA256SUMS.txt`, but that list comes from the same release, so the check catches a damaged or truncated download, not a release that was replaced on GitHub. Neither the executable nor the scripts are code-signed. An organisation that needs more should download a release once, check it on its own terms, and deploy that copy with `-Executable` and `-Sha256`.

The download goes into a new folder under ProgramData with a random name, created with only SYSTEM and Administrators allowed to write, so a standard user cannot replace the file between the check and the install. The bundle it extracts gets the same protection, and `Install.ps1` refuses a bundle that other accounts can change. The folder is deleted afterwards, also when the install fails.

`irm ... | iex` runs whatever the address returns, with the rights of the elevated PowerShell that runs it. That is true of every installer delivered this way. Read `setup.ps1` first if that matters to you: it is short.

## How the service stays safe in user-controlled folders

A privileged process that moves files out of a folder a user controls is a classic privilege-escalation target. These are the specific defences.

- **Links.** A watched folder that is a junction or symbolic link, or sits behind one, is not watched. Each file is opened without following a link, and its real location is read back from the open handle and must be inside the watched folder. Tested with a real junction.
- **Swap between check and use.** Quarantine copies, hashes and deletes through one handle that excludes writers. The copy must hash to what was inspected or the operation is abandoned.
- **Restore.** Restoring creates a new file only: it never overwrites and does not follow a link at the destination. The destination folder must not be a link, and the created file's real location is verified before any content is written. A failed restore is undone through the handle that created the file, and the allowlist entry is withdrawn. The held copy must still match its receipt.
- **Rename in place.** A deceptive file over 256 MB is not copied: it is renamed where it is. The file is opened again without following a link, and it must be the inspected file, at the same location inside the watched folder and of the same size. The rename goes through that handle and gives Windows a bare file name with no folder, so Windows renames within the folder the handle is in and no path is resolved a second time. Swapping the folder for a link after the open changes nothing, and an existing file is never replaced: when the new name is taken, a random part is added, so nobody can block the rename by putting a file there first. Tested with a real junction. The size is the only check on the content, because a file this large is not hashed. A user who swaps in another file of exactly that size, under the same deceptive name, gets that file renamed, in their own folder.
- **Folder swap.** A user can delete or rename a watched folder and put a new one in its place. The shield compares each folder's identity every 15 seconds and starts watching the replacement.
- **Parsing.** Reads are bounded: 256 KB of content per file, 512 KB per feed, 64 KB per pipe reply. All script patterns use the linear-time regular expression engine, so a crafted file cannot stall the service.
- **Resource limits.** At most 4096 pending files, 24 inspections per quarter second, 1000 held items and 256 MB per item. Work a limit pushes out is counted as skipped and the folder is swept again once the queue drains, so flooding a folder delays inspection but does not cancel it. Waiting files are taken oldest first and the folders take turns, so a flood in one folder does not hold back another. A full quarantine is reported as a degraded status. Files from one user's profile folders may fill 250 of the 1000 places, so a standard user who drops a thousand small deceptive files fills their own share and leaves room for everyone else's. The Public folders have a share of their own. A folder an administrator added in settings has none, and counts only towards the 1000. A flagged file that did not fit stays where it is, is journaled, and is taken once room is made.
- **Watch folders.** `Set-Settings.ps1` refuses Windows, Program Files and ProgramData, and refuses a folder written with a short name or a trailing dot or space, which can spell one of those in a way the text does not show. That is a courtesy to the administrator. The control is in the service: before it watches a folder from settings it reads the folder's real location from an open handle and leaves out one that is a system folder or inside one, wherever this computer keeps them. Only administrators can write the settings, so this guards against a mistake, not against an attacker.
- **Pipe.** Read-only, one request type, one-second deadline, strict JSON with unknown fields rejected. The client checks that the pipe is owned by SYSTEM before trusting a reply. If another process takes the pipe name first, status is unavailable and the shield keeps running.
- **Ending a process.** The service ends processes as LocalSystem, so what it may be aimed at matters. Before anything is ended, the flagged file is opened again without following a link. It must still be inside the watched folder and must still hash to what was inspected. Processes are then matched to the identity of that open file, its volume and file index, and to its SHA-256, never to a name or a path. Only program files on a local disk are opened for that comparison, so the service is never made to sign in to another computer. One handle is held on the process from the first look until it has ended, so it cannot be exchanged for another with the same number. Processes that run as LocalSystem, LocalService or NetworkService are left alone.

  What remains: nothing checks who owns a process, so a user who can give a running program's file a name the shield flags could get that program ended. That would reach another user's program only when it is run out of a folder both can write, such as the Public Desktop, where the same user could already replace the file. By a plain rename this did not happen when it was tried on Windows Server 2025: the renamed program was not matched and not ended, which is the limit described under "What it cannot do". A second name for the same file, a hard link, was not tried, so this stays listed. The processes a flagged program started are ended with it, including a browser or an installer it opened.
- **Who is asking.** When a caller asks for detections, the service has Windows identify the other end of the pipe. It borrows the caller's identity for one token query, at identification level, and opens no file and no registry key while it holds it. A caller that cannot be identified is told nothing by name.
- **Staying up.** An unexpected error in a worker is logged and the worker continues. If the process is killed, Windows restarts it.

## The notification agent

`0xBARRA-notify.exe` is the one part that runs as the signed-in user. Windows starts it at sign-in from the machine-wide Run key, which only administrators can write, out of a Program Files folder that standard users cannot change. It is never elevated: the installer registers it and does not start it.

- **Input.** One thing only: the service's reply, read through the same client code as the dashboard, which trusts a reply only from a pipe owned by SYSTEM. A process that squats the pipe name is ignored.
- **Output.** A tray icon and Windows notifications. A notification names a quarantined file only when the service listed it for this user. The name is chosen by whoever made the file, so control characters and the invisible direction marks used to disguise an extension are stripped before it is shown, and a long name keeps its start and its real ending. The agent writes no file and no registry value, and opens no network connection.
- **What it can start.** The dashboard in its own folder, when the user asks. The path is fixed relative to the agent's executable. Nothing in a snapshot, a file or the registry chooses what runs.
- **If it is killed or exits.** Nothing else changes. A user can close their own agent, and the shield and policy keep working. It is a convenience, not a control.
- **Shared computers.** A user is notified about their own files and about files in the Public folders, and not about another user's. Counters are still the same for every caller. The installer leaves the agent off on Windows Server unless an administrator turns it on, because a server's users rarely expect a tray program.

## The dashboard

The dashboard reads the same reply as the agent. Three parts of it change something, and only on a terminal that runs as administrator:

- **Quarantine** restores or deletes a held file, the way the `quarantine` commands do, by working on the protected state folder directly.
- **Protection** writes `settings.json` through `SettingsStore`: under `admin.lock`, validated, refusing Basic with enforcement or with an unrestored firewall receipt, and keeping the watch folders. These are the rules of `Set-Settings.ps1`.
- **Hardening** starts the installed `admin\Harden.ps1` with a fixed set of arguments. The script path is fixed relative to the state folder, inside the installation that only administrators can write, and `cmd.exe` and `powershell.exe` are started by full path from the system folder. Nothing in a snapshot or a file chooses what runs.

Windows permits all three only to administrators, because of the permissions on the state and installation folders, not because the dashboard hides the pages. Nothing is changed through the pipe, and a standard user's dashboard offers none of them.

One check is weaker than it could be. A watched folder is accepted when no part of its path is a link at the time it is checked, and its real location is then read from a handle. A user who swaps a parent folder for a link in the instant between those two steps could point the shield at another folder. The effect would be that the shield inspects that folder too.

## What it cannot do

- **It can lose a race.** The shield learns about a file from change notifications and waits about a second for writing to finish. A file launched in that window runs. This was measured on the test VM: a deceptive program started in the same instant it was written ran, and the file was removed one second later. Started three seconds after being written, it was already gone. Enforced AppLocker policy is the control that closes this gap, because it decides at launch.
- **A flagged program that is running is ended, and that can be wrong.** Windows does not allow the file behind a running process to be deleted, so where the policy says quarantine, the shield ends the processes running from that file, with the processes they started, and then takes the file. The verdict comes from the same static evidence as any quarantine, so a legitimate program that matches a pattern is closed without warning and unsaved work in it is lost. Restoring the file allowlists it. `Set-Settings.ps1 -RunningPrograms Leave` turns the ending off: the shield then records the file as in use, tells its owner, shows a degraded status, and takes the file when the program exits.
- **A program whose file was renamed after it started is not ended.** A process is matched to the flagged file through the name of its program file as Windows gives it in the kernel's form, and Windows keeps for that the name the file had when the process started. A file that is renamed or moved while its program runs, and is flagged under the new name, is therefore not matched to its process. The shield cannot take the file while it is in use, so it does what it does when ending is turned off: the journal says `in-use`, the owner is told, status is degraded, and the file is taken when the program exits. Seen in the domain lab with 5.1.0, and 5.0.0 has the same code. It does not let anything be ended that should not be: the comparison only ever fails to find a process.
- **It cannot end everything.** A process that Windows protects, and a flagged file loaded as a library inside another program, are not ended. The file is then reported as in use and looked at again: after 2 seconds, then every 30 seconds, then every five minutes, until it can be taken.
- **It reads, it does not understand.** There is no emulation or sandbox. Malware that looks like an ordinary signed or unremarkable program is not flagged unless its hash is in the signed feed. A legitimate tool that matches a pattern is flagged: restore it.
- **Signatures.** Only embedded signatures are checked, with no revocation check and no network. Catalog-signed files count as unsigned. A stolen but valid certificate counts as trusted.
- **Coverage.** Watched folders are each profile's Downloads, Desktop, Documents, local Temp and Startup, the Desktop and Documents that OneDrive keeps in its own folder, for a personal account and for a work or school one, plus the Public folders and common Startup. A file saved elsewhere is not inspected, and neither is a Desktop or Documents folder that was moved out of the profile, until an administrator adds it as a watch folder. Cloud placeholder files are skipped rather than downloaded.
- **Large files.** A file over 256 MB is never hashed or copied, so it is not compared with the signed feed or the allowlist and cannot be quarantined. Its name and its first 256 KB are still judged. If the name is deceptive, the file is renamed so that it no longer starts on a double-click. A program that is already running from such a file is not ended: the file is renamed and the program runs until it exits. A large program with an honest name that is flagged for another reason, such as an unsigned download, is recorded and stays. Padding a file past 256 MB therefore keeps it out of quarantine. It does not hide it from the journal, and it does not get it past enforced AppLocker.
- **Hardening is not a complete allowlist.** `Harden.ps1` writes AppLocker rules for programs, installers and scripts. It writes none for libraries or packaged apps, and no deny rules. Every program in Windows and Program Files stays allowed, which includes `rundll32`, `regsvr32`, `mshta`, `msiexec` and the other programs that can load or fetch code for someone else. Denying them breaks parts of Windows, so they are left. A library in a user folder can therefore still be loaded through one of them under Enforce. The ASR rules, Script Host being off and the shield's `lolbin-proxy` finding each cover part of this, and together they do not cover all of it.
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
| Recent detections: file name, a folder label such as Downloads, level and the strongest finding. No full path and no hash | Service memory, the last 200, gone when the service restarts. Sent over the status pipe on request | The user whose profile folder held the file. Every user for a file in a Public folder, which every user can list anyway. Elevated administrators for all, including folders added in settings, which have no owner |
| Notification on quarantine | Shown by the agent, then kept by Windows in the notification centre | The signed-in user, for the detections above that the service listed for them |

Clean files leave no record. Script contents, command lines, process events and network activity are never recorded.
