# Policy matrix

## Profiles and shield modes

`Set-Settings.ps1` sets a profile and a shield mode. The mode says whether the shield may move files. The profile says how much evidence it needs.

| Shield mode | Basic | Balanced | Strict |
| --- | --- | --- | --- |
| `off` | Nothing is watched | Nothing is watched | Nothing is watched |
| `audit` | Records every flagged file | Records every flagged file | Records every flagged file |
| `enforce` | Not allowed | Quarantines block-level files, records suspicious ones | Quarantines block-level and suspicious files |

A new installation starts in Basic with the shield in `audit`. Run in audit first, read `0xBARRA shield log`, then move to Balanced.

**A flagged program that is already running.** Wherever the table says a file is quarantined, a program that is running from that file is ended first, with the processes it started, and the file is then taken. This is on by default and never applies in `audit` or in Basic, which move nothing. `Set-Settings.ps1 -RunningPrograms Leave` turns it off, and `-RunningPrograms Stop` turns it back on: the shield then reports the program, waits, and takes the file when the program exits. A program is matched by the identity of its file, not by its name, so another program with the same name is not touched.

**When a file cannot be quarantined.** Two cases, both journaled and both shown to the file's owner. A file over 256 MB is not copied: one with a deceptive name (`double-extension`, `padded-extension`, `bidi-override`) is renamed where it is to `name.0xBARRA-blocked`, journaled as `renamed`, and any other is journaled as `oversize` and left. And when quarantine is full, at 1000 files or at 250 from one user's folders, the file stays, is journaled as `quarantine-full`, and is taken once room is made.

| Capability | Basic | Balanced | Strict |
| --- | --- | --- | --- |
| Signed SHA-256 indicator | Match is recorded | File is quarantined | File is quarantined |
| Signed IPv4 or /28+ CIDR | Preview | Candidate for the firewall transaction | Candidate for the firewall transaction |
| Domains and publishers | Advisory | Advisory | Advisory |
| Process review (`guardMode`) | Off | Optional, counts matches only | Optional, counts matches only |

## Verdict scoring

Findings add up to a score capped at 100. A score of 70 or more is `block`, 40 or more is `suspicious`.

| Finding | Score | Evidence |
| --- | --- | --- |
| `feed-hash` | 100 | SHA-256 is an approved, unexpired indicator in the signed feed |
| `masquerade` | 70 | Windows program content under a document, picture, media or archive extension. Looked for in the first 256 KB of a file that starts the way a program does |
| `bidi-override` | 70 | Name contains text-direction control characters |
| `invalid-signature` | 70 | Embedded signature does not match the file, or the signer is explicitly distrusted |
| `double-extension` | 60 (30 for a shortcut) | Name ends in a document extension followed by a runnable one |
| `padded-extension` | 60 | Spaces pad the name in front of the real extension |
| `amsi-tamper`, `recovery-tamper` | 60 | Script disables AMSI, deletes shadow copies or turns off recovery |
| `defender-tamper` | 50 | Script disables Defender protection or adds an exclusion |
| `download-execute` | 45 | Script downloads content and runs it |
| `internet-unsigned`, `internet-shortcut` | 40 | Mark of the Web without a trusted signature |
| `lolbin-proxy`, `shortcut-remote-target` | 40 | mshta, regsvr32, rundll32, certutil, bitsadmin or msiexec used to fetch or proxy code |
| `encoded-command` | 35 | PowerShell started with an encoded command |
| `internet-container`, `startup-persistence`, `shortcut-interpreter`, `encoded-script`, `reflective-load` | 30 | Disk image from the internet, file in a Startup folder, shortcut to an interpreter, Script Encoder output, in-memory load |
| `stealth-launch`, `remote-exec` | 25 | Hidden PowerShell window, PsExec or WMI process creation |
| `packed`, `persistence` | 20 | Known packer section, scheduled task or Run key |
| `policy-bypass`, `network-fetch` | 15 | Execution policy bypass, download without execution |

A trusted signature removes `internet-unsigned` and `packed`. It does not remove a deceptive name. The signed feed wins over the allowlist.

Three rules are deliberately narrow, each because a scan of installed software showed the wider version flagging ordinary files:

- `double-extension` applies only to types that start on a double-click. `Windows.Data.Pdf.dll` is a library name, not a disguise. A web page counts as such a type for its name only: `invoice.pdf.html` is flagged, and the contents of web pages are not read.
- `download-execute` in a `.js` file requires Windows Script Host objects such as `WScript.Shell` or `ADODB.Stream`. Browser and Node scripts use `XMLHttpRequest` and `.run(` all the time.
- `bidi-override` covers the embedding, override and isolate controls. The plain left-to-right and right-to-left marks are normal in Arabic and Hebrew file names.

## Policy hardening

`Harden.ps1` applies native Windows policy. Audit logs what would be blocked. Enforce blocks.

| Control | Audit | Enforce |
| --- | --- | --- |
| AppLocker Exe, Msi and Script rules | AuditOnly: events 8003 and 8006 | Standard users run only from Windows, Program Files or a Microsoft-signed publisher |
| Defender ASR, nine rules | Audit: event 1122 | Block: event 1121 |
| SmartScreen | On, warn | On, block |
| AutoRun | Off on every drive | Off on every drive |
| Windows Script Host | Unchanged | Disabled |
| PowerShell script block logging, process command-line auditing | On | On |

The ASR rules cover Office child processes, Office-created executables, obfuscated scripts, script-launched downloads, executable mail content, PsExec and WMI process creation, unsigned programs from USB, Win32 calls from macros and WMI persistence. Rules that depend on Microsoft cloud reputation are left out, because this product is offline.

Hardening never weakens a setting: a rule that already blocks stays as it is. It leaves an existing local AppLocker policy untouched. On a domain-joined, Entra-joined or MDM-managed computer it stops unless `-AllowManaged` is given, because central policy can override local policy.
