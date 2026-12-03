# The two-computer domain lab

`tests/acceptance` installs the product in a VirtualBox guest that has no network adapter. That is the acceptance, and it cannot show anything that needs a second computer, a domain or the internet. The scripts here cover that part on two disposable virtual machines in a private network. They are not the acceptance and do not replace it.

What the record in `docs/VERIFICATION.md` used:

| Computer | Windows | Role |
| --- | --- | --- |
| `BARRA-DC` | Windows Server 2022 Datacenter | Domain controller of `barra.lab` |
| `BARRA-M1` | Windows Server 2025 Datacenter | Member server. The domain administrator `BARRALAB\barralab` signs in on its console at boot |

Both were in one virtual network in Azure with no public address, could reach the internet outbound, and were deleted with their resource group afterwards. Any two Windows computers in a throwaway domain will do. `Lab.ps1` is the only file that knows about Azure.

## Rules

The rules of `AGENTS.md` apply. Use these scripts only on disposable lab computers, never on a workstation or a server that matters: they install and remove the service, apply and restore hardening, create and delete a local user, write `settings.json` by hand and fill the quarantine.

Every sample is inert: plain text with a deceptive name, a header with no code in it, or a copy of a tool that ships with Windows (`ping.exe`, `cmd.exe`) that only pings the computer it runs on.

Each script runs in the guest as SYSTEM through the Azure run command, not as an administrator at a keyboard. A result from here is evidence for that, and is recorded as such.

## Scripts

Host side:

| Script | What it does |
| --- | --- |
| `Lab.ps1` | `Invoke-Guest` sends a script to a guest and returns its output. `Save-ConsolePicture` saves what Azure's boot diagnostics shows of the console |

Guest side, each sent with `Invoke-Guest`:

| Script | What it checks or does |
| --- | --- |
| `guest-install-oneline.ps1` | The one-line installer from GitHub, with `-ConfirmChange`, on a computer that has no copy installed |
| `guest-upgrade.ps1` | Upgrade the way the operations guide says, from a GitHub release or from a candidate executable in private storage whose hash is checked first. Settings, a held file and the journal must survive |
| `guest-fleet.ps1` | `Fleet.ps1` from one computer to the other with a credential: Status, `-ListPath`, Settings, Quarantine, Journal, Restore, and a computer that is not there |
| `guest-harden.ps1` | Hardening on a domain member: refused without `-AllowManaged`, applied with it, kept across a Group Policy refresh, put back exactly by Restore |
| `guest-harden-rounds.ps1` | Apply and Restore several times in a row, timing each |
| `guest-extra.ps1` | On the installed service: a program header beyond 4 KB, a folder named like a work OneDrive, a system folder written into `settings.json`, one user's share of 250, the whole store of 1000, a large deceptive file that is running, and programs a standard user started |
| `guest-browser.ps1` | A real download by Microsoft Edge in the console session, so that the browser writes the Mark of the Web |
| `guest-browser-audit.ps1` | The same with the shield in audit, so the file stays where Edge saved it and its own zone can be compared with what the journal recorded |
| `guest-show.ps1` | Opens a visible PowerShell window on the console and runs real commands in it, to be photographed. It writes a small script `show-<what>.ps1` on the guest, and the first line of the window names that script and says that a script opened it |
| `guest-capture.ps1`, `guest-res.ps1` | A picture of the console screen at its own size, and the console's display size |
| `guest-autologon.ps1` | Makes the domain administrator sign in on the console at boot. It stores the lab password in the registry in plain text: for a computer that will be deleted, and for nothing else |
| `guest-reset.ps1`, `guest-unlock.ps1`, `guest-close-edge.ps1` | Take the installed copy off again, close the windows `guest-show.ps1` left open, and close the browser windows the download checks left open |

## Running one

```powershell
$env:BARRA_LAB_SUBSCRIPTION = '<subscription id>'
$env:BARRA_LAB_GROUP = '<resource group>'
. .\tests\lab\Lab.ps1
Invoke-Guest 'barra-m1' .\tests\lab\guest-harden.ps1 @('Mode=Audit')
```

A script prints `PASS | name | detail` or `FAIL | name | detail` for each check and ends with `=== DONE ..., failed=N ===`. Passwords and storage addresses are passed as parameters and are never written into these files or into the output.
