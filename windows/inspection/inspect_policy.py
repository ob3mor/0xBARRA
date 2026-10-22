"""Read-only Windows registry observations; never infers effective enforcement."""
import argparse
import csv
import datetime as dt
import json
from pathlib import Path
import sys

SCHEMA_VERSION = 1
CHECKS = (
    ("process_command_line", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit", "ProcessCreationIncludeCmdLine_Enabled"),
    ("windows_powershell_script_block", r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
    ("powershell_core_script_block", r"SOFTWARE\Policies\Microsoft\PowerShellCore\ScriptBlockLogging", "EnableScriptBlockLogging"),
)
CSV_FIELDS = ("id", "hive", "path", "value_name", "observation", "configured_state", "effective_state", "value", "registry_type", "detail")


class WindowsRegistry:
    def __init__(self):
        import winreg
        self.api = winreg

    def read(self, path, name):
        api = self.api
        # Explicit 64-bit view avoids Python bitness changing observed policy.
        with api.OpenKey(api.HKEY_LOCAL_MACHINE, path, 0, api.KEY_READ | api.KEY_WOW64_64KEY) as key:
            return api.QueryValueEx(key, name)


def inspect(reader, clock=None):
    rows = []
    for check_id, path, name in CHECKS:
        row = dict(id=check_id, hive="HKLM", path=path, value_name=name,
                   observation="unknown", configured_state="unknown", effective_state="unknown",
                   value=None, registry_type=None, detail="No effective-policy or runtime verification performed")
        try:
            raw, kind = reader.read(path, name)
            row["registry_type"] = kind
            # Only policy DWORD 0/1 is interpreted; malformed values are not exported.
            if kind == 4 and type(raw) is int and raw in (0, 1):
                row.update(observation="present", value=raw, configured_state="configured" if raw else "disabled")
            else:
                row.update(observation="invalid", detail="Expected REG_DWORD 0 or 1; raw value omitted")
        except FileNotFoundError:
            row.update(observation="missing", detail="Key or value absent; defaults and effective state unknown")
        except PermissionError:
            row.update(observation="access_denied", detail="Registry read denied; effective state unknown")
        except OSError:
            row.update(observation="error", detail="Registry read failed; effective state unknown")
        rows.append(row)
    now = clock or dt.datetime.now(dt.timezone.utc)
    return dict(schema_version=SCHEMA_VERSION, collected_at=now.isoformat(),
                scope="HKLM 64-bit registry observations only", checks=rows,
                limitations=["Registry configuration is not proof of effective policy or enforcement",
                             "Advanced audit policy, AppLocker and ASR are outside this registry-only inspector",
                             "No host, user, command-line or raw event contents are exported"])


def write_report(report, destination, output_format):
    # Exclusive create prevents accidental overwrite of earlier observations.
    with Path(destination).open("x", encoding="utf-8", newline="") as stream:
        if output_format == "json":
            json.dump(report, stream, indent=2)
            stream.write("\n")
        else:
            writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(report["checks"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--format", choices=("json", "csv"), default="json")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.error("Live inspection requires Windows; no report was created")
    try:
        report = inspect(WindowsRegistry())
        write_report(report, args.output, args.format)
    except OSError as error:
        print(f"Cannot write report: {type(error).__name__}", file=sys.stderr)
        return 2
    print("Read-only registry observations saved. Effective policy remains unknown.")
    return 0 if all(row["observation"] in ("present", "missing") for row in report["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
