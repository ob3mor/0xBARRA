"""Validate exported ECS NDJSON without emitting event values or changing data."""
import argparse
import datetime as dt
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
CHANNELS = {
    "4688": ("Security",),
    "1": ("Microsoft-Windows-Sysmon/Operational",),
    "4104": ("Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"),
    "1121": ("Microsoft-Windows-Windows Defender/Operational",),
    "1122": ("Microsoft-Windows-Windows Defender/Operational",),
    "7045": ("System",),
    "4697": ("Security",),
    "8003": ("Microsoft-Windows-AppLocker/EXE and DLL",),
    "8004": ("Microsoft-Windows-AppLocker/EXE and DLL",),
    "8006": ("Microsoft-Windows-AppLocker/MSI and Script",),
    "8007": ("Microsoft-Windows-AppLocker/MSI and Script",),
}
MISSING = object()


def field(event, name):
    if name in event:
        return event[name]
    current = event
    for part in name.split("."):
        if not isinstance(current, dict) or part not in current:
            return MISSING
        current = current[part]
    return current


def check_event(event):
    errors, warnings = [], []
    if not isinstance(event, dict):
        return ["record:expected_object"], warnings
    if "_source" in event:
        event = event["_source"]
        if not isinstance(event, dict):
            return ["_source:expected_object"], warnings

    def string(name, required=True):
        value = field(event, name)
        if not isinstance(value, str) or not value.strip():
            (errors if required else warnings).append(f"{name}:missing_or_invalid_string")
            return None
        return value

    timestamp = string("@timestamp")
    if timestamp:
        try:
            parsed = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError()
        except ValueError:
            errors.append("@timestamp:expected_timezone_aware_datetime")
    for name in ("host.name", "event.code", "event.kind", "winlog.channel"):
        string(name)
    code, channel = field(event, "event.code"), field(event, "winlog.channel")
    if not isinstance(code, str) or code not in CHANNELS:
        errors.append("event.code:unsupported_by_this_contract")
    elif channel not in CHANNELS[code]:
        errors.append("winlog.channel:code_channel_mismatch")
    if field(event, "event.kind") != "event":
        errors.append("event.kind:expected_telemetry_event")
    if code in ("4688", "1"):
        for name in ("user.name", "process.name"):
            string(name)
        # Collection can omit these fields; coverage is limited when absent.
        for name in ("process.command_line", "process.parent.name"):
            string(name, required=False)
    if code == "4104":
        script = field(event, "powershell.file.script_block_text")
        message = field(event, "message")
        if not any(isinstance(item, str) and item.strip() for item in (script, message)):
            errors.append("script_content:missing_script_block_text_or_message")
    if code in ("7045", "4697"):
        for name in ("service.name", "service.executable"):
            string(name)
    if code in ("8003", "8004", "8006", "8007"):
        expected = "audited" if code in ("8003", "8006") else "blocked"
        if field(event, "commandshield.policy_outcome") != expected:
            errors.append("commandshield.policy_outcome:applocker_semantics_mismatch")
    marker = field(event, "commandshield.synthetic")
    if marker is not MISSING and type(marker) is not bool:
        errors.append("commandshield.synthetic:expected_boolean")
    return errors, warnings


def inspect_file(path):
    findings, counts = [], {"records": 0, "valid": 0, "invalid": 0, "synthetic": 0, "unlabelled_or_real": 0}
    with Path(path).open(encoding="utf-8-sig") as stream:
        for line_number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            counts["records"] += 1
            try:
                event = json.loads(line)
                errors, warnings = check_event(event)
                source = event.get("_source", event) if isinstance(event, dict) else {}
                synthetic = isinstance(source, dict) and field(source, "commandshield.synthetic") is True
                counts["synthetic" if synthetic else "unlabelled_or_real"] += 1
            except (ValueError, TypeError):
                errors, warnings = ["record:invalid_json"], []
                counts["unlabelled_or_real"] += 1
            counts["invalid" if errors else "valid"] += 1
            if errors or warnings:
                findings.append(dict(line=line_number, errors=errors, warnings=warnings))
    if not counts["records"]:
        findings.append(dict(line=0, errors=["file:no_records"], warnings=[]))
    return dict(schema_version=1, counts=counts, findings=findings,
                limitations=["Values are intentionally omitted; no host or script contents are reported",
                             "Unlabelled events are not proof of real endpoint delivery",
                             "Mapping validation does not execute Kibana rules or verify policy enforcement"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = inspect_file(args.input)
        if args.output:
            with args.output.open("x", encoding="utf-8") as stream:
                json.dump(report, stream, indent=2)
                stream.write("\n")
        print(json.dumps(report))
    except (OSError, UnicodeError) as error:
        print(f"Input/output error: {type(error).__name__}", file=sys.stderr)
        return 2
    return 1 if not report["counts"]["records"] or report["counts"]["invalid"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
