"""Validate labelled synthetic ECS fixture contracts; no live detection claims."""
import datetime as dt
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHANNELS = {
    "4688": "Security",
    "4104": "Microsoft-Windows-PowerShell/Operational",
    "1": "Microsoft-Windows-Sysmon/Operational",
    "1121": "Microsoft-Windows-Windows Defender/Operational",
    "1122": "Microsoft-Windows-Windows Defender/Operational",
    "7045": "System",
}


def value(event, dotted):
    current = event
    for component in dotted.split("."):
        if not isinstance(current, dict) or component not in current:
            raise ValueError(f"Missing field: {dotted}")
        current = current[component]
    return current


def validate_event(event):
    for field in ("@timestamp", "host.name", "event.code", "winlog.channel", "event.kind"):
        item = value(event, field)
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"Expected nonempty string: {field}")
    timestamp = dt.datetime.fromisoformat(event["@timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("Timestamp needs a timezone")
    if value(event, "commandshield.synthetic") is not True:
        raise ValueError("Fixture must be explicitly labelled synthetic")
    if value(event, "event.kind") != "event":
        raise ValueError("Fixture is telemetry, not a verified detection alert")
    code = value(event, "event.code")
    if code not in CHANNELS or value(event, "winlog.channel") != CHANNELS[code]:
        raise ValueError("Unsupported event code/channel pair")
    if code in ("4688", "1"):
        for field in ("process.name", "process.command_line", "user.name"):
            if not isinstance(value(event, field), str) or not value(event, field):
                raise ValueError(f"Missing process context: {field}")
    if code in ("1121", "1122"):
        expected = "blocked" if code == "1121" else "audited"
        if value(event, "commandshield.policy_outcome") != expected:
            raise ValueError("ASR audit/block semantics mismatch")
    if code == "7045":
        for field in ("service.name", "service.executable"):
            if not isinstance(value(event, field), str) or not value(event, field):
                raise ValueError(f"Missing service context: {field}")
    return event


def load_samples(path):
    samples = []
    with Path(path).open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                samples.append(validate_event(json.loads(line)))
            except (ValueError, TypeError, KeyError) as error:
                raise ValueError(f"{Path(path).name}:{number}: {error}") from error
    if not samples:
        raise ValueError("Fixture file is empty")
    return samples


if __name__ == "__main__":
    samples = load_samples(ROOT / "tests" / "fixtures" / "events.ndjson")
    print(f"Validated {len(samples)} labelled synthetic fixtures; no endpoint or detection runtime was tested.")
