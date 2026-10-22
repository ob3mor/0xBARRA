"""Check evidence bookkeeping and integrity, without treating fixtures as live proof."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
STATUSES = {"PASS", "FAIL", "SKIPPED", "NOT RUN"}
OUTCOMES = {"allowed", "audited", "blocked", "detected", "not_detected", "observed", "restored", "denied"}


def validate_records(records, cases, root=ROOT, require_complete=False):
    if not isinstance(records, list):
        raise ValueError("Evidence index must be a list")
    known = {case["id"] for case in cases}
    if len(known) != len(cases) or len(known) < 12:
        raise ValueError("Case IDs must be unique; at least twelve cases required")
    seen, counts = set(), {status: 0 for status in sorted(STATUSES)}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Evidence record must be an object")
        test_id = record.get("test_id")
        if not isinstance(test_id, str) or test_id not in known or test_id in seen:
            raise ValueError("Unknown or duplicate test ID")
        seen.add(test_id)
        status = record.get("status")
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError(f"{test_id}: invalid status")
        counts[status] += 1
        if type(record.get("synthetic")) is not bool:
            raise ValueError(f"{test_id}: synthetic must be boolean")
        if not isinstance(record.get("limitations"), list) or not all(isinstance(x, str) for x in record["limitations"]):
            raise ValueError(f"{test_id}: limitations must be a string list")
        outcomes = record.get("outcomes")
        if not isinstance(outcomes, list) or any(not isinstance(x, str) or x not in OUTCOMES for x in outcomes):
            raise ValueError(f"{test_id}: invalid outcomes")
        artifacts = record.get("evidence")
        if not isinstance(artifacts, list):
            raise ValueError(f"{test_id}: evidence must be a list")
        if status in ("NOT RUN", "SKIPPED"):
            if not record["limitations"] or record.get("actual") is not None or outcomes or artifacts:
                raise ValueError(f"{test_id}: unexecuted case needs reason and no claimed actual/outcomes/artifacts")
        else:
            for name in ("actual", "command", "environment", "expected"):
                if not isinstance(record.get(name), str) or not record[name].strip() or record[name] in ("not executed", "not recorded"):
                    raise ValueError(f"{test_id}: executed case needs {name}")
            if not re.fullmatch(r"[0-9a-f]{40}", record.get("commit", "")):
                raise ValueError(f"{test_id}: full tested commit required")
            try:
                timestamp = dt.datetime.fromisoformat(record.get("tested_at", "").replace("Z", "+00:00"))
                if timestamp.tzinfo is None:
                    raise ValueError()
            except (ValueError, TypeError, AttributeError):
                raise ValueError(f"{test_id}: timezone-aware tested_at required") from None
            if not artifacts:
                raise ValueError(f"{test_id}: executed result needs evidence")
            if status == "PASS":
                if not isinstance(record.get("reviewer"), str) or not record["reviewer"].strip():
                    raise ValueError(f"{test_id}: PASS requires independent reviewer recorded")
                expected = next(case["outcomes"] for case in cases if case["id"] == test_id)
                if set(outcomes) != set(expected):
                    raise ValueError(f"{test_id}: PASS requires all expected outcomes")
            if record["synthetic"] and set(outcomes) & {"allowed", "audited", "blocked", "restored", "denied"}:
                raise ValueError(f"{test_id}: synthetic data cannot prove operational outcomes")
        for artifact in artifacts:
            if not isinstance(artifact, dict) or artifact.get("redacted") is not True:
                raise ValueError(f"{test_id}: redacted artifact required")
            relative, digest = artifact.get("path"), artifact.get("sha256")
            if not isinstance(relative, str) or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError(f"{test_id}: artifact path and SHA256 required")
            path = (root / relative).resolve()
            if Path(relative).is_absolute() or not path.is_relative_to(root.resolve()):
                raise ValueError(f"{test_id}: artifact must stay within evidence root")
            if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"{test_id}: missing artifact or SHA256 mismatch")
    if seen != known:
        raise ValueError("Evidence index must cover every matrix ID exactly once")
    if require_complete and counts["PASS"] != len(cases):
        raise ValueError("Live acceptance incomplete; some cases are not PASS")
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", type=Path, default=ROOT / "tests/evidence/index.json")
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    try:
        cases = json.loads((ROOT / "tests/cases.json").read_text(encoding="utf-8"))
        records = json.loads(args.index.read_text(encoding="utf-8"))
        counts = validate_records(records, cases, require_complete=args.require_complete)
    except (OSError, ValueError, TypeError) as error:
        # Do not echo JSON decoding details or supplied record values.
        message = str(error) if type(error) is ValueError else type(error).__name__
        print(f"Evidence check failed: {message}", file=sys.stderr)
        return 1
    print(json.dumps(dict(status="bookkeeping valid; not live acceptance", counts=counts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
