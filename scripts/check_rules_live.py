"""Opt-in real Elasticsearch EQL validation against disposable synthetic indices only."""
import argparse
import base64
import datetime as dt
import json
from pathlib import Path
import ssl
import sys
import urllib.error
import urllib.request
import uuid

ROOT = Path(__file__).resolve().parents[1]


def matched_fixture_ids(result):
    if result.get("is_partial") or result.get("is_running") or result.get("timed_out"):
        raise ValueError("EQL did not finish completely")
    hits = result["hits"]
    if "sequences" in hits:
        events = [event for sequence in hits["sequences"] for event in sequence["events"]]
    else:
        events = hits.get("events", [])
    return sorted({event["_source"]["commandshield"]["fixture_id"] for event in events})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="Create and delete only a uniquely named synthetic index")
    args = parser.parse_args(argv)
    if not args.run:
        parser.error("Pass --run to explicitly opt into disposable synthetic index validation")
    local = ROOT / "infra/local"
    context = ssl.create_default_context(cafile=str(local / "certs/ca.crt"))
    password = (local / "secrets/elastic_password.txt").read_text().strip()
    authorization = "Basic " + base64.b64encode(f"elastic:{password}".encode()).decode()

    def request(path, method="GET", body=None):
        payload = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request("https://localhost:9200" + path, data=payload,
                                     headers={"Authorization": authorization, "Content-Type": "application/json"}, method=method)
        with urllib.request.urlopen(req, context=context, timeout=60) as response:
            return json.load(response)

    rules = json.loads((ROOT / "detection/rules/candidates.json").read_text())
    expectations = json.loads((ROOT / "detection/rules/expectations.json").read_text())
    events = [json.loads(line) for line in (ROOT / "detection/scenarios.ndjson").read_text().splitlines() if line.strip()]
    if not all(event.get("commandshield", {}).get("synthetic") is True for event in events):
        raise ValueError("Refusing unlabelled data")
    index = "commandshield-rule-test-" + uuid.uuid4().hex
    created = False
    results = []
    try:
        license_info = request("/_license")["license"]
        if license_info["type"] != "basic" or license_info["status"] != "active":
            raise ValueError("Expected active Basic license")
        # Explicit keyword mappings prevent text-field errors and define the exact test contract.
        keyword = {"type": "keyword"}
        mappings = {"@timestamp": {"type": "date"},
                    "host": {"properties": {"name": keyword}},
                    "event": {"properties": {"category": keyword, "code": keyword}},
                    "winlog": {"properties": {"channel": keyword}},
                    "service": {"properties": {"name": keyword}},
                    "process": {"properties": {"name": keyword, "command_line": keyword, "parent": {"properties": {"name": keyword}}}},
                    "commandshield": {"properties": {"synthetic": {"type": "boolean"}, "fixture_id": keyword}}}
        request(f"/{index}", "PUT", {"settings": {"number_of_replicas": 0}, "mappings": {"properties": mappings}})
        created = True
        for event in events:
            fixture_id = event["commandshield"]["fixture_id"]
            request(f"/{index}/_doc/{fixture_id}?refresh=wait_for", "PUT", event)
        for rule in rules:
            print(f"Checking EQL candidate {rule['rule_id']}", flush=True)
            result = request(f"/{index}/_eql/search", "POST", {"query": rule["query"], "size": 100, "wait_for_completion_timeout": "30s"})
            actual = matched_fixture_ids(result)
            expected = sorted(expectations[rule["rule_id"]])
            if actual != expected:
                raise ValueError(f"Fixture mismatch for {rule['rule_id']}")
            results.append(dict(rule_id=rule["rule_id"], matched=actual, negative_fixture_matches=0))
    finally:
        if created:
            request(f"/{index}", "DELETE")
    print(json.dumps(dict(status="PASS", tested_at=dt.datetime.now(dt.timezone.utc).isoformat(),
                          synthetic=True, rules=results,
                          limitations=["Real EQL execution on synthetic index only", "No persisted Kibana rule, scheduled alert or endpoint delivery tested"])))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, urllib.error.URLError) as error:
        # API bodies and credentials stay out of runner logs.
        detail = f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
        print(f"Live EQL check failed ({detail}). No runtime pass claimed.", file=sys.stderr)
        raise SystemExit(1)
