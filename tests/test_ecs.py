import copy
import json
from pathlib import Path
import tempfile
import unittest

from scripts.check_ecs import check_event, inspect_file

ROOT = Path(__file__).resolve().parents[1]


class EcsQualityTests(unittest.TestCase):
    def setUp(self):
        self.samples = [json.loads(line) for line in (ROOT / "tests/fixtures/events.ndjson").read_text().splitlines()]

    def test_existing_samples_and_script_without_command_line(self):
        for event in self.samples:
            self.assertEqual(check_event(event)[0], [])
        self.assertEqual(check_event(self.samples[1]), ([], []))

    def test_required_missing_null_wrong_types(self):
        for field in ("host", "event", "winlog", "user", "process"):
            for value in (None, "bad", [], 0):
                event = copy.deepcopy(self.samples[0])
                event[field] = value
                self.assertTrue(check_event(event)[0])
            event = copy.deepcopy(self.samples[0])
            del event[field]
            self.assertTrue(check_event(event)[0])

    def test_process_context_missing_is_coverage_warning(self):
        event = copy.deepcopy(self.samples[0])
        del event["process"]["command_line"]
        del event["process"]["parent"]
        errors, warnings = check_event(event)
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 2)

    def test_wrong_channel_code_timestamp_and_marker(self):
        for container, key, value in [("event", "code", 4688), ("winlog", "channel", "System"),
                                       ("event", "kind", "alert"), ("commandshield", "synthetic", "true")]:
            event = copy.deepcopy(self.samples[0])
            event[container][key] = value
            self.assertTrue(check_event(event)[0])
        for timestamp in ("2026-01-01T12:00:00", "2026-99-99T00:00:00Z", None, ""):
            event = copy.deepcopy(self.samples[0])
            event["@timestamp"] = timestamp
            self.assertTrue(check_event(event)[0])

    def test_core_channel_and_source_wrapped_and_flat_fields(self):
        event = copy.deepcopy(self.samples[1])
        event["winlog"]["channel"] = "PowerShellCore/Operational"
        self.assertEqual(check_event({"_source": event})[0], [])
        flat = {"@timestamp": "2026-01-01T00:00:00Z", "host.name": "LAB", "event.code": "1122",
                "event.kind": "event", "winlog.channel": "Microsoft-Windows-Windows Defender/Operational"}
        self.assertEqual(check_event(flat)[0], [])

    def test_invalid_json_and_values_are_never_echoed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.ndjson"
            path.write_text('{broken private-data}\n' + json.dumps({"host": "private-person"}) + '\n')
            report = inspect_file(path)
            self.assertEqual(report["counts"]["invalid"], 2)
            self.assertNotIn("private-", json.dumps(report))
            path.write_text("\n")
            self.assertEqual(inspect_file(path)["findings"][0]["errors"], ["file:no_records"])

    def test_non_object_records_do_not_crash(self):
        for event in ([], None, 1, "sensitive", {"_source": []}):
            self.assertTrue(check_event(event)[0])


if __name__ == "__main__":
    unittest.main()
