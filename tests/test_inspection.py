import csv
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

PATH = Path(__file__).resolve().parents[1] / "windows/inspection/inspect_policy.py"
SPEC = importlib.util.spec_from_file_location("inspect_policy", PATH)
inspector = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(inspector)


class Reader:
    def __init__(self, result):
        self.result = result

    def read(self, path, name):
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class InspectorTests(unittest.TestCase):
    def test_missing_or_denied_is_unknown_not_disabled(self):
        for error, observation in [(FileNotFoundError(), "missing"), (PermissionError(), "access_denied"), (OSError(), "error")]:
            rows = inspector.inspect(Reader(error))["checks"]
            self.assertEqual(len(rows), 3)
            for row in rows:
                self.assertEqual(row["observation"], observation)
                self.assertEqual(row["configured_state"], "unknown")
                self.assertEqual(row["effective_state"], "unknown")

    def test_configured_and_disabled_never_prove_effective_state(self):
        for raw, expected in [(1, "configured"), (0, "disabled")]:
            for row in inspector.inspect(Reader((raw, 4)))["checks"]:
                self.assertEqual(row["configured_state"], expected)
                self.assertEqual(row["effective_state"], "unknown")

    def test_malformed_values_are_not_exported(self):
        for value in [("=sensitive-formula", 1), (2, 4), (True, 4), (b"private", 3), (None, 4)]:
            report = inspector.inspect(Reader(value))
            self.assertTrue(all(row["observation"] == "invalid" and row["value"] is None for row in report["checks"]))
            self.assertNotIn("sensitive-formula", json.dumps(report))

    def test_json_csv_exports_and_overwrite_guard(self):
        report = inspector.inspect(Reader((1, 4)))
        with tempfile.TemporaryDirectory() as directory:
            for output_format in ("json", "csv"):
                path = Path(directory) / f"report.{output_format}"
                inspector.write_report(report, path, output_format)
                with self.assertRaises(FileExistsError):
                    inspector.write_report(report, path, output_format)
                with path.open(encoding="utf-8", newline="") as stream:
                    if output_format == "json":
                        self.assertEqual(json.load(stream), report)
                    else:
                        self.assertEqual(len(list(csv.DictReader(stream))), 3)


if __name__ == "__main__":
    unittest.main()
