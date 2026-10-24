import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import subprocess
import sys

from scripts.validate_evidence import validate_records
from scripts.validate_samples import load_samples

ROOT = Path(__file__).resolve().parents[1]


class EvidenceContractTests(unittest.TestCase):
    def test_execution_report_keeps_attempted_failures_distinct_from_unavailable_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);source=root/'source';output=root/'output'
            source.mkdir();output.mkdir();native=root/'native';native.mkdir()
            (native/'native-summary.json').write_text(json.dumps({'checks':{'direct_source_delivery':{'status':'FAIL','maximum_creation_to_verified_index_seconds':125.21}}}))
            (output/'integration-summary.json').write_text(json.dumps({'checks':{
                'rbac':{'status':'FAIL','error_type':'ApiError'},
                'snapshot_restore':{'status':'PASS'},
                'restart_persistence':{'status':'FAIL','error_type':'CalledProcessError'}}}))
            subprocess.run([sys.executable,str(ROOT/'scripts/summarize_lab.py'),'--source',str(source),'--integration',str(output),'--native',str(native)],check=True,capture_output=True)
            cases=json.loads((output/'execution-matrix.json').read_text())['cases']
            self.assertEqual(cases['T15']['execution_status'],'FAIL')
            self.assertEqual(cases['T16']['execution_status'],'FAIL')
            self.assertEqual(cases['T11']['execution_status'],'NOT RUN')
            self.assertEqual(cases['T04']['execution_status'],'FAIL')
            self.assertEqual(cases['T14']['execution_status'],'NOT RUN')
            self.assertIn('120-second',cases['T04']['expected'])
            self.assertIn('windows-direct.yml',cases['T04']['command_reference'])
            self.assertIn('windows-lab.yml',cases['T15']['command_reference'])
            self.assertNotIn('reviewer',cases['T15'])

    def setUp(self):
        self.cases = json.loads((ROOT / "tests/cases.json").read_text())
        self.records = json.loads((ROOT / "tests/evidence/index.json").read_text())

    def test_live_ledger_covers_all_cases_without_inventing_completion(self):
        counts = validate_records(self.records, self.cases)
        self.assertEqual(sum(counts.values()), len(self.cases))
        if counts["PASS"] != len(self.cases):
            with self.assertRaises(ValueError):
                validate_records(self.records, self.cases, require_complete=True)

    def test_missing_duplicate_unknown_cases_and_statuses(self):
        for records in (self.records[:-1], self.records + [self.records[0]]):
            with self.assertRaises(ValueError):
                validate_records(records, self.cases)
        for key, value in [("test_id", "T99"), ("status", "DONE"), ("synthetic", "false"),
                           ("actual", "invented result"), ("outcomes", ["allowed"]), ("limitations", [])]:
            records = copy.deepcopy(self.records)
            records[0][key] = value
            with self.assertRaises(ValueError):
                validate_records(records, self.cases)

    def passed_records(self, root):
        artifact = root / "redacted.txt"
        artifact.write_text("SYNTHETIC UNIT TEST ARTIFACT; not operational proof", encoding="utf-8")
        records = copy.deepcopy(self.records)
        record = records[0]
        record.update(status="PASS", environment="unit-only environment", commit="a" * 40,
                      command="unit-only example", actual="unit-only result", synthetic=False,
                      tested_at="2026-01-01T00:00:00Z", outcomes=["allowed"], reviewer="UNIT TEST PLACEHOLDER",
                      evidence=[dict(path=artifact.name, sha256=hashlib.sha256(artifact.read_bytes()).hexdigest(), redacted=True)])
        return records

    def test_hash_reviewer_timestamp_and_metadata_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = self.passed_records(root)
            self.assertEqual(validate_records(records, self.cases, root)["PASS"], 1)
            for key, value in [("reviewer", None), ("tested_at", "2026-01-01T00:00:00"), ("commit", "short"),
                               ("command", "not executed"), ("evidence", []), ("outcomes", [])]:
                bad = copy.deepcopy(records)
                bad[0][key] = value
                with self.assertRaises(ValueError):
                    validate_records(bad, self.cases, root)
            (root / "redacted.txt").write_text("tampered")
            with self.assertRaises(ValueError):
                validate_records(records, self.cases, root)

    def test_symlink_leaving_evidence_root_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "root"
            root.mkdir()
            records = self.passed_records(root)
            outside = base / "outside.txt"
            outside.write_text("unit artifact")
            link = root / "link.txt"
            try:
                link.symlink_to(outside)
            except OSError:
                self.skipTest("Symlink creation unavailable for current Windows token")
            records[0]["evidence"][0].update(path="link.txt", sha256=hashlib.sha256(outside.read_bytes()).hexdigest())
            with self.assertRaises(ValueError):
                validate_records(records, self.cases, root)

    def test_path_escape_redaction_and_synthetic_prevention_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = self.passed_records(root)
            for path in ("../outside.txt", str(root / "redacted.txt")):
                bad = copy.deepcopy(records)
                bad[0]["evidence"][0]["path"] = path
                with self.assertRaises(ValueError):
                    validate_records(bad, self.cases, root)
            records[0]["synthetic"] = True
            with self.assertRaises(ValueError):
                validate_records(records, self.cases, root)
            records[0]["synthetic"] = False
            records[0]["evidence"][0]["redacted"] = False
            with self.assertRaises(ValueError):
                validate_records(records, self.cases, root)

    def test_scenario_labels_and_positive_negative_coverage(self):
        samples = load_samples(ROOT / "detection/scenarios.ndjson")
        ids = {event["commandshield"]["fixture_id"] for event in samples}
        self.assertEqual(len(samples), 10)
        expected = {f"{family}-{kind}-01" for family in ("PS", "CMD", "WMI", "PSEXEC") for kind in ("POS", "NEG")}
        expected.update({"PSEXEC-SERVICE-POS-01", "PSEXEC-SERVICE-NEG-01"})
        self.assertEqual(ids, expected)

    def test_matrix_ids_and_case_dependencies_are_known(self):
        matrix = (ROOT / "tests/test-matrix.md").read_text()
        task_ids = {task["id"] for task in json.loads((ROOT / ".github/project/tasks.json").read_text())}
        for case in self.cases:
            self.assertIn(f"| {case['id']} |", matrix)
            self.assertTrue(set(case["dependencies"]).issubset(task_ids))
            for field in ("pass", "fail", "source"):
                self.assertTrue(case[field].strip())


if __name__ == "__main__":
    unittest.main()
