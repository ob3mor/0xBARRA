import json
from pathlib import Path
import unittest

from scripts.check_rules_live import matched_fixture_ids

ROOT = Path(__file__).resolve().parents[1]


class RuleContractTests(unittest.TestCase):
    def test_payloads_disabled_scoped_and_expectations_have_no_benign_ids(self):
        rules = json.loads((ROOT / "detection/rules/candidates.json").read_text())
        expectations = json.loads((ROOT / "detection/rules/expectations.json").read_text())
        fixtures = {json.loads(line)["commandshield"]["fixture_id"] for line in (ROOT / "detection/scenarios.ndjson").read_text().splitlines()}
        self.assertEqual(len(rules), 4)
        self.assertEqual({rule["rule_id"] for rule in rules}, set(expectations))
        for rule in rules:
            self.assertIs(rule["enabled"], False)
            self.assertEqual(rule["index"], ["commandshield-rule-test-*"])
            self.assertEqual(rule["language"], "eql")
            self.assertEqual(rule["type"], "eql")
            self.assertTrue(rule["false_positives"])
            self.assertNotIn("actions", rule)
            self.assertTrue(set(expectations[rule["rule_id"]]).issubset(fixtures))
            self.assertTrue(all("-POS-" in label for label in expectations[rule["rule_id"]]))

    def test_real_response_parser_events_sequences_and_empty_negatives(self):
        event = {"_source": {"commandshield": {"fixture_id": "UNIT-POS-01"}}}
        self.assertEqual(matched_fixture_ids({"hits": {"events": [event]}}), ["UNIT-POS-01"])
        self.assertEqual(matched_fixture_ids({"hits": {"sequences": [{"events": [event, event]}]}}), ["UNIT-POS-01"])
        self.assertEqual(matched_fixture_ids({"hits": {"events": []}}), [])

    def test_incomplete_search_is_never_negative_evidence(self):
        for field in ("is_partial", "is_running", "timed_out"):
            with self.assertRaises(ValueError):
                matched_fixture_ids({field: True, "hits": {"events": []}})


if __name__ == "__main__":
    unittest.main()
