import copy
import json
from pathlib import Path
import tempfile
import unittest
import yaml

from scripts.init_local import prepare, SECRET_NAMES
from scripts.validate_samples import load_samples, validate_event
from scripts.validate_repository import validate_compose, validate_tasks

ROOT = Path(__file__).resolve().parents[1]


class FixtureContracts(unittest.TestCase):
    def setUp(self):
        self.events = load_samples(ROOT / "tests/fixtures/events.ndjson")

    def test_all_required_channels_represented(self):
        self.assertEqual({e["event"]["code"] for e in self.events}, {"4688", "4104", "1", "1121", "1122"})

    def test_real_data_cannot_masquerade_as_fixture(self):
        event = copy.deepcopy(self.events[0])
        event["commandshield"]["synthetic"] = False
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_missing_host_rejected(self):
        event = copy.deepcopy(self.events[0])
        del event["host"]
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_numeric_code_rejected(self):
        event = copy.deepcopy(self.events[0])
        event["event"]["code"] = 4688
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_wrong_channel_rejected(self):
        event = copy.deepcopy(self.events[0])
        event["winlog"]["channel"] = "System"
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_missing_process_context_rejected(self):
        event = copy.deepcopy(self.events[0])
        del event["process"]["command_line"]
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_naive_timestamp_rejected(self):
        event = copy.deepcopy(self.events[0])
        event["@timestamp"] = "2026-01-01T00:00:00"
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_audit_is_not_block(self):
        event = copy.deepcopy(self.events[-2])
        event["commandshield"]["policy_outcome"] = "blocked"
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_telemetry_is_not_verified_alert(self):
        event = copy.deepcopy(self.events[0])
        event["event"]["kind"] = "alert"
        with self.assertRaises(ValueError):
            validate_event(event)

    def test_malformed_and_empty_fixture_files(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.ndjson"
            for text in ("", "{broken}"):
                path.write_text(text)
                with self.assertRaises(ValueError):
                    load_samples(path)


class LocalBootstrap(unittest.TestCase):
    def test_idempotent_and_unique_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / ".env.example").write_text("STACK_VERSION=example\n")
            prepare(base)
            before = {name: (base / "secrets" / f"{name}.txt").read_text() for name in SECRET_NAMES}
            self.assertEqual(len(set(before.values())), len(SECRET_NAMES))
            for secret in before.values():
                self.assertRegex(secret, r"^[a-f0-9]{64}\n$")
            (base / ".env").write_text("OPERATOR_SETTING=preserved\n")
            prepare(base)
            self.assertEqual(before, {name: (base / "secrets" / f"{name}.txt").read_text() for name in SECRET_NAMES})
            self.assertEqual((base / ".env").read_text(), "OPERATOR_SETTING=preserved\n")

    def test_invalid_existing_secret_is_not_replaced(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            (base / "secrets").mkdir()
            path = base / "secrets/elastic_password.txt"
            path.write_text("invalid-existing-value")
            with self.assertRaises(ValueError):
                prepare(base)
            self.assertEqual(path.read_text(), "invalid-existing-value")


class InfrastructureGuardrails(unittest.TestCase):
    def setUp(self):
        self.config = yaml.safe_load((ROOT / "infra/local/compose.yaml").read_text())

    def test_checked_in_compose_security(self):
        validate_compose(self.config)

    def test_public_port_is_rejected(self):
        self.config["services"]["elasticsearch"]["ports"] = ["0.0.0.0:9200:9200"]
        with self.assertRaises(ValueError):
            validate_compose(self.config)

    def test_disabled_tls_is_rejected(self):
        self.config["services"]["elasticsearch"]["environment"]["xpack.security.http.ssl.enabled"] = "false"
        with self.assertRaises(ValueError):
            validate_compose(self.config)

    def test_trial_license_is_rejected(self):
        self.config["services"]["elasticsearch"]["environment"]["xpack.license.self_generated.type"] = "trial"
        with self.assertRaises(ValueError):
            validate_compose(self.config)

    def test_nonroot_host_secret_mount_is_rejected(self):
        self.config["services"]["kibana"]["secrets"] = ["kibana_password"]
        with self.assertRaises(ValueError):
            validate_compose(self.config)

    def test_dependency_graph_and_invalid_references(self):
        tasks = json.loads((ROOT / ".github/project/tasks.json").read_text())
        validate_tasks(tasks)
        tasks[0]["dependencies"] = ["CS-missing"]
        with self.assertRaises(ValueError):
            validate_tasks(tasks)

    def test_dependency_cycle_is_rejected(self):
        tasks = [{"id": "A", "priority": "P0", "dependencies": ["B"]},
                 {"id": "B", "priority": "P1", "dependencies": ["A"]}]
        with self.assertRaises(ValueError):
            validate_tasks(tasks)


if __name__ == "__main__":
    unittest.main()
