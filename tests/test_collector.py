import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from scripts.collector import Spool, identity
from scripts.elastic_client import ApiError

ROOT = Path(__file__).resolve().parents[1]


class Receiver:
    def __init__(self, fail=False):
        self.fail, self.docs = fail, {}

    def request(self, path, method, body):
        if self.fail:
            raise ApiError(503)
        event_id = path.split('/')[-1].split('?')[0]
        if event_id in self.docs:
            raise ApiError(409)
        self.docs[event_id] = body


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.events = [json.loads(line) for line in (ROOT / 'detection/scenarios.ndjson').read_text().splitlines()]

    def test_outage_persistence_and_idempotent_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'spool.db'
            spool = Spool(path)
            spool.enqueue(self.events)
            receiver = Receiver(fail=True)
            with self.assertRaises(ApiError):
                spool.flush(receiver, 'commandshield-test')
            self.assertEqual(spool.pending(), len(self.events))
            spool.close()
            spool = Spool(path)
            receiver.fail = False
            self.assertEqual(spool.flush(receiver, 'commandshield-test'), len(self.events))
            spool.enqueue(self.events)
            self.assertEqual(spool.pending(), 0)
            self.assertEqual(len(receiver.docs), len(self.events))
            spool.close()

    def test_capacity_is_atomic_and_no_data_silently_dropped(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = Spool(Path(directory) / 'spool.db', capacity=1)
            with self.assertRaises(BufferError):
                spool.enqueue(self.events)
            self.assertEqual(spool.pending(), 0)
            spool.enqueue([self.events[0]])
            self.assertEqual(spool.pending(), 1)
            changed = json.loads(json.dumps(self.events[0]))
            changed['message'] = 'different payload'
            with self.assertRaises(ValueError):
                spool.enqueue([changed])
            spool.close()

    def test_invalid_identity_and_wildcard_target(self):
        for event in ({}, {'@timestamp': '2026-01-01T00:00:00'}, {'@timestamp': '2026-01-01T00:00:00Z', 'commandshield': {'synthetic': True}}):
            with self.assertRaises(ValueError):
                identity(event)
        with tempfile.TemporaryDirectory() as directory:
            spool = Spool(Path(directory) / 'spool.db')
            for target in ('*', 'logs-*', 'commandshield-*', '../other'):
                with self.assertRaises(ValueError):
                    spool.flush(Receiver(), target)
            spool.close()

    def test_source_mapper_never_exports_identity_or_raw_script(self):
        spec = importlib.util.spec_from_file_location('normalize_windows', ROOT / 'logging/elastic/normalize_windows.py')
        mapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mapper)
        raw = {'timestamp': '2026-01-01T00:00:00Z', 'channel': 'Security', 'code': '4688', 'record_id': '1',
               'provider': 'Microsoft-Windows-Security-Auditing', 'data': {'NewProcessName': r'C:\Users\PrivatePerson\cmd.exe',
               'CommandLine': 'cmd.exe /c echo COMMANDSHIELD_' + 'a' * 32, 'SubjectUserName': 'PrivatePerson'}}
        event = mapper.normalize(raw)
        text = json.dumps(event)
        self.assertNotIn('PrivatePerson', text)
        self.assertFalse(event['commandshield']['synthetic'])
        self.assertEqual(identity(event), identity(event))
        raw['data']['CommandLine'] = 'unapproved private command'
        with self.assertRaises(ValueError):
            mapper.normalize(raw)


if __name__ == '__main__':
    unittest.main()
