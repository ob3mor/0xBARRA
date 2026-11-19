from contextlib import closing
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from scripts.collector import Spool, identity
from scripts.elastic_client import ApiError
from scripts.windows_collector import run_once

ROOT = Path(__file__).resolve().parents[1]


class Receiver:
    def __init__(self, fail=False):
        self.fail, self.docs = fail, {}
        self.rejected=set();self.calls=[];self.lose_response=False

    def request(self, path, method, body, headers=None):
        if self.fail:
            raise ApiError(503)
        self.calls.append(len(body))
        lines=[json.loads(line) for line in body.decode().splitlines()]
        items=[]
        for action,event in zip(lines[::2],lines[1::2]):
            event_id=action['create']['_id']
            status=503 if event_id in self.rejected else 409 if event_id in self.docs else 201
            if status==201:self.docs[event_id]=event
            items.append({'create':{'_id':event_id,'status':status}})
        if self.lose_response:raise ApiError(503)
        return {'items':items}


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.events = [json.loads(line) for line in (ROOT / 'detection/scenarios.ndjson').read_text().splitlines()]

    def test_live_collector_drains_a_full_spool_after_an_outage(self):
        state = {'since': '2026-01-01T00:00:00Z', 'channels': {}}
        mapper = SimpleNamespace(normalize=lambda record, private_live: self.events[record['record_id'] - 1])
        receiver = Receiver(fail=True)
        index = 'commandshield-test'

        with (
            tempfile.TemporaryDirectory() as directory,
            closing(Spool(Path(directory) / 'spool.db', capacity=2)) as spool,
            patch('scripts.windows_collector.subprocess.run') as read,
        ):
            read.return_value.returncode = 0
            for record_id in (1, 2):
                read.return_value.stdout = json.dumps({'records': [{'record_id': record_id}]}).encode()
                with self.assertRaises(ApiError):
                    run_once(state, ['Security'], spool, mapper, receiver, index)
                self.assertEqual(state['channels']['Security'], record_id)
                self.assertEqual(spool.pending(), record_id)

            read.return_value.stdout = b'{"records":[{"record_id":3}]}'
            with self.assertRaises(BufferError):
                run_once(state, ['Security'], spool, mapper, receiver, index)
            self.assertEqual(state['channels']['Security'], 2)
            self.assertEqual(spool.pending(), 2)

            receiver.fail = False
            self.assertEqual(run_once(state, ['Security'], spool, mapper, receiver, index), 3)
            self.assertEqual(state['channels']['Security'], 3)
            self.assertEqual(spool.pending(), 0)
            self.assertEqual(receiver.docs, {identity(event): event for event in self.events[:3]})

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

    def test_partial_bulk_failure_retains_only_unacknowledged_items(self):
        with tempfile.TemporaryDirectory() as directory:
            spool=Spool(Path(directory)/'spool.db');spool.enqueue(self.events)
            receiver=Receiver();receiver.rejected={identity(self.events[2])}
            with self.assertRaises(ApiError):spool.flush(receiver,'commandshield-test')
            self.assertEqual(spool.pending(),1)
            self.assertEqual(len(receiver.docs),len(self.events)-1)
            receiver.rejected.clear()
            self.assertEqual(spool.flush(receiver,'commandshield-test'),1)
            self.assertEqual(len(receiver.docs),len(self.events));spool.close()

    def test_lost_bulk_response_replays_without_duplicates(self):
        with tempfile.TemporaryDirectory() as directory:
            spool=Spool(Path(directory)/'spool.db');spool.enqueue(self.events)
            receiver=Receiver();receiver.lose_response=True
            with self.assertRaises(ApiError):spool.flush(receiver,'commandshield-test')
            self.assertEqual(spool.pending(),len(self.events))
            receiver.lose_response=False
            self.assertEqual(spool.flush(receiver,'commandshield-test'),len(self.events))
            self.assertEqual(len(receiver.docs),len(self.events));spool.close()

    def test_bulk_byte_bound_avoids_a_refresh_request_for_each_event(self):
        with tempfile.TemporaryDirectory() as directory:
            events=json.loads(json.dumps(self.events[:5]))
            for event in events:event['message']='x'*900000
            spool=Spool(Path(directory)/'spool.db');spool.enqueue(events)
            receiver=Receiver();self.assertEqual(spool.flush(receiver,'commandshield-test'),5)
            self.assertEqual(len(receiver.calls),2)
            self.assertTrue(all(size<=4*1024*1024 for size in receiver.calls));spool.close()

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

    def test_byte_bound_rolls_back_batch_and_releases_delivered_space(self):
        with tempfile.TemporaryDirectory() as directory:
            size=len(json.dumps(self.events[0],sort_keys=True,separators=(',',':')).encode())
            spool=Spool(Path(directory)/'spool.db',max_payload_bytes=size,max_event_bytes=size)
            with self.assertRaises(BufferError):
                spool.enqueue(self.events[:2])
            self.assertEqual(spool.pending(),0)
            spool.enqueue(self.events[:1])
            spool.enqueue(self.events[:1])
            spool.flush(Receiver(),'commandshield-test')
            spool.prune_delivered()
            spool.enqueue(self.events[:1])
            self.assertEqual(spool.pending(),1)
            spool.close()

    def test_private_source_contract_service_policy_and_scripts(self):
        from scripts.check_ecs import check_event
        spec=importlib.util.spec_from_file_location('normalize_windows',ROOT/'logging/elastic/normalize_windows.py')
        mapper=importlib.util.module_from_spec(spec);spec.loader.exec_module(mapper)
        raw={'timestamp':'2026-01-01T00:00:00Z','computer':'PRIVATE-HOST','record_id':17,'data':{}}
        for channel,provider,code,data in (
            ('Security','Microsoft-Windows-Security-Auditing','4697',{'ServiceName':'LabService','ServiceFileName':r'C:\private\service.exe'}),
            ('System','Service Control Manager','7045',{'ServiceName':'LabService','ImagePath':r'C:\private\service.exe'}),
            ('Microsoft-Windows-AppLocker/MSI and Script','Microsoft-Windows-AppLocker','8007',{}),
            ('Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Windows Defender','1122',{}),
            ('Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-PowerShell','4104',{'ScriptBlockText':'private original script'})):
            record=dict(raw,channel=channel,provider=provider,code=code,data=data)
            event=mapper.normalize(record,private_live=True)
            self.assertEqual(check_event(event)[0],[])
            self.assertEqual(event['host']['name'],'PRIVATE-HOST')
            self.assertFalse(event['commandshield']['synthetic'])
            with self.assertRaises(ValueError):mapper.normalize(record)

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
