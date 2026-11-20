"""Omar/Rawda: bounded durable batch collector with explicit redacted input contracts."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys
import urllib.error

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.elastic_client import ApiError, Client


def identity(event):
    if not isinstance(event, dict):
        raise ValueError('Event must be an object')
    timestamp = event.get('@timestamp')
    try:
        parsed = dt.datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise ValueError('Event needs a timezone-aware timestamp') from None
    marker = event.get('commandshield', {})
    if marker.get('synthetic') is True:
        key = marker.get('fixture_id')
        if not isinstance(key, str) or not key:
            raise ValueError('Synthetic event needs a fixture ID')
    elif marker.get('synthetic') is False and marker.get('origin') in ('redacted-windows-lab-source','windows-private-source'):
        key = ':'.join(str(x) for x in (event.get('host', {}).get('name'), event.get('winlog', {}).get('channel'), event.get('winlog', {}).get('record_id'), timestamp))
        if any(x is None for x in (event.get('host', {}).get('name'), event.get('winlog', {}).get('channel'), event.get('winlog', {}).get('record_id'))):
            raise ValueError('Actual event needs host/channel/source record identity')
    else:
        raise ValueError('Only explicit synthetic fixtures or allowlist-redacted lab events are accepted')
    return hashlib.sha256(key.encode()).hexdigest()


class Spool:
    def __init__(self, path, capacity=10000, max_payload_bytes=64*1024*1024, max_event_bytes=1024*1024):
        if min(capacity, max_payload_bytes, max_event_bytes) < 1:
            raise ValueError('Spool bounds must be positive')
        self.db = sqlite3.connect(path)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS queue (id TEXT PRIMARY KEY, payload TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0)')
        self.db.commit()
        self.capacity = capacity
        self.max_payload_bytes, self.max_event_bytes = max_payload_bytes, max_event_bytes

    def enqueue(self, events):
        with self.db:
            # Serialize the capacity check and insertion across collector processes.
            self.db.execute('BEGIN IMMEDIATE')
            size = self.db.execute('SELECT COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM queue').fetchone()[0]
            for event in events:
                event_id = identity(event)
                payload = json.dumps(event, sort_keys=True, separators=(',', ':'))
                payload_size = len(payload.encode('utf-8'))
                existing = self.db.execute('SELECT payload FROM queue WHERE id=?', (event_id,)).fetchone()
                if existing:
                    if existing[0] != payload:
                        raise ValueError('Source identity reused with different payload; refusing silent replacement')
                    continue
                if payload_size > self.max_event_bytes or size + payload_size > self.max_payload_bytes:
                    raise BufferError('Spool payload byte bound reached; transaction was not committed')
                if self.db.execute('SELECT COUNT(*) FROM queue').fetchone()[0] >= self.capacity:
                    raise BufferError('Spool capacity reached; no data was silently dropped')
                self.db.execute('INSERT INTO queue(id,payload) VALUES (?,?)', (event_id, payload))
                size += payload_size

    def pending(self):
        return self.db.execute('SELECT COUNT(*) FROM queue WHERE delivered=0').fetchone()[0]

    def flush(self, client, index):
        if not re.fullmatch(r'commandshield-[a-z0-9-]+', index):
            raise ValueError('Collector target must be an explicit CommandShield index, never a wildcard')
        sent = 0
        rows=iter(self.db.execute('SELECT id,payload FROM queue WHERE delivered=0 ORDER BY rowid').fetchall())
        carry=None
        while True:
            batch=[];lines=[];size=0
            while len(batch)<100:
                row=carry or next(rows,None)
                carry=None
                if row is None:break
                event_id,payload=row
                action=json.dumps({'create':{'_id':event_id}},separators=(',',':'))
                length=len((action+'\n'+payload+'\n').encode('utf-8'))
                if batch and size+length>4*1024*1024:
                    carry=row;break
                batch.append(row);lines.extend([action,payload]);size+=length
            if not batch:break
            # Keep create_doc-only credentials: explicit bulk refresh needs
            # maintenance privileges. Normal index refresh handles visibility;
            # lab verification can request a barrier with its separate admin.
            response=client.request(f'/{index}/_bulk','POST',('\n'.join(lines)+'\n').encode('utf-8'),
                headers={'Content-Type':'application/x-ndjson'})
            items=response.get('items',[])
            if len(items)!=len(batch):raise ValueError('Bulk response is incomplete; pending records retained')
            accepted=[];failures=[]
            for (event_id,_),item in zip(batch,items):
                result=item.get('create',{})
                if result.get('_id')!=event_id or type(result.get('status')) is not int:
                    raise ValueError('Bulk acknowledgement identity/status mismatch; pending records retained')
                if result['status'] in (201,409):accepted.append(event_id)
                else:failures.append(result['status'])
            # A lost response leaves all IDs pending. Partial success commits
            # only matching successful/duplicate IDs; every failed item stays.
            with self.db:
                self.db.executemany('UPDATE queue SET delivered=1 WHERE id=?',[(event_id,) for event_id in accepted])
            sent+=len(accepted)
            if failures:raise ApiError(failures[0])
        return sent

    def close(self):
        self.db.close()

    def prune_delivered(self):
        # Elasticsearch _create retains stable-ID deduplication after local receipt pruning.
        with self.db:
            self.db.execute('DELETE FROM queue WHERE delivered=1')


def deliver_batch(spool, events, client, index):
    # Deliver and prune any backlog before enqueueing new input, so a spool
    # that filled during an outage drains instead of rejecting fresh events.
    # New input is still queued when delivery is down; a truly full spool
    # raises BufferError and retains every pending record.
    delivered = 0
    delivery_error = None
    try:
        delivered = spool.flush(client, index)
    except (OSError, ApiError) as error:
        delivery_error = error
    spool.prune_delivered()
    spool.enqueue(events)
    if delivery_error is not None:
        raise delivery_error
    delivered += spool.flush(client, index)
    spool.prune_delivered()
    return delivered


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('--spool', type=Path, required=True)
    parser.add_argument('--index', required=True)
    parser.add_argument('--api-key-file', type=Path, required=True)
    parser.add_argument('--ca', type=Path, required=True)
    args = parser.parse_args()
    spool = Spool(args.spool)
    try:
        events = [json.loads(line) for line in args.input.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
        key = args.api_key_file.read_text().strip()
        if not re.fullmatch(r'[A-Za-z0-9+/=_-]+', key):
            raise ValueError('Malformed encoded API key file')
        sent = deliver_batch(spool, events, Client('ApiKey ' + key, args.ca), args.index)
        print(json.dumps({'delivered_or_replayed': sent, 'pending': spool.pending()}))
    finally:
        spool.close()


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, BufferError, ApiError, urllib.error.URLError, sqlite3.Error) as error:
        print(f'Collector stopped safely: {type(error).__name__}; pending records remain in the spool.', file=sys.stderr)
        raise SystemExit(1)
