"""Arwa: explicit source-to-ECS allowlist mapping and lab pseudonymization."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re


def normalize(record):
    channel, code = record['channel'], str(record['code'])
    data = record['data']
    valid = {('Security', '4688'), ('Microsoft-Windows-Sysmon/Operational', '1'),
             ('Microsoft-Windows-PowerShell/Operational', '4104'), ('PowerShellCore/Operational', '4104')}
    if (channel, code) not in valid:
        raise ValueError('Unsupported provider/channel contract')
    providers = {'Security':'Microsoft-Windows-Security-Auditing', 'Microsoft-Windows-Sysmon/Operational':'Microsoft-Windows-Sysmon',
                 'Microsoft-Windows-PowerShell/Operational':'Microsoft-Windows-PowerShell', 'PowerShellCore/Operational':'PowerShellCore'}
    if record.get('provider') != providers[channel]:
        raise ValueError('Provider identity does not match its source channel')
    time = dt.datetime.fromisoformat(record['timestamp'].replace('Z', '+00:00'))
    if time.tzinfo is None:
        raise ValueError('Source time requires a timezone')
    identity = f"{channel}:{record['record_id']}:{record['timestamp']}"
    event = {'@timestamp': time.isoformat(), 'host': {'name': 'COMMANDSHIELD-LAB'},
             'event': {'code': code, 'kind': 'event', 'provider': record['provider'], 'id': hashlib.sha256(identity.encode()).hexdigest()},
             'winlog': {'channel': channel, 'record_id': str(record['record_id'])},
             'commandshield': {'synthetic': False, 'origin': 'redacted-windows-lab-source', 'mapping_version': 1}}
    if code == '4104':
        text = data.get('ScriptBlockText', '')
        if not re.search(r'COMMANDSHIELD_[a-fA-F0-9]{32}', text):
            raise ValueError('Only generated benign marker script blocks may be exported')
        # Do not publish script contents, paths or caller identity.
        event['message'] = 'Write-Output COMMANDSHIELD_REDACTED_MARKER'
        event['event']['category'] = ['process']
    else:
        image = data.get('Image') if code == '1' else data.get('NewProcessName')
        command = data.get('CommandLine', '')
        if not image or not re.search(r'COMMANDSHIELD_[a-fA-F0-9]{32}', command):
            raise ValueError('Only generated benign marker process events may be exported')
        name = str(image).replace('\\', '/').rsplit('/', 1)[-1].lower()
        parent = data.get('ParentImage') if code == '1' else data.get('ParentProcessName')
        event['user'] = {'name': 'lab-test-user'}
        event['process'] = {'name': name, 'command_line': f'{name} COMMANDSHIELD_REDACTED_MARKER'}
        if parent:
            event['process']['parent'] = {'name': str(parent).replace('\\', '/').rsplit('/', 1)[-1].lower()}
        event['event']['category'] = ['process']
    return event


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    records = json.loads(args.input.read_text(encoding='utf-8-sig'))
    if isinstance(records, dict):
        records = [records]
    events = [normalize(record) for record in records]
    if not events:
        raise ValueError('No marker records available')
    with args.output.open('x', encoding='utf-8') as stream:
        for event in events:
            stream.write(json.dumps(event) + '\n')
    print(f'Exported {len(events)} actual, redacted lab source events; no raw command or identity was exported.')


if __name__ == '__main__':
    main()
