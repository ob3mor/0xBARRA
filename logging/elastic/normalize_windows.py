"""Arwa: explicit source-to-ECS allowlist mapping and lab pseudonymization."""
import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path
import re


def normalize(record, private_live=False):
    channel, code = record['channel'], str(record['code'])
    data = record['data']
    valid = {('Security', '4688'), ('Microsoft-Windows-Sysmon/Operational', '1'),
             ('Microsoft-Windows-PowerShell/Operational', '4104'), ('PowerShellCore/Operational', '4104')}
    if private_live:
        valid.update({('Security','4697'),('System','7045'),('Microsoft-Windows-AppLocker/EXE and DLL','8003'),
                      ('Microsoft-Windows-AppLocker/EXE and DLL','8004'),('Microsoft-Windows-AppLocker/MSI and Script','8006'),
                      ('Microsoft-Windows-AppLocker/MSI and Script','8007'),('Microsoft-Windows-Windows Defender/Operational','1121'),
                      ('Microsoft-Windows-Windows Defender/Operational','1122')})
    if (channel, code) not in valid:
        raise ValueError('Unsupported provider/channel contract')
    providers = {'Security':'Microsoft-Windows-Security-Auditing', 'Microsoft-Windows-Sysmon/Operational':'Microsoft-Windows-Sysmon',
                 'Microsoft-Windows-PowerShell/Operational':'Microsoft-Windows-PowerShell', 'PowerShellCore/Operational':'PowerShellCore',
                 'Microsoft-Windows-AppLocker/EXE and DLL':'Microsoft-Windows-AppLocker','Microsoft-Windows-AppLocker/MSI and Script':'Microsoft-Windows-AppLocker',
                 'Microsoft-Windows-Windows Defender/Operational':'Microsoft-Windows-Windows Defender','System':'Service Control Manager'}
    if record.get('provider') != providers[channel]:
        raise ValueError('Provider identity does not match its source channel')
    time = dt.datetime.fromisoformat(record['timestamp'].replace('Z', '+00:00'))
    if time.tzinfo is None:
        raise ValueError('Source time requires a timezone')
    identity = f"{channel}:{record['record_id']}:{record['timestamp']}"
    event = {'@timestamp': time.isoformat(), 'host': {'name': record['computer'] if private_live else 'COMMANDSHIELD-LAB'},
             'event': {'code': code, 'kind': 'event', 'provider': record['provider'], 'id': hashlib.sha256(identity.encode()).hexdigest()},
             'winlog': {'channel': channel, 'record_id': str(record['record_id'])},
             'commandshield': {'synthetic': False, 'origin': 'windows-private-source' if private_live else 'redacted-windows-lab-source', 'mapping_version': 1}}
    if code == '4104':
        text = data.get('ScriptBlockText', '')
        if not private_live and not re.search(r'COMMANDSHIELD_[a-fA-F0-9]{32}', text):
            raise ValueError('Only generated benign marker script blocks may be exported')
        # Do not publish script contents, paths or caller identity.
        event['message'] = text if private_live else 'Write-Output COMMANDSHIELD_REDACTED_MARKER'
        event['event']['category'] = ['process']
    elif code in ('4688','1'):
        image = data.get('Image') if code == '1' else data.get('NewProcessName')
        command = data.get('CommandLine', '')
        if not image or (not private_live and not re.search(r'COMMANDSHIELD_[a-fA-F0-9]{32}', command)):
            raise ValueError('Only generated benign marker process events may be exported')
        name = str(image).replace('\\', '/').rsplit('/', 1)[-1].lower()
        parent = data.get('ParentImage') if code == '1' else data.get('ParentProcessName')
        event['user'] = {'name': (data.get('User') or data.get('SubjectUserName') or 'unknown') if private_live else 'lab-test-user'}
        event['process'] = {'name': name}
        if private_live:
            event['process']['executable']=image
            if command:event['process']['command_line']=command
        else:event['process']['command_line']=f'{name} COMMANDSHIELD_REDACTED_MARKER'
        if parent:
            event['process']['parent'] = {'name': str(parent).replace('\\', '/').rsplit('/', 1)[-1].lower()}
        event['event']['category'] = ['process']
    elif code in ('7045','4697'):
        event['service']={'name':data.get('ServiceName',''),'executable':data.get('ImagePath') or data.get('ServiceFileName','')}
        event['event']['category']=['configuration']
    else:
        outcomes={'8003':'audited','8004':'blocked','8006':'audited','8007':'blocked','1121':'blocked','1122':'audited'}
        event['commandshield']['policy_outcome']=outcomes[code]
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
