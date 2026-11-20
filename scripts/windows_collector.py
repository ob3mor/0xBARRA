"""Rawda/Omar: live private Windows source -> durable spool -> verified loopback TLS."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

if __package__ in (None,''):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.collector import Spool
from scripts.elastic_client import ApiError,Client
from scripts.init_local import secure_directory
ROOT=Path(__file__).resolve().parents[1]
CHANNELS=('Security','Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-Sysmon/Operational',
          'Microsoft-Windows-AppLocker/EXE and DLL','Microsoft-Windows-AppLocker/MSI and Script',
          'Microsoft-Windows-Windows Defender/Operational','System')
# PowerShell Core is installed on some endpoints only; probe once at startup so
# its 4104 script-block events are collected wherever the channel exists.
OPTIONAL_CHANNELS=('PowerShellCore/Operational',)

def available_channels(channels):
    available=[]
    for channel in channels:
        result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',
                    "Get-WinEvent -ListLog '"+channel+"' -ErrorAction Stop | Out-Null"],capture_output=True,timeout=60)
        if result.returncode==0:
            available.append(channel)
    return available


def run_once(state, channels, spool, mapper, client, index):
    def read_channel(channel):
        result=subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(ROOT/'windows/logging/Export-Events.ps1'),
                    '-Channel',channel,'-AfterRecordId',str(state['channels'].get(channel,0)),'-SinceUtc',state['since']],capture_output=True,timeout=60)
        if result.returncode:
            raise RuntimeError('A source channel is unavailable, disabled, denied, reset or failed; checkpoint not advanced')
        return channel,json.loads(result.stdout.decode('utf-8-sig',errors='strict'))
    # Native PowerShell startup is significant on hosted Windows. Read bounded
    # independent channels concurrently; queue writes/checkpoints stay serial.
    with ThreadPoolExecutor(max_workers=min(4,max(1,len(channels)))) as readers:
        for channel,record in readers.map(read_channel,channels):
            events=[mapper.normalize(item,private_live=True) for item in record['records']]
            spool.enqueue(events)
            if record['records']:
                state['channels'][channel]=max(int(item['record_id']) for item in record['records'])
    # A failed delivery leaves committed events queued and will be replayed on restart.
    delivered=spool.flush(client,index)
    spool.prune_delivered()
    return delivered


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private-state',type=Path,required=True)
    parser.add_argument('--api-key-file',type=Path,required=True)
    parser.add_argument('--ca',type=Path,required=True)
    parser.add_argument('--index',required=True)
    parser.add_argument('--once',action='store_true')
    parser.add_argument('--channel',action='append',choices=CHANNELS+OPTIONAL_CHANNELS)
    args=parser.parse_args()
    if os.name!='nt':parser.error('Native Windows event access requires Windows')
    secure_directory(args.private_state)
    checkpoint=args.private_state/'checkpoint.json'
    state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {'since':(dt.datetime.now(dt.timezone.utc)-dt.timedelta(minutes=10)).isoformat(),'channels':{}}
    key=args.api_key_file.read_text().strip()
    if not re.fullmatch(r'[A-Za-z0-9+/=_-]+',key):raise ValueError('Malformed encoded API key')
    client=Client('ApiKey '+key,args.ca)
    spec=importlib.util.spec_from_file_location('windows_mapper',ROOT/'logging/elastic/normalize_windows.py')
    mapper=importlib.util.module_from_spec(spec);spec.loader.exec_module(mapper)
    spool=Spool(args.private_state/'events.sqlite')
    try:
        channels=args.channel or CHANNELS+tuple(available_channels(OPTIONAL_CHANNELS))
        while True:
            try:
                sent=run_once(state,channels,spool,mapper,client,args.index)
                print(json.dumps({'delivered_or_replayed':sent,'pending':spool.pending()}),flush=True)
            except (OSError,ApiError,RuntimeError) as error:
                print(json.dumps({'status':'retry_required','error_type':type(error).__name__,'pending':spool.pending()}),flush=True)
                if args.once:raise
            finally:
                temp=checkpoint.with_suffix('.tmp')
                temp.write_text(json.dumps(state),encoding='utf-8')
                temp.replace(checkpoint)
            if args.once:break
            time.sleep(5)
    finally:spool.close()


if __name__=='__main__':
    try:main()
    except (Exception,KeyboardInterrupt) as error:
        print('Collector stopped; inspect private state. Error type: '+type(error).__name__,file=sys.stderr)
        raise SystemExit(1)
