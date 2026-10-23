"""Disposable Windows-native TLS Elasticsearch: direct collector latency and offline prevention."""
import argparse
import base64
import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile

if __package__ in (None,''):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from scripts.collector import Spool,identity
from scripts.elastic_client import Client,ApiError
from scripts.init_local import secure_directory
from scripts.integration_lab import mappings

ROOT=Path(__file__).resolve().parents[1]
VERSION='9.5.5'


def guard():
    if os.name!='nt' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise RuntimeError('This mutation harness requires a disposable GitHub-hosted Windows runner')


def unpack(archive,target):
    with zipfile.ZipFile(archive) as zipped:
        if any(not (target/name).resolve().is_relative_to(target.resolve()) for name in zipped.namelist()):
            raise ValueError('Archive path escapes the private lab directory')
        zipped.extractall(target)


def bat(home,name,*arguments,input=None):
    subprocess.run(['cmd.exe','/d','/c',str(home/'bin'/name),*arguments],input=input,
                   capture_output=True,check=True,timeout=120)


def client_for(context,collector=False):
    return Client('ApiKey '+context['ingest_key'] if collector else context['authorization'],Path(context['ca']))


def start(context):
    root=Path(context['root'])
    with (root/'server-private.log').open('ab') as log:
        process=subprocess.Popen(['cmd.exe','/d','/c',str(Path(context['home'])/'bin/elasticsearch.bat')],
            stdout=log,stderr=subprocess.STDOUT,creationflags=subprocess.CREATE_NO_WINDOW,
            env=dict(os.environ,ES_JAVA_OPTS='-Xms768m -Xmx768m'))
    client=client_for(context)
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        try:
            info=client.request('/')
            if info['cluster_name']!=context['cluster']:raise ValueError('Foreign loopback cluster')
            if client.request('/_license')['license']['type']!='basic':raise ValueError('Native node is not Basic')
            node=next(iter(client.request('/_nodes/_local/process')['nodes'].values()))
            context['pid']=node['process']['id']
            save(context)
            return process
        except (ApiError,OSError,urllib.error.URLError):
            if process.poll() is not None:raise RuntimeError('Native server exited; original log remains private') from None
            time.sleep(2)
    raise TimeoutError('Native server startup exceeded its bounded window')


def save(context):
    (Path(context['root'])/'context.json').write_text(json.dumps(context),encoding='utf-8')


def stop(context):
    client=client_for(context)
    if client.request('/')['cluster_name']!=context['cluster']:raise ValueError('Refusing to stop a foreign cluster')
    pid=next(iter(client.request('/_nodes/_local/process')['nodes'].values()))['process']['id']
    if pid!=context['pid']:raise ValueError('Native server process identity changed')
    os.kill(pid,signal.SIGTERM)
    deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        try:
            with socket.create_connection(('localhost',9200),timeout=1):pass
        except OSError:return
        time.sleep(1)
    raise TimeoutError('Native loopback server did not stop')


def mapper():
    spec=importlib.util.spec_from_file_location('direct_source_mapper',ROOT/'logging/elastic/normalize_windows.py')
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result)
    return result


def report(context,name,result):
    path=Path(context['root'])/'redacted/native-summary.json'
    data=json.loads(path.read_text()) if path.exists() else {'version':VERSION,'commit':os.environ.get('GITHUB_SHA'),
        'tested_at':dt.datetime.now(dt.timezone.utc).isoformat(),'run_url':'https://github.com/'+os.environ.get('GITHUB_REPOSITORY','')+'/actions/runs/'+os.environ.get('GITHUB_RUN_ID',''),'checks':{},
        'limitations':['Windows-native ephemeral node; not the Linux Compose deployment','No Windows VM snapshot recovery or independent reviewer claimed']}
    data['checks'][name]=result
    path.write_text(json.dumps(data,indent=2)+'\n')


def source_probe(context,source_path):
    records=json.loads(source_path.read_text(encoding='utf-8-sig'))
    expected=[mapper().normalize(record,private_live=True) for record in records]
    channels=sorted({record['channel'] for record in records})
    state={'since':min(record['timestamp'] for record in records),'channels':{
        channel:min(int(record['record_id']) for record in records if record['channel']==channel)-1 for channel in channels}}
    private_state=Path(context['root'])/'live-state'
    secure_directory(private_state)
    (private_state/'checkpoint.json').write_text(json.dumps(state),encoding='utf-8')
    key_file=Path(context['root'])/'ingest-private.key'
    key_file.write_text(context['ingest_key'],encoding='utf-8')
    arguments=[sys.executable,str(ROOT/'scripts/windows_collector.py'),'--once','--private-state',str(private_state),
        '--api-key-file',str(key_file),'--ca',context['ca'],'--index',context['index']]
    for channel in channels:arguments.extend(['--channel',channel])
    cli_started=dt.datetime.now(dt.timezone.utc)
    first_created=min(dt.datetime.fromisoformat(event['@timestamp']) for event in expected)
    try:completed=subprocess.run(arguments,capture_output=True,check=True,timeout=120)
    except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as error:
        import re
        match=re.search(r'Error type: ([A-Za-z]+)',(error.stderr or b'').decode('utf-8',errors='replace'))
        report(context,'direct_source_delivery',{'status':'FAIL','stage':'actual collector CLI','error_type':type(error).__name__,
            'collector_error_type':match.group(1) if match else None,
            'pre_cli_seconds':round((cli_started-first_created).total_seconds(),2),
            'collector_cli_seconds':round((dt.datetime.now(dt.timezone.utc)-cli_started).total_seconds(),2)})
        raise
    client=client_for(context)
    cli_result=json.loads(completed.stdout.decode('utf-8-sig').splitlines()[-1])
    for event in expected:
        if client.request('/'+context['index']+'/_doc/'+identity(event))['_source']!=event:
            raise ValueError('Direct source/index fields differ')
    maximum=max((dt.datetime.now(dt.timezone.utc)-dt.datetime.fromisoformat(event['@timestamp'])).total_seconds() for event in expected)
    report(context,'direct_source_delivery',{'status':'PASS' if maximum<=120 else 'FAIL','records_matched':len(expected),'event_codes':sorted({e['event']['code'] for e in expected}),
        'pre_cli_seconds':round((cli_started-first_created).total_seconds(),2),
        'collector_cli_seconds':round((dt.datetime.now(dt.timezone.utc)-cli_started).total_seconds(),2),
        'collector_records_delivered':cli_result.get('delivered_or_replayed'),
        'maximum_creation_to_verified_index_seconds':round(maximum,2),'native_exporter_and_live_collector':True,'collector_cli_once':True,'tls_verification':True,
        'transport':'Actual Windows event reader -> durable private spool -> same-VM TLS loopback Elasticsearch',
        'matched_fields':['host.name','@timestamp','event.code','winlog.channel','winlog.record_id','process fields when supplied'],
        'limitation':'Controlled local sample; not a remote-network latency SLA'})
    if maximum>120:raise ValueError('Direct source delivery exceeded the original 120-second window')
    (Path(context['root'])/'redacted/native-source-events.ndjson').write_text(''.join(json.dumps(mapper().normalize(record))+'\n' for record in records),encoding='utf-8')


def recover(context,source_path):
    records=json.loads(source_path.read_text(encoding='utf-8-sig'))
    if isinstance(records,dict):records=[records]
    events=[mapper().normalize(record,private_live=True) for record in records]
    if not any(e['event']['code']=='8004' for e in events):raise ValueError('No actual offline AppLocker block record')
    spool=Spool(Path(context['root'])/'offline.sqlite')
    try:
        spool.enqueue(events)
        try:spool.flush(client_for(context,True),context['index'])
        except (OSError,urllib.error.URLError,ApiError):pass
        else:raise ValueError('Native Elasticsearch was reachable during the outage')
        pending=spool.pending()
        if pending!=len(events):raise ValueError('Offline queue/source count mismatch')
        start(context)
        spool.flush(client_for(context,True),context['index'])
        client=client_for(context)
        client.request('/'+context['index']+'/_refresh','POST')
        for event in events:
            if client.request('/'+context['index']+'/_doc/'+identity(event))['_source']!=event:raise ValueError('Recovered policy source identity mismatch')
        before=client.request('/'+context['index']+'/_count')['count']
        with spool.db:spool.db.execute('UPDATE queue SET delivered=0')
        spool.flush(client_for(context,True),context['index'])
        after=client.request('/'+context['index']+'/_count')['count']
        if before!=after or spool.pending():raise ValueError('Offline policy replay lost records or duplicated data')
        report(context,'outage_and_local_prevention',{'status':'PASS','queued_policy_records':pending,'actual_8004_while_server_stopped':True,
            'replayed_duplicates':after-before,'source_index_content_matched':True,'scope':'Same Windows VM; AppLocker narrow test remains independent of stopped native Elasticsearch'})
    finally:spool.close()


def prepare(root):
    secure_directory(root)
    (root/'redacted').mkdir()
    archive=root/'distribution.zip'
    url=f'https://artifacts.elastic.co/downloads/elasticsearch/elasticsearch-{VERSION}-windows-x86_64.zip'
    expected=urllib.request.urlopen(url+'.sha512',timeout=60).read(4096).decode().split()[0]
    digest=hashlib.sha512()
    with urllib.request.urlopen(url,timeout=120) as response,archive.open('xb') as out:
        while chunk:=response.read(1024*1024):digest.update(chunk);out.write(chunk)
    if digest.hexdigest()!=expected:raise ValueError('Official native distribution SHA-512 mismatch')
    unpack(archive,root)
    home=root/f'elasticsearch-{VERSION}'
    certs=home/'config/certs';certs.mkdir()
    bat(home,'elasticsearch-certutil.bat','ca','--silent','--pem','--out',str(root/'ca.zip'))
    unpack(root/'ca.zip',certs)
    bat(home,'elasticsearch-certutil.bat','cert','--silent','--pem','--name','node','--dns','localhost','--ip','127.0.0.1',
        '--ca-cert',str(certs/'ca/ca.crt'),'--ca-key',str(certs/'ca/ca.key'),'--out',str(root/'node.zip'))
    unpack(root/'node.zip',certs)
    cluster='commandshield-native-'+uuid.uuid4().hex
    config={'cluster.name':cluster,'node.name':'commandshield-windows','network.host':'127.0.0.1','http.port':9200,'discovery.type':'single-node',
        'xpack.license.self_generated.type':'basic','xpack.security.enabled':True,'xpack.security.autoconfiguration.enabled':False,
        'xpack.security.http.ssl.enabled':True,'xpack.security.http.ssl.key':'certs/node/node.key','xpack.security.http.ssl.certificate':'certs/node/node.crt',
        'xpack.security.http.ssl.certificate_authorities':['certs/ca/ca.crt'],'xpack.security.transport.ssl.enabled':True,
        'xpack.security.transport.ssl.key':'certs/node/node.key','xpack.security.transport.ssl.certificate':'certs/node/node.crt',
        'xpack.security.transport.ssl.certificate_authorities':['certs/ca/ca.crt'],'xpack.security.transport.ssl.verification_mode':'certificate'}
    (home/'config/elasticsearch.yml').write_text('\n'.join(key+': '+json.dumps(value) for key,value in config.items())+'\n')
    password=secrets.token_hex(32)
    if not (home/'config/elasticsearch.keystore').exists():bat(home,'elasticsearch-keystore.bat','create')
    bat(home,'elasticsearch-keystore.bat','add','--stdin','bootstrap.password',input=(password+'\n').encode())
    context={'root':str(root),'home':str(home),'cluster':cluster,'index':cluster,
        'authorization':'Basic '+base64.b64encode(('elastic:'+password).encode()).decode(),'ca':str(certs/'ca/ca.crt')}
    start(context)
    client=client_for(context)
    client.request('/'+context['index'],'PUT',{'settings':{'number_of_replicas':0},'mappings':mappings()})
    context['ingest_key']=client.request('/_security/api_key','POST',{'name':'native-collector','role_descriptors':{'collector':{
        'cluster':[],'indices':[{'names':[context['index']],'privileges':['create_doc']}]}}})['encoded']
    save(context)
    report(context,'native_node',{'status':'PASS','version':VERSION,'license':'basic','loopback_only':True,'official_sha512_verified':True,'tls_verified':True})
    return context


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--action',choices=('run','source','outage','recover'),default='run')
    parser.add_argument('--context',type=Path)
    parser.add_argument('--source',type=Path)
    args=parser.parse_args();guard()
    if args.action!='run':
        context=json.loads(args.context.read_text())
        if args.action=='source':source_probe(context,args.source)
        elif args.action=='outage':stop(context)
        else:recover(context,args.source)
        return
    root=Path(os.environ['RUNNER_TEMP'])/('commandshield-native-'+uuid.uuid4().hex)
    context=None
    stage='native node initialization'
    try:
        context=prepare(root)
        for script,output,parameter in (('windows/logging/Invoke-TelemetryLab.ps1','telemetry','-PrivateCollectorContext'),
                                      ('windows/policies/Invoke-PolicyLab.ps1','policy','-OfflineProbeContext')):
            stage=script
            subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-File',str(ROOT/script),'-ConfirmIsolatedLab',
                '-OutputDirectory',str(root/output),parameter,str(root/'context.json')],check=True,timeout=600)
        print('PASS: native Windows source delivery and offline AppLocker recovery; inspect redacted summaries.')
    except Exception as error:
        print(json.dumps({'status':'FAIL','stage':stage,'error_type':type(error).__name__}),flush=True)
        raise
    finally:
        # Fixed redacted-only allowlist; never copy context, raw events, node logs or keys.
        target=Path(os.environ['RUNNER_TEMP'])/'commandshield-direct-redacted';target.mkdir(exist_ok=True)
        import shutil
        for folder in ('redacted','telemetry/redacted','policy/redacted'):
            if (root/folder).exists():
                for path in (root/folder).iterdir():
                    if path.is_file():shutil.copyfile(path,target/path.name)
        if context:
            try:stop(json.loads((root/'context.json').read_text()))
            except (OSError,ApiError,urllib.error.URLError):pass


if __name__=='__main__':
    try:main()
    except Exception:raise SystemExit(1)
