"""Disposable local integration: actual redacted source, durable replay, RBAC, rules, exports and restore."""
import argparse
import base64
import datetime as dt
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import uuid
from urllib.parse import quote

if __package__ in (None, ''):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.check_ecs import check_event,field,MISSING
from scripts.collector import Spool, identity
from scripts.elastic_client import ApiError, Client, multipart_file

ROOT = Path(__file__).resolve().parents[1]


def compose(*args):
    command=['docker', 'compose', '--env-file', str(ROOT/'infra/local/.env'), '-f', str(ROOT/'infra/local/compose.yaml')]
    try:
        subprocess.run([*command,*args],check=True,capture_output=True,timeout=700)
    except subprocess.SubprocessError:
        # Inspect only container state. Never emit environment, health command
        # output, rendered Compose secrets, or arbitrary application logs.
        ids=subprocess.run([*command,'ps','-aq'],capture_output=True,text=True,timeout=30)
        for container in ids.stdout.splitlines():
            inspected=subprocess.run(['docker','inspect',container],capture_output=True,text=True,timeout=30)
            if inspected.returncode==0:
                info=json.loads(inspected.stdout)[0];state=info['State']
                print(json.dumps({'container_service':info['Config'].get('Labels',{}).get('com.docker.compose.service'),
                    'state':state['Status'],'exit_code':state['ExitCode'],'oom_killed':state['OOMKilled'],
                    'health':state.get('Health',{}).get('Status')}),flush=True)
        raise


def forbid(client, path, method='GET', body=None, kibana=False):
    try:
        client.request(path, method, body, kibana=kibana)
    except ApiError as error:
        if error.status == 403:
            return
        raise
    raise ValueError('Forbidden operation unexpectedly succeeded')


def mappings():
    keyword = {'type': 'keyword'}
    return {'properties': {'@timestamp': {'type': 'date'}, 'host': {'properties': {'name': keyword}},
            'user': {'properties': {'name': keyword}}, 'event': {'properties': {'code': keyword, 'kind': keyword, 'category': keyword, 'id': keyword}},
            'winlog': {'properties': {'channel': keyword, 'record_id': keyword}},
            'process': {'properties': {'name': keyword, 'command_line': keyword, 'parent': {'properties': {'name': keyword}}}},
            'service': {'properties': {'name': keyword, 'executable': keyword}},
            'commandshield': {'properties': {'synthetic': {'type': 'boolean'}, 'fixture_id': keyword, 'origin': keyword, 'policy_outcome': keyword}}}}


def alert_fixture_ids(client, source, source_index, alert_index, depth=0):
    """Sequence summary alerts carry ancestors, not copied custom source fields."""
    direct=field(source,'commandshield.fixture_id')
    if isinstance(direct,str):return {direct}
    if depth>=3:raise ValueError('Alert ancestry exceeded the reviewed depth')
    ancestors=field(source,'kibana.alert.ancestors')
    if not isinstance(ancestors,list) or not ancestors:
        group=field(source,'kibana.alert.group.id')
        if not isinstance(group,str):raise ValueError('Sequence summary has neither source ancestry nor a group ID')
        result=client.request('/'+alert_index+'/_search','POST',{'size':100,'query':{'bool':{'filter':[
            {'term':{'kibana.alert.group.id':group}},{'exists':{'field':'kibana.alert.building_block_type'}}]}},
            '_source':['commandshield.fixture_id','kibana.alert.ancestors']})
        hits=result['hits']['hits']
        if not hits or len(hits)>=100:raise ValueError('Sequence group has no bounded building-block evidence')
        return set().union(*(alert_fixture_ids(client,hit['_source'],source_index,alert_index,depth+1) for hit in hits))
    if len(ancestors)>100:raise ValueError('Sequence source ancestry exceeds the bounded size')
    fixtures=set()
    for ancestor in ancestors:
        index=ancestor.get('index')
        # In-memory sequence building blocks are exported with an empty index;
        # resolve their signal IDs only through this exact space's alert alias.
        if not index and ancestor.get('type')=='signal':index=alert_index
        if index!=source_index and index!=alert_index and not str(index).startswith('.internal.alerts-security.alerts-'):
            raise ValueError('Alert ancestry points outside the test indices')
        document=client.request('/'+quote(index,safe='')+'/_doc/'+quote(ancestor['id'],safe=''))['_source']
        fixtures.update(alert_fixture_ids(client,document,source_index,alert_index,depth+1))
    return fixtures


def scheduled_rules(client, index, space, output):
    client.prefix = '/s/' + space
    definitions = json.loads((ROOT/'detection/rules/candidates.json').read_text())
    expected = {'commandshield-cs17-powershell': 'PS-POS-01', 'commandshield-cs18-cmd': 'CMD-POS-01',
                'commandshield-cs19-wmi': 'WMI-POS-01', 'commandshield-cs19-service': 'PSEXEC-POS-01'}
    created = []
    try:
        # Security initialization creates the actual space-scoped alert storage.
        client.request('/api/detection_engine/index', 'POST', {}, kibana=True)
        for definition in definitions:
            payload = dict(definition, rule_id=space+'-'+definition['rule_id'], index=[index], enabled=True, interval='1m', **{'from':'now-2h'})
            result = client.request('/api/detection_engine/rules', 'POST', payload, kibana=True)
            created.append((payload['rule_id'], result['id'], expected[definition['rule_id']]))
        deadline = time.monotonic() + 240
        matches = {}
        alert_index = '.alerts-security.alerts-' + space
        while time.monotonic() < deadline:
            for rule_id, object_id, fixture in created:
                result = client.request(f'/{alert_index}/_search', 'POST', {'size':100, 'query':{'bool':{'filter':[{'term':{'kibana.alert.rule.rule_id':rule_id}}],
                                         'must_not':[{'exists':{'field':'kibana.alert.building_block_type'}}]}},
                                         '_source':['commandshield.fixture_id','kibana.alert.rule.rule_id','kibana.alert.ancestors','kibana.alert.group.id','kibana.alert.severity']})
                hits = result['hits']['hits']
                if hits:
                    try:
                        ids=set().union(*(alert_fixture_ids(client,hit['_source'],index,alert_index) for hit in hits))
                    except ValueError:
                        # The search allowlist contains only fixture/alert metadata,
                        # not commands, users, API keys or full source documents.
                        (output/'sequence-diagnostic.json').write_text(json.dumps({'rule_id':rule_id,'selected_alert_metadata':[hit['_source'] for hit in hits]},indent=2)+'\n')
                        raise
                    intended={fixture,'PSEXEC-SERVICE-POS-01'} if fixture=='PSEXEC-POS-01' else {fixture}
                    if ids != intended:
                        print(json.dumps({'rule_id':rule_id,'fixture_match':'unexpected source ancestry'}),flush=True)
                        raise ValueError('A scheduled rule matched an unexpected or negative fixture')
                    severity=field(hits[0]['_source'],'kibana.alert.severity')
                    matches[rule_id] = {'fixture_id':fixture, 'correlated_fixture_ids':sorted(ids), 'alerts':len(hits), 'severity':None if severity is MISSING else severity}
            if len(matches) == len(created):
                break
            print(f'Waiting for scheduled rules: {len(matches)}/{len(created)} observed', flush=True)
            time.sleep(10)
        if len(matches) != len(created):
            # Emit only status strings, not API keys, event data or server error bodies.
            for rule_id, object_id, fixture in created:
                state = client.request('/api/detection_engine/rules?rule_id='+rule_id, kibana=True)
                summary = state.get('execution_summary',{}).get('last_execution',{})
                print(json.dumps({'rule_id':rule_id,'execution_status':summary.get('status'),'has_alert':rule_id in matches}), flush=True)
            raise ValueError('Scheduled rule alerts were not all observed within the bounded window')
        for rule_id,object_id,fixture in created:
            deadline=time.monotonic()+30
            while True:
                state=client.request('/api/detection_engine/rules?rule_id='+rule_id,kibana=True)
                status=state.get('execution_summary',{}).get('last_execution',{}).get('status')
                if status=='succeeded':break
                if time.monotonic()>=deadline:raise ValueError('Scheduled execution did not report full success')
                time.sleep(3)
            matches[rule_id]['execution_status']=status
        exported = client.request('/api/detection_engine/rules/_export?exclude_export_details=true', 'POST',
                                  {'objects':[{'rule_id':rule_id} for rule_id,_,_ in created]}, kibana=True, raw=True)
        for line in exported.splitlines():
            record = json.loads(line)
            if record.get('api_key'):
                raise ValueError('Refusing to publish an export containing an API key')
        (output/'rules.ndjson').write_bytes(exported)
        return {'status':'PASS','rules':matches,'exported_rules':len(created),'alert_index':alert_index,
                'limitations':['Scheduled alerts are based on labelled synthetic inputs, not real malicious activity','Four negative design controls are not a production false-positive rate']}
    finally:
        client.prefix = ''


def provision_roles(client, index, space, dashboard_id, users=None, roles=None):
    client.prefix = ''
    features = client.request('/api/features', kibana=True)
    if isinstance(features, dict):
        features = features.get('features', [])
    available = {item.get('id') for item in features if isinstance(item, dict)} - {None}
    discover = next((name for name in ('discover','discover_v2') if name in available), None)
    dashboard = next((name for name in ('dashboard','dashboard_v2') if name in available), None)
    security = next((name for name in ('securitySolutionRulesV4','siem','securitySolution') if name in available), None)
    if not all((discover,dashboard,security)):
        # Feature identifiers are non-sensitive; recording them makes the next
        # reviewed mapping for this installed release explicit instead of guessed.
        reported = sorted(available) or ['(empty feature catalogue returned)']
        raise ValueError('Installed release feature IDs need an explicit reviewed mapping; available: '+', '.join(reported[:80]))
    # Retain created identities even when a later authorization check fails,
    # so the caller's finally block can clean up a partial provisioning run.
    results=[]
    users=[] if users is None else users
    roles=[] if roles is None else roles
    for persona, edit in (('investigator',False),('reviewer',False),('detection-editor',True)):
        name = space+'-'+persona
        feature = {discover:['read'], dashboard:['read'], security:['all' if edit else 'read']}
        role = {'elasticsearch':{'cluster':['manage_own_api_key'] if edit else [],'indices':[{'names':[index,'.alerts-security.alerts-'+space],
                  'privileges':['read','view_index_metadata'],'allow_restricted_indices':True}]},
                'kibana':[{'base':[],'feature':feature,'spaces':[space]}]}
        client.request('/api/security/role/'+name, 'PUT', role, kibana=True)
        roles.append(name)
        password = secrets.token_hex(32)+'!Aa1'
        client.request('/_security/user/'+name, 'PUT', {'password':password,'roles':[name]})
        users.append(name)
        actor = client.as_user(name,password)
        if actor.request('/'+index+'/_count')['count'] < 1:
            raise ValueError('Read privilege test had no indexed source/control records')
        forbid(actor, '/'+index+'/_doc/unauthorized', 'PUT', {'message':'forbidden test'})
        forbid(actor, '/_security/user')
        actor.prefix = '/s/'+space
        actor.request('/api/dashboards/'+dashboard_id,kibana=True)
        definition = json.loads((ROOT/'detection/rules/candidates.json').read_text())[0]
        trial = dict(definition,rule_id=name+'-permission-test',index=[index],enabled=False)
        if not edit:
            forbid(actor,'/api/dashboards','POST',{'title':'forbidden write'},kibana=True)
            forbid(actor,'/api/detection_engine/rules','POST',trial,kibana=True)
        else:
            actor.request('/api/detection_engine/rules','POST',trial,kibana=True)
            actor.request('/api/detection_engine/rules?rule_id='+trial['rule_id'],'DELETE',kibana=True)
        results.append({'persona':persona,'read':'PASS','telemetry_write_denied':'PASS','user_admin_denied':'PASS',
                        'dashboard_read':'PASS','rule_edit_allowed' if edit else 'rule_edit_denied':'PASS',
                        'dashboard_write_denied':'PASS' if not edit else 'not part of editor test'})
    return results, users, roles


def restore_diagnostics(client,index):
    """Retain allocation decisions and counters, never endpoint data or paths."""
    result={}
    try:
        nodes=client.request('/_nodes/stats/fs')['nodes']
        result['disk']=[{k:node.get('fs',{}).get('total',{}).get(k) for k in ('total_in_bytes','available_in_bytes','free_in_bytes')} for node in nodes.values()]
    except Exception as error:result['disk']={'error_type':type(error).__name__}
    for key,path in [('health','/_cluster/health/'+index),('allocation','/_cluster/allocation/explain'),('recovery','/'+index+'/_recovery')]:
        try:
            value=client.request(path,'POST',{'index':index,'shard':0,'primary':True}) if key=='allocation' else client.request(path)
            if key=='health':result[key]={k:value.get(k) for k in ('status','active_primary_shards','initializing_shards','unassigned_shards')}
            elif key=='allocation':
                import re
                result[key]={'state':value.get('current_state'),'can_allocate':value.get('can_allocate'),
                    'reason':value.get('unassigned_info',{}).get('reason'),
                    'exception_classes':sorted(set(re.findall(r'\b[A-Za-z]+(?:Exception|Error)\b',value.get('unassigned_info',{}).get('details','')))),
                    'decisions':[{'decider':d['decider'],'decision':d['decision']} for n in value.get('node_allocation_decisions',[]) for d in n.get('deciders',[])]}
            else:result[key]=[{'stage':s.get('stage'),'type':s.get('type'),'primary':s.get('primary')} for v in value.values() for s in v.get('shards',[])]
        except Exception as error:result[key]={'error_type':type(error).__name__,'http_status':getattr(error,'status',None)}
    print(json.dumps({'restore_diagnostics':result}),flush=True)
    return result


def snapshot_restore(client,index,repo):
    print('Snapshot stage: register isolated repository',flush=True)
    client.request('/_snapshot/'+repo+'?master_timeout=45s&timeout=45s','PUT',{'type':'fs','settings':{'location':repo}})
    print('Snapshot stage: create and poll actual snapshot',flush=True)
    client.request('/_snapshot/'+repo+'/sample?wait_for_completion=false&master_timeout=45s','PUT',{'indices':index,'include_global_state':False})
    deadline=time.monotonic()+180
    while True:
        snapshot=client.request('/_snapshot/'+repo+'/sample')['snapshots'][0]
        if snapshot['state']!='IN_PROGRESS' or time.monotonic()>=deadline:break
        time.sleep(3)
    if snapshot['state']!='SUCCESS':raise ValueError('Snapshot did not complete successfully')
    print('Snapshot stage: restore into independent index',flush=True)
    restored=index+'-restore'
    client.request('/_snapshot/'+repo+'/sample/_restore?wait_for_completion=false','POST',{'indices':index,'include_global_state':False,'include_aliases':False,'rename_pattern':index,'rename_replacement':restored})
    deadline=time.monotonic()+120
    while True:
        try:
            health=client.request('/_cluster/health/'+restored)
        except ApiError as error:
            if error.status!=503 or time.monotonic()>=deadline:raise
            time.sleep(3);continue
        if health.get('active_primary_shards',0)>=1 and not health.get('initializing_shards',0):break
        if time.monotonic()>=deadline:
            restore_diagnostics(client,restored)
            raise ValueError('Restored primary did not allocate within the bounded window')
        time.sleep(3)
    # A freshly restored primary can report yellow while still initializing;
    # the first search then fails with a transient 503 until recovery ends.
    while True:
        try:
            restored_count=client.request('/'+restored+'/_count')['count']
            break
        except ApiError as error:
            if error.status!=503 or time.monotonic()>=deadline:
                restore_diagnostics(client,restored)
                raise
            time.sleep(3)
    total=client.request('/'+index+'/_count')['count']
    if restored_count!=total:raise ValueError('Restored document count differs from source')
    if total>100:raise ValueError('Controlled restore comparison exceeds its document bound')
    def documents(target):
        hits=client.request('/'+target+'/_search','POST',{'size':100,'query':{'match_all':{}}})['hits']['hits']
        return {hit['_id']:hit['_source'] for hit in hits}
    if documents(index)!=documents(restored):raise ValueError('Restored source identities or content differ')
    return {'status':'PASS','original_count':total,'restored_count':restored_count,
        'source_identity_and_content_matched':True,
        'limitation':'Independent index restore on the same disposable host; not an off-host disaster-recovery backup'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    args = parser.parse_args()
    if not args.run or os.environ.get('GITHUB_ACTIONS') != 'true' or os.environ.get('RUNNER_ENVIRONMENT') != 'github-hosted':
        parser.error('This complete mutation harness requires --run on a disposable GitHub-hosted runner')
    args.output.mkdir(parents=True,exist_ok=True)
    client = Client.admin()
    nonce = uuid.uuid4().hex[:12]
    index, space, repo = 'commandshield-integration-'+nonce, 'cs-'+nonce, 'commandshield-snapshot-'+nonce
    report = {'tested_at':dt.datetime.now(dt.timezone.utc).isoformat(),'commit':os.environ.get('GITHUB_SHA'),
              'synthetic_detection_inputs':True,'source_transport':'Windows lab redacted artifact -> durable batch collector -> TLS Elasticsearch',
              'checks':{},'limitations':['No direct live network link between Windows and Linux runners','No Windows snapshot restore API on hosted runners','No real malicious payload was executed']}
    users, roles, rule_space = [], [], None
    spool = None
    phase = 'initialization'
    failed_stages=[]
    def execute(name, callback):
        try:
            value=callback()
            report['checks'][name]=value
            print(json.dumps({'check':name,'status':'PASS'}),flush=True)
            return value
        except Exception as error:
            failed_stages.append(name)
            report['checks'][name]={'status':'FAIL','error_type':type(error).__name__,'http_status':getattr(error,'status',None),'api_error_type':getattr(error,'api_type',None),
                'reason':str(error) if type(error) is ValueError else None}
            print(json.dumps({'check':name,**report['checks'][name]}),flush=True)
            return None
    try:
        print('Validating actual redacted source records',flush=True)
        source = []
        for path in sorted(args.source.rglob('*.ndjson')):
            for line in path.read_text(encoding='utf-8-sig').splitlines():
                if line.strip():
                    event = json.loads(line)
                    if event.get('commandshield',{}).get('synthetic') is not False:
                        raise ValueError('Source artifact unexpectedly contains synthetic data')
                    errors,_ = check_event(event)
                    if errors:
                        raise ValueError('Actual source record did not satisfy its ECS contract')
                    source.append(event)
        if not {'4688','4104','1'}.issubset({event['event']['code'] for event in source}):
            raise ValueError('Actual 4688/4104/Sysmon source evidence is incomplete')
        client.request('/'+index,'PUT',{'settings':{'number_of_replicas':0},'mappings':mappings()})
        # Dedicated ingest key has create_doc only on this exact index.
        key = client.request('/_security/api_key','POST',{'name':space+'-collector','role_descriptors':{'collector':{'cluster':[],
                             'indices':[{'names':[index],'privileges':['create_doc']}]}}})
        collector = object.__new__(Client)
        collector.authorization,collector.context,collector.prefix = 'ApiKey '+key['encoded'],client.context,''
        phase = 'outage and durable replay'
        spool = Spool(args.output.parent/('spool-'+nonce+'.sqlite'))
        spool.enqueue(source)
        compose('stop','elasticsearch')
        try:
            spool.flush(collector,index)
        except (ApiError,urllib.error.URLError,OSError):
            pass
        else:
            raise ValueError('Collector unexpectedly delivered while Elasticsearch was stopped')
        if spool.pending() != len({identity(event) for event in source}):
            raise ValueError('Outage changed the pending record set')
        compose('up','-d','--wait','--wait-timeout','600')
        sent = spool.flush(collector,index)
        client.request('/'+index+'/_refresh','POST')
        for event in source:
            indexed = client.request('/'+index+'/_doc/'+identity(event))['_source']
            if indexed != event:
                raise ValueError('Source-to-index identity/content mismatch')
        before = client.request('/'+index+'/_count')['count']
        # Model a lost delivery acknowledgement and replay all stable IDs.
        with spool.db:
            spool.db.execute('UPDATE queue SET delivered=0')
        spool.flush(collector,index)
        after = client.request('/'+index+'/_count')['count']
        if before != after or spool.pending():
            raise ValueError('Replay lost data or created duplicates')
        report['checks']['actual_source_delivery_and_outage']={'status':'PASS','unique_source_records':sent,'indexed':after,'duplicates_after_replay':after-before,
            'matched_fields':['host.name','@timestamp','event.code','winlog.channel','winlog.record_id'],'transport':'explicit redacted artifact/batch delivery; not a live endpoint agent link'}
        phase = 'scheduled rules'
        fixtures = [json.loads(line) for line in (ROOT/'detection/scenarios.ndjson').read_text().splitlines()]
        now = dt.datetime.now(dt.timezone.utc)-dt.timedelta(seconds=10)
        for event in fixtures:
            event['@timestamp']=(now-dt.timedelta(seconds=2 if event['event']['code']=='7045' else 0)).isoformat()
            client.request('/'+index+'/_doc/'+identity(event)+'?refresh=wait_for','PUT',event)
        client.request('/api/spaces/space','POST',{'id':space,'name':'CommandShield operational validation'},kibana=True)
        rule_space = space
        execute('scheduled_rules',lambda:scheduled_rules(client,index,space,args.output))
        phase = 'measured false-positive refinement'
        tune_spec=importlib.util.spec_from_file_location('tune_lab',ROOT/'detection/rules/tune_lab.py')
        tune=importlib.util.module_from_spec(tune_spec);tune_spec.loader.exec_module(tune)
        execute('tuning',lambda:tune.run(client,index,space,json.loads((ROOT/'detection/rules/candidates.json').read_text()),fixtures,mappings()))
        phase = 'dashboard export and import'
        spec=importlib.util.spec_from_file_location('dashboard_provision',ROOT/'dashboards/provision.py')
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        dashboard=execute('dashboard',lambda:module.provision(client,index,space,args.output,'.alerts-security.alerts-'+space,create_space=False))
        phase = 'RBAC'
        def roles_check():
            nonlocal users,roles
            role_result,users,roles=provision_roles(client,index,space,dashboard['dashboard_id'],users,roles)
            return {'status':'PASS','personas':role_result,'scope':'unique test space/index only'}
        if dashboard:execute('rbac',roles_check)
        else:report['checks']['rbac']={'status':'NOT RUN','reason':'Dashboard prerequisite failed'}
        phase='snapshot and restore'
        snapshot=execute('snapshot_restore',lambda:snapshot_restore(client,index,repo))
        if snapshot is None:
            # Cancel only this harness's unique failed restore target. Leaving
            # its unassigned primary behind poisons global health and confounds
            # the otherwise independent populated-stack restart check.
            report['checks']['snapshot_restore']['diagnostics']=restore_diagnostics(client,index+'-restore')
            try:client.request('/'+index+'-restore','DELETE')
            except ApiError as error:
                if error.status!=404:raise
            report['checks']['snapshot_restore']['failed_target_cleanup']=True
        total=client.request('/'+index+'/_count')['count']
        phase = 'retention and measured performance'
        policy=space+'-retention'
        client.request('/_ilm/policy/'+policy,'PUT',{'policy':{'phases':{'delete':{'min_age':'7d','actions':{'delete':{}}}}}})
        client.request('/'+index+'/_settings','PUT',{'index.lifecycle.name':policy})
        explained=client.request('/'+index+'/_ilm/explain')['indices'][index]
        if explained.get('policy')!=policy or not explained.get('managed'):
            raise ValueError('Retention was not applied to the isolated test index')
        stats=client.request('/'+index+'/_stats/docs,store')['indices'][index]['primaries']
        nodes=client.request('/_nodes/stats/process,jvm')['nodes']
        node=next(iter(nodes.values()))
        report['checks']['performance']={'status':'PASS','documents':total,'primary_store_bytes':stats['store']['size_in_bytes'],
            'bytes_per_document':stats['store']['size_in_bytes']/total,'es_cpu_percent':node.get('process',{}).get('cpu',{}).get('percent'),
            'es_jvm_heap_bytes':node.get('jvm',{}).get('mem',{}).get('heap_used_in_bytes'),'retention_days':7,
            'limitation':'Tiny controlled workload; not a production sizing estimate or endpoint ASR/outage proof'}
        phase='restart persistence with actual indexed data'
        # stop + up --wait is the proven outage-stage pattern; compose restart
        # has no health gate and hung past its stop timeout on the hosted runner.
        compose('stop','elasticsearch','kibana')
        compose('up','-d','--wait','--wait-timeout','600')
        if client.request('/'+index+'/_count')['count']!=total:raise ValueError('Indexed data did not survive service restart')
        if client.request('/_license')['license']['type']!='basic':raise ValueError('Basic license changed after restart')
        client.prefix='/s/'+space
        if dashboard:client.request('/api/dashboards/'+dashboard['dashboard_id'],kibana=True)
        client.prefix=''
        report['checks']['restart_persistence']={'status':'PASS','documents_retained':total,'dashboard_retained':bool(dashboard),'basic_retained':True}
        phase='independent check acceptance'
        if failed_stages:
            report['failed_checks']=failed_stages
            raise ValueError('One or more independent operational checks failed; inspect per-check statuses')
        report['status']='PASS'
    except Exception as error:
        if phase=='restart persistence with actual indexed data':
            report['checks']['restart_persistence']={'status':'FAIL','error_type':type(error).__name__,'http_status':getattr(error,'status',None)}
        report['status']='FAIL'
        report['failed_phase']=phase
        report['error_type']=type(error).__name__
        if isinstance(error,ApiError):report.update(http_status=error.status,api_error_type=error.api_type)
        print(json.dumps({'status':'FAIL','phase':phase,'error_type':type(error).__name__,'http_status':getattr(error,'status',None)}),flush=True)
        raise
    finally:
        if spool:spool.close()
        client.prefix=''
        cleanup_failures=[]
        for user in users:
            try:client.request('/_security/user/'+user,'DELETE')
            except (ApiError,urllib.error.URLError,OSError) as error:cleanup_failures.append({'entity':'user','error_type':type(error).__name__})
        for role in roles:
            try:client.request('/api/security/role/'+role,'DELETE',kibana=True)
            except (ApiError,urllib.error.URLError,OSError) as error:cleanup_failures.append({'entity':'role','error_type':type(error).__name__})
        report['cleanup']={'status':'PARTIAL' if cleanup_failures else 'PASS','failures':cleanup_failures,
            'scope':'Temporary identities only; disposable stack is destroyed by workflow finalizer'}
        (args.output/'integration-summary.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print('PASS: real redacted source delivery/replay, scheduled synthetic alerts, RBAC, dashboard export/import and snapshot restore.')


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,ApiError,KeyError,subprocess.SubprocessError,urllib.error.URLError):
        raise SystemExit(1)
