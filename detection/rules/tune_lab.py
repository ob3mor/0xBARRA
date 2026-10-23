"""Arwa CS-26: measured scheduled-rule refinement on two benign/synthetic controls."""
import copy
import datetime as dt
import json
import time
from scripts.check_ecs import field,MISSING


def run(client,index,space,definitions,fixtures,mapping):
    tuning=index+'-tuning'
    client.request('/'+tuning,'PUT',{'settings':{'number_of_replicas':0},'mappings':mapping})
    client.prefix='/s/'+space
    rule_id=space+'-cmd-tuning'
    definition=copy.deepcopy(definitions[1])
    definition.update(rule_id=rule_id,name='CommandShield measured CMD refinement',index=[tuning],enabled=True,interval='1m')
    definition['from']='now-2h'
    measurements={}
    try:
        for phase in ('before','after'):
            definition['query']='process where process.name : "cmd.exe" and commandshield.fixture_id : "CS26-*'+phase.upper()+'"'
            if phase=='after':definition['query']+=' and process.parent.name : ("winword.exe", "excel.exe")'
            client.request('/api/detection_engine/rules','POST' if phase=='before' else 'PUT',definition,kibana=True)
            for positive in (True,False):
                source=next(e for e in fixtures if e['commandshield']['fixture_id']==('CMD-POS-01' if positive else 'CMD-NEG-01'))
                event=copy.deepcopy(source)
                event['@timestamp']=dt.datetime.now(dt.timezone.utc).isoformat()
                event['commandshield']['fixture_id']='CS26-'+('POS-' if positive else 'NEG-')+phase.upper()
                client.request('/'+tuning+'/_doc/'+event['commandshield']['fixture_id']+'?refresh=wait_for','PUT',event)
            deadline=time.monotonic()+180
            observed=set()
            while time.monotonic()<deadline:
                result=client.request('/.alerts-security.alerts-'+space+'/_search','POST',{'size':100,'query':{'term':{'kibana.alert.rule.rule_id':rule_id}},'_source':['commandshield.fixture_id']})
                observed={value for hit in result['hits']['hits'] if (value:=field(hit['_source'],'commandshield.fixture_id')) is not MISSING and isinstance(value,str) and value.endswith(phase.upper())}
                if phase=='before' and observed=={'CS26-POS-BEFORE','CS26-NEG-BEFORE'}:break
                # Wait at least one full schedule after the positive alert before treating absence as a negative.
                if phase=='after' and 'CS26-POS-AFTER' in observed:
                    until=time.monotonic()+65
                    while time.monotonic()<until:time.sleep(min(10,until-time.monotonic()))
                    result=client.request('/.alerts-security.alerts-'+space+'/_search','POST',{'size':100,'query':{'term':{'kibana.alert.rule.rule_id':rule_id}},'_source':['commandshield.fixture_id']})
                    observed={value for hit in result['hits']['hits'] if (value:=field(hit['_source'],'commandshield.fixture_id')) is not MISSING and isinstance(value,str) and value.endswith('AFTER')}
                    break
                print('Waiting for scheduled CMD refinement phase '+phase,flush=True)
                time.sleep(10)
            expected={'CS26-POS-BEFORE','CS26-NEG-BEFORE'} if phase=='before' else {'CS26-POS-AFTER'}
            if observed!=expected:raise ValueError('Scheduled refinement did not preserve the positive or exclude the benign control')
            state=client.request('/api/detection_engine/rules?rule_id='+rule_id,kibana=True)
            status=state.get('execution_summary',{}).get('last_execution',{}).get('status')
            if status not in ('succeeded','partial failure'):
                # Partial/failed executions cannot prove a negative; only full success accepted below.
                raise ValueError('Scheduled refinement execution status was not successful')
            if status!='succeeded':raise ValueError('Partial execution is not negative evidence')
            measurements[phase]={'positive_alerts':int(any('POS' in x for x in observed)),'benign_control_alerts':int(any('NEG' in x for x in observed)),'successful_execution':True}
        return {'status':'PASS','measurements':measurements,
                'tradeoff':'Office-parent scoping reduces this ordinary-shell false positive but misses malicious shells from other parents; no global executable/user allowlist is added',
                'limitations':['Two explicitly synthetic controls; not a measured production false-positive rate']}
    finally:
        client.prefix=''
