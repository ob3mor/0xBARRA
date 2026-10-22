"""Omar CS-20: use the 9.5 Dashboards API, export persisted objects, and restore them."""
import json
from scripts.elastic_client import multipart_file


def provision(client,index,space,output,alert_index=None,create_space=True):
    if create_space:client.request('/api/spaces/space','POST',{'id':space,'name':'CommandShield validation'},kibana=True)
    previous=client.prefix;client.prefix='/s/'+space
    try:
        view=client.request('/api/data_views/data_view','POST',{'data_view':{'title':index,'name':'CommandShield source and labelled fixtures','timeFieldName':'@timestamp'}},kibana=True)['data_view']['id']
        panels=[]
        searches=[('PowerShell','event.code : "4104" or process.name : ("powershell.exe" or "pwsh.exe")'),
            ('CMD','process.name : "cmd.exe"'),('WMI provider context','process.parent.name : ("wmiprvse.exe" or "WmiPrvSE.exe")'),
            ('Service execution context','event.code : ("7045" or "4697") or process.parent.name : "psexesvc.exe"'),
            ('Policy audit and block','commandshield.policy_outcome : ("audited" or "blocked")')]
        columns=['@timestamp','host.name','event.code','winlog.record_id','process.name','process.parent.name','commandshield.synthetic']
        def panel(kind,config):
            number=len(panels)
            panels.append({'type':kind,'grid':{'x':0 if number%2==0 else 24,'y':number//2*15,'w':24,'h':15},'config':config})
        for title,query in searches:
            panel('discover_session',{'title':title+' — CommandShield','description':'Actual source is pseudonymized; invented scenarios are labelled synthetic=true. Expand rows for source identities.',
                'tabs':[{'data_source':{'type':'data_view_spec','index_pattern':index,'time_field':'@timestamp'},
                'query':{'language':'kql','expression':query},'column_order':columns,'sort':[{'name':'@timestamp','direction':'desc'}],'rows_per_page':10}]})
        charts=[('Events by host','host.name',index),('Policy outcomes','commandshield.policy_outcome',index),('Synthetic versus source','commandshield.synthetic',index)]
        if alert_index:charts.append(('Detection alerts by severity','kibana.alert.severity',alert_index))
        for title,field,dataset in charts:
            panel('vis',{'title':title,'type':'data_table','data_source':{'type':'esql',
                'query':f'FROM {dataset} | STATS events = COUNT(*) BY {field} | SORT events DESC | LIMIT 10'},
                'rows':[{'column':field}],'metrics':[{'column':'events','label':'Events'}]})
        result=client.request('/api/dashboards','POST',{'title':'CommandShield investigation lab',
            'description':'Actual redacted lab telemetry and explicitly synthetic rule inputs. No production incident is implied.',
            'time_range':{'from':'now-24h','to':'now'},'panels':panels,'options':{'use_margins':True,'hide_panel_titles':False}},kibana=True)
        dashboard_id=result['id']
        persisted=client.request('/api/dashboards/'+dashboard_id,kibana=True)
        if len(persisted['data']['panels'])!=len(panels):raise ValueError('Native dashboard did not retain all panels')
        output.mkdir(parents=True,exist_ok=True)
        # The export is the actual server-returned representation, not the request template.
        (output/'dashboard.json').write_text(json.dumps(persisted['data'],indent=2)+'\n')
        exported=client.request('/api/saved_objects/_export','POST',{'objects':[{'type':'dashboard','id':dashboard_id}],
            'includeReferencesDeep':True,'excludeExportDetails':True},kibana=True,raw=True)
        objects=[json.loads(line) for line in exported.splitlines() if line.strip()]
        ids={(obj['type'],obj['id']) for obj in objects}
        if any((ref['type'],ref['id']) not in ids for obj in objects for ref in obj.get('references',[])):
            raise ValueError('Actual saved-object export has unresolved references')
        (output/'dashboard.ndjson').write_bytes(exported)
        short=client.request('/api/short_url','POST',{'locatorId':'DISCOVER_APP_LOCATOR','params':{
            'dataViewId':view,'query':{'language':'kuery','query':'commandshield.synthetic : false'},'columns':columns,
            'timeRange':{'from':'now-24h','to':'now'}}},kibana=True)
        restored=space+'-restore';client.prefix=''
        client.request('/api/spaces/space','POST',{'id':restored,'name':'CommandShield actual import validation'},kibana=True)
        client.prefix='/s/'+restored
        body,headers=multipart_file(exported)
        imported=client.request('/api/saved_objects/_import?createNewCopies=true','POST',body,kibana=True,headers=headers)
        if not imported.get('success') or imported.get('successCount')!=len(objects):raise ValueError('Actual saved-object import failed')
        restored_object=next(obj for obj in imported['successResults'] if obj['type']=='dashboard')
        restored_id=restored_object.get('destinationId',restored_object['id'])
        restored_data=client.request('/api/dashboards/'+restored_id,kibana=True)
        if len(restored_data['data']['panels'])!=len(panels):raise ValueError('Restored dashboard lost panels')
        return {'status':'PASS','space':space,'dashboard_id':dashboard_id,'data_view_id':view,'discover_slug':short['slug'],
            'objects_exported':len(objects),'panels':len(panels),'import_success':True,'restored_space':restored,'restored_dashboard_id':restored_id,
            'api':'9.5 native dashboards with inline Discover sessions and ES|QL count tables',
            'limitations':['API creation/export/import verified; browser rendering is separate','Scheduled alerts use labelled synthetic inputs']}
    finally:client.prefix=previous
