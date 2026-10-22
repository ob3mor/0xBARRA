"""Omar CS-20: create real saved searches/dashboard, export and import-test them."""
import json
from pathlib import Path

from scripts.elastic_client import multipart_file


def provision(client, index, space, output, alert_index=None, create_space=True):
    if create_space:
        client.request('/api/spaces/space', 'POST', {'id': space, 'name': 'CommandShield isolated validation'}, kibana=True)
    previous = client.prefix
    client.prefix = '/s/' + space
    try:
        view = client.request('/api/data_views/data_view', 'POST', {'data_view': {'title': index, 'name': 'CommandShield actual redacted source and synthetic fixtures', 'timeFieldName': '@timestamp'}}, kibana=True)['data_view']['id']
        references, panels = [], []
        searches = [
            ('PowerShell', 'process.name : ("powershell.exe" or "pwsh.exe")'),
            ('CMD', 'process.name : "cmd.exe"'),
            ('WMI provider context', 'process.parent.name : "WmiPrvSE.exe"'),
            ('Service execution context', 'event.code : "7045" or process.parent.name : "psexesvc.exe"'),
            ('Policy audit and block', 'commandshield.policy_outcome : ("audited" or "blocked")'),
        ]
        for number, (title, query) in enumerate(searches):
            source = {'query': {'language': 'kuery', 'query': query}, 'filter': [], 'indexRefName': 'kibanaSavedObjectMeta.searchSourceJSON.index'}
            result = client.request('/api/saved_objects/search', 'POST', {'attributes': {
                'title': title + ' — CommandShield', 'description': 'Real lab source is pseudonymized; invented data has commandshield.synthetic=true. Expand rows for source event IDs.',
                'columns': ['@timestamp', 'host.name', 'event.code', 'winlog.record_id', 'process.name', 'process.parent.name', 'commandshield.synthetic'],
                'sort': [['@timestamp', 'desc']], 'kibanaSavedObjectMeta': {'searchSourceJSON': json.dumps(source)}},
                'references': [{'type': 'index-pattern', 'id': view, 'name': 'kibanaSavedObjectMeta.searchSourceJSON.index'}]}, kibana=True)
            name = f'panel_{number}'
            references.append({'name': name, 'type': 'search', 'id': result['id']})
            panels.append({'type': 'search', 'panelIndex': str(number), 'panelRefName': name,
                           'gridData': {'x': 0 if number % 2 == 0 else 24, 'y': (number // 2) * 15, 'w': 24, 'h': 15, 'i': str(number)}, 'embeddableConfig': {}})
        # Create native count panels using actual index fields; no invented saved-object IDs.
        charts = [('Events by host', 'host.name', view), ('Policy outcomes', 'commandshield.policy_outcome', view), ('Synthetic versus source', 'commandshield.synthetic', view)]
        if alert_index:
            alert_view = client.request('/api/data_views/data_view', 'POST', {'data_view': {'title': alert_index, 'name': 'Actual scheduled alerts on synthetic inputs', 'timeFieldName': '@timestamp'}}, kibana=True)['data_view']['id']
            charts.append(('Detection alerts by severity', 'kibana.alert.severity', alert_view))
        for title, field, chart_view in charts:
            state = {'title': title, 'type': 'histogram', 'params': {'addLegend': False, 'addTooltip': True},
                     'aggs': [{'id': '1', 'enabled': True, 'type': 'count', 'schema': 'metric', 'params': {}},
                              {'id': '2', 'enabled': True, 'type': 'terms', 'schema': 'segment', 'params': {'field': field, 'size': 10, 'orderBy': '1', 'order': 'desc'}}]}
            result = client.request('/api/saved_objects/visualization', 'POST', {'attributes': {'title': title,
                'visState': json.dumps(state), 'uiStateJSON': '{}', 'version': 1,
                'kibanaSavedObjectMeta': {'searchSourceJSON': json.dumps({'query': {'language': 'kuery', 'query': ''}, 'filter': [], 'indexRefName': 'kibanaSavedObjectMeta.searchSourceJSON.index'})}},
                'references': [{'name': 'kibanaSavedObjectMeta.searchSourceJSON.index', 'type': 'index-pattern', 'id': chart_view}]}, kibana=True)
            number = len(panels)
            name = f'panel_{number}'
            references.append({'name': name, 'type': 'visualization', 'id': result['id']})
            panels.append({'type': 'visualization', 'panelIndex': str(number), 'panelRefName': name,
                           'gridData': {'x': 0 if number % 2 == 0 else 24, 'y': (number // 2) * 15, 'w': 24, 'h': 15, 'i': str(number)}, 'embeddableConfig': {}})
        dashboard = client.request('/api/saved_objects/dashboard', 'POST', {'attributes': {
            'title': 'CommandShield investigation lab', 'description': 'Mixed actual redacted lab telemetry and explicitly synthetic detection fixtures. No production incident is implied.',
            'panelsJSON': json.dumps(panels), 'optionsJSON': json.dumps({'useMargins': True, 'hidePanelTitles': False}),
            'timeRestore': True, 'timeFrom': 'now-24h', 'timeTo': 'now', 'version': 1,
            'kibanaSavedObjectMeta': {'searchSourceJSON': json.dumps({'query': {'language': 'kuery', 'query': ''}, 'filter': []})}}, 'references': references}, kibana=True)
        exported = client.request('/api/saved_objects/_export', 'POST', {'objects': [{'type': 'dashboard', 'id': dashboard['id']}], 'includeReferencesDeep': True, 'excludeExportDetails': True}, kibana=True, raw=True)
        objects = [json.loads(line) for line in exported.splitlines() if line.strip()]
        ids = {(obj['type'], obj['id']) for obj in objects}
        if any((ref['type'], ref['id']) not in ids for obj in objects for ref in obj.get('references', [])):
            raise ValueError('Dashboard export contains unresolved saved-object references')
        output.mkdir(parents=True, exist_ok=True)
        (output / 'dashboard.ndjson').write_bytes(exported)
        restored = space + '-restore'
        client.prefix = ''
        client.request('/api/spaces/space', 'POST', {'id': restored, 'name': 'CommandShield saved-object import validation'}, kibana=True)
        client.prefix = '/s/' + restored
        body, headers = multipart_file(exported)
        result = client.request('/api/saved_objects/_import', 'POST', body, kibana=True, headers=headers)
        if not result.get('success') or result.get('successCount') != len(objects):
            raise ValueError('Real saved-object import failed')
        client.request(f'/api/saved_objects/dashboard/{dashboard["id"]}', kibana=True)
        return {'status': 'PASS', 'space': space, 'dashboard_id': dashboard['id'], 'objects_exported': len(objects),
                'panels': len(panels), 'import_success': True, 'restored_space': restored,
                'limitations': ['API creation/export/import verified; browser rendering must be separately verified', 'Scheduled alerts come from labelled synthetic inputs']}
    finally:
        client.prefix = previous
