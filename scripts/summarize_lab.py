"""Mariam: assemble actual execution evidence without fabricating peer acceptance."""
import argparse
import hashlib
import json
from pathlib import Path


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,required=True)
    parser.add_argument('--integration',type=Path,required=True)
    parser.add_argument('--native',type=Path,help='Separate actual Windows-native redacted run directory; never a synthetic substitute')
    args=parser.parse_args()
    summaries={path.name:json.loads(path.read_text(encoding='utf-8-sig')) for path in args.source.rglob('*summary.json')}
    integration=json.loads((args.integration/'integration-summary.json').read_text())
    telemetry=summaries.get('telemetry-summary.json',{})
    policy=summaries.get('policy-summary.json',{})
    checks=integration.get('checks',{})
    source_checks={item['name']:item.get('status') for item in telemetry.get('checks',[])}
    policy_checks={item['name']:item.get('status') for item in policy.get('checks',[])}
    cases={f'T{i:02d}':{'execution_status':'NOT RUN','reason':'Required complete case evidence not yet established'} for i in range(1,17)}
    def passed(case,condition,proof):
        if condition:cases[case]={'execution_status':'PASS','proof':proof,'review_status':'AWAITING INDEPENDENT REVIEW'}
    passed('T01',source_checks.get('Security')=='PASS' and source_checks.get('Microsoft-Windows-PowerShell/Operational')=='PASS','Actual benign PowerShell source observations and successful command exit in disposable Windows job')
    passed('T02',source_checks.get('Security')=='PASS' and source_checks.get('Microsoft-Windows-Sysmon/Operational')=='PASS','Actual benign CMD process observations and successful command exit')
    source_events=[json.loads(line) for path in args.source.rglob('*.ndjson') for line in path.read_text(encoding='utf-8-sig').splitlines() if line.strip()]
    has_parent=any(e.get('event',{}).get('code')=='1' and e.get('process',{}).get('parent',{}).get('name') for e in source_events)
    passed('T03',source_checks.get('Microsoft-Windows-Sysmon/Operational')=='PASS' and has_parent,'Authenticode/schema-validated actual Sysmon Event 1 source with observed parent process name')
    scheduled=checks.get('scheduled_rules',{}).get('status')=='PASS'
    for case in ('T05','T06','T07','T08','T09'):passed(case,scheduled,'Actual persisted/scheduled Kibana rules matched intended labelled synthetic controls after successful execution; no unexpected fixture IDs')
    passed('T10',policy_checks.get('AppLocker AuditOnly')=='PASS','Benign scoped action allowed with actual matching AppLocker 8003 record')
    passed('T11',policy_checks.get('ASR applicable benign WMI behavior')=='PASS','Applicable generated benign WMI action and actual matching 1122 record')
    passed('T12',policy_checks.get('Scoped AppLocker enforcement')=='PASS','Actual denied target with matching 8004 event; ordinary CMD control allowed')
    passed('T13',policy_checks.get('Exact policy rollback')=='PASS' and policy_checks.get('Scoped AppLocker enforcement')=='PASS','Saved local policy state restored and test executable allowed after a verified block')
    passed('T15',checks.get('rbac',{}).get('status')=='PASS','Dedicated identity positive/negative API operations under exact space/index privileges')
    passed('T16',checks.get('snapshot_restore',{}).get('status')=='PASS' and checks.get('restart_persistence',{}).get('status')=='PASS','Actual snapshot restored into independent index and data/dashboard survived service restart')
    # An attempted failed operation must not disappear into NOT RUN just because
    # its complete acceptance condition could not be satisfied.
    for case,names in [('T15',('rbac',)),('T16',('snapshot_restore','restart_persistence'))]:
        failures=[name for name in names if checks.get(name,{}).get('status')=='FAIL']
        if failures:cases[case]={'execution_status':'FAIL','reason':'Actual operational check failed: '+', '.join(failures),'review_status':'AWAITING INDEPENDENT REVIEW'}
    cases['T04']['reason']='Supplemental batch source delivery is verified when present, but the original 120-second live-delivery window/direct endpoint link is not established'
    cases['T14']['reason']='Durable collector replay/outage may be verified; concurrent local prevention during that same outage is not yet jointly demonstrated'
    native=None
    if args.native:
        native=json.loads((args.native/'native-summary.json').read_text())
        native_policy_path=args.native/'policy-summary.json'
        native_policy=json.loads(native_policy_path.read_text(encoding='utf-8-sig')) if native_policy_path.exists() else {}
        native_checks={item['name']:item.get('status') for item in native_policy.get('checks',[])}
        passed('T04',native.get('checks',{}).get('direct_source_delivery',{}).get('status')=='PASS','Actual native event reader/live collector delivered 4688/4104/Sysmon 1 with exact source fields within the measured original 120-second window; see separate Windows-native run')
        if native.get('checks',{}).get('direct_source_delivery',{}).get('status')=='FAIL':
            cases['T04']={'execution_status':'FAIL','reason':'Actual native collector verification failed; inspect the measured delivery time and native probe status','review_status':'AWAITING INDEPENDENT REVIEW'}
        passed('T14',native.get('checks',{}).get('outage_and_local_prevention',{}).get('status')=='PASS' and native_checks.get('Native Elastic outage with local prevention')=='PASS' and native_policy.get('rollback_verified') is True,'Native Elasticsearch stopped during actual scoped 8004 block and allowed CMD; durable policy-event queue replayed with exact identity and zero duplicates after restart, then Windows policy rolled back')
    if policy_checks.get('AppLocker runtime')=='FAIL':cases['T10']={'execution_status':'FAIL','reason':'Audit prerequisite failed; see actual redacted Windows policy summary','review_status':'AWAITING INDEPENDENT REVIEW'}
    definitions={case['id']:case for case in json.loads((Path(__file__).resolve().parents[1]/'tests/cases.json').read_text())}
    for case,record in cases.items():
        native_case=case in ('T04','T14') and native is not None
        windows_case=case in ('T01','T02','T03','T10','T11','T12','T13')
        record['expected']=definitions[case]['pass']
        record['actual']=record.get('proof',record.get('reason'))
        record['commit']=(native if native_case else integration).get('commit')
        record['tested_at']=(native if native_case else integration).get('tested_at')
        record['command_reference']=('.github/workflows/windows-direct.yml: direct step; python scripts/windows_direct_lab.py' if native_case else
            '.github/workflows/windows-lab.yml: source/policy steps; exact guarded PowerShell invocation and benign commands in windows/logging/Invoke-TelemetryLab.ps1 or windows/policies/Invoke-PolicyLab.ps1' if windows_case else
            '.github/workflows/windows-lab.yml: integration step; python scripts/integration_lab.py --run --source tests/evidence/private/windows-source --output tests/evidence/private/integration-redacted')
        record['environment']=('Disposable Windows-native verified-TLS loopback lab' if native_case else
            telemetry.get('os_caption','Windows source environment not recorded') if windows_case else
            'Disposable Linux Compose Basic/TLS lab; original indexed source is redacted Windows artifact transfer')
    manifest=[]
    for path in sorted(args.integration.iterdir()):
        if path.is_file() and path.name not in ('execution-matrix.json','execution-report.md'):manifest.append({'name':path.name,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    result={'schema_version':1,'cases':cases,'artifacts':manifest,'source_telemetry':telemetry,'policy':policy,'native_execution':native,
            'limitations':['Execution results are not independent peer acceptance','Live evidence index is updated only after review; no reviewer identity is invented','Separate Windows-native execution, when supplied, is distinguished from supplemental Linux batch ingestion/replay checks']}
    (args.integration/'execution-matrix.json').write_text(json.dumps(result,indent=2)+'\n')
    lines=['# Actual lab execution report','', 'Execution and peer acceptance are separate. All PASS entries still await independent review.','', '| Case | Execution | Evidence / remaining gap |','|---|---|---|']
    for case,record in cases.items():lines.append(f"| {case} | {record['execution_status']} | {record.get('proof',record.get('reason'))} |")
    lines+=['','## Limits','','Linux source transport is an explicit redacted artifact/batch path. When supplied, separate Windows-native evidence covers direct local delivery and simultaneous prevention/outage. Snapshot restore, ASR behavior and recovery are claimed only when actual checks pass. No Azure resources or reviewer identities are invented.']
    (args.integration/'execution-report.md').write_text('\n'.join(lines)+'\n')
    print(json.dumps({'execution_counts':{status:sum(r['execution_status']==status for r in cases.values()) for status in ('PASS','FAIL','NOT RUN')},'peer_acceptance':'not claimed'}))


if __name__=='__main__':main()
