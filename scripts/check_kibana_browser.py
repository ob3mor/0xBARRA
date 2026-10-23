"""Actual trusted-TLS Kibana login/dashboard screenshot; never ignores certificate errors."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    from playwright.sync_api import sync_playwright
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    args = parser.parse_args()
    report = json.loads((args.evidence/'integration-summary.json').read_text())
    dashboard = report['checks']['dashboard']
    url = f'https://localhost:5601/s/{dashboard["space"]}/app/dashboards#/view/{dashboard["dashboard_id"]}'
    password = (ROOT/'infra/local/secrets/elastic_password.txt').read_text().strip()
    stage = 'trusted TLS and login page'
    authenticated=False
    p = browser = None
    result = {'status':'FAIL','tls_validation':'enabled','synthetic_inputs_visible':True,'limitations':['Actual browser on disposable runner; not a teammate environment or live presentation']}
    try:
        p = sync_playwright().start()
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={'width':1600,'height':1100},ignore_https_errors=False)
        page = context.new_page()
        page.goto(url,wait_until='domcontentloaded',timeout=90000)
        page.locator('[data-test-subj="loginUsername"]').fill('elastic')
        page.locator('[data-test-subj="loginPassword"]').fill(password)
        page.locator('[data-test-subj="loginSubmit"]').click()
        stage = 'authenticated dashboard rendering'
        page.wait_for_url(lambda u:'/login' not in u,timeout=60000)
        authenticated=True
        page.goto(url,wait_until='domcontentloaded',timeout=90000)
        page.get_by_text('CommandShield investigation lab',exact=False).first.wait_for(timeout=90000)
        page.get_by_text('PowerShell — CommandShield',exact=False).first.wait_for(timeout=90000)
        page.get_by_text('Detection alerts by severity',exact=False).first.wait_for(timeout=90000)
        page.wait_for_timeout(10000)
        body = page.locator('body').inner_text()
        for error in ('Error loading embeddable','Could not locate that index-pattern','Unable to load this panel'):
            if error in body:
                raise ValueError('Dashboard panel error observed')
        page.screenshot(path=str(args.evidence/'kibana-dashboard.png'),full_page=True)
        result.update(interactive_login_verified=True,dashboard_rendering='PASS',dashboard_screenshot='kibana-dashboard.png')
        page.get_by_text('Detection alerts by severity',exact=False).first.scroll_into_view_if_needed()
        page.get_by_text('medium',exact=True).first.wait_for(timeout=60000)
        page.screenshot(path=str(args.evidence/'kibana-dashboard-counts.png'),full_page=True)
        result['counts_screenshot']='kibana-dashboard-counts.png'
        stage='actual source Discover saved search'
        page.goto(f'https://localhost:5601/s/{dashboard["space"]}/app/r/s/{dashboard["discover_slug"]}',wait_until='domcontentloaded',timeout=90000)
        stage='Discover source event 4104'
        page.get_by_text('4104',exact=False).first.wait_for(timeout=90000)
        stage='Discover source event 4688'
        page.get_by_text('4688',exact=False).first.wait_for(timeout=90000)
        stage='Discover redacted source host'
        page.get_by_text('COMMANDSHIELD-LAB',exact=False).first.wait_for(timeout=90000)
        page.screenshot(path=str(args.evidence/'kibana-source-discover.png'),full_page=True)
        result.update(status='PASS',dashboard_panels=dashboard['panels'],interactive_login_verified=True,screenshot='kibana-dashboard.png',
            actual_source_discover_verified=True,source_screenshot='kibana-source-discover.png')
        browser.close()
    except Exception as error:
        result['failed_stage']=stage
        result['error_type']=type(error).__name__
        if authenticated:
            # The disposable space contains only controlled redacted source
            # and labelled fixtures. Never capture the login/password form.
            try:
                page.screenshot(path=str(args.evidence/'kibana-failure.png'),full_page=True)
                body=page.locator('body').inner_text()
                result['ui_checks']={text:text in body for text in ('4104','4688','COMMANDSHIELD-LAB','No results found','Select a data view','An error occurred','Page not found')}
            except Exception:pass
        print(f'Browser verification failed at controlled stage: {stage}',file=sys.stderr)
        return 1
    finally:
        if browser:
            try:browser.close()
            except Exception:pass
        if p:p.stop()
        (args.evidence/'browser-summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS: real trusted-TLS browser login and investigation dashboard rendering; screenshot saved.')
    return 0


if __name__=='__main__':
    raise SystemExit(main())
