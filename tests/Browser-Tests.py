"""Browser tests for the Bworld Secure page.

Needs Python 3 and Playwright:
    pip install playwright
    playwright install chromium

Run from any folder:
    python tests\\Browser-Tests.py

The tests use the results that are already in data\\. With no results, they make demo results first.
They use the page that is already running, or start their own and stop it at the end.
They make one API key, use it against an API they start on this computer only, and remove it.
They never save settings, never start a data collection on real sources and never make a scheduled task.
"""
import base64
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import xml.dom.minidom
import zipfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

try:
    import sspi   # pywin32: signs the plain test requests in to Windows
except ImportError:
    sspi = None

ROOT = Path(__file__).resolve().parent.parent
PS = ['powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File']
fails = 0
errors = []


def check(name, ok):
    global fails
    print(('PASS  ' if ok else 'FAIL  ') + name)
    if not ok:
        fails += 1


def port():
    try:
        return int(json.loads((ROOT / 'config.json').read_text(encoding='utf-8-sig'))['Web']['Port'])
    except Exception:
        return 5525


PORT = port()
BASE = 'http://localhost:%d/' % PORT


def raw(method, path, headers=None, body=None, host='localhost', signin=True):
    c = http.client.HTTPConnection('127.0.0.1', PORT, timeout=15)
    h = {'Host': '%s:%d' % (host, PORT)}
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    # The page asks Windows who is calling. Answer as the account that runs this test, as a browser does.
    if r.status == 401 and signin and sspi and 'NTLM' in (r.getheader('WWW-Authenticate') or ''):
        auth = sspi.ClientAuth('NTLM')
        token = None
        for _ in range(2):
            _, buf = auth.authorize(token)
            h['Authorization'] = 'NTLM ' + base64.b64encode(buf[0].Buffer).decode('ascii')
            c.request(method, path, body=body, headers=h)
            r = c.getresponse()
            data = r.read()
            got = [p for p in (r.getheader('WWW-Authenticate') or '').split(',') if p.strip().startswith('NTLM ')]
            if r.status != 401 or not got:
                break
            token = base64.b64decode(got[0].strip()[5:])
    out = (r.status, dict(r.getheaders()), data)
    c.close()
    return out


http_raw = raw   # page_checks has its own variable called raw


def answers():
    try:
        return raw('GET', '/api/whoami', {'Sec-Fetch-Site': 'same-origin'})[0] == 200
    except Exception:
        return False


def start_server():
    """Returns the process we started, or None when a page was already running."""
    if answers():
        print('Using the page that is already running on port %d.' % PORT)
        return None
    log = open(os.path.join(tempfile.gettempdir(), 'bworld-secure-test-serve.log'), 'w')
    proc = subprocess.Popen(PS + [str(ROOT / 'Serve.ps1')], stdout=log, stderr=subprocess.STDOUT, cwd=str(ROOT))
    for _ in range(60):
        if answers():
            print('Started the page on port %d.' % PORT)
            return proc
        if proc.poll() is not None:
            break
        time.sleep(1)
    proc.kill()
    raise SystemExit('The page did not start. See ' + log.name)


def security_checks():
    print('\nRequests the page must refuse')
    cases = [
        ('page loads', 'GET', '/', {'Sec-Fetch-Site': 'none'}, None, 'localhost', 200),
        ('results load for the page itself', 'GET', '/data/latest.js', {'Sec-Fetch-Site': 'same-origin'}, None, 'localhost', 200),
        ('another website cannot load the results', 'GET', '/data/latest.js', {'Sec-Fetch-Site': 'cross-site'}, None, 'localhost', 403),
        ('another localhost app cannot load the results', 'GET', '/data/latest.js', {'Sec-Fetch-Site': 'same-site'}, None, 'localhost', 403),
        ('GET cannot start a run', 'GET', '/api/run', {}, None, 'localhost', 405),
        ('GET cannot change the schedule', 'GET', '/api/schedule', {}, None, 'localhost', 405),
        ('GET cannot change the page task', 'GET', '/api/pagetask', {}, None, 'localhost', 405),
        ('GET cannot install an update', 'GET', '/api/update/install', {}, None, 'localhost', 405),
        ('a live check cannot start without the app header', 'POST', '/api/livescan', {'Content-Type': 'application/json'}, '{"action":"start","names":["x"]}', 'localhost', 400),
        ('the live check results file is not served', 'GET', '/data/livescan.json', {'Sec-Fetch-Site': 'same-origin'}, None, 'localhost', 404),
        ('custom checks cannot start without the app header', 'POST', '/api/livechecks', {'Content-Type': 'application/json'}, '{"action":"start","names":["x"],"set":"online"}', 'localhost', 400),
        ('the custom check sets file is not served', 'GET', '/data/livechecks/sets.json', {'Sec-Fetch-Site': 'same-origin'}, None, 'localhost', 404),
        ('GET cannot make an API key', 'GET', '/api/apikeys', {}, None, 'localhost', 405),
        ('an API key cannot be made without the app header', 'POST', '/api/apikeys', {'Content-Type': 'application/json'}, '{"action":"create","name":"x y","areas":["vuln"]}', 'localhost', 400),
        ('the key file is not served', 'GET', '/data/api-keys.json', {'Sec-Fetch-Site': 'same-origin'}, None, 'localhost', 404),
        ('the AI model cannot be asked without the app header', 'POST', '/api/ai', {'Content-Type': 'application/json'}, '{"cve":"CVE-2099-0001","kind":"plan"}', 'localhost', 400),
        ('another website cannot ask the AI model', 'POST', '/api/ai', {'Origin': 'https://evil.example', 'X-BworldSecure': '1'}, '{"cve":"CVE-2099-0001","kind":"plan"}', 'localhost', 403),
        ('the saved plans file is not served', 'GET', '/data/ai-notes.json', {'Sec-Fetch-Site': 'same-origin'}, None, 'localhost', 404),
        ('another website cannot make this server read a website', 'POST', '/api/brand', {'Origin': 'https://evil.example', 'X-BworldSecure': '1'}, '{"from":"website","url":"https://www.contoso.com"}', 'localhost', 403),
        ('GET cannot ask for branding', 'GET', '/api/brand', {}, None, 'localhost', 405),
        ('GET cannot ask for the AI models', 'GET', '/api/aimodels', {}, None, 'localhost', 405),
        ('preflight from another origin', 'OPTIONS', '/api/run', {'Origin': 'https://evil.example'}, None, 'localhost', 403),
        ('POST without the app header', 'POST', '/api/settings', {'Content-Type': 'text/plain'}, '{}', 'localhost', 400),
        ('POST from another origin', 'POST', '/api/run', {'Origin': 'https://evil.example', 'X-BworldSecure': '1'}, '{}', 'localhost', 403),
        ('another host name (DNS rebinding)', 'GET', '/api/settings', {}, None, 'evil.example', 403),
        ('POST to a file', 'POST', '/data/latest.js', {'X-BworldSecure': '1'}, '{}', 'localhost', 405),
        ('the settings file is not served', 'GET', '/config.json', {}, None, 'localhost', 404),
    ]
    for name, m, p, h, b, host, want in cases:
        st = raw(m, p, h, b, host)[0]
        check('%s (%d, want %d)' % (name, st, want), st == want)
    hdrs = raw('GET', '/', {'Sec-Fetch-Site': 'none'})[1]
    for k in ('Content-Security-Policy', 'X-Frame-Options', 'X-Content-Type-Options', 'Cross-Origin-Resource-Policy'):
        check('header ' + k, k in hdrs)
    st, _, data = raw('GET', '/api/settings', {'Sec-Fetch-Site': 'same-origin'})
    cfg = json.loads(data.decode('utf-8'))['config']
    secrets = [cfg['General']['NvdApiKey'], cfg['Sccm']['SqlPassword'], cfg['Azure']['ClientSecret'], cfg['Update']['GitHubToken'], cfg['Email']['SmtpPassword']]
    check('settings never return a saved secret', all(s == '' for s in secrets))
    who = json.loads(raw('GET', '/api/whoami', {'Sec-Fetch-Site': 'same-origin'})[2])
    if who.get('signIn'):
        st, hd, _ = raw('GET', '/data/latest.js', {'Sec-Fetch-Site': 'same-origin'}, signin=False)
        check('with no Windows sign-in the results are refused (%d)' % st, st == 401 and 'NTLM' in hd.get('WWW-Authenticate', ''))
        st, _, _ = raw('GET', '/', {'Sec-Fetch-Site': 'none'}, signin=False)
        check('with no Windows sign-in the page is refused (%d)' % st, st == 401)
        st, _, _ = raw('POST', '/api/run', {'X-BworldSecure': '1', 'Content-Type': 'application/json'}, '{"demo":true}', signin=False)
        check('with no Windows sign-in a run cannot be started (%d)' % st, st == 401)
        check('the account that runs the page is an administrator', who.get('admin') is True and who.get('role') == 'admin' and bool(who.get('name')))
    else:
        check('sign-in is switched off here, and everyone is an administrator', who.get('admin') is True)


API_PORT = 5597


def api_call(method, path, key=None, body=None, headers=None):
    c = http.client.HTTPConnection('127.0.0.1', API_PORT, timeout=30)
    h = dict(headers or {})
    if key:
        h['Authorization'] = 'Bearer ' + key
    if body is not None:
        h['Content-Type'] = 'application/json'
        h['Accept'] = 'application/json, text/event-stream'
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode('utf-8-sig', 'replace')
    c.close()
    return r.status, data


def api_checks(pg):
    """The API tab, a key made on the page, and the API and MCP address on this computer only."""
    print('\nAPI and MCP')
    name = 'Browser test key'
    listener = None
    try:
        pg.goto(BASE + '#/api', wait_until='domcontentloaded', timeout=8000)
        pg.wait_for_selector('#apiKeyForm', timeout=8000)
        check('the API tab shows the status', pg.inner_text('#apiState') != '')
        check('the API tab lists the ten tools', pg.locator('#apiTools tbody tr').count() == 10)
        pg.once('dialog', lambda d: d.accept())
        old = pg.locator('button[data-keyname="%s"]' % name)
        if old.count():
            old.first.click()
            pg.wait_for_function("(n) => !document.querySelector('button[data-keyname=\"' + n + '\"]')", arg=name, timeout=8000)
        pg.click('#apiKeyGo')
        pg.wait_for_function("() => document.querySelector('#apiKeyErr').textContent.trim() !== ''", timeout=8000)
        check('a key needs a name', pg.locator('#apiNewKey').count() == 0)
        pg.fill('#apiKeyName', name)
        pg.click('#apiKeyGo')
        pg.wait_for_selector('#apiNewKey', timeout=8000)
        key = pg.inner_text('#apiNewKey').strip()
        check('the page shows a new key once', key.startswith('bws_') and len(key) >= 40)
        check('the examples hold the new key', key in pg.inner_text('#snip-ai') and key in pg.inner_text('#snip-curl'))
        check('the key is in the list', pg.locator('#apiKeys tbody tr', has_text=name).count() == 1)
        row_sel = '#apiKeys tbody tr:has([data-keyname="%s"]) select[data-keynames]' % name
        check('the key has a switch for masked or real names', pg.locator(row_sel).count() == 1 and pg.input_value(row_sel) == '1')
        check('the tool list has Claude, Copilot, Cursor and tools with no MCP', pg.evaluate("() => Array.from(document.querySelectorAll('#apiTool option')).map(o => o.value).join()") == 'claude,desktop,vscode,cursor,windsurf,cline,gemini,lmstudio,http,stdio,node,openapi')
        pg.select_option('#apiTool', 'cursor')
        check('picking a tool shows its example with the key', '"mcpServers"' in pg.inner_text('#snip-ai') and key in pg.inner_text('#snip-ai'))
        pg.select_option('#apiTool', 'stdio')
        check('a tool that starts a program gets the bridge', 'mcp-bridge.ps1' in pg.inner_text('#snip-ai') and pg.locator('#apiBridge a').count() == 1)
        with pg.expect_download() as dlb:
            pg.click('#apiBridge a')
        check('the bridge file downloads', dlb.value.suggested_filename == 'mcp-bridge.ps1')
        pg.select_option('#apiTool', 'claude')
        kf = (ROOT / 'data' / 'api-keys.json').read_text(encoding='utf-8-sig')
        check('the key file holds no key', key not in kf and name in kf)

        log = open(os.path.join(tempfile.gettempdir(), 'bworld-secure-test-api.log'), 'w')
        listener = subprocess.Popen(PS + [str(ROOT / 'Api.ps1'), '-Loopback', '-Port', str(API_PORT)], stdout=log, stderr=subprocess.STDOUT, cwd=str(ROOT))
        up = False
        for _ in range(80):
            try:
                if api_call('GET', '/v1/health')[0] == 200:
                    up = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        check('the API starts on this computer', up)
        if up:
            st, body = api_call('GET', '/')
            check('the help page opens without a key', st == 200 and 'Bworld Secure' in body and '{{' not in body and '/mcp' in body)
            check('the OpenAPI description opens without a key', api_call('GET', '/openapi.json')[0] == 200)
            check('data needs a key (401)', api_call('GET', '/v1/summary')[0] == 401)
            check('a wrong key is refused (401)', api_call('GET', '/v1/summary', 'bws_' + 'x' * 43)[0] == 401)
            st, body = api_call('GET', '/v1/summary', key)
            sm = json.loads(body) if st == 200 else {}
            check('the summary answers with the key (%d devices)' % sm.get('devices', 0), st == 200 and sm.get('devices', 0) > 0 and sm.get('vulnerabilities', 0) > 0)
            st, body = api_call('GET', '/v1/devices?limit=5', key)
            dv = json.loads(body) if st == 200 else {}
            check('a masked key gets masked device names', st == 200 and dv.get('namesMasked') is True and len(dv.get('items', [])) == 5 and all(d['name'].startswith('device-') for d in dv['items']))
            masked = dv['items'][0]['name'] if dv.get('items') else ''
            st, body = api_call('GET', '/v1/fixfirst?limit=3', key)
            check('fix first answers', st == 200 and len(json.loads(body).get('items', [])) >= 1)
            st, body = api_call('GET', '/v1/vulnerabilities?known_exploited=true&format=csv&limit=10', key)
            check('a list comes as CSV', st == 200 and body.splitlines()[0].startswith('id,') and len(body.splitlines()) >= 2)
            check('an unknown path gives 404', api_call('GET', '/v1/nothing', key)[0] == 404)
            check('the API refuses a POST to a data path (405)', api_call('POST', '/v1/devices', key, '{}')[0] == 405)
            check('a file of the tool is not served', api_call('GET', '/config.json', key)[0] == 404 and api_call('GET', '/data/latest.js', key)[0] == 404)
            init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"browser-tests","version":"1"}}}'
            check('MCP needs a key (401)', api_call('POST', '/mcp', None, init)[0] == 401)
            st, body = api_call('POST', '/mcp', key, init)
            check('MCP starts a session', st == 200 and json.loads(body)['result']['protocolVersion'] == '2025-06-18')
            st, body = api_call('POST', '/mcp', key, '{"jsonrpc":"2.0","id":2,"method":"tools/list"}')
            tools = [t['name'] for t in json.loads(body)['result']['tools']] if st == 200 else []
            check('MCP lists the ten tools, all read-only', len(tools) == 10 and 'fix_first' in tools and 'possible_matches' in tools and all(t['annotations']['readOnlyHint'] for t in json.loads(body)['result']['tools']))
            st, body = api_call('POST', '/mcp', key, '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"summary","arguments":{}}}')
            res = json.loads(body).get('result', {}) if st == 200 else {}
            check('MCP answers a tool call', not res.get('isError') and res.get('structuredContent', {}).get('devices', 0) > 0)
            check('MCP refuses another website (403)', api_call('POST', '/mcp', key, init, {'Origin': 'https://evil.example'})[0] == 403)
            pg.once('dialog', lambda d: d.accept())
            pg.select_option(row_sel, '0')
            pg.wait_for_function("(s) => { const e = document.querySelector(s); return e && e.value === '0'; }", arg=row_sel, timeout=8000)
            time.sleep(0.3)
            st, body = api_call('GET', '/v1/devices?limit=5', key)
            dv2 = json.loads(body) if st == 200 else {}
            check('switching the key to real names works at once', dv2.get('namesMasked') is False and not any(d['name'].startswith('device-') for d in dv2.get('items', [{'name': 'device-'}])))
            pg.select_option(row_sel, '1')
            pg.wait_for_function("(s) => { const e = document.querySelector(s); return e && e.value === '1'; }", arg=row_sel, timeout=8000)
            time.sleep(0.3)
            st, body = api_call('GET', '/v1/devices?limit=5', key)
            check('and back to masked names', st == 200 and json.loads(body).get('namesMasked') is True)
            check('the bridge file opens from the API address without a key', api_call('GET', '/mcp-bridge.ps1')[0] == 200)
            if masked:
                pg.fill('#apiMask', masked)
                pg.click('#apiMaskForm button')
                pg.wait_for_function("() => document.querySelector('#apiMaskRes').textContent.trim() !== ''", timeout=15000)
                check('the page finds the real name of a masked device', pg.locator('#apiMaskRes b').count() == 1 and not pg.inner_text('#apiMaskRes').startswith('device-'))
            pg.click('#apiReload')
            pg.wait_for_selector('#apiRecent tbody tr', timeout=8000)
            check('recent requests show who asked', name in pg.inner_text('#apiRecent'))
        pg.once('dialog', lambda d: d.accept())
        pg.locator('button[data-keyname="%s"]' % name).first.click()
        pg.wait_for_function("(n) => !document.querySelector('button[data-keyname=\"' + n + '\"]')", arg=name, timeout=8000)
        check('the key is removed from the list', True)
        if up:
            check('a removed key stops working (401)', api_call('GET', '/v1/summary', key)[0] == 401)
    except Exception as ex:
        check('the API tab works (%s)' % str(ex).splitlines()[0][:160], False)
    finally:
        if listener is not None:
            listener.kill()
        try:
            r = raw('GET', '/api/apistatus', {'Sec-Fetch-Site': 'same-origin'})
            for k in json.loads(r[2].decode('utf-8-sig')).get('apiKeys', []):
                if k.get('name') == name:
                    raw('POST', '/api/apikeys', {'Content-Type': 'application/json', 'X-BworldSecure': '1', 'Sec-Fetch-Site': 'same-origin'}, json.dumps({'action': 'remove', 'id': k['id']}))
        except Exception:
            pass


def custom_checks(pg):
    """The Custom checks tab. The run uses the demo results, where the answers are made up. No setting is saved."""
    print('\nCustom checks')
    data = ROOT / 'data'
    live = data / 'livechecks'
    aside = data / 'livechecks.testkeep'
    try:
        if aside.exists():
            shutil.rmtree(aside)
        if live.exists():
            live.rename(aside)
        pg.goto(BASE + '#/devices', wait_until='domcontentloaded', timeout=8000)
        pg.wait_for_selector('#dChecks', timeout=8000)
        check('the device list has a Custom checks button', pg.inner_text('#dChecks') == 'Custom checks')
        st = json.loads(raw('GET', '/api/livechecks', {'Sec-Fetch-Site': 'same-origin'})[2].decode('utf-8-sig'))
        check('the status lists three starter check sets', st.get('ok') is True and len(st.get('sets', [])) == 3 and st.get('run') is None)
        if not st.get('enabled'):
            r = pg.evaluate(POST, ['api/livechecks', {'action': 'start', 'names': ['WS-10001'], 'set': 'online'}])
            check('custom checks do not start while the live check is switched off', r.get('ok') is False and 'switched off' in r.get('error', ''))
        r = pg.evaluate(POST, ['api/livechecks', {'action': 'save', 'set': {'name': 'Bad', 'checks': [{'t': 'file', 'path': '..\\x'}]}}])
        check('a check set with a bad path is not saved', r.get('ok') is False and 'full path' in r.get('error', '') and not (live / 'sets.json').exists())
        names = ['WS-%05d' % n for n in range(10001, 10061)]
        checks = [{'id': 'a', 't': 'reg', 'hive': 'HKLM', 'key': 'SOFTWARE\\Test', 'name': 'Version', 'op': 'ge', 'v': '3000', 'label': 'Test version'},
                  {'id': 'b', 't': 'svc', 'name': 'Spooler', 'op': 'eq', 'v': 'Running', 'label': 'Print spooler'},
                  {'id': 'c', 't': 'evt', 'log': 'System', 'ids': [41], 'days': 7, 'max': 20, 'label': 'Unexpected restarts'},
                  {'id': 'd', 't': 'run', 'path': 'C:\\x.exe'}]
        live.mkdir(exist_ok=True)
        (live / 'job.json').write_text(json.dumps({'names': names + ['bad name;x'], 'set': {'id': 'bwstest', 'name': 'Browser test', 'checks': checks[:3]}, 'by': 'test', 'threads': 30}), encoding='utf-8')
        r = subprocess.run(PS + [str(ROOT / 'LiveChecks.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
        res = json.loads((live / 'run-bwstest' / 'run.json').read_text(encoding='utf-8-sig'))
        check('a run of 60 demo devices finishes (%s, %d rows)' % (res.get('state'), len(res.get('rows', []))), r.returncode == 0 and res.get('state') == 'done' and len(res.get('rows', [])) == 60)
        ok_rows = [x for x in res['rows'] if x['status'] == 'ok']
        check('each device that answered has one answer for each check', len(ok_rows) > 30 and all(len(x['c']) == 3 for x in ok_rows))
        check('each device that answered has its own answer file', all((live / 'run-bwstest' / ('d-%s.json' % x['n'].lower())).exists() for x in ok_rows))
        check('the job file is removed after the run', not (live / 'job.json').exists())
        (live / 'now.json').write_text(json.dumps({'set': 'bwstest'}), encoding='utf-8')
        (live / 'job.json').write_text(json.dumps({'names': names[:3], 'set': {'id': 'bwsbad', 'name': 'Bad', 'checks': checks[3:]}, 'by': 'test', 'threads': 30}), encoding='utf-8')
        subprocess.run(PS + [str(ROOT / 'LiveChecks.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
        bad = json.loads((live / 'run-bwsbad' / 'run.json').read_text(encoding='utf-8-sig'))
        check('a job file with an unknown check type fails, and asks no device', bad.get('state') == 'failed' and not bad.get('rows'))
        shutil.rmtree(live / 'run-bwsbad', ignore_errors=True)

        # The tab shows results only when the live check is on. Here the answer of the server is changed on the way, so no setting is saved.
        pg.evaluate("() => { window.__bwsFetch = window.fetch; window.fetch = async (u, o) => { const r = await window.__bwsFetch(u, o); if (typeof u === 'string' && u.startsWith('api/livechecks') && !/device=|all=/.test(u) && !(o && o.method)) { const j = await r.json(); j.enabled = true; return new Response(JSON.stringify(j), { status: 200, headers: { 'Content-Type': 'application/json' } }); } return r; }; }")
        pg.click('#dChecks')
        pg.wait_for_selector('#ckTable tbody tr.live-row', timeout=8000)
        n_names = len([x for x in pg.input_value('#ckNames').split('\n') if x.strip()])
        check('the button puts the devices of the list in the names box (%d)' % n_names, n_names > 50)
        check('the tab lists the 60 devices of the run', pg.locator('#ckTable tbody tr.live-row').count() == 60)
        check('the table has a column for each check', pg.locator('#ckTable thead th').all_inner_texts()[3:] == ['Test version', 'Print spooler', 'Unexpected restarts'])
        t = pg.inner_text('#ckTiles')
        check('the tiles count the answers and the failed checks', 'Answered' in t and 'No answer' in t and 'Could not read' in t and 'Failed a check' in t)
        check('answers are marked Pass and Fail', pg.locator('#ckTable .st-good').count() > 0 and pg.locator('#ckTable .st-bad').count() > 0)
        check('the page says the answers are made up', 'made up' in pg.inner_text('#ckResults'))
        pg.locator('#ckTable tbody tr.live-bad').first.click()
        pg.wait_for_selector('.live-detail .ck-ans', timeout=8000)
        check('a row opens with the full answer of each check', pg.locator('.live-detail .ck-ans').count() == 3)
        pg.click('[data-ckf="noans"]')
        pg.wait_for_function("() => document.querySelector('#ckFilter').value === 'noans'", timeout=8000)
        rows = pg.locator('#ckTable tbody tr.live-row').all_inner_texts()
        check('a tile shows only those devices (%d)' % len(rows), 0 < len(rows) < 60 and all(('Offline' in x or 'Not in DNS' in x) for x in rows))
        pg.select_option('#ckFilter', 'all')
        pg.wait_for_function("() => document.querySelectorAll('#ckTable tbody tr.live-row').length === 60", timeout=8000)
        with pg.expect_download() as dl:
            pg.click('#ckCsv')
        head = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()[0]
        check('the results download as CSV, with a result column for each rule', dl.value.suggested_filename.startswith('custom-checks-') and 'Print spooler: result' in head)
        with pg.expect_download() as dl:
            pg.click('#ckCsvAll')
        lines = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()
        check('the long CSV has every line of every answer (%d rows)' % len(lines), lines[0] == 'Device,Check,Answer,Result,Error,Line' and len(lines) > 100)
        pg.click('#ckUseOk')
        pg.wait_for_function("(n) => document.querySelector('#ckNames').value.split('\\n').filter(Boolean).length === n", arg=len(ok_rows), timeout=8000)
        check('"Use the devices that answered" keeps only those', True)
        check('the three starter sets are listed', pg.locator('#ckSets tbody tr').count() == 3 and 'Patch health' in pg.inner_text('#ckSets') and 'Classic Teams leftovers' in pg.inner_text('#ckSets'))
        pg.click('#ckNewSet')
        pg.wait_for_selector('#ckEdit', timeout=8000)
        pg.select_option('[data-ci="0"][data-cf="t"]', 'evt')
        pg.wait_for_selector('[data-ci="0"][data-cf="ids"]', timeout=8000)
        check('the editor shows the fields of the chosen type', pg.locator('[data-ci="0"][data-cf="days"]').count() == 1 and pg.locator('[data-ci="0"][data-cf="key"]').count() == 0)
        pg.select_option('[data-ci="0"][data-cf="op"]', 'eq')
        pg.wait_for_selector('[data-ci="0"][data-cf="v"]', timeout=8000)
        check('a rule that compares asks for a value, and says with what', 'number of events' in pg.inner_text('[data-ckrow="0"]'))
        pg.click('#ckAdd')
        pg.wait_for_selector('[data-ckrow="1"]', timeout=8000)
        pg.click('#ckSave')
        pg.wait_for_function("() => document.querySelector('#ckEditErr') && document.querySelector('#ckEditErr').textContent.length > 5", timeout=8000)
        check('a set without a name is refused with a reason, and the editor stays open', 'name' in pg.inner_text('#ckEditErr') and pg.locator('[data-ckrow]').count() == 2)
        pg.click('#ckCancel')
        pg.wait_for_selector('#ckSets', timeout=8000)
        check('nothing was saved', not (live / 'sets.json').exists())
        # The WMI health test, on the same demo devices.
        hnames = ['WS-%05d' % n for n in range(10001, 10301)]
        check('the tab has a WMI test button and the choice to ask hung devices', pg.locator('#ckHealth').count() == 1 and pg.locator('#ckAgain').count() == 1 and 'No device hung' in pg.inner_text('#ckHung'))
        (live / 'job.json').write_text(json.dumps({'names': hnames, 'set': {'id': 'wmihealth'}, 'by': 'test', 'threads': 30, 'limit': 30, 'again': False}), encoding='utf-8')
        r = subprocess.run(PS + [str(ROOT / 'LiveChecks.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
        hr = json.loads((live / 'run-wmihealth' / 'run.json').read_text(encoding='utf-8-sig'))
        n_hang = len([x for x in hr['rows'] if x.get('health') == 'WMI hangs'])
        n_bad = len([x for x in hr['rows'] if x.get('fail')])
        check('a WMI health test of 300 demo devices finishes (%s, %d hang, %d with a problem)' % (hr.get('state'), n_hang, n_bad), r.returncode == 0 and hr.get('state') == 'done' and len(hr['rows']) == 300 and n_hang >= 1 and n_bad > n_hang)
        hung = json.loads((live / 'hung.json').read_text(encoding='utf-8-sig')).get('devices', [])
        check('the devices that hung are remembered, with the step', len(hung) == n_hang and all(h.get('step') for h in hung))
        (live / 'now.json').write_text(json.dumps({'set': 'wmihealth'}), encoding='utf-8')
        pg.evaluate("() => { location.hash = '#/devices'; }")
        pg.wait_for_selector('#dChecks', timeout=8000)
        pg.evaluate("() => { location.hash = '#/checks'; }")
        pg.wait_for_function("() => document.querySelector('#ckState') && /WMI health test/.test(document.querySelector('#ckState').textContent)", timeout=8000)
        check('the table has a column for each of the four steps', pg.locator('#ckTable thead th').all_inner_texts()[3:] == ['Connect to WMI', 'Read the Windows name', 'Read one registry value', 'Read one service'])
        t = pg.inner_text('#ckTable')
        check('devices are shown as Healthy, WMI problem or WMI hangs', 'Healthy' in t and 'WMI problem' in t and 'WMI hangs' in t and 'No answer in 30 s' in t)
        check('the tile counts the WMI problems', 'WMI problem' in pg.inner_text('#ckTiles') and 'hang' in pg.inner_text('#ckTiles'))
        check('the tab says how many devices hung and are left out', ('WMI hung on %d' % n_hang) in pg.inner_text('#ckHung'))
        pg.locator('#ckTable tbody tr.live-row', has_text='WMI hangs').first.click()
        pg.wait_for_selector('.live-detail .ck-fix', timeout=8000)
        fx = pg.inner_text('.live-detail .ck-fix')
        check('a device that hangs opens with the step and what to try', 'Read the Windows name' in fx and 'What to try' in fx and 'winmgmt' in fx)
        with pg.expect_download() as dl:
            pg.click('#ckFix')
        fl = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()
        check('the fix list has one row for each device with a problem (%d)' % (len(fl) - 1), dl.value.suggested_filename.startswith('wmi-fix-list-') and fl[0] == 'Device,State,Problem,Failed step,Code,What to try,Address' and len(fl) - 1 == n_bad)
        check('the button offers the healthy devices', pg.inner_text('#ckUseOk') == 'Use the healthy devices')
        # A second run leaves the hung devices out.
        (live / 'job.json').write_text(json.dumps({'names': hnames, 'set': {'id': 'wmihealth'}, 'by': 'test', 'threads': 30, 'limit': 30, 'again': False}), encoding='utf-8')
        subprocess.run(PS + [str(ROOT / 'LiveChecks.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
        hr2 = json.loads((live / 'run-wmihealth' / 'run.json').read_text(encoding='utf-8-sig'))
        check('the next run does not ask the devices that hung', len([x for x in hr2['rows'] if x['status'] == 'hung']) == n_hang and not [x for x in hr2['rows'] if x.get('health') == 'WMI hangs'])
        r = pg.evaluate(POST, ['api/livechecks', {'action': 'clearhung'}])
        check('the list of hung devices can be cleared', r.get('ok') is True and not (live / 'hung.json').exists())
        over = pg.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
        check('the Custom checks tab does not scroll sideways (%d)' % over, over <= 1)
    except Exception as ex:
        check('the Custom checks tab works (%s)' % str(ex).splitlines()[0][:160], False)
    finally:
        try:
            pg.evaluate("() => { if (window.__bwsFetch) { window.fetch = window.__bwsFetch; delete window.__bwsFetch; } }")
        except Exception:
            pass
        shutil.rmtree(live, ignore_errors=True)
        try:
            if aside.exists():
                aside.rename(live)
        except Exception:
            pass


def live_checks(pg):
    """The Live check tab. The check itself runs on the demo results, where the answers are made up. No setting is saved."""
    print('\nLive check')
    data = ROOT / 'data'
    keep = None
    try:
        if (data / 'livescan.json').exists():
            keep = (data / 'livescan.json').read_bytes()
        pg.goto(BASE + '#/devices', wait_until='domcontentloaded', timeout=8000)
        pg.wait_for_selector('#dLive', timeout=8000)
        check('the device list has a Check live button', pg.inner_text('#dLive') == 'Check live')
        st = json.loads(raw('GET', '/api/livescan', {'Sec-Fetch-Site': 'same-origin'})[2].decode('utf-8-sig'))
        if not st.get('enabled'):
            r = pg.evaluate(POST, ['api/livescan', {'action': 'start', 'names': ['WS-10001']}])
            check('a live check does not start while it is switched off', r.get('ok') is False and 'switched off' in r.get('error', ''))
        names = pg.evaluate("() => window.VULNDASH.devices.slice(0, 60).map(d => d.n)")
        (data / 'livescan-job.json').write_text(json.dumps({'names': names + ['not-in-the-results', 'bad name;x'], 'title': 'Browser test', 'by': 'test', 'threads': 30, 'demo': True}), encoding='utf-8')
        r = subprocess.run(PS + [str(ROOT / 'LiveScan.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
        res = json.loads((data / 'livescan.json').read_text(encoding='utf-8-sig'))
        check('a live check of 60 demo devices finishes (%s, %d results)' % (res.get('state'), len(res.get('results', []))), r.returncode == 0 and res.get('state') == 'done' and len(res.get('results', [])) == 60)
        check('names that are not in the results are left out', res.get('total') == 60)
        check('the job file is removed after the check', not (data / 'livescan-job.json').exists())
        pg.goto(BASE + '#/live', wait_until='domcontentloaded', timeout=8000)
        pg.wait_for_selector('#liveTable tbody tr.live-row', timeout=8000)
        check('the Live check tab lists the devices', pg.locator('#liveTable tbody tr.live-row').count() == 60)
        tiles = pg.inner_text('#liveOn') + pg.inner_text('#liveInv')
        check('the tab counts what agrees and what does not', 'Same as the inventory' in tiles and 'Inventory is old' in tiles and 'Missed' in tiles and 'No answer' in tiles)
        on = pg.inner_text('#liveOn')
        check('the tab counts fixed, still vulnerable and restart needed', 'Fixed' in on and 'Still vulnerable' in on and 'Restart needed' in on)
        n_col = pg.evaluate("() => ['live-fixed', 'live-bad', 'live-reboot'].map(c => document.querySelectorAll('#liveTable tr.' + c).length)")
        check('rows are marked green, red and yellow (%s)' % n_col, sum(n_col) >= 1 and n_col[1] + n_col[2] >= 1)
        col = pg.evaluate("() => { const g = (c) => { const e = document.querySelector('#liveTable .' + c); return e ? getComputedStyle(e).color : ''; }; return [g('st-good'), g('st-bad'), g('st-warn')].filter(Boolean); }")
        check('the three states have different colours (%s)' % col, len(col) >= 2 and len(set(col)) == len(col))
        pg.click('#liveOn [data-livef="reboot"]')
        pg.wait_for_function("() => document.querySelector('#liveFilter').value === 'reboot'", timeout=8000)
        rb = pg.locator('#liveTable tbody tr.live-row').all_inner_texts()
        check('a tile filters the list (%d restart needed)' % len(rb), all('Restart needed' in t for t in rb))
        if rb:
            pg.locator('#liveTable tbody tr.live-row').first.click()
            pg.wait_for_selector('.live-detail', timeout=8000)
            check('a restart row says who reported the restart', 'Restart waiting' in pg.inner_text('.live-detail'))
        pg.select_option('#liveFilter', 'all')
        pg.wait_for_function("() => document.querySelectorAll('#liveTable tbody tr.live-row').length === 60", timeout=8000)
        if pg.locator('#liveSccm').count():
            with pg.expect_download() as dv:
                pg.click('#liveSccmVbs')
            body = open(dv.value.path(), 'rb').read()
            check('the SCCM script downloads with Windows line ends', dv.value.suggested_filename == 'Ask-SCCM-Client.vbs' and b'TriggerSchedule' in body and b'\r\n' in body and b'\r\r' not in body)
        else:
            check('the tab offers the SCCM script when SCCM differs', False)
        check('the tab says how right each source was', pg.locator('#liveSrc tbody tr').count() >= 1 and '%' in pg.inner_text('#liveSrc'))
        check('demo answers are marked as made up', 'made up' in pg.inner_text('#view'))
        pg.select_option('#liveFilter', 'old')
        pg.wait_for_function("() => document.querySelectorAll('#liveTable tbody tr.live-row').length < 60", timeout=8000)
        n_old = pg.locator('#liveTable tbody tr.live-row').count()
        check('the filter shows only devices where the inventory is old (%d)' % n_old, n_old >= 1 and all('Inventory is old' in t for t in pg.locator('#liveTable tbody tr.live-row').all_inner_texts()))
        pg.locator('#liveTable tbody tr.live-row').first.click()
        pg.wait_for_selector('.live-detail table tbody tr', timeout=8000)
        check('a device opens with what the inventory says and what the device says', 'Inventory says' in pg.inner_text('.live-detail') and 'Device says' in pg.inner_text('.live-detail'))
        with pg.expect_download() as dl:
            pg.click('#liveCsv')
        check('the live check downloads as CSV', dl.value.suggested_filename.startswith('live-check-'))
        # The skip list: a device where WMI hung in an earlier run is not asked, until the check asks it again.
        lc = data / 'livechecks'
        made_dir = not lc.exists()
        lc.mkdir(exist_ok=True)
        hf = lc / 'hung.json'
        keep_h = hf.read_bytes() if hf.exists() else None
        try:
            two = [x['n'] for x in res['results'] if x['status'] == 'ok'][:2]
            hf.write_text(json.dumps({'devices': [{'n': n, 'at': '2026-01-05T10:00:00Z', 'step': 'Read the Windows name'} for n in two]}), encoding='utf-8')
            job = {'names': names, 'title': 'Browser test', 'by': 'test', 'threads': 30, 'demo': True}
            (data / 'livescan-job.json').write_text(json.dumps(job), encoding='utf-8')
            subprocess.run(PS + [str(ROOT / 'LiveScan.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
            res2 = json.loads((data / 'livescan.json').read_text(encoding='utf-8-sig'))
            left = [x for x in res2.get('results', []) if x['status'] == 'hung']
            check('a live check does not ask the devices where WMI hung before', len(res2.get('results', [])) == 60 and sorted(x['n'] for x in left) == sorted(two) and all(x['res'] == 'noanswer' and 'Not asked' in x['why'] for x in left))
            pg.reload(wait_until='domcontentloaded', timeout=8000)
            pg.wait_for_selector('#liveHung', timeout=8000)
            check('the Live check tab says which devices were not asked, and offers to ask them', '2 devices not asked' in pg.inner_text('#liveHung') and pg.locator('#liveHungAsk').count() == 1 and pg.locator('#liveHungCopy').count() == 1)
            pg.fill('#liveQ', two[0])
            pg.press('#liveQ', 'Enter')
            pg.wait_for_function("() => document.querySelectorAll('#liveTable tbody tr.live-row').length === 1", timeout=8000)
            check('a device that was left out shows as Not asked', 'Not asked' in pg.locator('#liveTable tbody tr.live-row').first.inner_text())
            job['again'] = True
            (data / 'livescan-job.json').write_text(json.dumps(job), encoding='utf-8')
            subprocess.run(PS + [str(ROOT / 'LiveScan.ps1')], cwd=str(ROOT), capture_output=True, timeout=180)
            res3 = json.loads((data / 'livescan.json').read_text(encoding='utf-8-sig'))
            still = json.loads(hf.read_text(encoding='utf-8-sig')).get('devices', [])
            check('asking them again gets an answer, and takes them off the list', not [x for x in res3.get('results', []) if x['status'] == 'hung'] and len(res3.get('results', [])) == 60 and not still)
        finally:
            try:
                if keep_h is None:
                    hf.unlink()
                else:
                    hf.write_bytes(keep_h)
                if made_dir:
                    lc.rmdir()
            except Exception:
                pass
    except Exception as ex:
        check('the Live check tab works (%s)' % str(ex).splitlines()[0][:160], False)
    finally:
        for f in ('livescan-job.json', 'livescan.stop'):
            try:
                (data / f).unlink()
            except Exception:
                pass
        try:
            if keep is None:
                (data / 'livescan.json').unlink()
            else:
                (data / 'livescan.json').write_bytes(keep)
        except Exception:
            pass


POST = "(a) => fetch(a[0], {method:'POST', headers:{'Content-Type':'application/json','X-BworldSecure':'1'}, body: JSON.stringify(a[1])}).then(r => r.json())"


def page_checks(p):
    b = p.chromium.launch(args=['--auth-server-allowlist=localhost'])
    ctx = b.new_context(viewport={'width': 1440, 'height': 1100}, bypass_csp=True, accept_downloads=True)
    ctx.grant_permissions(['clipboard-read', 'clipboard-write'])
    pg = ctx.new_page()
    pg.set_default_timeout(15000)
    pg.on('console', lambda m: errors.append(m.text) if m.type == 'error' else None)
    pg.on('pageerror', lambda e: errors.append('pageerror ' + str(e)))

    print('\nVulnerabilities')
    pg.goto(BASE, wait_until='domcontentloaded', timeout=10000)
    pg.wait_for_selector('#vulnList tr[data-cve]')
    pg.wait_for_timeout(1000)
    n = pg.evaluate("() => document.querySelectorAll('#vulnList tr[data-cve]').length")
    check('the list has rows (%d)' % n, n > 0)
    check('the tabs include Groups and Settings', pg.evaluate("() => Array.from(document.querySelectorAll('#tabs button')).map(b => b.dataset.tab).join()") == 'vulns,possible,alerts,code,plan,report,devices,products,groups,coverage,live,checks,settings,api,help')
    check('the tabs stand in five named groups, and the group of the open tab is marked', pg.evaluate("() => Array.from(document.querySelectorAll('#tabs .tabgroup')).map(g => g.querySelector('.tabgroup-name').textContent + ':' + g.querySelectorAll('button').length + (g.classList.contains('here') ? '*' : '')).join()") == 'Find:4*,Fix:2,Inventory:4,Ask devices:2,Setup:3')
    t = pg.inner_text('#chgCard')
    check('What changed has three tiles', 'New vulnerabilities' in t and 'Fixed on every device' in t and 'Newly past due' in t)
    rows = pg.evaluate("() => Array.from(document.querySelectorAll('#typeCard tr[data-plat]')).map(r => r.innerText)")
    check('Workstations and servers card has rows (%d)' % len(rows), len(rows) >= 1)
    cve = pg.evaluate("() => document.querySelector('#vulnList tr[data-cve]').dataset.cve")
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.wait_for_function("(c) => document.querySelector('#view').innerText.includes(c)", arg=cve)
    check('a vulnerability page opens (' + cve + ')', True)

    # AI help: off until someone switches it on. The plan and the runbook are tested with a made-up answer.
    pg.wait_for_function("() => { const b = document.querySelector('#aiBox'); return b && b.innerText.includes('Plan and runbook'); }", timeout=8000)
    t = pg.inner_text('#aiBox')
    check('a vulnerability page has the Plan and runbook box', 'Switch on AI help in Settings' in t or 'Write a plan' in t or 'Plan' in t)
    made = {'ok': True, 'enabled': True, 'model': 'test-model', 'busy': '', 'error': '', 'errorKind': '',
            'plan': {'summary': 'Old versions let an attacker run code. Update to the fixed version.', 'steps': ['Get the fixed version.', 'Test it.', 'Deploy it.'],
                     'workaround': 'Block the app at the firewall.', 'restart': 'no', 'watch': 'Add-ins can stop.', 'at': '2099-01-02T03:04:05Z', 'model': 'test-model',
                     'why': 'A break-in stops the order desk.', 'impact': 'The app closes once.', 'rollback': 'Put the old version back.', 'success': 'No device runs the old version.',
                     'basis': {'key': 'k', 'run': '2099-01-01T00:00:00Z', 'devices': 12, 'servers': 2, 'possible': 0, 'sources': ['SCCM 12']}},
            'runbook': {'goal': 'Every device runs the fixed version.', 'at': '2099-01-02T03:05:05Z', 'model': 'test-model', 'done': ['No device reports the old version.'],
                        'phases': [{'name': n, 'steps': [{'do': 'Do the %s step.' % n, 'cmd': 'setup.exe /S <b id="aiInject">x</b>' if n == 'Roll out' else '', 'result': 'The %s step worked.' % n}]}
                                   for n in ['Prepare', 'Test on one device', 'Roll out', 'Check', 'Undo']]}}
    asked = []

    def ai_route(r):
        if r.request.method == 'POST':
            asked.append(r.request.post_data)
            r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': False, 'error': 'The AI model is still writing for other vulnerabilities. Wait until one has finished.'}))
        else:
            r.fulfill(status=200, content_type='application/json', body=json.dumps(made))
    pg.route('**/api/ai*', ai_route)
    pg.evaluate("() => { location.hash = '#/vulns'; }")
    pg.wait_for_selector('#vulnList tr[data-cve]')
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.wait_for_selector('#aiBox .ai-runbook', timeout=8000)
    t = pg.inner_text('#aiBox')
    check('the plan shows its summary, steps, workaround and restart', 'Old versions let an attacker run code' in t and 'Deploy it.' in t and 'Until it is done:' in t and 'Restart: Not needed' in t)
    check('the plan is for approval: why, what people notice, how it is undone, when it worked', 'Plan, for approval' in t and 'Why: A break-in stops the order desk.' in t and 'What people will notice: The app closes once.' in t and 'How it is undone: Put the old version back.' in t and 'It worked when: No device runs the old version.' in t)
    check('the plan shows what the run found, from the numbers of the run', 'What the run found: 12 devices: 2 servers and 10 workstations. Listed by SCCM 12. Run of 2099-01-01.' in t)
    check('the runbook shows its five parts in order', all(('%d. %s' % (i + 1, n)) in t for i, n in enumerate(['Prepare', 'Test on one device', 'Roll out', 'Check', 'Undo'])))
    check('every runbook step shows its result', pg.evaluate("() => document.querySelectorAll('#aiBox .ai-runbook .ai-res').length") == 5 and 'Result: The Check step worked.' in t)
    check('the runbook ends with a count from this tool', 'Done when' in t and ('Bworld Secure lists no device for %s after the next run. Now:' % cve) in t)
    check('text from the AI model is shown as text, never as page code', pg.query_selector('#aiInject') is None and 'setup.exe /S <b id="aiInject">x</b>' in t)
    check('the plan and the runbook say which model wrote them', 'Written by test-model on 2099-01-02.' in t)
    check('the plan and the runbook can be copied and downloaded', all(pg.query_selector('#aiBox [data-aiout="%s"]' % k) is not None for k in ['copyplan', 'saveplan', 'copy', 'save']))
    with pg.expect_download() as dl:
        pg.click('#aiBox [data-aiout="saveplan"]')
    saved = Path(dl.value.path()).read_text(encoding='utf-8-sig')
    check('the plan downloads as a document', dl.value.suggested_filename == cve + '-plan.html' and saved.startswith('<!DOCTYPE html>') and '<h1>Change plan</h1>' in saved)
    check('the plan document has the findings, the steps, the way back and the approval lines', cve in saved and '12 devices: 2 servers and 10 workstations' in saved and '<li>Deploy it.</li>' in saved and 'Put the old version back.' in saved and 'Approved by' in saved)
    check('the plan document needs nothing from the web', 'http://' not in saved and 'https://' not in saved and '<script' not in saved)
    with pg.expect_download() as dl:
        pg.click('#aiBox [data-aiout="slides"]')
    deck = zipfile.ZipFile(dl.value.path())
    names = deck.namelist()
    for n in names:
        if n.endswith(('.xml', '.rels')):
            xml.dom.minidom.parseString(deck.read(n))
    slides = [deck.read(n).decode('utf-8') for n in sorted(names) if n.startswith('ppt/slides/slide')]
    check('the plan downloads as a slide deck', dl.value.suggested_filename == cve + '-plan.pptx' and deck.testzip() is None and names[0] == '[Content_Types].xml' and 'ppt/presentation.xml' in names and len(slides) >= 5)
    alltext = ' '.join(slides)
    check('the slides have the cover, the findings, the steps and the approval lines', '<a:t>Change plan</a:t>' in slides[0] and cve in slides[0] and '<a:t>12</a:t>' in alltext and '<a:t>Deploy it.</a:t>' in alltext and 'Put the old version back.' in alltext and '<a:t>Approved by</a:t>' in slides[-1])
    check('the slides without a brand have no picture', not any(n.startswith('ppt/media/') for n in names) and '<p:pic>' not in alltext)
    with pg.expect_download() as dl:
        pg.click('#aiBox [data-aiout="save"]')
    saved = Path(dl.value.path()).read_text(encoding='utf-8-sig')
    check('the runbook document has the parts, the commands and the results', '<h1>Runbook</h1>' in saved and '<h2>3. Roll out</h2>' in saved and 'class="rpt-cmd">setup.exe /S &lt;b id=' in saved and '<b>Result:</b> The Undo step worked.' in saved and '<h2>Done when</h2>' in saved)
    check('text from the AI model cannot become page code in the document', '<b id="aiInject">' not in saved)
    pg.click('#aiBox [data-ai="runbook"]')
    pg.wait_for_selector('#aiBox .ai-err', timeout=8000)
    check('a refusal from the server is shown, and the plan stays', 'still writing for other vulnerabilities' in pg.inner_text('#aiBox .ai-err') and pg.query_selector('#aiBox .ai-plan') is not None)
    check('the request names the CVE and the kind, and nothing else', len(asked) == 1 and json.loads(asked[0]) == {'cve': cve, 'kind': 'runbook'})
    made['stale'] = 'changed'
    pg.evaluate("() => { location.hash = '#/vulns'; }")
    pg.wait_for_selector('#vulnList tr[data-cve]')
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.wait_for_function("() => { const b = document.querySelector('#aiBox'); return b && b.innerText.includes('found something else'); }", timeout=8000)
    check('a plan from older findings says so, and only a new plan can be asked for', pg.query_selector('#aiBox [data-ai="runbook"]') is None and pg.query_selector('#aiBox [data-ai="plan"]') is not None)
    made['stale'] = ''
    # Fix first: an action is what you pick to repair, so it gets the same plan and runbook.
    pg.evaluate("() => { location.hash = '#/plan'; }")
    pg.wait_for_selector('#planCard details.plan-item')
    pg.click('#planCard details.plan-item summary')
    pg.wait_for_selector('#planCard .ai-fix .ai-runbook', timeout=8000)
    check('a Fix first action has the plan and the runbook', 'Plan, for approval' in pg.inner_text('#planCard .ai-fix') and 'Runbook, for the technicians' in pg.inner_text('#planCard .ai-fix'))
    pg.click('#planCard .ai-fix [data-ai="runbook"]')
    pg.wait_for_selector('#planCard .ai-fix .ai-err', timeout=8000)
    last = json.loads(asked[-1])
    check('the request for an action names the action and the kind, and nothing else', sorted(last.keys()) == ['fix', 'kind'] and last['kind'] == 'runbook' and '|' in last['fix'])
    # Branding: the report, the plan and the runbook take the logo and the colors of the settings.
    logo = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='

    def brand_route(r):
        if r.request.method != 'GET':
            r.continue_()
            return
        # Not r.fetch(): that request does not sign in to Windows.
        j = json.loads(http_raw('GET', '/api/settings', {'Sec-Fetch-Site': 'same-origin'})[2].decode('utf-8-sig'))
        j['config']['Report'].update({'OrgName': 'Contoso Test', 'Logo': logo, 'Color': '#aa0011', 'Accent': '#00aa55', 'Font': 'Georgia'})
        r.fulfill(status=200, content_type='application/json', body=json.dumps(j))
    pg.route('**/api/settings', brand_route)
    pg.evaluate("() => { location.hash = '#/report'; }")
    pg.wait_for_selector('.rpt-cover img.rpt-logo', timeout=10000)
    css = pg.evaluate("() => document.querySelector('#rptCss').textContent")
    check('the report shows the logo and the organization name', pg.inner_text('.rpt-cover .rpt-brand').strip().lower() == 'contoso test' and pg.evaluate("() => document.querySelector('.rpt-cover img.rpt-logo').naturalWidth") == 1)
    check('the report uses the two colors and the font', 'border-top:8px solid #aa0011' in css and '.rpt-kpi{border-top-color:#00aa55}' in css and 'font-family:Georgia' in css)
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.wait_for_selector('#aiBox [data-aiout="saveplan"]', timeout=8000)
    with pg.expect_download() as dl:
        pg.click('#aiBox [data-aiout="saveplan"]')
    saved = Path(dl.value.path()).read_text(encoding='utf-8-sig')
    check('the plan document has the logo, the name and the colors', ('<img class="rpt-logo" src="' + logo) in saved and 'Contoso Test' in saved and '#aa0011' in saved and 'font-family:Georgia' in saved)
    with pg.expect_download() as dl:
        pg.click('#aiBox [data-aiout="slides"]')
    deck = zipfile.ZipFile(dl.value.path())
    first = deck.read('ppt/slides/slide1.xml').decode('utf-8')
    check('the slides have the logo, the name, the colors and the font', 'ppt/media/logo.png' in deck.namelist() and '<p:pic>' in first and 'CONTOSO TEST' in first and 'srgbClr val="AA0011"' in first and 'typeface="Georgia"' in first and 'srgbClr val="00AA55"' in deck.read('ppt/slides/slide2.xml').decode('utf-8'))
    pg.unroute('**/api/settings')
    pg.unroute('**/api/ai*')
    pg.evaluate("() => { location.hash = '#/vulns'; }")
    pg.wait_for_selector('#vulnList tr[data-cve]')
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.wait_for_function("(c) => document.querySelector('#view').innerText.includes(c) && !!document.querySelector('#cExport')", arg=cve)

    # Why a device is listed, a new end date for an accepted risk, and the evidence documents.
    # Nothing is saved: this test answers for the server.
    import datetime
    acc_posts = []
    acc_item = {'id': 'abc123def456', 'kind': 'cve', 'key': cve, 'reason': 'Vendor fix is due in March', 'by': 'CONTOSO\\alex', 'created': '2026-01-05', 'until': '2099-01-01'}
    def acc_route(r):
        if r.request.method == 'POST':
            b = json.loads(r.request.post_data)
            acc_posts.append(b)
            if b.get('action') == 'until':
                acc_item.update({'until': b['until'], 'changed': '2026-02-01', 'changedBy': 'CONTOSO\\sam'})
        r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'items': [acc_item]}))
    ev_month = {'ok': True, 'month': '2026-06', 'from': '2026-06-01', 'to': '2026-06-30', 'start': '2026-01-01', 'openAtEnd': 7,
                'fixed': [{'id': 'CVE-2099-0001', 'first': '2026-06-01', 'fixed': '2026-06-03', 'sev': 'Critical', 'kevDue': '', 't': 'Fixed in time'},
                          {'id': 'CVE-2099-0002', 'first': '2026-01-10', 'fixed': '2026-06-20', 'sev': 'Critical', 'kevDue': '', 't': 'Fixed late'},
                          {'id': 'CVE-2099-0003', 'first': '2025-03-01', 'fixed': '2026-06-21', 'sev': 'High', 'kevDue': '', 't': 'Open before tracking'}],
                'found': [{'id': 'CVE-2099-0001', 'first': '2026-06-01', 'fixed': '2026-06-03', 'sev': 'Critical', 'kevDue': '', 't': 'Fixed in time'}],
                'log': [{'at': '2026-06-02 09:00', 'action': 'date', 'kind': 'cve', 'key': cve, 'until': '2026-09-01', 'from': '2026-07-01', 'by': 'CONTOSO\\sam', 'reason': 'Vendor fix is due in March'}],
                'accepted': [acc_item]}
    def ev_route(r):
        if 'cve=' in r.request.url:
            r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'log': [{'at': '2026-01-05 09:00', 'action': 'add', 'kind': 'cve', 'key': cve, 'until': '2026-07-01', 'from': '', 'by': 'CONTOSO\\alex', 'reason': 'Vendor fix is due in March'}]}))
        else:
            r.fulfill(status=200, content_type='application/json', body=json.dumps(ev_month))
    pg.route('**/api/accepted', acc_route)
    pg.route('**/api/evidence*', ev_route)
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('.acc.on .accx', timeout=20000)
    new_until = (datetime.date.today() + datetime.timedelta(days=100)).isoformat()
    pg.click('.acc.on .accx summary')
    pg.fill('.acc.on [name=accNew]', new_until)
    pg.click('.acc.on [data-accuntil]')
    pg.wait_for_function("() => document.querySelector('.acc.on') && document.querySelector('.acc.on').innerText.includes('End date changed')", timeout=10000)
    check('an accepted risk gets a new end date without removing it', acc_posts == [{'action': 'until', 'id': 'abc123def456', 'until': new_until}])
    check('the page shows the new end date, the day and the person', ('until ' + new_until) in pg.inner_text('.acc.on') and 'End date changed on 2026-02-01 by CONTOSO\\sam' in pg.inner_text('.acc.on'))
    heads = pg.evaluate("() => Array.from(document.querySelectorAll('#view table.data thead th')).map(t => t.textContent)")
    found_as = pg.evaluate("(i) => document.querySelector('#view tr[data-dev]').children[i].textContent", heads.index('Found as')) if 'Found as' in heads else ''
    check('the device list of a CVE says what was found on each device', len(found_as.strip()) > 3)
    with pg.expect_download() as dl:
        pg.click('#cExport')
    lines = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()
    check('the CSV has the record behind each device', lines[0].endswith('Found as,Reported by,Matched to') and found_as.split(';')[0].strip() in lines[1])
    first_dev = pg.evaluate("() => document.querySelector('#view tr[data-dev] td').textContent")
    with pg.expect_download() as dl:
        pg.click('#cEvid')
    doc = Path(dl.value.path()).read_text(encoding='utf-8-sig')
    check('the evidence for a CVE names it, its devices and the record behind each', dl.value.suggested_filename.startswith(cve + '-evidence-') and ('Evidence for ' + cve) in doc and first_dev in doc and '<th>Reported by</th>' in doc and '<th>Matched to</th>' in doc)
    check('the evidence for a CVE has the accepted risk and its changes', 'Vendor fix is due in March' in doc and 'CONTOSO\\alex' in doc and '<td>Accepted</td>' in doc)
    pg.click('#view tr[data-dev]')
    pg.wait_for_selector('#drawer .evd', timeout=8000)
    pg.click('#drawer .evd summary')
    ev_heads = pg.evaluate("() => Array.from(document.querySelectorAll('#drawer .evd th')).map(t => t.textContent).join()")
    check('the device panel says why the device is listed', ev_heads.startswith('Found as,Version on the device,Publisher,Reported by,Matched to') and pg.evaluate("() => document.querySelectorAll('#drawer .evd tbody tr').length") >= 1 and 'last seen' in pg.inner_text('#drawer .evd'))
    pg.keyboard.press('Escape')
    pg.evaluate("() => { location.hash = '#/report'; }")
    pg.wait_for_selector('#rEvid', timeout=15000)
    with pg.expect_download() as dl:
        pg.click('#rEvid')
    mdoc = Path(dl.value.path()).read_text(encoding='utf-8-sig')
    check('the evidence for a month lists what was fixed and what was late', 'Vulnerability evidence, June 2026' in mdoc and '1 of 2' in mdoc and '<span class="rpt-ok">Yes</span>' in mdoc and '<span class="rpt-gap">No</span>' in mdoc and 'Open before the first run' in mdoc)
    check('the evidence for a month has the changes to accepted risks', 'End date changed' in mdoc and 'was 2026-07-01' in mdoc and 'CONTOSO\\sam' in mdoc)
    pg.unroute('**/api/accepted')
    pg.unroute('**/api/evidence*')
    pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + cve)
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_function("(c) => document.querySelector('#view').innerText.includes(c) && !!document.querySelector('#cExport')", arg=cve)
    # Every fix must say how to get it with any tool, and must not judge by which tool patches.
    found = pg.evaluate("""() => {
          const out = { boxes: 0, ways: 0, sccm: 0, intune: 0, wsus: 0, old: 0, where: 0 };
          for (const b of document.querySelectorAll('#view .fixbox')) {
            out.boxes++;
            const w = b.querySelector('.howto .ways'); if (!w) continue;
            out.ways++;
            const t = w.textContent;
            if (t.includes('SCCM:')) out.sccm++;
            if (t.includes('Intune')) out.intune++;
            if (t.includes('WSUS:')) out.wsus++;
          }
          const all = document.querySelector('#view').textContent;
          if (all.includes('Not deployed in SCCM') || all.includes('get their Windows updates from')) out.old++;
          if (all.includes('Not patched yet:')) out.where++;
          return out;
        }""")
    check('the fixes list ways to install on many devices (%d of %d)' % (found['ways'], found['boxes']), found['boxes'] >= 1 and found['ways'] >= 1)
    check('the ways name SCCM and Intune', found['sccm'] == found['ways'] and found['intune'] == found['ways'])
    check('no line says which tool patches a device', found['old'] == 0)

    # The VBScript version of the detection script must download and run. It only reads this computer.
    if pg.query_selector('#cDetectVbs') is not None:
        with pg.expect_download() as dl:
            pg.click('#cDetectVbs')
        vdir = tempfile.mkdtemp(prefix='bws-vbs-')
        vfile = os.path.join(vdir, dl.value.suggested_filename)
        dl.value.save_as(vfile)
        raw = open(vfile, 'rb').read()
        text = raw.decode('utf-16')
        check('the VBScript version downloads as a .vbs file', vfile.endswith('.vbs') and raw[:2] == b'\xff\xfe')
        check('the VBScript version has its rules filled in', 'Option Explicit' in text and '__RULES__' not in text and '__CVE__' not in text and 'Pr = "' in text)
        if shutil.which('cscript'):
            r = subprocess.run(['cscript', '//nologo', vfile], capture_output=True, timeout=180)
            out = r.stdout.decode('mbcs', 'replace')
            check('the VBScript version runs and prints CSV (exit %d)' % r.returncode, out.startswith('ComputerName,CVE,Status,Details,Windows') and r.returncode in (0, 1, 2) and len(out.strip().splitlines()) == 2)
            # With a computer name and the windowed host it must save <name>.txt and open no window.
            r = subprocess.run(['wscript', vfile, 'localhost', '/out:' + os.path.join(vdir, 'out')], capture_output=True, timeout=180)
            saved = os.path.join(vdir, 'out', 'localhost.txt')
            body = open(saved, 'rb').read().decode('utf-16') if os.path.exists(saved) else ''
            check('with a computer name it saves <name>.txt', 'Status:' in body and 'Computer: localhost' in body)
            # /merge must put every result file of the folder in one CSV file, and skip other text files.
            cve_id = os.path.basename(vfile)[len('Detect-'):-len('.vbs')]
            odir = os.path.join(vdir, 'out')
            fake = [('SRV-A', 'Vulnerable', 'Windows build 10.0.20348.1 is older than 10.0.20348.9, the first build with the fix. Install KB5000001 (the latest cumulative update) or a later one.'),
                    ('SRV-B', 'Vulnerable', 'Windows build 10.0.20348.2 is older than 10.0.20348.9, the first build with the fix. Install KB5000001 (the latest cumulative update) or a later one.'),
                    ('SRV-C', 'No connection', 'WMI: access is denied.')]
            for n, st, de in fake:
                open(os.path.join(odir, n + '.txt'), 'wb').write(('Computer: %s\r\nCVE:      %s\r\nStatus:   %s\r\nWindows:  Windows Server 2022\r\nDetails:  %s\r\n' % (n, cve_id, st, de)).encode('utf-16'))
            open(os.path.join(odir, 'notes.txt'), 'w').write('not a result file')
            r = subprocess.run(['cscript', '//nologo', vfile, '/merge:' + odir], capture_output=True, timeout=60)
            merged = os.path.join(odir, 'All-results.csv')
            mtext = open(merged, 'r').read() if os.path.exists(merged) else ''
            mlines = mtext.strip().splitlines()
            check('/merge saves one CSV with every result (%d lines)' % len(mlines), len(mlines) == 5 and mlines[0] == 'ComputerName,CVE,Status,Fix,Windows,Details' and any(l.startswith('"SRV-A"') and '"Install KB5000001 (the latest cumulative update) or a later one."' in l for l in mlines) and [i for i, l in enumerate(mlines) if l.startswith('"SRV-A"')] < [i for i, l in enumerate(mlines) if l.startswith('"SRV-C"')] and 'notes' not in mtext)
            # The page reads the same files and groups the computers by fix.
            if pg.query_selector('#cResFiles') is not None:
                pg.set_input_files('#cResFiles', [os.path.join(odir, n) for n in os.listdir(odir) if n.endswith('.txt')])
                pg.wait_for_selector('#cResTable', timeout=5000)
                got = pg.evaluate("""() => {
                    const rows = Array.from(document.querySelectorAll('#cResTable tbody tr')).map((tr) => Array.from(tr.cells).slice(0, 3).map((c) => c.textContent.trim()));
                    return { rows, sum: document.querySelector('.res-sum').textContent };
                }""")
                first = got['rows'][0] if got['rows'] else ['', '', '']
                check('the page groups result files by fix', first[0] == 'Vulnerable' and 'KB5000001' in first[1] and first[2] == '2' and '4 computers' in got['sum'])
                with pg.expect_download() as dl2:
                    pg.click('#cResCsv')
                check('the results download as one CSV file', dl2.value.suggested_filename.endswith('.csv'))
            else:
                check('the page has a Read result files button', False)
        shutil.rmtree(vdir, ignore_errors=True)
    else:
        check('the first vulnerability has a detection script', False)

    # Alerts: the tab lists what changed, filters it, and marks an alert as handled.
    pg.goto(BASE + '#/alerts', wait_until='domcontentloaded', timeout=8000)
    try:
        pg.wait_for_selector('#alTable tbody tr', timeout=8000)
        n0 = pg.locator('#alTable tbody tr').count()
        check('the Alerts tab lists alerts (%d)' % n0, n0 >= 3)
        pg.select_option('#alSev', 'Critical')
        sevs = pg.evaluate("() => Array.from(document.querySelectorAll('#alTable tbody tr td:nth-child(2)')).map((c) => c.textContent.trim())")
        check('the severity filter keeps only critical alerts', len(sevs) >= 1 and all(s == 'Critical' for s in sevs))
        pg.select_option('#alSev', 'all')
        badge0 = pg.evaluate("() => { const b = document.querySelector('#tabs .tabcount'); return b ? +b.textContent.replace(/\\D/g, '') : 0; }")
        pg.select_option('#alSev', 'High')
        pg.click('#alTable tbody tr:first-child [data-alack]')
        pg.wait_for_function("(n) => { const b = document.querySelector('#tabs .tabcount'); return (b ? +b.textContent.replace(/\\D/g, '') : 0) === n - 1; }", arg=badge0, timeout=8000)
        check('marking an alert as handled lowers the open count', True)
        pg.check('#alAcked')
        pg.click('#alTable tbody tr.al-done [data-alack]')
        pg.wait_for_function("(n) => { const b = document.querySelector('#tabs .tabcount'); return (b ? +b.textContent.replace(/\\D/g, '') : 0) === n; }", arg=badge0, timeout=8000)
        check('an alert can be opened again', True)
        with pg.expect_download() as dl3:
            pg.click('#alCsv')
        check('alerts download as CSV', dl3.value.suggested_filename.endswith('.csv'))
    except Exception as ex:
        check('the Alerts tab works (%s)' % str(ex).splitlines()[0][:120], False)
    r = pg.request.post(BASE + 'api/events', data='{"action":"ack","ids":[]}', headers={'Content-Type': 'application/json'})
    if r.status == 401:   # the page asks Windows who is calling, and this request does not sign in
        r = type('R', (), {'status': http_raw('POST', '/api/events', {'Content-Type': 'application/json'}, '{"action":"ack","ids":[]}')[0]})
    check('alerts cannot be changed without the app header (%d, want 400)' % r.status, r.status == 400)

    # Code scan: the tab lists the projects of the demo results, opens one, and downloads a CSV.
    pg.goto(BASE + '#/code', wait_until='domcontentloaded', timeout=8000)
    try:
        pg.wait_for_selector('#cdTable tbody tr', timeout=8000)
        n1 = pg.locator('#cdTable tbody tr.code-row').count()
        check('the Code tab lists projects (%d)' % n1, n1 >= 3)
        pg.click('#cdTable tbody tr.code-row:first-child')
        pg.wait_for_selector('.code-detail table tbody tr', timeout=5000)
        check('a project opens with what to do', 'Remove it now' in pg.inner_text('.code-detail') or 'Update to' in pg.inner_text('.code-detail'))
        pg.uncheck('#cdOnly')
        check('unticking the box shows every project', pg.locator('#cdTable tbody tr.code-row').count() > n1)
        with pg.expect_download() as dl4:
            pg.click('#cdCsv')
        check('code results download as CSV', dl4.value.suggested_filename.endswith('.csv'))
        # Approved places and the library list.
        check('the Code tab counts projects outside the approved places', 'not approved' in pg.inner_text('.tiles'))
        pg.select_option('#cdWhere', 'out')
        n_out = pg.locator('#cdTable tbody tr.code-row').count()
        check('the filter shows only projects outside the approved places (%d)' % n_out, n_out == 1 and pg.locator('#cdTable b.bad[title]').count() == 1)
        pg.click('#cdTable tbody tr.code-row:first-child')
        pg.wait_for_selector('.code-detail [data-sbom]', timeout=5000)
        check('the project says which place is not approved', 'Not an approved place' in pg.inner_text('.code-detail'))
        with pg.expect_download() as dl5:
            pg.click('.code-detail [data-sbom]')
        sbom = json.loads(open(dl5.value.path(), 'rb').read().decode('utf-8'))
        check('a project downloads its library list as CycloneDX (%d libraries)' % len(sbom.get('components', [])), dl5.value.suggested_filename.endswith('.cdx.json') and sbom.get('bomFormat') == 'CycloneDX' and any(c.get('purl', '').startswith('pkg:npm/lodash@') for c in sbom['components']))
        with pg.expect_download() as dl6:
            pg.click('.code-detail [data-liblist]')
        check('a project downloads its library list as CSV', dl6.value.suggested_filename.endswith('-libraries.csv'))
        pg.fill('#cdLib', 'axios')
        pg.click('#cdLibGo')
        pg.wait_for_selector('#cdLibTable tbody tr', timeout=5000)
        n_lib = pg.locator('#cdLibTable tbody tr').count()
        check('Find a library lists the projects that use it (%d)' % n_lib, n_lib == 2 and '2 projects on 2 computers' in pg.inner_text('#cdLibMsg'))
        with pg.expect_download() as dl7:
            pg.click('#cdLibCsv')
        check('the library search downloads as CSV', dl7.value.suggested_filename.startswith('library-axios'))
        pg.fill('#cdLib', 'no-such-library-xyz')
        pg.click('#cdLibGo')
        pg.wait_for_function("() => document.querySelector('#cdLibMsg').textContent.includes('No project uses')", timeout=5000)
        check('a library nobody uses says so', pg.locator('#cdLibTable').count() == 0)
        rl = json.loads(http_raw('GET', '/api/code/libs?q=a', {'Sec-Fetch-Site': 'same-origin'})[2])
        check('a one-letter library search is refused', rl.get('ok') is False)
    except Exception as ex:
        check('the Code tab works (%s)' % str(ex).splitlines()[0][:120], False)

    api_checks(pg)
    live_checks(pg)
    custom_checks(pg)

    # A run that the page just started must count as running before the collector writes its lock file.
    sp = ROOT / 'data' / 'status.json'
    lk = ROOT / 'data' / 'collect.lock'
    if sp.exists() and not lk.exists():
        keep = sp.read_bytes()
        try:
            fake = subprocess.Popen(['powershell', '-NoProfile', '-Command', 'Start-Sleep 40'])
            pid = fake.pid
            if pid:
                st0 = json.loads(keep.decode('utf-8-sig'))
                st0.update({'state': 'running', 'pid': pid, 'phase': 'Starting', 'error': None})
                sp.write_text(json.dumps(st0), encoding='utf-8')
                r = pg.evaluate("() => fetch('api/status').then(x => x.json())")
                check('a run that just started shows as running, not failed', r.get('running') is True and r.get('state') == 'running')
        finally:
            sp.write_bytes(keep)
            fake.kill()

    print('\nFix first')
    pg.goto(BASE + '#/plan', wait_until='domcontentloaded')
    pg.wait_for_selector('#planCard tr[data-plan]', timeout=15000)
    plan = pg.evaluate("""() => Array.from(document.querySelectorAll('#planCard tr[data-plan]')).map(r => {
      const n = (i) => +r.children[i].textContent.replace(/,/g, '');
      return [n(2), n(4), n(7), n(3)]; })""")
    check('Fix first lists actions (%d)' % len(plan), len(plan) >= 1)
    check('actions are in order of devices with a known exploited CVE', all(plan[i][1] >= plan[i + 1][1] for i in range(len(plan) - 1)))
    check('the devices left never go up', all(plan[i][2] >= plan[i + 1][2] for i in range(len(plan) - 1)))
    pg.click('#planCard tr[data-plan] summary')
    check('an action opens with fix steps', pg.evaluate("() => !!document.querySelector('#planCard tr[data-plan] .plan-body .howto')"))
    # A retired product: the action says Remove, and the steps say how. One demo product gets the name of classic Teams.
    upd = pg.evaluate("() => Array.from(document.querySelectorAll('#planCard tr[data-plan] summary')).map(s => s.textContent).find(t => /^Update /.test(t) && !/devices to the latest version$/.test(t)) || ''")
    pg2 = pg.context.new_page()
    pg2.add_init_script("(() => { const name = %s; let v; Object.defineProperty(window, 'VULNDASH', { configurable: true, get() { return v; }, set(x) { for (const g of ((x && x.groups) || [])) if ((g.prod || g.l) === name) g.prod = 'Microsoft Teams Classic'; v = x; } }); })()" % json.dumps(upd[7:]))
    pg2.goto(BASE + '#/plan', wait_until='domcontentloaded')
    pg2.wait_for_selector('#planCard tr[data-plan]', timeout=15000)
    ret = pg2.evaluate("() => { const r = Array.from(document.querySelectorAll('#planCard tr[data-plan]')).find(x => x.querySelector('summary').textContent === 'Remove Microsoft Teams Classic'); return r ? r.querySelector('.plan-body').textContent : ''; }")
    check('a retired product is named Remove, with steps to remove it', bool(upd) and 'Teams Machine-Wide Installer' in ret and 'Remove it from many devices' in ret and 'Get the latest version' not in ret and 'Install it on many devices' not in ret)
    pg2.close()
    blocks = pg.evaluate("() => document.querySelectorAll('#blockCard tbody tr').length")
    check('devices that cannot get a fix are listed (%d rows)' % blocks, blocks >= 1)
    pg.click('#planCard tr[data-plan] [data-copylist]')
    clip = pg.evaluate('() => navigator.clipboard.readText()')
    check('Copy names copies the devices of the action (%d)' % plan[0][0], len(clip.split()) == plan[0][0])
    pg.click('#planCard tr[data-plan] [data-planset]')
    pg.wait_for_selector('#dSetClear', timeout=8000)
    sub = pg.inner_text('#view .card-head .sub')
    check('Show devices lists only those devices', sub.startswith('{:,} device'.format(plan[0][0])))
    pg.click('#dSetClear')
    check('the Fix first filter clears', pg.query_selector('#dSetClear') is None)
    pg.goto(BASE + '#/plan', wait_until='domcontentloaded')
    pg.wait_for_selector('#planSort', timeout=8000)
    rows_js = """() => Array.from(document.querySelectorAll('#planCard tr[data-plan]')).map(r => {
      const n = (i) => +r.children[i].textContent.replace(/,/g, '');
      return [n(2), n(3), n(7)]; })"""
    pg.select_option('#planSort', 'cves')
    by_cve = pg.evaluate(rows_js)
    check('Fix first can order by most vulnerabilities closed', len(by_cve) >= 1 and all(by_cve[i][1] >= by_cve[i + 1][1] for i in range(len(by_cve) - 1)))
    check('the devices left still never go up in that order', all(by_cve[i][2] >= by_cve[i + 1][2] for i in range(len(by_cve) - 1)))
    pg.select_option('#planSort', 'devices')
    by_dev = pg.evaluate(rows_js)
    check('Fix first can order by most devices', all(by_dev[i][0] >= by_dev[i + 1][0] for i in range(len(by_dev) - 1)))
    pg.select_option('#planSort', 'kev')

    # Fixes you follow, due soon, the Microsoft release and replaced updates.
    # Nothing is saved: this test answers for the server.
    fol_posts = []
    fol_items = []
    def fol_route(r):
        if r.request.method == 'POST':
            b = json.loads(r.request.post_data)
            fol_posts.append(b)
            if b.get('action') == 'remove':
                fol_items.clear()
            else:
                fol_items.append({'key': b['key'], 'label': b['label'], 'by': 'CONTOSO\\alex', 'since': '2026-01-05', 'start': 40, 'startKev': 12, 'demo': bool(b.get('demo')),
                                  'pts': [{'d': '2026-01-05', 'n': 40, 'k': 12}, {'d': '2026-01-12', 'n': 22, 'k': 5}, {'d': '2026-01-19', 'n': 10, 'k': 1}]})
        r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'items': fol_items}))
    pg.route('**/api/follow*', fol_route)
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('#planCard tr[data-plan]', timeout=15000)
    check('with no fix followed, the card is not there', pg.query_selector('#followCard') is None)
    first_label = pg.inner_text('#planCard tr[data-plan] summary')
    pg.click('#planCard tr[data-plan] summary')
    pg.click('#planCard tr[data-plan] [data-follow]')
    pg.wait_for_selector('#followCard tr[data-followrow]', timeout=8000)
    check('Follow this fix sends the fix and its name', len(fol_posts) == 1 and fol_posts[0].get('action') == 'add' and fol_posts[0].get('label') == first_label and '|' in fol_posts[0].get('key', ''))
    ftxt = pg.inner_text('#followCard tr[data-followrow]')
    check('a followed fix shows the start, the count now and the share that is fixed', first_label in ftxt and '40' in ftxt and '10' in ftxt and '30 fixed (75%) in 14 days' in ftxt and 'CONTOSO\\alex' in ftxt)
    check('a followed fix has a line with one point per run', pg.query_selector('#followCard svg.spark') is not None)
    pg.click('#planCard tr[data-plan] summary')
    check('the fix says that you follow it', 'You follow this fix.' in pg.inner_text('#planCard tr[data-plan] .plan-body') and pg.query_selector('#planCard tr[data-plan="0"] [data-follow]') is None)
    pg.evaluate("() => { window.confirm = () => true; }")
    pg.click('#followCard [data-unfollow]')
    pg.wait_for_function("() => !document.querySelector('#followCard')", timeout=8000)
    check('Stop following removes the fix', fol_posts[-1].get('action') == 'remove' and fol_posts[-1].get('key') == fol_posts[0].get('key'))
    pg.unroute('**/api/follow*')

    check('Fix first has a Due soon card with a choice of days', pg.query_selector('#soonCard') is not None and pg.evaluate("() => Array.from(document.querySelectorAll('#soonDays option')).map(o => o.value).join()") == '7,14,30')
    soon_ok = pg.evaluate("""() => {
      const t = new Date().toISOString().slice(0, 10);
      const rows = Array.from(document.querySelectorAll('#soonCard tbody tr')).map(r => r.children[1].textContent.trim());
      return rows.every((d, i) => d >= t && (i === 0 || rows[i - 1] <= d)); }""")
    check('Due soon lists no past date, soonest first', soon_ok)
    if pg.query_selector('#soonList'):
        pg.click('#soonList')
        pg.wait_for_selector('#vSoon', timeout=8000)
        due_i = pg.evaluate("() => Array.from(document.querySelectorAll('#vulnList thead th')).findIndex(t => t.textContent.trim() === 'Due')")
        late = pg.evaluate("() => Array.from(document.querySelectorAll('#vulnList tr[data-cve]')).filter(r => r.textContent.includes('past due')).length")
        check('List the vulnerabilities shows only those that are due soon', pg.evaluate("() => document.querySelectorAll('#vulnList tr[data-cve]').length") >= 1 and late == 0)
        pg.click('#vSoon')
        pg.wait_for_function("() => !document.querySelector('#vSoon')", timeout=8000)
        pg.evaluate("() => { location.hash = '#/plan'; }")
        pg.wait_for_selector('#planCard tr[data-plan]', timeout=15000)
    if pg.query_selector('#msCard'):
        months = pg.evaluate("() => Array.from(document.querySelectorAll('#msMonth option')).map(o => o.value)")
        check('New from Microsoft offers the releases, newest first', len(months) >= 1 and months == sorted(months, reverse=True))
        if pg.query_selector('#msExport'):
            with pg.expect_download() as dl:
                pg.click('#msExport')
            ms_lines = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()
            check('the Microsoft release exports one line per fix', ms_lines[0] == 'Fix,Devices,Vulnerabilities,Known exploited,Critical,Updates' and len(ms_lines) - 1 >= pg.evaluate("() => document.querySelectorAll('#msCard tbody tr').length"))
    # What the client reports: a full disk, an update scan that fails or does not run, a waiting restart.
    # The results on disk may have none, so three devices get them while the page loads. Nothing is saved.
    pg.add_init_script("""(() => {
      let v;
      Object.defineProperty(window, 'VULNDASH', { configurable: true, get() { return v; }, set(x) {
        v = x;
        try {
          if (!sessionStorage.getItem('bwsHealth') || !x || !x.devices) return;
          const made = Date.parse(x.meta && x.meta.generated) || Date.now();
          const fresh = (d) => d.ls && made - Date.parse(d.ls) < 10 * 86400000;
          const pick = x.devices.filter((d) => d.pl === 'Windows' && fresh(d) && (d.g || []).some((g) => (x.groups[g].c || []).length)).slice(0, 3);
          const day = String(x.meta.generated).slice(0, 10);
          const set = [{ fd: 2.5, sz: 237, sc: '2000-01-01' }, { fd: 80, sz: 237, se: '0x8024402C', sc: day }, { rb: 4, fd: 90, sz: 237, sc: day }];
          pick.forEach((d, i) => { d.ub = set[i]; });
          sessionStorage.setItem('bwsHealthNames', JSON.stringify(pick.map((d) => d.n)));
          // End of support: two made-up product versions on those devices.
          const soon = new Date(Date.now() + 100 * 86400000).toISOString().slice(0, 10);
          x.meta.eol = { enabled: true, items: [
            { k: 'os', l: 'Test Windows 99', s: 'windows', c: '99', e: '2000-01-01', x: '2099-01-01', lk: 'https://example.com/lifecycle' },
            { k: 'app', l: 'Test Database 7', s: 'test', c: '7', e: soon, nt: 'sp', lk: 'javascript:alert(1)' }] };
          x.devices.forEach((d) => { delete d.e; });
          pick.forEach((d, i) => { d.e = i === 0 ? [0, 1] : [0]; });
        } catch (e) { /* the page loads without the test data */ }
      } });
    })();""")
    pg.evaluate("() => sessionStorage.setItem('bwsHealth', '1')")
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('#blockCard', timeout=20000)
    hnames = json.loads(pg.evaluate("() => sessionStorage.getItem('bwsHealthNames') || '[]'"))
    if len(hnames) == 3:
        btxt = pg.inner_text('#blockCard')
        check('Fix first lists a full disk, a failing update scan and a missing update scan', 'Low disk space (under 10 GB free)' in btxt and 'The update scan fails' in btxt and 'No update scan for 14 days or more' in btxt)
        # End of support, with the two product versions the page got above.
        pg.wait_for_selector('#eolCard tr[data-eol]', timeout=8000)
        etxt = pg.inner_text('#eolCard')
        erows = pg.evaluate("() => Array.from(document.querySelectorAll('#eolCard tr[data-eol]')).map(r => [r.children[0].innerText, r.children[2].innerText, r.children[3].innerText, +r.children[4].textContent])")
        check('End of support lists what has ended first, then what ends next', len(erows) == 2 and erows[0][0].startswith('Test Windows 99') and 'Ended' in erows[0][1] and 'years ago' in erows[0][2] and erows[0][3] == 3 and erows[1][0].startswith('Test Database 7') and erows[1][2] == 'In 3 months' and erows[1][3] == 1)
        check('End of support says how many versions and devices', '1 product version on 3 devices gets no security updates any more. 1 more loses them in the next 12 months, on 1 device.' in etxt)
        check('End of support adds the notes of a version', 'The vendor sells extended updates until 2099-01-01.' in erows[0][0] and 'The date of the latest service pack.' in erows[1][0])
        check('End of support links to the vendor page, and only over https', pg.evaluate("() => Array.from(document.querySelectorAll('#eolCard a')).map(a => a.getAttribute('href')).join()") == 'https://example.com/lifecycle')
        pg.select_option('#eolSpan', '6')
        pg.wait_for_function("() => document.querySelectorAll('#eolCard tr[data-eol]').length === 2", timeout=8000)
        with pg.expect_download() as dl:
            pg.click('#eolExport')
        eol_lines = Path(dl.value.path()).read_text(encoding='utf-8-sig').splitlines()
        check('End of support exports one line per version', eol_lines[0] == 'Product version,Kind,Security updates end,Days left,Devices,Note' and len(eol_lines) == 3 and eol_lines[1].startswith('Test Windows 99,Operating system,2000-01-01,-'))
        pg.click('#eolCard tr[data-eol] [data-planset]')
        pg.wait_for_selector('#dSetClear', timeout=8000)
        check('End of support shows the devices of a version', 'Test Windows 99' in pg.inner_text('.chipbar') and pg.evaluate("() => document.querySelectorAll('#view tr[data-dev]').length") == 3)
        pg.click('#dSetClear')
        pg.evaluate("() => { location.hash = '#/plan'; }")
        pg.wait_for_selector('#blockCard', timeout=15000)
        pg.evaluate("() => { location.hash = '#/devices'; }")
        pg.wait_for_selector('#dQ', timeout=15000)
        pg.fill('#dQ', hnames[0])
        pg.wait_for_function("(n) => { const r = document.querySelector('#view tr[data-dev]'); return r && r.textContent.includes(n); }", arg=hnames[0], timeout=8000)
        pg.click('#view tr[data-dev]')
        pg.wait_for_selector('#drawer .blk', timeout=8000)
        dtxt = pg.inner_text('#drawer .blk')
        check('the device panel says what can stop an update', 'Low disk space: 2.5 GB free on C: of 237 GB' in dtxt and 'No update scan for' in dtxt and 'The last one was on 2000-01-01' in dtxt)
        ktxt = pg.inner_text('#drawer dl.kv')
        check('the device panel has the end of support of its Windows and software', 'End of support' in ktxt and 'Test Windows 99: 2000-01-01' in ktxt and 'Test Database 7:' in ktxt and '(in 3 months)' in ktxt)
        pg.keyboard.press('Escape')
        pg.fill('#dQ', hnames[1])
        pg.wait_for_function("(n) => { const r = document.querySelector('#view tr[data-dev]'); return r && r.textContent.includes(n); }", arg=hnames[1], timeout=8000)
        pg.click('#view tr[data-dev]')
        pg.wait_for_selector('#drawer .blk', timeout=8000)
        check('a scan error has its code and what it means', '0x8024402C (cannot reach the update server (proxy or DNS))' in pg.inner_text('#drawer .blk'))
        pg.keyboard.press('Escape')
        pg.fill('#dQ', '')
    else:
        check('three Windows devices with a vulnerability were found for the update health test', False)
    pg.evaluate("() => { sessionStorage.removeItem('bwsHealth'); sessionStorage.removeItem('bwsHealthNames'); location.hash = '#/plan'; }")
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('#planCard tr[data-plan]', timeout=20000)
    # A failed install of an update that a newer, installed update replaces.
    sup_n = pg.evaluate("""() => {
      const D = window.VULNDASH; const names = D.devices.slice(0, 60).map(d => d.n);
      D.meta.deploy = D.meta.deploy || {};
      D.meta.deploy['5999999'] = { d: [['Old deployment', 'All']], n: names.length, b: { failed: names.length }, fail: names, rst: [], sup: ['5999998'], sn: names.length, supd: names };
      location.hash = '#/devices'; return names.length; }""")
    pg.wait_for_timeout(300)
    pg.evaluate("() => { location.hash = '#/plan'; }")
    pg.wait_for_selector('#blockCard', timeout=15000)
    btxt = pg.inner_text('#blockCard')
    check('a replaced update that still shows as required has its own line', 'An old update still shows as required' in btxt and 'A newer update that replaces it is installed' in btxt)
    pg.evaluate("() => { delete window.VULNDASH.meta.deploy['5999999']; location.hash = '#/devices'; }")
    pg.wait_for_timeout(300)
    pg.evaluate("() => { location.hash = '#/plan'; }")
    pg.wait_for_selector('#planCard tr[data-plan]', timeout=15000)

    print('\nPossible matches')
    # Worked out from the results file, apart from the page code: CVEs with a possible match on a device that is in view,
    # where that device has no confirmed match for the same CVE.
    want = pg.evaluate("""() => {
      const D = window.VULNDASH, stale = (D.meta.staleDays || 30) * 86400000, now = Date.now();
      const inView = D.devices.map((d) => !(d.ls && now - Date.parse(d.ls) > stale));
      const devs = D.groups.map(() => []);
      D.devices.forEach((d, i) => { if (inView[i]) for (const g of d.g || []) devs[g].push(i); });
      const sure = {}, poss = {};
      D.groups.forEach((g, gi) => {
        for (const c of g.c || []) { sure[c] = sure[c] || new Set(); devs[gi].forEach((d) => sure[c].add(d)); }
        for (const c of g.p || []) { poss[c] = poss[c] || new Set(); devs[gi].forEach((d) => poss[c].add(d)); }
      });
      const out = {};
      for (const c of Object.keys(poss)) { const n = Array.from(poss[c]).filter((d) => !(sure[c] && sure[c].has(d))).length; if (n) out[c] = n; }
      return out; }""")
    pg.goto(BASE + '#/possible', wait_until='domcontentloaded')
    pg.wait_for_selector('#possCard', timeout=8000)
    got = pg.evaluate("() => { const o = {}; document.querySelectorAll('#possCard tr[data-cve]').forEach(r => { o[r.dataset.cve] = +r.querySelector('td.num a').textContent.replace(/,/g, ''); }); return o; }")
    check('the Possible tab is selected', pg.get_attribute('#tabs button[data-tab="possible"]', 'aria-selected') == 'true')
    check('the Possible list has the CVEs and device counts of the results file (%d)' % len(want), got == want if len(want) <= 200 else len(got) == 200)
    check('the heading gives the same count', pg.inner_text('#possCount').startswith('%s CVE' % format(len(want), ',')))
    check('the steps say what to do', 'vendor advisory' in pg.inner_text('#possSteps') and 'Accept the risk' in pg.inner_text('#possSteps'))
    if want:
        first = pg.get_attribute('#possCard tr[data-cve]', 'data-cve')
        check('each row says why it is not confirmed', pg.evaluate("() => Array.from(document.querySelectorAll('#possCard tr[data-cve]')).every(r => /No version in the (CVE record|inventory)/.test(r.textContent))"))
        with pg.expect_download() as pdl:
            pg.click('#possExport')
        csv_text = Path(pdl.value.path()).read_text(encoding='utf-8-sig')
        check('the Possible list downloads as CSV', pdl.value.suggested_filename.startswith('possible-matches-') and first in csv_text and 'Devices to check' in csv_text)
        pg.fill('#possQ', 'no such software zzzz')
        pg.wait_for_function("() => !document.querySelector('#possCard tr[data-cve]')", timeout=5000)
        check('a search that fits nothing says so', 'No possible matches fit these filters' in pg.inner_text('#possCard'))
        pg.fill('#possQ', first)
        pg.wait_for_function("() => document.querySelectorAll('#possCard tr[data-cve]').length === 1", timeout=5000)
        check('a search by CVE finds one row', True)
        pg.fill('#possQ', '')
        pg.wait_for_function("(n) => document.querySelectorAll('#possCard tr[data-cve]').length === n", arg=min(len(want), 200), timeout=5000)
        only = pg.evaluate("(id) => { const D = window.VULNDASH; return !D.groups.some(g => (g.c || []).includes(id)); }", first)
        pg.click('#possCard tr[data-cve="%s"]' % first)
        pg.wait_for_selector('#cExport', timeout=8000)
        if only:
            check('a possible CVE opens with a note that it is not confirmed', pg.is_visible('#cvePossOnly') and 'not confirmed' in pg.inner_text('#cvePossOnly'))
            check('its page lists the devices to check (%d)' % want[first], ('%s devices to check' % format(want[first], ',')) in pg.inner_text('#view') or want[first] == 1)
            check('its page links back to the Possible tab', pg.evaluate("() => !!document.querySelector('#view a[href=\"#/possible\"]')") and pg.get_attribute('#tabs button[data-tab="possible"]', 'aria-selected') == 'true')
            check('its device table has rows', pg.evaluate("() => document.querySelectorAll('#view tr[data-dev]').length") == min(want[first], 200))
            pg.goto(BASE + '#/vulns', wait_until='domcontentloaded')
            pg.wait_for_selector('#vQ', timeout=8000)
            pg.fill('#vQ', first)
            pg.wait_for_function("() => !document.querySelector('#vulnList tr[data-cve]')", timeout=5000)
            check('a possible CVE is not in the Vulnerabilities list', True)
            pg.fill('#vQ', '')
            pg.wait_for_selector('#vulnList tr[data-cve]', timeout=5000)
        pg.goto(BASE + '#/vulns', wait_until='domcontentloaded')
        pg.wait_for_selector('#vPossLink', timeout=8000)
        check('the Vulnerabilities list links to the possible matches', pg.inner_text('#vPossLink').startswith(format(len(want), ',') + ' possible') and pg.get_attribute('#vPossLink', 'href') == '#/possible')
    else:
        check('with no possible matches the tab says so', 'No possible matches.' in pg.inner_text('#possCard'))

    print('\nGroups and Devices')
    pg.goto(BASE + '#/groups', wait_until='domcontentloaded')
    pg.wait_for_selector('#gKey')
    # Months behind: the Windows devices by the monthly updates they miss, and the same per group.
    mb = pg.evaluate("() => Array.from(document.querySelectorAll('#mbCard .track')).map(t => [t.dataset.v, +t.querySelector('.val').textContent.replace(/,/g,'')])")
    mb_win = pg.evaluate("() => { const m = (document.querySelector('#mbCard .sub') || {}).textContent || ''; const x = m.match(/^([\\d,]+) Windows devices/); return x ? +x[1].replace(/,/g,'') : -1; }")
    check('Groups has a Months behind card that counts every Windows device once (%d)' % mb_win, len(mb) >= 1 and sum(n for _, n in mb) == mb_win)
    heads = pg.evaluate("() => Array.from(document.querySelectorAll('#view table.data thead th')).map(t => t.textContent.trim())")
    check('the groups table has the months behind columns', all(any(h.startswith(w) for h in heads) for w in ['2 or more months behind', 'Average months behind', 'Windows out of support']))
    if mb:
        pg.click('#mbCard .track')
        pg.wait_for_selector('#dSetClear', timeout=8000)
        check('a Months behind line lists its devices', pg.inner_text('.chipbar').startswith('Months behind: ' + mb[0][0]) and pg.inner_text('.card-head .sub').startswith('{:,} device'.format(mb[0][1])))
        pg.click('#dSetClear')
        pg.goto(BASE + '#/groups', wait_until='domcontentloaded')
        pg.wait_for_selector('#gKey')
    opts = pg.evaluate("() => Array.from(document.querySelectorAll('#gKey option')).map(o => o.value)")
    check('group by type, department, manager and update ring', all(k in opts for k in ['type', 'dept', 'mgr', 'rg']))
    first = pg.evaluate("() => { const r = document.querySelector('tr[data-grp]'); return [r.dataset.grp, +r.children[1].textContent.replace(/,/g,'')]; }")
    pg.click('tr[data-grp] [data-gcopy]')
    pg.wait_for_timeout(400)
    clip = pg.evaluate("() => navigator.clipboard.readText()")
    check('Copy names copies the whole group (%d names)' % first[1], len(clip.split()) == first[1])
    pg.click('tr[data-grp] td:first-child')
    pg.wait_for_selector('#dGrpClear')
    sub = pg.inner_text('.card-head .sub')
    check('Devices shows only that group', sub.startswith('{:,} device'.format(first[1])))
    pg.click('#dGrpClear')
    pg.wait_for_timeout(400)
    check('the group filter clears', pg.query_selector('#dGrpClear') is None)

    print('\nProducts and Report')
    pg.click('#tabs button[data-tab="products"]')
    pg.wait_for_selector('#unmCard')
    pg.click('#unmCard summary')
    pg.wait_for_timeout(300)
    check('apps with no match are listed', pg.evaluate("() => document.querySelectorAll('#unmCard tbody tr').length") >= 1)
    with pg.expect_download(timeout=10000) as d:
        pg.click('#unmExport')
    check('apps with no match export as CSV', d.value.suggested_filename.startswith('apps-with-no-match-'))
    pg.click('#tabs button[data-tab="report"]')
    pg.wait_for_function("() => document.querySelector('#view').textContent.includes('Workstations and servers')")
    check('the report has the device type table', True)
    pg.click('#tabs button[data-tab="coverage"]')
    pg.wait_for_timeout(800)
    check('Coverage renders', len(pg.inner_text('#view')) > 100)
    join = pg.evaluate('() => window.VULNDASH.meta.join')
    check('devices in SCCM and Defender are joined by Entra device ID (%s)' % (join or {}).get('aad'), bool(join) and join['aad'] > 0)
    check('Coverage says how the records were joined', 'Entra device ID' in (pg.inner_text('#joinLine') if pg.query_selector('#joinLine') else ''))
    st = json.loads(pg.evaluate("() => fetch('api/status').then(r => r.text())"))
    steps = st.get('steps') or []
    check('the run records the time of each step (%d steps)' % len(steps), len(steps) >= 5 and all('step' in x and 'seconds' in x for x in steps))
    pg.goto(BASE + '#/settings', wait_until='domcontentloaded')
    pg.wait_for_selector('#stepTimes', timeout=15000, state='attached')
    check('Settings shows the time per step', pg.evaluate("() => document.querySelectorAll('#stepTimes tbody tr').length") == len(steps))
    shut = "() => Array.from(document.querySelectorAll('.settings .card[data-fold]')).filter(c => c.classList.contains('shut')).map(c => c.dataset.fold)"
    folds = pg.evaluate("() => document.querySelectorAll('.settings .card[data-fold]').length")
    was = pg.evaluate(shut)
    check('on the first visit only Data collection is open (%d of %d cards closed)' % (len(was), folds), folds >= 14 and len(was) == folds - 1 and 'run' not in was)
    check('a closed card hides its fields', not pg.is_visible('#certFind') and pg.get_attribute('.card[data-fold="Azure"] .fold', 'aria-expanded') == 'false')
    pg.click('.card[data-fold="Azure"] .fold')
    check('the card title opens the card', pg.is_visible('#certFind') and pg.get_attribute('.card[data-fold="Azure"] .fold', 'aria-expanded') == 'true')
    pg.click('#foldShut')
    check('Close all closes every card', len(pg.evaluate(shut)) == folds)
    pg.click('#foldOpen')
    check('Open all opens every card', pg.evaluate(shut) == [])
    check('a card with an on and off switch shows it in the title', pg.inner_text('[data-onoff="Local"]') == 'Off')
    pg.wait_for_selector('#certFind', timeout=15000)
    check('the Azure app card links to the Help tab', pg.get_attribute('#azureHelp', 'href') == '#/help')
    pg.click('#certFind')
    pg.wait_for_selector('#certTable, #certNone', timeout=15000)
    certs = json.loads(pg.evaluate("() => fetch('api/certs').then(r => r.text())"))
    check('the server lists its certificates (%d)' % len(certs.get('certs') or []), certs.get('ok') is True and isinstance(certs.get('certs'), list))
    use = pg.query_selector('#certTable button[data-usecert]:not([disabled])')
    if use:
        tp = use.get_attribute('data-usecert')
        use.click()
        check('Use fills in the certificate thumbprint', pg.input_value('#cfg-Azure-CertThumbprint') == tp and len(tp) == 40)
    # The same list with a made-up certificate, so the Use button is tested on every computer.
    fake = {'ok': True, 'certs': [{'subject': 'CN=Example', 'thumbprint': 'AB' * 20, 'store': 'This computer', 'expires': '2099-01-01', 'expired': False, 'notYet': False, 'rsa': True, 'bits': 2048},
                                  {'subject': 'CN=Old', 'thumbprint': 'CD' * 20, 'store': 'Your account', 'expires': '2001-01-01', 'expired': True, 'notYet': False, 'rsa': True, 'bits': 2048}]}
    pg.route('**/api/certs', lambda r: r.fulfill(status=200, content_type='application/json', body=json.dumps(fake)))
    pg.click('#certFind')
    pg.wait_for_selector('#certTable button[data-usecert="%s"]' % ('AB' * 20), timeout=15000)
    check('an expired certificate cannot be picked', pg.is_disabled('#certTable button[data-usecert="%s"]' % ('CD' * 20)) and 'Expired' in pg.inner_text('#certTable'))
    pg.click('#certTable button[data-usecert="%s"]' % ('AB' * 20))
    check('Use fills in the thumbprint of the picked certificate', pg.input_value('#cfg-Azure-CertThumbprint') == 'AB' * 20 and pg.input_value('#cfg-Azure-AuthMode') == 'Certificate')
    pg.unroute('**/api/certs')

    print('\nViewer')
    # A viewer, as the page sees one. What the server refuses for a viewer is in tests\Run-Tests.ps1.
    pg.route('**/api/whoami', lambda r: r.fulfill(status=200, content_type='application/json', body=json.dumps({'ok': True, 'name': 'CONTOSO\\reader', 'admin': False, 'role': 'viewer', 'signIn': True})))
    pg.goto(BASE + '#/vulns', wait_until='domcontentloaded')
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('#vulnList tr[data-cve]')
    vt = pg.evaluate("() => Array.from(document.querySelectorAll('#tabs button')).map(b => b.dataset.tab).join()")
    check('a viewer has no Settings, API or Live check tab', vt == 'vulns,possible,alerts,code,plan,report,devices,products,groups,coverage,help')
    check('a viewer has no empty menu group', pg.evaluate("() => Array.from(document.querySelectorAll('#tabs .tabgroup-name')).map(e => e.textContent).join()") == 'Find,Fix,Inventory,Setup')
    check('the page shows the account and the role', pg.inner_text('#whoTag').startswith('CONTOSO\\reader') and pg.inner_text('#whoTag').endswith('Viewer'))
    pg.click('#vulnList tr[data-cve]')
    pg.wait_for_selector('#cExport')
    check('a viewer sees no AI help, no accept-the-risk box and no Check live button', pg.query_selector('#aiBox') is None and pg.query_selector('details.acc') is None and pg.query_selector('#cLive') is None)
    check('a viewer can still export the device list', pg.query_selector('#cExport') is not None)
    check('a viewer can download the evidence, and cannot change an end date', pg.query_selector('#cEvid') is not None and pg.query_selector('.accx') is None)
    pg.evaluate("() => { location.hash = '#/settings'; }")
    pg.wait_for_timeout(500)
    check('the Settings address shows a viewer the vulnerability list', pg.evaluate("() => document.querySelector('#tabs button[aria-selected=true]').dataset.tab") == 'vulns' and pg.query_selector('#saveBtn') is None)
    pg.evaluate("() => { location.hash = '#/plan'; }")
    pg.wait_for_selector('.plan-item', timeout=15000)
    check('Fix first has no AI help for a viewer', pg.query_selector('.ai-fix') is None)
    pg.click('.plan-item summary')
    check('a viewer sees what is due soon, and cannot follow a fix', pg.query_selector('#soonCard') is not None and pg.query_selector('[data-follow]') is None and pg.query_selector('[data-unfollow]') is None)
    pg.evaluate("() => { location.hash = '#/help'; }")
    pg.wait_for_selector('#helpUse', timeout=15000)
    check('Help lists only the menu groups of a viewer', pg.evaluate("() => Array.from(document.querySelectorAll('#helpMenu tbody tr')).map(r => r.cells[0].textContent + ':' + r.querySelectorAll('a').length).join()") == 'Find:4,Fix:2,Inventory:4,Setup:1')
    check('a viewer gets a help page for viewers', 'You are a viewer' in pg.inner_text('#helpMe') and pg.evaluate("() => document.querySelectorAll('#helpUseSteps tbody tr').length") == 5)
    check('the viewer help has no setup steps and no Settings links', pg.query_selector('#helpReq') is None and pg.query_selector('#helpRoleSteps') is None and pg.query_selector('#view a[href="#/settings"]') is None and pg.query_selector('#view a[href="#/live"]') is None)
    pg.evaluate("() => { location.hash = '#/report'; }")
    pg.wait_for_timeout(1500)
    check('a viewer gets the report', len(pg.inner_text('#view')) > 300)
    pg.unroute('**/api/whoami')
    pg.goto(BASE, wait_until='domcontentloaded')
    pg.reload(wait_until='domcontentloaded')
    pg.wait_for_selector('#vulnList tr[data-cve]')
    check('an administrator has every tab again', 'settings' in pg.evaluate("() => Array.from(document.querySelectorAll('#tabs button')).map(b => b.dataset.tab).join()"))

    print('\nHelp')
    pg.goto(BASE + '#/help', wait_until='domcontentloaded')
    pg.wait_for_selector('#helpReq', timeout=15000)
    check('Help starts with how to use the page (7 steps)', pg.evaluate("() => document.querySelectorAll('#helpUseSteps tbody tr').length") == 7 and pg.evaluate("() => document.querySelector('#view .card').id") == 'helpUse')
    check('each step links to its tab', pg.evaluate("() => Array.from(document.querySelectorAll('#helpUseSteps a')).map(a => a.getAttribute('href')).join()") == '#/settings,#/vulns,#/plan,#/plan,#/live,#/report')
    check('Help lists the five menu groups, with a link to each tab', pg.evaluate("() => Array.from(document.querySelectorAll('#helpMenu tbody tr')).map(r => r.cells[0].textContent + ':' + r.querySelectorAll('a').length).join()") == 'Find:4,Fix:2,Inventory:4,Ask devices:2,Setup:3')
    check('Help lists common goals', pg.evaluate("() => document.querySelectorAll('#helpMore tbody tr').length") >= 8)
    check('Help explains the roles and how to let colleagues in', pg.evaluate("() => document.querySelectorAll('#helpSees tbody tr').length") == 9 and pg.evaluate("() => document.querySelectorAll('#helpRoleSteps li').length") == 4)
    check('Help says who you are', pg.query_selector('#helpMe') is not None or pg.query_selector('#helpSignOff') is not None)
    pg.evaluate("() => { for (const k of ['users', 'rings', 'defender']) { const e = document.querySelector('[data-hk=\"' + k + '\"]'); if (e.checked) e.click(); } }")
    pg.evaluate("() => { for (const k of ['intune', 'apps']) { const e = document.querySelector('[data-hk=\"' + k + '\"]'); if (!e.checked) e.click(); } }")
    pg.select_option('#helpAuth', 'Certificate')
    pg.select_option('#helpMaker', 'self')
    req = pg.inner_text('#helpReq')
    check('the request names the two Intune permissions', 'DeviceManagementManagedDevices.Read.All' in req and 'DeviceManagementApps.Read.All' in req)
    check('the request leaves out what is not chosen', 'WindowsDefenderATP' not in req and 'User.Read.All' not in req and 'DeviceManagementConfiguration.Read.All' not in req)
    check('the request asks for the two IDs', 'Directory (tenant) ID' in req and 'Application (client) ID' in req)
    check('the permission table has two rows', pg.evaluate("() => document.querySelectorAll('#helpPerms tbody tr').length") == 2)
    check('the certificate command is shown', 'New-SelfSignedCertificate' in pg.inner_text('#helpCertCmd'))
    pg.click('[data-hk="defender"]')
    pg.click('[data-hk="rings"]')
    req = pg.inner_text('#helpReq')
    check('Defender adds its three permissions', all(x in req for x in ('Machine.Read.All', 'Vulnerability.Read.All', 'Software.Read.All')) and 'api.securitycenter.microsoft.com' in req)
    check('update rings add their permission', 'DeviceManagementConfiguration.Read.All' in req)
    check('the permission table now has six rows', pg.evaluate("() => document.querySelectorAll('#helpPerms tbody tr').length") == 6)
    pg.select_option('#helpMaker', 'ca')
    check('a company certificate lists what it must have', pg.evaluate("() => document.querySelectorAll('#helpCertNeeds tbody tr').length") == 5 and 'certificate authority' in pg.inner_text('#helpReq'))
    pg.select_option('#helpAuth', 'Secret')
    req = pg.inner_text('#helpReq')
    check('a client secret changes the request', 'New client secret' in req and 'Upload certificate' not in req and pg.query_selector('#helpMaker') is None)
    pg.select_option('#helpCloud', 'USGov')
    check('the cloud changes the addresses', 'login.microsoftonline.us' in pg.inner_text('#helpReq') and 'entra.microsoft.us' in pg.inner_text('#helpReq'))
    pg.click('#helpReqCopy')
    pg.wait_for_timeout(300)
    check('the request can be copied', pg.evaluate('() => navigator.clipboard.readText()').startswith('Request: one read-only app registration'))
    with pg.expect_download() as d:
        pg.click('#helpReqSave')
    check('the request can be downloaded', d.value.suggested_filename == 'bworld-secure-app-registration-request.txt')
    check('the settings table and the failure table are shown', pg.evaluate("() => document.querySelectorAll('#helpValues tbody tr').length") >= 6 and pg.evaluate("() => document.querySelectorAll('#helpFails tbody tr').length") >= 10)
    pg.click('[data-hk="intune"]')
    check('without Intune its three choices are switched off', pg.evaluate("() => ['apps', 'users', 'rings'].every((k) => document.querySelector('[data-hk=\"' + k + '\"]').disabled)"))
    pg.goto(BASE, wait_until='domcontentloaded')

    print('\nCVE.org product data')
    pg.goto(BASE, wait_until='domcontentloaded', timeout=10000)
    pg.wait_for_selector('#vulnList tr[data-cve]')
    via = pg.evaluate("() => { const v = window.VULNDASH.vulns || {}; const ids = Object.keys(v).filter((k) => (v[k].src || []).includes('cveorg')); return [ids.length, ids[0] || '', Object.keys(v).length, !!(window.VULNDASH.meta.feeds.cveorg || {}).enabled]; }")
    check('the run read CVE.org (%d of %d vulnerabilities are matched with it)' % (via[0], via[2]), via[3])
    if via[0]:
        pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + via[1])
        pg.wait_for_function("(c) => document.querySelector('#view').innerText.includes(c)", arg=via[1])
        txt = pg.inner_text('#view')
        check('a CVE matched with CVE.org says so (' + via[1] + ')', 'Matched with' in txt and 'CVE.org product data' in txt)
        check('it links to the CVE.org record', pg.query_selector('#view a[href^="https://www.cve.org/CVERecord?id="]') is not None)
    nv = pg.evaluate("() => { const v = window.VULNDASH.vulns || {}; return Object.keys(v).find((k) => (v[k].src || []).includes('nvd')) || ''; }")
    if nv:
        pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + nv)
        pg.wait_for_function("(c) => document.querySelector('#view').innerText.includes(c)", arg=nv)
        check('a CVE matched with NVD does not say CVE.org', 'CVE.org product data' not in pg.inner_text('#view'))

    print('\nOS patch status')
    cand = pg.evaluate("() => { const out = []; for (const g of window.VULNDASH.groups || []) if (g.k !== 'os') for (const c of g.c || []) if (!out.includes(c)) out.push(c); return out.slice(0, 40); }")
    note = ''
    for c in cand:
        pg.evaluate("(h) => { location.hash = h; }", '#/cve/' + c)
        pg.wait_for_function("(c) => document.querySelector('#view h2') && document.querySelector('#view h2').innerText.includes(c)", arg=c)
        if pg.query_selector('#cveOsNote'):
            note = pg.inner_text('#cveOsNote')
            break
    check('a CVE page says when up to date devices are listed for other software', 'Up to date' in note and 'Found as' in note)
    if note:
        n = int(note.split(' ')[0].replace(',', ''))
        rows = pg.evaluate("() => Array.from(document.querySelectorAll('#view tr[data-dev]')).filter((tr) => tr.innerText.includes('Up to date')).length")
        check('the count is the up to date devices in the list (%d)' % n, n >= 1 and (rows == n or rows == 200 or n > rows))
        check('the column is named OS patch status', 'OS patch status' in pg.inner_text('#view table thead'))
    pg.goto(BASE, wait_until='domcontentloaded', timeout=10000)
    pg.wait_for_selector('#vulnList tr[data-cve]')

    print('\nSettings')
    pg.goto(BASE + '#/settings', wait_until='domcontentloaded')
    pg.wait_for_selector('#schedEvery')
    pg.wait_for_selector('#pageCard')
    check('the browser remembers which cards are open', pg.evaluate("() => document.querySelectorAll('.settings .card.shut').length") == 0)
    pg.wait_for_timeout(4500)
    lay = pg.evaluate("() => { const c = Array.from(document.querySelectorAll('.settings-col')); return [c.length, c.reduce((a, x) => a + x.children.length, 0), document.querySelectorAll('.settings .card').length, Math.max(...c.map(x => x.offsetHeight)) - Math.min(...c.map(x => x.offsetHeight)), Math.max(...Array.from(document.querySelectorAll('.settings .card')).map(x => x.offsetHeight))]; }")
    check('Settings cards sit in columns (%d columns, %d cards)' % (lay[0], lay[1]), lay[0] >= 1 and lay[1] == lay[2] and lay[1] >= 14)
    check('Settings columns are filled evenly', lay[0] == 1 or lay[3] <= lay[4])
    check('the CVE.org switch is in Settings and is on', pg.evaluate("() => { const e = document.querySelector('#cfg-General-CveOrgEnabled'); return !!e && e.checked; }"))
    check('Scheduled run has 7 choices', pg.evaluate("() => document.querySelectorAll('#schedEvery option').length") == 7)
    check('Read-only copy settings are present', pg.query_selector('#cfg-Snapshot-Enabled') is not None and pg.query_selector('#cfg-Snapshot-Path') is not None)
    check('no setting asks which tool patches workstations', pg.query_selector('#cfg-Intune-WorkstationUpdates') is None)
    check('Update channel has two choices', pg.evaluate("() => Array.from(document.querySelectorAll('#cfg-Update-Channel option')).map(o => o.value).join()") == 'Release,Branch')
    check('Intune update ring and email on failure settings are present', pg.query_selector('#cfg-Intune-IncludeUpdateRings') is not None and pg.query_selector('#cfg-Email-OnFailure') is not None)
    check('Live check settings are present', pg.query_selector('#cfg-Live-Enabled') is not None and pg.query_selector('#cfg-Live-MaxDevices') is not None and pg.query_selector('#cfg-Live-Threads') is not None)
    check('API and MCP settings are present, and the API is off until someone ticks it', pg.query_selector('#cfg-Api-Enabled') is not None and pg.query_selector('#cfg-Api-Port') is not None and pg.query_selector('#cfg-Api-Network') is not None and pg.query_selector('#cfg-Api-AllowedIps') is not None and pg.query_selector('#cfg-Api-WindowsGroup') is not None)
    check('Code scan settings are present', pg.query_selector('#cfg-Code-KitPath') is not None and pg.query_selector('#cfg-Code-ApprovedHosts') is not None and pg.query_selector('[data-test="codekit"]') is not None)
    check('AI help settings are present', pg.query_selector('#cfg-Ai-Enabled') is not None and pg.query_selector('#cfg-Ai-Provider') is not None and pg.query_selector('#cfg-Ai-Address') is not None and pg.query_selector('#cfg-Ai-Model') is not None and pg.query_selector('#cfg-Ai-ApiKey') is not None and pg.query_selector('[data-test="ai"]') is not None)
    ai0 = pg.evaluate("() => [document.querySelector('#cfg-Ai-Provider').value, document.querySelector('#cfg-Ai-Address').value, document.querySelector('#aiPreset').value]")
    check('the AI company list has the large companies', pg.evaluate("() => ['openai', 'azure', 'gemini', 'deepseek', 'xai', 'mistral', 'anthropic', 'ollama'].every((k) => !!document.querySelector('#aiPreset option[value=\"' + k + '\"]'))"))
    pg.select_option('#aiPreset', 'gemini')
    check('picking Gemini fills in its address', pg.input_value('#cfg-Ai-Address') == 'https://generativelanguage.googleapis.com/v1beta/openai' and pg.input_value('#cfg-Ai-Provider') == 'Compatible' and 'key' in pg.inner_text('#aiPresetNote'))
    pg.select_option('#aiPreset', 'anthropic')
    check('picking Anthropic sets the kind to Claude and keeps the address', pg.input_value('#cfg-Ai-Provider') == 'Anthropic' and pg.input_value('#cfg-Ai-Address') == 'https://generativelanguage.googleapis.com/v1beta/openai')
    pg.select_option('#aiPreset', 'deepseek')
    check('picking DeepSeek sets the kind back and fills in its address', pg.input_value('#cfg-Ai-Provider') == 'Compatible' and pg.input_value('#cfg-Ai-Address') == 'https://api.deepseek.com/v1')
    # A made-up AI address on this computer, so the whole path runs: page, server, address, and back.
    class FakeAi(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({'object': 'list', 'data': [{'id': 'demo-model-1', 'created': 100}, {'id': 'demo-model-2', 'created': 300}, {'id': 'demo-model-3', 'created': 200}]}).encode() if self.path == '/v1/models' else b'{}'
            self.send_response(200 if self.path == '/v1/models' else 404)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    sk = socket.socket(); sk.bind(('127.0.0.1', 0)); fake_port = sk.getsockname()[1]; sk.close()
    fake_ai = HTTPServer(('127.0.0.1', fake_port), FakeAi)
    threading.Thread(target=fake_ai.serve_forever, daemon=True).start()
    pg.fill('#cfg-Ai-Address', 'http://127.0.0.1:%d/v1' % fake_port)
    pg.click('#aiModels')
    pg.wait_for_selector('#aiModelPick', timeout=45000)
    picks = pg.evaluate("() => [...document.querySelectorAll('#aiModelPick option')].map((o) => o.value)")
    check('Show the models lists each model as its own entry, the newest first', picks == ['', 'demo-model-2', 'demo-model-3', 'demo-model-1'])
    pg.select_option('#aiModelPick', 'demo-model-2')
    check('picking a model fills in the model name', pg.input_value('#cfg-Ai-Model') == 'demo-model-2')
    fake_ai.shutdown()
    pg.fill('#cfg-Ai-Model', '')
    pg.select_option('#aiPreset', 'ollama')
    pg.fill('#cfg-Ai-Address', 'http://localhost:9/v1')
    pg.click('#aiModels')
    pg.wait_for_selector('#aiModelList .result.bad', timeout=45000)
    check('an address that does not answer gives a plain error', 'No connection' in pg.inner_text('#aiModelList') or 'No answer' in pg.inner_text('#aiModelList'))
    pg.evaluate("(a) => { document.querySelector('#cfg-Ai-Provider').value = a[0]; document.querySelector('#cfg-Ai-Address').value = a[1]; document.querySelector('#aiPreset').value = a[2]; }", ai0)
    check('This computer settings are present, and it is off until someone ticks it', pg.query_selector('#cfg-Local-Enabled') is not None and pg.query_selector('#cfg-Local-CheckUpdates') is not None and pg.query_selector('[data-test="local"]') is not None and not pg.is_checked('#cfg-Local-Enabled'))
    check('branding settings are present', all(pg.query_selector(s) is not None for s in ['#cfg-Report-Logo-file', '#cfg-Report-Color', '#cfg-Report-Color-pick', '#cfg-Report-Accent', '#cfg-Report-Font', '#cfg-Report-Voice', '#cfg-Report-Website', '#brLogo', '#brSite', '#brRead', '#brGuide']))
    pg.evaluate("""() => {
          const cv = document.createElement('canvas'); cv.width = 40; cv.height = 20;
          const cx = cv.getContext('2d');
          cx.fillStyle = '#103060'; cx.fillRect(0, 0, 30, 20);
          cx.fillStyle = '#f08020'; cx.fillRect(30, 0, 10, 20);
          document.querySelector('#cfg-Report-Logo').value = cv.toDataURL('image/png');
        }""")
    pg.click('#brLogo')
    pg.wait_for_function("() => document.querySelector('#res-Brand').textContent.includes('Taken from the logo')", timeout=5000)
    check('the colors are taken from the logo', pg.input_value('#cfg-Report-Color') == '#103060' and pg.input_value('#cfg-Report-Accent') == '#f08020' and pg.input_value('#cfg-Report-Color-pick') == '#103060')
    pg.evaluate("() => { for (const k of ['Logo', 'Color', 'Accent']) document.querySelector('#cfg-Report-' + k).value = ''; }")
    check('sign-in and role settings are present', all(pg.query_selector(s) is not None for s in ['#cfg-Web-SignIn', '#cfg-Web-AdminGroup', '#cfg-Web-ViewerGroup', '[data-test="access"]']))
    pg.click('[data-test="access"]')
    pg.wait_for_function("() => /group|Only/.test(document.querySelector('#res-Web').textContent)", timeout=15000)
    check('Check the groups answers', 'result ok' in pg.get_attribute('#res-Web', 'class'))
    check('Alerts and SIEM settings are present', pg.query_selector('#cfg-Alerts-Watch') is not None and pg.query_selector('#cfg-Siem-Server') is not None and pg.query_selector('[data-test="siem"]') is not None)
    check('every password box is empty', pg.evaluate("() => Array.from(document.querySelectorAll('#view input[type=password]')).every(i => i.value === '')"))
    # These must be refused before anything is saved or done. The browser logs each refusal, which is expected here.
    seen = len(errors)
    bad = [
        ('a run every 5 hours', 'api/settings', {'General': {'ScheduleEvery': 5}}),
        ('an unknown update channel', 'api/settings', {'Update': {'Channel': 'Nightly'}}),
        ('a read-only copy folder that is not a full path', 'api/settings', {'Snapshot': {'Path': 'reports\\copy'}}),
        ('a read-only copy folder with ..', 'api/settings', {'Snapshot': {'Path': 'C:\\Reports\\..\\Windows'}}),
        ('a read-only copy inside the program folder', 'api/settings', {'Snapshot': {'Path': str(ROOT / 'web')}}),
        ('a read-only copy switched on with no folder', 'api/settings', {'Snapshot': {'Enabled': True, 'Path': ''}}),
        ('a branch name with odd characters', 'api/settings', {'Update': {'Branch': 'main;calc'}}),
        ('AI help with an address that is no web address', 'api/settings', {'Ai': {'Enabled': True, 'Provider': 'Compatible', 'Address': 'ftp://ai.example.com', 'Model': 'm'}}),
        ('AI help with a key over plain http to another computer', 'api/settings', {'Ai': {'Enabled': True, 'Provider': 'Compatible', 'Address': 'http://10.1.2.3:8000/v1', 'Model': 'm', 'ApiKey': 'test-key-123'}}),
        ('AI help with no model name', 'api/settings', {'Ai': {'Enabled': True, 'Provider': 'Compatible', 'Address': 'http://localhost:11434/v1', 'Model': ''}}),
        ('AI help with an unknown kind of model', 'api/settings', {'Ai': {'Provider': 'Other'}}),
        ('a request to the AI model for something that is no plan or runbook', 'api/ai', {'cve': 'CVE-2099-0001', 'kind': 'essay'}),
        ('a schedule every 5 hours', 'api/schedule', {'enable': True, 'time': '05:30', 'password': '', 'every': 5}),
    ]
    for name, path, body in bad:
        r = pg.evaluate(POST, [path, body])
        check('refuses ' + name, r.get('ok') is False and bool(r.get('error')))
    for name in ['..%2F..%2Fconfig.json', 'web-20261214-015224.log', 'collect-99999999-999999.log']:
        r = pg.evaluate("(u) => fetch(u).then(r => r.json())", 'api/log?name=' + name)
        check('run log refuses the name ' + name, r.get('ok') is False and 'text' not in r)
    pg.wait_for_timeout(300)
    del errors[seen:]
    if pg.evaluate("() => document.querySelectorAll('#logPick option').length"):
        pg.click('#logShow')
        pg.wait_for_function("() => !document.querySelector('#logText').hidden")
        check('the cleaned run log shows', 'cleaned run log: collect-' in pg.input_value('#logText'))
        pg.select_option('#logPick', '')
        pg.click('#logShow')
        pg.wait_for_function("() => /Run of /.test(document.querySelector('#logMsg').textContent)")
        pg.evaluate("() => { window.__opened = []; window.open = (u) => { window.__opened.push(u); return null; }; }")
        pg.click('#logIssue')
        opened = pg.evaluate("() => window.__opened")
        from urllib.parse import urlparse, parse_qs
        q = parse_qs(urlparse(opened[0]).query) if opened else {}
        ibody = (q.get('body') or [''])[0]
        check('Report on GitHub opens a new issue page, with the status in the text', len(opened) == 1 and opened[0].startswith('https://github.com/') and '/issues/new?' in opened[0] and '**Status**' in ibody and '**My question**' in ibody)
        check('the issue address is short enough for GitHub', len(opened[0]) < 8000 if opened else False)
        long_log = ['Bworld Secure cleaned run log: x.log', 'System: test', '', 'Time per step (2 seconds or more):']
        long_log += ['%6d s  Short step %d' % (2, i) for i in range(60)] + ['   311 s  Matching apps', '   400 s  Total', '', 'Log:']
        long_log += ['2099-01-01 00:00:00 [INFO] Status: devices - 10 after the merge']
        long_log += ['2099-01-01 00:00:00 [INFO] Status: possible %8d devices  1 CVEs  vendor:product%d' % (100 - i, i) for i in range(20)]
        pg.evaluate("(t) => { window.__opened = []; document.querySelector('#logText').value = t; }", '\n'.join(long_log))
        pg.click('#logIssue')
        opened = pg.evaluate("() => window.__opened")
        ibody = (parse_qs(urlparse(opened[0]).query).get('body') or [''])[0] if opened else ''
        check('a long log keeps the slowest step and the total in the issue text', '311 s  Matching apps' in ibody and '400 s  Total' in ibody and '(shortened)' not in ibody)
        check('a long log shows eight possible products and says how many more', 'vendor:product7' in ibody and 'vendor:product8' not in ibody and '12 more products' in ibody)
        check('the status lines are listed without the log prefix', 'Status: ' not in ibody.split('**Warnings')[0])
        newest = pg.evaluate("() => fetch('api/log').then(r => r.json())")
        if 'Status: Bworld Secure' in newest.get('text', ''):
            check('the cleaned run log of the last run has the status lines for support', 'Status: possible matches - ' in newest['text'] and 'Status: devices - ' in newest['text'] and 'with an Entra device ID' in newest['text'])
    b.close()


def snapshot_checks(p):
    print('\nRead-only copy')
    out = tempfile.mkdtemp(prefix='bworld-secure-copy-')
    try:
        r = subprocess.run(PS + [str(ROOT / 'tests' / 'New-TestSnapshot.ps1'), '-Path', out], capture_output=True, text=True, cwd=str(ROOT))
        check('the copy is written', r.returncode == 0 and os.path.exists(os.path.join(out, 'Bworld Secure.html')))
        if r.returncode != 0:
            print(r.stdout[-600:], r.stderr[-600:])
            return
        names = sorted(os.listdir(out))
        check('the folder holds only the page and the results', names == ['Bworld Secure.html', 'bworld-secure-snapshot.txt', 'data', 'web'])
        check('no settings file in the copy', not any('config' in f.lower() for _, _, fs in os.walk(out) for f in fs))
        b = p.chromium.launch()
        pg = b.new_page(viewport={'width': 1440, 'height': 1100})
        pg.set_default_timeout(15000)
        pg.on('console', lambda m: errors.append('copy: ' + m.text) if m.type == 'error' else None)
        pg.on('pageerror', lambda e: errors.append('copy pageerror ' + str(e)))
        pg.goto(Path(out, 'Bworld Secure.html').as_uri(), wait_until='domcontentloaded', timeout=10000)
        pg.wait_for_selector('#vulnList tr[data-cve]')
        tabs = pg.evaluate("() => Array.from(document.querySelectorAll('#tabs button')).map(b => b.dataset.tab)")
        check('the copy has no Settings tab, no API tab and no Live check tab', 'settings' not in tabs and 'api' not in tabs and 'live' not in tabs and 'vulns' in tabs)
        check('the copy has the Possible tab', 'possible' in tabs)
        check('the copy says it is read-only', pg.inner_text('#runstate') == 'Read-only copy')
        pg.evaluate("() => { location.hash = '#/settings'; }")
        pg.wait_for_timeout(500)
        check('the Settings address shows the list, not Settings', pg.query_selector('#saveBtn') is None)
        pg.click('#tabs button[data-tab="devices"]')
        pg.wait_for_timeout(800)
        check('Devices renders in the copy', len(pg.inner_text('#view')) > 100)
        b.close()
    finally:
        shutil.rmtree(out, ignore_errors=True)


def main():
    if not (ROOT / 'data' / 'latest.js').exists():
        print('No results yet. Making demo results (this downloads the public vulnerability feeds)...')
        r = subprocess.run(PS + [str(ROOT / 'Collect.ps1'), '-Demo'], cwd=str(ROOT))
        if r.returncode != 0:
            raise SystemExit('The demo run failed.')
    proc = start_server()
    try:
        security_checks()
        with sync_playwright() as p:
            page_checks(p)
            snapshot_checks(p)
    finally:
        if proc is not None:
            proc.kill()
    print('\nBrowser console errors: %d' % len(errors))
    for e in errors:
        print('  ' + e[:300])
    check('no errors in the browser console', not errors)
    print('\n%s' % ('All browser tests passed.' if not fails else '%d browser tests FAILED.' % fails))
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
