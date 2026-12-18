"""Run the designated openid-client RP with real browser, realm password and MFA."""
import hashlib
import hmac
import json
import os
import re
import signal
import socket
from pathlib import Path
import struct
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from playwright.sync_api import sync_playwright, expect

realm = os.environ['BLOC_TEST_REALM']
issuer = f'https://bloc.example.test:4443/realms/{realm}'
clients = {
    'admin': (os.environ['BLOC_TEST_ADMIN_CLIENT'], os.environ['BLOC_TEST_ADMIN_SECRET']),
    'user': (os.environ['BLOC_TEST_USER_CLIENT'], os.environ['BLOC_TEST_USER_SECRET']),
}
contexts = {}
results = {}
rpc_lock = threading.Lock()
replacement_services = []
node_env = os.environ | {'BLOC_REFERENCE_ISSUER': issuer}
node = subprocess.Popen(['node', str(Path(__file__).with_name('oidc_designated_client.mjs'))],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        text=True, env=node_env, bufsize=1)

def rpc(message):
    with rpc_lock:
        node.stdin.write(json.dumps(message) + '\n')
        node.stdin.flush()
        line = node.stdout.readline()
    if not line:
        raise RuntimeError('reference RP exited')
    response = json.loads(line)
    if not response['ok']:
        raise RuntimeError('reference RP: ' + response['error'] + ': ' + response.get('detail', '') + ': ' + response.get('message', ''))
    return response['result']

def stop_services(processes):
    for pid in processes:
        os.kill(pid, signal.SIGTERM)
    for _ in range(150):
        if all(socket.socket().connect_ex(('127.0.0.1', port)) != 0 for port in (31001, 31002)):
            return
        time.sleep(.1)
    raise RuntimeError('services did not stop')

def start_services():
    directory = Path(os.environ['BLOC_TEST_SERVICE_DIR'])
    env = os.environ | {
        'BLOC_DATABASE_URL_FILE': str(directory / 'runtime'),
        'BLOC_ABUSE_KEY_FILE': str(directory / 'abuse'),
        'BLOC_MFA_KEYRING_FILE': str(directory / 'mfa-keyring'),
        'BLOC_OIDC_KEYRING_FILE': str(directory / 'oidc-keyring'),
        'BLOC_CANONICAL_ORIGIN': 'https://bloc.example.test:4443',
        'BLOC_TRUSTED_PROXY_CIDRS': '127.0.0.1/32',
    }
    for port in (31001, 31002):
        replacement_services.append(subprocess.Popen([os.environ['BLOC_TEST_BINARY']], env=env | {'BLOC_BIND_ADDR':f'127.0.0.1:{port}'}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for _ in range(150):
        if all(socket.socket().connect_ex(('127.0.0.1', port)) == 0 for port in (31001, 31002)):
            return
        time.sleep(.1)
    raise RuntimeError('services did not start')

def operator(*args):
    result = subprocess.run([os.environ['BLOC_TEST_BINARY'], *args], capture_output=True, text=True)
    assert result.returncode == 0, 'operator command failed: ' + ' '.join(args[:2])
    return result.stdout

def submit_totp(page):
    # Avoid generating a code at a step boundary before the browser submits it.
    remaining = 30 - (time.time() % 30)
    if remaining < 5:
        time.sleep(remaining + 1)
    counter = int(time.time()) // 30
    digest = hmac.new(bytes([9] * 20), struct.pack('>Q',counter), hashlib.sha1).digest()
    index = digest[-1] & 15
    code = (struct.unpack('>I',digest[index:index+4])[0] & 0x7fffffff) % 1000000
    page.locator('[name=code]').fill(f'{code:06d}')
    page.get_by_role('button',name='Verify',exact=True).click()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass
    def do_GET(self):
        parsed = urlsplit(self.path)
        params = parse_qs(parsed.query)
        try:
            if parsed.path == '/start':
                mode = params['mode'][0]
                client, secret = clients['admin' if mode in ('cancel','rotation','restore','fenced') else mode]
                request = {'operation':'start','client':client,'secret':secret}
                if mode == 'cancel': request['prompt'] = 'login'
                target = rpc(request)['url']
                state = parse_qs(urlsplit(target).query)['state'][0]
                contexts[state] = mode
                self.send_response(302); self.send_header('Location',target); self.end_headers(); return
            if parsed.path == '/callback':
                state = params['state'][0]
                mode = contexts.pop(state)
                assert params['iss'][0] == issuer
                if mode == 'cancel':
                    assert params['error'] == ['access_denied'] and 'code' not in params
                elif mode == 'fenced':
                    results[mode] = rpc({'operation':'refused_exchange','url':'https://rp.example.test:4444' + self.path})
                    assert results[mode] == {'status':503, 'error':'temporarily_unavailable'}
                else:
                    assert 'error' not in params
                    results[mode] = rpc({'operation':'finish','url':'https://rp.example.test:4444' + self.path})
                content = f'<h1>Success {mode}</h1>'.encode()
                self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Content-Length',str(len(content))); self.end_headers(); self.wfile.write(content); return
            self.send_error(404)
        except Exception as error:
            content = ('Reference client failed: ' + type(error).__name__).encode()
            self.send_response(500); self.send_header('Content-Length',str(len(content))); self.end_headers(); self.wfile.write(content)
            print('reference client error:', type(error).__name__, str(error), flush=True)

import ssl
server = ThreadingHTTPServer(('127.0.0.1', 4444), Handler)
server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
server_tls.load_cert_chain(os.environ['BLOC_TEST_TLS_CERT'], os.environ['BLOC_TEST_TLS_KEY'])
server.socket = server_tls.wrap_socket(server.socket, server_side=True)
thread = threading.Thread(target=server.serve_forever, daemon=True)
thread.start()
try:
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, executable_path=os.environ.get('BLOC_BROWSER_EXECUTABLE', pw.chromium.executable_path), args=['--no-proxy-server','--host-resolver-rules=MAP bloc.example.test 127.0.0.1, MAP rp.example.test 127.0.0.1','--ignore-certificate-errors-spki-list=' + os.environ['BLOC_TEST_SPKI']])
        page = browser.new_page()
        page.on('console', lambda message: print('browser console:', message.type, message.text, flush=True) if message.type == 'error' else None)
        page.on('requestfailed', lambda request: print('request failed:', request.method, urlsplit(request.url).path, request.failure, flush=True))
        page.goto('https://rp.example.test:4444/start?mode=admin')
        expect(page.locator('[name=email]')).to_be_visible()
        page.locator('[name=email]').fill('alice@example.test')
        page.locator('[name=password]').fill('a synthetic password')
        page.get_by_role('button',name='Sign in',exact=True).click()
        expect(page.locator('[name=code]')).to_be_visible()
        submit_totp(page)
        expect(page.get_by_role('heading',name='Success admin')).to_be_visible(timeout=15000)
        page.goto('https://rp.example.test:4444/start?mode=user')
        page.set_viewport_size({'width': 390, 'height': 844})
        requested = page.get_by_role('region', name='Requested information')
        expect(requested.get_by_text('Account identifier', exact=True)).to_be_visible()
        expect(page.get_by_role('button', name='Decline', exact=True)).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.get_by_role('button',name='Allow',exact=True).click()
        expect(page.get_by_role('heading',name='Success user')).to_be_visible(timeout=15000)
        assert results['admin']['sub'] == results['user']['sub']
        assert results['admin']['kid'] == 'first'
        page.goto(issuer + '/account/applications')
        grant = page.get_by_role('main').get_by_role('listitem').filter(has_text='Account identifier')
        grant.get_by_role('link', name=re.compile('^Revoke access')).click()
        expect(page.get_by_role('button', name='Revoke access', exact=True)).to_be_visible()
        page.get_by_role('link', name='Cancel', exact=True).click()
        expect(grant).to_be_visible()
        page.set_viewport_size({'width': 1280, 'height': 900})
        command = [os.environ['BLOC_TEST_BINARY'],'oidc','keys','stage','--realm-id',realm,'--kid','next','--jwk-file',os.environ['BLOC_TEST_NEXT_JWK'],'--expected-generation','1']
        staged = subprocess.run(command, capture_output=True, text=True)
        assert staged.returncode == 0, 'staging failed'
        assert set(rpc({'operation':'jwks'})['kids']) == {'first','next'}
        command[3] = 'activate'
        early = subprocess.run(command + ['--confirm-replicas-restarted'], capture_output=True, text=True)
        assert early.returncode != 0, 'activation was accepted before 120 seconds'
        print('successor published; waiting 121 seconds for real cache overlap',flush=True)
        time.sleep(121)
        activated = subprocess.run(command + ['--confirm-replicas-restarted'], capture_output=True, text=True)
        assert activated.returncode == 0, 'guarded activation failed'
        page.goto('https://rp.example.test:4444/start?mode=rotation')
        expect(page.get_by_role('heading',name='Success rotation')).to_be_visible(timeout=15000)
        assert results['rotation']['sub'] == results['admin']['sub'] and results['rotation']['kid'] == 'next'
        previous = rpc({'operation':'verify_previous','client':clients['admin'][0]})
        assert previous['kid'] == 'first' and previous['sub'] == results['admin']['sub']
        page.goto('https://rp.example.test:4444/start?mode=cancel')
        expect(page.locator('[name=email]')).to_be_visible()
        page.locator('[name=email]').fill('alice@example.test')
        page.locator('[name=password]').fill('a synthetic password')
        page.get_by_role('button',name='Sign in',exact=True).click()
        expect(page.locator('[name=code]')).to_be_visible()
        page.get_by_role('button',name='Cancel',exact=True).click()
        expect(page.get_by_role('heading',name='Success cancel')).to_be_visible(timeout=15000)
        container = os.environ['BLOC_SETUP_CONTAINER']
        database = os.environ['BLOC_TEST_DATABASE']
        dump = subprocess.run(['docker','exec',container,'pg_dump','-U','probe','-d',database,'-Fc'],capture_output=True,check=True).stdout
        stop_services([int(pid) for pid in os.environ['BLOC_TEST_SERVICE_PIDS'].split(',')])
        subprocess.run(['docker','exec','-i',container,'pg_restore','-U','probe','-d',database,'--clean','--if-exists'],input=dump,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,check=True)
        operator('admin','invalidate-access')
        recovery = operator('admin','recovery-code').split('code=',1)[1].splitlines()[0]
        start_services()
        page.goto('https://bloc.example.test:4443/admin/recovery')
        page.locator('[name=code]').fill(recovery)
        page.locator('[name=password]').fill('a replacement synthetic password')
        page.locator('[name=password_confirmation]').fill('a replacement synthetic password')
        page.locator('form').evaluate('(form) => form.requestSubmit()')
        page.wait_for_url('**/admin/login',timeout=15000)
        # Recovery fences TOTP replay through the current step plus one.
        recovery_step = int(time.time()) // 30
        assert rpc({'operation':'old_access_status','client':clients['admin'][0]})['status'] == 401
        page.goto('https://rp.example.test:4444/start?mode=fenced')
        expect(page.locator('[name=email]')).to_be_visible()
        page.locator('[name=email]').fill('alice@example.test')
        page.locator('[name=password]').fill('a synthetic password')
        page.get_by_role('button',name='Sign in',exact=True).click()
        expect(page.locator('[name=code]')).to_be_visible()
        while int(time.time()) // 30 <= recovery_step + 1:
            time.sleep(1)
        submit_totp(page)
        expect(page.get_by_role('heading',name='Success fenced')).to_be_visible(timeout=15000)
        operator('oidc','keys','reconcile','--realm-id',realm,'--expected-generation','3')
        assert rpc({'operation':'old_access_status','client':clients['admin'][0]})['status'] == 401
        page.goto('https://rp.example.test:4444/start?mode=restore')
        expect(page.get_by_role('heading',name='Success restore')).to_be_visible(timeout=15000)
        assert results['restore']['sub'] == results['admin']['sub'] and results['restore']['kid'] == 'next'
        # Deliver a synthetic incident notice over the private RP control pipe.
        # Both clients discard their cached configuration. Only the restored
        # admin-mode client established its latest session with the affected key.
        operator('oidc', 'keys', 'compromise', '--realm-id', realm, '--expected-generation', '4')
        for role, (client, _) in clients.items():
            receipt = rpc({'operation':'compromise_notice', 'issuer':issuer, 'client':client, 'kid':'next'})
            assert receipt == {'invalidated':True, 'affected':role == 'admin', 'active':role != 'admin'}
        print('OIDC_OBSERVATION=' + json.dumps({'notices_acknowledged':len(clients),'fenced_status':results['fenced']['status'],'restored_issuer':results['restore']['iss']==issuer,'both_approvals':all(results[m]['signature_verified'] for m in ('admin','user')),'old_kid':previous['kid'],'new_kid':results['rotation']['kid'],'old_sub':previous['sub'],'new_sub':results['rotation']['sub'],'restore_sub':results['restore']['sub'],'old_signature_verified':previous['signature_verified'],'new_signature_verified':results['rotation']['signature_verified']}), flush=True)
        browser.close()
finally:
    for child in replacement_services:
        child.terminate()
    for child in replacement_services:
        child.wait(timeout=10)
    server.shutdown()
    server.server_close()
    thread.join()
    node.terminate()
    node.wait(timeout=10)
