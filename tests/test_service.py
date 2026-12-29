"""Synthetic identities exist ONLY in this test module. No runtime auth bypass."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from backend.server import Config, MAX_BODY, Problem, ROOT, SupabaseVerifier, make_server

MANAGER='11111111-1111-4111-8111-111111111111'
CLEANER='22222222-2222-4222-8222-222222222222'
OTHER='33333333-3333-4333-8333-333333333333'
INQUIRY={'name':'Synthetic Sample','email':'sample@example.invalid','service':'House cleaning','size':'2 beds',
         'location':'Sample City','timeframe':'Just exploring','notes':'<script>alert(1)</script>'}


class SyntheticVerifier:
    def verify(self, token):
        if token not in {'test-manager':MANAGER,'test-cleaner':CLEANER,'test-other':OTHER}:
            raise Problem(401,'invalid_identity')
        return {'test-manager':MANAGER,'test-cleaner':CLEANER,'test-other':OTHER}[token]


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.config=Config(db=Path(self.temp.name)/'state.sqlite3',auth_url='https://auth.example.invalid',
                           publishable_key='sb_publishable_SYNTHETIC',members={MANAGER:'manager',CLEANER:'cleaner'})
        self.server=make_server(self.config,0)
        self.server.app.verifier=SyntheticVerifier()  # injection only in test code
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.port=self.server.server_port
        self.origin=self.server.origin

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def call(self,path,method='GET',body=None,token=None,headers=None,raw=None):
        connection=http.client.HTTPConnection('127.0.0.1',self.port,timeout=5)
        h={'Origin':self.origin}
        if token:h['Authorization']='Bearer '+token
        if body is not None:h['Content-Type']='application/json'
        if headers:h.update(headers)
        connection.request(method,path,body=json.dumps(body) if body is not None else raw,headers=h)
        response=connection.getresponse()
        data=response.read()
        content=response.getheader('Content-Type','')
        result=json.loads(data) if 'json' in content and data else data.decode()
        result_headers=dict(response.getheaders())
        status=response.status
        connection.close()
        return status,result,result_headers

    def create(self,resource,data,key='synthetic-request-0001'):
        return self.call('/api/manage/'+resource,'POST',data,'test-manager',{'Idempotency-Key':key})

    def inquiry(self,key='synthetic-intake-0001',data=None):
        return self.call('/api/inquiries','POST',data or INQUIRY,headers={'Idempotency-Key':key})

    def test_intake_to_authorized_management_and_safe_script_string(self):
        status,receipt,_=self.inquiry()
        self.assertEqual(status,201)
        self.assertEqual((receipt['saved'],receipt['sent'],receipt['booked']),('local',False,False))
        self.assertNotIn('email',receipt)
        status,data,_=self.call('/api/manage/inquiries',token='test-manager')
        self.assertEqual(status,200)
        self.assertEqual(data['items'][0]['notes'],INQUIRY['notes'])
        self.assertEqual(data['items'][0]['id'],receipt['id'])

    def test_idempotency_and_changed_payload_conflict(self):
        a=self.inquiry();b=self.inquiry()
        self.assertEqual((a[0],b[0]),(201,200));self.assertEqual(a[1]['id'],b[1]['id'])
        self.assertEqual(self.inquiry(data=dict(INQUIRY,name='Different'))[0],409)
        with contextlib.closing(sqlite3.connect(self.config.db)) as db:self.assertEqual(db.execute('SELECT count(*) FROM inquiries').fetchone()[0],1)

    def test_invalid_fields_and_unknown_keys(self):
        for data in [dict(INQUIRY,email='bad'),dict(INQUIRY,name=' '),dict(INQUIRY,service='Commercial'),
                     dict(INQUIRY,role='manager'),dict(INQUIRY,notes='a'*1001),dict(INQUIRY,email=7)]:
            self.assertEqual(self.inquiry(data=data)[0],422)
        self.assertEqual(self.call('/api/inquiries','POST',INQUIRY)[0],400)

    def test_malformed_and_oversize_json(self):
        for raw in ['{','{"name":1,"name":2}','{"value":NaN}']:
            self.assertEqual(self.call('/api/inquiries','POST',raw=raw,headers={'Content-Type':'application/json'})[0],400)
        self.assertEqual(self.call('/api/inquiries','POST',raw='x'*(MAX_BODY+1),headers={'Content-Type':'application/json'})[0],413)
        self.assertEqual(self.call('/api/inquiries','POST',raw='{}',headers={'Content-Type':'text/plain'})[0],415)
        self.assertEqual(self.call('/api/inquiries','POST',body=[])[0],422)

    def test_hosts_origins_methods_and_exact_routes(self):
        self.assertEqual(self.call('/',headers={'Host':'evil.invalid'})[0],421)
        self.assertEqual(self.call('/',headers={'Origin':'https://evil.invalid'})[0],403)
        self.assertEqual(self.call('/api/inquiries','POST',INQUIRY,headers={'Origin':''})[0],403)
        self.assertEqual(self.call('/',headers={'Sec-Fetch-Site':'cross-site'})[0],403)
        self.assertEqual(self.call('/api/inquiries')[0],405)
        for path in ['/private/index.html','/backend/server.py','/.state/cleaning.sqlite3','/tests/test_service.py',
                     '/../README.md','/%2e%2e/README.md','//manage','/manage?token=secret','/manage/../index.html','/missing']:
            self.assertEqual(self.call(path)[0],404,path)

    def test_shell_and_assets_are_protected(self):
        for path in ['/manage','/manage/styles.css','/manage/app.js','/api/manage/jobs','/api/manage/inquiries','/api/manage/cleaners']:
            self.assertEqual(self.call(path)[0],401,path)
            self.assertEqual(self.call(path,token='bad')[0],401,path)
        self.assertEqual(self.call('/manage',token='test-other')[0],403)
        self.assertEqual(self.call('/manage',token='test-manager')[0],200)

    def test_identity_configuration_missing_refuses_private(self):
        self.server.app.verifier=SupabaseVerifier(Config(db=self.config.db))
        self.assertEqual(self.call('/manage',token='test-manager')[0],503)
        self.assertEqual(self.inquiry()[0],201)

    def test_cleaner_role_and_object_isolation(self):
        _,c,_=self.create('cleaners',{'name':'Synthetic Cleaner','user_id':CLEANER})
        _,j,_=self.create('jobs',{'space':'Synthetic assigned','type':'House','date':'2026-11-03','cleaner_id':c['id']})
        _,other,_=self.create('jobs',{'space':'Synthetic unassigned','type':'STR','date':'2026-11-04'},'other-request-0001')
        status,rows,_=self.call('/api/manage/jobs',token='test-cleaner')
        self.assertEqual(status,200);self.assertEqual([r['id'] for r in rows['items']],[j['id']])
        self.assertEqual(self.call('/api/manage/inquiries',token='test-cleaner')[0],403)
        self.assertEqual(self.call('/api/manage/cleaners',token='test-cleaner')[0],403)
        self.assertEqual(self.call('/api/manage/jobs','POST',{'space':'No'},'test-cleaner')[0],403)
        self.assertEqual(self.call('/api/manage/jobs/'+other['id'],'PATCH',{'version':1,'status':'In progress'},'test-cleaner')[0],404)
        self.assertEqual(self.call('/api/manage/jobs/'+j['id'],'PATCH',{'version':1,'cleaner_id':None},'test-cleaner')[0],403)
        self.assertEqual(self.call('/api/manage/jobs/'+j['id'],'PATCH',{'version':1,'status':'In progress'},'test-cleaner')[0],200)

    def test_stale_version_and_forward_transitions(self):
        _,j,_=self.create('jobs',{'space':'Sample','type':'STR','date':'2026-11-03'})
        path='/api/manage/jobs/'+j['id']
        self.assertEqual(self.call(path,'PATCH',{'version':1,'status':'Complete'},'test-manager')[0],409)
        self.assertEqual(self.call(path,'PATCH',{'version':1,'status':'In progress'},'test-manager')[0],200)
        self.assertEqual(self.call(path,'PATCH',{'version':1,'status':'Complete'},'test-manager')[0],409)
        self.assertEqual(self.call(path,'PATCH',{'version':2,'status':'Complete'},'test-manager')[0],200)
        self.assertEqual(self.call(path,'PATCH',{'version':3,'status':'Planned'},'test-manager')[0],409)

    def test_cleaner_identity_and_foreign_keys(self):
        self.assertEqual(self.create('cleaners',{'name':'No membership','user_id':OTHER})[0],422)
        self.assertEqual(self.create('jobs',{'space':'Sample','type':'House','date':'2026-11-03','cleaner_id':OTHER})[0],409)
        self.assertEqual(self.create('jobs',{'space':'Sample','type':'House','date':'2026-02-31'})[0],422)

    def test_inquiry_review_conversion_unique(self):
        _,receipt,_=self.inquiry()
        path='/api/manage/inquiries/'+receipt['id']
        self.assertEqual(self.call(path,'PATCH',{'version':1,'status':'Reviewed'},'test-manager')[0],200)
        job={'space':'Sample inquiry job','type':'House','date':'2026-11-03','inquiry_id':receipt['id']}
        self.assertEqual(self.create('jobs',job)[0],201)
        self.assertEqual(self.create('jobs',job,'another-request-0001')[0],409)

    def test_cookie_session_csrf_reverification_and_logout(self):
        status,session,headers=self.call('/api/session','POST',{},'test-manager')
        self.assertEqual(status,201)
        cookie=headers['Set-Cookie'].split(';')[0]
        self.assertIn('HttpOnly',headers['Set-Cookie']);self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertEqual(self.call('/manage',headers={'Cookie':cookie})[0],200)
        data={'name':'Sample Cleaner'}
        self.assertEqual(self.call('/api/manage/cleaners','POST',data,headers={'Cookie':cookie,'Idempotency-Key':'cookie-request-0001'})[0],403)
        h={'Cookie':cookie,'X-CSRF-Token':session['csrf'],'Idempotency-Key':'cookie-request-0001'}
        self.assertEqual(self.call('/api/manage/cleaners','POST',data,headers=h)[0],201)
        self.assertEqual(self.call('/api/session','DELETE',{},headers={'Cookie':cookie})[0],403)
        self.assertEqual(self.call('/api/session','DELETE',{},headers=h)[0],200)
        self.assertEqual(self.call('/manage',headers={'Cookie':cookie})[0],401)

    def test_identity_revocation_and_allowlist_change_apply_each_request(self):
        _,_,headers=self.call('/api/session','POST',{},'test-manager')
        cookie=headers['Set-Cookie'].split(';')[0]
        self.config.members.pop(MANAGER)
        self.assertEqual(self.call('/manage',headers={'Cookie':cookie})[0],403)

    def test_rate_limit_and_safe_health(self):
        for _ in range(30):self.inquiry()
        self.assertEqual(self.inquiry()[0],429)
        for path in ['/health/live','/health/ready','/version','/api/runtime']:
            status,body,headers=self.call(path)
            self.assertEqual(status,200)
            raw=json.dumps(body)
            self.assertNotIn(self.temp.name,raw)
            self.assertNotIn('sb_publishable',raw)
            self.assertEqual(headers['Cache-Control'],'no-store')


class ConfigurationTests(unittest.TestCase):
    def test_production_and_partial_config_refuse(self):
        for kwargs in [{'mode':'production'},{'auth_url':'http://example.invalid'},
                       {'auth_url':'https://example.invalid','publishable_key':'service-secret','members':{MANAGER:'manager'}},
                       {'members':{MANAGER:'admin'}}]:
            with self.assertRaises((ValueError,TypeError)):Config(**kwargs)
        with self.assertRaises(ValueError):Config(db=ROOT/'public/leaked.sqlite3')

    def test_verifier_never_trusts_metadata(self):
        config=Config(auth_url='https://auth.example.invalid',publishable_key='sb_publishable_SYNTHETIC',members={MANAGER:'manager'})
        verifier=SupabaseVerifier(config)
        class Response:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def read(self,*args):return json.dumps({'id':OTHER,'user_metadata':{'role':'manager'},'email':'owner@example.invalid'}).encode()
        with patch.object(verifier.opener,'open',return_value=Response()) as opening:
            self.assertEqual(verifier.verify('synthetic-valid-access-token'),OTHER)
            sent=opening.call_args.args[0]
            self.assertEqual(sent.full_url,'https://auth.example.invalid/auth/v1/user')
        class Anonymous(Response):
            def read(self,*args):return json.dumps({'id':MANAGER,'is_anonymous':True}).encode()
        with patch.object(verifier.opener,'open',return_value=Anonymous()):
            with self.assertRaises(Problem):verifier.verify('synthetic-valid-access-token')

    def test_pages_workflow_publishes_only_public_assets(self):
        workflow=(ROOT/'.github/workflows/pages.yml').read_text(encoding='utf-8')
        lines=workflow.splitlines()
        build_lines=[]
        in_build=False
        in_run=False
        run_indent=0
        for line in lines:
            stripped=line.strip()
            if not in_build:
                if stripped=='- name: Build site bundle':
                    in_build=True
                continue
            if not in_run:
                if stripped.startswith('run:'):
                    in_run=True
                    run_indent=len(line)-len(line.lstrip())
                continue
            if stripped and (len(line)-len(line.lstrip()))<=run_indent:
                break
            if stripped:
                build_lines.append(stripped)
        self.assertTrue(build_lines,'Build site bundle run commands not found')
        build_script='\n'.join(build_lines)
        self.assertIn('cp -r public/* _site/',build_script)
        for forbidden in ('_site/management','_site/staff','management/','staff/','private/','backend/'):
            self.assertNotIn(forbidden,build_script)
        for asset in (ROOT/'public').iterdir():
            if asset.is_file():
                content=asset.read_text(encoding='utf-8')
                self.assertNotIn('/management/',content,asset.name)
                self.assertNotIn('/staff/',content,asset.name)



class RestartTests(unittest.TestCase):
    def test_http_persistence_across_real_process_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            with contextlib.closing(socket.socket()) as sock:
                sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            env={k:v for k,v in os.environ.items() if not k.startswith('CLEANING_')}
            env['CLEANING_DB_PATH']=str(Path(folder)/'durable.sqlite3')
            def launch():
                process=subprocess.Popen([sys.executable,'-m','backend.server','--port',str(port)],cwd=ROOT,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                for _ in range(80):
                    if process.poll() is not None:raise AssertionError('Local process failed startup')
                    try:
                        conn=http.client.HTTPConnection('127.0.0.1',port,timeout=.2);conn.request('GET','/health/live');res=conn.getresponse();res.read();conn.close()
                        if res.status==200:return process
                    except OSError:pass
                    time.sleep(.05)
                process.terminate();process.wait();raise AssertionError('Local process not ready')
            def submit():
                conn=http.client.HTTPConnection('127.0.0.1',port,timeout=3)
                conn.request('POST','/api/inquiries',json.dumps(INQUIRY),{'Origin':f'http://127.0.0.1:{port}','Content-Type':'application/json','Idempotency-Key':'process-restart-0001'})
                res=conn.getresponse();data=json.loads(res.read());conn.close();return res.status,data
            process=launch()
            try:first=submit()
            finally:process.terminate();process.wait(timeout=5)
            process=launch()
            try:second=submit()
            finally:process.terminate();process.wait(timeout=5)
            self.assertEqual((first[0],second[0]),(201,200))
            self.assertEqual(first[1]['id'],second[1]['id'])
            with contextlib.closing(sqlite3.connect(env['CLEANING_DB_PATH'])) as db:
                self.assertEqual(db.execute('SELECT count(*) FROM inquiries').fetchone()[0],1)


if __name__=='__main__':unittest.main(verbosity=2)
