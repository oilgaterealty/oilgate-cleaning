"""Synthetic provider contract tests. No live provider login/send/database calls."""
import asyncio
import base64
import contextlib
import hashlib
import http.client
import io
import json
from pathlib import Path
import smtplib
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib import parse,error

from backend.asgi import ASGIApplication,ProxyPolicy
from backend.delivery import DeliveryResult,Outbox,SharedOutbox,SMTPTransport
from backend.pkce import SocialPKCE,LoginError
from backend.server import Config,Repository,make_server
from backend.shared import SharedRepository,SharedError

MANAGER='11111111-1111-4111-8111-111111111111'
WORKSPACE='44444444-4444-4444-8444-444444444444'
TOKEN='synthetic-approved-access-token'
PAYLOAD={'name':'Synthetic','email':'sample@example.invalid','service':'House cleaning','size':'2 beds','location':'Sample City','timeframe':'Just exploring','notes':''}


def configured(path=None,**kwargs):
    return Config(db=path,auth_url='https://auth.example.invalid',publishable_key='sb_publishable_SYNTHETIC',members={MANAGER:'manager'},**kwargs)


class Reply:
    def __init__(self,data):self.data=data
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def read(self,*args):return json.dumps(self.data).encode()


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.server=make_server(configured(Path(self.temp.name)/'db',google_login=True),0)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True);self.thread.start()
        self.origin=self.server.origin
        self.exchanges=[]
        def exchange(req,**kwargs):
            self.exchanges.append(req)
            return Reply({'access_token':TOKEN,'expires_in':600,'refresh_token':'MUST-NOT-BE-RETAINED'})
        self.server.app.login.opener.open=exchange
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':False,'email_confirmed_at':'2026-01-01T00:00:00Z'})

    def tearDown(self):
        self.server.shutdown();self.server.server_close();self.thread.join();self.temp.cleanup()

    def call(self,path,method='GET',body=None,headers=None):
        connection=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        h={'Origin':self.origin}
        if body is not None:h['Content-Type']='application/json'
        h.update(headers or {})
        connection.request(method,path,json.dumps(body) if body is not None else None,h)
        response=connection.getresponse();raw=response.read();result=json.loads(raw) if raw and 'json' in response.getheader('Content-Type','') else raw
        result_headers=response.getheaders();status=response.status;connection.close()
        return status,result,result_headers

    def begin(self):
        status,seed,headers=self.call('/auth/bootstrap');self.assertEqual(status,200)
        cookie=dict(headers)['Set-Cookie'].split(';')[0]
        self.assertIn('SameSite=Lax',dict(headers)['Set-Cookie'])
        status,data,_=self.call('/auth/begin','POST',{},headers={'Cookie':cookie,'X-Login-CSRF':seed['csrf']})
        self.assertEqual(status,200)
        url=parse.urlsplit(data['authorize_url']);query=parse.parse_qs(url.query)
        self.assertEqual((url.scheme,url.netloc,url.path),('https','auth.example.invalid','/auth/v1/authorize'))
        self.assertNotIn('apikey',query);self.assertNotIn(TOKEN,data['authorize_url'])
        self.assertEqual(query['redirect_to'],[self.origin+'/auth/callback'])
        self.assertEqual(query['code_challenge_method'],['s256'])
        return cookie,query

    def test_actual_pkce_exchange_and_verification_contract(self):
        cookie,query=self.begin()
        flow=next(iter(self.server.app.login.pending.values()))
        expected=base64.urlsafe_b64encode(hashlib.sha256(flow['verifier'].encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(query['code_challenge'],[expected]);self.assertEqual(query['code_challenge_method'],['s256'])
        status,body,headers=self.call('/auth/callback?code='+WORKSPACE,headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/manage');self.assertEqual(body,b'')
        self.assertEqual(self.exchanges[0].full_url,'https://auth.example.invalid/auth/v1/token?grant_type=pkce')
        self.assertEqual(json.loads(self.exchanges[0].data),{'auth_code':WORKSPACE,'code_verifier':flow['verifier']})
        self.assertNotIn('MUST-NOT-BE-RETAINED',str(self.server.app.sessions))
        self.assertFalse(self.server.app.login.pending)
        session_cookie=next(v.split(';')[0] for k,v in headers if k=='Set-Cookie' and v.startswith('cleaning_session='))
        self.assertEqual(self.call('/manage',headers={'Cookie':session_cookie})[0],200)
        status,data,_=self.call('/api/session',headers={'Cookie':session_cookie});self.assertEqual(status,200)
        self.assertLessEqual(data['expires_in'],600)

    def test_csrf_browser_state_expiry_and_replay(self):
        self.assertEqual(self.call('/auth/begin','POST',{})[0],403)
        cookie,_=self.begin()
        target='/auth/callback?code='+WORKSPACE
        self.assertEqual(dict(self.call(target)[2])['Location'],'/staff')
        self.assertEqual(dict(self.call(target,headers={'Cookie':cookie})[2])['Location'],'/manage')
        self.assertEqual(dict(self.call(target,headers={'Cookie':cookie})[2])['Location'],'/staff')
        cookie,_=self.begin()
        for flow in self.server.app.login.pending.values():flow['until']=0
        self.assertEqual(dict(self.call('/auth/callback?code='+WORKSPACE,headers={'Cookie':cookie})[2])['Location'],'/staff')
        self.assertFalse(self.server.app.login.pending)

    def test_state_parameter_validation_and_single_use_cleanup(self):
        # Present-but-empty state must be rejected and consume the pending PKCE flow.
        cookie,_=self.begin()
        status,_,headers=self.call('/auth/callback?code='+WORKSPACE+'&state=',headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/staff')
        self.assertFalse(self.server.app.login.pending)
        self.assertFalse(self.exchanges)
        # Mismatched state must be rejected and consume the pending PKCE flow.
        cookie,_=self.begin()
        status,_,headers=self.call('/auth/callback?code='+WORKSPACE+'&state=wrong-state',headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/staff')
        self.assertFalse(self.server.app.login.pending)
        self.assertFalse(self.exchanges)
        # Unexpected query keys must be rejected and consume the pending PKCE flow.
        cookie,_=self.begin()
        status,_,headers=self.call('/auth/callback?code='+WORKSPACE+'&extra=1',headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/staff')
        self.assertFalse(self.server.app.login.pending)
        self.assertFalse(self.exchanges)
        # Missing code must be rejected and consume the pending PKCE flow.
        cookie,_=self.begin()
        flow=next(iter(self.server.app.login.pending.values()))
        status,_,headers=self.call('/auth/callback?state='+flow['nonce'],headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/staff')
        self.assertFalse(self.server.app.login.pending)
        self.assertFalse(self.exchanges)
        # Matching optional state must succeed and consume the pending PKCE flow.
        cookie,_=self.begin()
        flow=next(iter(self.server.app.login.pending.values()))
        status,_,headers=self.call('/auth/callback?code='+WORKSPACE+'&state='+flow['nonce'],headers={'Cookie':cookie})
        self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/manage')
        self.assertFalse(self.server.app.login.pending)
        self.assertEqual(len(self.exchanges),1)

    def test_verifier_hardening_confirmed_email_client_id_and_anonymous(self):
        # Unconfirmed email (missing or null email_confirmed_at) must be refused with 401/403.
        for payload in [{'id':MANAGER,'is_anonymous':False},{'id':MANAGER,'is_anonymous':False,'email_confirmed_at':None}]:
            self.server.app.verifier.opener.open=lambda req,p=payload,**kwargs:Reply(p)
            status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
            self.assertIn(status,(401,403))
        # Anonymous user must be refused with 401/403, never 503.
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':True,'email_confirmed_at':'2026-01-01T00:00:00Z'})
        status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
        self.assertIn(status,(401,403))
        # Unexpected OAuth client_id must be refused with 401/403.
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':False,'email_confirmed_at':'2026-01-01T00:00:00Z','client_id':'wrong-oauth-client'})
        status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
        self.assertIn(status,(401,403))
        # Configured expected OAuth client_id must accept exact match and reject mismatch or absence.
        self.server.app.config.oauth_client_id='expected-oauth-client'
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':False,'email_confirmed_at':'2026-01-01T00:00:00Z','client_id':'wrong-oauth-client'})
        status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
        self.assertIn(status,(401,403))
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':False,'email_confirmed_at':'2026-01-01T00:00:00Z'})
        status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
        self.assertIn(status,(401,403))
        self.server.app.verifier.opener.open=lambda req,**kwargs:Reply({'id':MANAGER,'is_anonymous':False,'email_confirmed_at':'2026-01-01T00:00:00Z','client_id':'expected-oauth-client'})
        status,_,_=self.call('/manage',headers={'Authorization':'Bearer '+TOKEN})
        self.assertEqual(status,200)

    def test_callback_cleanup_for_malformed_oversize_and_provider_error(self):
        for path in ['/auth/callback?code','/auth/callback?code=a&code=b&state=c','/auth/callback?error=denied','/auth/callback?code='+('x'*3000)]:
            status,body,headers=self.call(path)
            self.assertEqual(status,303);self.assertEqual(dict(headers)['Location'],'/staff');self.assertEqual(body,b'')

    def test_legitimate_public_navigation_and_sensitive_cross_site_refusal(self):
        headers={'Sec-Fetch-Site':'cross-site','Sec-Fetch-Mode':'navigate','Sec-Fetch-Dest':'document'}
        for path in ['/','/staff']:self.assertEqual(self.call(path,headers=headers)[0],200)
        self.assertEqual(self.call('/auth/bootstrap',headers=headers)[0],403)
        self.assertEqual(self.call('/api/manage/jobs',headers=headers)[0],403)

    def test_disabled_login_and_session_expiry(self):
        self.server.app.config.google_login=False
        self.assertEqual(self.call('/auth/bootstrap')[0],503)
        self.assertEqual(self.call('/auth/begin','POST',{})[0],503)
        self.assertFalse(self.exchanges)
        sid,_=self.server.app.session(TOKEN,1)
        self.server.app.sessions[sid]['until']=0
        self.assertEqual(self.call('/manage',headers={'Cookie':'cleaning_session='+sid})[0],401)

    def test_shared_http_intake_receipt_and_authorized_private_mode(self):
        records=[]
        class Transport:
            def open(inner,req,**kwargs):
                name=req.full_url.rsplit('/',1)[-1]
                if name=='cleaning_intake_v1':
                    self.assertIsNone(req.get_header('Authorization'))
                    records.append(dict(PAYLOAD,id=WORKSPACE,status='New',version=1))
                    return Reply({'id':WORKSPACE,'created':True})
                self.assertEqual(req.get_header('Authorization'),'Bearer '+TOKEN)
                return Reply(records)
        self.server.app.config.repository='shared'
        self.server.app.repo=SharedRepository('https://shared.example.invalid','sb_publishable_SYNTHETIC',WORKSPACE)
        self.server.app.repo.opener=Transport()
        with patch('backend.shared.request.build_opener',return_value=Transport()):
            status,receipt,_=self.call('/api/inquiries','POST',PAYLOAD,{'Idempotency-Key':'shared-http-key-0001'})
            self.assertEqual(status,201);self.assertEqual(receipt['saved'],'shared')
            status,rows,_=self.call('/api/manage/inquiries',headers={'Authorization':'Bearer '+TOKEN})
            self.assertEqual(status,200);self.assertEqual(rows['mode'],'shared-contract');self.assertEqual(rows['items'][0]['id'],receipt['id'])
        self.assertEqual(self.call('/api/runtime')[1]['intake'],'shared-contract')


class SharedTests(unittest.TestCase):
    def test_user_scoped_new_rpc_contract_and_no_public_pii_read(self):
        repo=SharedRepository('https://shared.example.invalid','sb_publishable_SYNTHETIC',WORKSPACE,TOKEN)
        calls=[]
        def opening(req,**kwargs):
            calls.append(req);return Reply([])
        repo.opener.open=opening
        self.assertEqual(repo.rows('jobs',MANAGER,'manager'),[])
        req=calls[0]
        self.assertEqual(req.full_url,'https://shared.example.invalid/rest/v1/rpc/cleaning_command_v1')
        self.assertEqual(req.get_header('Authorization'),'Bearer '+TOKEN)
        self.assertEqual(req.get_header('Content-profile'),'cleaning_api')
        self.assertEqual(json.loads(req.data)['p_workspace'],WORKSPACE)
        public=SharedRepository(repo.origin,repo.key,WORKSPACE)
        def intake(req,**kwargs):
            self.assertIsNone(req.get_header('Authorization'))
            self.assertTrue(req.full_url.endswith('/cleaning_intake_v1'))
            return Reply({'id':WORKSPACE,'created':True})
        public.opener.open=intake
        self.assertEqual(public.intake_create(PAYLOAD,'synthetic-intake-0001')['id'],WORKSPACE)
        with self.assertRaises(SharedError):public.rows('inquiries',MANAGER,'manager')

    def test_mutations_forward_idempotency_and_version_without_retry(self):
        repo=SharedRepository('https://shared.example.invalid','sb_publishable_SYNTHETIC',WORKSPACE,TOKEN)
        captured=[]
        def opening(req,**kwargs):captured.append(json.loads(req.data));return Reply({'record':{'id':WORKSPACE},'created':False})
        repo.opener.open=opening
        self.assertEqual(repo.create('jobs',{'space':'Synthetic'},'ignored','same-key-00000001')[1],False)
        self.assertEqual(captured[0]['p_key'],'same-key-00000001')
        repo.opener.open=lambda req,**kwargs:Reply({'id':WORKSPACE,'version':2})
        self.assertEqual(repo.update('jobs',WORKSPACE,{'status':'In progress'},1,MANAGER,'manager')['version'],2)
        with patch.object(repo.opener,'open',side_effect=error.HTTPError('https://shared.example.invalid',409,'PRIVATE SQL ERROR',{},io.BytesIO(b'private')) ) as opening:
            with self.assertRaises(SharedError) as raised:repo.update('jobs',WORKSPACE,{'status':'Complete'},1,MANAGER,'manager')
            self.assertEqual(raised.exception.status,409);self.assertNotIn('PRIVATE',raised.exception.code);self.assertEqual(opening.call_count,1)

    def test_shared_and_production_configuration_are_explicit_and_complete(self):
        with self.assertRaises(ValueError):Config(repository='shared')
        with self.assertRaises(ValueError):configured(mode='production')
        config=configured(mode='production',repository='shared',shared_origin='https://shared.example.invalid',workspace=WORKSPACE,
            google_login=True,production_enabled=True,public_origin='https://cleaning.example.invalid',trusted_proxy='127.0.0.1',build_sha='a'*40)
        self.assertEqual(config.mode,'production')
        with self.assertRaises(ValueError):make_server(config,0)


class OutboxTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.repo=Repository(Path(self.temp.name)/'db')
        self.repo.create('inquiries',PAYLOAD,'public-intake','same-inquiry-000001')
        self.outbox=Outbox(self.repo)
    def tearDown(self):self.temp.cleanup()
    def rows(self):
        with self.repo.connect() as db:return [dict(r) for r in db.execute('SELECT * FROM outbox')]
    def test_transactional_dedup_and_no_automatic_delivery(self):
        self.repo.create('inquiries',PAYLOAD,'public-intake','same-inquiry-000001')
        self.assertEqual(len(self.rows()),1);self.assertEqual(self.rows()[0]['status'],'pending')
    def test_retry_backoff_and_sent_dedup(self):
        class Transport:
            def send(self,event):return DeliveryResult('retry','synthetic_refusal')
        self.assertEqual(self.outbox.process_one(Transport(),clock=100).status,'retry')
        self.assertIsNone(self.outbox.process_one(Transport(),clock=101))
        class Accepted:
            def send(self,event):return DeliveryResult('sent','synthetic_accepted')
        self.assertEqual(self.outbox.process_one(Accepted(),clock=200).status,'sent')
        self.assertIsNone(self.outbox.process_one(Accepted(),clock=1000))
    def test_unknown_lease_or_transport_never_auto_resends(self):
        class Broken:
            def send(self,event):return None
        self.assertEqual(self.outbox.process_one(Broken(),clock=100).status,'unknown')
        self.assertIsNone(self.outbox.process_one(Broken(),clock=1000))
        with self.repo.connect() as db:db.execute("UPDATE outbox SET status='inflight',lease_until=1")
        self.assertIsNone(self.outbox.process_one(Broken(),clock=1000))
        self.assertEqual(self.rows()[0]['last_code'],'expired_lease_unknown')
    def test_smtp_disabled_and_header_injection_refused(self):
        with self.assertRaises(ValueError):SMTPTransport()
        with self.assertRaises(ValueError):SMTPTransport(enabled=True,host='smtp.example.invalid',port=465,tls='ssl',sender='x@example.invalid\r\nBcc:y@example.invalid',recipient='y@example.invalid')
    def test_smtp_data_disconnect_is_unknown_and_known_accept_is_sent(self):
        transport=SMTPTransport(enabled=True,host='smtp.example.invalid',port=465,tls='ssl',sender='sender@example.invalid',recipient='inbox@example.invalid')
        class SMTP:
            def __init__(self,*args,**kwargs):pass
            def ehlo(self):pass
            def mail(self,*args):return 250,b'ok'
            def rcpt(self,*args):return 250,b'ok'
            def data(self,*args):raise smtplib.SMTPServerDisconnected('synthetic disconnect')
            def close(self):pass
        event={'inquiry_id':WORKSPACE}
        with patch('backend.delivery.smtplib.SMTP_SSL',SMTP):self.assertEqual(transport.send(event).status,'unknown')
        class Accepted(SMTP):
            def data(self,raw):
                self.raw=raw
                if ('<cleaning-inquiry-'+WORKSPACE+'@example.invalid>').encode() not in raw:raise AssertionError('deterministic Message-ID missing')
                return 250,b'ok'
            def close(self):raise smtplib.SMTPServerDisconnected('after accepted')
        with patch('backend.delivery.smtplib.SMTP_SSL',Accepted):self.assertEqual(transport.send(event).status,'sent')

    def test_shared_claim_completion_and_uncertain_completion_contract(self):
        class Repo:
            workspace=WORKSPACE
            def __init__(self):self.calls=[]
            def rpc(self,name,data):
                self.calls.append((name,data))
                return {'id':WORKSPACE,'inquiry_id':WORKSPACE,'lease_id':WORKSPACE} if data['p_action']=='claim' else {}
        class Transport:
            def send(self,event):return DeliveryResult('sent','smtp_accepted')
        repo=Repo()
        self.assertEqual(SharedOutbox(repo).process_one(Transport()).status,'sent')
        self.assertEqual(repo.calls[1][1]['p_lease'],WORKSPACE)
        self.assertEqual(repo.calls[1][1]['p_status'],'sent')
        class Uncertain(Repo):
            def rpc(self,name,data):
                if data['p_action']=='complete':raise SharedError()
                return super().rpc(name,data)
        with self.assertRaises(SharedError):SharedOutbox(Uncertain()).process_one(Transport())


class ASGITests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.application=ASGIApplication(Config(db=Path(self.temp.name)/'db'),ProxyPolicy('http://127.0.0.1:8174'))
    def tearDown(self):self.temp.cleanup()
    def call(self,path='/',method='GET',body=b'',headers=None,client='127.0.0.1'):
        async def run():
            output=[]
            async def receive():return {'type':'http.request','body':body,'more_body':False}
            async def send(event):output.append(event)
            scope={'type':'http','method':method,'raw_path':path.encode(),'query_string':b'','client':(client,123),
                'headers':[(b'host',b'127.0.0.1:8174')]+(headers or [])}
            await self.application(scope,receive,send);return output
        return asyncio.run(run())
    def test_asgi_routes_and_consistent_framing(self):
        self.assertEqual(self.call('/live')[0]['status'],200)
        self.assertEqual(self.call('/manage')[0]['status'],401)
        self.assertEqual(self.call('/api/inquiries','POST',b'{}xxx',[(b'content-length',b'2')])[0]['status'],400)
        self.assertEqual(self.call('/api/inquiries','POST',b'{}',[(b'content-length',b'2'),(b'content-length',b'2')])[0]['status'],400)
        self.assertEqual(self.call('/api/inquiries','POST',b'{}',[(b'transfer-encoding',b'chunked')])[0]['status'],400)
    def test_exact_proxy_trust_and_secure_cookie_policy(self):
        policy=ProxyPolicy('https://cleaning.example.invalid','127.0.0.2')
        self.application.policy=policy
        self.assertEqual(self.call('/manage')[0]['status'],403)
        self.assertEqual(self.call('/live')[0]['status'],200)  # exact loopback health probe only
        headers=[(b'x-forwarded-proto',b'https')]
        self.assertEqual(self.call('/live',headers=headers,client='127.0.0.3')[0]['status'],403)
        with self.assertRaises(ValueError):ProxyPolicy('https://cleaning.example.invalid','*')
        with self.assertRaises(ValueError):ProxyPolicy('https://cleaning.example.invalid/path','127.0.0.1')
        from backend.server import Handler
        handler=object.__new__(Handler);handler.server=type('Server',(),{'origin':'https://cleaning.example.invalid'})()
        self.assertIn('; Secure',handler.cookie_header('cleaning_session','synthetic'))

    def test_production_readiness_is_dependency_probe_not_release_claim(self):
        config=configured(mode='production',repository='shared',shared_origin='https://shared.example.invalid',workspace=WORKSPACE,
            google_login=True,production_enabled=True,public_origin='https://cleaning.example.invalid',trusted_proxy='127.0.0.2',build_sha='a'*40)
        self.application=ASGIApplication(config,ProxyPolicy(config.public_origin,config.trusted_proxy))
        self.application.app.repo.opener.open=lambda req,**kwargs:Reply({'contract':'cleaning_v1'})
        self.application.app.verifier.opener.open=lambda req,**kwargs:Reply({'version':'synthetic'})
        result=self.call('/ready')
        self.assertEqual(result[0]['status'],200)
        data=json.loads(result[1]['body'])
        self.assertTrue(data['production_dependencies_ready'])
        self.assertFalse(data['production_ready']);self.assertFalse(data['release_verified'])


if __name__=='__main__':unittest.main(verbosity=2)
