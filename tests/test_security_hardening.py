"""Security hardening tests for headers, trusted-proxy rate limits, sessions, and PKCE."""
import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from backend.asgi import ASGIApplication, ProxyPolicy
from backend.server import (
    Config,
    MAX_BODY,
    MAX_RATE_KEYS,
    MAX_SESSIONS_GLOBAL,
    MAX_SESSIONS_PER_USER,
    Problem,
    RATE_LIMITS,
)

MANAGER = '11111111-1111-4111-8111-111111111111'
CLEANER = '22222222-2222-4222-8222-222222222222'
WORKSPACE = '44444444-4444-4444-8444-444444444444'
TOKEN = 'synthetic-approved-access-token'
INQUIRY = {
    'name': 'Synthetic Customer',
    'email': 'customer@example.invalid',
    'service': 'House cleaning',
    'size': '2 beds',
    'location': 'Sample City',
    'timeframe': 'Just exploring',
    'notes': '',
}


def headers_map(start_event):
    return {k.decode('latin-1').lower(): v.decode('latin-1') for k, v in start_event['headers']}


class SecurityHardeningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.config = Config(
            db=Path(self.temp.name) / 'cleaning.sqlite3',
            auth_url='https://auth.example.invalid',
            publishable_key='sb_publishable_SYNTHETIC',
            members={MANAGER: 'manager', CLEANER: 'cleaner'},
            google_login=True,
        )
        self.policy = ProxyPolicy('https://cleaning.example.invalid', '127.0.0.2')
        self.asgi = ASGIApplication(self.config, self.policy)

    def tearDown(self):
        self.temp.cleanup()

    def call_asgi(
        self,
        path='/',
        method='GET',
        body=b'',
        headers=None,
        client='127.0.0.2',
        host='cleaning.example.invalid',
        proto='https',
        real_ip='203.0.113.10',
        query_string=b'',
        app=None,
    ):
        target_app = app or self.asgi
        req_headers = []
        if host is not None:
            req_headers.append((b'host', host.encode('latin-1')))
        if proto is not None:
            req_headers.append((b'x-forwarded-proto', proto.encode('latin-1')))
        if real_ip is not None:
            req_headers.append((b'x-real-ip', real_ip.encode('latin-1')))
        if body and not any(k.lower() == b'content-length' for k, _ in (headers or [])):
            req_headers.append((b'content-length', str(len(body)).encode('ascii')))
        req_headers.extend(headers or [])

        async def run():
            output = []

            async def receive():
                return {'type': 'http.request', 'body': body, 'more_body': False}

            async def send(event):
                output.append(event)

            scope = {
                'type': 'http',
                'method': method,
                'raw_path': path.encode('ascii'),
                'query_string': query_string,
                'client': (client, 44321),
                'headers': req_headers,
            }
            await target_app(scope, receive, send)
            return output

        return asyncio.run(run())

    def assert_six_security_headers(self, start_event, expect_hsts=True):
        hdrs = headers_map(start_event)
        self.assertEqual(hdrs.get('x-content-type-options'), 'nosniff')
        self.assertEqual(hdrs.get('referrer-policy'), 'no-referrer')
        self.assertEqual(hdrs.get('x-frame-options'), 'DENY')
        self.assertEqual(
            hdrs.get('permissions-policy'),
            'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
        )
        self.assertIn("object-src 'none'", hdrs.get('content-security-policy', ''))
        if expect_hsts:
            self.assertEqual(
                hdrs.get('strict-transport-security'),
                'max-age=31536000; includeSubDomains',
            )
        else:
            self.assertNotIn('strict-transport-security', hdrs)

    def test_https_responses_and_all_asgi_early_rejections_emit_six_security_headers(self):
        # GET /
        res_home = self.call_asgi('/')
        self.assertEqual(res_home[0]['status'], 200)
        self.assert_six_security_headers(res_home[0], expect_hsts=True)

        # API response
        res_api = self.call_asgi('/api/runtime')
        self.assertEqual(res_api[0]['status'], 200)
        self.assert_six_security_headers(res_api[0], expect_hsts=True)

        # 403 early rejection (untrusted proxy peer)
        res_403 = self.call_asgi('/', client='127.0.0.9')
        self.assertEqual(res_403[0]['status'], 403)
        self.assert_six_security_headers(res_403[0], expect_hsts=True)

        # 421 early rejection (unexpected host)
        res_421 = self.call_asgi('/', host='evil.invalid')
        self.assertEqual(res_421[0]['status'], 421)
        self.assert_six_security_headers(res_421[0], expect_hsts=True)

        # 413 early rejection (body too large)
        res_413 = self.call_asgi('/api/inquiries', method='POST', body=b'x' * (MAX_BODY + 1))
        self.assertEqual(res_413[0]['status'], 413)
        self.assert_six_security_headers(res_413[0], expect_hsts=True)

        # 400 early rejection (invalid body framing)
        res_400 = self.call_asgi(
            '/api/inquiries',
            method='POST',
            body=b'{}',
            headers=[(b'transfer-encoding', b'chunked')],
        )
        self.assertEqual(res_400[0]['status'], 400)
        self.assert_six_security_headers(res_400[0], expect_hsts=True)

        # 408 early rejection (request timeout)
        def timeout_wait_for(coro, *args, **kwargs):
            coro.close()
            raise asyncio.TimeoutError

        with patch('backend.asgi.asyncio.wait_for', side_effect=timeout_wait_for):
            res_408 = self.call_asgi('/api/inquiries', method='POST', body=b'{}')
        self.assertEqual(res_408[0]['status'], 408)
        self.assert_six_security_headers(res_408[0], expect_hsts=True)

        # HTTP local mode omits HSTS while keeping the other five headers
        local_asgi = ASGIApplication(self.config, ProxyPolicy('http://127.0.0.1:8174'))
        res_http = self.call_asgi(
            '/',
            client='127.0.0.1',
            host='127.0.0.1:8174',
            proto=None,
            real_ip=None,
            app=local_asgi,
        )
        self.assertEqual(res_http[0]['status'], 200)
        self.assert_six_security_headers(res_http[0], expect_hsts=False)

    def test_trusted_proxy_client_ip_isolation_and_spoofing_refusal(self):
        body = json.dumps(INQUIRY).encode()
        base_headers = [
            (b'origin', b'https://cleaning.example.invalid'),
            (b'content-type', b'application/json'),
        ]

        # Client A exhausts intake limit (30/min)
        for i in range(RATE_LIMITS['intake'][0]):
            hdrs = base_headers + [(b'idempotency-key', f'client-a-key-{i:08d}'.encode())]
            res = self.call_asgi('/api/inquiries', method='POST', body=body, headers=hdrs, real_ip='203.0.113.10')
            self.assertEqual(res[0]['status'], 201)

        # Client A's 31st request returns 429 with positive integer Retry-After
        res_limited = self.call_asgi(
            '/api/inquiries',
            method='POST',
            body=body,
            headers=base_headers + [(b'idempotency-key', b'client-a-key-overflow1')],
            real_ip='203.0.113.10',
        )
        self.assertEqual(res_limited[0]['status'], 429)
        retry_after = headers_map(res_limited[0]).get('retry-after')
        self.assertIsNotNone(retry_after)
        self.assertTrue(retry_after.isdigit() and int(retry_after) >= 1)

        # Client B behind the same trusted proxy succeeds immediately
        res_b = self.call_asgi(
            '/api/inquiries',
            method='POST',
            body=body,
            headers=base_headers + [(b'idempotency-key', b'client-b-key-00000001')],
            real_ip='203.0.113.11',
        )
        self.assertEqual(res_b[0]['status'], 201)

        # Spoofed/invalid proxy headers are refused with 403
        self.assertEqual(self.call_asgi('/', client='127.0.0.9', real_ip='203.0.113.99')[0]['status'], 403)
        self.assertEqual(
            self.call_asgi('/', headers=[(b'x-forwarded-for', b'203.0.113.99')])[0]['status'],
            403,
        )
        self.assertEqual(
            self.call_asgi('/', real_ip='not-an-ip')[0]['status'],
            403,
        )
        self.assertEqual(
            self.call_asgi('/', headers=[(b'x-real-ip', b'203.0.113.12')], real_ip='203.0.113.10')[0]['status'],
            403,
        )
        # Local HTTP mode rejects X-Real-IP
        local_asgi = ASGIApplication(self.config, ProxyPolicy('http://127.0.0.1:8174'))
        self.assertEqual(
            self.call_asgi(
                '/',
                client='127.0.0.1',
                host='127.0.0.1:8174',
                proto=None,
                real_ip='203.0.113.10',
                app=local_asgi,
            )[0]['status'],
            403,
        )

    def test_route_category_rate_limits_for_ready_callback_session_and_manage(self):
        verify_calls = 0

        def fake_verify(token):
            nonlocal verify_calls
            verify_calls += 1
            raise Problem(401, 'invalid_identity')

        self.asgi.app.verifier.verify = fake_verify

        # /ready rate limit
        for _ in range(RATE_LIMITS['readiness'][0]):
            self.assertEqual(self.call_asgi('/ready', real_ip='198.51.100.1')[0]['status'], 200)
        res_ready_429 = self.call_asgi('/ready', real_ip='198.51.100.1')
        self.assertEqual(res_ready_429[0]['status'], 429)
        self.assertGreaterEqual(int(headers_map(res_ready_429[0])['retry-after']), 1)
        # Independent client still gets 200
        self.assertEqual(self.call_asgi('/ready', real_ip='198.51.100.2')[0]['status'], 200)

        # /auth/callback rate limit (returns 429 with Retry-After, not 303)
        for _ in range(RATE_LIMITS['auth'][0]):
            res_cb = self.call_asgi('/auth/callback', query_string=b'error=denied', real_ip='198.51.100.3')
            self.assertEqual(res_cb[0]['status'], 303)
        res_cb_429 = self.call_asgi('/auth/callback', query_string=b'error=denied', real_ip='198.51.100.3')
        self.assertEqual(res_cb_429[0]['status'], 429)
        self.assertGreaterEqual(int(headers_map(res_cb_429[0])['retry-after']), 1)

        # /api/session rate limit stops outbound verifier calls before principal()
        verify_calls = 0
        auth_hdr = [(b'authorization', b'Bearer ' + TOKEN.encode())]
        for _ in range(RATE_LIMITS['session'][0]):
            res_sess = self.call_asgi('/api/session', headers=auth_hdr, real_ip='198.51.100.4')
            self.assertEqual(res_sess[0]['status'], 401)
        self.assertEqual(verify_calls, RATE_LIMITS['session'][0])
        res_sess_429 = self.call_asgi('/api/session', headers=auth_hdr, real_ip='198.51.100.4')
        self.assertEqual(res_sess_429[0]['status'], 429)
        self.assertGreaterEqual(int(headers_map(res_sess_429[0])['retry-after']), 1)
        self.assertEqual(verify_calls, RATE_LIMITS['session'][0])

        # /api/manage/* rate limit stops outbound verifier calls before principal()
        verify_calls = 0
        for _ in range(RATE_LIMITS['management'][0]):
            res_mgmt = self.call_asgi('/api/manage/jobs', headers=auth_hdr, real_ip='198.51.100.5')
            self.assertEqual(res_mgmt[0]['status'], 401)
        self.assertEqual(verify_calls, RATE_LIMITS['management'][0])
        res_mgmt_429 = self.call_asgi('/api/manage/jobs', headers=auth_hdr, real_ip='198.51.100.5')
        self.assertEqual(res_mgmt_429[0]['status'], 429)
        self.assertGreaterEqual(int(headers_map(res_mgmt_429[0])['retry-after']), 1)
        self.assertEqual(verify_calls, RATE_LIMITS['management'][0])

    def test_per_user_session_cap_prevents_global_session_exhaustion(self):
        app = self.asgi.app
        # One authenticated user creating 150 sessions never exceeds MAX_SESSIONS_PER_USER
        for i in range(150):
            app.session(f'{TOKEN}-{i}', user_id=MANAGER)
        self.assertEqual(len(app.sessions), MAX_SESSIONS_PER_USER)

        # Another authenticated user can still create a session
        sid, csrf = app.session(TOKEN, user_id=CLEANER)
        self.assertIn(sid, app.sessions)
        self.assertTrue(csrf)

        # Filling the global 100-session table across distinct users emits 429 with Retry-After
        app.sessions.clear()
        for u in range(MAX_SESSIONS_GLOBAL // MAX_SESSIONS_PER_USER):
            for s in range(MAX_SESSIONS_PER_USER):
                app.session(f'{TOKEN}-{u}-{s}', user_id=f'user-{u}')
        self.assertEqual(len(app.sessions), MAX_SESSIONS_GLOBAL)
        with self.assertRaises(Problem) as raised:
            app.session(TOKEN, user_id='user-overflow')
        self.assertEqual(raised.exception.status, 429)
        self.assertGreaterEqual(int(raised.exception.headers['Retry-After']), 1)

    def test_pkce_bootstrap_reuses_cookie_and_evicts_oldest_seed_without_blocking_staff(self):
        # Repeated /auth/bootstrap with the same cookie reuses the existing seed slot
        res1 = self.call_asgi('/auth/bootstrap', real_ip='198.51.100.20')
        self.assertEqual(res1[0]['status'], 200)
        cookie1 = headers_map(res1[0])['set-cookie'].split(';')[0]
        csrf1 = json.loads(res1[1]['body'])['csrf']

        res2 = self.call_asgi(
            '/auth/bootstrap',
            headers=[(b'cookie', cookie1.encode('latin-1'))],
            real_ip='198.51.100.20',
        )
        self.assertEqual(res2[0]['status'], 200)
        self.assertEqual(json.loads(res2[1]['body'])['csrf'], csrf1)
        self.assertEqual(len(self.asgi.app.login.pending), 1)

        # Transition an active staff login to 'provider' phase
        res_begin = self.call_asgi(
            '/auth/begin',
            method='POST',
            body=b'{}',
            headers=[
                (b'origin', b'https://cleaning.example.invalid'),
                (b'content-type', b'application/json'),
                (b'cookie', cookie1.encode('latin-1')),
                (b'x-login-csrf', csrf1.encode('latin-1')),
            ],
            real_ip='198.51.100.20',
        )
        self.assertEqual(res_begin[0]['status'], 200)
        provider_browser = cookie1.split('=', 1)[1]

        # Fill remaining 99 slots with unauthenticated seeds from distinct clients
        for i in range(120):
            ip = f'198.51.{101 + (i // 200)}.{(i % 200) + 1}'
            res = self.call_asgi('/auth/bootstrap', real_ip=ip)
            self.assertEqual(res[0]['status'], 200)

        # Active provider flow was NOT evicted, and table size stays bounded at 100
        self.assertIn(provider_browser, self.asgi.app.login.pending)
        self.assertEqual(self.asgi.app.login.pending[provider_browser]['phase'], 'provider')
        self.assertEqual(len(self.asgi.app.login.pending), 100)

        # Another staff member can still start PKCE login
        res_staff = self.call_asgi('/auth/bootstrap', real_ip='203.0.113.50')
        self.assertEqual(res_staff[0]['status'], 200)

    def test_rate_map_prunes_expired_keys_and_stays_bounded(self):
        app = self.asgi.app
        # Seed expired entries up to MAX_RATE_KEYS
        for i in range(MAX_RATE_KEYS):
            app.rates[('intake', f'10.0.{i // 256}.{i % 256}')] = [0.0]
        self.assertEqual(len(app.rates), MAX_RATE_KEYS)
        # New request prunes all expired keys
        app.rate('203.0.113.77', 'intake')
        self.assertEqual(len(app.rates), 1)
        self.assertIn(('intake', '203.0.113.77'), app.rates)


if __name__ == '__main__':
    unittest.main(verbosity=2)
