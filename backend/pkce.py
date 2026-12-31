"""Supabase social-provider PKCE; no OAuth-server /oauth endpoints.

All verifiers/tokens stay server-side. No provider is contacted until an enabled,
explicit user initiation and callback. This module never creates provider accounts.
"""
import base64
import hashlib
import json
import re
import secrets
import threading
import time
from urllib import parse, request, error


class LoginError(Exception):
    def __init__(self, code='login_refused'):
        self.code=code


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None


class SocialPKCE:
    def __init__(self,config):
        self.config=config
        self.pending={}
        self.lock=threading.Lock()
        self.opener=request.build_opener(request.ProxyHandler({}),NoRedirect())

    def enabled(self):
        return self.config.google_login and self.config.auth_configured

    def seed(self):
        if not self.enabled():raise LoginError('login_not_configured')
        browser=secrets.token_urlsafe(32)
        csrf=secrets.token_urlsafe(32)
        with self.lock:
            self.pending={k:v for k,v in self.pending.items() if v['until']>time.time()}
            if len(self.pending)>=100:raise LoginError('login_capacity')
            self.pending[browser]={'csrf':csrf,'until':time.time()+300,'phase':'seed'}
        return browser,csrf

    def begin(self,browser,csrf,origin):
        if not self.enabled():raise LoginError('login_not_configured')
        with self.lock:
            flow=self.pending.get(browser)
            if not flow or flow['until']<=time.time() or flow['phase']!='seed' or not secrets.compare_digest(flow['csrf'],csrf):
                raise LoginError('login_state_refused')
            verifier=secrets.token_urlsafe(64)
            nonce=secrets.token_urlsafe(32)
            flow.update(phase='provider',verifier=verifier,nonce=nonce,origin=origin)
        challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()
        # Supabase GoTrue returns only ?code=<uuid> to redirect_to; PKCE verifier and
        # single-use browser cookie bind the flow. Optional state is checked if present.
        callback=origin+'/auth/callback'
        return self.config.auth_url+'/auth/v1/authorize?'+parse.urlencode({
            'provider':'google','redirect_to':callback,'code_challenge':challenge,
            'code_challenge_method':'s256','prompt':'select_account'})

    def clear(self,browser):
        if not browser:return
        with self.lock:
            self.pending.pop(browser,None)

    def finish(self,browser,nonce,code,origin):
        if not self.enabled():raise LoginError('login_not_configured')
        with self.lock:
            # Consume immediately so single-use PKCE state is cleared on both success and failure.
            flow=self.pending.pop(browser,None)
        if not flow or flow['until']<=time.time() or flow['phase']!='provider' or flow['origin']!=origin:
            raise LoginError('login_state_refused')
        if nonce is not None:
            if not isinstance(nonce,str) or not nonce or not secrets.compare_digest(flow['nonce'],nonce):
                raise LoginError('login_state_refused')
        if not isinstance(code,str) or not re.fullmatch(r'[a-fA-F0-9-]{36}',code):raise LoginError('login_code_refused')
        return self.exchange(code,flow['verifier'])

    def exchange(self,code,verifier):
        req=request.Request(self.config.auth_url+'/auth/v1/token?grant_type=pkce',
            data=json.dumps({'auth_code':code,'code_verifier':verifier}).encode(),
            headers={'apikey':self.config.publishable_key,'Content-Type':'application/json','Accept':'application/json'},method='POST')
        try:
            with self.opener.open(req,timeout=5) as response:
                raw=response.read(65537)
            if len(raw)>65536:raise ValueError('large response')
            data=json.loads(raw)
            access=data['access_token'];expiry=data['expires_in']
            if not isinstance(access,str) or not 20<=len(access)<=8192 or not re.fullmatch(r'[A-Za-z0-9._~+/-]+=*',access) or type(expiry) is not int or expiry<1:
                raise ValueError('invalid token contract')
            # Refresh/provider tokens are intentionally not retained or returned.
            return access,min(expiry,1800)
        except (error.URLError,OSError,ValueError,KeyError,TypeError):
            raise LoginError('login_exchange_refused') from None
