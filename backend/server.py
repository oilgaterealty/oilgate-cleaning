"""Loopback-only HTTP service. Runtime identities must be verified by approved Auth.

No default staff, passwords, seeded records, test flags or production deployment.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import hashlib
import ipaddress
import http.cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from urllib import request, error, parse
import uuid
from backend.pkce import SocialPKCE, LoginError
from backend.shared import SharedRepository,SharedError

ROOT = Path(__file__).resolve().parents[1]
VERSION = '0.2.0-local'
MAX_BODY = 16384
SERVICES = ('House cleaning', 'Short-term rental cleaning')
TIMEFRAMES = ('Just exploring', 'Within the next few weeks', 'In the coming months', 'Timing to be discussed')
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; "
    "frame-ancestors 'none'; form-action 'self'"
)
RATE_LIMITS = {
    'intake': (30, 60),
    'auth': (20, 60),
    'session': (30, 60),
    'management': (60, 60),
    'readiness': (20, 60),
}
MAX_RATE_KEYS = 4096
MAX_SESSIONS_GLOBAL = 100
MAX_SESSIONS_PER_USER = 5


def security_headers(secure=False):
    headers = [
        ('X-Content-Type-Options', 'nosniff'),
        ('Referrer-Policy', 'no-referrer'),
        ('X-Frame-Options', 'DENY'),
        ('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()'),
        ('Content-Security-Policy', CSP),
    ]
    if secure:
        headers.append(('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'))
    return headers


class Problem(Exception):
    def __init__(self, status, code, headers=None):
        self.status, self.code, self.headers = status, code, headers


def uid(value):
    if not isinstance(value, str):
        raise ValueError('Expected UUID')
    return str(uuid.UUID(value))


def text(value, maximum=100, optional=False):
    if not isinstance(value, str):
        raise Problem(422, 'invalid_field')
    value = value.strip()
    if (not optional and not value) or len(value) > maximum or any(ord(c) < 32 and c not in '\n\t' for c in value):
        raise Problem(422, 'invalid_field')
    return value


def keys(data, required, optional=()):
    if not isinstance(data, dict) or not set(required) <= data.keys() or data.keys() - set(required) - set(optional):
        raise Problem(422, 'invalid_fields')


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


class Config:
    def __init__(self, *, db=None, auth_url='', publishable_key='', members=None, mode='local',google_login=False,
                 repository='local',shared_origin='',workspace='',production_enabled=False,public_origin='',trusted_proxy='',build_sha=''):
        if mode not in ('local','production'):raise ValueError('Unknown runtime mode')
        self.mode=mode
        self.public_origin=public_origin
        self.trusted_proxy=trusted_proxy
        self.build_sha=build_sha
        self.db = Path(db or ROOT / '.state' / 'cleaning.sqlite3').resolve()
        for static in ('public', 'private', 'management'):
            if self.db.is_relative_to(ROOT / static):
                raise ValueError('Database must be outside static asset trees')
        self.auth_url = auth_url.rstrip('/')
        self.publishable_key = publishable_key
        if type(google_login) is not bool:raise ValueError('Invalid login configuration')
        self.google_login=google_login
        self.repository=repository
        self.shared_origin=shared_origin.rstrip('/')
        self.workspace=workspace
        self.members = {} if members is None else members
        if not isinstance(self.members, dict) or not isinstance(auth_url,str) or not isinstance(publishable_key,str):
            raise ValueError('Invalid auth configuration types')
        for user_id, role in self.members.items():
            if uid(user_id) != user_id or role not in ('manager', 'cleaner'):
                raise ValueError('Staff map must use canonical verified UUIDs and explicit roles')
        if self.auth_url or publishable_key or self.members:
            parsed = parse.urlsplit(self.auth_url)
            if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ('', '/'):
                raise ValueError('Auth configuration requires approved HTTPS origin')
            if not publishable_key or '\n' in publishable_key or '\r' in publishable_key or not self.members:
                raise ValueError('Complete approved auth configuration and staff UUID map required')
            if not re.fullmatch(r'sb_publishable_[A-Za-z0-9_-]+',publishable_key):
                raise ValueError('Use an approved publishable key; privileged/legacy keys are refused')
        if google_login and not self.auth_configured:
            raise ValueError('Login requires approved auth and staff configuration')
        if repository not in ('local','shared'):raise ValueError('Unknown repository')
        if repository=='shared':
            parsed=parse.urlsplit(self.shared_origin)
            if not self.auth_configured or uid(workspace)!=workspace or parsed.scheme!='https' or not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
                raise ValueError('Approved shared origin/workspace/auth required')
        elif shared_origin or workspace:raise ValueError('Shared configuration requires explicit shared repository')
        if mode=='production':
            parsed=parse.urlsplit(public_origin)
            if production_enabled is not True or repository!='shared' or not google_login or not self.auth_configured or parsed.scheme!='https' or not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password or not re.fullmatch(r'[a-f0-9]{40}',build_sha):
                raise ValueError('Complete approved production dependencies and explicit activation required')
            ipaddress.ip_address(trusted_proxy)
            if public_origin.rstrip('/')!=public_origin:raise ValueError('Exact production origin required')

    @property
    def auth_configured(self):
        return bool(self.auth_url and self.publishable_key and self.members)

    @classmethod
    def from_env(cls):
        return cls(db=os.environ.get('CLEANING_DB_PATH'),
                   auth_url=os.environ.get('CLEANING_AUTH_ORIGIN', ''),
                   publishable_key=os.environ.get('CLEANING_AUTH_PUBLISHABLE_KEY', ''),
                   members=json.loads(os.environ.get('CLEANING_STAFF_UUID_ROLES', '{}')),
                   mode=os.environ.get('CLEANING_MODE', 'local'),
                   google_login=os.environ.get('CLEANING_GOOGLE_LOGIN','false')=='true',
                   repository=os.environ.get('CLEANING_REPOSITORY','local'),
                   shared_origin=os.environ.get('CLEANING_SHARED_ORIGIN',''),workspace=os.environ.get('CLEANING_WORKSPACE_UUID',''),
                   production_enabled=os.environ.get('CLEANING_PRODUCTION_ENABLED','false')=='true',
                   public_origin=os.environ.get('CLEANING_PUBLIC_ORIGIN',''),trusted_proxy=os.environ.get('CLEANING_TRUSTED_PROXY_IP',''),build_sha=os.environ.get('CLEANING_BUILD_SHA',''))


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SupabaseVerifier:
    """Calls approved Auth /user on every request; never trusts decoded JWT claims.

    Only verified user id is returned. No metadata, email or client role is used.
    """
    def __init__(self, config):
        self.config = config
        self.opener = request.build_opener(request.ProxyHandler({}), NoRedirect())

    def verify(self, token):
        if not self.config.auth_configured:
            raise Problem(503, 'identity_not_configured')
        if not isinstance(token, str) or not 20 <= len(token) <= 8192 or not re.fullmatch(r'[A-Za-z0-9._~+/-]+=*', token):
            raise Problem(401, 'invalid_identity')
        req = request.Request(self.config.auth_url + '/auth/v1/user', headers={
            'Authorization': 'Bearer ' + token, 'apikey': self.config.publishable_key,
            'Accept': 'application/json'})
        try:
            with self.opener.open(req, timeout=5) as response:
                data = json.loads(response.read(65537))
            if not isinstance(data, dict) or data.get('is_anonymous') is True:
                raise ValueError('No staff identity')
            return uid(data['id'])
        except error.HTTPError as exc:
            raise Problem(401 if exc.code in (401, 403) else 503, 'identity_refused') from None
        except (OSError, ValueError, KeyError, TypeError):
            raise Problem(503, 'identity_unavailable') from None

    def ready(self):
        if not self.config.auth_configured:raise Problem(503,'identity_not_configured')
        req=request.Request(self.config.auth_url+'/auth/v1/health',headers={'apikey':self.config.publishable_key,'Accept':'application/json'})
        try:
            with self.opener.open(req,timeout=5) as response:
                data=json.loads(response.read(65537))
            if not isinstance(data,dict):raise ValueError('invalid health')
        except (OSError,ValueError,TypeError):raise Problem(503,'identity_unavailable') from None


class Repository:
    """Local SQLite boundary. A hosted repository must preserve these scope checks."""
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.executescript((ROOT / 'backend/migrations/001_local.sql').read_text(encoding='utf-8'))
            db.executescript((ROOT / 'backend/migrations/002_outbox.sql').read_text(encoding='utf-8'))

    @staticmethod
    def validate_storage_path(target_path):
        target = Path(target_path).resolve()
        for static in ('public', 'private', 'management'):
            if target.is_relative_to(ROOT / static):
                raise ValueError('Storage path must be outside static asset trees')
        return target

    def backup(self, target_path):
        target = self.validate_storage_path(target_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_target = target.with_suffix(target.suffix + f'.tmp_{uuid.uuid4().hex[:8]}')
        try:
            src = sqlite3.connect(self.path, timeout=5)
            dst = sqlite3.connect(tmp_target)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
            check_db = sqlite3.connect(tmp_target)
            try:
                check_db.execute('PRAGMA foreign_keys=ON')
                integrity = check_db.execute('PRAGMA integrity_check').fetchall()
                if not integrity or integrity[0][0] != 'ok':
                    raise ValueError('Backup integrity verification failed')
                fk_errors = check_db.execute('PRAGMA foreign_key_check').fetchall()
                if fk_errors:
                    raise ValueError('Backup foreign key check failed')
            finally:
                check_db.close()
            os.replace(tmp_target, target)
        finally:
            if tmp_target.exists():
                try:
                    tmp_target.unlink()
                except OSError:
                    pass
        content = target.read_bytes()
        return {
            'path': str(target),
            'sha256': hashlib.sha256(content).hexdigest(),
            'bytes': len(content),
            'created_at': now(),
        }

    def restore(self, backup_path):
        src_path = self.validate_storage_path(backup_path)
        if not src_path.is_file():
            raise ValueError('Backup file not found or is not a regular file')
        size = src_path.stat().st_size
        if size > 100 * 1024 * 1024:
            raise ValueError('Backup file exceeds maximum allowed size (100MB)')
        if size < 100:
            raise ValueError('Backup file too small to be a valid database')
        with open(src_path, 'rb') as f:
            if f.read(16) != b'SQLite format 3\000':
                raise ValueError('Invalid backup file format: missing SQLite header')
        check_db = sqlite3.connect(f'file:{src_path.as_posix()}?mode=ro', uri=True, timeout=5)
        try:
            check_db.execute('PRAGMA foreign_keys=ON')
            quick = check_db.execute('PRAGMA quick_check').fetchall()
            if not quick or quick[0][0] != 'ok':
                raise ValueError('Corrupt backup: quick_check failed')
            integrity = check_db.execute('PRAGMA integrity_check').fetchall()
            if not integrity or integrity[0][0] != 'ok':
                raise ValueError('Corrupt backup: integrity_check failed')
            fk_errors = check_db.execute('PRAGMA foreign_key_check').fetchall()
            if fk_errors:
                raise ValueError('Corrupt backup: foreign key violations present')
            tables = {row[0] for row in check_db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            required_tables = {'inquiries', 'cleaners', 'jobs', 'idempotency', 'outbox', 'schema_version'}
            if not required_tables.issubset(tables):
                raise ValueError(f'Invalid backup schema: missing required tables {required_tables - tables}')
        finally:
            check_db.close()
        rollback_path = self.path.with_suffix(self.path.suffix + f'.rollback_{uuid.uuid4().hex[:8]}')
        has_rollback = False
        if self.path.exists():
            live_src = sqlite3.connect(self.path, timeout=5)
            rb_dst = sqlite3.connect(rollback_path)
            try:
                live_src.backup(rb_dst)
                has_rollback = True
            finally:
                rb_dst.close()
                live_src.close()
        try:
            verified_backup = sqlite3.connect(src_path, timeout=5)
            live_target = sqlite3.connect(self.path, timeout=5)
            try:
                verified_backup.backup(live_target)
            finally:
                live_target.close()
                verified_backup.close()
            with self.connect() as live_db:
                post_check = live_db.execute('PRAGMA integrity_check').fetchall()
                if not post_check or post_check[0][0] != 'ok':
                    raise ValueError('Live database failed integrity check after restore')
        except Exception:
            if has_rollback and rollback_path.exists():
                try:
                    rb_src = sqlite3.connect(rollback_path)
                    live_dst = sqlite3.connect(self.path)
                    try:
                        rb_src.backup(live_dst)
                    finally:
                        live_dst.close()
                        rb_src.close()
                except Exception:
                    pass
            raise
        finally:
            if has_rollback and rollback_path.exists():
                try:
                    rollback_path.unlink()
                except OSError:
                    pass
        content = src_path.read_bytes()
        return {
            'status': 'restored',
            'restored_from': str(src_path),
            'sha256': hashlib.sha256(content).hexdigest(),
            'restored_at': now(),
        }

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def intake(data):
        keys(data, ('name', 'email', 'service', 'size', 'location', 'timeframe'), ('notes',))
        result = {k: text(data[k], 150 if k == 'email' else 100) for k in ('name','email','service','size','location','timeframe')}
        result['notes'] = text(data.get('notes', ''), 1000, optional=True)
        if result['service'] not in SERVICES or result['timeframe'] not in TIMEFRAMES or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', result['email']):
            raise Problem(422, 'invalid_inquiry')
        return result

    def create(self, resource, data, scope, key):
        if not re.fullmatch(r'[A-Za-z0-9_-]{16,80}', key or ''):
            raise Problem(400, 'idempotency_key_required')
        digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            previous = db.execute('SELECT digest,response FROM idempotency WHERE scope=? AND key=?', (scope,key)).fetchone()
            if previous:
                if previous['digest'] != digest:
                    raise Problem(409, 'idempotency_conflict')
                return json.loads(previous['response']), False
            values = dict(data, id=str(uuid.uuid4()), created_at=now())
            fields = list(values)
            db.execute(f'INSERT INTO {resource} ({",".join(fields)}) VALUES ({",".join("?" for _ in fields)})', list(values.values()))
            row = dict(db.execute(f'SELECT * FROM {resource} WHERE id=?', (values['id'],)).fetchone())
            if resource=='inquiries':
                db.execute('INSERT INTO outbox(id,inquiry_id,created_at) VALUES (?,?,?)',(str(uuid.uuid4()),row['id'],row['created_at']))
            db.execute('INSERT INTO idempotency VALUES (?,?,?,?)', (scope,key,digest,json.dumps(row)))
            return row, True

    def rows(self, resource, user_id, role):
        with self.connect() as db:
            if role == 'cleaner':
                if resource != 'jobs':
                    raise Problem(403, 'manager_required')
                return [dict(r) for r in db.execute('SELECT jobs.* FROM jobs JOIN cleaners ON cleaners.id=jobs.cleaner_id WHERE cleaners.user_id=? ORDER BY jobs.created_at DESC LIMIT 500', (user_id,))]
            return [dict(r) for r in db.execute(f'SELECT * FROM {resource} ORDER BY created_at DESC LIMIT 500')]

    def update(self, resource, record_id, changes, version, user_id, role):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(f'SELECT * FROM {resource} WHERE id=?', (record_id,)).fetchone()
            if not row:
                raise Problem(404, 'record_not_found')
            if role == 'cleaner':
                if resource != 'jobs' or not db.execute('SELECT id FROM cleaners WHERE id=? AND user_id=?', (row['cleaner_id'],user_id)).fetchone():
                    raise Problem(404, 'record_not_found')
                if set(changes) != {'status'}:
                    raise Problem(403, 'status_only')
            if row['version'] != version:
                raise Problem(409, 'stale_version')
            if resource == 'jobs':
                if 'status' in changes:
                    allowed = {'Planned':'In progress', 'In progress':'Complete'}
                    if changes['status'] != allowed.get(row['status']):
                        raise Problem(409, 'invalid_transition')
                if 'cleaner_id' in changes and changes['cleaner_id'] is not None and not db.execute('SELECT id FROM cleaners WHERE id=?', (changes['cleaner_id'],)).fetchone():
                    raise Problem(422, 'unknown_cleaner')
            elif changes['status'] not in {'New':('Reviewed','Closed'), 'Reviewed':('Closed',), 'Closed':()}[row['status']]:
                raise Problem(409, 'invalid_transition')
            fields = list(changes)
            db.execute(f'UPDATE {resource} SET {",".join(k+"=?" for k in fields)},version=version+1 WHERE id=? AND version=?', list(changes.values())+[record_id,version])
            return dict(db.execute(f'SELECT * FROM {resource} WHERE id=?', (record_id,)).fetchone())


class Application:
    def __init__(self, config):
        self.config = config
        self.repo = Repository(config.db) if config.repository=='local' else SharedRepository(config.shared_origin,config.publishable_key,config.workspace)
        self.verifier = SupabaseVerifier(config)
        self.login=SocialPKCE(config)
        self.sessions = {}
        self.rates = {}
        self.lock = threading.Lock()

    def repository_for(self,token):
        return self.repo.for_token(token) if self.config.repository=='shared' else self.repo

    def session(self,token,lifetime=1800,user_id=None):
        sid,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        now_ts=time.time()
        with self.lock:
            self.sessions={k:v for k,v in self.sessions.items() if v['until']>now_ts}
            if user_id is not None:
                user_sids=[k for k,v in self.sessions.items() if v.get('user_id')==user_id]
                while len(user_sids)>=MAX_SESSIONS_PER_USER:
                    oldest_sid=min(user_sids,key=lambda k:self.sessions[k].get('created',self.sessions[k]['until']))
                    del self.sessions[oldest_sid]
                    user_sids.remove(oldest_sid)
            if len(self.sessions)>=MAX_SESSIONS_GLOBAL:
                min_until=min(v['until'] for v in self.sessions.values())
                retry_after=max(1,int(math.ceil(min_until-now_ts)))
                raise Problem(429,'session_limit',{'Retry-After':str(retry_after)})
            self.sessions[sid]={'token':token,'csrf':csrf,'until':now_ts+min(1800,lifetime),'user_id':user_id,'created':time.monotonic()}
        return sid,csrf

    def principal(self, handler):
        token = None
        session = None
        authorization = handler.headers.get('Authorization', '')
        if authorization:
            if not authorization.startswith('Bearer '):
                raise Problem(401, 'identity_required')
            token = authorization[7:]
        else:
            cookie = http.cookies.SimpleCookie()
            try:
                cookie.load(handler.headers.get('Cookie', ''))
            except http.cookies.CookieError:
                raise Problem(401, 'identity_required') from None
            sid = cookie.get('cleaning_session')
            with self.lock:
                session = self.sessions.get(sid.value if sid else '')
            if not session or session['until'] <= time.time():
                raise Problem(401, 'identity_required')
            token = session['token']
            if handler.command not in ('GET', 'HEAD') and not secrets.compare_digest(handler.headers.get('X-CSRF-Token',''), session['csrf']):
                raise Problem(403, 'csrf_required')
        user_id = self.verifier.verify(token)
        role = self.config.members.get(user_id)
        if role not in ('manager','cleaner'):
            raise Problem(403, 'staff_not_authorized')
        return user_id, role, token, session

    def rate(self, ip, bucket='intake'):
        limit, window = RATE_LIMITS[bucket]
        key = (bucket, ip)
        now_mono = time.monotonic()
        cutoff = now_mono - window
        with self.lock:
            stamps = [stamp for stamp in self.rates.get(key, []) if stamp > cutoff]
            if len(stamps) >= limit:
                self.rates[key] = stamps
                retry_after = max(1, int(math.ceil(stamps[0] + window - now_mono)))
                raise Problem(429, 'rate_limited', {'Retry-After': str(retry_after)})
            if key not in self.rates and len(self.rates) >= MAX_RATE_KEYS:
                expired = []
                for existing_key, existing_stamps in self.rates.items():
                    _, existing_window = RATE_LIMITS[existing_key[0]]
                    existing_cutoff = now_mono - existing_window
                    kept = [s for s in existing_stamps if s > existing_cutoff]
                    if kept:
                        self.rates[existing_key] = kept
                    else:
                        expired.append(existing_key)
                for existing_key in expired:
                    del self.rates[existing_key]
                while len(self.rates) >= MAX_RATE_KEYS:
                    oldest_key = min(self.rates, key=lambda k: self.rates[k][-1])
                    del self.rates[oldest_key]
            stamps.append(now_mono)
            self.rates[key] = stamps


class Handler(BaseHTTPRequestHandler):
    server_version = 'OilgateLocal'
    sys_version = ''
    protocol_version = 'HTTP/1.0'

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def log_message(self, *args):
        pass  # Never log user bodies, headers, tokens or private paths.

    def send_error(self, code, message=None, explain=None):
        self.respond(code, {'error':'http_request_refused'})

    def respond(self, status, data, content_type='application/json; charset=utf-8', extra=None):
        raw = json.dumps(data).encode() if isinstance(data, (dict,list)) else data
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(raw)))
        self.send_header('Cache-Control', 'no-store')
        origin = getattr(getattr(self, 'server', None), 'origin', '')
        secure = isinstance(origin, str) and origin.startswith('https://')
        for key, value in security_headers(secure):
            self.send_header(key, value)
        for key,value in (extra or {}).items():
            for item in value if isinstance(value,list) else [value]:
                self.send_header(key,item)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)

    @property
    def app(self):
        return self.server.app

    def body(self):
        if self.headers.get('Transfer-Encoding') or len(self.headers.get_all('Content-Length', [])) != 1:
            raise Problem(400, 'invalid_body_framing')
        length = self.headers.get('Content-Length','')
        if not length.isdecimal():
            raise Problem(400, 'invalid_content_length')
        length = int(length)
        if length > MAX_BODY:
            raise Problem(413, 'body_too_large')
        if self.headers.get_content_type() != 'application/json':
            raise Problem(415, 'json_required')
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise Problem(400, 'incomplete_body')
        def unique(pairs):
            result = {}
            for key,value in pairs:
                if key in result:
                    raise ValueError('duplicate key')
                result[key] = value
            return result
        try:
            value = json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                               parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (ValueError, UnicodeError, RecursionError):
            raise Problem(400, 'invalid_json') from None
        if not isinstance(value, dict):
            raise Problem(422, 'object_required')
        return value

    def cookie(self,name):
        cookie=http.cookies.SimpleCookie()
        try:cookie.load(self.headers.get('Cookie',''))
        except http.cookies.CookieError:raise Problem(400,'invalid_cookie') from None
        return cookie[name].value if name in cookie else ''

    def cookie_header(self,name,value,age=1800,samesite='Strict'):
        secure='; Secure' if self.server.origin.startswith('https://') else ''
        return f'{name}={value}; HttpOnly; SameSite={samesite}; Path=/; Max-Age={age}'+secure

    def dispatch(self):
        try:
            hosts = self.headers.get_all('Host', [])
            if hosts != [self.server.authority]:
                raise Problem(421, 'unexpected_host')
            path_target=self.requestline.split()[1]
            is_callback=path_target.startswith('/auth/callback?') and self.command=='GET'
            if self.headers.get('Origin') not in (None,self.server.origin):
                raise Problem(403, 'unexpected_origin')
            top_navigation=self.command=='GET' and self.headers.get('Sec-Fetch-Mode')=='navigate' and self.headers.get('Sec-Fetch-Dest')=='document'
            public_navigation=path_target in ('/','/index.html','/staff') and top_navigation
            if self.headers.get('Sec-Fetch-Site') in ('cross-site','same-site') and not ((is_callback and top_navigation) or public_navigation):
                raise Problem(403, 'cross_site_refused')
            if self.command not in ('GET','HEAD') and self.headers.get('Origin') != self.server.origin:
                raise Problem(403, 'origin_required')
            if any(len(self.headers.get_all(name, [])) > 1 for name in ('Origin','Authorization','Cookie','Idempotency-Key','X-CSRF-Token','X-Login-CSRF')):
                raise Problem(400, 'duplicate_headers')
            # BaseHTTPRequestHandler normalizes a leading //; validate the raw target.
            path = path_target
            callback_query=None
            if is_callback:
                try:
                    if len(path)<=2048:
                        callback_query=parse.parse_qs(parse.urlsplit(path).query,keep_blank_values=True,strict_parsing=True,max_num_fields=6)
                except ValueError:pass
                path='/auth/callback'
            if not path.startswith('/') or any(c in path for c in ('%','\\','?','#')) or '..' in path or '//' in path:
                raise Problem(404, 'route_not_found')
            methods = {'/':['GET'], '/index.html':['GET'], '/styles.css':['GET'], '/app.js':['GET'], '/local-intake.js':['GET'],
                       '/health/live':['GET'], '/health/ready':['GET'], '/version':['GET'], '/api/runtime':['GET'],
                       '/live':['GET'], '/ready':['GET'], '/api/version':['GET'],
                       '/api/inquiries':['POST'], '/api/session':['POST','GET','DELETE'],
                       '/manage':['GET'], '/manage/styles.css':['GET'], '/manage/app.js':['GET']}
            methods.update({'/staff':['GET'],'/staff/styles.css':['GET'],'/staff/app.js':['GET'],
                            '/auth/bootstrap':['GET'],'/auth/begin':['POST'],'/auth/callback':['GET']})
            resource_match = re.fullmatch(r'/api/manage/(inquiries|jobs|cleaners)(?:/([a-f0-9-]{36}))?',path)
            if resource_match:
                methods[path] = ['PATCH'] if resource_match[2] else ['GET','POST']
            if path not in methods:
                raise Problem(404, 'route_not_found')
            if self.command not in methods[path] and not (self.command=='HEAD' and 'GET' in methods[path]):
                self.respond(405, {'error':'method_not_allowed'}, extra={'Allow':', '.join(methods[path])})
                return
            if path.startswith('/staff'):
                self.asset(ROOT/'staff'/({'/staff':'index.html','/staff/styles.css':'styles.css','/staff/app.js':'app.js'}[path]))
                return
            if path=='/auth/bootstrap':
                self.app.rate(self.client_address[0],'auth')
                browser,csrf=self.app.login.seed(self.cookie('cleaning_login'))
                self.respond(200,{'csrf':csrf},extra={'Set-Cookie':self.cookie_header('cleaning_login',browser,300,'Lax')})
                return
            if path=='/auth/begin':
                keys(self.body(),())
                self.app.rate(self.client_address[0],'auth')
                url=self.app.login.begin(self.cookie('cleaning_login'),self.headers.get('X-Login-CSRF',''),self.server.origin)
                self.respond(200,{'authorize_url':url})
                return
            if path=='/auth/callback':
                self.app.rate(self.client_address[0],'auth')
                try:
                    if not callback_query or set(callback_query)!= {'state','code'} or any(len(v)!=1 for v in callback_query.values()):
                        raise LoginError('login_callback_refused')
                    token,lifetime=self.app.login.finish(self.cookie('cleaning_login'),callback_query['state'][0],callback_query['code'][0],self.server.origin)
                    user_id=self.app.verifier.verify(token)
                    if self.app.config.members.get(user_id) not in ('manager','cleaner'):raise LoginError('staff_not_authorized')
                    old_sid=self.cookie('cleaning_session')
                    with self.app.lock:self.app.sessions.pop(old_sid,None)
                    sid,_=self.app.session(token,lifetime,user_id=user_id)
                    self.respond(303,b'',extra={'Location':'/manage','Set-Cookie':[self.cookie_header('cleaning_session',sid,lifetime),self.cookie_header('cleaning_login','',0,'Lax')]})
                except (LoginError,Problem,ValueError):
                    # No provider error/code/token is rendered; clean the query immediately.
                    self.respond(303,b'',extra={'Location':'/staff','Set-Cookie':self.cookie_header('cleaning_login','',0,'Lax')})
                return
            if path in ('/health/live','/health/ready','/version','/api/runtime','/live','/ready','/api/version'):
                if path in ('/health/ready','/ready'):
                    self.app.rate(self.client_address[0],'readiness')
                    if self.app.config.repository=='local':
                        with self.app.repo.connect() as db:db.execute('SELECT version FROM schema_version').fetchone()
                    else:self.app.repo.ready()
                    if self.app.config.mode=='production':self.app.verifier.ready()
                    self.respond(200, {'local_intake_ready':self.app.config.repository=='local','shared_contract_ready':self.app.config.repository=='shared','management_configured':self.app.config.auth_configured,'management_ready':self.app.config.auth_configured,'production_dependencies_ready':self.app.config.mode=='production','production_ready':False,'release_verified':False})
                elif path == '/api/runtime':
                    self.respond(200, {'mode':'local' if self.app.config.repository=='local' else 'shared-contract','intake':'sqlite-local' if self.app.config.repository=='local' else 'shared-contract','management':'configured' if self.app.config.auth_configured else 'identity-not-configured','delivery':'disconnected','booking':False})
                else:
                    self.respond(200, {'status':'live','version':VERSION,'mode':self.app.config.mode,'revision':self.app.config.build_sha or 'unversioned'})
                return
            if path == '/api/inquiries':
                self.app.rate(self.client_address[0],'intake')
                data = Repository.intake(self.body())
                if self.app.config.repository=='shared':
                    result=self.app.repo.intake_create(data,self.headers.get('Idempotency-Key'))
                    row,created={'id':result['id']},result['created']
                else:row,created = self.app.repo.create('inquiries',data,'public-intake',self.headers.get('Idempotency-Key'))
                self.respond(201 if created else 200, {'id':row['id'],'saved':'local' if self.app.config.repository=='local' else 'shared','sent':False,'booked':False})
                return
            if path in ('/','/index.html','/styles.css','/app.js','/local-intake.js'):
                filename = 'index.html' if path in ('/','/index.html') else path[1:]
                self.asset(ROOT/'public'/filename)
                return
            self.app.rate(self.client_address[0],'session' if path == '/api/session' else 'management')
            user_id,role,token,session = self.app.principal(self)
            repo=self.app.repository_for(token)
            if path == '/api/session':
                if self.command == 'POST':
                    keys(self.body(), ())
                    sid,csrf = self.app.session(token,user_id=user_id)
                    self.respond(201, {'csrf':csrf,'role':role}, extra={'Set-Cookie':self.cookie_header('cleaning_session',sid)})
                elif self.command == 'DELETE':
                    keys(self.body(), ())
                    cookie=http.cookies.SimpleCookie(self.headers.get('Cookie',''))
                    with self.app.lock:
                        if cookie.get('cleaning_session'):
                            self.app.sessions.pop(cookie['cleaning_session'].value,None)
                    self.respond(200, {'signed_out':True},extra={'Set-Cookie':self.cookie_header('cleaning_session','',0)})
                else:
                    self.respond(200, {'role':role,'csrf':session['csrf'] if session else None,'mode':'local' if self.app.config.repository=='local' else 'shared-contract','expires_in':max(0,int(session['until']-time.time())) if session else 1800})
                return
            if path.startswith('/manage'):
                filename={'/manage':'index.html','/manage/styles.css':'styles.css','/manage/app.js':'app.js'}[path]
                self.asset(ROOT/'management'/filename)
                return
            resource,record_id = resource_match.groups()
            if role != 'manager' and resource != 'jobs':
                raise Problem(403, 'manager_required')
            if self.command in ('GET','HEAD'):
                self.respond(200, {'items':repo.rows(resource,user_id,role),'mode':'local' if self.app.config.repository=='local' else 'shared-contract','limit':500})
                return
            data=self.body()
            if self.command == 'POST':
                if role != 'manager' or resource == 'inquiries':
                    raise Problem(403,'manager_creation_required')
                if resource == 'cleaners':
                    keys(data,('name',),('user_id',))
                    data={'name':text(data['name']), 'user_id':data.get('user_id')}
                    if data['user_id'] is not None:
                        data['user_id']=uid(data['user_id'])
                        if self.app.config.members.get(data['user_id'])!='cleaner':
                            raise Problem(422,'cleaner_membership_required')
                else:
                    keys(data,('space','type','date'),('cleaner_id','inquiry_id'))
                    data={'space':text(data['space']), 'type':text(data['type']), 'date':text(data['date'],10),
                          'cleaner_id':uid(data['cleaner_id']) if data.get('cleaner_id') else None,
                          'inquiry_id':uid(data['inquiry_id']) if data.get('inquiry_id') else None}
                    if data['type'] not in ('House','STR') or dt.date.fromisoformat(data['date']).isoformat()!=data['date']:
                        raise Problem(422,'invalid_job')
                row,created=repo.create(resource,data,user_id+':'+resource,self.headers.get('Idempotency-Key'))
                self.respond(201 if created else 200,row)
            else:
                if resource=='cleaners':
                    raise Problem(405,'cleaner_updates_not_supported')
                keys(data,('version',),('status','cleaner_id') if resource=='jobs' else ('status',))
                version=data.pop('version')
                if type(version) is not int or version<1 or not data:
                    raise Problem(422,'version_and_changes_required')
                if 'status' in data:
                    data['status']=text(data['status'],20)
                if 'cleaner_id' in data and data['cleaner_id'] is not None:
                    data['cleaner_id']=uid(data['cleaner_id'])
                self.respond(200,repo.update(resource,record_id,data,version,user_id,role))
        except Problem as exc:
            self.respond(exc.status, {'error':exc.code}, extra=exc.headers)
        except LoginError as exc:
            self.respond(503 if exc.code=='login_not_configured' else 403, {'error':exc.code})
        except SharedError as exc:
            self.respond(exc.status, {'error':exc.code}, extra={'Retry-After':'60'} if exc.status==429 else None)
        except (ValueError,TypeError):
            self.respond(422, {'error':'invalid_fields'})
        except sqlite3.IntegrityError:
            self.respond(409, {'error':'record_conflict'})
        except (sqlite3.Error,OSError):
            self.respond(503, {'error':'local_service_unavailable'})

    def asset(self,path):
        content_type={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8'}[path.suffix]
        self.respond(200,path.read_bytes(),content_type)

    do_GET=dispatch
    do_HEAD=dispatch
    do_POST=dispatch
    do_PATCH=dispatch
    do_DELETE=dispatch
    do_PUT=dispatch
    do_OPTIONS=dispatch


def make_server(config, port=8173):
    # Deliberately no bind-host option or environment bypass.
    if config.mode!='local':raise ValueError('Production requires the ASGI proxy transport')
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler)
    server.daemon_threads=True
    server.app=Application(config)
    server.authority='127.0.0.1:'+str(server.server_port)
    server.origin='http://'+server.authority
    return server


def main():
    parser = argparse.ArgumentParser(description='Oilgate Cleaning LOCAL-only service')
    parser.add_argument('--port', type=int, default=8173)
    parser.add_argument('--backup', type=str, help='Create an online backup of local database to target path')
    parser.add_argument('--restore', type=str, help='Restore local database from a verified backup path')
    args = parser.parse_args()
    config = Config.from_env()
    if args.backup:
        repo = Repository(config.db)
        try:
            res = repo.backup(args.backup)
            print(f'Backup created: {res["path"]} ({res["bytes"]} bytes, sha256={res["sha256"][:12]})', flush=True)
            return
        except Exception as e:
            parser.exit(1, f'Backup failed: {e}\n')
    if args.restore:
        repo = Repository(config.db)
        try:
            res = repo.restore(args.restore)
            print(f'Database restored from: {res["restored_from"]} (sha256={res["sha256"][:12]})', flush=True)
            return
        except Exception as e:
            parser.exit(1, f'Restore failed: {e}\n')
    try:
        server = make_server(config, args.port)
    except (ValueError, OSError, sqlite3.Error):
        parser.exit(2, 'Startup refused: invalid/unavailable local configuration. No production mode is supported.\n')
    print('Oilgate Cleaning LOCAL service: ' + server.origin, flush=True)
    print('Local intake persistence active; hosted delivery, bookings and integrations disconnected.', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__=='__main__':
    main()
