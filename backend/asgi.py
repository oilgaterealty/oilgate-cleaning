"""ASGI transport for the same exact route/auth implementation.

No automatic proxy trust. Production activation still requires approved service
configuration and release verification; the launcher never binds off-loopback.
"""
import asyncio
from email.message import Message
import io
import ipaddress
import json
import os
from types import SimpleNamespace
from urllib.parse import urlsplit

from backend.server import Application,Config,Handler,MAX_BODY,security_headers


class ProxyPolicy:
    def __init__(self,origin,proxy_ip=None,client_ip_header='X-Real-IP'):
        parsed=urlsplit(origin)
        if parsed.scheme not in ('http','https') or not parsed.hostname or parsed.path or parsed.query or parsed.fragment or parsed.username or parsed.password:
            raise ValueError('Exact public origin required')
        if parsed.scheme=='http' and parsed.hostname!='127.0.0.1':raise ValueError('HTTP is loopback-only')
        if parsed.scheme=='https' and not proxy_ip:raise ValueError('Explicit trusted proxy IP required')
        if not isinstance(client_ip_header,str) or not client_ip_header or client_ip_header.lower() in ('x-forwarded-for','forwarded'):
            raise ValueError('Explicit non-forwarded client IP header required')
        self.origin,self.authority,self.secure=origin,parsed.netloc,parsed.scheme=='https'
        self.proxy_ip=str(ipaddress.ip_address(proxy_ip)) if proxy_ip else None
        self.client_ip_header=client_ip_header

    def check(self,scope,headers):
        forwarded=[key for key in headers if key.lower().startswith('x-forwarded-') or key.lower()=='forwarded']
        real_ips=headers.get_all(self.client_ip_header,[])
        if self.secure:
            peer=(scope.get('client') or ('',0))[0]
            if peer!=self.proxy_ip or headers.get_all('X-Forwarded-Proto',[])!=['https']:
                return False
            if any(name.lower() not in ('x-forwarded-proto',) for name in forwarded):return False
            if len(real_ips)>1:return False
            if len(real_ips)==1:
                try:ipaddress.ip_address(real_ips[0].strip())
                except ValueError:return False
        elif forwarded or real_ips:return False
        return True

    def client_ip(self,scope,headers):
        peer=(scope.get('client') or ('127.0.0.1',0))[0]
        if self.secure and peer==self.proxy_ip:
            real_ips=headers.get_all(self.client_ip_header,[])
            if len(real_ips)==1:
                return str(ipaddress.ip_address(real_ips[0].strip()))
        return peer


class Bridge(Handler):
    def send_response(self,status,message=None):self.status=status
    def send_header(self,name,value):self.output_headers.append((name.lower().encode('ascii'),value.encode('latin-1')))
    def end_headers(self):pass


class ASGIApplication:
    def __init__(self,config,policy):
        self.app=Application(config)
        self.policy=policy

    async def __call__(self,scope,receive,send):
        if scope['type']!='http':return
        headers=Message()
        for name,value in scope.get('headers',[]):headers[name.decode('latin-1')]=value.decode('latin-1')
        async def reject(status,code):
            raw=json.dumps({'error':code}).encode()
            resp_headers=[(b'content-type',b'application/json'),(b'cache-control',b'no-store')]
            resp_headers.extend((k.lower().encode('ascii'),v.encode('latin-1')) for k,v in security_headers(self.policy.secure))
            await send({'type':'http.response.start','status':status,'headers':resp_headers})
            await send({'type':'http.response.body','body':raw})
        raw_target=scope.get('raw_path',scope.get('path','/').encode())
        probe=(scope.get('client') or ('',0))[0]=='127.0.0.1' and headers.get_all('Host',[])==['127.0.0.1:8174'] and scope['method']=='GET' and raw_target in (b'/live',b'/ready') and not scope.get('query_string') and not any(k.lower().startswith('x-forwarded-') or k.lower()=='forwarded' or k.lower()==self.policy.client_ip_header.lower() for k in headers)
        if not probe and not self.policy.check(scope,headers):await reject(403,'proxy_refused');return
        authority='127.0.0.1:8174' if probe else self.policy.authority
        if headers.get_all('Host',[])!=[authority]:await reject(421,'unexpected_host');return
        body=bytearray()
        try:
            while True:
                event=await asyncio.wait_for(receive(),timeout=10)
                if event['type']=='http.disconnect':return
                body.extend(event.get('body',b''))
                if len(body)>MAX_BODY:await reject(413,'body_too_large');return
                if not event.get('more_body'):break
        except asyncio.TimeoutError:await reject(408,'request_timeout');return
        lengths=headers.get_all('Content-Length',[])
        if headers.get('Transfer-Encoding') or len(lengths)>1 or (lengths and (not lengths[0].isdecimal() or int(lengths[0])!=len(body))) or (body and not lengths):
            await reject(400,'invalid_body_framing');return
        raw_path=scope.get('raw_path',scope.get('path','/').encode()).decode('ascii','replace')
        query=scope.get('query_string',b'').decode('ascii','replace')
        target=raw_path+('?' + query if query else '')
        handler=object.__new__(Bridge)
        handler.command=scope['method'];handler.requestline=handler.command+' '+target+' HTTP/1.1'
        handler.request_version='HTTP/1.1';handler.headers=headers
        handler.rfile=io.BytesIO(body);handler.wfile=io.BytesIO();handler.output_headers=[]
        peer_port=(scope.get('client') or ('127.0.0.1',0))[1]
        client_ip='127.0.0.1' if probe else self.policy.client_ip(scope,headers)
        handler.client_address=(client_ip,peer_port)
        handler.server=SimpleNamespace(app=self.app,authority=authority,origin=self.policy.origin)
        await asyncio.to_thread(handler.dispatch)
        await send({'type':'http.response.start','status':handler.status,'headers':handler.output_headers})
        await send({'type':'http.response.body','body':handler.wfile.getvalue()})


def create_app():
    config=Config.from_env()
    origin=config.public_origin or 'http://127.0.0.1:8174'
    proxy=config.trusted_proxy or None
    return ASGIApplication(config,ProxyPolicy(origin,proxy))


def main():
    import uvicorn
    uvicorn.run(create_app(),host='127.0.0.1',port=8174,workers=1,proxy_headers=False,
                access_log=False,log_level='warning',timeout_keep_alive=5,limit_concurrency=32,
                server_header=False,date_header=False,lifespan='off')


if __name__=='__main__':main()
