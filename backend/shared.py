"""NEW Cleaning v1 PostgREST contract, not an existing deployed platform API.

Requires explicit approved schema exposure/migration and scoped membership/RLS.
No service-role key, staff fallback, inferred tenant or public PII read is used.
"""
import json
from urllib import request,error,parse


class SharedError(Exception):
    def __init__(self,status=503,code='shared_repository_unavailable'):
        self.status,self.code=status,code


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None


class SharedRepository:
    def __init__(self,origin,key,workspace,token=None):
        self.origin,self.key,self.workspace,self.token=origin,key,workspace,token
        self.opener=request.build_opener(request.ProxyHandler({}),NoRedirect())

    def for_token(self,token):
        return SharedRepository(self.origin,self.key,self.workspace,token)

    def rpc(self,name,payload,private=True):
        if private and not self.token:raise SharedError(401,'identity_required')
        headers={'apikey':self.key,'Content-Type':'application/json','Accept':'application/json',
                 'Content-Profile':'cleaning_api','Accept-Profile':'cleaning_api'}
        if private:headers['Authorization']='Bearer '+self.token
        req=request.Request(self.origin+'/rest/v1/rpc/'+name,data=json.dumps(payload).encode(),headers=headers,method='POST')
        try:
            with self.opener.open(req,timeout=5) as response:
                raw=response.read(1048577)
            if len(raw)>1048576:raise ValueError('response too large')
            return json.loads(raw)
        except error.HTTPError as exc:
            # Never relay database/provider messages or payloads to a browser/log.
            status=exc.code if exc.code in (400,401,403,404,409,422,429) else 503
            raise SharedError(status,{401:'identity_refused',403:'shared_access_refused',404:'shared_contract_missing',409:'stale_or_conflicting_record'}.get(status,'shared_request_refused')) from None
        except (error.URLError,OSError,ValueError,TypeError):
            raise SharedError() from None

    def ready(self):
        result=self.rpc('cleaning_contract_v1',{},private=False)
        if result!={'contract':'cleaning_v1'}:raise SharedError(503,'shared_contract_mismatch')

    def intake_create(self,data,key):
        result=self.rpc('cleaning_intake_v1',{'p_workspace':self.workspace,'p_payload':data,'p_key':key},private=False)
        if not isinstance(result,dict) or set(result)!= {'id','created'} or not isinstance(result['id'],str) or type(result['created']) is not bool:
            raise SharedError(503,'shared_contract_mismatch')
        return result

    def command(self,action,resource,data=None,key=None,record_id=None,version=None):
        if resource not in ('inquiries','jobs','cleaners'):raise SharedError(400,'invalid_resource')
        return self.rpc('cleaning_command_v1',{'p_workspace':self.workspace,'p_action':action,'p_resource':resource,
                       'p_payload':data or {},'p_key':key,'p_id':record_id,'p_version':version})

    def rows(self,resource,user_id,role):
        result=self.command('list',resource)
        if not isinstance(result,list):raise SharedError(503,'shared_contract_mismatch')
        return result

    def create(self,resource,data,scope,key):
        result=self.command('create',resource,data,key)
        if not isinstance(result,dict) or set(result)!= {'record','created'} or not isinstance(result['record'],dict) or type(result['created']) is not bool:
            raise SharedError(503,'shared_contract_mismatch')
        return result['record'],result['created']

    def update(self,resource,record_id,changes,version,user_id,role):
        result=self.command('update',resource,changes,record_id=record_id,version=version)
        if not isinstance(result,dict):raise SharedError(503,'shared_contract_mismatch')
        return result
