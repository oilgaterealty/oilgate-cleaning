"""Disabled-by-default provider-neutral delivery and durable outbox.

No worker is automatically started. No SMTP host/inbox is supplied or inferred.
SMTP is not exactly-once: an uncertain DATA outcome requires manual review.
"""
from dataclasses import dataclass
from email.message import EmailMessage
import re
import smtplib
import ssl
import time


@dataclass(frozen=True)
class DeliveryResult:
    status:str  # sent / retry / unknown / dead
    code:str


class SMTPTransport:
    def __init__(self,*,host='',port=0,tls='',sender='',recipient='',username='',password='',enabled=False):
        if not enabled or not host or not 1<=port<=65535 or tls not in ('ssl','starttls'):
            raise ValueError('Approved SMTP configuration is absent or disabled')
        pattern=r'[A-Za-z0-9.!#$%&\x27*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+'
        if not re.fullmatch(pattern,sender) or not re.fullmatch(pattern,recipient) or any(c in host for c in '\r\n /'):
            raise ValueError('Approved exact SMTP addresses/host required')
        if bool(username)!=bool(password):raise ValueError('Incomplete SMTP credentials')
        self.host,self.port,self.tls,self.sender,self.recipient=host,port,tls,sender,recipient
        self.username,self.password=username,password

    def send(self,event):
        # No customer content/recipient is taken from an HTTP request.
        message=EmailMessage()
        message['From']=self.sender;message['To']=self.recipient
        message['Subject']='Oilgate Cleaning inquiry awaiting review'
        message['Message-ID']='<cleaning-inquiry-'+event['inquiry_id']+'@'+self.sender.split('@')[1]+'>'
        message.set_content('An inquiry is awaiting authorized review. Reference: '+event['inquiry_id']+'\nNo booking has been confirmed.')
        connection=None;data_started=False
        try:
            context=ssl.create_default_context()
            connection=smtplib.SMTP_SSL(self.host,self.port,timeout=10,context=context) if self.tls=='ssl' else smtplib.SMTP(self.host,self.port,timeout=10)
            connection.ehlo()
            if self.tls=='starttls':connection.starttls(context=context);connection.ehlo()
            if self.username:connection.login(self.username,self.password)
            code,_=connection.mail(self.sender)
            if code>=400:return DeliveryResult('retry' if code<500 else 'dead','smtp_envelope_refused')
            code,_=connection.rcpt(self.recipient)
            if code>=400:return DeliveryResult('retry' if code<500 else 'dead','smtp_recipient_refused')
            data_started=True
            code,_=connection.data(message.as_bytes())
            return DeliveryResult('sent','smtp_accepted') if code==250 else DeliveryResult('retry' if code<500 else 'dead','smtp_data_refused')
        except smtplib.SMTPDataError as exc:
            return DeliveryResult('retry' if exc.smtp_code<500 else 'dead','smtp_data_refused')
        except smtplib.SMTPResponseException as exc:
            return DeliveryResult('retry' if exc.smtp_code<500 else 'dead','smtp_refused')
        except (OSError,smtplib.SMTPException):
            return DeliveryResult('unknown' if data_started else 'retry','smtp_outcome_unknown' if data_started else 'smtp_unavailable')
        finally:
            if connection:
                # DATA acceptance is already known; QUIT failure must not schedule a resend.
                try:connection.close()
                except (OSError,smtplib.SMTPException):pass


class Outbox:
    def __init__(self,repository):self.repository=repository

    def process_one(self,transport,clock=None):
        stamp=time.time() if clock is None else clock
        with self.repository.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            # A worker may have died after remote acceptance. Never blindly retry it.
            db.execute("UPDATE outbox SET status='unknown',last_code='expired_lease_unknown' WHERE status='inflight' AND lease_until<=?",(stamp,))
            row=db.execute("SELECT * FROM outbox WHERE status IN ('pending','retry') AND next_attempt<=? ORDER BY created_at LIMIT 1",(stamp,)).fetchone()
            if not row:return None
            event=dict(row)
            db.execute("UPDATE outbox SET status='inflight',attempts=attempts+1,lease_until=? WHERE id=?",(stamp+60,event['id']))
        try:result=transport.send(event)
        except Exception:result=DeliveryResult('unknown','transport_outcome_unknown')
        if not isinstance(result,DeliveryResult) or result.status not in ('sent','retry','unknown','dead'):
            result=DeliveryResult('unknown','invalid_transport_result')
        attempts=event['attempts']+1
        status='dead' if result.status=='retry' and attempts>=5 else result.status
        with self.repository.connect() as db:
            db.execute('UPDATE outbox SET status=?,next_attempt=?,lease_until=0,last_code=? WHERE id=? AND status=\'inflight\'',
                       (status,stamp+min(3600,30*2**attempts),result.code,event['id']))
        return DeliveryResult(status,result.code)


class SharedOutbox:
    """NEW unapplied RPC contract; uses approved manager identity, never service role.

    No automatic runner. Completion uncertainty leaves a lease that expires to
    unknown; it is never automatically sent again.
    """
    def __init__(self,repository):self.repository=repository

    def process_one(self,transport):
        event=self.repository.rpc('cleaning_outbox_v1',{'p_workspace':self.repository.workspace,'p_action':'claim'})
        if event is None:return None
        if not isinstance(event,dict) or not all(isinstance(event.get(k),str) for k in ('id','inquiry_id','lease_id')):
            raise ValueError('Invalid shared outbox contract')
        try:result=transport.send(event)
        except Exception:result=DeliveryResult('unknown','transport_outcome_unknown')
        if not isinstance(result,DeliveryResult) or result.status not in ('sent','retry','unknown','dead'):
            result=DeliveryResult('unknown','invalid_transport_result')
        self.repository.rpc('cleaning_outbox_v1',{'p_workspace':self.repository.workspace,'p_action':'complete',
            'p_id':event['id'],'p_lease':event['lease_id'],'p_status':result.status,'p_code':result.code})
        return result
