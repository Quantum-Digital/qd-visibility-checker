"""Staff-authorised baseline backup delivery. No credentials in browser storage."""
import json
import os
import re
import hmac
from urllib.parse import urlsplit
from uuid import UUID
from itsdangerous import URLSafeTimedSerializer, BadData
import requests

MAX_BACKUP_BYTES = 800_000
MAX_TOKEN_BYTES = 1_400_000
PURPOSES = {'Editor 2.0 migration','Performance optimisation','Website redesign','SEO improvement','Ongoing review'}

def configured():
    return (len(os.getenv('QD_BACKUP_STAFF_KEY','')) >= 24
            and len(os.getenv('QD_BACKUP_WEBHOOK_SECRET','')) >= 32
            and bool(re.fullmatch(r'https://script\.google\.com/macros/s/[A-Za-z0-9_-]+/exec',os.getenv('QD_BACKUP_WEBHOOK_URL',''))))

def authorised(key):
    return configured() and isinstance(key,str) and hmac.compare_digest(key.encode(),os.environ['QD_BACKUP_STAFF_KEY'].encode())

def clean_url(value):
    try:
        u=urlsplit(value)
        return u.scheme in ('http','https') and bool(u.hostname) and not (u.username or u.password or u.query or u.fragment)
    except (TypeError, ValueError):
        return False

def project_metadata(value):
    if not isinstance(value,dict):
        raise ValueError('Invalid backup project.')
    try:
        ident=str(UUID(value.get('id','')))
    except (ValueError,TypeError,AttributeError):
        raise ValueError('Invalid project identifier.')
    client=value.get('client')
    purpose=value.get('purpose')
    if not isinstance(client,str) or not 1<=len(client.strip())<=120 or not isinstance(purpose,str) or purpose not in PURPOSES:
        raise ValueError('Invalid backup project details.')
    return {'id':ident,'client':client.strip(),'purpose':purpose}

def serializer():
    return URLSafeTimedSerializer(os.environ['QD_BACKUP_WEBHOOK_SECRET'],salt='qd-baseline-v1')

def issue_token(meta,site,result):
    if not clean_url(site) or not clean_url(result.get('url')) or any(not clean_url(c.get('url')) or (c.get('final_url') and not clean_url(c['final_url'])) for c in result['coverage']):
        raise ValueError('Cloud backups require public URLs without credentials, query strings or fragments.')
    project={**meta,'site':site,'snapshots':[result],'work':'','remaining':'','qa':[]}
    backup={'version':1,'project':project}
    if len(json.dumps(backup,ensure_ascii=False).encode())>MAX_BACKUP_BYTES:
        raise ValueError('Cloud backup exceeds the size limit. Export it manually.')
    return serializer().dumps(backup)

def deliver(token):
    if not configured():
        return {'email':'not_configured','drive':'not_configured'}
    if not isinstance(token,str) or len(token)>MAX_TOKEN_BYTES:
        raise ValueError('Invalid backup token.')
    try:
        backup=serializer().loads(token,max_age=900)
    except BadData:
        raise ValueError('Backup authorisation expired or invalid. Export the local backup manually.')
    try:
        response=requests.post(os.environ['QD_BACKUP_WEBHOOK_URL'],json={
            'secret':os.environ['QD_BACKUP_WEBHOOK_SECRET'],'backup':backup
        },timeout=(5,20),allow_redirects=False)
        if response.status_code in (301,302,303):
            location=response.headers.get('Location','')
            u=urlsplit(location)
            if u.scheme!='https' or u.netloc!='script.googleusercontent.com':
                return {'email':'unknown','drive':'unknown'}
            response=requests.get(location,timeout=(5,10),allow_redirects=False)
        response.raise_for_status()
        result=response.json()
        states={'saved','sent','failed','unknown','not_configured','not_attempted'}
        return {k:result.get(k) if result.get(k) in states else 'unknown' for k in ('email','drive')}
    except (requests.RequestException,ValueError,TypeError,AttributeError):
        return {'email':'unknown','drive':'unknown'}
