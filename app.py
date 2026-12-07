import os, re, json, socket, ssl, http.client, ipaddress, time, threading
from flask import redirect, session, abort
from google_auth_oauthlib.flow import Flow
import secrets
import hmac
from urllib.parse import urlsplit, urljoin, urlencode, quote
from datetime import date, timedelta, datetime
from zoneinfo import ZoneInfo
from flask import render_template_string
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, request, jsonify, send_from_directory
from bs4 import BeautifulSoup
import requests
app=Flask(__name__,static_folder='public',static_url_path='/static'); app.config['MAX_CONTENT_LENGTH']=4096
app.config.update(
    SECRET_KEY=os.getenv("FLASK_SECRET_KEY"),
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)
LIMIT=5; MAX_BYTES=1500000; slots=threading.BoundedSemaphore(2); lock=threading.Lock(); hits=defaultdict(deque)
UA='QuantumDigitalVisibilityChecker/1.0'
def normal(raw):
    raw=raw.strip(); raw=raw if '://' in raw else 'https://'+raw
    p=urlsplit(raw)
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password or p.port not in (None,80 if p.scheme=='http' else 443): raise ValueError('Enter a public HTTP or HTTPS website address without credentials or custom ports.')
    return p._replace(fragment='').geturl()
def public_ips(host,port):
    ips=list(dict.fromkeys(x[4][0] for x in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)))
    if not ips or any(not ipaddress.ip_address(i).is_global or ipaddress.ip_address(i).is_multicast for i in ips): raise ValueError('Only public internet websites can be assessed.')
    return ips
def fetch(url):
    for _ in range(5):
        url=normal(url); p=urlsplit(url); port=443 if p.scheme=='https' else 80; ips=public_ips(p.hostname,port)
        c=http.client.HTTPConnection(p.hostname,port,timeout=5)
        sock=socket.create_connection((ips[0],port),timeout=5)
        try:
            if p.scheme=='https': sock=ssl.create_default_context().wrap_socket(sock,server_hostname=p.hostname)
            c.sock=sock; c.request('GET', (p.path or '/')+('?' + p.query if p.query else ''),headers={'User-Agent':UA,'Accept-Encoding':'identity','Accept':'text/html,application/xml,text/plain,*/*;q=0.1'})
            r=c.getresponse(); h={k.lower():v for k,v in r.getheaders()}; status=r.status
            if status in (301,302,303,307,308) and h.get('location'):
                url=urljoin(url,h['location']); continue
            data=r.read(MAX_BYTES+1)
            if len(data)>MAX_BYTES: raise ValueError('Response exceeds audit size limit.')
            return url,status,h,data.decode('utf-8',errors='replace')
        finally: c.close(); sock.close()
    raise ValueError('Too many redirects.')
def safe(url):
    try: return fetch(url)
    except Exception: return None
def origin(u):
    p=urlsplit(u); return p.scheme+'://'+p.netloc
def same(a,b): return urlsplit(a).hostname==urlsplit(b).hostname
def inspect(raw):
    start=time.monotonic(); url,status,h,html=fetch(normal(raw)); soup=BeautifulSoup(html,'html.parser'); findings=[]; pages=[]
    if 'html' not in h.get('content-type','').lower(): raise ValueError('The address did not return an HTML page.')
    def add(id,cat,name,ok,evidence,fix,priority='Medium'):
        findings.append(dict(id=id,category=cat,name=name,status='Not verified' if ok is None else 'Pass' if ok else 'Review',evidence=str(evidence),recommendation=fix,priority=priority))
    add('1.01','Technical','HTTP availability',200<=status<300,f'HTTP {status} at {url}','Resolve HTTP errors.','Critical')
    add('18.01','Security','HTTPS',url.startswith('https://'),url,'Use HTTPS with a valid certificate.','High')
    base=origin(url); robots=safe(base+'/robots.txt'); sitemap=safe(base+'/sitemap.xml')
    add('1.02','Technical','Robots.txt',None if robots is None else robots[1]==200 and '<html' not in robots[3].lower(), 'Unavailable' if robots is None else f'HTTP {robots[1]}','Provide a valid robots.txt where useful.')
    # Do not crawl secondary pages unless robots rules are readable or explicitly absent.
    import urllib.robotparser
    rp=urllib.robotparser.RobotFileParser(); can_sample=False
    if robots and robots[1]==200 and '<html' not in robots[3].lower(): rp.parse(robots[3].splitlines()); can_sample=True; allowed=rp.can_fetch('Googlebot',url); add('1.03','Technical','Googlebot robots rules',allowed,'Parsed robots.txt for requested page (basic parser).','Review unintended Googlebot restrictions.','Critical')
    elif robots and robots[1] in (404,410): rp.allow_all=True; can_sample=True; add('1.03','Technical','Googlebot robots rules',True,'No robots.txt found (404/410).','Check intended access.')
    else: add('1.03','Technical','Googlebot robots rules',None,'Rules could not be verified.','Check robots.txt manually.','Critical')
    add('1.04','Technical','XML sitemap',None if sitemap is None else sitemap[1]==200 and bool(re.search(r'<(?:\w+:)?(?:urlset|sitemapindex)\b',sitemap[3],re.I)), 'Unavailable' if sitemap is None else f'HTTP {sitemap[1]} at /sitemap.xml (other locations possible)','Check sitemap location and submit valid sitemap.')
    candidates=[]
    for a in soup.select('a[href]'):
        try:
            u=normal(urljoin(url,a['href'])); p=urlsplit(u)
            if same(url,u) and not p.query and not re.search(r'\.(pdf|jpg|png|zip|svg|docx|webp|mp4)$',p.path,re.I) and u.rstrip('/')!=url.rstrip('/') and u not in candidates and not re.search(r'logout|delete|unsubscribe|checkout|cart|admin|login',p.path,re.I): candidates.append(u)
        except Exception: pass
    records=[(url,status,h,html)]
    if can_sample:
        for u in candidates:
            if len(records)>=LIMIT or time.monotonic()-start>22: break
            if rp.can_fetch(UA,u):
                item=safe(u)
                if item and same(url,item[0]) and 'html' in item[2].get('content-type','').lower(): records.append(item)
    for u,st,headers,body in records:
        s=BeautifulSoup(body,'html.parser'); title=s.title.get_text(' ',strip=True) if s.title else ''; desc=s.select_one('meta[name="description" i]'); desc=desc.get('content','').strip() if desc else ''; directives=' '.join(m.get('content','') for m in s.select('meta[name="robots" i],meta[name="googlebot" i]'))+' '+headers.get('x-robots-tag',''); noindex=bool(re.search(r'\b(noindex|none)\b',directives,re.I)); canonical=s.select_one('link[rel="canonical"]'); canon=canonical.get('href','') if canonical else ''; headings=[x.get_text(' ',strip=True) for x in s.select('h1')]; imgs=s.select('img'); missing=sum(not x.has_attr('alt') for x in imgs); schema=s.select('script[type="application/ld+json"]'); invalid=0
        for block in schema:
            try: json.loads(block.get_text())
            except Exception: invalid+=1
        text=s.get_text(' ',strip=True); pages.append(dict(url=u,status=st,title=title,description=desc,headings=headings,noindex=noindex,canonical=canon,images=len(imgs),missing_alt=missing,schema=len(schema),invalid_schema=invalid,viewport=bool(s.select_one('meta[name="viewport" i]')),words=len(text.split()),nosnippet=bool(re.search(r'\b(nosnippet|none)\b',directives,re.I)),mixed=bool(s.select('[src^="http://"]'))))
    def check(id,cat,name,pred,fix,priority='Medium'):
        bad=[p['url'] for p in pages if not pred(p)]; add(id,cat,name,not bad,f'{len(pages)-len(bad)}/{len(pages)} sampled pages meet check'+ ('; review: '+', '.join(bad) if bad else ''),fix,priority)
    check('2.02','Technical','Indexing directives',lambda p:not p['noindex'],'Verify that noindex is intentional on affected pages.','Critical')
    check('2.04','Technical','Canonical declaration',lambda p:bool(p['canonical']),'Review preferred URL declarations.','High')
    check('4.01','On-page','Page title',lambda p:bool(p['title']),'Add descriptive unique titles.','High')
    check('4.03','On-page','Meta description',lambda p:bool(p['description']),'Write useful page-specific descriptions.')
    check('4.04','On-page','Primary heading',lambda p:any(p['headings']),'Provide a clear primary heading.','High')
    check('4.08','Media','Image alt attributes',lambda p:p['missing_alt']==0,'Add meaningful alt text to informative images; decorative images may use empty alt.')
    check('13.01','Mobile','Viewport declaration',lambda p:p['viewport'],'Configure mobile viewport; visual responsiveness still requires testing.','High')
    check('14.01','Structured data','JSON-LD presence',lambda p:p['schema']>0,'Consider relevant structured data where applicable.')
    check('14.02','Structured data','JSON-LD syntax',lambda p:p['invalid_schema']==0,'Correct invalid JSON-LD; syntax does not establish rich result eligibility.')
    check('17.02','AI readiness','Snippet directives',lambda p:not p['nosnippet'],'Review intentional snippet restrictions.','High')
    check('18.02','Security','Insecure resource references',lambda p:not p['mixed'],'Replace insecure resource URLs on HTTPS pages.')
    check('1.08','Technical','Sampled HTTP status',lambda p:200<=p['status']<300,'Resolve errors on important pages.','High')
    for key,id,name in [('title','4.01b','Duplicate sampled titles'),('description','4.03b','Duplicate sampled descriptions')]:
        vals=[p[key].casefold() for p in pages if p[key]]; add(id,'On-page',name,None if len(vals)<2 else len(vals)==len(set(vals)),f'{len(vals)} populated values; {len(set(vals))} unique','Review duplicate metadata.')
    add('3.02','Architecture','Discoverable internal links',bool(candidates),f'{len(candidates)} distinct candidate links from entry page','Link important services from clear navigation.','High')
    add('8.03','Trust','Contact links',bool(soup.select('a[href^="tel:"],a[href^="mailto:"]')) or any('contact' in a['href'].lower() for a in soup.select('a[href]')),'Contact link pattern on entry page','Make contact details easy to locate.')
    for id,cat,name in [('2.01','Technical','Actual Google indexing'),('7.04','Trust','First-hand expertise'),('9.03','Authority','Backlink quality'),('11.01','Local','Google Business Profile verification'),('19.01','Visibility','Google impressions'),('17.09','AI readiness','AI Overview citations'),('21.05','Medical','Clinical accuracy')]: add(id,cat,name,None,'Requires authorised data or expert assessment.','Request comprehensive audit.','High')
    return dict(url=url,pages=pages,findings=findings,scope='Static HTML sample only; no JavaScript rendering or actual Google ranking measurement.')
@app.after_request
def headers(r):
    r.headers['X-Content-Type-Options']='nosniff'; r.headers['Referrer-Policy']='no-referrer'; r.headers.setdefault('Content-Security-Policy',"frame-ancestors 'self' https://quantumdigital.com.au https://www.quantumdigital.com.au; default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'"); return r
@app.get('/')
def home(): return send_from_directory('public','index.html')
@app.post('/api/audit')
def audit():
    key=request.remote_addr; now=time.monotonic()
    with lock:
        for k in list(hits):
            while hits[k] and now-hits[k][0]>3600: hits[k].popleft()
            if not hits[k]: del hits[k]
        if len(hits[key])>=5: return jsonify(error='Hourly audit limit reached.'),429
        hits[key].append(now)
    if not slots.acquire(False): return jsonify(error='Audit capacity is busy. Try again shortly.'),429
    try:
        raw=(request.get_json(silent=True) or {}).get('url',''); result=inspect(raw)
        if os.getenv('PAGESPEED_API_KEY'):
            try:
                data=requests.get('https://www.googleapis.com/pagespeedonline/v5/runPagespeed',params={'url':result['url'],'strategy':'mobile','key':os.environ['PAGESPEED_API_KEY']},timeout=35).json(); score=data['lighthouseResult']['categories']['performance']['score']; result['performance']=round(score*100)
            except Exception: result['performance']=None
        return jsonify(result)
    except ValueError as e: return jsonify(error=str(e)),400
    except Exception: return jsonify(error='Unable to retrieve this website. Check the address or try another public site.'),502
    finally: slots.release()

# Short-lived, server-side credentials. Single-worker deployment only.
gsc_sessions = {}
gsc_lock = threading.Lock()
def gsc_prune():
    now = time.monotonic()
    for k in list(gsc_sessions):
        if gsc_sessions[k]["expires"] <= now:
            del gsc_sessions[k]
def gsc_disconnect():
    sid = session.pop("gsc_sid", None)
    with gsc_lock:
        gsc_prune()
        gsc_sessions.pop(sid, None)
def gsc_current():
    with gsc_lock:
        gsc_prune()
        return gsc_sessions.get(session.get("gsc_sid"))
@app.after_request
def private_headers(response):
    if request.path.startswith(("/oauth/", "/advanced", "/api/gsc/")):
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Content-Security-Policy"] = "frame-ancestors 'none'; default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'"
    return response

GOOGLE_SCOPES = [
    "https://www.googleapis.com/auth/webmasters.readonly"
]

def create_google_flow(state=None, verifier=None):

    config = {
        "web": {
            "client_id": os.environ["GOOGLE_CLIENT_ID"],
            "client_secret": os.environ["GOOGLE_CLIENT_SECRET"],
            "auth_uri":
                "https://accounts.google.com/o/oauth2/auth",
            "token_uri":
                "https://oauth2.googleapis.com/token",
            "redirect_uris": [
                os.environ["GOOGLE_REDIRECT_URI"]
            ]
        }
    }

    flow = Flow.from_client_config(
        config,
        scopes=GOOGLE_SCOPES,
        state=state,
        code_verifier=verifier,
        autogenerate_code_verifier=False
    )

    flow.redirect_uri = os.environ["GOOGLE_REDIRECT_URI"]
    return flow
    
@app.get("/oauth/login")
def google_oauth_login():

    if not app.secret_key:
        abort(503, "OAuth session configuration missing.")

    gsc_disconnect()
    state = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)

    flow = create_google_flow(
        state=state,
        verifier=verifier
    )

    authorization_url, state = flow.authorization_url(
        access_type="online",
        prompt="select_account",
        state=state,
        code_challenge_method="S256"
    )

    session["oauth_state"] = state
    session["oauth_verifier"] = verifier

    response = redirect(authorization_url)
    response.headers["Cache-Control"] = "no-store"
    return response

@app.get("/oauth/callback")
def google_oauth_callback():

    expected_state = session.pop("oauth_state", None)
    verifier = session.pop("oauth_verifier", None)
    returned_state = request.args.get("state", "")

    if (
        not expected_state
        or not verifier
        or not hmac.compare_digest(
            expected_state, returned_state
        )
    ):
        abort(400, "Invalid OAuth session. Restart login.")

    if request.args.get("error"):
        return "Google authorisation was declined.", 400

    code = request.args.get("code")

    if not code:
        return "Authorisation code missing.", 400

    try:
        flow = create_google_flow(
            state=expected_state,
            verifier=verifier
        )

        flow.fetch_token(code=code)

        credentials = flow.credentials

        result = requests.get(
            "https://www.googleapis.com/webmasters/v3/sites",
            headers={
                "Authorization":
                    f"Bearer {credentials.token}"
            },
            timeout=20
        )

        result.raise_for_status()

        properties = [p for p in result.json().get("siteEntry", [])
                      if p.get("permissionLevel") in ("siteOwner", "siteFullUser", "siteRestrictedUser")]
        sid = secrets.token_urlsafe(32)
        lifetime = 3300
        if credentials.expiry:
            expiry = credentials.expiry
            from datetime import timezone
            if expiry.tzinfo is None:
                expiry = expiry.replace(tzinfo=timezone.utc)
            lifetime = min(lifetime, max(0, (expiry-datetime.now(timezone.utc)).total_seconds()-30))
        if lifetime <= 0:
            return "Google session expired. Restart login.", 401
        with gsc_lock:
            gsc_prune()
            if len(gsc_sessions) >= 100:
                return "Connection capacity reached. Try again later.", 503
            gsc_sessions[sid] = {"token": credentials.token, "properties": properties,
                                 "expires": time.monotonic()+lifetime, "csrf": secrets.token_urlsafe(32),
                                 "last_report": 0}
        session["gsc_sid"] = sid
        return redirect("/advanced")

    except Exception:
        return jsonify({
            "connected": False,
            "message":
                "Google connection failed. Restart login."
        }), 502
@app.get("/advanced")
def advanced():
    if not gsc_current():
        return redirect("/oauth/login")
    return send_from_directory("public", "advanced.html")

@app.get("/api/gsc/properties")
def gsc_properties():
    entry = gsc_current()
    if not entry:
        return jsonify(error="Session expired. Connect to Google again."), 401
    return jsonify(properties=entry["properties"], csrf=entry["csrf"])

def gsc_authorised():
    entry = gsc_current()
    if not entry:
        return None, (jsonify(error="Session expired. Connect to Google again."), 401)
    if not hmac.compare_digest(entry["csrf"], request.headers.get("X-CSRF-Token", "")):
        return None, (jsonify(error="Invalid request. Reload the dashboard."), 403)
    return entry, None

@app.post("/api/gsc/disconnect")
def disconnect():
    entry, error = gsc_authorised()
    if error is not None:
        return error
    gsc_disconnect()
    return jsonify(disconnected=True)

@app.post("/api/gsc/report")
def gsc_report():
    entry, error = gsc_authorised()
    if error is not None:
        return error
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(error="Invalid report request."), 400
    site, days, device = payload.get("site"), payload.get("days"), payload.get("device")
    if not isinstance(site, str) or site not in {p["siteUrl"] for p in entry["properties"]}:
        return jsonify(error="Select an authorised property."), 403
    if type(days) is not int or days not in (28,90,180,365,480) or device not in ("all","MOBILE","DESKTOP","TABLET"):
        return jsonify(error="Invalid reporting period or device."), 400
    with gsc_lock:
        now = time.monotonic()
        if entry["last_report"] and now-entry["last_report"] < 15:
            return jsonify(error="Please allow 15 seconds between reports."), 429
        entry["last_report"] = now
    end = datetime.now(ZoneInfo("America/Los_Angeles")).date()-timedelta(days=3)
    start = end-timedelta(days=days-1)
    endpoint = "https://www.googleapis.com/webmasters/v3/sites/"+quote(site,safe="")+"/searchAnalytics/query"
    def query(first,last,dimensions,limit):
        body = {"startDate":first.isoformat(),"endDate":last.isoformat(),"type":"web",
                "dataState":"final","dimensions":dimensions,"rowLimit":limit}
        if device != "all":
            body["dimensionFilterGroups"]=[{"filters":[{"dimension":"device","operator":"equals","expression":device}]}]
        response = requests.post(endpoint,json=body,headers={"Authorization":"Bearer "+entry["token"]},timeout=15)
        response.raise_for_status()
        return response.json().get("rows",[])
    try:
        totals = query(start,end,[],1)
        daily = query(start,end,["date"],500)
        keywords = query(start,end,["query"],100)
        pages = query(start,end,["page"],100)
        # Google retains about 16 months: do not compare periods beyond a conservative 480-day window.
        previous = query(start-timedelta(days=days),start-timedelta(days=1),[],1) if days*2<=480 else None
        devices = query(start,end,["device"],3) if device=="all" else None
        return jsonify(site=site,start=start.isoformat(),end=end.isoformat(),totals=totals[0] if totals else None,
                       previous=previous[0] if previous else None, daily=daily,keywords=keywords,pages=pages,devices=devices)
    except requests.HTTPError as exc:
        status=exc.response.status_code if exc.response is not None else 502
        if status==401:
            gsc_disconnect()
            return jsonify(error="Google session expired. Connect again."),401
        if status==403:
            return jsonify(error="Google denied access to this property."),403
        if status==429:
            return jsonify(error="Google API quota reached. Try again later."),429
        return jsonify(error="Google Search Console could not complete the report."),502
    except (requests.RequestException, ValueError):
        return jsonify(error="Google Search Console request failed. Try again."),502

if __name__=='__main__': app.run(port=8000)
