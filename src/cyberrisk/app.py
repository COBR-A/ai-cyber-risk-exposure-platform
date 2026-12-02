"""Authenticated ingest, continuous dashboard, and evidence-based reporting."""
import os,json,sqlite3,threading,time,html,io
from contextlib import contextmanager
from pathlib import Path
from fastapi import FastAPI,HTTPException,Header,Depends
from fastapi.responses import HTMLResponse,StreamingResponse
from pydantic import BaseModel,Field
from cyberrisk.engine import utcnow,score,detect
from cyberrisk.intel import enrich
from cyberrisk.continuous import refresh_once, Scheduler
from cyberrisk.topology import potential_paths
from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors

DB=os.environ.get('CYBER_DB','runtime/cyberrisk_live.sqlite3')
TOKEN=os.environ.get('CYBER_TOKEN','')
app=FastAPI(title='Real-Time Cyber Risk Exposure Platform',version='2.0')
lock=threading.RLock()
@contextmanager
def connection():
    with lock:
        path=Path(DB);path.parent.mkdir(parents=True,exist_ok=True)
        db=sqlite3.connect(path,timeout=20);db.row_factory=sqlite3.Row
        try:yield db;db.commit()
        finally:db.close()

def init_db():
    with connection() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS assets(hostname TEXT PRIMARY KEY, payload TEXT NOT NULL, last_seen TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, hostname TEXT NOT NULL,event_key TEXT NOT NULL,source TEXT NOT NULL,observed_at TEXT,message TEXT,technique TEXT,confidence TEXT, received_at TEXT NOT NULL,UNIQUE(hostname,event_key));
        CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT,hostname TEXT NOT NULL,cve_id TEXT NOT NULL,verification TEXT NOT NULL,created_at TEXT NOT NULL, UNIQUE(hostname,cve_id));
        CREATE TABLE IF NOT EXISTS intelligence(cve_id TEXT PRIMARY KEY,payload TEXT NOT NULL,updated_at TEXT NOT NULL);''')
init_db()

def auth(authorization:str|None=Header(None)):
    import secrets
    if not TOKEN:raise HTTPException(503,'Set CYBER_TOKEN before starting the server')
    if not authorization or not secrets.compare_digest(authorization,'Bearer '+TOKEN):raise HTTPException(401,'Invalid bearer token')

class Event(BaseModel):
    event_key:str=Field(min_length=1,max_length=300)
    source:str=Field(min_length=1,max_length=100)
    event_id:str=''
    message:str=Field(default='',max_length=1500)
    observed_at:str=''
class Snapshot(BaseModel):
    hostname:str=Field(min_length=1,max_length=200)
    os:str='';os_version:str='';collected_at:str=''
    interfaces:list[dict]=Field(default_factory=list)
    listening_ports:list[dict]=Field(default_factory=list)
    software:list[dict]=Field(default_factory=list)
    criticality:int=Field(default=50,ge=0,le=100)
    internet_exposed:bool=False
    events:list[Event]=Field(default_factory=list,max_length=300)
class Finding(BaseModel):
    hostname:str;cve_id:str=Field(pattern=r'^CVE-\d{4}-\d{4,}$')
    verification:str=Field(default='manual-confirmed',pattern='^(manual-confirmed|scanner-confirmed|osv-version-matched)$')

@app.get('/health')
def health():return {'status':'ok','mode':'real-telemetry','at':utcnow(),'auth_configured':bool(TOKEN)}
@app.post('/api/ingest',dependencies=[Depends(auth)])
def ingest(s:Snapshot):
    payload=s.model_dump(exclude={'events'});added=0
    with connection() as db:
        db.execute('INSERT INTO assets VALUES(?,?,?) ON CONFLICT(hostname) DO UPDATE SET payload=excluded.payload,last_seen=excluded.last_seen',(s.hostname,json.dumps(payload),utcnow()))
        for event in s.events:
            rule=detect(event.model_dump())
            cur=db.execute('INSERT OR IGNORE INTO events(hostname,event_key,source,observed_at,message,technique,confidence,received_at) VALUES(?,?,?,?,?,?,?,?)',(s.hostname,event.event_key,event.source,event.observed_at,event.message,rule['technique'] if rule else None,rule['confidence'] if rule else None,utcnow()))
            added+=cur.rowcount
    return {'hostname':s.hostname,'events_accepted':added,'last_seen':utcnow()}
@app.post('/api/findings',dependencies=[Depends(auth)])
def finding(f:Finding):
    with connection() as db:
        if not db.execute('SELECT 1 FROM assets WHERE hostname=?',(f.hostname,)).fetchone():raise HTTPException(404,'Unknown enrolled asset')
        db.execute('INSERT INTO findings(hostname,cve_id,verification,created_at) VALUES(?,?,?,?) ON CONFLICT(hostname,cve_id) DO UPDATE SET verification=excluded.verification',(f.hostname,f.cve_id,f.verification,utcnow()))
    return {'status':'recorded','applicability':f.verification,'cve_id':f.cve_id}
@app.post('/api/intel/{cve_id}/refresh',dependencies=[Depends(auth)])
def refresh(cve_id:str):
    if not __import__('re').fullmatch(r'CVE-\d{4}-\d{4,}',cve_id):raise HTTPException(422,'Invalid CVE')
    try:data=enrich(cve_id)
    except Exception as e:raise HTTPException(502,f'Upstream threat intelligence unavailable: {type(e).__name__}')
    with connection() as db:db.execute('INSERT INTO intelligence VALUES(?,?,?) ON CONFLICT(cve_id) DO UPDATE SET payload=excluded.payload,updated_at=excluded.updated_at',(cve_id,json.dumps(data),utcnow()))
    return {'cve_id':cve_id,'cvss':data['cvss'],'epss':data['epss'],'kev':data['kev'],'updated_at':data['fetched_at']}

def build_summary():
    with connection() as db:
        assets=[dict(r) for r in db.execute('SELECT * FROM assets ORDER BY hostname')]
        events=[dict(r) for r in db.execute('SELECT * FROM events ORDER BY id DESC LIMIT 100')]
        findings=[dict(r) for r in db.execute('SELECT * FROM findings ORDER BY id DESC')]
        intel={r['cve_id']:json.loads(r['payload']) for r in db.execute('SELECT * FROM intelligence')}
    out=[]
    for f in findings:
        a=next((json.loads(x['payload']) for x in assets if x['hostname']==f['hostname']),None)
        if not a:continue
        i=intel.get(f['cve_id'],{})
        risk=score(a,i)
        out.append({**f,**risk,'cvss':i.get('cvss'),'epss':i.get('epss'),'kev':i.get('kev'),'intel_status':'enriched' if i else 'pending','description':i.get('description','')[:300]})
    return {'generated_at':utcnow(),'assets':[{'hostname':a['hostname'],'last_seen':a['last_seen'],**json.loads(a['payload'])} for a in assets], 'events':events,'findings':out,'counts':{'assets':len(assets),'events':len(events),'confirmed_findings':len(out),'high_risk_findings':sum(x['risk_level'] in ('HIGH','CRITICAL') and x['intel_status']=='enriched' for x in out)},'topology':potential_paths([{'hostname':a['hostname'],**json.loads(a['payload'])} for a in assets]),'notice':'Event technique labels are low-confidence rule candidates. CVE findings require independent verification; missing intel is not a low-risk assertion.'}
@app.get('/api/summary',dependencies=[Depends(auth)])
def summary():return build_summary()
@app.get('/api/report.pdf',dependencies=[Depends(auth)])
def report():
    s=build_summary();buf=io.BytesIO();doc=SimpleDocTemplate(buf);styles=getSampleStyleSheet()
    content=[Paragraph('Live Cyber Risk Exposure Report',styles['Title']),Paragraph('Generated '+s['generated_at'],styles['Normal']),Spacer(1,12)]
    for k,v in s['counts'].items():content.append(Paragraph(f'{k.replace("_"," ").title()}: {v}',styles['Normal']))
    content.append(Spacer(1,14));content.append(Paragraph('Verified vulnerability findings',styles['Heading2']))
    for f in s['findings']:
        content.append(Paragraph(html.escape(f"{f['hostname']} - {f['cve_id']} - {f['risk_level']} ({f['risk_score']}) - {f['intel_status']}"),styles['Normal']))
        content.append(Paragraph(html.escape(f['recommendation']),styles['Normal']))
    content.append(Spacer(1,12));content.append(Paragraph('Recent security observations (not proof of compromise)',styles['Heading2']))
    for e in s['events'][:30]:content.append(Paragraph(html.escape(f"{e['hostname']} {e['source']} {e['technique'] or 'unmapped'}: {e['message'][:150]}"),styles['Normal']))
    content.append(Spacer(1,12));content.append(Paragraph(html.escape(s['notice']),styles['Normal']))
    doc.build(content);buf.seek(0)
    return StreamingResponse(buf,media_type='application/pdf',headers={'Content-Disposition':'attachment; filename=cyber-risk-live-report.pdf'})
@app.get('/',response_class=HTMLResponse)
def home():
    return '''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Cyber Risk Live</title><style>body{background:#101827;color:#e8eef8;font:15px system-ui;margin:2rem auto;max-width:1150px;padding:0 1rem}input,button{padding:.7rem;border-radius:6px;border:0;margin:.2rem}button{background:#2c8aff;color:white;cursor:pointer}section{background:#1c293c;padding:1rem;margin:1rem 0;border-radius:10px;overflow:auto}table{width:100%;border-collapse:collapse}td,th{padding:.6rem;border-bottom:1px solid #3b4a60;text-align:left}small{color:#aabbd0} .stat{font-size:1.7rem}</style></head><body><h1>Cyber Risk Exposure — Live</h1><small>Evidence-based monitoring · Refreshes every 10 seconds · No simulated incidents</small><section><label>Server access token <input id="token" type="password" placeholder="CYBER_TOKEN"></label><button onclick="load()">Connect</button><button onclick="pdf()">Download PDF</button><span id="status"></span></section><div id="data"></div><script>
const esc=x=>String(x??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function req(url){let r=await fetch(url,{headers:{Authorization:'Bearer '+document.getElementById('token').value}});if(!r.ok)throw Error('HTTP '+r.status);return r;}
function table(items,cols){return '<table><tr>'+cols.map(c=>'<th>'+esc(c)+'</th>').join('')+'</tr>'+items.map(x=>'<tr>'+cols.map(c=>'<td>'+esc(x[c])+'</td>').join('')+'</tr>').join('')+'</table>'}
async function load(){try{let s=await(await req('/api/summary')).json();document.getElementById('status').textContent='Connected · '+s.generated_at;document.getElementById('data').innerHTML='<section><h2>Overview</h2><div class="stat">'+s.counts.assets+' assets · '+s.counts.events+' events · '+s.counts.confirmed_findings+' verified findings · '+s.counts.high_risk_findings+' high risk</div></section><section><h2>Enrolled assets</h2>'+table(s.assets,['hostname','os','os_version','last_seen','criticality'])+'</section><section><h2>Validated CVE findings</h2>'+table(s.findings,['hostname','cve_id','cvss','epss','kev','risk_score','risk_level','intel_status','recommendation'])+'</section><section><h2>Recent events</h2>'+table(s.events,['hostname','observed_at','source','technique','confidence','message'])+'</section><small>'+esc(s.notice)+'</small>';}catch(e){document.getElementById('status').textContent=e.message;}}
async function pdf(){try{let b=await(await req('/api/report.pdf')).blob();let u=URL.createObjectURL(b),a=document.createElement('a');a.href=u;a.download='cyber-risk-live-report.pdf';a.click();setTimeout(()=>URL.revokeObjectURL(u),2000);}catch(e){alert(e.message)}}
setInterval(()=>{if(document.getElementById('token').value)load()},10000);
</script></body></html>'''

class AnalysisRequest(BaseModel):
    hostname:str
    cve_id:str
    use_ai:bool=False
@app.post('/api/analyze',dependencies=[Depends(auth)])
def analyze_finding(req:AnalysisRequest):
    from cyberrisk.ai_analysis import analyze
    with connection() as db:
        asset=db.execute('SELECT payload FROM assets WHERE hostname=?',(req.hostname,)).fetchone()
        finding=db.execute('SELECT 1 FROM findings WHERE hostname=? AND cve_id=?',(req.hostname,req.cve_id)).fetchone()
        intel=db.execute('SELECT payload FROM intelligence WHERE cve_id=?',(req.cve_id,)).fetchone()
    if not asset or not finding:raise HTTPException(404,'Verified asset finding not found')
    return analyze(json.loads(asset['payload']),{'cve_id':req.cve_id,**(json.loads(intel['payload']) if intel else {})},req.use_ai)

@app.post('/api/discover',dependencies=[Depends(auth)])
def discover():
    return refresh_once(connection,enrich=enrich)

@app.get('/api/topology',dependencies=[Depends(auth)])
def topology():
    with connection() as db:
        assets=[{'hostname':r['hostname'],**json.loads(r['payload'])} for r in db.execute('SELECT hostname,payload FROM assets')]
    return potential_paths(assets)

_scheduler=Scheduler(connection,interval=int(os.environ.get('CYBER_DISCOVERY_INTERVAL','21600')),enrich=enrich)
@app.on_event('startup')
def start_discovery():
    if os.environ.get('CYBER_DISCOVERY_ENABLED','1')=='1':_scheduler.start()
@app.on_event('shutdown')
def stop_discovery():_scheduler.shutdown()
