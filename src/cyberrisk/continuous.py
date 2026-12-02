"""Scheduled vulnerability discovery using OSV's version-aware package API.
Only PyPI packages are queried: ecosystem mapping is explicit, not guessed.
"""
import json, os, threading, time, requests
from datetime import datetime, timezone

OSV='https://api.osv.dev/v1/querybatch'

def match_pypi(software, session=None):
    packages=[x for x in software if x.get('source')=='pypi' and x.get('name') and x.get('version')]
    packages=packages[:200]
    if not packages:return []
    client=session or requests
    results=[]
    for offset in range(0,len(packages),50):
        chunk=packages[offset:offset+50]
        queries=[{'package':{'name':p['name'],'ecosystem':'PyPI'},'version':p['version']} for p in chunk]
        r=client.post(OSV,json={'queries':queries},timeout=35);r.raise_for_status()
        for pkg,item in zip(chunk,r.json().get('results',[])):
            for vuln in item.get('vulns',[]):
                results.append({'package':pkg['name'],'version':pkg['version'],'osv_id':vuln['id'],'aliases':vuln.get('aliases',[]),'source':'OSV-version-query'})
    return results

def refresh_once(connection, enrich=None, session=None):
    """Discover vulnerabilities from live PyPI inventory; enrich CVEs when possible.
    Network failures leave previous findings intact and return an explicit error.
    """
    with connection() as db:
        assets=[(r['hostname'],json.loads(r['payload'])) for r in db.execute('SELECT hostname,payload FROM assets')]
    matched=0; errors=[]
    for hostname,asset in assets:
        try: rows=match_pypi(asset.get('software',[]),session)
        except (requests.RequestException,ValueError,KeyError) as e:
            errors.append({'hostname':hostname,'error':type(e).__name__});continue
        with connection() as db:
            for item in rows:
                for cve in [a for a in item['aliases'] if a.startswith('CVE-')]:
                    db.execute('INSERT INTO findings(hostname,cve_id,verification,created_at) VALUES(?,?,?,?) ON CONFLICT(hostname,cve_id) DO UPDATE SET verification=excluded.verification',(hostname,cve,'osv-version-matched',datetime.now(timezone.utc).isoformat()))
                    matched+=1
    enriched=0
    if enrich is not None:
        with connection() as db:
            missing=[r['cve_id'] for r in db.execute("SELECT DISTINCT f.cve_id FROM findings f LEFT JOIN intelligence i ON i.cve_id=f.cve_id WHERE i.cve_id IS NULL LIMIT 10")]
        for cve in missing:
            try:
                data=enrich(cve)
                with connection() as db:
                    db.execute('INSERT OR REPLACE INTO intelligence(cve_id,payload,updated_at) VALUES(?,?,?)',(cve,json.dumps(data),datetime.now(timezone.utc).isoformat()))
                enriched+=1
            except (requests.RequestException,ValueError,KeyError) as e:errors.append({'cve_id':cve,'error':type(e).__name__})
    return {'cve_matches':matched,'intel_enriched':enriched,'errors':errors,'assets_checked':len(assets)}

class Scheduler:
    def __init__(self,connection,interval=21600,enrich=None):self.connection=connection;self.enrich=enrich;self.interval=max(900,interval);self.stop=threading.Event();self.thread=None;self.last_result=None
    def start(self):
        if self.thread:return
        self.thread=threading.Thread(target=self.run,daemon=True,name='osv-discovery');self.thread.start()
    def run(self):
        while not self.stop.wait(self.interval):
            try:self.last_result=refresh_once(self.connection,enrich=self.enrich)
            except Exception as e:self.last_result={'error':type(e).__name__}
    def shutdown(self):self.stop.set()
