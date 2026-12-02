"""Public advisory enrichment. Never infer a software-to-CVE match by name alone."""
import requests
from datetime import datetime,timezone

BASE='https://services.nvd.nist.gov/rest/json/cves/2.0'
KEV='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS='https://api.first.org/data/v1/epss'

def fetch_cve(cve_id,session=None):
    s=session or requests
    r=s.get(BASE,params={'cveId':cve_id},timeout=20);r.raise_for_status()
    records=r.json().get('vulnerabilities',[])
    if not records:raise ValueError('CVE not found in NVD')
    cve=records[0]['cve']; metrics=cve.get('metrics',{}); cvss=None
    for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        if metrics.get(key):cvss=metrics[key][0].get('cvssData',{}).get('baseScore');break
    return {'cve_id':cve['id'],'cvss':cvss,'description':next((d['value'] for d in cve.get('descriptions',[]) if d.get('lang')=='en'),''),'published':cve.get('published'),'modified':cve.get('lastModified'),'source':'NVD','configurations':cve.get('configurations',[])}

def fetch_kev(session=None):
    s=session or requests;r=s.get(KEV,timeout=25);r.raise_for_status()
    return {x['cveID'] for x in r.json().get('vulnerabilities',[])}

def fetch_epss(cve_id,session=None):
    s=session or requests;r=s.get(EPSS,params={'cve':cve_id},timeout=20);r.raise_for_status()
    data=r.json().get('data',[])
    return float(data[0]['epss']) if data else None

def enrich(cve_id,session=None):
    result=fetch_cve(cve_id,session)
    result['kev']=None;result['epss']=None;result['fetched_at']=datetime.now(timezone.utc).isoformat()
    try:result['kev']=cve_id in fetch_kev(session)
    except (requests.RequestException,ValueError,KeyError):pass
    try:result['epss']=fetch_epss(cve_id,session)
    except (requests.RequestException,ValueError,KeyError):pass
    return result
