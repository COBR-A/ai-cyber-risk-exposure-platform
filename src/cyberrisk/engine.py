"""Deterministic, explainable scoring. Unknown findings are never presented as confirmed CVEs."""
from datetime import datetime, timezone

def utcnow(): return datetime.now(timezone.utc).isoformat()
def score(asset, finding):
    cvss=max(0,min(10,float(finding.get('cvss') or 0)))
    criticality=max(0,min(100,float(asset.get('criticality') or 50)))
    epss=max(0,min(1,float(finding.get('epss') or 0)))
    kev=bool(finding.get('kev'))
    exposed=bool(asset.get('internet_exposed',False))
    # Fixed, documented, additive weighting; unknown CVSS never becomes fabricated severity.
    result=round(min(100,cvss*4 + criticality*.20 + epss*20 + (15 if kev else 0) + (5 if exposed else 0)),1)
    level='CRITICAL' if result>=85 else 'HIGH' if result>=65 else 'MEDIUM' if result>=35 else 'LOW'
    reasons=[f'CVSS {cvss}/10',f'asset criticality {criticality}/100',f'EPSS {epss:.3f}',f'CISA KEV {kev}',f'internet exposure {exposed}']
    action='Prioritize validated patch or vendor mitigation; limit exposure and monitor related alerts.' if result>=65 else 'Review applicability and patch according to maintenance policy.'
    return {'risk_score':result,'risk_level':level,'reasons':reasons,'recommendation':action,'method':'deterministic-v1'}

def detect(event):
    msg=(event.get('message') or '').lower()
    eid=str(event.get('event_id') or '')
    source=str(event.get('source') or '')
    # Rules are candidate observations, not assertions of confirmed compromise.
    if eid=='4625' and source=='windows-security': return {'technique':'T1110','label':'Failed authentication (candidate brute force)','confidence':'low'}
    if 'failed password' in msg or 'authentication failure' in msg: return {'technique':'T1110','label':'Failed authentication (candidate brute force)','confidence':'low'}
    if eid=='4688' and source=='windows-security': return {'technique':'T1059','label':'Process creation (requires command-line verification)','confidence':'low'}
    return None
