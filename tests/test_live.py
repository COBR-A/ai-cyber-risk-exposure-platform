import os,tempfile,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'src'))
os.environ['CYBER_DB']=str(Path(tempfile.mkdtemp())/'test.sqlite3')
os.environ['CYBER_TOKEN']='test-secret'
from fastapi.testclient import TestClient
from cyberrisk.app import app
from cyberrisk.engine import score,detect
from cyberrisk.collector import inventory,EventCollector

client=TestClient(app);auth={'Authorization':'Bearer test-secret'}
def test_live_pipeline():
    assert client.get('/health').status_code==200
    assert client.get('/api/summary').status_code==401
    data=inventory();data['events']=[{'event_key':'unique-1','source':'linux-journal','message':'Failed password for invalid user','observed_at':'2026-10-23'}]
    assert client.post('/api/ingest',json=data,headers=auth).json()['events_accepted']==1
    assert client.post('/api/ingest',json=data,headers=auth).json()['events_accepted']==0
    assert client.post('/api/findings',json={'hostname':data['hostname'],'cve_id':'CVE-2024-12345'},headers=auth).status_code==200
    summary=client.get('/api/summary',headers=auth).json()
    assert summary['counts']['assets']==1
    assert summary['counts']['events']==1
    assert summary['events'][0]['technique']=='T1110'
    assert summary['findings'][0]['intel_status']=='pending'
    assert client.get('/api/report.pdf',headers=auth).content[:4]==b'%PDF'
    assert client.get('/').status_code==200

def test_scoring_bounds():
    assert 0<=score({'criticality':100,'internet_exposed':True},{'cvss':10,'epss':1,'kev':True})['risk_score']<=100
    assert detect({'message':'nothing','event_id':'','source':'x'}) is None
