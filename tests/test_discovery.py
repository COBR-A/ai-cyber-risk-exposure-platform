import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1] / 'src'))
import os
os.environ.setdefault("CYBER_TOKEN","test-secret")
from cyberrisk.continuous import match_pypi
from cyberrisk.topology import potential_paths
from cyberrisk.app import app
from fastapi.testclient import TestClient

class Response:
    def raise_for_status(self):pass
    def json(self):return {'results':[{'vulns':[{'id':'GHSA-example','aliases':['CVE-2024-12345']}]}]}
class Session:
    def post(self,url,json,timeout):
        assert json['queries'][0]['package']['ecosystem']=='PyPI'
        return Response()

def test_osv_version_match():
    rows=match_pypi([{'name':'demo','version':'1.0','source':'pypi'},{'name':'x','version':'1','source':'dpkg'}],Session())
    assert len(rows)==1 and rows[0]['aliases']==['CVE-2024-12345']

def test_topology_is_explicitly_hypothetical():
    a={'hostname':'a','interfaces':[{'ip':'192.168.3.10'}],'listening_ports':[]}
    b={'hostname':'b','interfaces':[{'ip':'192.168.3.20'}],'listening_ports':[{'port':22,'bind':'0.0.0.0'}]}
    result=potential_paths([a,b]);assert result['links'][0]['status']=='hypothesis-unverified'
    assert result['links'][0]['candidate_ports']==[22]
