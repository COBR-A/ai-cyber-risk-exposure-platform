"""Endpoint agent: read-only inventory/event collection and opt-in HTTPS submission."""
import os,time,sys,argparse,requests
from cyberrisk.collector import inventory,EventCollector

def run_once(server,token,collector,verify=True):
    data=inventory();data['events']=collector.collect()
    r=requests.post(server.rstrip('/')+'/api/ingest',json=data,headers={'Authorization':'Bearer '+token},timeout=30,verify=verify)
    r.raise_for_status();return r.json()

def main():
    p=argparse.ArgumentParser();p.add_argument('--server',default=os.getenv('CYBER_SERVER','http://127.0.0.1:8000'));p.add_argument('--interval',type=int,default=60);p.add_argument('--once',action='store_true');a=p.parse_args()
    token=os.getenv('CYBER_TOKEN','')
    if not token:sys.exit('CYBER_TOKEN is required')
    if a.interval<10:sys.exit('interval must be >=10 seconds')
    if not a.server.startswith(('http://127.0.0.1:','http://localhost:','https://')):sys.exit('Remote server requires HTTPS')
    collector=EventCollector()
    while True:
        try:print(run_once(a.server,token,collector),flush=True)
        except requests.RequestException as e:print('Upload failed:',e,flush=True)
        if a.once:break
        time.sleep(a.interval)
if __name__=='__main__':main()
