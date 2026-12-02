"""Read-only host inventory and OS event collectors for enrolled endpoints."""
import os, platform, socket, subprocess, json, shutil
from pathlib import Path
import psutil
from cyberrisk.engine import utcnow

def inventory():
    hostname=socket.gethostname()
    interfaces=[]
    for name, addresses in psutil.net_if_addrs().items():
        for addr in addresses:
            if addr.family in (socket.AF_INET,socket.AF_INET6):
                interfaces.append({'interface':name,'ip':addr.address})
    services=[]
    try:
        for conn in psutil.net_connections(kind='inet'):
            if conn.status=='LISTEN' and conn.laddr:
                services.append({'port':conn.laddr.port,'bind':conn.laddr.ip,'protocol':'tcp'})
    except (psutil.AccessDenied,PermissionError): pass
    software=[]
    system=platform.system()
    if system=='Linux':
        commands=[(['dpkg-query','-W','-f=${Package}\t${Version}\n'],'dpkg'),(['rpm','-qa','--qf','%{NAME}\t%{VERSION}-%{RELEASE}\n'],'rpm')]
        for cmd,kind in commands:
            if shutil.which(cmd[0]):
                try:
                    out=subprocess.run(cmd,capture_output=True,text=True,timeout=15,check=True).stdout
                    software=[{'name':p[0],'version':p[1],'source':kind} for line in out.splitlines()[:5000] if len(p:=line.split('\t',1))==2]
                    if software: break
                except (OSError,subprocess.SubprocessError): pass
    elif system=='Windows':
        try:
            import winreg
            for root in (winreg.HKEY_LOCAL_MACHINE,):
                for keyname in (r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'):
                    try:
                        with winreg.OpenKey(root,keyname) as parent:
                            for i in range(winreg.QueryInfoKey(parent)[0]):
                                try:
                                    with winreg.OpenKey(parent,winreg.EnumKey(parent,i)) as item:
                                        def read(k):
                                            try:return winreg.QueryValueEx(item,k)[0]
                                            except OSError:return ''
                                        name,version=read('DisplayName'),read('DisplayVersion')
                                        if name: software.append({'name':str(name),'version':str(version),'source':'windows-registry'})
                                except OSError:pass
                    except OSError:pass
        except ImportError:pass
    # Versioned Python packages provide reliable ecosystem identity for OSV matching.
    try:
        from importlib.metadata import distributions
        for d in distributions():
            name=d.metadata.get('Name')
            if name and d.version:software.append({'name':name,'version':d.version,'source':'pypi'})
    except Exception:pass
    return {'hostname':hostname,'os':system,'os_version':platform.version(),'collected_at':utcnow(),'interfaces':interfaces,'listening_ports':sorted(services,key=lambda x:x['port'])[:500],'software':software[:5000],'criticality':50,'internet_exposed':False}

class EventCollector:
    def __init__(self): self.cursor={};self.first=True
    def collect(self,limit=100):
        system=platform.system()
        if system=='Windows':return self._windows(limit)
        if system=='Linux':return self._linux(limit)
        return []
    def _windows(self,limit):
        # Windows Event Log via PowerShell; no event log modification.
        script="Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4688; StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 100 -ErrorAction SilentlyContinue | Select-Object RecordId,Id,TimeCreated,Message | ConvertTo-Json -Compress"
        try:
            p=subprocess.run(['powershell','-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=20)
            if p.returncode!=0 or not p.stdout.strip():return []
            records=json.loads(p.stdout);records=records if isinstance(records,list) else [records]
            result=[]
            for x in reversed(records):
                rid=int(x.get('RecordId') or 0)
                if rid<=self.cursor.get('win',0):continue
                result.append({'event_key':f'win-security-{rid}','event_id':str(x.get('Id')),'source':'windows-security','message':str(x.get('Message',''))[:1500],'observed_at':str(x.get('TimeCreated',''))})
            self.cursor['win']=max([self.cursor.get('win',0)]+[int(x.get('RecordId') or 0) for x in records])
            return result[-limit:]
        except (OSError,ValueError,subprocess.SubprocessError):return []
    def _linux(self,limit):
        # Prefer journald cursor persisted per running agent process.
        if shutil.which('journalctl'):
            cmd=['journalctl','--no-pager','-o','json','-n','200','--since','15 minutes ago','-t','sshd']
            try:
                p=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
                result=[]
                for line in p.stdout.splitlines():
                    try:x=json.loads(line)
                    except ValueError:continue
                    key=x.get('__CURSOR') or str(x.get('__REALTIME_TIMESTAMP'))
                    if not key or key in self.cursor.setdefault('seen',set()):continue
                    self.cursor['seen'].add(key)
                    result.append({'event_key':key,'source':'linux-journal','event_id':'sshd','message':str(x.get('MESSAGE',''))[:1500],'observed_at':str(x.get('__REALTIME_TIMESTAMP',''))})
                if len(self.cursor['seen'])>2000:self.cursor['seen']=set(list(self.cursor['seen'])[-1000:])
                return result[-limit:]
            except (OSError,subprocess.SubprocessError):return []
        return []
