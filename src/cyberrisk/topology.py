"""Conservative potential reachability: shared IPv4 subnet + listening ports.
This is NOT an observed attack path or evidence of compromise.
"""
import ipaddress

def potential_paths(assets):
    links=[]
    for a in assets:
        for b in assets:
            if a['hostname']==b['hostname']:continue
            aa=[x.get('ip','') for x in a.get('interfaces',[])]
            bb=[x.get('ip','') for x in b.get('interfaces',[])]
            def private_ip(x):
                try:
                    p=ipaddress.ip_address(x.split('%')[0]);return p if p.version==4 and p.is_private and not p.is_loopback else None
                except ValueError:return None
            shared=any(x and y and ipaddress.ip_network(f'{x}/24',strict=False)==ipaddress.ip_network(f'{y}/24',strict=False) for x in map(private_ip,aa) for y in map(private_ip,bb))
            if not shared:continue
            ports=sorted({p.get('port') for p in b.get('listening_ports',[]) if isinstance(p.get('port'),int) and p.get('bind') not in ('127.0.0.1','::1')})
            if ports:links.append({'source':a['hostname'],'target':b['hostname'],'candidate_ports':ports[:30],'evidence':'shared-/24-and-reported-listener','status':'hypothesis-unverified'})
    return {'links':links,'warning':'Potential connectivity only. Firewall, ACL, routes, exploitability, credentials, and actual traffic are not verified.'}
