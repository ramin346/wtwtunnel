#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
D=/etc/wtwtunnel
mkdir -p "$D"; chmod 700 "$D"; umask 077
apt-get update -qq
apt-get install -y -qq python3 wireguard-tools curl openssl socat unzip ca-certificates
cat > /usr/local/bin/wtwtunnel <<'PY'
#!/usr/bin/env python3
import base64, shlex, re, tempfile, os, subprocess as sp, json, time, socket, secrets, ipaddress, pathlib, sys
D=pathlib.Path('/etc/wtwtunnel')
def run(*a, data=None):
    return sp.check_output(a,input=data,text=True).strip()
def ask(q,default=''):
    return input(q+(' ['+default+']' if default else '')+': ').strip() or default
def port(q,d):
    p=int(ask(q,str(d)))
    if not 1024<=p<=65535: raise ValueError('Port must be 1024-65535')
    return p
def detect_ipv4():
    for url in ('https://api.ipify.org','https://ipv4.icanhazip.com'):
        try:
            ip=ipaddress.IPv4Address(run('curl','-4fsS','--connect-timeout','3','--max-time','5',url))
            if ip.is_global: return str(ip)
        except Exception: pass
    try:
        for line in run('ip','-4','-o','addr','show','scope','global').splitlines():
            ip=ipaddress.IPv4Address(line.split(' inet ')[1].split('/')[0])
            if ip.is_global: return str(ip)
    except Exception: pass
    return ''
def setup():
    foreign = len(sys.argv)>2 and sys.argv[1]=='--join'
    if (D/'state.json').exists(): raise ValueError('Remove existing setup first')
    if foreign:
        cfg=json.loads(base64.urlsafe_b64decode(sys.argv[2]))
        method=cfg.get('method','auto')
        iran=str(ipaddress.IPv4Address(cfg['iran']))
        public,target,base,token=cfg['public'],cfg['target'],cfg['base'],cfg['token']
    else:
        print('1. WireGuard\\n2. Reverse TCP MUX\\n3. Reverse WSS MUX\\n4. Rathole\\n5. All tunnels + Automatic Failover\\n0. Back')
        choice=ask('Select tunnel to install','5')
        if choice=='0': return
        method={'1':'WireGuard','2':'tcpmux','3':'wssmux','4':'Rathole','5':'auto'}[choice]
        iran=str(ipaddress.IPv4Address(ask('Iran public IPv4',detect_ipv4())))
        public=port('Public TCP port on Iran',2020)
        target=port('Existing service port on foreign server',2020)
        base=port('First tunnel control port',31000)
        token=secrets.token_hex(32)
    if base>65520 or public in range(base,base+14) or target in range(base,base+14): raise ValueError('Port overlap')
    def write(path,body): pathlib.Path(path).write_text(body)
    def put(path,body):
        if foreign: write(path,body)
    def unit(name,cmd,remote_side=False):
        if remote_side != foreign: return
        if name.startswith('wg-') and method not in ('auto','WireGuard'): return
        if name in ('tcpmux','wssmux') and method not in ('auto',name): return
        if name=='rathole' and method not in ('auto','Rathole'): return
        body='[Unit]\nDescription=WTW '+name+'\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart='+cmd+'\nRestart=always\nRestartSec=3\n[Install]\nWantedBy=multi-user.target\n'
        write('/etc/systemd/system/wtw-'+name+'.service',body)
        run('systemctl','daemon-reload')
        run('systemctl','enable','--now','wtw-'+name)
    # Download upstream release assets for amd64/arm64; fail explicitly if unavailable.
    installer="""python3 - <<'INSTALL'
import urllib.request,urllib.parse,json,platform,tarfile,zipfile,io,os,re,html
arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine()]
for repo,name in [('Musixal/Backhaul','backhaul'),('rathole-org/rathole','rathole')]:
    if os.path.isfile('/usr/local/bin/'+name) and os.access('/usr/local/bin/'+name,os.X_OK):
        continue
    root='https://github.com/'+repo
    req=urllib.request.Request(root+'/releases/latest',headers={'User-Agent':'Mozilla/5.0'})
    with urllib.request.urlopen(req,timeout=40) as response:
        tag=response.geturl().split('/tag/')[-1]
    req=urllib.request.Request(root+'/releases/expanded_assets/'+tag,headers={'User-Agent':'Mozilla/5.0'})
    with urllib.request.urlopen(req,timeout=40) as response:
        page=response.read().decode()
    links=re.findall(r'href="([^"]+/releases/download/[^"]+)"',page)
    assets=[{'name':urllib.parse.unquote(u.rsplit('/',1)[-1]),'browser_download_url':urllib.parse.urljoin(root,html.unescape(u))} for u in links]
    keys=[arch] if name=='backhaul' else (['x86_64'] if arch=='amd64' else ['aarch64'])
    a=next(x for x in assets if 'linux' in x['name'].lower() and any(k in x['name'].lower() for k in keys) and x['name'].endswith(('.tar.gz','.zip')) and 'musl' not in x['name'])
    raw=urllib.request.urlopen(a['browser_download_url']).read()
    if a['name'].endswith('.zip'):
        z=zipfile.ZipFile(io.BytesIO(raw)); b=z.read(next(n for n in z.namelist() if n.split('/')[-1]==name))
    else:
        z=tarfile.open(fileobj=io.BytesIO(raw)); b=z.extractfile(next(n for n in z.getmembers() if n.isfile() and n.name.split('/')[-1]==name)).read()
    p='/usr/local/bin/'+name
    open(p,'wb').write(b); os.chmod(p,0o755)
INSTALL"""
    print('Installing upstream binaries on both hosts...')
    if method!='WireGuard': run('bash','-c',installer)
    if foreign:
        remotekey=cfg['peerkey']; localpub=cfg['iranpub']
        put('/etc/wireguard/wtw0.conf',f'[Interface]\nPrivateKey = {remotekey}\nAddress = 10.203.77.2/30\n[Peer]\nPublicKey = {localpub}\nAllowedIPs = 10.203.77.1/32\nEndpoint = {iran}:{base}\nPersistentKeepalive = 15\n')
    else:
        localkey=run('wg','genkey'); localpub=run('wg','pubkey',data=localkey+'\n')
        remotekey=run('wg','genkey'); remotepub=run('wg','pubkey',data=remotekey+'\n')
        write('/etc/wireguard/wtw0.conf',f'[Interface]\nPrivateKey = {localkey}\nAddress = 10.203.77.1/30\nListenPort = {base}\n[Peer]\nPublicKey = {remotepub}\nAllowedIPs = 10.203.77.2/32\n')
    if method in ('auto','WireGuard'): run('systemctl','enable','--now','wg-quick@wtw0')
    # Dedicated health endpoint on foreign host; verify response through each actual tunnel.
    health=base+4
    put('/etc/wtwtunnel/health.py', 'from http.server import HTTPServer,BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200); self.end_headers(); self.wfile.write('+repr(token.encode())+')\nHTTPServer(("127.0.0.1",'+str(health)+'),H).serve_forever()\n')
    unit('health','/usr/bin/python3 /etc/wtwtunnel/health.py',True)
    unit('wg-health',f'/usr/bin/socat TCP-LISTEN:{health},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{health}',True)
    unit('wg-data',f'/usr/bin/socat TCP-LISTEN:{target},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{target}',True) if False else None
    # Use distinct private WG forwarding port to avoid wildcard service conflict.
    unit('wg-data',f'/usr/bin/socat TCP-LISTEN:{base+5},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{target}',True)
    routes=[['WireGuard','10.203.77.2',base+5,health]]
    if not foreign: run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN='+iran,'-keyout',str(D/'tls.key'),'-out',str(D/'tls.crt'))
    for i,mode in enumerate(['tcpmux','wssmux'],1):
        ctl=base+i; hp=base+6+i*2; dp=hp+1
        server=f'[server]\nbind_addr = "0.0.0.0:{ctl}"\ntransport = "{mode}"\ntoken = "{token}"\nweb_port = 0\nskip_optz = true\nports = ["127.0.0.1:{hp}=127.0.0.1:{health}", "127.0.0.1:{dp}=127.0.0.1:{target}"]\n'
        if mode=='wssmux': server+='tls_cert = "/etc/wtwtunnel/tls.crt"\ntls_key = "/etc/wtwtunnel/tls.key"\n'
        client=f'[client]\nremote_addr = "{iran}:{ctl}"\ntransport = "{mode}"\ntoken = "{token}"\nweb_port = 0\nskip_optz = true\n'
        if not foreign: write(D/(mode+'.toml'),server)
        put('/etc/wtwtunnel/'+mode+'.toml',client)
        unit(mode,'/usr/local/bin/backhaul -c /etc/wtwtunnel/'+mode+'.toml')
        unit(mode,'/usr/local/bin/backhaul -c /etc/wtwtunnel/'+mode+'.toml',True)
        routes.append([mode,'127.0.0.1',dp,hp])
    hp=base+12; dp=base+13
    server=f'[server]\nbind_addr = "0.0.0.0:{base+3}"\n'
    client=f'[client]\nremote_addr = "{iran}:{base+3}"\n'
    for name,p,t in [('health',hp,health),('data',dp,target)]:
        server+=f'[server.services.{name}]\ntoken = "{token}"\nbind_addr = "127.0.0.1:{p}"\n'
        client+=f'[client.services.{name}]\ntoken = "{token}"\nlocal_addr = "127.0.0.1:{t}"\n'
    if not foreign: write(D/'rathole.toml',server)
    put('/etc/wtwtunnel/rathole.toml',client)
    unit('rathole','/usr/local/bin/rathole /etc/wtwtunnel/rathole.toml'); unit('rathole','/usr/local/bin/rathole /etc/wtwtunnel/rathole.toml',True)
    routes.append(['Rathole','127.0.0.1',dp,hp])
    write(D/'state.json',json.dumps(dict(routes=routes,token=token,public=public,foreign=foreign,target=target,base=base,method=method,installed_method=method)))
    if foreign:
        print('Foreign setup complete. Return to Iran and run Test again.')
        return
    cfg=dict(iran=iran,public=public,target=target,base=base,token=token,peerkey=remotekey,iranpub=localpub,method=method)
    code=base64.urlsafe_b64encode(json.dumps(cfg).encode()).decode()
    print('Allow inbound UDP',base,'and TCP',str(base+1)+'-'+str(base+3),'on Iran firewall. Allow public TCP',public)
    print('Run this private command on FOREIGN server (contains secrets):')
    print('bash <(curl -fsSL https://raw.githubusercontent.com/ramin346/wtwtunnel/main/install.sh) --join '+shlex.quote(code))
    input('Press Enter after foreign installation completes...')
    test()
    if method!='auto' or ask('Enable automatic failover? y/n','y')=='y': unit('router','/usr/local/bin/wtwtunnel --router')
def state(): return json.loads((D/'state.json').read_text())
def probe(route,s):
    start=time.monotonic()
    try:
        out=run('curl','-fsS','--max-time','4','http://'+route[1]+':'+str(route[3])+'/')
        if out!=s['token']: return None
        return round((time.monotonic()-start)*1000)
    except Exception: return None
def test():
    s=state()
    print('Selected method: '+s.get('method','auto'))
    for route in s['routes']:
        if s.get('installed_method','auto') not in ('auto',route[0]): continue
        ms=probe(route,s)
        print(route[0], 'OPEN '+str(ms)+' ms' if ms is not None else 'FAILED / unavailable')
def save_state(s):
    p=D/'state.json.tmp'
    p.write_text(json.dumps(s)); p.chmod(0o600); p.replace(D/'state.json')
def mappings(s):
    if 'mappings' in s: return s['mappings']
    base=s['routes'][0][2]-5
    target=s.get('target')
    if target is None and not s.get('foreign'):
        m=re.search(r'127\.0\.0\.1:'+str(base+9)+r'=127\.0\.0\.1:(\d+)',(D/'tcpmux.toml').read_text())
        if m: target=int(m.group(1))
    if target is None: raise ValueError('Cannot recover original target port')
    return [dict(public=s['public'],target=target,routes=s['routes'])]
def list_ports():
    s=state()
    if s.get('foreign'): print('Manage ports on Iran server'); return
    print('IRAN PORT -> FOREIGN PORT')
    for m in mappings(s): print(str(m['public'])+' -> '+str(m['target']))
def add_ports():
    s=state()
    if s.get('foreign'): raise ValueError('Run on Iran server')
    ms=mappings(s)
    base=s['routes'][0][2]-5
    raw=ask('Ports (e.g. 443,8443,8080:2020; Iran:Foreign)')
    added=[]
    used={m['public'] for m in ms}
    internal=set(range(base,base+14))
    for m in ms:
        internal.update(r[2] for r in m['routes'])
    for item in raw.split(','):
        p=item.strip().split(':')
        if len(p)>2: raise ValueError('Invalid mapping')
        public=int(p[0]); target=int(p[-1])
        if not 1<=public<=65535 or not 1<=target<=65535 or public in used or public in internal: raise ValueError('Invalid or occupied port')
        with socket.socket() as sock: sock.bind(('0.0.0.0',public))
        start=base+14
        while start+3<=65535 and any(x in internal or x in used or x in (public,target) for x in range(start,start+4)): start+=4
        if start+3>65535: raise ValueError('No internal ports available')
        routes=[[r[0],r[1],start+i,r[3]] for i,r in enumerate(s['routes'])]
        m=dict(public=public,target=target,routes=routes)
        added.append(m); ms.append(m); used.add(public); internal.update(range(start,start+4))
    payload=base64.urlsafe_b64encode(json.dumps(dict(token=s['token'],mappings=added)).encode()).decode()
    print('Run on FOREIGN server first (private command):')
    print('bash <(curl -fsSL https://raw.githubusercontent.com/ramin346/wtwtunnel/main/install.sh) --ports '+shlex.quote(payload))
    if ask('Foreign setup successful? y/n','n')!='y': return
    for m in added:
        for i,mode in enumerate(['tcpmux','wssmux'],1):
            if s.get('installed_method','auto') not in ('auto',mode): continue
            p=D/(mode+'.toml')
            body=p.read_text()
            line=f'"127.0.0.1:{m["routes"][i][2]}=127.0.0.1:{m["target"]}"'
            body=re.sub(r'(ports\s*=\s*\[[^\n]*)(\])',lambda x:x[1]+', '+line+x[2],body,count=1)
            p.write_text(body)
        p=D/'rathole.toml'
        with p.open('a') as out: out.write(f'\n[server.services.port{m["public"]}]\ntoken = "{s["token"]}"\nbind_addr = "127.0.0.1:{m["routes"][3][2]}"\n')
    s['mappings']=ms; save_state(s)
    for mode in ('tcpmux','wssmux','Rathole'):
        if s.get('installed_method','auto') in ('auto',mode): run('systemctl','restart','wtw-'+mode.lower())
    run('systemctl','enable','--now','wtw-router')
    run('systemctl','restart','wtw-router')
    list_ports()
def foreign_ports():
    s=state()
    cfg=json.loads(base64.urlsafe_b64decode(sys.argv[2]))
    if not s.get('foreign') or not secrets.compare_digest(cfg['token'],s['token']): raise ValueError('Wrong server or token')
    for m in cfg['mappings']:
        public=int(m['public']); target=int(m['target']); p=int(m['routes'][0][2])
        if not all(1<=x<=65535 for x in (public,target,p)): raise ValueError('Invalid port')
        with socket.create_connection(('127.0.0.1',target),timeout=3): pass
        name='wtw-port'+str(public)
        unit='[Unit]\nAfter=wg-quick@wtw0.service\n[Service]\nRestart=always\nRestartSec=3\nExecStart=/usr/bin/socat TCP-LISTEN:'+str(p)+',bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:'+str(target)+'\n[Install]\nWantedBy=multi-user.target\n'
        pathlib.Path('/etc/systemd/system/'+name+'.service').write_text(unit)
        path=D/'rathole.toml'
        with path.open('a') as out: out.write(f'\n[client.services.port{public}]\ntoken = "{s["token"]}"\nlocal_addr = "127.0.0.1:{target}"\n')
        if s.get('installed_method','auto') in ('auto','WireGuard'):
            run('systemctl','daemon-reload'); run('systemctl','enable','--now',name)
    if s.get('installed_method','auto') in ('auto','Rathole'): run('systemctl','restart','wtw-rathole')
    print('Foreign ports applied. Return to Iran.')
def update():
    url='https://raw.githubusercontent.com/ramin346/wtwtunnel/main/install.sh?update='+str(time.time_ns())
    with tempfile.NamedTemporaryFile(prefix='wtw-update-',delete=False) as f: path=f.name
    try:
        run('curl','-fsSL','--retry','3',url,'-o',path)
        run('bash','-n',path)
        sp.run(['bash',path],check=True)
    finally: os.unlink(path)
def connection_check():
    s=state()
    if s.get('foreign'):
        print('Run connection check on IRAN server for end-to-end results.')
        return
    print('Live connection check (Ctrl+C to stop)')
    try:
        while True:
            print('\n'+time.strftime('%Y-%m-%d %H:%M:%S'))
            from concurrent.futures import ThreadPoolExecutor
            routes=[r for r in s['routes'] if s.get('installed_method','auto') in ('auto',r[0])]
            with ThreadPoolExecutor(max_workers=4) as pool:
                results=list(pool.map(lambda r:probe(r,s),routes))
            selected=s.get('method','auto')
            active=next((r[0] for r,ms in zip(routes,results) if ms is not None and selected in ('auto',r[0])),None)
            for r,ms in zip(routes,results):
                print(r[0]+': '+('CONNECTED '+str(ms)+' ms' if ms is not None else 'DISCONNECTED'))
            running=sp.run(['systemctl','is-active','--quiet','wtw-router']).returncode==0
            print('Router: '+('RUNNING' if running else 'STOPPED'))
            print('Available selected route: '+(active or 'NONE'))
            time.sleep(5)
    except KeyboardInterrupt: print('\nReturning to menu')
def select_method():
    if not (D/'state.json').exists(): setup(); return
    s=state()
    if s.get('installed_method','auto')!='auto': print('Only '+s['installed_method']+' is installed. Remove and setup again to change installed methods.'); return
    if s.get('foreign'): raise ValueError('Run on Iran server')
    print('0. Automatic failover')
    for i,r in enumerate(s['routes'],1):
        ms=probe(r,s)
        print(str(i)+'. '+r[0]+' - '+('OPEN '+str(ms)+' ms' if ms is not None else 'FAILED'))
    c=int(ask('Select tunnel method','0'))
    if not 0<=c<=len(s['routes']): raise ValueError('Invalid selection')
    if c and probe(s['routes'][c-1],s) is None:
        raise ValueError('Selected route is unavailable')
    s['method']=s['routes'][c-1][0] if c else 'auto'
    save_state(s)
    run('systemctl','enable','--now','wtw-router')
    run('systemctl','restart','wtw-router')
    print('Selected method: '+s['method'])
def router():
    import threading, select
    s=state(); active=[None]
    def monitor():
        while True:
            active[0]=next((r for r in s['routes'] if (s.get('method','auto') in ('auto',r[0])) and probe(r,s) is not None),None)
            time.sleep(10)
    def forward(c,m):
        try:
            chosen=active[0]
            if not chosen: return
            r=next(x for x in m['routes'] if x[0]==chosen[0])
            with socket.create_connection((r[1],r[2]),timeout=5) as upstream:
                c.setblocking(True); upstream.settimeout(None)
                while True:
                    for src in select.select([c,upstream],[],[],300)[0]:
                        b=src.recv(65536)
                        if not b: return
                        (upstream if src is c else c).sendall(b)
        except OSError: pass
        finally: c.close()
    threading.Thread(target=monitor,daemon=True).start()
    def listen(m):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            listener.bind(('0.0.0.0',m['public'])); listener.listen(256)
            while True:
                c,_=listener.accept(); threading.Thread(target=forward,args=(c,m),daemon=True).start()
    ms=mappings(s)
    for m in ms[1:]: threading.Thread(target=listen,args=(m,),daemon=True).start()
    listen(ms[0])
def manage(remove=False):
    s=state()
    cmd='systemctl '+('disable --now' if remove else 'restart')+' wtw-tcpmux wtw-wssmux wtw-rathole wg-quick@wtw0'
    extra=' wtw-health wtw-wg-health wtw-wg-data' if s.get('foreign') else ' wtw-router'
    sp.run(['bash','-c',cmd+extra],check=False)
    if remove: (D/'state.json').unlink()
if '--router' in sys.argv: router(); sys.exit()
if '--join' in sys.argv: setup(); sys.exit()
if '--ports' in sys.argv: foreign_ports(); sys.exit()
while True:
    print('\nWTW TUNNEL MANAGER\n1. Setup & Test\n2. Status\n3. Restart\n4. Test again\n5. Remove (disable services)\n6. Add config ports\n7. List config ports\n8. Update script\n9. Select tunnel method\n10. Live connection check\n0. Exit')
    try:
        c=ask('Select')
        if c=='0': break
        if c=='1': setup()
        elif c in ('2','4'): test()
        elif c=='3': manage()
        elif c=='6': add_ports()
        elif c=='7': list_ports()
        elif c=='8': update(); break
        elif c=='9': select_method()
        elif c=='10': connection_check()
        elif c=='5' and ask('Confirm y/n','n')=='y': manage(True)
    except Exception as e: print('ERROR:',e)
PY
chmod 700 /usr/local/bin/wtwtunnel
exec /usr/local/bin/wtwtunnel "$@"
