#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
[[ $EUID == 0 ]] || { echo "Run as root"; exit 1; }
D=/etc/wtwtunnel
mkdir -p "$D"; chmod 700 "$D"; umask 077
apt-get update -qq
apt-get install -y -qq python3 openssh-client wireguard-tools curl openssl socat unzip ca-certificates
cat > /usr/local/bin/wtwtunnel <<'PY'
#!/usr/bin/env python3
import os, subprocess as sp, json, time, socket, secrets, ipaddress, pathlib, sys
D=pathlib.Path('/etc/wtwtunnel')
def run(*a, data=None):
    return sp.check_output(a,input=data,text=True).strip()
def ask(q,default=''):
    return input(q+(' ['+default+']' if default else '')+': ').strip() or default
def port(q,d):
    p=int(ask(q,str(d)))
    if not 1024<=p<=65535: raise ValueError('Port must be 1024-65535')
    return p
def setup():
    ip=str(ipaddress.IPv4Address(ask('Foreign server IPv4')))
    sshport=int(ask('SSH port','22'))
    remote=['ssh','-p',str(sshport),'-o','ConnectTimeout=10','root@'+ip]
    def r(cmd): return run(*remote,cmd)
    def put(path,body):
        run(*remote,'umask 077; cat > '+path,data=body)
    print('Confirm SSH host fingerprint and authenticate. SSH key recommended.')
    r('mkdir -p /etc/wtwtunnel; chmod 700 /etc/wtwtunnel; apt-get update -qq && apt-get install -y -qq wireguard-tools socat curl unzip openssl python3 ca-certificates')
    public=port('Public TCP port on Iran',2020)
    target=port('Existing service port on foreign server',2020)
    base=port('First tunnel control port',31000)
    if base>65520 or public in range(base,base+12): raise ValueError('Port overlap')
    if (D/'state.json').exists(): raise ValueError('Remove existing setup first')
    # Require existing service and avoid overwriting listeners.
    r('ss -lntH | grep -E ":'+str(target)+'[[:space:]]" >/dev/null')
    token=secrets.token_hex(32)
    def write(path,body): pathlib.Path(path).write_text(body)
    def unit(name,cmd,remote_side=False):
        body='[Unit]\nDescription=WTW '+name+'\nAfter=network-online.target\nWants=network-online.target\n[Service]\nExecStart='+cmd+'\nRestart=always\nRestartSec=3\n[Install]\nWantedBy=multi-user.target\n'
        path='/etc/systemd/system/wtw-'+name+'.service'
        if remote_side:
            put(path,body); r('systemctl daemon-reload; systemctl enable --now wtw-'+name)
        else:
            write(path,body); run('systemctl','daemon-reload'); run('systemctl','enable','--now','wtw-'+name)
    # Download upstream release assets for amd64/arm64; fail explicitly if unavailable.
    installer="""python3 - <<'INSTALL'
import urllib.request,json,platform,tarfile,zipfile,io,os
arch={'x86_64':'amd64','aarch64':'arm64'}[platform.machine()]
for repo,name in [('Musixal/Backhaul','backhaul'),('rathole-org/rathole','rathole')]:
    assets=json.load(urllib.request.urlopen('https://api.github.com/repos/'+repo+'/releases/latest'))['assets']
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
    run('bash','-c',installer); r(installer)
    localkey=run('wg','genkey'); localpub=run('wg','pubkey',data=localkey+'\n')
    remotekey=r('wg genkey'); remotepub=run('wg','pubkey',data=remotekey+'\n')
    write('/etc/wireguard/wtw0.conf',f'[Interface]\nPrivateKey = {localkey}\nAddress = 10.203.77.1/30\nListenPort = {base}\n[Peer]\nPublicKey = {remotepub}\nAllowedIPs = 10.203.77.2/32\n')
    iran=str(ipaddress.IPv4Address(ask('Iran public IPv4')))
    put('/etc/wireguard/wtw0.conf',f'[Interface]\nPrivateKey = {remotekey}\nAddress = 10.203.77.2/30\n[Peer]\nPublicKey = {localpub}\nAllowedIPs = 10.203.77.1/32\nEndpoint = {iran}:{base}\nPersistentKeepalive = 15\n')
    run('systemctl','enable','--now','wg-quick@wtw0'); r('systemctl enable --now wg-quick@wtw0')
    # Dedicated health endpoint on foreign host; verify response through each actual tunnel.
    health=base+4
    put('/etc/wtwtunnel/health.py', 'from http.server import HTTPServer,BaseHTTPRequestHandler\nclass H(BaseHTTPRequestHandler):\n def do_GET(self):\n  self.send_response(200); self.end_headers(); self.wfile.write('+repr(token.encode())+')\nHTTPServer(("127.0.0.1",'+str(health)+'),H).serve_forever()\n')
    unit('health','/usr/bin/python3 /etc/wtwtunnel/health.py',True)
    unit('wg-health',f'/usr/bin/socat TCP-LISTEN:{health},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{health}',True)
    unit('wg-data',f'/usr/bin/socat TCP-LISTEN:{target},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{target}',True) if False else None
    # Use distinct private WG forwarding port to avoid wildcard service conflict.
    unit('wg-data',f'/usr/bin/socat TCP-LISTEN:{base+5},bind=10.203.77.2,reuseaddr,fork TCP:127.0.0.1:{target}',True)
    routes=[['WireGuard','10.203.77.2',base+5,health]]
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','365','-subj','/CN='+iran,'-keyout',str(D/'tls.key'),'-out',str(D/'tls.crt'))
    for i,mode in enumerate(['tcpmux','wssmux'],1):
        ctl=base+i; hp=base+6+i*2; dp=hp+1
        server=f'[server]\nbind_addr = "0.0.0.0:{ctl}"\ntransport = "{mode}"\ntoken = "{token}"\nweb_port = 0\nskip_optz = true\nports = ["127.0.0.1:{hp}=127.0.0.1:{health}", "127.0.0.1:{dp}=127.0.0.1:{target}"]\n'
        if mode=='wssmux': server+='tls_cert = "/etc/wtwtunnel/tls.crt"\ntls_key = "/etc/wtwtunnel/tls.key"\n'
        client=f'[client]\nremote_addr = "{iran}:{ctl}"\ntransport = "{mode}"\ntoken = "{token}"\nweb_port = 0\nskip_optz = true\n'
        write(D/(mode+'.toml'),server); put('/etc/wtwtunnel/'+mode+'.toml',client)
        unit(mode,'/usr/local/bin/backhaul -c /etc/wtwtunnel/'+mode+'.toml')
        unit(mode,'/usr/local/bin/backhaul -c /etc/wtwtunnel/'+mode+'.toml',True)
        routes.append([mode,'127.0.0.1',dp,hp])
    hp=base+12; dp=base+13
    server=f'[server]\nbind_addr = "0.0.0.0:{base+3}"\n'
    client=f'[client]\nremote_addr = "{iran}:{base+3}"\n'
    for name,p,t in [('health',hp,health),('data',dp,target)]:
        server+=f'[server.services.{name}]\ntoken = "{token}"\nbind_addr = "127.0.0.1:{p}"\n'
        client+=f'[client.services.{name}]\ntoken = "{token}"\nlocal_addr = "127.0.0.1:{t}"\n'
    write(D/'rathole.toml',server); put('/etc/wtwtunnel/rathole.toml',client)
    unit('rathole','/usr/local/bin/rathole /etc/wtwtunnel/rathole.toml'); unit('rathole','/usr/local/bin/rathole /etc/wtwtunnel/rathole.toml',True)
    routes.append(['Rathole','127.0.0.1',dp,hp])
    write(D/'state.json',json.dumps(dict(routes=routes,token=token,public=public,ip=ip,sshport=sshport)))
    print('Allow inbound UDP',base,'and TCP',str(base+1)+'-'+str(base+3),'on Iran firewall from foreign IP. Allow public TCP',public)
    time.sleep(8); test()
    if ask('Enable automatic failover? y/n','y')=='y': unit('router','/usr/local/bin/wtwtunnel --router')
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
    for route in s['routes']:
        ms=probe(route,s)
        print(route[0], 'OPEN '+str(ms)+' ms' if ms is not None else 'FAILED / unavailable')
def router():
    import threading, select
    s=state(); active=[None]
    def monitor():
        while True:
            active[0]=next((r for r in s['routes'] if probe(r,s) is not None),None)
            time.sleep(10)
    def forward(c):
        try:
            r=active[0]
            if not r: return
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
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        listener.bind(('0.0.0.0',s['public'])); listener.listen(256)
        while True:
            c,_=listener.accept(); threading.Thread(target=forward,args=(c,),daemon=True).start()
def manage(remove=False):
    s=state()
    cmd='systemctl '+('disable --now' if remove else 'restart')+' wtw-tcpmux wtw-wssmux wtw-rathole wg-quick@wtw0'
    run('ssh','-p',str(s['sshport']),'root@'+s['ip'],cmd+' wtw-health wtw-wg-health wtw-wg-data')
    sp.run(['bash','-c',cmd+' wtw-router'],check=False)
    if remove: (D/'state.json').unlink()
if '--router' in sys.argv: router(); sys.exit()
while True:
    print('\nWTW TUNNEL MANAGER\n1. Setup & Test\n2. Status\n3. Restart\n4. Test again\n5. Remove (disable services)\n0. Exit')
    try:
        c=ask('Select')
        if c=='0': break
        if c=='1': setup()
        elif c in ('2','4'): test()
        elif c=='3': manage()
        elif c=='5' and ask('Confirm y/n','n')=='y': manage(True)
    except Exception as e: print('ERROR:',e)
PY
chmod 700 /usr/local/bin/wtwtunnel
exec /usr/local/bin/wtwtunnel
