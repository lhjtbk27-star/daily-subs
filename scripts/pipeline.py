#!/usr/bin/env python3
"""Fetch subscription links, parse/dedupe nodes, delay-test via mihomo,
verify exit country for top candidates, emit Clash YAML + Loon URI list."""
import base64, concurrent.futures as cf, json, os, re, subprocess, sys, time
import urllib.parse, urllib.request, urllib.error
import yaml

BASE = os.environ.get('PROXY_SUBS_BASE') or os.path.expanduser('~/workspace/proxy-subs')
MIHOMO = os.environ.get('MIHOMO_BIN') or os.path.join(BASE, 'tools/mihomo')
CTRL = 'http://127.0.0.1:19090'
MIXED = 'http://127.0.0.1:17890'
UA = {'User-Agent': 'clash-verge/v2.4.0'}

def fetch(url, timeout=20):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, r.read().decode('utf-8', 'replace')

def b64d(s):
    s = s.strip().replace('-', '+').replace('_', '/')
    s += '=' * (-len(s) % 4)
    return base64.b64decode(s).decode('utf-8', 'replace')

KEEP = {'name','type','server','port','uuid','password','cipher','alterId','udp','tls',
 'skip-cert-verify','servername','sni','network','ws-opts','grpc-opts','h2-opts','http-opts',
 'flow','client-fingerprint','reality-opts','alpn','obfs','obfs-password','up','down','ports',
 'plugin','plugin-opts','congestion-controller','udp-relay-mode','reduce-rtt','heartbeat-interval',
 'disable-sni','ip-version','fingerprint','packet-encoding','xudp','tfo','mptcp','dialer-proxy',
 'encryption','ech-opts','ssr-protocol','ssr-obfs','protocol-param','obfs-param','auth-str','auth',
 'recv-window','recv-window-conn','disable-mtu-discovery','hop-interval','username'}

def clean_proxy(p):
    if not isinstance(p, dict): return None
    q = {k: v for k, v in p.items() if k in KEEP and v not in (None, '', [])}
    if not all(k in q for k in ('type', 'server', 'port')): return None
    try: q['port'] = int(q['port'])
    except Exception: return None
    q['name'] = str(q.get('name') or f"{q['type']}-{q['server']}:{q['port']}").strip()
    q['type'] = str(q['type']).lower()
    if q['type'] in ('hysteria', 'hysteria2'): q['type'] = 'hysteria2'
    if q['type'] == 'ssr': return None
    return q

def parse_uri(uri):
    uri = uri.strip()
    m = re.match(r'(vmess|vless|trojan|ss|hysteria2|hy2|tuic)://', uri)
    if not m: return None
    scheme = m.group(1)
    try:
        if scheme == 'vmess':
            j = json.loads(b64d(uri[8:].split('#')[0]))
            p = {'name': j.get('ps') or 'vmess', 'type': 'vmess', 'server': j['add'],
                 'port': int(j['port']), 'uuid': j['id'], 'alterId': int(j.get('aid') or 0),
                 'cipher': j.get('scy') or 'auto', 'udp': True}
            net = j.get('net') or 'tcp'
            if net != 'tcp': p['network'] = net
            if str(j.get('tls')).lower() in ('tls', 'true', '1'):
                p['tls'] = True
                if j.get('sni'): p['servername'] = j['sni']
            if net == 'ws':
                p['ws-opts'] = {'path': j.get('path') or '/'}
                if j.get('host'): p['ws-opts']['headers'] = {'Host': j['host']}
            if net == 'grpc':
                p['grpc-opts'] = {'grpc-service-name': j.get('path') or ''}
            return clean_proxy(p)
        u = urllib.parse.urlparse(uri)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        name = urllib.parse.unquote(u.fragment) or scheme
        host, port = u.hostname, u.port
        if not host or not port: return None
        user = urllib.parse.unquote(u.username or '')
        pw = urllib.parse.unquote(u.password or '')
        if scheme == 'ss':
            if pw:
                cipher, password = user, pw
            else:
                dec = b64d(user)
                cipher, _, password = dec.partition(':')
            p = {'name': name, 'type': 'ss', 'server': host, 'port': port,
                 'cipher': cipher, 'password': password, 'udp': True}
            if q.get('plugin'):
                plug = urllib.parse.unquote(q['plugin'])
                parts = plug.split(';')
                p['plugin'] = parts[0]
                opts = {}
                for kv in parts[1:]:
                    if '=' in kv:
                        k, v = kv.split('=', 1); opts[k] = v
                if opts: p['plugin-opts'] = opts
            return clean_proxy(p)
        if scheme in ('hysteria2', 'hy2'):
            p = {'name': name, 'type': 'hysteria2', 'server': host, 'port': port,
                 'password': user or pw, 'udp': True}
            if q.get('sni'): p['sni'] = q['sni']
            if q.get('insecure') in ('1', 'true'): p['skip-cert-verify'] = True
            if q.get('obfs'):
                p['obfs'] = q['obfs']
                if q.get('obfs-password'): p['obfs-password'] = q['obfs-password']
            return clean_proxy(p)
        if scheme == 'tuic':
            p = {'name': name, 'type': 'tuic', 'server': host, 'port': port,
                 'uuid': user, 'password': pw, 'udp': True}
            if q.get('sni'): p['sni'] = q['sni']
            if q.get('alpn'): p['alpn'] = q['alpn'].split(',')
            if q.get('congestion_control'): p['congestion-controller'] = q['congestion_control']
            if q.get('allow_insecure') in ('1', 'true'): p['skip-cert-verify'] = True
            return clean_proxy(p)
        # vless / trojan
        p = {'name': name, 'type': scheme, 'server': host, 'port': port, 'udp': True}
        if scheme == 'vless':
            p['uuid'] = user
            if q.get('flow'): p['flow'] = q['flow']
            if q.get('encryption') and q['encryption'] != 'none': p['encryption'] = q['encryption']
        else:
            p['password'] = user or pw
            p['tls'] = True
        sec = (q.get('security') or '').lower()
        if sec in ('tls', 'reality'):
            p['tls'] = True
            if q.get('sni'): p['servername'] = q['sni']
            if q.get('fp'): p['client-fingerprint'] = q['fp']
            if sec == 'reality':
                p['reality-opts'] = {'public-key': q.get('pbk', ''), 'short-id': q.get('sid', '')}
            if q.get('alpn'): p['alpn'] = q['alpn'].split(',')
            if q.get('allowInsecure') in ('1', 'true') or q.get('insecure') in ('1', 'true'):
                p['skip-cert-verify'] = True
        net = (q.get('type') or 'tcp').lower()
        if net in ('ws', 'grpc', 'h2', 'http', 'xhttp'):
            p['network'] = 'h2' if net == 'http' else net
            if net == 'ws':
                p['ws-opts'] = {'path': q.get('path') or '/'}
                if q.get('host'): p['ws-opts']['headers'] = {'Host': q['host']}
            if net == 'grpc':
                p['grpc-opts'] = {'grpc-service-name': q.get('serviceName') or ''}
            if net in ('h2', 'http'):
                p['h2-opts'] = {'path': q.get('path') or '/'}
                if q.get('host'): p['h2-opts']['host'] = [q['host']]
        return clean_proxy(p)
    except Exception:
        return None

def parse_content(text):
    """Return list of (proxy_dict, uri_or_None)."""
    out = []
    t = text.strip()
    if 'proxies:' in t[:200000] or '"proxies"' in t[:200000] or t.startswith('proxies'):
        try:
            doc = yaml.safe_load(t)
            if isinstance(doc, dict) and isinstance(doc.get('proxies'), list):
                for p in doc['proxies']:
                    cp = clean_proxy(p)
                    if cp: out.append((cp, None))
                return out
        except Exception:
            pass
    body = t
    if '://' not in t[:500]:
        try: body = b64d(t)
        except Exception: body = t
    for line in body.splitlines():
        line = line.strip()
        if '://' in line:
            p = parse_uri(line)
            if p: out.append((p, line))
    return out

def dedupe_key(p):
    cred = p.get('uuid') or p.get('password') or ''
    extra = json.dumps({k: p.get(k) for k in ('network','tls','servername','sni','flow','reality-opts','ws-opts','grpc-opts','cipher')}, sort_keys=True, default=str)
    return (p['type'], str(p['server']).lower(), p['port'], cred, extra)

US_RE = re.compile(r'(🇺🇸|\bUS\b|USA|United States|America|美国|洛杉矶|纽约|西雅图|硅谷|圣何塞|芝加哥|达拉斯|凤凰城|拉斯维加斯|Los Angeles|New York|Seattle|San Jose|Chicago|Dallas)', re.I)
PROTO_RANK = {'vless': 0, 'trojan': 1, 'hysteria2': 2, 'ss': 3, 'vmess': 4, 'tuic': 5}

# Region guess from node name, only for stratified sampling; the real region
# is verified later by exit-IP lookup. Order = priority for sampling/output.
REGION_PATTERNS = [
    ('US', US_RE),
    ('SG', re.compile(r'(🇸🇬|\bSG\b|Singapore|新加坡|狮城)', re.I)),
    ('HK', re.compile(r'(🇭🇰|\bHK\b|Hong ?Kong|香港)', re.I)),
    ('JP', re.compile(r'(🇯🇵|\bJP\b|Japan|日本|东京|大阪|Tokyo|Osaka)', re.I)),
    ('TW', re.compile(r'(🇹🇼|\bTW\b|Taiwan|台湾|台北|Taipei)', re.I)),
    ('KR', re.compile(r'(🇰🇷|\bKR\b|Korea|韩国|首尔|Seoul)', re.I)),
    ('GB', re.compile(r'(🇬🇧|\bGB\b|\bUK\b|United Kingdom|Britain|英国|伦敦|London)', re.I)),
    ('DE', re.compile(r'(🇩🇪|\bDE\b|Germany|德国|法兰克福|Frankfurt)', re.I)),
    ('NL', re.compile(r'(🇳🇱|\bNL\b|Netherlands|荷兰|阿姆斯特丹|Amsterdam)', re.I)),
    ('FR', re.compile(r'(🇫🇷|\bFR\b|France|法国|巴黎|Paris)', re.I)),
    ('CA', re.compile(r'(🇨🇦|\bCA\b|Canada|加拿大|多伦多|Toronto)', re.I)),
    ('AU', re.compile(r'(🇦🇺|\bAU\b|Australia|澳大利亚|悉尼|Sydney)', re.I)),
]
REGION_ORDER = [c for c, _ in REGION_PATTERNS]
# Final keep-quota per verified exit country; unlisted countries keep 3.
REGION_QUOTA = {'US': 15, 'SG': 8, 'HK': 8, 'JP': 8, 'TW': 8, 'KR': 8,
                'GB': 5, 'DE': 5, 'NL': 5, 'FR': 5, 'CA': 5, 'AU': 5}
DEFAULT_QUOTA = 3

def guess_region(name):
    for code, rx in REGION_PATTERNS:
        if rx.search(name or ''):
            return code
    return 'OTHER'

def stratified(items, cap, key):
    """Round-robin across guessed-region buckets so every region gets tested,
    instead of one big region eating the whole test budget."""
    buckets = {}
    for it in items:
        buckets.setdefault(guess_region(it.get('orig_name') or it['proxy']['name']), []).append(it)
    for b in buckets.values():
        b.sort(key=key)
    order = [c for c in REGION_ORDER if c in buckets] + \
            [c for c in buckets if c not in REGION_ORDER]
    out, idx = [], 0
    while len(out) < cap:
        progressed = False
        for c in order:
            b = buckets[c]
            if idx < len(b):
                out.append(b[idx]); progressed = True
                if len(out) >= cap:
                    break
        if not progressed:
            break
        idx += 1
    return out

def main(urls_file, outdir, test_cap=2500, final_n=30):
    os.makedirs(outdir, exist_ok=True)
    urls = [l.strip() for l in open(urls_file)
            if l.strip() and not l.strip().startswith('#')]
    stats = []
    pool = {}
    def job(iu):
        i, url = iu
        try:
            status, text = fetch(url)
            nodes = parse_content(text)
            return i, url, status, len(text), nodes, None
        except Exception as e:
            return i, url, None, 0, [], f'{type(e).__name__}: {e}'
    with cf.ThreadPoolExecutor(12) as ex:
        results = list(ex.map(job, enumerate(urls, 1)))
    for i, url, status, size, nodes, err in sorted(results):
        stats.append({'idx': i, 'url': url, 'status': status, 'bytes': size,
                      'nodes': len(nodes), 'error': err})
        for p, uri in nodes:
            k = dedupe_key(p)
            if k not in pool:
                pool[k] = {'proxy': p, 'uri': uri, 'src': i}
            elif uri and not pool[k]['uri']:
                pool[k]['uri'] = uri
    items = list(pool.values())
    print(f'links={len(urls)} ok={sum(1 for s in stats if s["nodes"]>0)} '
          f'raw_nodes={sum(s["nodes"] for s in stats)} deduped={len(items)}', flush=True)
    def sort_key(it):
        p = it['proxy']
        return (1 if p['type'] in ('hysteria2','tuic') else 0, PROTO_RANK.get(p['type'], 9), it['src'])
    test_items = stratified(items, test_cap, sort_key)
    # unique names for mihomo
    for n, it in enumerate(test_items):
        it['tname'] = f"N{n:05d}"
        it['orig_name'] = it['proxy']['name']
        it['proxy'] = dict(it['proxy'], name=it['tname'])
    egress = os.environ.get('https_proxy') or os.environ.get('HTTPS_PROXY') or ''
    relay_path = os.path.join(BASE, 'egress_relay.py')
    test_proxies = []
    relay = None
    if egress and os.path.exists(relay_path):
        relay = subprocess.Popen([sys.executable, relay_path, '17893'],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(0.8)
        test_proxies.append({'name': 'EGRESS', 'type': 'socks5', 'server': '127.0.0.1', 'port': 17893})
        for it in test_items: it['proxy']['dialer-proxy'] = 'EGRESS'
    cfg = {'mixed-port': 17890, 'external-controller': '127.0.0.1:19090',
           'mode': 'rule', 'log-level': 'warning', 'ipv6': False,
           'proxies': test_proxies + [it['proxy'] for it in test_items],
           'proxy-groups': [{'name': 'SELECT', 'type': 'select',
                             'proxies': [it['tname'] for it in test_items]}],
           'rules': ['MATCH,SELECT']}
    cfg_path = os.path.join(outdir, 'test-config.yaml')
    removed = []
    for _ in range(400):
        with open(cfg_path, 'w') as f: yaml.safe_dump(cfg, f, allow_unicode=True)
        r = subprocess.run([MIHOMO, '-t', '-d', outdir, '-f', cfg_path],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 0: break
        out = r.stdout + r.stderr
        m = re.search(r'proxy (N\d+)', out) or re.search(r'(N\d{5})', out)
        if m:
            bad = m.group(1)
        else:
            mi = re.search(r'proxy (\d+):', out)
            if not mi or int(mi.group(1)) >= len(cfg['proxies']):
                print('CONFIG ERROR:', out[-2000:]); sys.exit(1)
            bad = cfg['proxies'][int(mi.group(1))]['name']
        removed.append(bad)
        cfg['proxies'] = [p for p in cfg['proxies'] if p['name'] != bad]
        cfg['proxy-groups'][0]['proxies'].remove(bad)
    print(f'config ok, removed_invalid={len(removed)} testing={len(cfg["proxies"])}', flush=True)
    alive_names = {p['name'] for p in cfg['proxies']}
    test_items = [it for it in test_items if it['tname'] in alive_names]
    proc = subprocess.Popen([MIHOMO, '-d', outdir, '-f', cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                urllib.request.urlopen(CTRL + '/version', timeout=2); break
            except Exception: time.sleep(0.3)
        def delay(it):
            u = (CTRL + '/proxies/' + urllib.parse.quote(it['tname']) +
                 '/delay?url=' + urllib.parse.quote('https://www.gstatic.com/generate_204') +
                 '&timeout=8000')
            try:
                with urllib.request.urlopen(u, timeout=12) as r:
                    return it, json.load(r).get('delay')
            except Exception:
                return it, None
        ok = []
        done = 0
        with cf.ThreadPoolExecutor(24) as ex:
            for it, d in ex.map(delay, test_items):
                done += 1
                if d: it['delay'] = d; ok.append(it)
                if done % 500 == 0: print(f'delay tested {done}, ok {len(ok)}', flush=True)
        ok.sort(key=lambda it: it['delay'])
        print(f'delay ok={len(ok)}', flush=True)
        # Exit-country check, stratified by guessed region so every region's
        # quota can fill; real region comes from the exit IP, not the name.
        ordered = stratified(ok, len(ok), lambda it: it['delay'])
        checked, exit_counts = [], {}
        for it in ordered[:300]:
            guess = guess_region(it.get('orig_name', ''))
            if exit_counts.get(guess, 0) >= REGION_QUOTA.get(guess, DEFAULT_QUOTA) \
                    and len(checked) >= 80:
                continue
            try:
                req = urllib.request.Request(CTRL + '/proxies/SELECT', method='PUT',
                    data=json.dumps({'name': it['tname']}).encode(),
                    headers={'Content-Type': 'application/json'})
                urllib.request.urlopen(req, timeout=5).read()
                r = subprocess.run(['curl', '-s', '-m', '6', '-x', MIXED,
                                    'http://ip-api.com/json/?fields=status,countryCode,country,query'],
                                   capture_output=True, text=True, timeout=10)
                j = json.loads(r.stdout)
                if j.get('status') == 'success':
                    it['exit_country'] = j['countryCode']; it['exit_ip'] = j['query']
                    checked.append(it)
                    exit_counts[j['countryCode']] = exit_counts.get(j['countryCode'], 0) + 1
            except Exception:
                pass
            if len(checked) >= 100 and all(
                    exit_counts.get(c, 0) >= q for c, q in REGION_QUOTA.items()):
                break
        print(f'exit checked ok={len(checked)} by_country={exit_counts}', flush=True)
    finally:
        proc.terminate()
        if relay: relay.terminate()
    # Final selection: per verified exit country keep the fastest few
    # (unique exit IPs), regions in priority order.
    by_country = {}
    for c in sorted(checked, key=lambda c: c['delay']):
        by_country.setdefault(c['exit_country'], []).append(c)
    final, seen_exit = [], set()
    for cc in REGION_ORDER + sorted(c for c in by_country if c not in REGION_ORDER):
        kept = 0
        for c in by_country.get(cc, []):
            if kept >= REGION_QUOTA.get(cc, DEFAULT_QUOTA):
                break
            if c.get('exit_ip') in seen_exit:
                continue
            seen_exit.add(c.get('exit_ip'))
            final.append(c); kept += 1
    for c in final: c['proxy'].pop('dialer-proxy', None)
    json.dump({'links': stats, 'deduped': len(items), 'tested': len(test_items),
               'delay_ok': len(ok), 'exit_checked': len(checked),
               'final': [{'name': c.get('orig_name'), 'type': c['proxy']['type'],
                          'server': c['proxy']['server'], 'port': c['proxy']['port'],
                          'delay_ms_cloud': c['delay'], 'exit': c.get('exit_country'),
                          'has_uri': bool(c.get('uri')), 'src_link': c['src']} for c in final]},
              open(os.path.join(outdir, 'report.json'), 'w'), ensure_ascii=False, indent=1)
    json.dump(final, open(os.path.join(outdir, 'final.json'), 'w'), ensure_ascii=False)
    final_by = {}
    for c in final:
        final_by[c['exit_country']] = final_by.get(c['exit_country'], 0) + 1
    print(json.dumps({'final': len(final), 'by_country': final_by,
                      'with_uri': len([c for c in final if c.get("uri")])},
                     ensure_ascii=False))

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2],
         int(sys.argv[3]) if len(sys.argv) > 3 else 2500)
