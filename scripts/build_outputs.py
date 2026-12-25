#!/usr/bin/env python3
"""Build Clash Verge YAML + Loon URI subscription from pipeline final.json.
Nodes are renamed by verified exit country and grouped per region.
Usage: build_outputs.py <final.json> <date YYYY-MM-DD> <outdir>"""
import base64, json, os, sys, urllib.parse
import yaml

COUNTRY_ZH = {'US': '美国', 'SG': '新加坡', 'HK': '香港', 'JP': '日本',
              'TW': '台湾', 'KR': '韩国', 'GB': '英国', 'DE': '德国',
              'NL': '荷兰', 'FR': '法国', 'CA': '加拿大', 'AU': '澳大利亚',
              'CH': '瑞士', 'SE': '瑞典', 'PL': '波兰', 'ES': '西班牙',
              'IT': '意大利', 'BR': '巴西', 'IN': '印度', 'VN': '越南',
              'TH': '泰国', 'MY': '马来西亚', 'ID': '印度尼西亚',
              'PH': '菲律宾', 'TR': '土耳其', 'RU': '俄罗斯', 'UA': '乌克兰',
              'MX': '墨西哥', 'AR': '阿根廷', 'ZA': '南非', 'AE': '阿联酋',
              'CN': '中国大陆'}
REGION_ORDER = ['US', 'SG', 'HK', 'JP', 'TW', 'KR', 'GB', 'DE', 'NL', 'FR',
                'CA', 'AU']

def flag(cc):
    if len(cc) != 2 or not cc.isalpha():
        return '🌐'
    return ''.join(chr(0x1F1E6 + ord(ch) - 65) for ch in cc.upper())

def region_label(cc):
    return f"{flag(cc)}{COUNTRY_ZH.get(cc, cc)}"

def make_uri(p, name):
    """Best-effort share URI so Loon gets nodes that came from YAML sources."""
    t, server, port = p['type'], p['server'], p['port']
    frag = urllib.parse.quote(name)
    try:
        if t == 'ss':
            cred = base64.b64encode(
                f"{p['cipher']}:{p['password']}".encode()).decode()
            return f"ss://{cred}@{server}:{port}#{frag}"
        if t == 'trojan':
            q = {}
            if p.get('servername') or p.get('sni'):
                q['sni'] = p.get('servername') or p.get('sni')
            if p.get('skip-cert-verify'):
                q['allowInsecure'] = '1'
            qs = ('?' + urllib.parse.urlencode(q)) if q else ''
            return (f"trojan://{urllib.parse.quote(str(p['password']), safe='')}"
                    f"@{server}:{port}{qs}#{frag}")
        if t == 'vmess':
            net = p.get('network') or 'tcp'
            ws = p.get('ws-opts') or {}
            grpc = p.get('grpc-opts') or {}
            host = ''
            if ws.get('headers'):
                host = ws['headers'].get('Host') or ''
            obj = {'v': '2', 'ps': name, 'add': server, 'port': str(port),
                   'id': p['uuid'], 'aid': str(p.get('alterId') or 0),
                   'scy': p.get('cipher') or 'auto', 'net': net,
                   'type': 'none', 'host': host,
                   'path': ws.get('path') or grpc.get('grpc-service-name') or '',
                   'tls': 'tls' if p.get('tls') else '',
                   'sni': p.get('servername') or p.get('sni') or ''}
            return 'vmess://' + base64.b64encode(
                json.dumps(obj).encode()).decode()
        if t == 'vless':
            ro = p.get('reality-opts') or {}
            q = {'encryption': 'none',
                 'security': 'reality' if ro else ('tls' if p.get('tls') else 'none'),
                 'type': p.get('network') or 'tcp'}
            if p.get('servername'):
                q['sni'] = p['servername']
            if p.get('client-fingerprint'):
                q['fp'] = p['client-fingerprint']
            if ro.get('public-key'):
                q['pbk'] = ro['public-key']
            if ro.get('short-id'):
                q['sid'] = ro['short-id']
            if p.get('flow'):
                q['flow'] = p['flow']
            ws = p.get('ws-opts') or {}
            if ws.get('path'):
                q['path'] = ws['path']
            if ws.get('headers', {}).get('Host'):
                q['host'] = ws['headers']['Host']
            return (f"vless://{p['uuid']}@{server}:{port}?"
                    f"{urllib.parse.urlencode(q)}#{frag}")
        if t in ('anytls', 'hysteria2'):
            q = {}
            if p.get('sni') or p.get('servername'):
                q['sni'] = p.get('sni') or p.get('servername')
            if p.get('skip-cert-verify'):
                q['insecure'] = '1'
            if t == 'hysteria2' and p.get('obfs'):
                q['obfs'] = p['obfs']
                if p.get('obfs-password'):
                    q['obfs-password'] = p['obfs-password']
            qs = ('?' + urllib.parse.urlencode(q)) if q else ''
            return (f"{t}://{urllib.parse.quote(str(p.get('password', '')), safe='')}"
                    f"@{server}:{port}{qs}#{frag}")
        if t == 'tuic':
            q = {}
            if p.get('sni'):
                q['sni'] = p['sni']
            if p.get('skip-cert-verify'):
                q['allow_insecure'] = '1'
            qs = ('?' + urllib.parse.urlencode(q)) if q else ''
            return (f"tuic://{p.get('uuid', '')}:"
                    f"{urllib.parse.quote(str(p.get('password', '')), safe='')}"
                    f"@{server}:{port}{qs}#{frag}")
        if t == 'socks5':
            cred = ''
            if p.get('username'):
                cred = (urllib.parse.quote(str(p['username']), safe='') + ':' +
                        urllib.parse.quote(str(p.get('password') or ''), safe='') + '@')
            return f"socks5://{cred}{server}:{port}#{frag}"
        if t == 'http':
            cred = ''
            if p.get('username'):
                cred = (urllib.parse.quote(str(p['username']), safe='') + ':' +
                        urllib.parse.quote(str(p.get('password') or ''), safe='') + '@')
            scheme = 'https' if p.get('tls') else 'http'
            return f"{scheme}://{cred}{server}:{port}#{frag}"
    except Exception:
        return None
    return None

def main(final_path, date, outdir):
    final = json.load(open(final_path))
    seen, uniq = set(), []
    for c in final:
        if c.get('exit_ip') in seen:
            continue
        seen.add(c.get('exit_ip')); uniq.append(c)
    os.makedirs(outdir, exist_ok=True)
    proxies, uris, by_region = [], [], {}
    counters = {}
    for c in uniq:
        p = dict(c['proxy'])
        p.pop('dialer-proxy', None)
        cc = (c.get('exit_country') or '??').upper()
        counters[cc] = counters.get(cc, 0) + 1
        name = f"{region_label(cc)}-{counters[cc]:02d} {p['type'].upper()}"
        p['name'] = name
        proxies.append(p)
        by_region.setdefault(cc, []).append(name)
        if c.get('uri'):
            uris.append(c['uri'].split('#')[0] + '#' + urllib.parse.quote(name))
        else:
            uri = make_uri(p, name)
            if uri:
                uris.append(uri)
    names = [p['name'] for p in proxies]
    region_groups, region_names = [], []
    for cc in REGION_ORDER + sorted(c for c in by_region if c not in REGION_ORDER):
        if cc not in by_region:
            continue
        gname = region_label(cc)
        region_names.append(gname)
        region_groups.append(
            {'name': gname, 'type': 'url-test',
             'url': 'https://www.gstatic.com/generate_204',
             'interval': 300, 'tolerance': 50, 'proxies': by_region[cc]})
    cfg = {'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule',
           'log-level': 'info', 'ipv6': False, 'proxies': proxies,
           'proxy-groups': [
               {'name': '节点选择', 'type': 'select',
                'proxies': ['自动选择'] + region_names + names},
               {'name': '自动选择', 'type': 'url-test',
                'url': 'https://www.gstatic.com/generate_204',
                'interval': 300, 'tolerance': 50, 'proxies': names},
           ] + region_groups,
           'rules': ['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
                     'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
                     'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
                     'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
                     'DOMAIN-SUFFIX,cn,DIRECT', 'MATCH,节点选择']}
    clash_path = os.path.join(outdir, f'ClashVerge-{date}.yaml')
    loon_path = os.path.join(outdir, f'Loon-{date}.txt')
    yaml.safe_dump(cfg, open(clash_path, 'w'), allow_unicode=True, sort_keys=False)
    open(loon_path, 'w').write('\n'.join(uris) + '\n')
    print(json.dumps({'nodes': len(uniq), 'loon_uris': len(uris),
                      'by_region': {region_label(k): len(v)
                                    for k, v in by_region.items()},
                      'clash': clash_path, 'loon': loon_path},
                     ensure_ascii=False))

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], sys.argv[3])
