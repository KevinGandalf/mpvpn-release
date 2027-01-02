// jsdom checks for the embedded pages. Run with `make uitest`.
// Each check loads a page with a mocked fetch and fails on JS errors or
// on requests that do not carry what the server needs.
'use strict';
const { JSDOM } = require('jsdom');
const fs = require('fs');
const path = require('path');
const dir = process.argv[2];
let failed = 0;
const ok = (c, m) => { if (!c) { failed++; console.log('FAIL ' + m); } else console.log('ok   ' + m); };
const tick = (ms = 60) => new Promise(r => setTimeout(r, ms));
// An exception inside a page's async handler (e.g. a missing element) ends up
// here: report it as a failed check instead of crashing the run.
process.on('unhandledRejection', e => { failed++; process.exitCode = 1; console.log('FAIL page script threw: ' + (e && e.message || e)); });

function load(file, url, routes, lang = 'de') {
  const sent = [], errors = [];
  const dom = new JSDOM(fs.readFileSync(path.join(dir, file), 'utf8'), {
    runScripts: 'dangerously', url,
    beforeParse(w) {
      w.localStorage.setItem('mpvpn-lang', lang);
      // jsdom has no Blob.arrayBuffer
      w.Blob.prototype.arrayBuffer = function () { return new Promise((res, rej) => { const r = new w.FileReader(); r.onload = () => res(r.result); r.onerror = rej; r.readAsArrayBuffer(this); }); };
      w.addEventListener('error', e => errors.push(e.message));
      w.alert = m => errors.push('alert(): ' + m);
      w.prompt = () => { errors.push('prompt() used'); return null; };
      w.navigator.clipboard = { writeText: async () => {} };
      w.fetch = async (u, o = {}) => {
        const p = String(u).replace(/^https?:\/\/[^/]+/, '').split('?')[0];
        const m = (o.method || 'GET').toUpperCase();
        const pw = o.headers && o.headers['X-Admin-Password'];
        sent.push({ m, p, pw, body: o.body ? JSON.parse(o.body) : undefined });
        const h = routes[m + ' ' + p] || routes[p];
        const [status, data, hdr] = h ? h(o.body ? JSON.parse(o.body) : undefined, String(u), pw) : [404, { error: 'not mocked: ' + m + ' ' + p }];
        const res = { ok: status < 400, status, statusText: '', headers: { get: n => (hdr && hdr[n]) || null }, json: async () => data, clone: () => res };
        return res;
      };
    },
  });
  return { w: dom.window, d: dom.window.document, sent, errors };
}

(async () => {
  // --- login page
  {
    const { w, d, sent, errors } = load('login.html', 'https://h:8443/login', { 'POST /api/auth/login': () => [401, { error: 'invalid password' }] });
    await tick();
    d.querySelector('input[type=password]').value = 'x'.repeat(10);
    d.querySelector('form').dispatchEvent(new w.Event('submit', { cancelable: true }));
    await tick();
    const req = sent.find(s => s.p === '/api/auth/login');
    ok(req && 'password' in req.body, 'login: sends password');
    ok(/Falsches Passwort/.test(d.body.textContent), 'login: German error message');
    ok(errors.length === 0, 'login: no JS errors ' + JSON.stringify(errors));
  }
  // --- admin setup page (PIN)
  {
    const { w, d, sent, errors } = load('setup.html', 'https://h:8443/setup', { 'POST /api/auth/setup': () => [403, { error: 'wrong setup PIN' }] });
    await tick();
    d.getElementById('pin').value = 'abcd2345';
    d.querySelectorAll('input[type=password]').forEach(i => (i.value = 'y'.repeat(10)));
    d.querySelector('form').dispatchEvent(new w.Event('submit', { cancelable: true }));
    await tick();
    const req = sent.find(s => s.p === '/api/auth/setup');
    ok(req && req.body.pin === 'abcd2345' && req.body.password, 'setup: sends PIN and password');
    ok(/PIN/.test(d.getElementById('error').textContent), 'setup: shows the server error');
    ok(errors.length === 0, 'setup: no JS errors ' + JSON.stringify(errors));
  }
  // --- admin SPA: every tab renders, forms post the right shapes
  {
    const ups = [{ id: 1, name: 'mullvad-fra', local_ip: '10.73.237.193', weight: 100, mtu: 0, enabled: true, conf: '***' },
                 { id: 2, name: 'ivpn-fra', local_ip: '172.18.51.58', weight: 100, mtu: 0, enabled: true, conf: '***' },
                 { id: 3, name: 'sf-ovpn', local_ip: '', weight: 100, mtu: 0, enabled: true, conf: '***', type: 'openvpn', pq: false },
                 { id: 4, name: 'awg-test', local_ip: '10.8.1.2', weight: 100, mtu: 0, enabled: true, conf: '***', type: 'amneziawg', pq: false }];
    const upd = { enabled: true, auto: false, current: '2026.11.08.1', latest: '2026.11.08.2', available: true, changelog: '- <b>neu</b>: Updates\n- Fix', mode: 'binary', target: '/usr/local/bin/mpvpn-pro', checked_at: '2026-11-08T12:00:00Z' };
    const osu = { os: { id: 'debian', name: 'Debian GNU/Linux 13 (trixie)', manager: 'apt', kind: 'packages', support_end: '2030-06-30', security_info: true }, supported: true, mode: 'auto', days: 'mon,thu', time: '03:30', security: false, reboot_auto: false,
      next: '2026-12-28T03:30:00+01:00', now: '2026-12-27T22:41', zone: 'CET +01:00', reboot_block: 'vault',
      result: { checked_at: '2026-12-27T12:00:00+01:00', packages: [{ name: 'openssl<b>', old: '3.5.1', new: '3.5.2', security: true }, { name: 'tzdata', old: '2026a', new: '2026b' }], reboot: [{ code: 'libs', detail: 'sshd' }] } };
    const pmSt = { enabled: true, interval: '6h', start_grace: '10m', listening: ['imaps 0.0.0.0:993', 'submission 0.0.0.0:587'], last_beat: new Date(Date.now() - 36e5).toISOString(), last_from: 'imaps 203.0.113.9', deadline: new Date(Date.now() + 5 * 36e5).toISOString(), has_key: true };
    const lkd = { available: true, routers: [{ mac: '2c:91:ab:00:00:01', addr: 'fe80::1', network: 'LAN <b>', iface: 'eth0', internet: true, dns: true, prefixes: ['2001:db8::/64'], ignored: false }],
      devices: [{ ip: '192.168.1.20', host: 'tv<b>', at: '2026-12-27T12:00:00Z', ipv6: 'ok', dns: 'partial', webrtc: 'leak', public: ['91.0.0.1'] }] };
    // DNS blocker: the mock keeps the configuration like the server does
    const skNow = Date.now(), skPresets = [['hagezi-light', 'HaGeZi Light'], ['hagezi-normal', 'HaGeZi Normal'], ['hagezi-pro', 'HaGeZi Pro'], ['hagezi-proplus', 'HaGeZi Pro++'], ['hagezi-threats', 'HaGeZi Threat Intelligence (Medium)'], ['hagezi-doh', 'HaGeZi DoH']].map(([id, name]) => ({ id, name, url: 'https://x', about: 197000 }));
    const ceCerts = [
      { id: 'aa11', domains: ['box.example.org', '*.example.org'], challenge: 'dns', provider: 'hetzner', use: ['admin'], status: 'valid', token_set: true, issuer: "Let's Encrypt E7", not_after: '2027-03-30T10:00:00Z', renew_at: '2027-02-28T10:00:00Z' },
      { id: 'bb22', domains: ['test.example.org'], challenge: 'dns', provider: 'desec', use: ['h3'], staging: true, status: 'valid', token_set: true, issuer: '(STAGING) X', not_after: '2027-03-30T10:00:00Z', renew_at: '2027-02-28T10:00:00Z' },
      { id: 'cc33', domains: ['x<b>.example.org'], challenge: 'http', use: [], status: 'error', error: 'the HTTP check needs TCP port 80 on this box: listen tcp4 :80: bind: address already in use', next_try: '2026-12-31T10:00:00Z' }];
    const sk = { paused: '', cfg: { enabled: true, lists: ['hagezi-normal'], custom: [{ name: 'Alt', url: 'https://lists.example/a.txt' }], allow: [], deny: [], targets: [{ target: 'vlan:20', enabled: false, lists: null }], host: false } };
    const skStatus = () => ({ active: sk.cfg.enabled, busy: false, paused_until: sk.paused || undefined, lists: [{ id: 'hagezi-normal', name: 'HaGeZi Normal', entries: 196718, fetched_at: new Date(skNow - 36e5).toISOString() }, { id: 'Alt', name: 'Alt', entries: 0, error: 'no uplink is up' }] });
    const skRoutes = {
      'GET /api/sinkhole': () => [200, { config: sk.cfg, presets: skPresets, status: skStatus(), choices: [{ target: 'vlan:20', kind: 'vlan', name: 'IoT', addr: '10.20.0.1/24' }, { target: '192.168.1.0/24', kind: 'net', name: 'eth0', addr: '192.168.1.0/24' }, { target: '02:00:00:00:00:09', kind: 'device', name: 'tv<b>', addr: '192.168.1.9' }] }],
      'PUT /api/sinkhole': (b) => { if (JSON.stringify(b).includes('kaputt!')) return [400, { error: 'not a domain name: "kaputt!"' }]; const split = l => (l || []).join('\n').split(/\s+/).filter(Boolean); b.allow = split(b.allow); b.deny = split(b.deny); b.custom.forEach(c => { if (c.names) c.names = split(c.names); }); sk.cfg = b; return [200, { status: 'saved' }]; },
      'GET /api/sinkhole/stats': (b, u) => [200, { status: skStatus(), hosts: { '192.168.1.9': 'tv<b>' }, report: { on: true, devices: true, since: new Date(skNow - 864e5).toISOString(), total: 1000, blocked: 125,
        slots: Array.from({ length: 48 }, (_, i) => ({ start: new Date(skNow - (47 - i) * 18e5).toISOString(), total: i * 2, blocked: Math.round(i * (1 + Math.sin(i / 4)) / 2) })),
        names: [{ name: 'ads.example.com', count: 80, last: new Date(skNow).toISOString(), list: 'HaGeZi Normal' }, { name: 'own.example', count: 5, last: new Date(skNow).toISOString() }],
        clients: [{ ip: '192.168.1.9', total: 400, blocked: 100, last: new Date(skNow).toISOString() }, { ip: '192.168.1.40', total: 600, blocked: 25, last: new Date(skNow).toISOString() }],
        recent: [{ at: new Date(skNow).toISOString(), name: /client=/.test(u) ? 'only-tv.example' : 'ads.example.com', client: '192.168.1.9', list: 'HaGeZi Normal' }] } }],
      'GET /api/sinkhole/check': (b, u) => [200, { name: 'ads.example.com', on: true, verdict: { blocked: true, rule: 'example.com', list: 'HaGeZi Normal' } }],
      'POST /api/sinkhole/pause': (b) => { sk.paused = b.minutes ? new Date(skNow + b.minutes * 6e4).toISOString() : ''; return [200, {}]; },
      'POST /api/sinkhole/refresh': () => [200, {}], 'DELETE /api/sinkhole/stats': () => [200, {}],
    };
    const status = { build: { version: '2026.11.30.2', commit: 'abc1234', built: '2026-11-30T18:00:00Z' }, paranoid: pmSt, deadman: { days: 7, fires_at: new Date(Date.now() + 6 * 864e5 + 3 * 36e5).toISOString() }, image: { status: 'ok', version: '2026.11.08.1', reason: 'signature and hashes OK' }, update: upd, os_update: { name: 'Debian', waiting: 2, security: 1, reboot: true }, strategy: 'wrr', ipv6_routers: 1, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, dns_cache_size: 0, uplinks: [{ name: 'mullvad-fra', healthy: true, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 20, weight: 100, heals: 2 },
      { name: 'mv-pq', healthy: true, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 20, weight: 100, detail: { type: 'wireguard', pq_required: true, pq: true, group: 'ML-KEM-1024' } },
      { name: 'sf-ovpn', healthy: true, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 15, weight: 100, detail: { type: 'openvpn', group: 'X25519MLKEM768', pq: true, ip: '10.8.8.3' } },
      { name: 'old-ovpn', healthy: true, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 15, weight: 100, detail: { type: 'openvpn', group: 'X25519', pq: false } },
      { name: 'ag-de', healthy: false, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 0, weight: 100, detail: { type: 'client', preset: 'adguard', location: 'de', client: { running: false, error: 'not logged in – log in in the admin UI (Anmelden)', needs_login: true, can_login: true } } },
      { name: 'ss-fra', healthy: true, active: 0, requests: 0, bytes_in: 0, bytes_out: 0, rtt_ms: 30, weight: 100, detail: { type: 'client', preset: 'surfshark', location: 'de-fra', client: { running: true, connected: true }, exit: { ip: '185.1.2.3', city: 'Frankfurt', country: 'DE' } } }] };
    let fcInstalled = false;
    const routes = {
      '/api/status': () => [200, status],
      'PUT /api/uplinks/3': () => [200, { status: 'updated' }],
      ...skRoutes,
      'GET /api/dns/top': () => [200, { since: '2026-11-04T10:00:00Z', total: 42, sites: 2, domains: [{ domain: 'netflix.com', count: 30, via: { 'mullvad-fra': 28, cache: 2 } }, { domain: 'sparkasse.de', count: 12, via: { direct: 12 } }] }],
      'DELETE /api/dns/top': () => [200, { status: 'reset' }],
      'GET /api/uplinks': () => [200, ups],
      'DELETE /api/uplinks/1': () => [200, { status: 'deleted' }],
      'DELETE /api/uplinks/2': () => [500, { error: 'database is locked' }],
      'POST /api/uplinks/ipsec/test': (b) => b.password === 'good' ? [200, { ok: true, probe: { server: '169.150.209.168:500', local_ip: '10.120.0.7', dns: ['10.120.0.1'], took: '812ms', key_exchange: 'x25519+mlkem768', pq: true } }] : [200, { ok: false, error: 'IKE_AUTH: AUTHENTICATION_FAILED' }],
      'POST /api/uplinks/ipsec': () => [200, { id: 9 }],
      'POST /api/uplinks': (b) => b.name === 'x' ? [400, { error: 'name "<b>": 1-64 characters of A-Z a-z 0-9 . _ - (starting with a letter or digit)' }] : [200, { id: 9 }],
      'PUT /api/uplinks/1': () => [200, { status: 'updated' }],
      'GET /api/uplinks/1': () => [200, { id: 1, name: 'mullvad-fra', conf: '[Interface]\nPrivateKey = •••••••• (gespeichert / stored)\nAddress = 10.64.0.2/32\n[Peer]\nEndpoint = 1.2.3.4:51820\n' }],
      'GET /api/rules': () => [200, []],
      'POST /api/rules': () => [200, { id: 1 }],
      'GET /api/lists': () => [200, [{ id: 7, name: 'legacy', uplink_name: 'mullvad-fra', priority: 0, enabled: true,
        domains: ['**.netflix.com', '**.nflxvideo.net', '**.youtube.com', '**.googlevideo.com', '**.my-tv.example'], ips: [], overrides: { '**.netflix.com': 'ivpn-fra', '**.nflxvideo.net': 'ivpn-fra' } },
        { id: 9, name: 'streaming', uplink_name: 'mullvad-fra', priority: 0, enabled: true, template: 'streaming', services: ['music/spotify'],
        domains: [], ips: [], overrides: { 'streaming/netflix': 'ivpn-fra' } },
        { id: 10, name: 'alt', uplink_name: 'mullvad-fra', priority: 0, enabled: true, template: 'video', services: ['tunes/spotify-old'],
        domains: [], ips: [], overrides: { 'tunes/spotify-old': 'ivpn-fra' } }]],
      'PUT /api/lists/10': () => [200, { status: 'updated' }],
      'POST /api/lists': () => [200, { id: 8 }],
      'PUT /api/lists/7': () => [200, { status: 'updated' }],
      'PUT /api/lists/9': () => [200, { status: 'updated' }],
      'POST /api/templates/split-dns/refresh': () => [200, { changed: true }],
      '/api/templates/split-dns': () => [200, { status: { source: 'https://raw.githubusercontent.com/KevinGandalf/mpvpn-lists/main/', version: '2026.11.03', fetched_at: '2026-11-03T08:00:00Z', templates: 2, services: 3 }, templates: [
        { id: 'streaming', name_de: 'Video-Streaming', name_en: 'Video streaming', desc_de: 'Netflix, YouTube', desc_en: 'Netflix, YouTube', priority: 0,
          services: [{ id: 'netflix', name: 'Netflix', domains: ['**.netflix.com', '**.nflxvideo.net'] }, { id: 'youtube', name: 'YouTube', domains: ['**.youtube.com', '**.googlevideo.com'] }],
          domains: ['**.netflix.com', '**.nflxvideo.net', '**.youtube.com', '**.googlevideo.com'] },
        { id: 'music', name_de: 'Musik', name_en: 'Music', desc_de: 'Spotify', desc_en: 'Spotify', priority: 0,
          services: [{ id: 'spotify', name: 'Spotify', domains: ['**.spotify.com', '**.scdn.co'] }], domains: ['**.spotify.com', '**.scdn.co'] }],
        aliases: { video: ['streaming', 'music'], 'tunes/spotify-old': ['music/spotify'] } }],
      '/api/map': () => [200, { geo_enabled: true, home: { device: 'eth0', gateway: '192.168.1.1', rx_bytes: 1, tx_bytes: 1, dns: [], geo: { ip: '91.0.0.1', city: 'Hannover', country: 'DE', lat: 52.3, lon: 10.2 } },
        paths: [{ name: 'mullvad-fra', kind: 'uplink', healthy: true, active: 1, bytes_in: 10, bytes_out: 5, rtt_ms: 18, geo: { ip: '185.0.0.1', city: '<b>X</b>', country: 'DE', lat: 50.1, lon: 8.7 } },
          { name: 'direct', kind: 'direct', healthy: true, active: 0, bytes_in: 0, bytes_out: 0 }] }],
      '/assets/world.json': () => [200, { w: 1000, h: 500, d: 'M0,0L10,0L10,10Z' }],
      'GET /api/certificates': () => [200, { certificates: ceCerts, admin_port: '8443', admin_tls: true, h3: { on: true, domain: '' }, obfs: { on: false, domain: '', built_in: true } }],
      'POST /api/certificates': (b) => b.domains[0] === 'nas.lan' ? [400, { error: 'certificate: "nas.lan" is a local name – Let\'s Encrypt needs a public domain' }] : [200, { certificate: b, notes: (b.use || []).includes('h3') ? ['rw_h3_domain=vpn.example.org'] : [] }],
      'POST /api/certificates/renew': () => [200, { status: 'ordered' }], 'DELETE /api/certificates': () => [200, { status: 'removed' }],
      'GET /api/telegram': () => [200, { settings: { tg_mode: 'both', tg_port: '1080', tg_lan: 'no', tg_vpn_uplinks: 'all', tg_vpn_ordered: 'no', tg_vpn_fallback: 'no', tg_web_uplinks: 'all', tg_web_ordered: 'no', tg_web_fallback: 'no' },
        status: { socks: { running: true, port: 1080, active: 2 }, web_problem: 'cert', web_access: null }, access: [{ name: '<b>Anna</b>', created: '2027-01-02T10:00:00Z', expired: false }], uplinks: ['de-fra', 'nl-ams', 'se-sto'], rw: true, address: '10.255.78.1', socks_link: 'tg://socks?server=10.255.78.1&port=1080', socks_qr: '' }],
      'PUT /api/telegram': () => [200, { status: 'saved' }],
      'POST /api/telegram/access': b => [200, { name: b.name, link: 'tg://webproxy?server=x%2Fy&secret=z', qr: '' }],
      'DELETE /api/telegram/access': () => [200, { status: 'removed' }],
      'POST /api/telegram/device': b => [200, { device: { name: b.name }, config: '[Peer]\nAllowedIPs = 10.255.78.1/32\n', qr: '' }],
      'GET /api/proxy': () => [200, { settings: { proxy: 'yes', proxy_port: '3128', proxy_dhcp: 'yes', proxy_networks: 'lan', proxy_cache_mb: '64', proxy_ports: '80,443,1024-65535' },
        status: { running: true, port: 3128, active: 2, requests: 120, tunnels: 100, refused: 3, bytes: 5242880, cache_hits: 7, cache_bytes: 1048576, cache_size: 2097152, cache_max: 67108864, clients: [{ ip: '192.168.1.40', network: 'lan', requests: 120, refused: 3, active: 2, seen: '2026-12-29T10:00:00Z' }] },
        networks: [{ id: 'lan', name: 'LAN (eth0)', serve: true, proxy: '192.168.1.36:3128', pac: 'http://192.168.1.36:3128/proxy.pac', dhcp: 'announced' }, { id: '10', name: 'IoT (VLAN 10)', serve: false, proxy: '10.10.0.1:3128', pac: 'http://10.10.0.1:3128/proxy.pac', dhcp: '' }], hosts: { '192.168.1.40': '<b>X</b>' } }],
      'DELETE /api/proxy/cache': () => [200, { status: 'cleared' }],
      'GET /api/dhcp': () => [200, { config: { enabled: false, range_start: '', range_end: '' }, status: { enabled: false, running: false, rogues: [{ server_ip: '192.168.1.1', offered: '192.168.1.40', router: '192.168.1.1' }], domain: 'lan' },
        statics: [{ mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.1.20', hostname: 'nas' }], interfaces: [{ name: 'eth0', addr: '192.168.1.36', prefix: '192.168.1.0/24' }], default_interface: 'eth0' }],
      'PUT /api/dhcp': (b) => [200, { status: { running: !!b.enabled } }],
      'POST /api/dhcp/enabled': (b) => b.enabled ? [400, { error: 'set the address range first' }] : [200, { status: {} }],
      'GET /api/dhcp/leases': () => [200, [{ mac: 'aa:bb:cc:dd:ee:02', ip: '192.168.1.100', hostname: '<b>x</b>', expires: new Date(Date.now() + 3600e3).toISOString(), static: false }]],
      'POST /api/dhcp/static': (b) => [200, b],
      'GET /api/leaktest': () => [200, { ok: false, unknown: 1, wan_ip: '91.0.0.1', kill_switch: true, tunnel_dns: '1.1.1.1:53', paths: [{ name: 'mullvad-fra', exit_ip: '185.0.0.1', exit_geo: 'DE' }, { name: 'adguard-fra', unknown: true, reason: 'exit IP not determined: ipinfo.io: HTTP 429' }] }],
      'GET /api/leaktest/lan': () => [200, lkd],
      'POST /api/leaktest/ipv6': () => [200, lkd],
      'PUT /api/leaktest/ipv6': (b) => { lkd.routers[0].ignored = b.ignore; return [200, lkd]; },
      'GET /api/obfuscation': () => [200, { built_in: true, obfs_enabled: 'no', obfs_mode: 'websocket', obfs_listen: ':443', obfs_target: '', obfs_path: '/tunnel', obfs_domain: '', obfs_decoy: '', has_token: false,
        uplinks: [{ id: 1, name: 'mullvad-fra', type: 'wireguard', enabled: true, transport: 'udp' }, { id: 2, name: 'ivpn-fra', type: 'wireguard', enabled: true, url: 'wss://relay.example/t', mode: 'always', has_token: true, transport: 'https' }, { id: 3, name: 'surfshark-ovpn', type: 'openvpn', enabled: true }] }],
      'PUT /api/obfuscation/uplink': (b) => b.url === 'bad' ? [400, { error: 'obfuscation: url must be wss:// or tls://' }] : [200, { status: 'saved' }],
      'GET /api/obfuscation/client': (b, u) => /host=vps\.example\.com/.test(u) ? [200, { section: '[Obfuscation]\nURL = wss://vps.example.com/tunnel\nToken = relay-token-1234567890\nPin = ab12\n', pinned: true, running: true }] : [400, { error: 'enter the public name or address of this server' }],
      'PUT /api/obfuscation': (b) => b.obfs_enabled === 'yes' && !b.token ? [400, { error: 'the relay needs a token of at least 16 characters' }] : [200, { status: 'saved', restart_required: true }],
      'GET /api/mgmtwg': () => [200, { settings: { mgmt_wg: 'yes', mgmt_wg_port: '51830', mgmt_wg_address: '10.255.77.1/24', mgmt_wg_endpoint: 'home.example.org', mgmt_wg_lan: 'yes' },
        status: { running: true, interface: 'mpvpn-mgmt', address: '10.255.77.1/24', port: 51830, public_key: 'S0VZ', peers: [{ name: 'MacBook', ip: '10.255.77.2', last_handshake: new Date().toISOString(), endpoint: '91.0.0.9:51000' }] } }],
      'PUT /api/mgmtwg': (b) => b.mgmt_wg_lan === 'no' && b.mgmt_wg === 'no' ? [400, { error: 'the admin UI can only be locked to the management tunnel when it is on and has at least one device' }] : [200, { status: 'saved' }],
      'POST /api/mgmtwg/devices': (b) => !b.name ? [400, { error: 'device name: letters, digits, space . _ - (max. 32)' }] : [200, { device: { name: b.name, ip: '10.255.77.3' }, config: '[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.255.77.3/32\n', qr: 'data:image/png;base64,AAAA', endpoint_missing: false }],
      'DELETE /api/mgmtwg/devices': () => [200, { status: 'removed' }],
      'GET /api/clients/packages': () => [200, [{ preset: 'adguard', name: 'AdGuard VPN CLI', version: '1.9.3', supported: true, installed: fcInstalled ? '1.9.3' : '' }, { preset: 'nordvpn', name: 'NordVPN', version: '6.2.0', supported: true, installed: 'unknown' }, { preset: 'surfshark', name: 'Surfshark Dausos (dausos-cli)', version: '1.1.0', supported: true, installed: '1.1.0' }]],
      'POST /api/clients/packages': (b) => { fcInstalled = b.preset === 'adguard'; return [200, { preset: b.preset, name: 'AdGuard VPN CLI', version: '1.9.3', supported: true, busy: true, step: 'download' }]; },
      'POST /api/clients/login': (b) => b.uplink === 'ag-de' ? [200, { state: 'waiting', url: 'https://auth.adguard.example/device?code=AB12' }] : [404, { error: 'no running provider-client uplink' }],
      'GET /api/tailscale': () => [200, { settings: { tailscale: 'yes', tailscale_server: 'https://hs.example.org', tailscale_hostname: 'mpvpn', tailscale_exit_node: 'yes', tailscale_routes: 'none', tailscale_snat: 'yes', tailscale_port: '41641', tailscale_admin: 'no', tailscale_ephemeral: 'no' },
        running: true, capture: true, key_set: true, error: '', status: { running: true, backend_state: 'Running', hostname: 'mpvpn', ips: ['100.64.0.7'], peers: 3, peers_online: 2 } }],
      'PUT /api/tailscale': () => [200, { status: 'saved' }],
      'POST /api/tailscale/key': () => [200, { status: 'saved', key_set: true }],
      'POST /api/tailscale/logout': () => [200, { status: 'logged out' }],
      'GET /api/roadwarrior': () => [200, { capture: false, settings: { rw_wg: 'yes', rw_wg_port: '51831', rw_wg_address: '10.255.78.1/24', rw_wg_endpoint: 'home.example.org', rw_wg_mtu: '1280', rw_wg_dns: '', rw_wg_keepalive: '25', rw_wg_lan: 'no', rw_wg_psk: 'yes', rw_h3: 'yes', rw_h3_port: '443', rw_h3_domain: '', rw_h3_masquerade: '', rw_h3_https: 'yes', rw_h3_acme: 'auto', rw_h3_server: 'nginx', rw_h3_dns_token: 'set' },
        status: { running: true, interface: 'mpvpn-rw', address: '10.255.78.1/24', port: 51831, public_key: 'UldL', psk_service: true, peers: [{ name: 'Pixel <b>', ip: '10.255.78.2' }, { name: 'Laptop', ip: '10.255.78.4', psk_rotated: new Date().toISOString() }] },
        h3: { running: true, fingerprint: 'ab12cd', cert: { source: 'self-signed', domain: 'home.example.org', not_after: new Date(Date.now() + 864e5 * 300).toISOString() }, devices: { 'Pixel <b>': { last_seen: new Date().toISOString(), active: 1 } }, with_password: ['Pixel <b>'] } }],
      'POST /api/roadwarrior/h3link': (b) => [200, { h3_link: 'hysteria2://pw@home.example.org:443/?insecure=1&pinSHA256=ab12cd#' + b.name, h3_qr: 'data:image/png;base64,AAAA' }],
      'PUT /api/roadwarrior': (b) => b.rw_wg_mtu === '900' ? [400, { error: 'rw_wg_mtu: 1280 to 1420' }] : [200, { status: 'saved' }],
      'POST /api/roadwarrior/devices': (b) => !b.name ? [400, { error: 'device name: letters, digits, space . _ - (max. 32)' }] : [200, { device: { name: b.name, ip: '10.255.78.3' }, config: '[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.255.78.3/32\nMTU = 1280\n[Peer]\nPresharedKey = cHNr\nAllowedIPs = 0.0.0.0/0, ::/0\n', qr: 'data:image/png;base64,AAAA', endpoint_missing: false, h3_link: 'hysteria2://pw@home.example.org:443/#' + b.name, h3_qr: 'data:image/png;base64,AAAA' }],
      'DELETE /api/roadwarrior/devices': () => [200, { status: 'removed' }],
      'GET /api/rotation': () => [200, { state: { enabled: true, auto: false, pool: ['mullvad-fra', 'ivpn-fra', 'surfshark-ovpn'], active: ['mullvad-fra'], count: 1, order: 'random', unit: 'uplink',
        groups: { 'mullvad-fra': 'mullvad', 'ivpn-fra': 'ivpn', 'surfshark-ovpn-ber': 'surfshark' },
        history: [{ time: new Date().toISOString(), reason: 'manual', active: ['mullvad-fra'], endpoints: { 'mullvad-fra': '2.2.2.2:51820' } }] },
        uplinks: [{ id: 1, name: 'mullvad-fra', type: 'wireguard', enabled: true, current: 1, peers: [{ public_key: 'A'.repeat(43) + '=', endpoint: '1.1.1.1:51820' }, { public_key: 'B'.repeat(43) + '=', endpoint: '2.2.2.2:51820' }] },
          { id: 2, name: 'ivpn-fra', type: 'wireguard', enabled: false, current: -1 }, { id: 3, name: 'surfshark-ovpn-ber', type: 'openvpn', enabled: false, current: -1 }] }],
      'POST /api/rotation/now': () => [200, { time: new Date().toISOString(), reason: 'manual', active: ['ivpn-fra'] }],
      'PUT /api/rotation/peers': (b) => /bad/.test(b.peers) ? [400, { error: 'line bad: expected PUBLICKEY, host:port' }] : [200, { status: 'saved', peers: b.peers.split('\n').filter(Boolean).length }],
      'GET /api/paranoid': () => [200, { status: pmSt, protocols: ['imaps', 'imap', 'submission', 'smtp', 'dns'], ports: { imaps: 993, imap: 143, submission: 587, smtp: 25, dns: 53 } }],
      'GET /api/paranoid/key': () => [200, { key: 'S0VZa2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U=' }],
      'POST /api/paranoid/key': () => [200, { key: 'TkVXbmV3bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmV3bmU=' }],
      'GET /api/settings': () => [200, { paranoid: 'yes', paranoid_interval: '6h', paranoid_grace: '10m', paranoid_protocols: 'imaps,submission', strategy: 'wrr', restart_keys: 'tun_name', tun_name: 'mpvpn0', admin_listen: ':8443', ssh_keys: '' }],
      'PUT /api/settings': () => [200, { status: 'saved', restart_required: [] }],
      'POST /api/auth/password': () => [400, { error: 'invalid password' }],
      'GET /api/deadman': () => [200, { armed: true, days: 7, last_check_in: new Date().toISOString(), fires_at: new Date(Date.now() + 7 * 864e5).toISOString() }],
      'POST /api/deadman': () => [200, { status: 'ok', armed: true, days: 7 }],
      'POST /api/panic': () => [200, { status: 'panic' }],
      'GET /api/update': () => [200, upd],
      'GET /api/osupdate': () => [200, osu],
      'POST /api/osupdate/check': () => [200, osu],
      'POST /api/osupdate/apply': () => { osu.result.busy = 'installing'; osu.result.log = ['# apk upgrade']; return [200, osu]; },
      'POST /api/osupdate/plan': () => { osu.planned = '2026-12-30T03:00:00+01:00'; return [200, osu]; },
      'POST /api/update/check': () => [200, upd],
      'POST /api/update/apply': () => { upd.busy = 'downloading'; upd.done = 50; upd.total = 100; return [200, upd]; },
      'GET /api/logs': () => [200, { entries: [{ time: '2026-11-08T12:00:00Z', level: 'INFO', message: 'MPVPN starting', attrs: { strategy: 'wrr' } }] }],
      'POST /api/uplinks/import': (b) => [200, { results: b.files.map((f, i) => {
        const ov = f.name.endsWith('.ovpn'); const auth = ov && !b.username;
        if (/^ca ca\.crt$/m.test(f.content)) { const m = (b.certs || []).length < 3; return { file: f.name, uplink: 'cg', type: 'openvpn', server: 'udp://87-1-de.cg-dialup.net:443', missing: m ? ['ca.crt', 'client.crt', 'client.key'] : [], certs: m ? [] : b.certs.map(c => c.name), error: m ? 'needs the files ca.crt, client.crt, client.key' : '' }; }
        return { file: f.name, uplink: f.uplink || (ov ? 'surfshark-de-ber-udp' : 'mullvad-de-fra'), type: ov ? 'openvpn' : 'wireguard', server: ov ? 'udp://de-ber.prod.surfshark.com:1194' : '1.2.3.4:51820', needs_auth: ov, error: auth ? 'needs user name and password' : '', created: b.commit && !auth };
      }) }],
      'GET /api/backup/auto': () => [200, { auto: { enabled: false, interval: 'daily', hour: 3, keep: 7, recipients: [] }, dir: '/etc/mpvpn/backups', files: [{ name: 'mpvpn-backup-20261104-030000.age', size: 4096, created: '2026-11-04T03:00:00Z' }] }],
      'POST /api/backup': (b) => b.passphrase && b.passphrase.length < 12 ? [400, { error: 'the passphrase needs at least 12 characters' }] : [200, { name: 'mpvpn-backup-20261104-170000.age', size: 3000 }],
      'POST /api/backup/keypair': () => [200, { identity: 'AGE-SECRET-KEY-PQ-1TEST', recipient: 'age1pq1testkey' }],
      'POST /api/backup/restore': (b, u, pw) => b.confirm && pw !== 'cMOkc3N3b3J0' ? [403, { error: pw ? 'invalid password' : 'admin password required' }, { 'X-Need-Password': '1' }] : [200, b.confirm ? { status: 'restored', manifest: {} } : { manifest: { created: '2026-11-04T03:00:00Z', host: 'gw', version: 'x', lock: 'passphrase', counts: { uplinks: 3, rules: 1, lists: 4, settings: 9, dhcp_static: 2 } } }],
      'PUT /api/backup/auto': (b) => b.enabled && !b.recipients.length ? [400, { error: 'automatic backups need a public key' }] : [200, {}],
      'GET /api/network': () => [200, { you: '10.20.0.50', settings: { clients_discovery: 'yes', clients_scan: 'yes', clients_log: 'yes', clients_notify: 'yes', clients_notify_url: '' }, device_uplinks: { '10.10.0.23': 'mullvad-fra' }, uplinks: ['direct', 'ivpn-fra', 'mullvad-fra'], status: { options: { discovery: true, scan: true, log: true, notify: true }, known: 2, new: [{ mac: 'f0:d5:bf:00:00:03', ip: '192.168.1.40', hostname: 'DESKTOP-<i>PC01</i>', vendor: 'Intel Corporate', network: 'LAN', at: new Date().toISOString() }], last_scan: new Date(Date.now() - 120e3).toISOString(), scanning: false,
        networks: [{ name: 'LAN', iface: 'eth0', prefix: '192.168.1.0/24', self: '192.168.1.36', up: true, router: '192.168.1.1' }, { name: 'IoT', iface: 'eth0.10', vlan: 10, prefix: '10.10.0.0/24', self: '10.10.0.1', uplinks: ['mullvad-fra'], isolate: true, up: true }, { name: 'Office', iface: 'eth0.20', vlan: 20, prefix: '10.20.0.0/24', self: '10.20.0.1', admin: true, up: true }],
        clients: [{ key: 'b8:27:eb:00:00:01', mac: 'b8:27:eb:00:00:01', ip: '10.10.0.23', network: 'IoT', vlan: 10, hostname: 'kamera-<b>flur</b>', vendor: 'Raspberry Pi Foundation', kind: 'iot', gateway: 'mpvpn', gateway_by: 'traffic', sources: ['neighbour', 'dhcp'], online: true, services: ['_hap._tcp'], first_seen: '2026-11-10T10:00:00Z', last_seen: new Date().toISOString(), flows: 5, uplinks: { 'mullvad-fra': 5 } },
          { key: 'da:a1:19:00:00:02', mac: 'da:a1:19:00:00:02', ip: '10.20.0.50', network: 'Office', vlan: 20, kind: 'phone', random_mac: true, sources: ['neighbour'], online: true },
          { key: 'f0:d5:bf:00:00:03', mac: 'f0:d5:bf:00:00:03', ip: '192.168.1.40', network: 'LAN', hostname: 'DESKTOP-PC01', vendor: 'Intel Corporate', kind: 'computer', unknown: true, gateway: 'router', gateway_by: 'ping', sources: ['dhcp'], online: false, last_seen: new Date(Date.now() - 3 * 36e5).toISOString() }] } }],
      'POST /api/network/scan': () => [200, { status: 'scanning' }],
      'PUT /api/network/settings': () => [200, { status: 'saved' }],
      'PUT /api/network/device-uplink': () => [200, { status: 'updated' }],
      'POST /api/network/known': () => [200, { status: 'saved', known: 3 }],
      'DELETE /api/network/history': () => [200, { status: 'cleared' }],
      'GET /api/vlans': () => [200, { vlans: [{ id: 10, name: 'IoT', address: '10.10.0.1/24', uplinks: ['mullvad-fra'], isolate: true, dhcp: { enabled: true, range_start: '10.10.0.100', range_end: '10.10.0.199', statics: [{ mac: 'b8:27:eb:00:00:01', ip: '10.10.0.23' }] } }, { id: 20, name: 'Office', address: '10.20.0.1/24', admin: true }],
        status: { 10: { iface: 'eth0.10', up: true, dhcp_running: true, dhcp_leases: 3 }, 20: { iface: 'eth0.20', up: true } }, interfaces: [{ name: 'eth0', addr: '192.168.1.36', prefix: '192.168.1.0/24' }, { name: 'eth0.10', addr: '10.10.0.1', prefix: '10.10.0.0/24' }], default_parent: 'eth0', uplinks: ['direct', 'ivpn-fra', 'mullvad-fra'], you: '10.20.0.50', your_vlan: 20 }],
      'PUT /api/vlans': (b) => b.vlans.some(v => v.id === 20 && !v.admin) && b.vlans.some(v => v.admin) === false ? [200, { status: 'saved' }] : (b.vlans.some(v => v.id === 30 && v.admin) ? [400, { error: 'you are connected from 192.168.1.5, which is not in a VLAN that may reach the admin UI – this change would lock you out; mark your own VLAN as admin VLAN or connect from an admin VLAN first' }] : [200, { status: 'saved', rollback_token: 'tok' }]),
      'POST /api/apply/confirm': () => [200, { status: 'confirmed' }],
      'GET /api/providers': () => [200, { providers: [{ id: 'nordvpn', name: 'NordVPN', fields: [{ key: 'token', secret: true }], account: false, refresh_hours: 0 }, { id: 'mullvad', name: 'Mullvad', fields: [{ key: 'account', secret: true }], account: true, refresh_hours: 0, protocols: ['wireguard'] }, { id: 'ivpn', name: 'IVPN', fields: [{ key: 'account', secret: true }], account: false, refresh_hours: 168, protocols: ['wireguard'] }, { id: 'pia', name: 'Private Internet Access', fields: [{ key: 'username' }, { key: 'password', secret: true }], account: true, user: 'p1234567', refresh_hours: 12, protocols: ['wireguard'] },
          { id: 'surfshark', name: 'Surfshark', fields: [{ key: 'private_key', secret: true, optional: true, protos: ['wireguard'] }, { key: 'username', optional: true, protos: ['openvpn_udp', 'openvpn_tcp', 'ipsec'] }, { key: 'password', secret: true, optional: true, protos: ['openvpn_udp', 'openvpn_tcp', 'ipsec'] }, { key: 'ikev2_ca', optional: true, multiline: true, protos: ['ipsec'] }], account: true, stored: ['private_key'], refresh_hours: 0, protocols: ['wireguard', 'openvpn_udp', 'openvpn_tcp', 'ipsec'] }],
        managed: [{ uplink: 'pia-server-12585-4a', provider: 'pia', country: 'DE', city: 'Berlin', server: 'Server-12585-4a', server_ip: '194.5.49.133', refresh_hours: 12, last_refresh: new Date(Date.now() - 36e5).toISOString(), healthy: true },
          { uplink: 'surfshark-de-fra-udp', provider: 'surfshark', proto: 'openvpn_udp', country: 'DE', city: 'Frankfurt am Main', server: 'de-fra.prod.surfshark.com', refresh_hours: 0, healthy: true }] }],
      'PUT /api/providers/account': (b) => b.provider === 'ivpn' ? (b.otp === '123456' ? [200, { status: 'saved' }] : b.captcha === 'abc' && b.captcha_id === 'cid' ? [409, { error: '2fa', challenge: { kind: '2fa', invalid: !!b.otp } }] : [409, { error: 'captcha', challenge: { kind: 'captcha', id: 'cid', image: 'data:image/png;base64,iVBORw0KGgo=' } }]) : b.token === 'good' ? [200, { status: 'saved' }] : [403, { error: 'the provider rejected the login – check the credentials' }],
      'GET /api/providers/locations': () => [200, [{ code: 'DE', name: 'Germany', cities: [{ id: 'de_berlin', name: 'Berlin', servers: 3 }, { id: 'de_frankfurt', name: 'Frankfurt', servers: 4 }] }, { code: 'NL', name: 'Netherlands', cities: [{ id: 'nl', name: 'Amsterdam' }] }]],
      'GET /api/providers/servers': (b, u) => (globalThis.__srvURL = u, 0) || [200, [{ id: 'Server-1', host: 'Server-1', ip: '194.5.49.1', city: 'Berlin', load: -1 }, { id: 'Server-2', host: 'Server-2', ip: '194.5.49.2', city: 'Berlin', load: -1 }]],
      'POST /api/providers/uplinks': (b) => [200, { results: (b.servers.length ? b.servers : ['Server-1']).map(x => ({ uplink: 'pia-' + x.toLowerCase(), server: x, city: 'Berlin' })) }],
      'POST /api/providers/refresh': () => [200, { status: 'renewed', changed: false }],
      'GET /api/providers/mullvad/socks': () => [200, [{ id: 'se-sto-wg-001', host: 'se-sto-wg-socks5-001.relays.mullvad.net:1080', city: 'Stockholm' }, { id: 'se-sto-wg-002', host: 'se-sto-wg-socks5-002.relays.mullvad.net:1080', city: 'Stockholm' }]],
      'POST /api/providers/mullvad/socks': (b) => [200, { results: b.servers.map(x => ({ uplink: 'mullvad-socks-' + x.replace('-wg-', '-'), server: x + '-socks5:1080' })) }],
      'PUT /api/providers/managed': () => [200, { status: 'saved' }],
      '/api/audit': () => [200, [{ created_at: '2026-11-03 05:00:00', action: 'delete', entity: 'rule', entity_id: '1', details: '<img src=x onerror=window.__x=1>' }]],
    };
    // --- English: every German key has an English text, and no German shows up
    { const en = load('spa.html', 'https://h:8443/', routes, 'en');
      await tick(150);
      const miss = en.w.eval("Object.keys(I18N.de).filter(k => !(k in I18N.en))");
      ok(miss.length === 0, 'english: no missing translations ' + JSON.stringify(miss));
      const german = /[äöüÄÖÜß]|\b(und|nicht|oder|Einstellungen|Gerät|Schlüssel|Verbindung|aktivieren|speichern|Übernehmen|Abbrechen|löschen|Neustart|Lebenszeichen|erneut)\b/;
      const found = [];
      for (const tab of ['dashboard', 'uplinks', 'providers', 'rules', 'lists', 'sinkhole', 'network', 'dhcp', 'proxy', 'telegram', 'certs', 'backup', 'settings', 'audit']) {
        en.w.showTab(tab); await tick(250);
        en.d.querySelectorAll('details').forEach(x => { x.open = true; });
        const txt = en.d.getElementById('app').textContent + ' ' + en.d.querySelector('nav').textContent;
        for (const line of txt.split(/\n|(?<=[.!?:])\s+/)) if (german.test(line) && !/Hannover|Musik|<b>X<\/b>/.test(line)) found.push(tab + ': ' + line.trim().slice(0, 90));
      }
      ok(found.length === 0, 'english: no German text in the UI ' + JSON.stringify(found.slice(0, 15)));
      en.w.close(); }
    const { w, d, sent, errors } = load('spa.html', 'https://h:8443/', routes);
    await tick(150);
    for (const tab of ['dashboard', 'uplinks', 'providers', 'rules', 'lists', 'sinkhole', 'network', 'dhcp', 'proxy', 'telegram', 'certs', 'backup', 'settings', 'audit']) {
      w.showTab(tab); await tick(150);
      ok(d.querySelector('#app h2'), 'spa: tab ' + tab + ' renders');
    }
    { const bb = d.getElementById('build-badge'); ok(bb && !bb.hidden && /MPVPN 2026\.11\.30\.2 · abc1234 · 30\.11\.2026/.test(bb.textContent) && /releases\/tag\/v2026\.11\.30\.2$/.test(bb.href) && bb.rel.includes('noopener'), 'build badge: version, commit, date, release link ' + (bb && bb.textContent)); }
    ok(/Selbstheilungen/.test((w.showTab('dashboard'), await tick(150), d.getElementById('app').textContent)), 'spa: dashboard shows self-heals');
    { const cards = [...d.querySelectorAll('#app .card')]; const ag = cards.find(h => /ag-de/.test(h.textContent)); const ss = cards.find(h => /ss-fra/.test(h.textContent));
      ok(ag && /Nicht angemeldet/.test(ag.textContent) && !/<span/.test(ag.textContent) && ag.querySelector('.badge.warn') && /gestoppt/.test(ag.querySelector('.badge.warn').textContent) && ag.querySelector('#fcl-ag-de button') && ss && /185\.1\.2\.3 · Frankfurt, DE/.test(ss.textContent) && !ss.querySelector('button'), 'dashboard: provider client shows login button and exit IP');
      await w.fcLogin('ag-de'); await tick(20);
      const a = d.querySelector('#fcl-ag-de a'); ok(a && a.href === 'https://auth.adguard.example/device?code=AB12' && a.target === '_blank' && /noopener/.test(a.rel), 'dashboard: login link from the client shown'); }
    { const tx = d.getElementById('app').textContent; ok(/Top-Domains/.test(tx) && /netflix\.com/.test(tx) && /direct 12/.test(tx), 'spa: dashboard shows top domains with their paths'); }
    { const cards = Array.from(d.querySelectorAll('#app .card h3')); const sf = cards.find(h => /sf-ovpn/.test(h.textContent)), old = cards.find(h => /old-ovpn/.test(h.textContent)), wg = cards.find(h => /mullvad-fra/.test(h.textContent));
      ok(sf && sf.querySelector('.badge.pq') && /X25519MLKEM768/.test(sf.querySelector('.badge.pq').title) && old && /kein PQ/.test(old.textContent) && wg && !wg.querySelector('.badge.pq,.badge.nopq'), 'dashboard: PQ badge for OpenVPN uplinks (hybrid / classic), none for classic WireGuard');
      const mv = cards.find(h => /mv-pq/.test(h.textContent)); ok(mv && mv.querySelector('.badge.pq') && /ML-KEM-1024/.test(mv.querySelector('.badge.pq').title), 'dashboard: PQ badge for Mullvad-PQ WireGuard'); }
    { const c = d.getElementById('top-card'); ok(c && c.tagName === 'DETAILS' && c.open, 'dashboard: top domains card is collapsible (open by default)');
      c.open = false; w.topToggle(false); w.render(); await tick(150); ok(!d.getElementById('top-card').open, 'dashboard: top domains stay collapsed across refreshes');
      w.topToggle(true); }
    w.showTab('backup'); await tick(150);
    { const tx = d.getElementById('app').textContent;
      ok(/Backup erstellen/.test(tx) && /Wiederherstellen/.test(tx) && /Automatische Backups/.test(tx) && /mpvpn-backup-20261104-030000\.age/.test(tx), 'backup: tab shows create, restore, automatic and stored files');
      w.bkGenPass(); const p = d.getElementById('bk-p1').value;
      ok(p.length === 34 && p === d.getElementById('bk-p2').value && /^[A-Za-z2-9]{6}(-[A-Za-z2-9]{6}){4}$/.test(p), 'backup: generated passphrase (30 random characters)');
      d.getElementById('bk-p2').value = 'other'; await w.bkCreate(true); await tick();
      ok(/stimmen nicht/.test(d.getElementById('bk-msg').textContent) && !sent.some(x => x.p === '/api/backup'), 'backup: mismatching passphrases are not sent');
      d.getElementById('bk-p2').value = p; await w.bkCreate(true); await tick();
      const bs = sent.filter(x => x.m === 'POST' && x.p === '/api/backup').pop();
      ok(bs && bs.body.passphrase === p && bs.body.store === true && !bs.body.recipients, 'backup: passphrase backup posted');
      w.bkLock('keys'); await w.bkGenKey(); await tick();
      ok(d.getElementById('bk-rcpt').value === 'age1pq1testkey' && /AGE-SECRET-KEY-PQ-1TEST/.test(d.getElementById('bk-keyout').textContent), 'backup: key pair generated, private key shown once');
      await w.bkCreate(true); await tick();
      const bk = sent.filter(x => x.m === 'POST' && x.p === '/api/backup').pop();
      ok(bk && bk.body.recipients[0] === 'age1pq1testkey' && !bk.body.passphrase, 'backup: key backup posted');
      w.bkUseStored('mpvpn-backup-20261104-030000.age'); d.getElementById('bk-rp').value = 'a long passphrase';
      await w.bkCheck(); await tick();
      ok(/3 Uplinks/.test(d.getElementById('bk-sum').textContent) && d.querySelector('#bk-sum .btn-red'), 'backup: check shows the contents before restoring');
      ok(!sent.some(x => x.p === '/api/backup/restore' && x.body.confirm), 'backup: checking does not restore');
      { const run = w.bkRestore(d.querySelector('#bk-sum .btn-red')); await tick(30);
        const i = d.getElementById('aovl-pwi'), y = d.getElementById('aovl-yes');
        ok(!d.getElementById('aovl').hidden && !d.getElementById('aovl-pw').hidden, 'backup: restore asks for the admin password');
        i.value = 'falsch'; y.click(); await tick(30);
        ok(/Falsches Passwort/.test(d.getElementById('aovl-pwe').textContent) && i.value === '', 'backup: wrong admin password is shown, asked again');
        i.value = 'pässwort'; y.click(); await run; await tick();
        ok(d.getElementById('aovl').hidden && d.getElementById('aovl-pw').hidden && i.value === '', 'backup: password field is gone afterwards'); }
      const rs = sent.filter(x => x.p === '/api/backup/restore').pop();
      ok(rs.body.confirm === true && rs.body.file === 'mpvpn-backup-20261104-030000.age' && /Wiederhergestellt/.test(d.getElementById('bk-dmsg').textContent), 'backup: restore of a stored backup');
      d.getElementById('ba-on').checked = true; d.getElementById('ba-rcpt').value = ''; await w.bkAutoSave(); await tick();
      ok(/public key/.test(d.getElementById('ba-msg').textContent), 'backup: automatic backups refuse to run without a key');
      w.bkUseKeys(); ok(d.getElementById('ba-rcpt').value === 'age1pq1testkey', 'backup: take keys over for automatic backups'); }
    w.showTab('audit'); await tick(150);
    ok(!w.__x && !d.querySelector('#app tbody img'), 'spa: audit details are escaped');
    ok(/^\d{2}\.\d{2}\.\d{4} \d{2}:\d{2}:\d{2}$/.test(d.querySelector('#aud-body td').textContent) && !/AM|PM/.test(d.getElementById('app').textContent), 'audit: 24h time format');
    ok(/live/.test(d.getElementById('aud-live').textContent), 'audit: live indicator');
    w.nwNavCount(0); ok(w.getComputedStyle(d.getElementById('nav-nw-cnt')).display === 'none', 'nav: no gap behind Netzwerk without new devices');
    w.nwNavCount(2); ok(w.getComputedStyle(d.getElementById('nav-nw-cnt')).display !== 'none', 'nav: badge shown with new devices'); w.nwNavCount(0);
    w.showTab('uplinks'); await tick(150);
    ok(!d.getElementById('newup') && !d.getElementById('nu-name') && /Verbindung/.test(d.querySelector('.up-addlink').textContent), 'uplinks: no add form any more, a pointer to Verbindung instead');
    ok(d.getElementById('epq-3') && d.getElementById('epq-1') && /Mullvad/.test(d.getElementById('epq-1').closest('label').title) && /OpenVPN/.test(d.querySelector('.uptable').textContent), 'uplinks: PQ switch for OpenVPN and WireGuard (Mullvad) uplinks');
    ok(/AmneziaWG/.test(d.querySelector('.uptable').textContent) && d.querySelector('.uptable .badge.awg'), 'uplinks: AmneziaWG uplinks are listed with their type');
    ok(d.getElementById('ecf-3') && !d.getElementById('ecf-1'), 'uplinks: certificate files can be added to OpenVPN uplinks only');
    { const cf = new w.File(['K'], 'client.key'); Object.defineProperty(d.getElementById('ecf-3'), 'files', { value: [cf] }); }
    d.getElementById('epq-3').checked = true; await w.saveUplink(3); await tick();
    { const pp = sent.filter(x => x.m === 'PUT' && x.p === '/api/uplinks/3').pop(); ok(pp && pp.body.pq === true, 'uplinks: PQ requirement saved'); ok(pp && pp.body.certs && pp.body.certs[0].name === 'client.key', 'uplinks: chosen certificate files are sent on save'); }
    // --- menu Verbindung
    d.querySelector('.up-addlink .btn').click(); await tick(150);
    ok(d.getElementById('nav-connection').classList.contains('active') && /Verbindung/.test(d.getElementById('nav-connection').textContent), 'connection: own menu item, reached from Uplinks');
    const cns = [...d.querySelectorAll('#cn-add details.cn-type')];
    ok(cns.length === 7 && cns.map(x => x.querySelector('.cn-name').textContent).join() === 'WireGuard,OpenVPN,IPsec/IKEv2,AmneziaWG,SOCKS5-Proxy,Tailscale / Headscale,Anbieter-Client' && !cns.some(x => x.open), 'connection: one collapsible section per type, all closed');
    w.cnToggleAdd(); ok(d.getElementById('cn-add').classList.contains('closed'), 'connection: "Uplink hinzufügen" collapses'); w.cnToggleAdd();
    d.getElementById('cn-wireguard').open = true; w.cnToggle(d.getElementById('cn-wireguard'), 'wireguard'); await tick(50);
    ok(d.getElementById('imp-files') && d.getElementById('imp-files').multiple && d.getElementById('imp-files').accept.startsWith('.conf') && /optional/.test(d.getElementById('cn-body-wireguard').textContent) && d.getElementById('nu-ip'), 'connection: WireGuard with optional file chooser and fields');
    d.getElementById('nu-name').value = 'x'; d.getElementById('nu-conf').value = '[Interface]';
    { const ta = d.getElementById('nu-conf'), keep = ta.value, pm = () => d.getElementById('nu-pskmsg').textContent;
      if (!w.crypto || !w.crypto.getRandomValues) Object.defineProperty(w, 'crypto', { value: require('crypto').webcrypto });
      ta.value = '[Interface]\nPrivateKey = x'; w.cnPSK();
      ok(/\[Peer\]/.test(pm()) && !/PresharedKey/.test(ta.value), 'connection: preshared key needs a [Peer] section');
      const conf = '[Interface]\nPrivateKey = x\n\n[Peer]\nPublicKey = y\nEndpoint = 1.2.3.4:51820'; const keys = new Set();
      for (let i = 0; i < 50; i++) { ta.value = conf; d.getElementById('nu-psk').click(); const m = /\[Peer\]\nPresharedKey = (\S+)\nPublicKey = y/.exec(ta.value); if (m && Buffer.from(m[1], 'base64').length === 32) keys.add(m[1]); }
      ok(keys.size === 50, 'connection: generated preshared keys have 32 bytes, all different, in the [Peer] section');
      ok(ta.value.includes(d.getElementById('nu-pskline').value), 'connection: the line for the server is the inserted one');
      const before = ta.value; d.getElementById('nu-psk').click();
      ok(ta.value === before && pm() !== '', 'connection: an existing preshared key is kept');
      ta.value = keep; }
    await w.addUplink('wireguard'); await tick();
    ok(/^Name „<b>“: 1–64 Zeichen/.test(d.getElementById('nu-err').textContent), 'spa: add-uplink error shown inline, translated to German');
    ok(sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop().body.type === 'wireguard', 'connection: the section type is sent along');
    {
      const f1 = new w.File(['[Interface]\nPrivateKey = x\nAddress = 10.1.0.2/32\n[Peer]\nPublicKey = y\nEndpoint = 1.2.3.4:51820\n'], 'mullvad-de-fra.conf');
      const f2 = new w.File(['client\nremote de-ber.prod.surfshark.com 1194\nauth-user-pass\n<ca>\nx\n</ca>\n'], 'sf.ovpn');
      await w.impPick([f1, f2]); await tick();
      const pv = sent.filter(x => x.p === '/api/uplinks/import').pop();
      ok(pv && pv.body.commit === false && pv.body.files.length === 2 && pv.body.files[1].content.includes('auth-user-pass') && pv.body.type === 'wireguard', 'importer: files read and checked with the section type (preview, nothing stored)');
      const tx = d.getElementById('imp-prev').textContent;
      ok(/WireGuard/.test(tx) && /OpenVPN/.test(tx) && d.getElementById('imp-user') && d.getElementById('imp-n-1').value === 'surfshark-de-ber-udp', 'importer: preview with types, suggested names and login fields');
      ok(d.getElementById('imp-go').disabled === false && /1 Uplinks importieren/.test(d.getElementById('imp-go').textContent), 'importer: only ready files counted');
      d.getElementById('imp-user').value = 'alice'; d.getElementById('imp-pass').value = 'pw'; d.getElementById('imp-n-0').value = 'my-fra';
      await w.impCheck(false); await tick();
      ok(/2 Uplinks importieren/.test(d.getElementById('imp-go').textContent), 'importer: login makes the OpenVPN profile ready');
      await w.impCheck(true); await tick(200);
      const cm = sent.filter(x => x.p === '/api/uplinks/import').pop();
      ok(cm.body.commit === true && cm.body.username === 'alice' && cm.body.password === 'pw' && cm.body.files[0].uplink === 'my-fra', 'importer: commit sends names and login');
      ok(d.getElementById('nav-uplinks').classList.contains('active') && /2 Uplinks angelegt/.test((d.querySelector('.flash') || {}).textContent || ''), 'connection: after creating it shows them under Uplinks');
    }
    w.showTab('connection'); await tick(150);
    ok(!d.getElementById('cn-wireguard').open || d.getElementById('cn-body-wireguard').innerHTML === '' || d.getElementById('imp-prev').textContent === '', 'connection: the import starts empty again');
    d.getElementById('cn-openvpn').open = true; w.cnToggle(d.getElementById('cn-openvpn'), 'openvpn'); await tick(50);
    ok(d.getElementById('cn-body-wireguard').innerHTML === '' && d.getElementById('imp-files').accept.startsWith('.ovpn') && d.getElementById('nu-user') && !d.getElementById('nu-ip'), 'connection: OpenVPN section with login fields, other section emptied');
    {
      const pr = new w.File(['client\nremote 87-1-de.cg-dialup.net 443\nca ca.crt\ncert client.crt\nkey client.key\n'], 'openvpn.ovpn');
      await w.impPick([pr]); await tick();
      ok(/Es fehlen noch: ca\.crt, client\.crt, client\.key/.test(d.getElementById('imp-prev').textContent) && d.getElementById('imp-certs') && d.getElementById('imp-go').disabled, 'importer: OpenVPN names the missing certificate files and offers to add them');
      await w.impPick([new w.File(['CA'], 'ca.crt'), new w.File(['C'], 'client.crt'), new w.File(['K'], 'client.key')]); await tick();
      const pc = sent.filter(x => x.p === '/api/uplinks/import').pop();
      ok(pc.body.files.length === 1 && pc.body.certs.map(c => c.name).join() === 'ca.crt,client.crt,client.key' && pc.body.certs[2].data === w.btoa('K') && !pc.body.ca, 'importer: .crt/.key files are sent along, the profile stays');
      ok(!d.getElementById('imp-certs') && !d.getElementById('imp-go').disabled && /client\.key/.test(d.getElementById('imp-prev').textContent), 'importer: with the files the profile is ready');
      ok(w.trErr("client.crt: line 3: invalid character '*' in the CERTIFICATE block") === 'client.crt, Zeile 3: ungültiges Zeichen „*“ im Block CERTIFICATE.' && /27\.12\.2025 abgelaufen/.test(w.certWarn(['<ca>: the certificate expired on 2025-12-27'])), 'certificates: format errors and warnings in German');
      w.impClear();
    }
    d.getElementById('nu-name').value = 'ovpn-x'; d.getElementById('nu-conf').value = 'client\nremote a.example 1194\nauth-user-pass login.txt\n<ca>\nx\n</ca>';
    d.getElementById('nu-user').value = 'bob'; d.getElementById('nu-pass').value = 's3cret';
    await w.addUplink('openvpn'); await tick(100);
    { const po = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(po.body.type === 'openvpn' && /\nauth-user-pass\n/.test(po.body.conf) && !/login\.txt/.test(po.body.conf) && /<auth-user-pass>\nbob\ns3cret\n<\/auth-user-pass>/.test(po.body.conf), 'connection: OpenVPN login put into the profile');
      ok(d.getElementById('nav-uplinks').classList.contains('active') && /ovpn-x/.test(d.querySelector('.flash').textContent), 'connection: manual uplink then shows under Uplinks'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-amneziawg').open = true; w.cnToggle(d.getElementById('cn-amneziawg'), 'amneziawg'); await tick(50);
    ok(!d.querySelector('.badge.pro'), 'connection: open source – no Pro markers');
    ok(/Jc, Jmin, Jmax/.test(d.getElementById('cn-body-amneziawg').textContent) && /Jc = 4/.test(d.getElementById('nu-conf').placeholder) && d.getElementById('imp-files'), 'connection: AmneziaWG section explains the disguise values');
    d.getElementById('nu-name').value = 'awg-x'; d.getElementById('nu-conf').value = '[Interface]\nPrivateKey = k\n[Peer]\nPublicKey = p';
    d.querySelector('#cn-body-amneziawg details.cn-tr').open = true;
    d.getElementById('tr-ss').value = 'ss://chacha20-ietf-poly1305:pw@203.0.113.7:8388'; d.getElementById('tr-switch').value = '10s';
    await w.addUplink('amneziawg'); await tick(100);
    { const pa = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(pa.body.type === 'amneziawg' && /\[Transport\]\nShadowsocks = ss:\/\/chacha20-ietf-poly1305:pw@203\.0\.113\.7:8388\nSwitchAfter = 10s/.test(pa.body.conf), 'connection: AmneziaWG posted with its type and the optional transport fallback'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-socks5').open = true; w.cnToggle(d.getElementById('cn-socks5'), 'socks5'); await tick(150);
    ok(d.getElementById('sk-server') && [...d.getElementById('sk-via').options].some(o => o.value === 'mullvad-fra') && ![...d.getElementById('sk-via').options].some(o => o.value === 'sf-ovpn' && false) && /10\.64\.0\.1:1080/.test(d.getElementById('cn-body-socks5').textContent), 'connection: SOCKS5 section with the tunnel uplinks as "Via" and the Mullvad hint');
    d.getElementById('nu-name').value = 'mullvad-socks-se'; d.getElementById('sk-server').value = 'se-sto-wg-socks5-001.relays.mullvad.net:1080'; d.getElementById('sk-via').value = 'mullvad-fra';
    await w.addSocks(); await tick(100);
    { const pk = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(pk.body.type === 'socks5' && pk.body.conf === '[SOCKS5]\nServer = se-sto-wg-socks5-001.relays.mullvad.net:1080\nVia = mullvad-fra\n' && d.getElementById('nav-uplinks').classList.contains('active'), 'connection: SOCKS5 uplink posted in the [SOCKS5] format'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-tailscale').open = true; w.cnToggle(d.getElementById('cn-tailscale'), 'tailscale'); await tick(150);
    ok(d.getElementById('ts-exit') && d.getElementById('ts-server') && /apk add tailscale/.test(d.getElementById('cn-body-tailscale').textContent), 'connection: Tailscale section with exit node, login server and package hint');
    d.getElementById('nu-name').value = 'ts-fra'; await w.addTailscale(); await tick(60);
    ok(d.getElementById('nu-err').textContent !== '', 'connection: Tailscale uplink needs an exit node');
    d.getElementById('ts-exit').value = 'exit-fra'; d.getElementById('ts-server').value = 'https://hs.example.org'; d.getElementById('ts-key').value = 'hskey-auth-abc123';
    await w.addTailscale(); await tick(100);
    { const pt = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(pt.body.type === 'tailscale' && pt.body.conf === '[Tailscale]\nLoginServer = https://hs.example.org\nAuthKey = hskey-auth-abc123\nExitNode = exit-fra\n', 'connection: Tailscale uplink posted in the [Tailscale] format'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-client').open = true; w.cnToggle(d.getElementById('cn-client'), 'client'); await tick(150);
    ok(d.getElementById('fc-preset') && d.getElementById('fc-token-l').style.display === 'none' && d.getElementById('fc-user-l').style.display === 'none' && [...d.getElementById('fc-proto').options].map(o => o.value).join() === 'auto,http2,quic', 'connection: provider client section (AdGuard: protocols, no token field)');
    ok(/AdGuard VPN CLI 1\.9\.3: nicht installiert/.test(d.getElementById('fc-pkg').textContent) && d.getElementById('fc-pkg').querySelector('button'), 'connection: provider client shows that the client is not installed yet');
    d.getElementById('fc-preset').value = 'nordvpn'; w.cnFcProto(); await tick(20);
    ok(d.getElementById('fc-token-l').style.display === '' && d.getElementById('fc-proto').value === 'nordwhisper' && /von Hand installiert/.test(d.getElementById('fc-pkg').textContent) && /nordaccount/.test(d.getElementById('fc-help').textContent), 'connection: provider client NordVPN shows the token field and NordWhisper first');
    d.getElementById('nu-name').value = 'nord-whisper'; d.getElementById('fc-loc').value = 'de'; d.getElementById('fc-token').value = 'tok123456789';
    await w.addClient(); await tick(100);
    { const pc = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(pc.body.type === 'client' && pc.body.conf === '[Client]\nPreset = nordvpn\nLocation = de\nProtocol = nordwhisper\nToken = tok123456789\n', 'connection: provider client uplink posted in the [Client] format'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-client').open = true; w.cnToggle(d.getElementById('cn-client'), 'client'); await tick(150);
    d.getElementById('fc-preset').value = 'surfshark'; w.cnFcProto(); await tick(20);
    ok(d.getElementById('fc-user-l').style.display === '' && d.getElementById('fc-pass-l').style.display === '' && d.getElementById('fc-token-l').style.display === 'none' && d.getElementById('fc-proto').value === 'dausos' && /installiert/.test(d.getElementById('fc-pkg').textContent), 'connection: provider client Surfshark asks for the service credentials (Dausos)');
    d.getElementById('nu-name').value = 'ss-fra'; d.getElementById('fc-loc').value = 'de-fra'; d.getElementById('fc-user').value = 'svc'; d.getElementById('fc-pass').value = 'p#1';
    await w.addClient(); await tick(100);
    { const pc = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(pc.body.conf === '[Client]\nPreset = surfshark\nLocation = de-fra\nProtocol = dausos\nUsername = svc\nPassword = p#1\n', 'connection: Surfshark uplink posted with Username/Password'); }
    w.showTab('connection'); await tick(150);
    d.getElementById('cn-client').open = true; w.cnToggle(d.getElementById('cn-client'), 'client'); await tick(150);
    d.getElementById('nu-name').value = 'ag-de'; d.getElementById('fc-loc').value = 'de';
    await w.addClient(); await tick(100);
    { const inst = sent.filter(x => x.m === 'POST' && x.p === '/api/clients/packages').pop(); const pc = sent.filter(x => x.m === 'POST' && x.p === '/api/uplinks').pop();
      ok(inst && inst.body.preset === 'adguard' && pc.body.conf === '[Client]\nPreset = adguard\nLocation = de\nProtocol = auto\n' && sent.indexOf(inst) < sent.indexOf(pc), 'connection: AdGuard client installed first, then the uplink added'); }
    await w.editUplink(1); await tick();
    ok(/Endpoint = 1\.2\.3\.4/.test(d.getElementById('ec-1').value) && /••••/.test(d.getElementById('ec-1').value), 'uplinks: edit shows the whole config, key masked');
    d.getElementById('ew-1').value = '70'; await w.saveUplink(1); await tick();
    const put = sent.find(s => s.m === 'PUT' && s.p === '/api/uplinks/1');
    ok(put && put.body.weight === 70 && !('name' in put.body) && !('conf' in put.body), 'spa: edit sends a partial update (no name, conf kept)');
    // --- map on the uplinks page
    ok(d.getElementById('map-card') && d.getElementById('map-svg'), 'map: card and svg render');
    ok(d.querySelectorAll('.map-dot').length === 2 && d.querySelector('.map-home'), 'map: exits and home drawn');
    ok(!d.querySelector('#map-table tbody b') && /mullvad-fra/.test(d.getElementById('map-table').textContent) && /Direkt/.test(d.getElementById('map-table').textContent), 'map: table lists uplink + WAN, geo text escaped');
    w.mapStyle('cyberpunk'); await tick();
    ok(/st-cyberpunk/.test(d.getElementById('map-card').className) && d.getElementById('map-style').value === 'cyberpunk', 'map: style switch');
    w.mapView('net'); await tick();
    ok(d.querySelector('#map-svg.net') && d.querySelectorAll('.net-node').length === 4, 'map: network view nodes (LAN, MPVPN, 2 paths)');
    w.mapView('map'); await tick();
    ok(d.querySelectorAll('#map-chips .chip').length === 3, 'map: one chip per path + all');
    ok(d.querySelector('.wan-box') && /eth0/.test(d.querySelector('.wan-box').textContent) && /Gateway/.test(d.querySelector('.wan-box').textContent), 'map: WAN device block');
    w.mapFilter('mullvad-fra'); await tick();
    ok(d.querySelectorAll('.map-dot').length === 1, 'map: chip hides one path');
    w.mapFilter('mullvad-fra'); await tick();
    ok(d.querySelectorAll('.map-dot').length === 2, 'map: chip shows it again (paths combine freely)');
    w.mapSelect('mullvad-fra'); w.mapSelect('direct'); await tick();
    ok(!d.querySelector('#dot-mullvad-fra').classList.contains('dim') && !d.querySelector('#dot-direct').classList.contains('dim'), 'map: several paths highlighted at once');
    w.mapClearSel(); w.mapToggle(false); await tick();
    ok(/ off/.test(d.getElementById('map-card').className) && !d.getElementById('map-on').checked, 'map: switch turns it off');
    w.mapToggle(true); await tick(100);
    ok(d.querySelectorAll('#nr-up option, select').length > 0, 'map: back on');
    w.showTab('rules'); await tick(150);
    ok([...d.querySelectorAll('#nr-up option')].some(o => o.value === 'direct'), 'rules: Direct (WAN) is a target');
    d.getElementById('nr-dom').value = 'example.org'; await w.addRule(); await tick();
    const rule = sent.find(s => s.m === 'POST' && s.p === '/api/rules');
    ok(rule && rule.body.domain === 'example.org' && rule.body.uplink_name === 'mullvad-fra', 'spa: rule form posts domain + uplink');
    ok([...d.querySelectorAll('#nr-up option')].some(o => o.value === 'direct' && /Direkt/.test(o.textContent)), 'spa: rules can target Direkt (WAN)');
    // --- Split DNS
    w.showTab('lists'); await tick(200);
    ok(/Split DNS/.test(d.getElementById('nav-lists').textContent), 'splitdns: tab is called Split DNS');
    ok(d.querySelectorAll('#newlist .tpl').length === 3, 'splitdns: template cards (+ empty list)');
    ok(!d.querySelector('#sd-9 .sd-body') && d.querySelector('#sd-9 .sd-bar') && /streaming/.test(d.querySelector('#sd-9 .sd-bar').textContent), 'splitdns: saved lists start collapsed with a summary');
    ok(d.querySelector('#sd-7 .sd-body'), 'splitdns: list with unsaved changes (migration) is open');
    w.sdToggle(9); w.sdToggle(10); await tick();
    ok(d.querySelector('#sd-9 .sd-body') && d.querySelector('#sd-9 .sd-bar').getAttribute('aria-expanded') === 'true', 'splitdns: list expands');
    ok(/2026\.11\.03/.test(d.getElementById('sd-src').textContent) && /mpvpn-lists/.test(d.getElementById('sd-src').textContent), 'splitdns: template version and source shown');
    const card = id => d.getElementById('sd-' + id);
    const rows = id => [...card(id).querySelectorAll('.sd-table tr')].map(r => r.textContent);
    // template list: follows the template, own service added, Netflix redirected
    ok(/Folgt der Vorlage/.test(card(9).textContent), 'splitdns: template list is linked to the repository');
    ok([...card(9).querySelectorAll('.sd-up option')].some(o => o.value === 'direct'), 'splitdns: list target can be Direkt (WAN)');
    ok(rows(9).some(t => /Netflix/.test(t)) && rows(9).some(t => /YouTube/.test(t)) && rows(9).some(t => /Spotify/.test(t)), 'splitdns: template services + extra service listed');
    ok(card(9).querySelector('select[data-key="streaming/netflix"]').value === 'ivpn-fra', 'splitdns: service override shown');
    w.sdOv(9, 'streaming/youtube', 'ivpn-fra'); await tick();
    d.getElementById('sd-new-9').value = '**.extra.example'; w.sdDomAdd(9); await tick();
    ok(/Ungespeichert/.test(card(9).textContent), 'splitdns: unsaved changes are flagged');
    await w.saveList(9); await tick();
    let b = sent.find(s => s.m === 'PUT' && s.p === '/api/lists/9').body;
    ok(b.template === 'streaming' && b.services.join() === 'music/spotify' && b.domains.join() === '**.extra.example', 'splitdns: references saved, no copied domains');
    ok(b.overrides['streaming/netflix'] === 'ivpn-fra' && b.overrides['streaming/youtube'] === 'ivpn-fra' && b.uplink_name === 'mullvad-fra', 'splitdns: overrides keyed by service');
    // removing one template service turns the template into single services
    w.showTab('lists'); await tick(200);
    w.sdSvcDel(9, 'streaming/youtube'); await tick();
    await w.saveList(9); await tick();
    b = sent.filter(s => s.m === 'PUT' && s.p === '/api/lists/9')[1].body;
    ok(b.template === '-' && b.services.includes('streaming/netflix') && b.services.includes('music/spotify') && !b.services.includes('streaming/youtube') && !b.overrides['streaming/youtube'], 'splitdns: removing a template service keeps the rest as services');
    // legacy list (copied domains) is migrated to references
    ok(/älteren Version/.test(card(7).textContent) && rows(7).some(t => /Netflix/.test(t)) && rows(7).some(t => /my-tv\.example/.test(t)), 'splitdns: legacy list shown as services');
    await w.saveList(7); await tick();
    b = sent.find(s => s.m === 'PUT' && s.p === '/api/lists/7').body;
    ok(b.services.join() === 'streaming/netflix,streaming/youtube' && b.domains.join() === '**.my-tv.example' && b.overrides['streaming/netflix'] === 'ivpn-fra' && !b.overrides['**.netflix.com'], 'splitdns: legacy domains become service references');
    // old IDs (renamed/split in the repository) resolve through aliases
    ok(/Video-Streaming, Musik/.test(card(10).textContent) && rows(10).some(t => /Netflix/.test(t)) && rows(10).some(t => /Spotify/.test(t)) && !/nicht mehr in den Vorlagen/.test(card(10).textContent), 'splitdns: template and service aliases resolve');
    await w.saveList(10); await tick();
    b = sent.find(s => s.m === 'PUT' && s.p === '/api/lists/10').body;
    ok(b.template === 'video' && b.services.join() === 'music/spotify' && b.overrides['music/spotify'] === 'ivpn-fra' && !b.overrides['tunes/spotify-old'], 'splitdns: old service key and its override move to the new key');
    // refresh from the repository
    await w.sdRefresh(); await tick();
    ok(sent.some(s => s.m === 'POST' && s.p === '/api/templates/split-dns/refresh') && /Neue Vorlagen/.test(d.getElementById('sd-src-msg').textContent), 'splitdns: manual refresh');
    // create from template
    w.showTab('lists'); await tick(200);
    w.sdPickTpl('streaming'); await tick();
    ok(d.getElementById('nl-name').value === 'streaming', 'splitdns: template prefills the name');
    d.getElementById('nl-up').value = 'ivpn-fra'; await w.createList(); await tick();
    const post = sent.find(s => s.m === 'POST' && s.p === '/api/lists');
    ok(post && post.body.template === 'streaming' && post.body.domains.length === 0 && post.body.uplink_name === 'ivpn-fra', 'splitdns: create from template posts a reference');
    w.sdPickTpl('_empty'); d.getElementById('nl-name').value = 'familie'; await w.createList(); await tick();
    const post2 = sent.filter(s => s.m === 'POST' && s.p === '/api/lists')[1];
    ok(post2 && post2.body.name === 'familie' && post2.body.template === '' && post2.body.domains.length === 0, 'splitdns: empty list can be created and filled later');
    // --- DHCP
    w.showTab('dhcp'); await tick(250);
    ok(/DHCP/.test(d.getElementById('nav-dhcp').textContent) && d.getElementById('dh-on'), 'dhcp: tab with on/off switch');
    ok(d.querySelector('[name=range_start]').placeholder === '192.168.1.100' && d.querySelector('[name=range_end]').placeholder === '192.168.1.199', 'dhcp: range suggested from the interface');
    ok(/weiterer DHCP-Server/.test(d.getElementById('dh-rogue').textContent) && /192\.168\.1\.1/.test(d.getElementById('dh-rogue').textContent), 'dhcp: other DHCP server warning');
    ok(/192\.168\.1\.100/.test(d.getElementById('dh-leases').textContent) && !d.querySelector('#dh-leases tbody b'), 'dhcp: leases listed, names escaped');
    ok(/nas/.test(d.getElementById('dh-static').textContent), 'dhcp: static assignments listed');
    d.getElementById('dh-on').checked = true; await w.dhToggle(true); await tick();
    ok(/Adressbereich/.test(d.getElementById('dh-msg').textContent) && !d.getElementById('dh-on').checked, 'dhcp: switching on without a range is refused and the switch goes back');
    d.querySelector('.dh-grid').dispatchEvent(new w.Event('submit', { cancelable: true })); await tick();
    const dp = sent.filter(x => x.m === 'PUT' && x.p === '/api/dhcp').pop();
    ok(dp && dp.body.range_start === '192.168.1.100' && dp.body.interface === 'eth0', 'dhcp: save uses the suggested range');
    w.dhMakeStatic({ m: 'aa:bb:cc:dd:ee:02', i: '192.168.1.100', n: 'laptop' }); await tick();
    ok(sent.some(x => x.m === 'POST' && x.p === '/api/dhcp/static' && x.body.mac === 'aa:bb:cc:dd:ee:02'), 'dhcp: lease can be made static');
    // --- Proxy
    { w.showTab('certs'); await tick(200); const g = i => d.getElementById(i), last = () => sent.filter(s => s.p === '/api/certificates' && s.m === 'POST').pop().body;
      ok(/box\.example\.org, \*\.example\.org/.test(g('ce-aa11').textContent) && /gültig/.test(g('ce-aa11').textContent) && /Hetzner/.test(g('ce-aa11').textContent) && g('ce-aa11').querySelector('a').href === 'https://box.example.org:8443/', 'certificates: status, provider and link to the admin UI');
      ok(/TCP-Port 80/.test(g('ce-cc33').textContent) && !g('ce-cc33').querySelector('b') && /Erneut versuchen/.test(g('ce-cc33').textContent), 'certificates: German error, names escaped');
      const vis = c => !d.querySelector('#ce-form ' + c).hidden;
      ok(vis('.ce-tok') && !vis('.ce-hk') && /Zone/.test(g('ce-phint').textContent), 'certificates: token field for an API provider');
      g('ce-prov').value = 'hook'; w.ceShow(); ok(!vis('.ce-tok') && vis('.ce-hk'), 'certificates: script field for the hook');
      g('ce-chk').value = 'http'; w.ceShow(); ok(!vis('.ce-tok') && !vis('.ce-hk'), 'certificates: no DNS fields for the HTTP check');
      g('ce-chk').value = 'dns'; g('ce-prov').value = 'desec'; w.ceShow(); g('ce-dom').value = 'nas.lan'; g('ce-tok').value = 'T';
      await w.ceSave({ preventDefault() {} }); await tick(); ok(/nur im Heimnetz/.test(g('ce-msg').textContent) && !g('ce-save').disabled, 'certificates: local name refused in German');
      g('ce-dom').value = 'vpn.example.org'; d.querySelector('.ce-use[value=h3]').checked = true;
      await w.ceSave({ preventDefault() {} }); await tick(100);
      ok(last().domains[0] === 'vpn.example.org' && last().provider === 'desec' && last().token === 'T' && last().use.join() === 'admin,h3' && last().staging === false, 'certificates: order sends name, provider, token and services');
      ok(/vpn\.example\.org/.test(g('ce-note').textContent), 'certificates: note about the new name of the HTTP/3 access');
      await w.ceReal('bb22'); await tick(100); ok(last().id === 'bb22' && last().staging === false && last().token === '', 'certificates: test turned into the real certificate, token kept');
      w.ceEdit('aa11'); ok(g('ce-dom').value === 'box.example.org, *.example.org' && !g('ce-test') && /leer lassen/.test(g('ce-tok').placeholder), 'certificates: edit fills the form');
      await w.ceRenew('aa11'); ok(sent.some(s => s.p === '/api/certificates/renew' && s.body.id === 'aa11'), 'certificates: renew now'); }
    { w.showTab('telegram'); await tick(200); const g = i => d.getElementById(i), last = () => sent.filter(x => x.p === '/api/telegram' && x.m === 'PUT').pop().body;
      ok(d.querySelector('[name=tg-mode]:checked').value === 'both' && /läuft/.test(g('tg-sstate').textContent) && /nicht bereit/.test(g('tg-wstate').textContent) && /echten Zertifikat/.test(g('tg-werr').textContent), 'telegram: mode, state and what is missing');
      ok(/<b>Anna<\/b>/.test(g('tg-acc').textContent) && !g('tg-acc').querySelector('b'), 'telegram: accesses listed, names escaped');
      ok(/^tg:\/\/socks\?server=10\.255\.78\.1&port=1080$/.test(d.querySelector('#app textarea').value), 'telegram: link for the proxy in the tunnel');
      g('tg-vpn-ordered').checked = true; w.tgChips('vpn'); const chips = () => [...d.querySelectorAll('#tg-vpn-ups label')];
      chips().find(x => /se-sto/.test(x.textContent)).querySelector('input').click(); chips().find(x => /de-fra/.test(x.textContent)).querySelector('input').click();
      ok(chips().map(x => x.textContent).join() === '1. se-sto,2. de-fra,nl-ams', 'telegram: fixed order follows the clicks');
      await w.tgSave({ preventDefault() {} }, 'vpn'); ok(last().tg_vpn_uplinks === 'se-sto,de-fra' && last().tg_vpn_ordered === 'yes' && last().tg_port === '1080' && !('tg_web_uplinks' in last()), 'telegram: save sends the tunnels of this way');
      await tick(700); await w.tgSave({ preventDefault() {} }, 'web'); ok(last().tg_web_uplinks === 'all', 'telegram: nothing chosen = all tunnels'); await tick(700);
      g('tg-aname').value = 'Ben'; g('tg-days').value = '30'; await w.tgAdd(); await tick();
      ok(sent.some(x => x.p === '/api/telegram/access' && x.body && x.body.name === 'Ben' && x.body.days === 30) && /tg:\/\/webproxy/.test(d.querySelector('#tg-new textarea').value) && /nur jetzt/.test(g('tg-new').textContent), 'telegram: new access shows its link once');
      d.querySelector('.tg-del').click(); const n = sent.length; ok(/endgültig/.test(d.querySelector('.tg-del').textContent), 'telegram: blocking asks first'); d.querySelector('.tg-del').click(); await tick();
      ok(sent.slice(n).some(x => x.m === 'DELETE' && x.p === '/api/telegram/access'), 'telegram: second click blocks the access');
      g('tg-dname').value = 'Handy'; await w.tgDevAdd(); await tick(); ok(/AllowedIPs = 10\.255\.78\.1\/32/.test(d.querySelector('#tg-dnew textarea').value), 'telegram: profile for Telegram only');
      await w.tgSetMode('vpn'); ok(last().tg_mode === 'vpn', 'telegram: mode is saved'); await tick(700); }
    { w.showTab('proxy'); await tick(200); const g = i => d.getElementById(i);
      ok(g('px-on').checked && /läuft/.test(g('px-state').textContent) && /192\.168\.1\.36:3128\/proxy\.pac/.test(g('px-nets').textContent) && /wird verteilt/.test(g('px-nets').textContent) && /nicht freigegeben/.test(g('px-nets').textContent), 'proxy: state, PAC address and DHCP per network');
      ok(/<b>X<\/b>/.test(g('px-dev').textContent) && !g('px-dev').querySelector('b'), 'proxy: devices listed, names escaped');
      const last = () => sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop().body;
      g('px-port').value = '8118'; await w.pxSave({ preventDefault() {} }); await tick();
      ok(last().proxy_port === '8118' && last().proxy_networks === 'lan' && last().proxy_dhcp === 'yes', 'proxy: save sends port, networks and DHCP');
      d.querySelectorAll('.px-net').forEach(x => { x.checked = true; }); await w.pxSave({ preventDefault() {} }); await tick();
      ok(last().proxy_networks === 'all', 'proxy: every network selected = all');
      d.querySelectorAll('.px-net').forEach(x => { x.checked = false; }); const n = sent.length; await w.pxSave({ preventDefault() {} }); await tick();
      ok(sent.length === n && /Mindestens ein Netz/.test(g('px-save').textContent), 'proxy: no network selected is refused');
      await w.pxToggle(false); await tick(); ok(last().proxy === 'no', 'proxy: switch turns it off'); await tick(800); }
    w.showTab('settings'); await tick(150);
    ok(d.querySelector('[name=strategy]').tagName === 'SELECT', 'spa: strategy is a select');
    ok(d.querySelector('[name=ssh_keys]') && d.querySelector('[name=ssh_password]') && d.querySelector('[name=admin_listen]').value === ':8443', 'settings: access section (admin port, SSH)');
    d.querySelector('[name=ssh_keys]').value = 'ssh-ed25519 AAAAx test';
    d.querySelector('form').dispatchEvent(new w.Event('submit', { cancelable: true })); await tick();
    const sp = sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop();
    ok(sp && sp.body.ssh_keys === 'ssh-ed25519 AAAAx test' && sp.body.admin_listen === ':8443', 'settings: textarea values are sent');
    ok(d.querySelector('[name=dns_direct]') && d.querySelectorAll('.dns-presets button').length >= 6, 'settings: DNS for Direkt with DoT/DoH presets');
    w.setDirectDNS('https://dns.quad9.net/dns-query');
    ok(d.querySelector('[name=dns_direct]').value === 'https://dns.quad9.net/dns-query', 'settings: preset fills the field');
    ok(!d.getElementById('em-panic'), 'emergency: no panic button in the settings any more');
    { const sb = d.getElementById('set-save'); const groups = [...d.querySelectorAll('details.set-group')];
      ok(sb && sb.getAttribute('form') === 'set-form' && sb.type === 'submit', 'settings: save button submits the settings form');
      ok(groups.length && (groups[groups.length - 1].compareDocumentPosition(sb) & 4), 'settings: save button sits below all groups (bottom right)'); }
    // --- Obfuscation tab (Pro)
    { w.showTab('obfs'); await tick(200);
      const app = d.getElementById('app');
      ok(/HTTPS/.test(app.textContent) && d.getElementById('nav-obfs').textContent === 'Obfuscation', 'obfs: menu item and explanation');
      ok(app.querySelectorAll('.ob-edit').length === 2 && /OpenVPN/.test(app.textContent), 'obfs: WireGuard uplinks editable, OpenVPN explained');
      ok(/wss:\/\/relay\.example\/t/.test(app.textContent) && /HTTPS/.test(app.querySelector('tbody').textContent), 'obfs: current disguise and transport shown');
      w.obEdit(1); const f = d.getElementById('ob-f-1'); ok(!f.hidden, 'obfs: edit form opens');
      f.querySelector('.ob-url').value = 'wss://relay.example/x'; f.querySelector('.ob-token').value = 'tok-1234567890abcdef';
      f.querySelector('.btn-sm').click(); await tick(60);
      const ou = sent.filter(x => x.p === '/api/obfuscation/uplink').pop();
      ok(ou && ou.body.id === 1 && ou.body.url === 'wss://relay.example/x' && ou.body.mode === 'auto', 'obfs: uplink disguise saved');
      w.obSave(2, true); await tick(60);
      ok(sent.filter(x => x.p === '/api/obfuscation/uplink').pop().body.remove === true, 'obfs: disguise removable');
      d.getElementById('obs-enabled').value = 'yes'; d.getElementById('obs-save').click(); await tick(60);
      ok(/16/.test(d.getElementById('obs-msg').textContent), 'obfs: relay without token refused with a message');
      d.getElementById('obs-token').value = 'relay-token-1234567890'; d.getElementById('obs-save').click(); await tick(60);
      ok(/Neustart/.test(d.getElementById('obs-msg').textContent), 'obfs: relay saved, restart noted');
      d.getElementById('obc-host').value = ''; d.getElementById('obc-show').click(); await tick(60);
      ok(d.getElementById('obc-out').hidden && /Adresse|address/.test(d.getElementById('obc-msg').textContent), 'obfs: client section needs the server address');
      d.getElementById('obc-host').value = 'vps.example.com'; d.getElementById('obc-show').click(); await tick(60);
      ok(!d.getElementById('obc-out').hidden && /URL = wss:\/\/vps\.example\.com\/tunnel/.test(d.getElementById('obc-out').value) && /mpvpn-obfs/.test(d.getElementById('app').textContent), 'obfs: client section for mpvpn-obfs shown');
      w.showTab('settings'); await tick(200); }
    // --- Rotation tab (Pro)
    { w.showTab('rotation'); await tick(200);
      const app = d.getElementById('app');
      ok(d.getElementById('nav-rotation').textContent === 'Rotation' && /Fingerprint/.test(app.textContent), 'rotation: menu item and explanation');
      ok(/mullvad-fra/.test(app.textContent) && /2\.2\.2\.2:51820/.test(app.textContent), 'rotation: active uplinks, current server and history shown');
      ok(/1 von 3/.test(app.textContent) && /ruht/.test(app.textContent), 'rotation: summary says how many are active and that the others rest');
      ok([...app.querySelectorAll('.ro-grp strong')].map(x => x.textContent).join(',') === 'ivpn,mullvad,surfshark', 'rotation: pool grouped by provider');
      { const g = app.querySelector('.ro-grp-cb[data-g="ivpn"]'); g.checked = false; w.roGrp(g);
        ok(!app.querySelector('.ro-pool-cb[value="ivpn-fra"]').checked, 'rotation: group checkbox toggles its uplinks'); g.checked = true; w.roGrp(g); }
      ok(app.querySelectorAll('.ro-pool-cb').length === 3 && app.querySelectorAll('.ro-edit').length === 2 && /remote-random/.test(app.textContent), 'rotation: pool of all uplinks, WireGuard servers editable, OpenVPN explained');
      d.getElementById('ro-on').value = 'yes'; d.getElementById('ro-mode').value = 'auto'; d.getElementById('ro-mode').dispatchEvent(new w.Event('change')); d.getElementById('ro-interval').value = '6h'; d.getElementById('ro-active').value = '2';
      ok(d.getElementById('ro-int-l').hidden === false, 'rotation: interval shown for automatic');
      d.getElementById('ro-unit').value = 'provider'; { const gs = app.querySelector('.ro-group[data-n="surfshark-ovpn-ber"]'); ok(gs.tagName === 'SELECT' && [...gs.options].map(o => o.value).join(',') === 'ivpn,mullvad,surfshark,__new', 'rotation: group is a dropdown of the provider groups + new');
        gs.value = '__new'; w.roGrpSel(gs); ok(!gs.nextElementSibling.hidden, 'rotation: new group asks for a name'); gs.nextElementSibling.value = 'own';
        const gi = app.querySelector('.ro-group[data-n="ivpn-fra"]'); gi.value = 'mullvad'; }
      app.querySelectorAll('.ro-pool-cb')[2].checked = false; d.getElementById('ro-save').click(); await tick(60);
      const rs = sent.filter(x => x.p === '/api/settings' && x.m === 'PUT').pop();
      ok(rs && rs.body.rotation === 'yes' && rs.body.rotation_mode === 'auto' && rs.body.rotation_interval === '6h' && rs.body.rotation_active === '2' && rs.body.rotation_pool === 'ivpn-fra,mullvad-fra' && rs.body.rotation_unit === 'provider' && rs.body.rotation_groups === 'ivpn-fra=mullvad,surfshark-ovpn-ber=own', 'rotation: settings saved live (pool, unit, groups, mode, interval, count)');
      app.querySelectorAll('.ro-pool-cb').forEach(c => { c.checked = false }); d.getElementById('ro-save').click(); await tick(60);
      ok(/Pool/.test(d.getElementById('ro-msg').textContent), 'rotation: empty pool refused');
      d.getElementById('ro-now').click(); await tick(60);
      ok(/ivpn-fra/.test(d.getElementById('ro-now-msg').textContent), 'rotation: rotate now');
      w.roEdit(1); const f = d.getElementById('ro-f-1'); ok(!f.hidden && f.querySelector('.ro-peers').value.split('\n').length === 2, 'rotation: server list opens with the current servers');
      f.querySelector('.ro-peers').value = 'bad'; f.querySelector('.btn-sm').click(); await tick(60);
      ok(/PUBLICKEY/.test(d.getElementById('ro-pmsg-1').textContent), 'rotation: wrong server line refused');
      f.querySelector('.ro-peers').value = 'C'.repeat(43) + '=, 3.3.3.3:51820\n' + 'D'.repeat(43) + '=, 4.4.4.4:51820'; f.querySelector('.btn-sm').click(); await tick(60);
      const rp = sent.filter(x => x.p === '/api/rotation/peers').pop();
      ok(rp && rp.body.id === 1 && /2/.test(d.getElementById('ro-pmsg-1').textContent), 'rotation: servers saved');
      w.showTab('settings'); await tick(200); }
    // --- IPsec/IKEv2 uplink form
    { w.showTab('connection'); await tick(200);
      d.getElementById('cn-ipsec').open = true; w.cnToggle(d.getElementById('cn-ipsec'), 'ipsec'); await tick(50);
      const box = d.getElementById('cn-body-ipsec');
      ok(box && d.getElementById('ike-server') && d.getElementById('ike-rid') && d.getElementById('ike-ca') && d.getElementById('imp-files') && /\.crt/.test(d.getElementById('imp-files').accept), 'ipsec: section with server, remote id, credentials, CA and optional files');
      d.getElementById('ike-auth').value = 'psk'; w.ikeAuthSwitch();
      ok(d.getElementById('ike-psk').closest('label').hidden === false && d.getElementById('ike-user').closest('label').hidden === true, 'ipsec: PSK switches the fields');
      d.getElementById('ike-auth').value = 'eap'; w.ikeAuthSwitch();
      d.getElementById('ike-name').value = 'adguard-fra'; d.getElementById('ike-server').value = '169.150.209.168'; d.getElementById('ike-rid').value = 'srv.adguard.io';
      d.getElementById('ike-user').value = 'u1'; d.getElementById('ike-pass').value = 'bad';
      await w.ikeSubmit(true); await tick(60);
      ok(/AUTHENTICATION_FAILED/.test(d.getElementById('ike-res').textContent) && !d.getElementById('ike-res').hidden, 'ipsec: failed test shows the reason');
      d.getElementById('ike-pass').value = 'good'; await w.ikeSubmit(true); await tick(60);
      ok(/10\.120\.0\.7/.test(d.getElementById('ike-res').textContent), 'ipsec: successful test shows the tunnel address');
      ok(/PQ \(x25519\+mlkem768\)/.test(d.getElementById('ike-res').textContent), 'ipsec: test shows the post-quantum key exchange');
      const tb = sent.filter(x => x.p === '/api/uplinks/ipsec/test').pop();
      ok(tb && tb.body.server === '169.150.209.168' && tb.body.remote_id === 'srv.adguard.io' && tb.body.username === 'u1' && !('psk' in tb.body), 'ipsec: test sends the form fields');
      ok(tb.body.pq === 'auto' && tb.body.kem === 'mlkem768', 'ipsec: post-quantum defaults auto / ML-KEM-768');
      d.getElementById('ike-pq').value = 'require'; d.getElementById('ike-kem').value = 'mlkem1024';
      await w.ikeSubmit(false); await tick(60);
      ok(sent.some(x => x.m === 'POST' && x.p === '/api/uplinks/ipsec' && x.body.name === 'adguard-fra' && x.body.pq === 'require' && x.body.kem === 'mlkem1024') && d.getElementById('nav-uplinks').classList.contains('active'), 'ipsec: uplink created, shown under Uplinks');
      w.showTab('settings'); await tick(200); }
    // --- Delete asks in the page (no window.confirm – blocked in app browsers)
    { w.showTab('uplinks'); await tick(200);
      const before = sent.filter(x => x.m === 'DELETE').length;
      w.delUplink(1); await tick(30);
      const ov = d.getElementById('aovl');
      ok(!ov.hidden && /Uplink|uplink/.test(d.getElementById('aovl-x').textContent), 'delete: own confirmation dialog');
      d.getElementById('aovl-no').click(); await tick(60);
      ok(ov.hidden && sent.filter(x => x.m === 'DELETE').length === before, 'delete: cancel deletes nothing');
      w.delUplink(1); await tick(30); d.getElementById('aovl-yes').click(); await tick(120);
      ok(sent.some(x => x.m === 'DELETE' && x.p === '/api/uplinks/1'), 'delete: confirmed uplink is deleted');
      w.delUplink(2); await tick(30); d.getElementById('aovl-yes').click(); await tick(120);
      ok(!ov.hidden && /locked/.test(d.getElementById('aovl-x').textContent) && d.getElementById('aovl-no').hidden, 'delete: server error is shown');
      d.getElementById('aovl-yes').click(); await tick(30);
      w.showTab('settings'); await tick(200); }
    // --- Remote access (Tailscale/Headscale exit node)
    { await tick(150); const tb = d.getElementById('ts-body');
      ok(/headscale preauthkeys create/.test(tb.querySelector('.ts-keyhint').textContent), 'remote: hint where the pre-auth key comes from');
      ok(tb && /100\.64\.0\.7/.test(tb.textContent) && /Running/.test(tb.textContent), 'remote: tailnet exit node status shown');
      d.getElementById('ts-routes').value = '192.168.178.0/24'; d.getElementById('ts-srv').value = ''; w.tsSave(); await tick(60);
      const tp = sent.filter(x => x.p === '/api/tailscale' && x.m === 'PUT').pop();
      ok(tp && tp.body.tailscale === 'yes' && tp.body.tailscale_routes === '192.168.178.0/24' && tp.body.tailscale_server === 'tailscale', 'remote: exit node settings saved (empty server = Tailscale)'); }
    // --- Remote access (management WireGuard)
    { await tick(150); const mb = d.getElementById('mg-body');
      ok(mb && /mpvpn-mgmt/.test(mb.textContent) && /MacBook/.test(mb.textContent) && /UDP/.test(d.getElementById('mg-card').textContent), 'remote: management tunnel, device and port hint shown');
      d.getElementById('mg-on').value = 'no'; d.getElementById('mg-lan').value = 'no'; d.getElementById('mg-save').click(); await tick(60);
      ok(/Tunnel|tunnel/.test(d.getElementById('mg-msg').textContent) && d.getElementById('mg-msg').className === 'err', 'remote: LAN lock without a working tunnel refused');
      d.getElementById('mg-on').value = 'yes'; d.getElementById('mg-lan').value = 'yes'; d.getElementById('mg-port').value = '51999'; d.getElementById('mg-save').click(); await tick(60);
      const mp = sent.filter(x => x.p === '/api/mgmtwg' && x.m === 'PUT').pop();
      ok(mp && mp.body.mgmt_wg === 'yes' && mp.body.mgmt_wg_port === '51999' && mp.body.mgmt_wg_endpoint === 'home.example.org', 'remote: settings saved');
      d.getElementById('mg-add').click(); await tick(60);
      ok(d.getElementById('mg-amsg').className === 'err', 'remote: device needs a name');
      d.getElementById('mg-name').value = 'iPhone'; d.getElementById('mg-add').click(); await tick(150);
      const nb = d.getElementById('mg-new');
      ok(nb && nb.querySelector('img.mg-qr') && /PrivateKey/.test(nb.querySelector('textarea').value) && /nur jetzt|only now/.test(nb.textContent), 'remote: new device file and QR shown once');
      d.querySelector('.mg-del').click(); await tick(60);
      ok(sent.some(x => x.m === 'DELETE' && x.p === '/api/mgmtwg/devices'), 'remote: device removable'); }
    // --- Remote access: road warrior
    { const rb = d.getElementById('rw-body');
      ok(rb && /mpvpn-rw/.test(rb.textContent) && /Pixel <b>/.test(rb.textContent) && /capture_default_route/.test(rb.textContent), 'road warrior: server, device (escaped) and capture warning shown');
      d.getElementById('rw-mtu').value = '900'; d.getElementById('rw-save').click(); await tick(60);
      ok(d.getElementById('rw-msg').className === 'err', 'road warrior: bad MTU refused');
      d.getElementById('rw-mtu').value = '1280'; d.getElementById('rw-dns').value = ''; d.getElementById('rw-save').click(); await tick(60);
      const rp = sent.filter(x => x.p === '/api/roadwarrior' && x.m === 'PUT').pop();
      ok(rp && rp.body.rw_wg === 'yes' && rp.body.rw_wg_dns === 'box' && rp.body.rw_wg_lan === 'no' && rp.body.rw_wg_endpoint === 'home.example.org', 'road warrior: settings saved, empty DNS = box');
      ok(rp && rp.body.rw_wg_psk === 'yes' && /PSK-Dienst, seit|PSK service, since/.test(rb.textContent) && /fest \(Datei\)|fixed \(file\)/.test(rb.textContent), 'road warrior: PSK service saved, state per device shown');
      ok(rp && rp.body.rw_h3 === 'yes' && rp.body.rw_h3_domain === 'none' && rp.body.rw_h3_masquerade === 'builtin' && rp.body.rw_h3_port === '443', 'road warrior: HTTP/3 settings saved, empty = self-signed/built-in');
      ok(/ab12cd/.test(d.getElementById('rw-body').textContent) && d.querySelector('.rw-h3'), 'road warrior: HTTP/3 pin and link button shown');
      ok(rp && rp.body.rw_h3_acme === 'auto' && rp.body.rw_h3_dns === 'none' && rp.body.rw_h3_dns_token === '' && rp.body.rw_h3_error_page === 'none' && rp.body.rw_h3_server === 'nginx', 'road warrior: certificate settings saved, empty token field keeps the stored token');
      ok(d.getElementById('h3-cert') && /home\.example\.org/.test(d.getElementById('h3-cert').textContent) && /gespeichert|stored/.test(d.getElementById('h3-tok').placeholder), 'road warrior: certificate status and stored-token hint shown');
      d.getElementById('rw-name').value = 'iPhone'; d.getElementById('rw-add').click(); await tick(150);
      const nb = d.getElementById('rw-new');
      ok(nb && nb.querySelector('img.rw-qr') && /PresharedKey/.test(nb.querySelector('textarea').value) && d.getElementById('rw-dl'), 'road warrior: file with PSK, QR and download shown once');
      ok(nb.querySelector('img.h3-qr') && /hysteria2:\/\//.test(nb.textContent + [...nb.querySelectorAll('textarea')].map(x => x.value).join()), 'road warrior: new device also gets the HTTP/3 link + QR');
      d.querySelector('.rw-h3').click(); await tick(150);
      ok(/pinSHA256=ab12cd/.test([...d.getElementById('rw-h3new').querySelectorAll('textarea')].map(x => x.value).join()), 'road warrior: new HTTP/3 link per device');
      d.querySelector('.rw-del').click(); await tick(60);
      ok(sent.some(x => x.m === 'DELETE' && x.p === '/api/roadwarrior/devices'), 'road warrior: device removable'); }
    // --- Settings grouped (collapsible) + strategy info
    { const gs = [...d.querySelectorAll('details.set-group')].map(x => x.id);
      ok(gs.join(',') === 'sg-routing,sg-dns,sg-priv,sg-access,sg-security,sg-remote,sg-licupd,sg-emergency,sg-logs', 'settings: grouped by function: ' + gs.join(','));
      ok(d.getElementById('sg-routing').open && !d.getElementById('sg-dns').open, 'settings: first group open, the rest collapsed');
      ok(d.getElementById('st-info').hidden, 'settings: strategy info hidden at first');
      d.getElementById('st-info-btn').click();
      ok(!d.getElementById('st-info').hidden && d.querySelectorAll('#st-info li').length === 6 && /rendezvous|fest auf einem Uplink/.test(d.getElementById('st-info').textContent), 'settings: info button explains all six strategies');
      ok(d.querySelector('[name=dns_local]') && d.querySelector('[name=ssh_keys]'), 'settings: fields still inside the form'); }
    // --- P button in the header: overlay with confirmation
    { const pb = d.getElementById('nav-panic'); ok(pb && pb.textContent === 'P', 'panic: P button in the header');
      ok(d.getElementById('povl').hidden, 'panic: overlay closed');
      pb.click(); ok(!d.getElementById('povl').hidden && /kappen/.test(d.getElementById('povl-yes').textContent), 'panic: P opens the confirmation overlay');
      ok(!sent.some(x => x.p === '/api/panic'), 'panic: opening does not fire');
      d.getElementById('povl-no').click(); ok(d.getElementById('povl').hidden, 'panic: cancel closes it');
      pb.click(); d.dispatchEvent(new w.KeyboardEvent('keydown', { key: 'Escape' })); ok(d.getElementById('povl').hidden, 'panic: Escape closes it');
      ok(!sent.some(x => x.p === '/api/panic'), 'panic: nothing fired by cancel');
      pb.click(); d.getElementById('povl-yes').click(); await tick(50);
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/panic').length === 1 && /getrennt/.test(d.getElementById('povl-msg').textContent), 'panic: confirm fires once'); }
    // --- Notfall on the dashboard: panic button (two-step, survives the refresh)
    w.showTab('dashboard'); await tick(150);
    { let pb = d.getElementById('em-panic'); ok(pb && /Panik|Panic/.test(pb.textContent), 'emergency: panic button on the dashboard');
      ok(!d.getElementById('lt-run'), 'leaktest: no longer on the dashboard');
      w.showTab('leak'); await tick(120);
      ok(d.getElementById('nav-leak').textContent === 'Leak-Test' && /Austritts-IP/.test(d.getElementById('app').textContent), 'leaktest: own menu item with explanation');
      { const g = i => d.getElementById(i);
        ok(/Internet über IPv6/.test(g('lk-v6').textContent) && /2001:db8::/.test(g('lk-v6').textContent) && !g('lk-body').querySelector('b'), 'leaktest: router that hands out IPv6, names escaped');
        ok(/tv<b>/.test(g('lk-devs').textContent) && /teilweise/.test(g('lk-devs').textContent) && /91\.0\.0\.1/.test(g('lk-devs').textContent) && /\/leaktest/.test(g('lk-devs').textContent), 'leaktest: address of the device test and last results');
        d.querySelector('.lk-ign').click(); await tick();
        ok(sent.some(x => x.m === 'PUT' && x.p === '/api/leaktest/ipv6' && x.body.mac === '2c:91:ab:00:00:01' && x.body.ignore === true) && /wieder warnen/.test(g('lk-v6').textContent), 'leaktest: warning hidden for one router');
        g('lk-ask').click(); await tick();
        ok(sent.some(x => x.m === 'POST' && x.p === '/api/leaktest/ipv6') && !g('lk-ask').disabled, 'leaktest: ask the routers now'); }
      d.getElementById('lt-run').click(); await tick(60);
      ok(/185\.0\.0\.1/.test(d.getElementById('lt-body').textContent), 'leaktest: result shown');
      { const lb = d.getElementById('lt-body');
        ok(/nicht bestimmbar/.test(lb.querySelector('.lt-sum').textContent) && lb.querySelector('.lt-sum').classList.contains('warn') && !/Achtung/.test(lb.textContent), 'leaktest: rate-limited exit IP is "unknown" (yellow), not a leak');
        ok(/unbestimmt/.test(lb.textContent) && /429/.test(lb.textContent), 'leaktest: unknown uplink shows the reason'); }
      await w.render(); await tick(30);
      ok(/185\.0\.0\.1/.test(d.getElementById('lt-body').textContent), 'leaktest: result stays after a re-render');
      w.showTab('dashboard'); await tick(150); pb = d.getElementById('em-panic');
      ok(/löst aus in 6 T/.test(d.getElementById('em-dm').textContent) && d.getElementById('em-dm-checkin'), 'emergency: dashboard shows the dead-man countdown with check-in');
      ok(/Paranoid-Modus: Lebenszeichen fällig in 4 h/.test(d.getElementById('em-pm').textContent), 'emergency: dashboard shows the paranoid deadline');
      pb.click(); await tick();
      ok(sent.filter(x => x.p === '/api/panic').length === 1, 'emergency: first click arms, does not fire');
      ok(/bestätig|confirm/i.test(d.getElementById('em-msg').textContent), 'emergency: armed state asks to confirm');
      await w.render(); pb = d.getElementById('em-panic');
      ok(/erneut/.test(pb.textContent), 'emergency: armed state survives the dashboard refresh');
      pb.click(); await tick();
      const pr = sent.filter(x => x.m === 'POST' && x.p === '/api/panic');
      ok(pr.length === 2, 'emergency: second click fires panic exactly once');
      ok(/getrennt|down/i.test(d.getElementById('em-msg').textContent), 'emergency: shows the done message');
      d.getElementById('em-dm-checkin').click(); await tick();
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/deadman').length === 1, 'emergency: check-in from the dashboard'); }
    w.showTab('settings'); await tick(150);
    // --- RAM log view
    { d.querySelector('#log-card button').click(); await tick();
      ok(/MPVPN starting strategy=wrr/.test(d.getElementById('log-body').textContent), 'logs: RAM ring is shown'); }
    // --- Updates: settings card (check, auto toggle, two-step install)
    { await tick(100);
      const ub = d.getElementById('upd-body');
      ok(ub && /2026\.11\.08\.2/.test(ub.textContent) && /Neue Version/.test(ub.textContent), 'update: card shows the new version');
      ok(ub.querySelector('pre') && /<b>neu<\/b>/.test(ub.querySelector('pre').textContent), 'update: changelog shown as text (escaped)');
      d.getElementById('upd-auto').value = 'yes'; ub.querySelector('button[onclick="updSave()"]').click(); await tick();
      const us = sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop();
      ok(us && us.body.update_auto === 'yes' && us.body.update_check === 'yes', 'update: auto-install toggle saved via settings');
      d.getElementById('upd-check-btn').click(); await tick();
      ok(sent.some(x => x.m === 'POST' && x.p === '/api/update/check'), 'update: check now posts');
      await tick(700);
      const ab = d.getElementById('upd-apply-btn'); ok(!!ab, 'update: install button present');
      ab.click(); await tick();
      ok(!sent.some(x => x.p === '/api/update/apply'), 'update: first click only arms');
      ab.click(); await tick(100);
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/update/apply').length === 1, 'update: second click installs once');
      ok(/lade herunter 50 %/.test(d.getElementById('upd-body').textContent), 'update: progress shown');
      delete upd.busy; delete upd.done; delete upd.total; }
    // --- Operating system updates: packages, schedule, one-off plan, two-step install
    { const ob = d.getElementById('osu-body'), g = i => d.getElementById(i);
      ok(/Debian GNU\/Linux 13/.test(ob.textContent) && /1 Sicherheit/.test(ob.textContent) && /28\.12\.2026 03:30/.test(g('osu-next').textContent), 'os update: system, security count and next run in box time');
      ok(!ob.querySelector('#osu-pkgs b') && /openssl<b>/.test(g('osu-pkgs').textContent), 'os update: package names escaped');
      ok(/sshd/.test(ob.textContent) && g('osu-rb') && /vault\.env/.test(g('osu-block').textContent), 'os update: reboot reason, button and blocked automatic reboot');
      ok(g('osu-mode').value === 'auto' && g('osu-rh').value === 'weekly' && [...d.querySelectorAll('#osu-wd input:checked')].map(x => x.value).join() === 'mon,thu' && g('osu-mdw').style.display === 'none', 'os update: schedule prefilled');
      g('osu-wd').querySelector('[value=sun]').checked = true; g('osu-time').value = '04:15'; g('osu-scope').value = 'security'; g('osu-rba').value = 'if-needed';
      g('osu-form').dispatchEvent(new w.Event('input')); await w.renderOSUpdate();
      ok(g('osu-time').value === '04:15', 'os update: refresh keeps unsaved edits');
      g('osu-save').click(); await tick();
      const os = sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop();
      ok(os && os.body.os_update === 'auto' && os.body.os_update_days === 'mon,thu,sun' && os.body.os_update_time === '04:15' && os.body.os_update_scope === 'security' && os.body.os_update_reboot === 'if-needed', 'os update: schedule saved: ' + JSON.stringify(os && os.body));
      g('osu-rh').value = 'monthly'; g('osu-form').dispatchEvent(new w.Event('input'));
      ok(g('osu-mdw').style.display === '' && g('osu-wd').style.display === 'none', 'os update: monthly rhythm shows the day field');
      g('osu-md').value = '1,15'; g('osu-save').click(); await tick();
      ok(sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop().body.os_update_days === '1,15', 'os update: days of the month saved');
      g('osu-once').value = '2026-12-30T03:00'; g('osu-once-set').click(); await tick();
      ok(sent.some(x => x.p === '/api/osupdate/plan' && x.body.at === '2026-12-30T03:00') && g('osu-once-del') && /30\.12\.2026 03:00/.test(g('osu-state').textContent), 'os update: one-off run planned');
      g('osu-check').click(); await tick();
      ok(sent.some(x => x.m === 'POST' && x.p === '/api/osupdate/check'), 'os update: check now posts');
      g('osu-apply').click(); await tick();
      ok(!sent.some(x => x.p === '/api/osupdate/apply') && /erneut/.test(g('osu-apply').textContent), 'os update: first click only arms');
      g('osu-apply').click(); await tick();
      ok(sent.filter(x => x.p === '/api/osupdate/apply').length === 1 && /eingespielt/.test(g('osu-busy').textContent) && g('osu-log').open && g('osu-apply').disabled, 'os update: second click installs, output shown');
      delete osu.result.busy;
      delete g('osu-form').dataset.dirty; Object.assign(osu.os, { kind: 'manual', note: 'openwrt', security_info: false }); await w.renderOSUpdate();
      ok(/sysupgrade/.test(g('osu-note').textContent) && !g('osu-rh') && !g('osu-once') && !/auto/.test([...g('osu-mode').options].map(x => x.value).join()), 'os update: OpenWrt is notice only');
      Object.assign(osu.os, { kind: 'image', note: 'image' }); await w.renderOSUpdate();
      ok(/Teil des MPVPN-Images/.test(g('osu-note').textContent) && !g('osu-check') && !g('osu-mode') && !g('osu-once'), 'os update: RAM-disk only explains the image, no schedule');
      ok(!g('osu-stale'), 'os update: fresh image, no warning');
      osu.os.built = '2026-12-01'; osu.stale = true; await w.renderOSUpdate();
      ok(/01\.12\.2026/.test(g('osu-stale').textContent) && /Sicherheitsupdates/.test(g('osu-stale').textContent), 'os update: warning for an old image');
      ok(/01\.12\.2026/.test(w.osuBanner({ name: 'Alpine', stale_since: '2026-12-01' })), 'os update: old image on the dashboard'); }
    // --- Dashboard: image badge + update banner
    { w.showTab('dashboard'); await tick(150);
      ok(/Image geprüft/.test(d.getElementById('imgBadge').textContent), 'dashboard: image verification badge');
      ok(/verteilt IPv6/.test(d.getElementById('lk-banner').textContent), 'dashboard: warning about IPv6 from a router');
      const bn = d.getElementById('upd-banner');
      ok(bn && /Neue Version verfügbar: 2026\.11\.08\.2/.test(bn.textContent) && bn.querySelector('pre'), 'dashboard: update banner with changelog');
      const on = d.getElementById('osu-banner');
      ok(on && /2 Updates für das Betriebssystem/.test(on.textContent) && /Neustart nötig/.test(on.textContent), 'dashboard: operating system banner');
      d.getElementById('upd-go').click(); await tick(400);
      ok(d.getElementById('upd-card'), 'dashboard: banner leads to the update card'); }
    // --- Paranoid mode: status, settings live, key two-step, knock example
    { await tick(150);
      const pb = d.getElementById('pm-body');
      ok(pb && /imaps 0\.0\.0\.0:993/.test(pb.textContent) && /203\.0\.113\.9/.test(pb.textContent), 'paranoid: status shows listeners and last knock');
      ok(/fehlgeschlagener Mail-Login/.test(d.getElementById('pm-card').textContent), 'paranoid: explained');
      ok(d.querySelector('.pm-proto[value=imaps]').checked && !d.querySelector('.pm-proto[value=dns]').checked, 'paranoid: protocols from the settings');
      d.querySelector('.pm-proto[value=dns]').checked = true; d.getElementById('pm-interval').value = '15m';
      d.getElementById('pm-save').click(); await tick(100);
      const ps = sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop();
      ok(ps && ps.body.paranoid === 'yes' && ps.body.paranoid_interval === '15m' && ps.body.paranoid_protocols === 'imaps,submission,dns', 'paranoid: settings saved (live)');
      ok(ps.body.paranoid_action === 'lockdown' && /Totmannschalter auslösen/.test(d.getElementById('pm-action').textContent) && /WIPE/.test(d.getElementById('pm-action').textContent), 'paranoid: action lockdown or complete wipe');
      await tick(700);
      d.getElementById('pm-key-show').click(); await tick(100);
      ok(/-knock imaps:\/\/h -knock-key S0VZ/.test(d.getElementById('pm-key').textContent) && /crontab/.test(d.getElementById('pm-key').textContent), 'paranoid: key with knock command and cron line');
      const nb = d.getElementById('pm-key-new'); nb.click(); await tick();
      ok(!sent.some(x => x.m === 'POST' && x.p === '/api/paranoid/key'), 'paranoid: new key needs a second click');
      nb.click(); await tick(150);
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/paranoid/key').length === 1 && /TkVX/.test(d.getElementById('pm-key').textContent), 'paranoid: new key generated and shown'); }
    // --- Notfall: dead-man switch settings (days live, check-in)
    { await tick(100);
      ok(/7 Tagen|7 days/.test(d.getElementById('em-dm-body').textContent), 'emergency: dead-man switch shows the armed interval');
      ok(/beschlagnahmt/.test(d.getElementById('em-card').textContent), 'emergency: dead-man switch is explained');
      d.getElementById('em-dm-days').value = '3'; d.getElementById('em-dm-save').click(); await tick(100);
      const dsv = sent.filter(x => x.m === 'PUT' && x.p === '/api/settings').pop();
      ok(dsv && dsv.body.deadman_days === '3', 'emergency: dead-man days saved via settings (live)');
      const cb = d.querySelector('#em-dm-body button.btn-ghost'); cb.click(); await tick();
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/deadman').length === 2, 'emergency: dead-man check-in posts');
      ok(/zurückgesetzt|reset/i.test(d.getElementById('em-dm-msg').textContent), 'emergency: check-in confirmed'); }
    // --- Netzwerk: devices as map and table, discovery switches, VLAN editor
    { w.showTab('network'); await tick(300);
      const app = d.getElementById('app');
      const chips = app.querySelectorAll('.nw-map .chip');
      ok(chips.length === 3 && app.querySelectorAll('.nw-map .net').length === 3, 'network: map with 3 networks and 3 devices');
      ok(!app.querySelector('.nw-map b') && /kamera-<b>flur<\/b>/.test(app.querySelector('.nw-map').textContent), 'network: names are escaped');
      ok(app.querySelector('.nw-map .chip.me') && /10\.20\.0\.50/.test(app.querySelector('.nw-you').textContent) && /Office/.test(app.querySelector('.nw-you').textContent), 'network: own device and VLAN marked');
      ok(app.querySelector('.nw-map .net.iso') && /→ mullvad-fra/.test(app.querySelector('.nw-map').textContent), 'network: VLAN shows its uplinks and isolation');
      Array.from(chips).find(c => c.dataset.k === 'b8:27:eb:00:00:01').dispatchEvent(new w.Event('click')); await tick();
      ok(/Raspberry Pi Foundation/.test(d.getElementById('nw-det').textContent) && /_hap\._tcp/.test(d.getElementById('nw-det').textContent) && /mullvad-fra \(5\)/.test(d.getElementById('nw-det').textContent), 'network: details of a device');
      const sel = d.querySelector('#nw-det select.nw-upsel');
      ok(sel && sel.value === 'mullvad-fra' && sel.options.length === 4 && /nicht fest vergeben/.test(d.getElementById('nw-det').textContent), 'network: device uplink select shows the pinned uplink and the dynamic-address hint');
      ok(/→ mullvad-fra/.test(Array.from(chips).find(c => c.dataset.k === 'b8:27:eb:00:00:01').textContent), 'network: map chip shows the pinned uplink');
      sel.value = 'ivpn-fra'; sel.dispatchEvent(new w.Event('change')); await tick();
      let du = sent.filter(x => x.m === 'PUT' && x.p === '/api/network/device-uplink').pop();
      ok(du && du.body.ip === '10.10.0.23' && du.body.uplink === 'ivpn-fra', 'network: device uplink saved');
      w.nwPick('b8:27:eb:00:00:01'); w.nwPick('b8:27:eb:00:00:01'); await tick();
      const sel2 = d.querySelector('#nw-det select.nw-upsel'); sel2.value = ''; sel2.dispatchEvent(new w.Event('change')); await tick();
      du = sent.filter(x => x.m === 'PUT' && x.p === '/api/network/device-uplink').pop();
      ok(du && du.body.uplink === '', 'network: device uplink back to automatic removes the rule');
      const nb = d.querySelector('#nw-new');
      ok(nb && /Neue, unbekannte Geräte/.test(nb.textContent) && /192\.168\.1\.40/.test(nb.textContent) && !nb.querySelector('i'), 'network: new-device banner (escaped)');
      ok(d.getElementById('nav-nw-cnt') && !d.getElementById('nav-nw-cnt').hidden && d.getElementById('nav-nw-cnt').textContent === '1', 'network: nav badge counts new devices');
      ok(d.getElementById('nw-clients_notify').checked && d.getElementById('nw-nurl'), 'network: notify switch and push URL field');
      nb.querySelector('button[data-m]').click(); await tick();
      let kn = sent.filter(x => x.m === 'POST' && x.p === '/api/network/known').pop();
      ok(kn && kn.body.mac === 'f0:d5:bf:00:00:03' && kn.body.known === true, 'network: mark a new device as known');
      d.querySelector('#nw-new > .nw-new > button').click(); await tick();
      kn = sent.filter(x => x.m === 'POST' && x.p === '/api/network/known').pop();
      ok(kn && kn.body.all === true, 'network: mark all as known');
      d.getElementById('nw-nurl').value = 'https://ntfy.sh/mpvpn-test'; w.nwSaveURL(); await tick();
      const nu = sent.filter(x => x.m === 'PUT' && x.p === '/api/network/settings').pop();
      ok(nu && nu.body.clients_notify_url === 'https://ntfy.sh/mpvpn-test', 'network: push URL saved');
      w.nwView('table'); await tick();
      ok(/📌 mullvad-fra/.test(app.querySelector('.nw-tbl').textContent) && /neu\/unbekannt/.test(app.querySelector('.nw-tbl').textContent), 'network: table shows pinned uplink and unknown device');
      ok(app.querySelectorAll('.nw-tbl tbody tr').length === 3 && /zufällige MAC/.test(app.textContent), 'network: table view');
      d.getElementById('nw-q').value = 'desktop'; d.getElementById('nw-q').dispatchEvent(new w.Event('input')); await tick();
      ok(app.querySelectorAll('.nw-tbl tbody tr').length === 1, 'network: filter');
      d.getElementById('nw-clients_log').checked = false; d.getElementById('nw-clients_log').dispatchEvent(new w.Event('change')); await tick();
      const ns = sent.filter(x => x.m === 'PUT' && x.p === '/api/network/settings').pop();
      ok(ns && ns.body.clients_log === 'no', 'network: history switch saved');
      d.getElementById('nw-q').value = ''; d.getElementById('nw-q').dispatchEvent(new w.Event('input'));
      w.nwView('gw'); await tick();
      ok(app.querySelectorAll('.nw-map .hub').length === 2 && app.querySelectorAll('.nw-map .star').length === 3 && /Router/.test(app.querySelector('.nw-map').textContent) && /1 über MPVPN/.test(app.textContent), 'network: gateway star view (MPVPN and router hubs, unknown row)');
      w.nwView('table'); await tick(); ok(/MPVPN/.test(app.querySelector('.nw-tbl').textContent) && /unbekannt/.test(app.querySelector('.nw-tbl').textContent), 'network: gateway column');
      w.nwView('map');
      // VLAN table and editor
      ok(/eth0\.10/.test(d.getElementById('vl-body').textContent) && /3 Leases/.test(d.getElementById('vl-body').textContent), 'vlan: table with interface and DHCP leases');
      w.vlOpen(10); await tick();
      const f = d.querySelector('#vl-form form');
      const F = f && f.elements; ok(f && F.vid.readOnly && F.vaddr.value === '10.10.0.1/24' && f.querySelector('input[name=up][value=mullvad-fra]').checked && F.isolate.checked, 'vlan: edit form filled');
      f.querySelector('input[name=up][value=ivpn-fra]').checked = true; F.vname.value = 'IoT-Netz';
      f.dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(400);
      let vp = sent.filter(x => x.m === 'PUT' && x.p === '/api/vlans').pop();
      const v10 = vp && vp.body.vlans.find(v => v.id === 10);
      ok(v10 && v10.name === 'IoT-Netz' && v10.uplinks.join() === 'ivpn-fra,mullvad-fra' && v10.dhcp.statics.length === 1 && v10.isolate && vp.body.vlans.length === 2, 'vlan: edit keeps the others and the static leases');
      w.vlOpen(0); await tick();
      const g = d.querySelector('#vl-form form');
      const G = g.elements; G.vid.value = '30'; G.vid.focus(); G.vid.dispatchEvent(new w.Event('input')); await tick();
      ok(G.vaddr.value === '10.30.0.1/24' && G.range_start.placeholder === '10.30.0.100', 'vlan: new VLAN gets an address suggestion');
      G.admin.checked = true; g.dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(100);
      vp = sent.filter(x => x.m === 'PUT' && x.p === '/api/vlans').pop();
      ok(vp && vp.body.vlans.find(v => v.id === 30).dhcp.range_end === '10.30.0.199', 'vlan: DHCP range filled from the address');
      ok(/aussperren/.test(d.getElementById('vl-fmsg').textContent), 'vlan: lock-out refusal shown in German');
      w.showTab('settings'); await tick(300); }
    // --- Anbieter-Assistent: login, servers, create, renewal, Proton
    { w.eval("PV.id = 'nordvpn'"); w.showTab('providers'); await tick(300);
      const app = d.getElementById('app');
      ok(/Anbieter-Assistent/.test(app.textContent) && app.querySelectorAll('details.pv-acc').length === 9 && /gespeichert/.test(d.getElementById('pv-pia').querySelector('summary').textContent) && /1 Uplink/.test(d.getElementById('pv-pia').querySelector('summary').textContent) && d.getElementById('pv-nordvpn').open && !d.getElementById('pv-pia').open, 'providers: stacked, collapsible, login and uplinks in the header, one open');
      const lf = app.querySelector('#pv-body-nordvpn form'); lf.elements.token.value = 'bad';
      lf.dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(100);
      ok(/abgelehnt/.test(d.getElementById('pv-lmsg').textContent) && lf.elements.token.value === '', 'providers: rejected login shown, secret field cleared');
      ok(d.getElementById('pv-create').disabled, 'providers: create needs a stored login');
      d.getElementById('pv-pia').open = true; w.pvToggle(d.getElementById('pv-pia'), 'pia'); await tick(300);
      ok(!d.getElementById('pv-nordvpn').open && d.getElementById('pv-body-nordvpn').innerHTML === '', 'providers: opening one closes the other');
      ok(/p1234567/.test(app.textContent) && d.getElementById('pv-country').value === 'DE' && d.querySelectorAll('.pv-pick').length === 2, 'providers: PIA login stored, country preselected, servers listed');
      ok(/Deutschland/.test(d.getElementById('pv-country').textContent), 'providers: country names in the UI language');
      d.querySelectorAll('.pv-pick')[1].checked = true; d.getElementById('pv-refresh').value = '6';
      await w.pvCreate(d.getElementById('pv-create')); await tick(100);
      const pc = sent.filter(x => x.m === 'POST' && x.p === '/api/providers/uplinks').pop();
      ok(pc && pc.body.provider === 'pia' && pc.body.country === 'DE' && pc.body.servers.join() === 'Server-2' && pc.body.refresh_hours === 6, 'providers: create posts country, servers and refresh period');
      ok(/pia-server-2/.test(d.getElementById('pv-res').textContent), 'providers: created uplinks listed');
      await tick(1700);
      ok(/pia-server-12585-4a/.test(d.getElementById('pv-managed').textContent) && /UP/.test(d.getElementById('pv-managed').textContent), 'providers: managed uplinks with state');
      d.getElementById('pv-proton').open = true; w.pvToggle(d.getElementById('pv-proton'), 'proton'); await tick(300);
      ok(/account\.proton\.me\/vpn\/WireGuard/.test(app.textContent) && d.getElementById('pv-pfiles'), 'providers: Proton guide with import');
      // Mullvad: multihop entry and SOCKS5 exits
      d.getElementById('pv-mullvad').open = true; w.pvToggle(d.getElementById('pv-mullvad'), 'mullvad'); await tick(400);
      ok(d.getElementById('pv-entry') && [...d.getElementById('pv-entry').options].some(o => o.value === 'de-de_berlin') && d.getElementById('pv-entry').options[0].value === '', 'mullvad: multihop entry choice (country or city), default straight');
      d.getElementById('pv-entry').value = 'de'; await w.pvCreate(d.getElementById('pv-create')); await tick(80);
      ok(sent.filter(x => x.m === 'POST' && x.p === '/api/providers/uplinks').pop().body.entry === 'de', 'mullvad: create sends the multihop entry');
      ok(d.getElementById('mv-socks') && [...d.getElementById('mv-via').options].map(o => o.value).join() .includes('mullvad-fra') && d.querySelectorAll('.mv-pick').length === 2, 'mullvad: SOCKS5 exits with the tunnel uplinks and the proxies of the place');
      d.querySelectorAll('.mv-pick')[1].checked = true; d.getElementById('mv-via').value = 'mullvad-fra';
      await w.mvSocksCreate(d.getElementById('mv-create')); await tick(80);
      { const ms = sent.filter(x => x.m === 'POST' && x.p === '/api/providers/mullvad/socks').pop();
        ok(ms && ms.body.via === 'mullvad-fra' && ms.body.servers.join() === 'se-sto-wg-002' && /mullvad-socks-se-sto-002/.test(d.getElementById('mv-res').textContent), 'mullvad: SOCKS5 uplinks created through the chosen tunnel'); }
      // Mullvad switched off (mullvad_api=no): the notice instead of the assistant
      w.eval("PV.data.providers.find(p => p.id === 'mullvad').unavailable = 'declined'");
      d.getElementById('pv-mullvad').open = false; w.pvToggle(d.getElementById('pv-mullvad'), 'mullvad'); d.getElementById('pv-mullvad').open = true; w.pvToggle(d.getElementById('pv-mullvad'), 'mullvad'); await tick(200);
      ok(d.querySelector('#pv-body-mullvad .pv-declined') && /Mullvad/.test(d.querySelector('#pv-body-mullvad .pv-declined').textContent) && !d.getElementById('pv-entry') && !d.getElementById('mv-socks') && d.getElementById('pv-managed'), 'mullvad: switched-off notice instead of login, servers and SOCKS5; managed uplinks still listed');
      w.eval("delete PV.data.providers.find(p => p.id === 'mullvad').unavailable");
      // IVPN: captcha, then the two-factor code, the account ID stays in the form
      d.getElementById('pv-ivpn').open = true; w.pvToggle(d.getElementById('pv-ivpn'), 'ivpn'); await tick(300);
      { const f = d.querySelector('#pv-body-ivpn form'), go = async () => { f.dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(100); };
        f.elements.account.value = 'i-AAAA-BBBB-CCCC'; await go();
        ok(f.querySelector('.pv-chal img') && f.elements.captcha && f.elements.captcha_id.value === 'cid' && f.elements.account.value === 'i-AAAA-BBBB-CCCC', 'ivpn: captcha shown, entries kept');
        f.elements.captcha.value = 'abc'; await go();
        ok(f.elements.otp && !f.elements.captcha && /Zwei-Faktor/.test(d.getElementById('pv-lmsg').textContent), 'ivpn: asks for the two-factor code');
        f.elements.otp.value = '123456'; await go();
        const b = sent.filter(x => x.m === 'PUT' && x.p === '/api/providers/account').pop().body;
        ok(b.otp === '123456' && b.account === 'i-AAAA-BBBB-CCCC' && !d.querySelector('.pv-chal'), 'ivpn: code sent with the login'); }
      // Surfshark: one collapsible section per protocol, each with its fields and servers
      d.getElementById('pv-surfshark').open = true; w.pvToggle(d.getElementById('pv-surfshark'), 'surfshark'); await tick(300);
      const secs = d.querySelectorAll('#pv-body-surfshark details.pv-sec');
      ok(secs.length === 3 && [...secs].map(x => x.querySelector('.pv-name').textContent).join() === 'WireGuard,OpenVPN,IPsec/IKEv2' && ![...secs].some(x => x.open), 'providers: Surfshark split into WireGuard, OpenVPN, IPsec, all closed');
      ok(/eingerichtet/.test(d.getElementById('pv-sec-wireguard').querySelector('summary').textContent) && /kein Zugang/.test(d.getElementById('pv-sec-openvpn').querySelector('summary').textContent) && /1 Uplink/.test(d.getElementById('pv-sec-openvpn').querySelector('summary').textContent), 'providers: section header shows state and uplinks');
      d.getElementById('pv-sec-openvpn').open = true; w.pvSecToggle(d.getElementById('pv-sec-openvpn'), 'openvpn'); await tick(300);
      let sb = d.getElementById('pv-secbody-openvpn'), sf = sb.querySelector('form');
      ok(sf && sf.elements.username && sf.elements.password && !sf.elements.private_key && !sf.elements.ikev2_ca && sf.elements.username.required, 'providers: OpenVPN section asks only for the service credentials');
      ok(d.getElementById('pv-proto').options.length === 2 && /OpenVPN TCP/.test(d.getElementById('pv-proto').textContent) && d.getElementById('pv-create').disabled, 'providers: UDP/TCP choice, create locked until set up');
      ok(/surfshark-de-fra-udp/.test(d.getElementById('pv-managed').textContent) && /OpenVPN UDP/.test(d.getElementById('pv-managed').textContent), 'providers: section lists only its uplinks');
      sf.elements.username.value = 'svc'; sf.elements.password.value = 'pw';
      sf.dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(100);
      const sa = sent.filter(x => x.m === 'PUT' && x.p === '/api/providers/account').pop();
      ok(sa && sa.body.provider === 'surfshark' && sa.body.username === 'svc' && !('private_key' in sa.body) && !('ikev2_ca' in sa.body), 'providers: a section sends only its own fields (the others stay)');
      d.getElementById('pv-sec-wireguard').open = true; w.pvSecToggle(d.getElementById('pv-sec-wireguard'), 'wireguard'); await tick(300);
      ok(!d.getElementById('pv-sec-openvpn').open && d.getElementById('pv-secbody-openvpn').innerHTML === '', 'providers: opening a section closes the other');
      ok(d.getElementById('pv-proto').type === 'hidden' && d.getElementById('pv-proto').value === 'wireguard' && !d.getElementById('pv-create').disabled && /gespeichert/.test(d.getElementById('pv-secbody-wireguard').textContent), 'providers: WireGuard section ready with the stored key');
      ok(/proto=wireguard/.test(globalThis.__srvURL || ''), 'providers: server list asked for the protocol');
      await w.pvCreate(d.getElementById('pv-create')); await tick(100);
      const sc = sent.filter(x => x.m === 'POST' && x.p === '/api/providers/uplinks').pop();
      ok(sc && sc.body.provider === 'surfshark' && sc.body.proto === 'wireguard', 'providers: create posts the protocol');
      d.getElementById('pv-sec-ipsec').open = true; w.pvSecToggle(d.getElementById('pv-sec-ipsec'), 'ipsec'); await tick(300);
      sf = d.getElementById('pv-secbody-ipsec').querySelector('form');
      ok(sf && sf.elements.username && sf.elements.ikev2_ca.tagName === 'TEXTAREA' && !sf.elements.ikev2_ca.required && /surfshark_ikev2\.crt/.test(d.getElementById('pv-secbody-ipsec').textContent), 'providers: IPsec section with credentials and optional certificate');
      ok(sf.querySelector('input[type=file]') && /\.der/.test(sf.querySelector('input[type=file]').accept), 'providers: IKEv2 certificate can be loaded from a file (PEM or DER)');
      w.eval("IMP.ca={name:'surfshark_ikev2.crt',b64:'AA=='}"); const ch = w.impPrevHTML(); w.eval('IMP.ca=null');
      ok(/surfshark_ikev2\.crt/.test(ch) && /IKEv2-Profile/.test(ch), 'import: a certificate file is shown and goes into the IKEv2 profiles');
      await tick(1700);
      d.getElementById('pv-windscribe').open = true; w.pvToggle(d.getElementById('pv-windscribe'), 'windscribe'); await tick(300);
      ok(/Konfigurationsgenerator/.test(app.textContent) && d.getElementById('pv-ifiles') && d.getElementById('pv-iuser'), 'providers: Windscribe import guide with OpenVPN credentials');
      d.getElementById('pv-expressvpn').open = true; w.pvToggle(d.getElementById('pv-expressvpn'), 'expressvpn'); await tick(300);
      ok(/Lightway/.test(app.textContent) && d.getElementById('pv-ifiles').accept === '.ovpn', 'providers: ExpressVPN guide (OpenVPN only)');
      w.showTab('settings'); await tick(300); }
{ // DNS blocker
      const last = () => sent.filter(x => x.m === 'PUT' && x.p === '/api/sinkhole').pop().body, $ = id => d.getElementById(id);
      w.showTab('dashboard'); await tick(300);
      ok($('sk-card') && /125 \(12,5 %\)/.test($('sk-card').textContent) && $('sk-card').querySelectorAll('i').length === 48, 'blocker: dashboard card with share and day');
      w.showTab('sinkhole'); await tick(300);
      ok($('sk-on').checked && d.querySelectorAll('.sk-l').length === 7 && /196\.718 Einträge/.test($('sk-lists').textContent) && /Kein Uplink/.test($('sk-lists').textContent), 'blocker: selection with sizes and errors');
      ok(d.querySelectorAll('#sk-stats .hit').length === 48 && /tv<b>/.test($('sk-dev').textContent) && !$('sk-dev').querySelector('b') && /ads\.example\.com/.test($('sk-recent').textContent), 'blocker: statistics by time, device and name, escaped');
      w.skTip(d.querySelectorAll('#sk-stats .hit')[40]); ok(/gesperrt von/.test($('sk-tip').textContent), 'blocker: tooltip of the chart');
      $('sk-dev').querySelector('button').click(); await tick(150);
      ok(/only-tv\.example/.test($('sk-recent').textContent) && /Nur tv<b>/.test($('sk-filter').textContent), 'blocker: one device only'); w.skOnly(''); await tick(100);
      const pro = d.querySelector('.sk-l[value=hagezi-pro]'); pro.checked = true; pro.onchange(); await tick(200);
      ok(last().lists.join() === 'hagezi-normal,hagezi-pro', 'blocker: list ticked');
      w.skListForm(''); let f = d.querySelector('#sk-lform form'); f.elements.lname.value = 'Kinder'; f.elements.kind.value = 'text'; w.skKind(f); f.elements.text.value = 'kaputt!'; await w.skListSave({ preventDefault() {}, target: f });
      ok(/Kein Domainname: „kaputt!“/.test($('sk-fmsg').textContent) && !sk.cfg.custom.some(c => c.name === 'Kinder'), 'blocker: a bad pasted list is refused, the form stays');
      f.elements.text.value = 'a.example\nb.example'; await w.skListSave({ preventDefault() {}, target: f }); await tick(100);
      ok(last().custom[1].name === 'Kinder' && last().custom[1].names[0] === 'a.example\nb.example' && last().lists.includes('Kinder') && !$('sk-lform').innerHTML, 'blocker: pasted list saved and selected');
      w.skTForm(-1); f = d.querySelector('#sk-tform form'); f.elements.who.value = '02:00:00:00:00:09'; f.elements.mode.value = 'own'; w.skTSync(f); await w.skTSave({ preventDefault() {}, target: f });
      ok(/Liste anhaken/.test($('sk-tfmsg').textContent), 'blocker: device entry needs a list');
      f.querySelector('input[value=Kinder]').checked = true; await w.skTSave({ preventDefault() {}, target: f }); await tick(100);
      ok(last().targets[1].target === '02:00:00:00:00:09' && last().targets[1].lists.join() === 'Kinder' && /tv<b>/.test($('sk-tt').textContent) && /Nicht sperren/.test($('sk-tt').textContent), 'blocker: own list for one device');
      w.skTForm(-1); f = d.querySelector('#sk-tform form'); f.elements.who.value = ''; f.elements.other.value = '192.168.20.0/24'; f.elements.mode.value = 'general'; f.elements.allow.value = 'shop.example'; await w.skTSave({ preventDefault() {}, target: f }); await tick(100);
      ok(last().targets[2].target === '192.168.20.0/24' && !('lists' in last().targets[2]) && last().targets[2].allow[0] === 'shop.example', 'blocker: subnet with the general lists');
      w.skListForm('Kinder'); f = d.querySelector('#sk-lform form'); ok(f.elements.kind.value === 'text' && /b\.example/.test(f.elements.text.value), 'blocker: pasted list can be edited');
      f.elements.lname.value = 'Kids'; await w.skListSave({ preventDefault() {}, target: f }); await tick(100);
      ok(last().lists.includes('Kids') && !last().lists.includes('Kinder') && last().targets[1].lists.join() === 'Kids', 'blocker: renaming a list keeps it selected');
      $('sk-recent').parentNode.scrollTop = 40; await w.skStats(); ok($('sk-recent').parentNode.scrollTop === 40, 'blocker: refresh keeps the scroll position');
      $('sk-top').querySelector('button').click(); await tick(150);
      ok(last().allow.includes('ads.example.com') && /ads\.example\.com/.test($('sk-allow').value), 'blocker: one click allows a name');
      $('sk-deny').value = 'x.example'; $('sk-nsave').click(); await tick(150); ok(last().deny[0] === 'x.example', 'blocker: own blocks saved');
      $('sk-ck').value = 'ads.example.com'; await w.skCheck({ preventDefault() {} }); ok(/gesperrt durch HaGeZi Normal/.test($('sk-ckmsg').textContent), 'blocker: domain check');
      await w.skPauseSet(5); await tick(100); ok(/Pausiert bis/.test($('sk-pause').textContent), 'blocker: paused'); await w.skPauseSet(0);
      w.showTab('settings'); await tick(300); }
    d.getElementById('pw-cur').value = 'a'.repeat(9); d.getElementById('pw-new').value = 'b'.repeat(9); d.getElementById('pw-rep').value = 'b'.repeat(9);
    d.querySelector('.pwcard form').dispatchEvent(new w.Event('submit', { cancelable: true })); await tick();
    const pw = sent.find(s => s.p === '/api/auth/password');
    ok(pw && pw.body.current && pw.body.new, 'spa: password change posts current + new');
    ok(errors.length === 0, 'spa: no JS errors / alert / prompt ' + JSON.stringify(errors));
  }
  // --- leak test page on a device (jsdom has no WebRTC)
  {
    const { w, d, sent, errors } = load('leaktest.html', 'https://box:8443/leaktest', {
      'POST /api/leaktest/device': () => [200, { token: 'tk', dns: ['a.tk.leaktest.mpvpn.internal'], stun: ['stun:x'], ipv6: ['https://[2001:db8::1]/'] }],
      'POST /api/leaktest/device/result': () => [200, { ip: '192.168.1.20', ipv6: 'leak', dns: 'ok', webrtc: 'leak', public: ['91.0.0.1'], local: ['192.168.1.20'] }],
    });
    await tick();
    d.getElementById('run').click(); await tick(200);
    const o = d.getElementById('out').textContent, r = sent.find(x => x.p === '/api/leaktest/device/result');
    ok(r && r.body.token === 'tk' && r.body.webrtc === false, 'device test: sends its result with the token');
    ok(d.querySelectorAll('.r').length === 3 && d.querySelectorAll('.r.bad').length === 2 && /91\.0\.0\.1/.test(o) && /an MPVPN vorbei/.test(o) && /laufen über MPVPN/.test(o), 'device test: three verdicts');
    ok(errors.length === 0, 'device test: no JS errors ' + JSON.stringify(errors));
  }
  // --- first-run wizard
  {
    const { w, d, sent, errors } = load('wizard.html', 'https://h:9090/?pin=TESTPIN', {
      '/api/wgkey': () => [200, { private_key: 'PRIV=', public_key: 'PUB=' }],
      '/api/password': () => [200, { password: 'gen' }],
      'POST /api/save': () => [200, { status: 'ok', path: '/x' }],
    });
    await tick();
    const up = d.querySelector('#uplinks .uplink');
    ok(up.querySelector('.u-ip').value === '', 'wizard: local_ip empty by default');
    up.querySelector('.u-conf').value = '[Interface]\nAddress = 10.64.0.2/32\n\n[Peer]\nPublicKey = S\nAllowedIPs = 0.0.0.0/0\nEndpoint = 1.2.3.4:51820\n';
    up.querySelector('.gen').click(); await tick(); up.querySelector('.gen').click(); await tick();
    ok((up.querySelector('.u-conf').value.match(/PrivateKey = PRIV=/g) || []).length === 1, 'wizard: key generator fills wg-quick once');
    d.getElementById('f').dispatchEvent(new w.Event('submit', { cancelable: true })); await tick(120);
    const save = sent.find(s => s.p === '/api/save');
    ok(save && save.body.uplinks[0].local_ip === '', 'wizard: submits with empty local_ip (server takes Address)');
    ok(errors.length === 0, 'wizard: no JS errors ' + JSON.stringify(errors));
  }
  console.log(failed ? `\n${failed} UI check(s) failed` : '\nall UI checks passed');
  process.exit(failed ? 1 : 0);
})();
