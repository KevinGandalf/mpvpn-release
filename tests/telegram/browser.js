// A Telegram app with its WebView, for tests/telegram-e2e.sh: real Chromium
// loads the bridge page, this script plays the app behind it.
// Usage: node browser.js LINK BOX-ADDRESS COMMANDS…
//   msg:DC     one message, prints the answer
//   big:MiB    sends and receives that much through one connection
//   lost       waits until the page reports the end of the session
//   sh:CMD     runs a command in between
'use strict';
const { chromium } = require('playwright');
const c = require('crypto');
const { execSync } = require('child_process');
const [link, box, ...cmds] = process.argv.slice(2);
const q = new URL(link.replace('tg://webproxy', 'https://x/'));
const [host, path] = q.searchParams.get('server').split('/');
const marked = Buffer.from(q.searchParams.get('secret'), 'base64url');
if (marked[0] !== 0x70 || marked.length !== 17) throw new Error('secret');
const key = marked.subarray(1);
const bridge = c.createHmac('sha256', key).update('tdesktop-web-proxy-bridge-v2\n' + host + '\n' + path).digest('base64url');
const frame = (t, s, p = Buffer.alloc(0)) => { const h = Buffer.alloc(8); h.writeUInt32BE((t << 24 | s) >>> 0); h.writeUInt32BE(p.length, 4); return Buffer.concat([h, p]); };
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

(async () => {
  const b = await chromium.launch({ proxy: { server: 'http://127.0.0.1:9', bypass: host }, args: ['--no-sandbox', '--ignore-certificate-errors', '--host-resolver-rules=MAP ' + host + ' ' + box] });
  const page = await (await b.newContext({ ignoreHTTPSErrors: true })).newPage();
  const problems = [];
  page.on('pageerror', e => problems.push('page error: ' + e.message));
  page.on('console', m => { if (/Content Security|Refused/.test(m.text())) problems.push(m.text()); });
  const streams = {};
  let init, welcome, state = '', credit = {};
  const nonce = c.randomBytes(32).toString('base64url');
  await page.exposeFunction('toApp', (kind, v) => {
    if (kind === 'text') {
      const o = JSON.parse(v);
      if (o.t === 'tproxy-android-init' && o.nonce === nonce && o.v === 1) init();
      if (o.t === 'status') state = o.state;
      if (o.t === 'close') state = 'closed';
      return;
    }
    const f = Buffer.from(v, 'base64'), id = f.readUInt32BE(0) & 0xffffff, p = f.subarray(8);
    if (f.readUInt32BE(4) !== p.length) { problems.push('not exactly one frame'); return; }
    if (f[0] === 0x11) welcome();
    if (f[0] === 4) credit[id] = (credit[id] || 0) + p.readUInt32BE(0);
    if (f[0] === 2) { streams[id].data(p); }
    if (f[0] === 3 && streams[id]) streams[id].end();
  });
  await page.addInitScript(() => {
    window.TelegramWebProxy = { onmessage: null, postMessage(v) {
      if (typeof v === 'string') { window.toApp('text', v); return; }
      const u = new Uint8Array(v); let s = ''; for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192));
      window.toApp('bin', btoa(s));
    } };
  });
  const send = f => page.evaluate(s => { const t = atob(s), u = new Uint8Array(t.length); for (let i = 0; i < t.length; i++) u[i] = t.charCodeAt(i); window.TelegramWebProxy.onmessage({ data: u.buffer }); }, f.toString('base64'));
  const wait = (p, what) => Promise.race([p, new Promise((_, r) => setTimeout(() => r(new Error('timeout: ' + what)), 15000))]);
  const hasInit = new Promise(r => { init = r; }), hasWelcome = new Promise(r => { welcome = r; });
  const res = await page.goto('https://' + host + '/' + path + '/?bridge=' + bridge + '#android=' + nonce);
  if (!/tproxy-android-init/.test(await res.text())) { console.log('website', res.status()); await b.close(); return; }
  await wait(hasInit, 'init');
  if ((await page.evaluate(() => location.search + location.hash)) !== '') problems.push('credential still in the address');
  await send(frame(0x10, 0, Buffer.from([1])));
  await wait(hasWelcome, 'welcome');
  let id = 0;
  const open = async (dc) => {
    const h = c.randomBytes(64); h[0] = 1; h.writeUInt32LE(0xeeeeeeee, 56); h.writeInt16LE(dc, 60);
    const rev = Buffer.from(h.subarray(8, 56)).reverse(), k = x => c.createHash('sha256').update(x).update(key).digest();
    const enc = c.createCipheriv('aes-256-ctr', k(h.subarray(8, 40)), h.subarray(40, 56)), dec = c.createDecipheriv('aes-256-ctr', k(rev.subarray(0, 32)), rev.subarray(32, 48));
    enc.update(h).copy(h, 56, 56);
    const s = { id: ++id, got: [], n: 0, ended: false, enc, wake: () => {} };
    s.data = p => { s.got.push(dec.update(p)); s.n += p.length; s.wake(); };
    s.end = () => { s.ended = true; s.wake(); };
    streams[s.id] = s;
    await send(Buffer.concat([frame(1, s.id)])); await send(frame(2, s.id, h));
    return s;
  };
  const until = (s, f, what) => wait(new Promise(r => { s.wake = () => { if (f() || s.ended) r(); }; s.wake(); }), what);
  for (const cmd of cmds) {
    const i = cmd.indexOf(':'), name = i < 0 ? cmd : cmd.slice(0, i), arg = cmd.slice(i + 1);
    if (name === 'msg') {
      const s = await open(+arg); await send(frame(2, s.id, s.enc.update(Buffer.from('hello'))));
      await until(s, () => s.n > 0, 'answer');
      console.log(s.n ? Buffer.concat(s.got).toString() : 'closed');
    } else if (name === 'big') {
      const s = await open(2), total = +arg << 20, src = c.randomBytes(1 << 20); let left = 4 << 20, granted = 0; const t0 = Date.now();
      const sum = c.createHash('sha256'); credit[s.id] = 0; left -= 64;
      for (let off = 0; off < total; off += 65536) {
        while (left + credit[s.id] < 65536) { await new Promise(r => setTimeout(r, 5)); if (s.ended) throw new Error('closed'); if (s.n - granted > 1 << 20) { await send(frame(4, s.id, u32(s.n - granted))); granted = s.n; } }
        const p = src.subarray(off % (1 << 20), off % (1 << 20) + 65536); sum.update(p); left -= 65536;
        await send(frame(2, s.id, s.enc.update(p)));
        if (s.n - granted > 1 << 20) { await send(frame(4, s.id, u32(s.n - granted))); granted = s.n; }
      }
      await until(s, () => { if (s.n - granted > 1 << 20) { const d = s.n - granted; granted = s.n; send(frame(4, s.id, u32(d))); } return s.n >= total + 13; }, 'all data, got ' + s.n);
      const all = Buffer.concat(s.got), at = all.indexOf(' ', all.indexOf(' ', 2) + 1) + 1;
      console.log(c.createHash('sha256').update(all.subarray(at)).digest('hex') === sum.digest('hex') ? 'same' : 'different');
      console.error('  ' + arg + ' MiB both ways in ' + (Date.now() - t0) + ' ms');
    } else if (name === 'lost') {
      for (let n = 0; n < 150 && state !== 'closed'; n++) await new Promise(r => setTimeout(r, 100));
      console.log(state);
    } else if (name === 'sh') execSync(arg, { stdio: 'ignore' });
  }
  console.error('  protocols: ' + await page.evaluate(() => [...new Set(performance.getEntriesByType('resource').map(e => e.nextHopProtocol))].join()));
  if (problems.length) console.log('PROBLEMS', problems.join(' | '));
  await b.close();
})().catch(e => { console.log('error:', e.message); process.exit(1); });
