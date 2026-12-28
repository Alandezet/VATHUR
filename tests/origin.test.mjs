// Verifies that the native publish code path sends NO Origin and NO Referer header.
//
// The app's publish path (netPost / netPut in vathur.html) hands the request to
// CapacitorHttp / the VathurNative plugin. On the device those are backed by
// java.net.HttpURLConnection, which never adds Origin or Referer and we never set them.
// We cannot run the JVM here, so this test does two things:
//   1. Runtime: runs the REAL wrapper code from vathur.html against a local HTTP server,
//      with a stand-in native client that transmits exactly the headers the wrapper passed
//      (like HttpURLConnection, it adds nothing of its own) — the server must see no
//      Origin and no Referer on POST or PUT, and the bodies must arrive intact.
//   2. Source: greps the shipped Java plugin to prove it never sets Origin/Referer.
// Usage: node tests/origin.test.mjs
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'vathur.html'), 'utf8');
const code = html.split('// <NET>')[1].split('// </NET>')[0];

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };

const b64 = u => { let s = ''; for (const x of u) s += String.fromCharCode(x); return Buffer.from(s, 'binary').toString('base64'); };
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const redactUrl = u => String(u);

// ---- local server: records every header it receives ----
const seen = [];
const server = http.createServer((req, res) => {
  const chunks = [];
  req.on('data', c => chunks.push(c));
  req.on('end', () => {
    seen.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
    const body = req.method === 'PUT' ? '{"attachment":{"url":"https://example.invalid/file/x.bin"}}' : '{}';
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(body);
  });
});
await new Promise(r => server.listen(0, '127.0.0.1', r));
const PORT = server.address().port;
const BASE = `http://127.0.0.1:${PORT}`;
const TOPIC = 'vathur-' + 'cd'.repeat(16);

// ---- stand-in native client: transmits EXACTLY url/method/headers/body, adds nothing ----
// (this mirrors java.net.HttpURLConnection: no Origin, no Referer, no cookie jar)
function nativeRequest({ url, method = 'GET', headers = {}, body }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const req = http.request({
      hostname: u.hostname, port: u.port, path: u.pathname + u.search, method,
      headers: { ...headers },
    }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode, data: Buffer.concat(chunks).toString() }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

const capCalls = [];
const capHttp = {
  request: async opts => {
    capCalls.push(opts);
    const body = typeof opts.data === 'string' ? Buffer.from(opts.data, 'utf8') : undefined;
    const r = await nativeRequest({ url: opts.url, method: opts.method || 'GET', headers: opts.headers || {}, body });
    return { status: r.status, data: r.data };
  },
};
const plugin = {
  put: async opts => {
    capCalls.push(opts);
    const r = await nativeRequest({ url: opts.url, method: 'PUT', headers: opts.headers || {}, body: Buffer.from(opts.base64, 'base64') });
    return { status: r.status, data: r.data };
  },
};

const V = { vault: { server: BASE, pub: '' } };
const windowObj = {
  Capacitor: { isNativePlatform: () => true, registerPlugin: () => plugin },
  CapacitorHttp: capHttp,
};
const fetchImpl = async () => { throw new Error('fetch must not be used on the native path'); };
const logEvent = () => { };
const api = new Function('V', 'location', 'window', 'fetch', 'logEvent', 'redactUrl', 'b64', 'unb64',
  code + '\nreturn {netPost, netPut, postOnce, putChunk};')
  (V, { protocol: 'http:', hostname: 'localhost', origin: BASE }, windowObj, fetchImpl, logEvent, redactUrl, b64, unb64);

// ---- text publish (netPost / postOnce) ----
const envelope = '{"v":1,"e":5,"n":"abc","c":"ciphertext","p":"pub","s":"sig"}';
await api.postOnce({ topic: TOPIC }, envelope);
// ---- binary PUT (netPut / putChunk) ----
const part = new Uint8Array(4096).map((_, i) => (i * 3) % 256);
await api.putChunk({ topic: TOPIC }, part, null);

ok(seen.length === 2, 'both publish requests reached the local server (POST + PUT)');
const post = seen.find(s => s.method === 'POST');
const put = seen.find(s => s.method === 'PUT');
ok(!!post && !!put, 'one POST and one PUT were recorded');

for (const [name, r] of [['POST', post], ['PUT', put]]) {
  if (!r) continue;
  ok(!('origin' in r.headers), `${name}: no Origin header on the wire`);
  ok(!('referer' in r.headers), `${name}: no Referer header on the wire`);
}
ok(post && post.body.toString() === envelope, 'POST body arrived intact (raw envelope, no wrapping)');
ok(put && Buffer.compare(put.body, Buffer.from(b64(part), 'base64')) === 0, 'PUT body arrived as the exact raw bytes');
ok(post && post.headers['content-type'] === 'text/plain', 'POST carries only the Content-Type we chose');
ok(put && put.headers['x-filename'] === 'v.bin', 'PUT carries only the headers we chose (X-Filename)');
// nothing else suspicious was added by the stand-in
for (const [name, r] of [['POST', post], ['PUT', put]]) {
  if (!r) continue;
  const allowed = new Set(['host', 'connection', 'content-length', 'content-type', 'transfer-encoding', 'x-filename']);
  const extra = Object.keys(r.headers).filter(h => !allowed.has(h));
  ok(extra.length === 0, `${name}: no extra headers beyond the expected set (${extra.join(',') || 'none'})`);
}

// ---- source check: the shipped Java plugin never sets Origin / Referer ----
const java = fs.readFileSync(path.join(here, '..', 'android-app', 'android', 'app', 'src', 'main', 'java', 'app', 'vathur', 'messenger', 'VathurNative.java'), 'utf8');
ok(!/setRequestProperty\s*\(\s*["'](Origin|Referer)["']/i.test(java), 'VathurNative.java never setRequestProperty("Origin"/"Referer")');
ok(!/addRequestProperty\s*\(\s*["'](Origin|Referer)["']/i.test(java), 'VathurNative.java never addRequestProperty("Origin"/"Referer")');
ok(!/["']Origin["']|["']Referer["']/.test(java), 'VathurNative.java does not mention Origin or Referer at all');
ok(/HttpURLConnection/.test(java), 'VathurNative.java uses HttpURLConnection (which adds neither header)');

server.close();
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
