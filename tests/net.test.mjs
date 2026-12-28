// Tests for the networking wrappers in vathur.html: with the wrapper in "native" mode
// (mock window.Capacitor + mock CapacitorHttp + mock VathurNative plugin), text publish and
// chunked image upload must go through the native path and never touch fetch; in normal
// browser mode they must still use fetch.
// Usage: node tests/net.test.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'vathur.html'), 'utf8');
const code = html.split('// <NET>')[1].split('// </NET>')[0];

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };

// minimal stand-ins for the helpers the NET region pulls from the rest of the file
const b64 = u => { let s = ''; for (const x of u) s += String.fromCharCode(x); return Buffer.from(s, 'binary').toString('base64'); };
const unb64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const redactUrl = u => {
  try {
    const p = new URL(String(u));
    return p.protocol + '//' + p.host + p.pathname.replace(/\/vathur-[0-9a-f]{32}/g, '/<topic>');
  } catch { return '<url>'; }
};
const TOPIC = 'vathur-' + 'ab'.repeat(16);
const BODY = '{"v":1,"e":1,"n":"nonce","c":"ct","p":"pub","s":"sig"}';

function compile({ native, capHttp, plugin, fetchImpl }) {
  const logs = [];
  const logEvent = (area, level, msg, net) => logs.push({ area, level, msg, net });
  const windowObj = native
    ? {
        Capacitor: { isNativePlatform: () => true, registerPlugin: name => (name === 'VathurNative' ? plugin : null) },
        CapacitorHttp: capHttp,
      }
    : {};
  const V = { vault: { server: 'https://ntfy.sh', pub: '' } };
  const location = { protocol: 'file:', hostname: '', origin: 'null' };
  const api = new Function('V', 'location', 'window', 'fetch', 'logEvent', 'redactUrl', 'b64', 'unb64',
    code + '\nreturn {netPost, netPut, netGet, postOnce, putChunk, post, isNativeApp, usingHelper, pubBase, fx};')
    (V, location, windowObj, fetchImpl, logEvent, redactUrl, b64, unb64);
  return { api, logs, V };
}

const room = { topic: TOPIC };

// ---------- native mode ----------
{
  const capCalls = [];
  const capHttp = { request: async opts => { capCalls.push(opts); return { status: 200, data: '{}' }; } };
  const putCalls = [];
  const plugin = { put: async opts => { putCalls.push(opts); return { status: 200, data: '{"attachment":{"url":"https://ntfy.sh/file/abc123.bin","expires":1700000000}}' }; } };
  let fetchCalls = [];
  const fetchImpl = async (url, opts) => { fetchCalls.push({ url, opts }); return { ok: true, status: 200, json: async () => ({}), text: async () => '' }; };
  const { api, logs } = compile({ native: true, capHttp, plugin, fetchImpl });

  ok(api.isNativeApp() === true, 'native mode detected when window.Capacitor says so');

  const r = await api.postOnce(room, BODY);
  ok(capCalls.length === 1 && capCalls[0].method === 'POST', 'text publish in native mode calls CapacitorHttp.request POST');
  ok(capCalls[0].url === 'https://ntfy.sh/' + TOPIC && capCalls[0].data === BODY, 'native POST targets the relay topic with the raw envelope');
  ok(capCalls[0].headers && capCalls[0].headers['Content-Type'] === 'text/plain', 'native POST carries Content-Type text/plain (native side drops the body without one)');
  ok(fetchCalls.length === 0, 'text publish in native mode never calls fetch');
  ok(logs.some(l => l.msg === 'publish ok' && l.area === 'outbox'), 'publish result is logged');

  const part = new Uint8Array(1024).map((_, i) => i % 251);
  const a = await api.putChunk(room, part, null);
  ok(putCalls.length === 1, 'chunked upload in native mode calls the VathurNative plugin put');
  ok(putCalls[0].url === 'https://ntfy.sh/' + TOPIC, 'native PUT targets the relay topic');
  ok(putCalls[0].headers && putCalls[0].headers['X-Filename'] === 'v.bin', 'native PUT carries X-Filename: v.bin');
  ok(putCalls[0].base64 === b64(part), 'native PUT carries the exact bytes (base64)');
  ok(fetchCalls.length === 0, 'chunked upload in native mode never calls fetch');
  ok(a && a.url === 'https://ntfy.sh/file/abc123.bin', 'PUT response is parsed like the fetch response (attachment)');

  const g = await api.netGet('https://ntfy.sh/' + TOPIC + '/json?poll=1&since=12h');
  ok(capCalls.length === 2 && capCalls[1].method === 'GET' && capCalls[1].responseType === 'text', 'polling fallback GET uses native HTTP in native mode');
  ok(fetchCalls.length === 0, 'GET in native mode never calls fetch');
  ok(g.ok && typeof (await g.text()) === 'string', 'native GET response shaped like fetch (ok/text)');

  ok(api.usingHelper() === false, 'the publish helper is never used in the app, even if the vault has one set');
  ok(api.pubBase() === 'https://ntfy.sh', 'native publish goes straight to the configured relay');
}

// ---------- browser mode ----------
{
  const capCalls = [];
  const plugin = { put: async () => { throw new Error('plugin must not be used in browser mode'); } };
  const fetchCalls = [];
  const fetchImpl = async (url, opts) => {
    fetchCalls.push({ url, opts });
    if (opts && opts.method === 'PUT') return { ok: true, status: 200, json: async () => ({ attachment: { url: 'https://ntfy.sh/file/zz.bin', expires: 1700000000 } }), text: async () => '' };
    return { ok: true, status: 200, json: async () => ({}), text: async () => '' };
  };
  const { api, logs } = compile({ native: false, capHttp: { request: async o => { capCalls.push(o); } }, plugin, fetchImpl });

  ok(api.isNativeApp() === false, 'browser mode detected without window.Capacitor');

  await api.postOnce(room, BODY);
  ok(fetchCalls.length === 1 && fetchCalls[0].opts.method === 'POST' && fetchCalls[0].opts.body === BODY, 'text publish in browser mode uses fetch with the raw envelope');
  ok(fetchCalls[0].url === 'https://ntfy.sh/' + TOPIC, 'browser POST targets the relay topic');
  ok(capCalls.length === 0, 'browser mode never touches CapacitorHttp');

  const part = new Uint8Array(64).fill(7);
  const a = await api.putChunk(room, part, null);
  ok(fetchCalls.length === 2 && fetchCalls[1].opts.method === 'PUT', 'chunked upload in browser mode uses fetch PUT');
  ok(fetchCalls[1].opts.headers['X-Filename'] === 'v.bin' && fetchCalls[1].opts.body === part, 'browser PUT carries X-Filename and the raw bytes');
  ok(a.url === 'https://ntfy.sh/file/zz.bin', 'browser PUT response parsed');

  await api.netGet('https://ntfy.sh/' + TOPIC + '/json?poll=1&since=12h');
  ok(fetchCalls.length === 3 && fetchCalls[2].opts.redirect === 'error', 'browser GET (poll) uses fetch with redirect:error');
}

// ---------- helper (relay.py) mode still works in the browser ----------
{
  const Vpub = { vault: { server: 'https://ntfy.sh', pub: 'http://127.0.0.1:8787' } };
  const fetchCalls = [];
  const fetchImpl = async (url, opts) => { fetchCalls.push({ url, opts }); return { ok: true, status: 200, json: async () => ({}), text: async () => '' }; };
  const logEvent = () => { };
  const api = new Function('V', 'location', 'window', 'fetch', 'logEvent', 'redactUrl', 'b64', 'unb64',
    code + '\nreturn {postOnce, usingHelper, pubBase};')
    (Vpub, { protocol: 'file:', hostname: '', origin: 'null' }, {}, fetchImpl, logEvent, redactUrl, b64, unb64);
  ok(api.usingHelper() === true && api.pubBase() === 'http://127.0.0.1:8787', 'web build with a publish helper still posts to the helper');
  await api.postOnce(room, BODY);
  ok(fetchCalls.length === 1 && fetchCalls[0].url.startsWith('http://127.0.0.1:8787/'), 'helper publish goes through fetch to relay.py');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
