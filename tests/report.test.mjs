// Tests for the "Report a problem" feature and the diagnostic ring buffer in vathur.html:
//  - redaction: fill the app with known secrets (fake room secret, full topic, callsign,
//    message text) and assert NONE of them appears in the generated report or in the
//    stored log — this test fails the build on a leak.
//  - the report builds with no exceptions in every state (no rooms, rooms with failures,
//    offline).
//  - the ring buffer is capped at 300 entries (and the persisted copy at 60).
//  - the report stays under ~40 KB even with a full log.
// Usage: node tests/report.test.mjs
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'vathur.html'), 'utf8');
const code = html.split('// <REPORT>')[1].split('// </REPORT>')[0];

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };

// localStorage stand-in so persistLog() actually stores something we can inspect
const store = new Map();
globalThis.localStorage = {
  getItem: k => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: k => store.delete(k),
};

function compile({ native = false, helper = false, V, rooms }) {
  const windowObj = native
    ? { Capacitor: { isNativePlatform: () => true, registerPlugin: () => ({ deviceInfo: async () => ({ model: 'TestPhone', manufacturer: 'TestCo', release: '15', sdkInt: 35, versionName: '1.0' }) }) } }
    : {};
  const isNativeApp = () => native;
  const usingHelper = () => helper;
  const vathurNative = () => (native ? windowObj.Capacitor.registerPlugin('VathurNative') : null);
  const api = new Function('V', 'rooms', 'isNativeApp', 'usingHelper', 'vathurNative',
    code + '\nreturn {LOG, LOG_KEY, LOG_CAP, LOG_PERSIST_CAP, buildReport, logEvent, sanitize, redactUrl, setLastRelayTest: v => { lastRelayTest = v; }, bumpVaultFail: () => { vaultFails++; }};')
    (V, rooms, isNativeApp, usingHelper, vathurNative);
  return api;
}

// ---------- known secrets, planted everywhere we can plant them ----------
const SECRET = 'SLk_vJ9xK2mQwErTyUiOpAsDfGhJkLzXcVbNmQ1a';          // 43-char base64url room secret
const TOPIC = 'vathur-' + '0123456789abcdef0123456789abcdef';       // full topic (64 hex)
const CALLSIGN = 'NIGHTFALCON';
const MESSAGE = 'meet at the old bridge at midnight with the supplies';
const ROOMNAME = 'Super Secret Room Name';

const outbox = { thenonce1: { topic: TOPIC, raw: '{"v":1}', text: MESSAGE, ts: Date.now() } };
const V = { vault: { name: CALLSIGN, server: 'https://ntfy.sh', pub: '', outbox, rooms: [{ name: ROOMNAME, secret: SECRET }] } };
const imgs = new Map([
  ['f1:img1', { state: 'failed' }],
  ['f1:img2', { state: 'ready' }],
  ['f1:img3', { state: 'pending' }],
]);
const rooms = [{
  topic: TOPIC, secret: SECRET, name: ROOMNAME, online: true, polling: false,
  es: { readyState: 1 },
  msgs: [
    { text: MESSAGE, user: CALLSIGN, ts: Date.now() - 5000, state: 'sent', fp: 'aabbccdd' },
    { text: MESSAGE + ' (unsent)', user: CALLSIGN, ts: Date.now() - 1000, state: 'failed', fp: 'aabbccdd' },
  ],
  imgs,
}];

const api = compile({ V, rooms });

// plant structural secrets into the log the way real error text could carry them
// (invite codes, topics, URLs, base64 — this is exactly what sanitize() must scrub).
// Callsign and message text live only in app state; no real log line ever contains them.
api.logEvent('net', 'error', `publish failed: VATHUR1:${SECRET} for ${TOPIC} see https://ntfy.sh/${TOPIC}/file/abc123DEF456 and key ${'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5MA'}`,
  { method: 'POST', status: 403, ms: 123, err: `VATHUR1:${SECRET} vathur-deadbeef`, native: true });
api.logEvent('outbox', 'error', 'message not sent: relay returned (403)');
api.bumpVaultFail();

const report = await api.buildReport();

// ---------- redaction ----------
ok(!report.includes(SECRET), 'report contains no room secret');
ok(!report.includes('VATHUR1:' + SECRET), 'report contains no invite code');
ok(!report.includes(TOPIC), 'report contains no full topic');
ok(!report.includes(CALLSIGN), 'report contains no callsign / username');
ok(!report.includes(MESSAGE), 'report contains no message text');
ok(!report.includes(ROOMNAME), 'report contains no room name (rooms are numbered, not named)');
ok(!report.includes('SLk_vJ9'), 'report contains no secret fragment');
ok(report.includes('vathur-<topic>'), 'redacted log lines keep a placeholder instead of the topic');
ok(/room 1: topicHash [0-9a-f]{8}/.test(report), 'report shows only the 8-hex topic hash');
ok(report.includes('This report contains no messages, names, keys or invite codes'), 'warning line is shown at the top');
ok(report.includes('vault unlock failures: 1'), 'vault unlock failure count is reported (no passphrase info)');
ok(report.includes('-- settings (no secrets)'), 'settings section is present');
ok(report.includes('publish helper set: no'), 'helper state reported');
ok(report.includes('isNativePlatform: false'), 'isNativePlatform reported');
ok(report.includes('mode: web'), 'mode reported (web)');
ok(report.includes('-- relay test'), 'relay test section present even when not run');
ok(report.includes('not run'), 'relay test marked as not run');

const persisted = store.get(api.LOG_KEY) || '[]';
const everything = report + JSON.stringify(api.LOG) + persisted;
ok(!everything.includes(SECRET), 'stored log (memory) contains no room secret');
ok(!everything.includes(TOPIC), 'stored log (memory) contains no full topic');
ok(!everything.includes(CALLSIGN), 'stored log (memory) contains no callsign');
ok(!everything.includes(MESSAGE), 'stored log (memory) contains no message text');
ok(!persisted.includes(SECRET), 'persisted log copy contains no room secret');
ok(!persisted.includes(TOPIC), 'persisted log copy contains no full topic');
ok(!/(VATHUR1:(?!<redacted>))/.test(persisted), 'persisted log copy contains no real invite code (only the redacted placeholder)');
ok(!persisted.includes(CALLSIGN), 'persisted log copy contains no callsign');
ok(!persisted.includes(MESSAGE), 'persisted log copy contains no message text');
ok(!everything.includes('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIz'), 'long base64 runs are scrubbed');

// sanitize unit checks
const S = api.sanitize;
ok(S('failed VATHUR1:' + SECRET + ' end') === 'failed VATHUR1:<redacted> end', 'sanitize strips invite codes');
ok(S('at https://ntfy.sh/' + TOPIC + '/json?poll=1') === 'at https://ntfy.sh/<topic>/json', 'sanitize redacts topic in URL paths (and drops the query)');
ok(S('file https://ntfy.sh/file/abc123DEF456.bin done') === 'file https://ntfy.sh/file/<file> done', 'sanitize redacts file ids in URL paths');
ok(!/\b[0-9a-f]{40,}\b/i.test(S('ciphertext ' + 'a1b2c3d4'.repeat(8))), 'sanitize scrubs long hex runs');
ok(S('VATHUR1:' + SECRET) !== 'VATHUR1:' + SECRET, 'sanitize never returns the invite code');

// ---------- state coverage ----------
{
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '' } }, rooms: [] });
  const r = await a.buildReport();
  ok(r.includes('-- rooms: 0'), 'report builds with no rooms');
  ok(typeof r === 'string' && r.length > 100, 'empty-state report has content');
}
{
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '' } }, rooms: [] });
  const r = await a.buildReport({ onLine: false });
  ok(r.includes('network: offline'), 'report builds in offline state and says so');
}
{
  // rooms with failures: no stream, failed sends, failed images, outbox entries
  const busyRooms = [{
    topic: TOPIC, secret: SECRET, name: 'n', online: false, polling: false, es: null,
    msgs: [{ text: 'hi', user: 'u', ts: Date.now(), state: 'failed', fp: 'aa' }],
    imgs: new Map([['a', { state: 'failed' }], ['b', { state: 'expired' }], ['c', { state: 'loading' }]]),
  }];
  const ob = { n1: { topic: TOPIC, raw: 'x', text: 'y', ts: Date.now() } };
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '', outbox: ob } }, rooms: busyRooms });
  const r = await a.buildReport();
  ok(/room 1: topicHash [0-9a-f]{8}, sse none/.test(r), 'report shows stream state for a dead room');
  ok(/outbox 2/.test(r), 'report counts pending/failed outbox items (outbox entry + failed message)');
  ok(/imgs pending 0 loading 1 ready 0 expired 1 failed 1/.test(r), 'report counts images by state');
}
{
  // relay test result included when it was run
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: 'http://127.0.0.1:8787' } }, rooms: [], helper: true });
  a.setLastRelayTest({ at: Date.now(), lines: ['✓ 1. Read side: reach https://ntfy.sh: HTTP 200 (10 ms)'], verdict: 'Result: all good. Sending should work.' });
  const r = await a.buildReport();
  ok(r.includes('Result: all good'), 'run relay test lines and verdict are included');
  ok(r.includes('publish helper set: yes'), 'helper state is yes when configured');
}
{
  // native mode report
  const a = compile({ native: true, V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '' } }, rooms: [] });
  const r = await a.buildReport();
  ok(r.includes('mode: Android app'), 'native mode reported');
  ok(r.includes('isNativePlatform: true'), 'isNativePlatform true in native mode');
  ok(r.includes('android: 15 (TestCo TestPhone)'), 'android device info included when available');
}

// ---------- ring buffer caps ----------
{
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '' } }, rooms: [] });
  for (let i = 0; i < 500; i++) a.logEvent('ui', 'info', 'event number ' + i);
  ok(a.LOG.length === 300, `ring buffer capped at 300 entries (got ${a.LOG.length})`);
  ok(a.LOG[0].msg === 'event number 200', 'oldest entries are dropped first');
  const persistedCopy = JSON.parse(store.get(a.LOG_KEY) || '[]');
  ok(persistedCopy.length === 60, `persisted copy capped at 60 entries (got ${persistedCopy.length})`);
}

// ---------- report size ----------
{
  const a = compile({ V: { vault: { name: 'x', server: 'https://ntfy.sh', pub: '' } }, rooms: [] });
  for (let i = 0; i < 300; i++) {
    a.logEvent('net', 'warn', 'retry #2 after "some long-ish error message with details ' + i + '" — waiting 2000ms',
      { method: 'POST', status: 503, ms: 1234, err: 'Error message number ' + i + ' with a fairly long tail of text to fatten the log entry up', native: true });
  }
  const r = await a.buildReport();
  ok(r.length <= 40 * 1024, `report stays under 40 KB with a full log (${Math.round(r.length / 1024)} KB)`);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
