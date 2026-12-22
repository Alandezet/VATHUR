// Property-based tests for the VATHUR crypto core (the exact code inside // <CRYPTO>).
// Covers: round-trip under random inputs, fixed-size padding buckets and boundaries,
// nonce uniqueness across 1,000,000 simulated messages, ciphertext/AAD/signature
// tampering, malformed envelopes, and compatibility with the pre-agility envelope.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'vathur.html'), 'utf8');
const code = html.split('// <CRYPTO>')[1].split('// </CRYPTO>')[0];
const api = new Function('crypto', 'TextEncoder', 'TextDecoder', 'btoa', 'atob', code + `
return {newIdentity,loadSigner,makeRoom,seal,open,newSecret,b64,unb64,EPOCH,padBody,PAD_BUCKETS,ALG_V1,KNOWN_ALGS,sigInput,aadOf,epochKey};`)
  (globalThis.crypto, TextEncoder, TextDecoder, btoa, atob);
const { newIdentity, loadSigner, makeRoom, seal, open, newSecret, b64, unb64, EPOCH, padBody, PAD_BUCKETS, ALG_V1, KNOWN_ALGS, sigInput, aadOf, epochKey } = api;

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };
const rejects = async (f, n) => { try { await f(); ok(false, n); } catch { ok(true, n); } };
const enc = new TextEncoder(), dec = new TextDecoder();
const ri = (a, b) => a + Math.floor(Math.random() * (b - a + 1));
const pick = a => a[Math.floor(Math.random() * a.length)];
const byteLen = s => enc.encode(s).length;
const exactBytes = len => 'a'.repeat(len);                                  // 1 byte per char
const exactBytesMulti = len => 'é'.repeat(Math.floor(len / 2)) + (len % 2 ? 'a' : '');  // 2-byte chars
const POOL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,!?"\'-_*éü漢字✓🎉\n\t';
function randText(targetBytes) {                                            // <= targetBytes bytes, mixed widths
  let s = '', b = 0;
  while (b < targetBytes) {
    const ch = pick([...POOL]);
    const w = byteLen(ch);
    if (b + w > targetBytes) break;
    s += ch; b += w;
  }
  return s;
}
const bucketOf = len => len <= 256 ? 256 : len <= 1024 ? 1024 : len <= 4096 ? 4096 : Math.ceil(len / 4096) * 4096;

const secret = newSecret();
const room = await makeRoom(secret);
const room2 = await makeRoom(secret);              // independent instance, same secret
const other = await makeRoom(newSecret());
const mk = async name => { const id = await newIdentity(); return { name, pub: id.pub, signer: await loadSigner(id) }; };
const alice = await mk('alice'), bob = await mk('bob'), mallory = await mk('mallory');
const now = Date.now();

// =====================================================================
// 1. Fixed-size padding: buckets, boundaries, byte accounting, leakage
// =====================================================================
ok(JSON.stringify(PAD_BUCKETS) === '[256,1024,4096]', 'buckets are exactly 256 B / 1 KB / 4 KB');
{
  const cases = [0, 1, 100, 255, 256, 257, 512, 1023, 1024, 1025, 2048, 4095, 4096, 4097, 5000, 8192, 8193, 12000];
  let all = true, detail = '';
  for (const L of cases) {
    const p = padBody(exactBytes(L)), bl = byteLen(p);
    if (bl !== bucketOf(L) || bl < L || !p.startsWith(exactBytes(L))) { all = false; detail += ` [${L}->${bl}]`; }
  }
  ok(all, `boundary lengths pad to the smallest fitting bucket${detail ? ' -- failed:' + detail : ''}`);
  let mb = true;
  for (const L of [100, 300, 1000, 2000, 5000]) {
    const s = exactBytesMulti(L);
    if (byteLen(s) !== L) mb = false;                                  // fixture sanity: these are byte lengths
    const p = padBody(s);
    if (byteLen(p) !== bucketOf(L) || byteLen(p) < L) mb = false;       // padding counts BYTES, not chars
  }
  ok(mb, 'padding measures bytes, not characters (2-byte chars)');
  let rndOk = true;
  for (let i = 0; i < 300; i++) {
    const L = ri(0, 9000), bl = byteLen(padBody(exactBytes(L)));
    if (bl !== bucketOf(L) || bl < L) rndOk = false;
  }
  ok(rndOk, '300 random lengths (0..9000 B) pad to the correct bucket (property)');
  let same = true;
  for (let i = 0; i < 200; i++) {                                      // leakage: everything short collapses to one size
    const a = ri(1, 256), b = ri(1, 256);
    if (byteLen(padBody(exactBytes(a))) !== byteLen(padBody(exactBytes(b)))) same = false;
    const c = ri(257, 1024), d = ri(257, 1024);
    if (byteLen(padBody(exactBytes(c))) !== byteLen(padBody(exactBytes(d)))) same = false;
  }
  ok(same, 'all bodies <=256 B pad identically, all 257..1024 B pad identically (length leakage collapsed)');
}

// =====================================================================
// 2. Padding end-to-end: what actually gets encrypted
// =====================================================================
async function rawPlain(r, m) {                                          // decrypt without open()'s policy checks
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(m.n), additionalData: aadOf(r.topic, m.e, m.p, m.a) },
    await epochKey(r, m.e), unb64(m.c));
  return dec.decode(pt);
}
{
  const shortA = JSON.parse(await seal(room, 'hi', alice, now));
  const shortB = JSON.parse(await seal(room, 'a slightly longer short message', bob, now));
  const pa = await rawPlain(room, shortA), pb = await rawPlain(room, shortB);
  ok(PAD_BUCKETS.includes(pa.length) && pa.length === pb.length, 'two short messages encrypt to the same padded size');
  ok(JSON.parse(pa).t === 'hi' && JSON.parse(pb).t.startsWith('a slightly'), 'padded plaintext still parses (trailing spaces ignored)');
  const long = JSON.parse(await seal(room, 'x'.repeat(1200), alice, now));
  const pl = await rawPlain(room, long);
  ok(pl.length === 4096 && JSON.parse(pl).t.length === 1200, 'a 1200-byte message pads to the 4 KB bucket');
  let rndOk = true;
  for (let i = 0; i < 50; i++) {
    const text = randText(ri(0, 1400)), t = now + ri(-40, 40) * EPOCH;
    const m = JSON.parse(await seal(room, text, pick([alice, bob]), t));
    const p = await rawPlain(room, m);
    const bl = byteLen(p);                                               // buckets are BYTE sizes
    const shaped = PAD_BUCKETS.includes(bl) || bl % 4096 === 0;
    if (!shaped || bl < 256 || JSON.parse(p).t !== text) rndOk = false;
  }
  ok(rndOk, '50 random messages: ciphertext plaintext is bucket-shaped and round-trips (property)');
}

// =====================================================================
// 3. Nonce uniqueness across 1,000,000 simulated messages
// =====================================================================
{
  const N = 1_000_000, B = 5_000, seen = new Set();                      // 5000 x 12 B = 60 KB per draw (WebCrypto caps at 64 KB)
  let dup = 0;
  for (let i = 0; i < N / B; i++) {
    const buf = crypto.getRandomValues(new Uint8Array(B * 12));          // exactly what seal() draws per message
    for (let j = 0; j < B; j++) {
      const k = Buffer.from(buf.buffer, buf.byteOffset + j * 12, 12).toString('hex');
      if (seen.has(k)) dup++; else seen.add(k);
    }
  }
  ok(dup === 0 && seen.size === N, `no nonce collisions across ${N} simulated messages (96-bit random nonces)`);
  const real = new Set();
  for (let i = 0; i < 100; i++) real.add(JSON.parse(await seal(room, 'n' + i, alice, now)).n);
  ok(real.size === 100, '100 real envelopes all carry distinct nonces');
  ok(unb64([...real][0]).length === 12, 'nonce is 12 bytes (96 bits), as designed');
}

// =====================================================================
// 4. Tampering: ciphertext, nonce, signature (random positions)
// =====================================================================
const corpus = [];
for (let i = 0; i < 40; i++) {
  const t = now + ri(-50, 50) * EPOCH;
  corpus.push({ raw: await seal(room, randText(ri(0, 800)), pick([alice, bob]), t), t });
}
{
  let rejected = 0;
  for (const { raw, t } of corpus) {
    const m = JSON.parse(raw), u = unb64(m.c);
    u[ri(0, u.length - 1)] ^= 1 << ri(0, 7);
    m.c = b64(u);
    try { await open(room, JSON.stringify(m), t); } catch { rejected++; }
  }
  ok(rejected === corpus.length, `random ciphertext bit-flips rejected in all ${corpus.length} samples (property)`);
}
{
  let rejected = 0;
  for (const { raw, t } of corpus) {
    const m = JSON.parse(raw), u = unb64(m.n);
    u[ri(0, u.length - 1)] ^= 1 << ri(0, 7);
    m.n = b64(u);
    try { await open(room, JSON.stringify(m), t); } catch { rejected++; }
  }
  ok(rejected === corpus.length, `random nonce bit-flips rejected in all ${corpus.length} samples (property)`);
}
{
  let rejected = 0;
  for (const { raw, t } of corpus) {
    const m = JSON.parse(raw), u = unb64(m.s);
    u[ri(0, u.length - 1)] ^= 1 << ri(0, 7);
    m.s = b64(u);
    try { await open(room, JSON.stringify(m), t); } catch { rejected++; }
  }
  ok(rejected === corpus.length, `random signature bit-flips rejected in all ${corpus.length} samples (property)`);
}

// =====================================================================
// 5. AAD tampering (direct: decrypt the real ciphertext under wrong AAD)
// =====================================================================
{
  const w = await seal(room, 'aad binding', alice, now), m = JSON.parse(w);
  const key = await epochKey(room, m.e);
  const tryDec = async aad => {
    try { await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(m.n), additionalData: aad }, key, unb64(m.c)); return true; }
    catch { return false; }
  };
  ok(await tryDec(aadOf(room.topic, m.e, m.p, m.a)), 'correct AAD decrypts');
  ok(!await tryDec(aadOf(room.topic, m.e, m.p)), 'AAD with the algorithm identifier stripped rejected (alg is bound into AAD)');
  ok(!await tryDec(aadOf(room.topic, m.e, m.p, ALG_V1 + '!')), 'AAD with a tampered algorithm identifier rejected');
  ok(!await tryDec(aadOf(other.topic, m.e, m.p, m.a)), 'AAD with a foreign topic rejected');
  ok(!await tryDec(aadOf(room.topic, m.e + 1, m.p, m.a)), 'AAD with a wrong epoch rejected');
  ok(!await tryDec(aadOf(room.topic, m.e, b64(crypto.getRandomValues(new Uint8Array(32))), m.a)), 'AAD with a wrong signer key rejected');
  // property: random wrong AADs never decrypt
  let bad = 0;
  for (let i = 0; i < 30; i++) {
    const wrong = aadOf(newSecret().slice(0, 20) + 'x'.repeat(20), ri(0, 1e9), b64(crypto.getRandomValues(new Uint8Array(32))), pick([undefined, ALG_V1, 'other']));
    if (!await tryDec(wrong)) bad++;
  }
  ok(bad === 30, '30 random wrong AADs all fail to decrypt (property)');
}

// =====================================================================
// 6. Algorithm identifier: registry, binding, malformed values
// =====================================================================
{
  const w = await seal(room, 'alg', alice, now), m = JSON.parse(w);
  ok(m.v === 1 && m.a === ALG_V1, 'new envelopes keep v:1 and carry the suite identifier');
  ok(KNOWN_ALGS.has(ALG_V1) && KNOWN_ALGS.size === 1, 'registry currently contains exactly the implemented suite');
  await rejects(() => open(room, JSON.stringify({ ...m, a: 'ml-dsa-87' }), now), 'unknown future algorithm rejected cleanly');
  await rejects(() => open(room, JSON.stringify({ ...m, a: 123 }), now), 'non-string algorithm identifier rejected');
  await rejects(() => open(room, JSON.stringify({ ...m, a: null }), now), 'null algorithm identifier rejected');
  await rejects(() => open(room, JSON.stringify({ ...m, a: ALG_V1 + 'x' }), now), 'tampered algorithm identifier rejected');
  // the identifier is inside the signature: stripping it breaks verification
  { const { a: _drop, ...rest } = m; await rejects(() => open(room, JSON.stringify(rest), now), 'algorithm identifier cannot be stripped (signature binds it)'); }
  // documented direction: old clients (pre-agility signature string) do NOT accept new envelopes
  const vk = await crypto.subtle.importKey('raw', unb64(m.p), { name: 'Ed25519' }, false, ['verify']);
  const oldInput = enc.encode(`vathur1|${room.topic}|${m.e}|${m.n}|${m.c}|${m.p}`);
  ok(!await crypto.subtle.verify('Ed25519', vk, unb64(m.s), oldInput), 'pre-agility verification rejects new envelopes (interop is one-way: new reads old, old does not read new)');
}

// =====================================================================
// 7. Malformed envelopes: every corruption class must be rejected
// =====================================================================
{
  const valid = JSON.parse(await seal(room, 'malformed me', alice, now));
  const fields = ['v', 'a', 'e', 'n', 'c', 'p', 's'];
  let rejected = 0, total = 0;
  for (const f of fields) {                                              // deletions
    const m = { ...valid }; delete m[f]; total++;
    try { await open(room, JSON.stringify(m), now); } catch { rejected++; }
  }
  ok(rejected === total, `deleting any field (${total} cases) rejected`);
  rejected = 0; total = 0;
  for (const f of fields) for (const bad of [null, 42, true, {}, [], -1, 1.5, 'x']) {   // wrong types
    const m = { ...valid, [f]: bad }; total++;
    try { await open(room, JSON.stringify(m), now); } catch { rejected++; }
  }
  ok(rejected === total, `wrong field types rejected (${total} cases)`);
  rejected = 0; total = 0;
  for (let i = 0; i < 60; i++) {                                         // truncation at random points
    const s = JSON.stringify(valid), cut = ri(0, s.length - 1); total++;
    try { await open(room, s.slice(0, cut), now); } catch { rejected++; }
  }
  ok(rejected === total, `truncated envelopes rejected (${total} cases)`);
  rejected = 0; total = 0;
  for (let i = 0; i < 60; i++) {                                         // single-character corruption (JSON is compact: no ignorable whitespace)
    const s = JSON.stringify(valid), pos = ri(0, s.length - 1);
    const repl = pick(['0', '1', '"', '{', '}', '[', ']', ':', ',', 'x', '\\', ' ', 'z']);
    if (repl === s[pos]) continue;
    total++;
    try { await open(room, s.slice(0, pos) + repl + s.slice(pos + 1), now); } catch { rejected++; }
  }
  ok(rejected === total, `single-character corruptions rejected (${total} cases)`);
  rejected = 0; total = 0;
  for (let i = 0; i < 40; i++) {                                         // not JSON at all
    const g = randText(ri(1, 200)); total++;
    try { await open(room, g, now); } catch { rejected++; }
  }
  ok(rejected === total, `non-JSON garbage rejected (${total} cases)`);
}

// =====================================================================
// 8. Compatibility with the pre-agility, multiple-of-128-padded envelope
// =====================================================================
// Faithful reimplementation of the OLD seal(): no `a`, 128-byte padding,
// pre-agility AAD and signature strings.
async function legacySeal(r, text, ident, t) {
  const e = Math.floor(t / EPOCH);
  const o = { t: text, u: ident.name, ts: t };
  let body = JSON.stringify(o);
  body += ' '.repeat((128 - byteLen(body) % 128) % 128);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: enc.encode(`vathur1|${r.topic}|${e}|${ident.pub}`) },
    await epochKey(r, e), enc.encode(body)));
  const m = { v: 1, e, n: b64(nonce), c: b64(ct), p: ident.pub };
  m.s = b64(new Uint8Array(await crypto.subtle.sign('Ed25519', ident.signer,
    enc.encode(`vathur1|${r.topic}|${m.e}|${m.n}|${m.c}|${m.p}`))));
  return JSON.stringify(m);
}
{
  const legacy = await legacySeal(room2, 'legacy hello', alice, now);    // sealed by an old client
  const r = await open(room, legacy, now);                               // read by this build
  ok(r.text === 'legacy hello' && r.user === 'alice', 'legacy envelope (no a, 128-byte padding) opens with the new code');
  const lm = JSON.parse(legacy);
  ok(lm.a === undefined && lm.v === 1, 'legacy envelope shape unchanged (v:1, no a)');
  const staleLegacy = await legacySeal(room2, 't', alice, now + EPOCH * 400);
  await rejects(() => open(room, staleLegacy, now), 'legacy envelopes still enforce the epoch window');
  // byte-for-byte identity of the pre-agility strings when no algorithm is present
  ok(dec.decode(sigInput(room.topic, { e: 7, n: 'NN', c: 'CC', p: 'PP' })) === `vathur1|${room.topic}|7|NN|CC|PP`,
    'sigInput without a is byte-identical to the pre-agility format');
  ok(dec.decode(aadOf(room.topic, 7, 'PP')) === `vathur1|${room.topic}|7|PP`,
    'AAD without alg is byte-identical to the pre-agility format');
}

// =====================================================================
// 9. Round-trip property under random inputs
// =====================================================================
{
  let good = 0, N = 200;
  for (let i = 0; i < N; i++) {
    const text = randText(ri(0, 1400));
    const ident = pick([alice, bob, mallory]);
    const t = now + ri(-60, 60) * EPOCH;
    try {
      const w = await seal(room, text, ident, t);
      const r = await open(room2, w, t);                                 // independent room instance
      if (r.text === text && r.user === ident.name && r.ts === t && JSON.parse(w).a === ALG_V1) good++;
    } catch { }
  }
  ok(good === N, `round-trip holds for ${N} random messages across random identities/epochs (property)`);
  // oversize refuses
  for (const L of [1501, 1600, 2000, 5000]) await rejects(() => seal(room, 'y'.repeat(L), alice, now), `oversize (${L} B) refused`);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
