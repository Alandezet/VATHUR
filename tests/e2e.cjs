// End-to-end browser test with a mocked ntfy relay (needs: npm i playwright).
// Usage: node tests/e2e.cjs
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');
const os = require('os');

const FILE = 'file://' + path.join(__dirname, '..', 'vathur.html');
let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };

(async () => {
  const b = await chromium.launch();
  const errs = [];
  const log = [];                       // [topicPath, eventJson]
  const files = new Map();              // id -> Buffer
  const evilHits = [];
  const state = { tamper: false, putDelay: 2500, failPosts: 0, failPuts: 0, blockCors: false, refusePosts: false };
  const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' };

  const relay = async route => {
    const req = route.request(); const url = new URL(req.url());
    if (url.hostname === 'evil.example') { evilHits.push(req.url()); return route.fulfill({ status: 200, body: 'x', headers: CORS }); }
    if (req.method() === 'GET' && url.pathname.endsWith('/publish') && url.searchParams.has('message')) {   // plain GET publishing
      log.push([url.pathname.replace(/\/publish$/, ''), JSON.stringify({ event: 'message', message: url.searchParams.get('message') })]);
      return route.fulfill({ status: 200, body: '{}' });
    }
    if (state.refusePosts && ['POST', 'PUT', 'OPTIONS'].includes(req.method())) {                         // strict: dropped, not stored
      return route.fulfill({ status: 403, body: 'blocked', headers: { 'access-control-allow-origin': 'https://some-other-site.example' } });
    }
    if (state.blockCors && ['POST', 'PUT', 'OPTIONS'].includes(req.method())) {     // ntfy.sh style: accepts it, but sends no CORS headers
      if (req.method() === 'POST') log.push([url.pathname, JSON.stringify({ event: 'message', message: req.postData() })]);
      // an explicit, non-matching ACAO header stops Playwright from auto-adding a permissive one, so the browser really refuses the reply
      return route.fulfill({ status: 200, body: '{}', headers: { 'access-control-allow-origin': 'https://some-other-site.example' } });
    }
    if (req.method() === 'OPTIONS') return route.fulfill({ status: 204, headers: CORS });
    if (req.method() === 'POST' && state.failPosts > 0) { state.failPosts--; return route.abort('failed'); }   // flaky network
    if (req.method() === 'PUT' && state.failPuts > 0) { state.failPuts--; return route.abort('failed'); }
    if (url.pathname.startsWith('/file/')) {
      let buf = files.get(url.pathname.slice(6).split('.')[0]);
      if (!buf) return route.fulfill({ status: 404, body: 'gone', headers: CORS });
      if (state.tamper) { buf = Buffer.from(buf); buf[buf.length - 3] ^= 1; }
      return route.fulfill({ status: 200, body: buf, headers: { ...CORS, 'content-type': 'application/octet-stream' } });
    }
    const topic = url.pathname.replace(/\/sse$/, '');
    if (req.method() === 'POST') {
      log.push([topic, JSON.stringify({ event: 'message', message: req.postData() })]);
      return route.fulfill({ status: 200, body: '{}', headers: CORS });
    }
    if (req.method() === 'PUT') {
      const buf = req.postDataBuffer();
      await new Promise(r => setTimeout(r, state.putDelay));          // slow upload
      const id = Math.random().toString(36).slice(2, 14);
      files.set(id, buf);
      const attachment = { name: 'v.bin', type: 'application/octet-stream', size: buf.length, expires: Math.floor(Date.now() / 1000) + 3 * 3600, url: 'https://ntfy.sh/file/' + id + '.bin' };
      log.push([topic, JSON.stringify({ event: 'message', message: 'You received a file: v.bin', attachment })]);
      return route.fulfill({ status: 200, body: JSON.stringify({ event: 'message', attachment }), headers: CORS });
    }
    const body = log.filter(l => l[0] === topic).map(l => 'data: ' + l[1] + '\n\n').join('');
    route.fulfill({ status: 200, body, headers: { ...CORS, 'content-type': 'text/event-stream' } });
  };
  const newCtx = async () => { const c = await b.newContext({ acceptDownloads: true }); await c.route(/^https:\/\/(ntfy\.sh|evil\.example)\//, relay); return c; };
  const newPage = async (ctx, name) => {
    const p = await ctx.newPage();
    p.on('pageerror', e => errs.push(name + ': ' + e.message));
    p.on('console', m => m.type() === 'error' && !/Failed to load resource|blocked by CORS policy/.test(m.text()) && errs.push(name + ' console: ' + m.text()));
    await p.goto(FILE); return p;
  };
  const signup = async (p, name, pw) => {
    await p.fill('input[placeholder^="callsign"]', name);
    await p.fill('input[placeholder="passphrase"]', pw);
    await p.fill('input[placeholder="repeat passphrase"]', pw);
    await p.click('text=Create vault'); await p.waitForSelector('#app');
  };
  const join = async (p, code) => {
    await p.click('footer >> text=Join'); await p.fill('input[placeholder^="room name"]', 'r');
    await p.fill('input[placeholder^="invite"]', code); await p.click('button.primary:has-text("Join")');
    await p.waitForSelector('#title:has-text("r")');
  };
  const text = (p, sel) => p.locator(sel).first().textContent();

  const A = await newPage(await newCtx(), 'A'); await signup(A, 'ghost', 'correct horse battery');
  await A.click('text=New room'); await A.fill('input[placeholder^="room name"]', 'r'); await A.click('button:has-text("Create")');
  await A.waitForSelector('.fp'); const code = await text(A, '.fp');
  await A.evaluate(() => document.querySelectorAll('.ov').forEach(o => o.remove()));
  const B = await newPage(await newCtx(), 'B'); await signup(B, 'wraith', 'another long passphrase'); await join(B, code);

  // a big noisy test image
  const dataUrl = await A.evaluate(() => {
    const c = document.createElement('canvas'); c.width = 2400; c.height = 1800; const g = c.getContext('2d');
    for (let i = 0; i < 4000; i++) { g.fillStyle = `hsl(${Math.random() * 360},70%,50%)`; g.fillRect(Math.random() * 2400, Math.random() * 1800, 60, 60); }
    return c.toDataURL('image/png');
  });
  const png = path.join(os.tmpdir(), 'vathur-e2e.png');
  fs.writeFileSync(png, Buffer.from(dataUrl.split(',')[1], 'base64'));

  // ---- plain text first (used by the Relay inspector checks) ----
  await B.fill('#inp', 'secret hello from wraith'); await B.press('#inp', 'Enter');
  await A.waitForSelector('.m .x:has-text("secret hello from wraith")', { timeout: 15000 });

  // ---- send ----
  await A.setInputFiles('#file', png);
  await B.waitForSelector('.m .note:has-text("is sending an image")', { timeout: 20000 });
  ok(true, 'receiver sees a "sending an image… please wait" notice while upload is in progress');
  ok(/KB|MB/.test(await text(B, '.m .note')), 'notice shows the announced size');
  ok(await B.locator('.m .bar').count() === 1, 'receiver sees a progress indicator');
  await B.waitForSelector('.m img.pic', { timeout: 30000 });
  ok(true, 'image arrives and renders for receiver');
  const warn = await text(B, '.m .warnbox');
  ok(/deleted within 3 hours/.test(warn) && /Download/.test(warn), 'warning: deleted after 3 hours or less, download to keep');
  ok(/\d+h \d+m|\d+ min/.test(await text(B, '.m [data-exp]')), 'live countdown shown');
  const [dl] = await Promise.all([B.waitForEvent('download'), B.click('.m button.mini:has-text("Download")')]);
  const saved = fs.readFileSync(await dl.path());
  ok(saved[0] === 0xFF && saved[1] === 0xD8 && saved[2] === 0xFF, 'downloaded file is a real JPEG');
  ok(saved.length < 2 * 1024 * 1024 && saved.length > 5000, 'image was compressed (' + Math.round(saved.length / 1024) + ' KB from ' + Math.round(fs.statSync(png).size / 1024) + ' KB PNG)');
  ok(/\.jpg$/.test(dl.suggestedFilename()), 'download has a sensible filename: ' + dl.suggestedFilename());
  ok(files.size >= 2, 'image was uploaded in several small parts (' + files.size + ')');
  const stored = Buffer.concat([...files.values()]);
  ok(!(stored[12] === 0xFF && stored[13] === 0xD8) && stored.length === saved.length + 28, 'relay only ever held ciphertext (all parts together = image + 28 bytes)');
  ok(!log.some(l => /ghost|FFD8|JFIF/.test(l[1])), 'relay log leaks no username or image markers');
  await A.waitForSelector('.m img.pic', { timeout: 30000 });
  ok(await A.locator('.m .warnbox').count() === 1, 'sender also sees the warning');

  // ---- Relay inspector ----
  await B.click('#top >> text=Relay');
  await B.waitForSelector('.ov .fp + .sub');
  const dlg = await text(B, '.ov .card');
  const rawBox = B.locator('.ov .raw');
  const realTopic = log[0][0].slice(1);
  ok(/^vathur-[0-9a-f]{32}$/.test(realTopic) && dlg.includes(realTopic), 'Relay dialog shows the exact topic the relay is using');
  ok((await B.locator('.ov .chk.ok').count()) >= 2 && (await B.locator('.ov .chk.wn').count()) === 0, 'live check: relay envelopes contain no username or text');
  ok(/"v":1/.test(await rawBox.first().textContent()) && !/wraith|ghost|secret hello/.test(await rawBox.first().textContent()), 'raw envelope shown is opaque (no names or text)');
  ok((await B.locator('.ov a.btn').getAttribute('href')) === 'https://ntfy.sh/' + realTopic, '"Open in ntfy" links to the room topic');
  ok(/can still see: your IP/.test(dlg), 'dialog is upfront about metadata the relay still sees');
  ok(!dlg.includes(code.replace('VATHUR1:', '')), 'room secret is never displayed in the Relay dialog');
  await B.click('#testbtn');
  await B.waitForFunction(() => /2\. Send/.test((document.querySelector('.ov .testout') || {}).textContent || ''), null, { timeout: 20000 });
  const tr = await text(B, '.ov .testout');
  ok(/✓ 1\. Reach/.test(tr) && /✓ 2\. Send/.test(tr), 'Test connection reports relay reachable and sending works');
  await B.screenshot({ path: path.join(os.tmpdir(), 'vathur-e2e-relay.png') });
  await B.evaluate(() => document.querySelectorAll('.ov').forEach(o => o.remove()));

  // ---- malicious / broken control messages from a room member ----
  const inject = (p, x) => p.evaluate(async x => { await post(cur, await seal(cur, '', V.ident, Date.now(), x)); }, x);
  const KEY = 'A'.repeat(43);
  await inject(A, { k: 'img', id: 'EVILEVILEVIL', sz: 100, url: 'https://evil.example/file/x.bin', key: KEY, exp: Date.now() + 1e6 });
  await B.waitForSelector('.m .note.bad:has-text("Image not available")', { timeout: 15000 });
  ok(evilHits.length === 0, 'image URL on a foreign host is never fetched');
  await inject(A, { k: 'img', id: 'OLDOLDOLDOLD', sz: 100, url: 'https://ntfy.sh/file/zzz.bin', key: KEY, exp: Date.now() - 1000 });
  await B.waitForSelector('.m .note.bad:has-text("expired")', { timeout: 15000 });
  ok(true, 'already-expired image shows an "expired" notice without fetching');
  await inject(A, { k: 'img0', id: 'CANCELCANCEL', sz: 5000 });
  await B.waitForSelector('.m .note:has-text("is sending an image")', { timeout: 15000 });
  await inject(A, { k: 'imgx', id: 'CANCELCANCEL' });
  await B.waitForSelector('.m .note.bad:has-text("cancelled")', { timeout: 15000 });
  ok(true, 'cancelled upload resolves from "sending" to a clear failure');
  await inject(A, { k: 'bogus', id: 'BOGUSBOGUSBO' });
  await inject(A, { k: 'img', id: 'short' });
  await B.waitForTimeout(4000);
  const nMsgs = await B.locator('.m').count();
  ok(nMsgs === 5, 'invalid control messages are dropped silently (1 text + 4 image entries, got ' + nMsgs + ')');

  // ---- flaky network: dropped requests are retried by themselves ----
  state.putDelay = 200; state.failPosts = 2;
  await B.fill('#inp', 'flaky hello'); await B.press('#inp', 'Enter');
  await B.waitForSelector('.m .h span:has-text("weak connection, retrying")', { timeout: 10000 });
  ok(true, 'sender sees "weak connection, retrying" while sends are being dropped');
  await A.waitForSelector('.m .x:has-text("flaky hello")', { timeout: 30000 });
  ok(true, 'text message still arrives after the dropped attempts');
  await B.waitForFunction(() => !document.querySelector('.m .h span.wn'), null, { timeout: 10000 }).catch(async e => { console.log('STUCK BADGES:', JSON.stringify(await B.evaluate(() => cur.msgs.filter(m => m.state === 'failed').map(m => m.text + ' => ' + m.err + ' tries=' + m.tries))), 'posts left', state.failPosts); throw e; });
  await B.waitForTimeout(3000);
  ok(await A.locator('.m .x:has-text("flaky hello")').count() === 1 && await B.locator('.m .x:has-text("flaky hello")').count() === 1, 'no duplicates after retries');
  state.failPuts = 2; state.failPosts = 1;
  await A.setInputFiles('#file', png);
  await A.waitForSelector('.m .note:has-text("retrying")', { timeout: 20000 });
  ok(true, 'sender sees which part is retrying during a weak connection');
  await B.waitForFunction(() => document.querySelectorAll('.m img.pic').length >= 2, null, { timeout: 90000 });
  ok(files.size >= 4, 'second image arrived although uploads were dropped (' + files.size + ' parts held, each retried individually)');
  await A.waitForFunction(() => document.querySelectorAll('.m img.pic').length >= 2, null, { timeout: 30000 });

  // ---- tampered file ----
  state.tamper = true;
  const C = await newPage(await newCtx(), 'C'); await signup(C, 'cipher', 'yet another passphrase'); await join(C, code);
  await C.waitForSelector('.m .note.bad:has-text("could not be verified")', { timeout: 20000 });
  ok(true, 'a modified file from the relay fails verification and is never displayed');
  ok(await C.locator('.m img.pic').count() === 0, 'tampered image is not rendered');
  state.tamper = false;

  // ---- relay expiry (404) ----
  files.clear();
  const D = await newPage(await newCtx(), 'D'); await signup(D, 'echo', 'a fourth long passphrase'); await join(D, code);
  await D.waitForSelector('.m .note.bad:has-text("expired")', { timeout: 20000 });
  ok(true, 'relay 404 (deleted after 3h) shows "expired"');

  // ---- offline + reload: the unsent message is kept (encrypted in the vault) and delivered later ----
  const E = await newPage(await newCtx(), 'E'); await signup(E, 'nomad', 'fifth long passphrase'); await join(E, code);
  state.failPosts = 100000;
  await E.fill('#inp', 'typed while offline'); await E.press('#inp', 'Enter');
  await E.waitForSelector('.m .h span:has-text("retrying")', { timeout: 10000 });
  await E.reload();
  await E.fill('input[type=password]', 'fifth long passphrase'); await E.click('text=Unlock'); await E.waitForSelector('#app');
  await E.waitForSelector('.m .x:has-text("typed while offline")', { timeout: 15000 });
  ok(await E.locator('.m .h span:has-text("sending"), .m .h span:has-text("retrying")').count() >= 1, 'unsent message survives a reload and is shown as still sending');
  ok(!(await A.locator('.m .x:has-text("typed while offline")').count()), 'it had not reached the room while the network was down');
  state.failPosts = 0;
  await A.waitForSelector('.m .x:has-text("typed while offline")', { timeout: 60000 });
  ok(true, 'delivered automatically once the network came back');
  await E.waitForFunction(() => !document.querySelector('.m .h span.wn'), null, { timeout: 10000 });
  ok(await E.evaluate(() => Object.keys(V.vault.outbox || {}).length) === 0, 'outbox is emptied after delivery');

  // ---- ntfy.sh style: other websites may not read publish replies ----
  state.blockCors = true;
  ok(await B.evaluate(() => blindMode) === false, 'client starts in normal mode');
  await B.fill('#inp', 'sent despite cors block'); await B.press('#inp', 'Enter');
  await A.waitForSelector('.m .x:has-text("sent despite cors block")', { timeout: 40000 });
  ok(true, 'text is delivered even though the browser cannot read the relay reply (ntfy.sh behaviour)');
  await B.waitForFunction(() => !document.querySelector('.m .h span.wn'), null, { timeout: 30000 });
  ok(await B.evaluate(() => blindMode) === true, 'sender confirms delivery over its live stream and switches to blind-send mode');
  await B.click('#top >> text=Relay'); await B.waitForSelector('.ov #testbtn'); await B.click('#testbtn');
  await B.waitForFunction(() => /Result:/.test((document.querySelector('.ov .testout') || {}).textContent || ''), null, { timeout: 40000 });
  const tr2 = await text(B, '.ov .testout');
  ok(/✗ 2\. Send, normal way/.test(tr2) && /✓ 3\. Send blind/.test(tr2) && /hides publish replies/.test(tr2), 'Test connection explains the ntfy.sh situation');
  await B.evaluate(() => document.querySelectorAll('.ov').forEach(o => o.remove()));
  await A.setInputFiles('#file', png);
  await A.waitForFunction(() => /does not allow other websites to upload files/.test((document.getElementById('toast') || {}).textContent || ''), null, { timeout: 90000 });
  ok(true, 'image upload fails fast with an honest explanation instead of retrying for minutes');
  state.blockCors = false;

  // ---- strict relay: cross-site POST/PUT are refused outright, only plain GET publishing is accepted ----
  state.refusePosts = true;
  const F = await newPage(await newCtx(), 'F'); await signup(F, 'drifter', 'sixth long passphrase'); await join(F, code);
  await F.fill('#inp', 'only GET works here'); await F.press('#inp', 'Enter');
  await A.waitForSelector('.m .x:has-text("only GET works here")', { timeout: 60000 });
  ok(true, 'text is delivered by plain GET publishing when the relay refuses cross-site POSTs');
  await F.waitForFunction(() => !document.querySelector('.m .h span.wn'), null, { timeout: 40000 });
  ok(await F.evaluate(() => getMode) === true && await F.evaluate(() => blindMode) === false, 'client remembers it must publish by GET');
  const tg = Date.now(); await F.fill('#inp', 'second one'); await F.press('#inp', 'Enter');
  await A.waitForSelector('.m .x:has-text("second one")', { timeout: 30000 });
  ok(Date.now() - tg < 20000, 'later messages go straight to GET (' + (Date.now() - tg) + ' ms)');
  await F.click('#top >> text=Relay'); await F.waitForSelector('.ov #testbtn'); await F.click('#testbtn');
  await F.waitForFunction(() => /Result:/.test((document.querySelector('.ov .testout') || {}).textContent || ''), null, { timeout: 60000 });
  const tr3 = await text(F, '.ov .testout');
  ok(/✗ 2\./.test(tr3) && /✗ 3\./.test(tr3) && /✓ 4\. Send by plain GET/.test(tr3) && /plain GET/.test(tr3.split('Result:')[1]), 'Test connection reports that plain GET works');
  await F.evaluate(() => document.querySelectorAll('.ov').forEach(o => o.remove()));
  await F.setInputFiles('#file', png);
  await F.waitForFunction(() => /does not allow other websites to upload files/.test((document.getElementById('toast') || {}).textContent || ''), null, { timeout: 90000 });
  ok(true, 'images explain the limitation instead of hanging');
  state.refusePosts = false;

  ok(!errs.length, 'no page errors' + (errs.length ? ': ' + JSON.stringify(errs) : ''));
  await B.screenshot({ path: path.join(os.tmpdir(), 'vathur-e2e-B.png') });
  console.log(`\n${pass} passed, ${fail} failed`);
  await b.close(); process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
