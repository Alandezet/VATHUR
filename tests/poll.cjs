// Live stream fails with HTTP 429 (EventSource then never retries): the app must fall back to gentle polling.
const { chromium } = require('playwright'); const path = require('path');
let fail = 0; const ok = (c, n) => { console.log((c ? 'PASS ' : 'FAIL ') + n); if (!c) fail++; };
(async () => {
  const b = await chromium.launch(); const ctx = await b.newContext(); const p = await ctx.newPage();
  const errs = []; p.on('pageerror', e => errs.push(e.message));
  let sseHits = 0, pollHits = [], payload = null, mode429 = false;
  await ctx.route(/^https:\/\/ntfy\.sh\//, r => {
    const u = new URL(r.request().url());
    if (u.pathname.endsWith('/sse')) { sseHits++; return r.fulfill({ status: 429, body: 'slow down', headers: { 'access-control-allow-origin': '*' } }); }
    if (u.pathname.endsWith('/json')) { pollHits.push(Date.now()); return r.fulfill({ status: mode429 ? 429 : 200, body: payload ? JSON.stringify({ id: 'abc123', event: 'message', message: payload }) + '\n' : '', headers: { 'access-control-allow-origin': '*' } }); }
    r.fulfill({ status: 200, body: '{}', headers: { 'access-control-allow-origin': '*' } });
  });
  await p.goto('file://' + path.join(__dirname, '..', 'vathur.html'));
  await p.fill('input[placeholder^="callsign"]', 'ghost'); await p.fill('input[placeholder="passphrase"]', 'correct horse battery'); await p.fill('input[placeholder="repeat passphrase"]', 'correct horse battery');
  await p.click('text=Create vault'); await p.waitForSelector('#app');
  const t0 = Date.now();
  await p.click('text=New room'); await p.fill('input[placeholder^="room name"]', 'r'); await p.click('button:has-text("Create")');
  await p.waitForSelector('.fp'); await p.evaluate(() => document.querySelectorAll('.ov').forEach(o => o.remove()));
  await p.waitForFunction(() => rooms[0] && rooms[0].polling, null, { timeout: 5000 });
  ok(sseHits === 1, 'HTTP 429 on the live stream: switched to polling at once (' + (Date.now() - t0) + ' ms, no EventSource retry storm)');
  payload = await p.evaluate(async () => { return seal(rooms[0], 'hello via polling', V.ident, Date.now()); });
  await p.waitForSelector('.m .x:has-text("hello via polling")', { timeout: 20000 });
  ok(true, 'message delivered through the polling fallback');
  mode429 = true; const n0 = pollHits.length; await p.waitForTimeout(30000);
  const hits = pollHits.slice(n0); const gaps = hits.slice(1).map((t, i) => Math.round((t - hits[i]) / 1000));
  ok(hits.length <= 2, 'backs off under HTTP 429: ' + hits.length + ' poll(s) in 30 s (was one every 3 s)');
  ok(!errs.length, 'no page errors'); await b.close(); process.exit(fail ? 1 : 0);
})();
