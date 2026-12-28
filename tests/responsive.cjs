// Responsive layout checks for vathur.html across device sizes.
// For each viewport: no horizontal page scroll, the message input sits inside the
// visible viewport, open modals fit inside the viewport, phone drawer / tablet
// two-column behaviour, 44 px tap targets, and 130% / 200% font scaling.
// Screenshots are saved to test-artifacts/responsive/ (uploaded as a CI artifact).
// Usage: node tests/responsive.cjs
const { chromium } = require('playwright');
const path = require('path');
const fs = require('fs');

const FILE = 'file://' + path.join(__dirname, '..', 'vathur.html');
const SHOTS = path.join(__dirname, '..', 'test-artifacts', 'responsive');
const VIEWPORTS = [
  [320, 568],    // small phone
  [360, 640],    // common phone
  [390, 844],    // iPhone-ish
  [412, 915],    // large phone
  [600, 960],    // small tablet (< 700 px → one column)
  [800, 1280],   // tablet portrait (two columns)
  [1280, 800],   // tablet/landscape (two columns)
  [844, 390],    // landscape phone
];

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };

(async () => {
  fs.mkdirSync(SHOTS, { recursive: true });
  const browser = await chromium.launch();

  for (const [w, h] of VIEWPORTS) {
    const name = `${w}x${h}`;
    const phone = w < 700;
    const ctx = await browser.newContext({ viewport: { width: w, height: h } });
    // keep the page off the real network: answer every relay request locally
    await ctx.route(/^https:\/\/ntfy\.sh\//, route => {
      const url = new URL(route.request().url());
      if (url.pathname.endsWith('/sse')) {
        return route.fulfill({ status: 200, headers: { 'content-type': 'text/event-stream', 'access-control-allow-origin': '*' }, body: 'data: {"event":"open"}\n\n' });
      }
      return route.fulfill({ status: 200, headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' }, body: '{}' });
    });
    const page = await ctx.newPage();

    const noHScroll = async label => {
      const d = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, iw: window.innerWidth }));
      ok(d.sw <= d.iw + 1, `${name}: no horizontal page scroll${label ? ' (' + label + ')' : ''} [${d.sw} <= ${d.iw}]`);
    };
    const inputVisible = async label => {
      const r = await page.evaluate(() => {
        const el = document.getElementById('inp'); const b = el && el.getBoundingClientRect();
        return b ? { top: b.top, bottom: b.bottom, left: b.left, right: b.right, h: b.height, ih: innerHeight, iw: innerWidth } : null;
      });
      ok(!!r && r.top >= -1 && r.bottom <= r.ih + 1 && r.left >= -1 && r.right <= r.iw + 1,
        `${name}: message input inside the visible viewport${label ? ' (' + label + ')' : ''}`);
      ok(!!r && r.h >= 43.5, `${name}: message input at least 44 px tall${label ? ' (' + label + ')' : ''}`);
    };
    const modalFits = async label => {
      const c = await page.evaluate(() => {
        const el = document.querySelector('.ov .card'); const b = el && el.getBoundingClientRect();
        return b ? { top: b.top, bottom: b.bottom, left: b.left, right: b.right, ih: innerHeight, iw: innerWidth } : null;
      });
      ok(!!c && c.top >= -1 && c.bottom <= c.ih + 1 && c.left >= -1 && c.right <= c.iw + 1,
        `${name}: open modal fits inside the viewport${label ? ' (' + label + ')' : ''}`);
      await noHScroll('modal open: ' + label);
      // close the modal and make sure the phone drawer does not linger on top of #top
      await page.evaluate(() => {
        document.querySelectorAll('.ov').forEach(o => o.remove());
        const side = document.getElementById('side'); if (side) side.classList.remove('open');
      });
    };
    const openDrawer = async () => {
      await page.click('#menu');
      await page.waitForFunction(() => document.getElementById('side').classList.contains('open'));
    };

    await page.goto(FILE);

    // viewport meta as required
    const meta = await page.evaluate(() => (document.querySelector('meta[name="viewport"]') || {}).content || '');
    if (w === 320 && h === 568) ok(/viewport-fit=cover/.test(meta), 'viewport meta includes viewport-fit=cover');
    await noHScroll('lock screen');

    // sign up
    await page.fill('input[placeholder^="callsign"]', 'vike');
    await page.fill('input[placeholder="passphrase"]', 'correct horse battery');
    await page.fill('input[placeholder="repeat passphrase"]', 'correct horse battery');
    await page.click('text=Create vault');
    await page.waitForSelector('#app');

    // create a room (the room buttons live in the side panel — open the drawer on phones)
    if (phone) await openDrawer();
    await page.click('text=New room');
    await page.fill('input[placeholder^="room name"]', 'r');
    await page.click('button:has-text("Create")');
    await page.waitForSelector('.fp');                    // invite dialog with the long code
    await modalFits('invite');
    if (phone) ok(!(await page.evaluate(() => document.getElementById('side').classList.contains('open'))),
      `${name}: selecting a room closes the drawer (chat is the screen)`);

    // main app
    await noHScroll('app');
    await inputVisible('app');

    // tap targets in the composer and top bar
    const taps = await page.evaluate(() => {
      const out = [];
      for (const sel of ['#att', '#comp button.primary', '#menu', '#top button']) {
        document.querySelectorAll(sel).forEach(el => {
          const b = el.getBoundingClientRect();
          if (b.width > 0 && b.height > 0) out.push({ sel, w: b.width, h: b.height });
        });
      }
      return out;
    });
    ok(taps.length > 0 && taps.every(t => t.w >= 43.5 && t.h >= 43.5),
      `${name}: visible buttons are at least 44x44 (${taps.map(t => `${t.sel}:${Math.round(t.w)}x${Math.round(t.h)}`).join(' ')})`);

    // phone: drawer pattern — opens over the chat and closes again
    if (phone) {
      await openDrawer();
      await page.waitForFunction(() => {          // wait for the slide-in transition to finish
        const b = document.getElementById('side').getBoundingClientRect();
        return b.x >= -1;
      });
      const side = await page.evaluate(() => {
        const b = document.getElementById('side').getBoundingClientRect();
        return { x: b.x, w: b.width, vw: innerWidth };
      });
      ok(side.x >= -1 && side.w > 100 && side.x + side.w <= side.vw + 1, `${name}: room list drawer slides fully on screen`);
      await page.click('#rooms .room');
      await page.waitForFunction(() => !document.getElementById('side').classList.contains('open'));
      ok(true, `${name}: tapping a room returns to the chat`);
    } else {
      const side = await page.evaluate(() => {
        const b = document.getElementById('side').getBoundingClientRect();
        return { x: b.x };
      });
      ok(side.x >= -1, `${name}: two columns — room list visible next to the chat`);
      ok(!(await page.isVisible('#menu')), `${name}: no menu button on wide screens`);
    }

    // modals: Settings, Relay, Invite all fit
    if (phone) await openDrawer();
    await page.click('footer >> text=Settings');
    await page.waitForSelector('.ov');
    await page.click('button:has-text("Report a problem")');
    await page.waitForSelector('.reportbox');
    await page.waitForFunction(() => {
      const b = document.querySelector('.reportbox');
      return b && b.textContent.includes('VATHUR problem report');
    });
    ok(/VATHUR problem report/.test(await page.textContent('.reportbox')), `${name}: report dialog builds in the browser with no exceptions`);
    ok(/Read it before sharing/.test(await page.textContent('.reportbox')), `${name}: report dialog shows the no-secrets warning line`);
    await modalFits('report');
    await page.click('#top >> text=Relay');
    await page.waitForSelector('.ov');
    await modalFits('relay');
    await page.click('#top >> text=Invite');
    await page.waitForSelector('.ov');
    await modalFits('invite dialog');

    await page.screenshot({ path: path.join(SHOTS, `${name}.png`) });

    // font scaling: 130% then 200% — nothing may be cut off
    for (const scale of ['130%', '200%']) {
      await page.evaluate(s => { document.documentElement.style.fontSize = s; }, scale);
      await noHScroll(`font ${scale}`);
      await inputVisible(`font ${scale}`);
      if (phone) await openDrawer();
      await page.click('footer >> text=Settings');
      await page.waitForSelector('.ov');
      await modalFits(`settings, font ${scale}`);
      await page.evaluate(() => { document.documentElement.style.fontSize = ''; });
    }
    if (w === 320 && h === 568) await page.screenshot({ path: path.join(SHOTS, `${name}-font200-before-reset.png`) });

    await ctx.close();
    console.log(`-- ${name} done`);
  }

  await browser.close();
  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error(e); process.exit(1); });
