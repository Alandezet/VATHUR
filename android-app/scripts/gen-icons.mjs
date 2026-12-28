#!/usr/bin/env node
// Generates the adaptive launcher icon set: a plain monochrome white "V" on the dark
// VATHUR background (#0b0d10). Pure Node (zlib + manual PNG) — no image dependencies.
// Run with: npm run icons   (outputs are committed under android-app/android/app/src/main/res)
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const RES = path.join(here, '..', 'android', 'app', 'src', 'main', 'res');
const BG = [0x0b, 0x0d, 0x10, 255];      // matches --bg in vathur.html
const FG = [0xff, 0xff, 0xff, 255];      // monochrome V

// ---- tiny PNG writer (RGBA8) ----
const crcTable = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
const crc32 = buf => {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const chunk = (type, data) => {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])));
  return Buffer.concat([len, t, data, crc]);
};
function writePng(file, w, h, rgba) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0); ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; ihdr[9] = 6; ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;   // 8-bit RGBA
  const raw = Buffer.alloc((w * 4 + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (w * 4 + 1)] = 0;                                          // filter: none
    rgba.copy(raw, y * (w * 4 + 1) + 1, y * w * 4, (y + 1) * w * 4);
  }
  const png = Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, png);
  console.log('wrote', path.relative(process.cwd(), file), `${w}x${h}`);
}

// ---- drawing ----
const distToSeg = (px, py, ax, ay, bx, by) => {
  const dx = bx - ax, dy = by - ay;
  const t = Math.max(0, Math.min(1, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
};
// A "V": two thick strokes meeting at the bottom centre. Coordinates are unit (0..1).
function drawV(size, { x0, x1, yTop, yBot, half }) {
  const ss = 4;                                   // 4x supersampling for soft edges
  const out = Buffer.alloc(size * size * 4);
  const ax = x0 * size, ay = yTop * size, bx = x1 * size, by = yTop * size;
  const cx = ((x0 + x1) / 2) * size, cy = yBot * size;
  const hw = half * size;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let cov = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const px = x + (sx + 0.5) / ss, py = y + (sy + 0.5) / ss;
          const d = Math.min(distToSeg(px, py, ax, ay, cx, cy), distToSeg(px, py, bx, by, cx, cy));
          if (d <= hw) cov++;
        }
      }
      cov /= ss * ss;
      const i = (y * size + x) * 4;
      out[i] = FG[0]; out[i + 1] = FG[1]; out[i + 2] = FG[2]; out[i + 3] = Math.round(cov * 255);
    }
  }
  return out;
}
function composite(size, bg, v) {
  const out = Buffer.alloc(size * size * 4);
  for (let i = 0; i < size * size; i++) {
    const a = v[i * 4 + 3] / 255;
    out[i * 4] = Math.round(FG[0] * a + bg[0] * (1 - a));
    out[i * 4 + 1] = Math.round(FG[1] * a + bg[1] * (1 - a));
    out[i * 4 + 2] = Math.round(FG[2] * a + bg[2] * (1 - a));
    out[i * 4 + 3] = 255;
  }
  return out;
}

// legacy (pre-26) icons: V nearly full-bleed on the dark square
const legacyV = size => drawV(size, { x0: 0.20, x1: 0.80, yTop: 0.24, yBot: 0.78, half: 0.075 });
// adaptive foreground: V inside the central safe zone (66/108 of the canvas)
const adaptiveV = size => drawV(size, { x0: 0.30, x1: 0.70, yTop: 0.31, yBot: 0.71, half: 0.05 });

const densities = { mdpi: 1, hdpi: 1.5, xhdpi: 2, xxhdpi: 3, xxxhdpi: 4 };
for (const [name, scale] of Object.entries(densities)) {
  const legacy = Math.round(48 * scale);
  const adaptive = Math.round(108 * scale);
  const dir = path.join(RES, `mipmap-${name}`);
  const vLegacy = legacyV(legacy);
  writePng(path.join(dir, 'ic_launcher.png'), legacy, legacy, composite(legacy, BG, vLegacy));
  writePng(path.join(dir, 'ic_launcher_round.png'), legacy, legacy, composite(legacy, BG, vLegacy));
  const vAdaptive = adaptiveV(adaptive);
  writePng(path.join(dir, 'ic_launcher_foreground.png'), adaptive, adaptive, composite(adaptive, BG, vAdaptive));
  // monochrome layer for Android 13+ themed icons: the V mask alone, transparent elsewhere
  writePng(path.join(dir, 'ic_launcher_monochrome.png'), adaptive, adaptive, vAdaptive);
}
console.log('icons generated');
