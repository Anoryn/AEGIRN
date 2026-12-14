// Generate a professional shield-themed icon for the AEGIRN desktop app.
// Outputs a multi-size ICO (for Tauri/Windows) and a PNG preview.
// Pure Node.js, no external dependencies.
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { deflateSync } from 'node:zlib';

const ICO_OUT = resolve(process.argv[2] ?? 'src-tauri/icons/icon.ico');
const PNG_PREVIEW = resolve(process.argv[3] ?? 'docs/icon-preview.png');
mkdirSync(dirname(ICO_OUT), { recursive: true });
mkdirSync(dirname(PNG_PREVIEW), { recursive: true });

const SHIELD_L = 0.20;
const SHIELD_R = 0.80;
const SHIELD_TOP = 0.12;
const SHIELD_SHOULDER = 0.52;
const SHIELD_BOTTOM = 0.90;

function insideShield(nx, ny) {
  if (ny < SHIELD_TOP || ny > SHIELD_BOTTOM) return false;
  if (ny <= SHIELD_SHOULDER) {
    const r = 0.10;
    if (ny < SHIELD_TOP + r) {
      const cx = nx < 0.5 ? SHIELD_L + r : SHIELD_R - r;
      const cy = SHIELD_TOP + r;
      const dx = nx - cx;
      const dy = ny - cy;
      if (dy < 0 && dx * dx + dy * dy > r * r) return false;
    }
    return nx >= SHIELD_L && nx <= SHIELD_R;
  }
  const t = (ny - SHIELD_SHOULDER) / (SHIELD_BOTTOM - SHIELD_SHOULDER);
  const l = SHIELD_L + (0.5 - SHIELD_L) * t;
  const r = SHIELD_R - (SHIELD_R - 0.5) * t;
  return nx >= l && nx <= r;
}

function pointSegDist(px, py, ax, ay, bx, by) {
  const dx = bx - ax;
  const dy = by - ay;
  const len2 = dx * dx + dy * dy;
  let t = len2 === 0 ? 0 : ((px - ax) * dx + (py - ay) * dy) / len2;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (ax + t * dx), py - (ay + t * dy));
}

function insideCheck(nx, ny) {
  const w = 0.045;
  const d1 = pointSegDist(nx, ny, 0.34, 0.50, 0.455, 0.615);
  const d2 = pointSegDist(nx, ny, 0.455, 0.615, 0.68, 0.37);
  return Math.min(d1, d2) < w;
}

function shade(nx, ny, size) {
  if (!insideShield(nx, ny)) return [0, 0, 0, 0];
  const step = 1 / size;
  let edge = false;
  for (const [ox, oy] of [[step, 0], [-step, 0], [0, step], [0, -step]]) {
    if (!insideShield(nx + ox, ny + oy)) { edge = true; break; }
  }
  if (edge) return [34, 211, 238, 255];
  if (insideCheck(nx, ny)) return [255, 255, 255, 255];
  const t = (ny - SHIELD_TOP) / (SHIELD_BOTTOM - SHIELD_TOP);
  const r = Math.round(30 + t * (14 - 30));
  const g = Math.round(64 + t * (165 - 64));
  const b = Math.round(175 + t * (222 - 175));
  return [r, g, b, 255];
}

function render(size) {
  const ss = 4;
  const px = new Uint8Array(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let R = 0, G = 0, B = 0, A = 0;
      for (let sy = 0; sy < ss; sy++) {
        for (let sx = 0; sx < ss; sx++) {
          const nx = (x + (sx + 0.5) / ss) / size;
          const ny = (y + (sy + 0.5) / ss) / size;
          const [r, g, b, a] = shade(nx, ny, size);
          R += r * a; G += g * a; B += b * a; A += a;
        }
      }
      const n = ss * ss;
      const i = (y * size + x) * 4;
      if (A === 0) {
        px[i] = px[i + 1] = px[i + 2] = px[i + 3] = 0;
      } else {
        px[i] = Math.round(R / A);
        px[i + 1] = Math.round(G / A);
        px[i + 2] = Math.round(B / A);
        px[i + 3] = Math.round(A / n);
      }
    }
  }
  return px;
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();
function crc32(buf) {
  let c = 0xffffffff;
  for (const b of buf) c = CRC_TABLE[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function chunk(type, data) {
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length);
  const t = Buffer.from(type, 'ascii');
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])));
  return Buffer.concat([len, t, data, crc]);
}
function writePNG(px, size, path) {
  const raw = Buffer.alloc(size * (size * 4 + 1));
  for (let y = 0; y < size; y++) {
    raw[y * (size * 4 + 1)] = 0;
    Buffer.from(px.buffer, y * size * 4, size * 4).copy(raw, y * (size * 4 + 1) + 1);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;
  const png = Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    chunk('IHDR', ihdr),
    chunk('IDAT', deflateSync(raw)),
    chunk('IEND', Buffer.alloc(0)),
  ]);
  writeFileSync(path, png);
}

function writeICO(sizes, path) {
  const images = sizes.map((s) => {
    const px = render(s);
    const maskRow = ((s + 31) >> 5) * 4;
    const dib = Buffer.alloc(40 + s * s * 4 + maskRow * s);
    dib.writeUInt32LE(40, 0);
    dib.writeInt32LE(s, 4);
    dib.writeInt32LE(s * 2, 8);
    dib.writeUInt16LE(1, 12);
    dib.writeUInt16LE(32, 14);
    dib.writeUInt32LE(0, 16);
    dib.writeUInt32LE(s * s * 4 + maskRow * s, 20);
    for (let row = 0; row < s; row++) {
      const srcRow = s - 1 - row;
      for (let col = 0; col < s; col++) {
        const si = (srcRow * s + col) * 4;
        const di = 40 + (row * s + col) * 4;
        dib[di] = px[si + 2];
        dib[di + 1] = px[si + 1];
        dib[di + 2] = px[si];
        dib[di + 3] = px[si + 3];
      }
    }
    return dib;
  });
  const header = Buffer.alloc(6 + 16 * images.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  let offset = header.length;
  images.forEach((img, i) => {
    const s = sizes[i];
    const o = 6 + 16 * i;
    header[o] = s >= 256 ? 0 : s;
    header[o + 1] = s >= 256 ? 0 : s;
    header[o + 2] = 0;
    header[o + 3] = 0;
    header.writeUInt16LE(1, o + 4);
    header.writeUInt16LE(32, o + 6);
    header.writeUInt32LE(img.length, o + 8);
    header.writeUInt32LE(offset, o + 12);
    offset += img.length;
  });
  writeFileSync(path, Buffer.concat([header, ...images]));
}

const SIZES = [16, 24, 32, 48, 64, 128, 256];
writeICO(SIZES, ICO_OUT);
writePNG(render(256), 256, PNG_PREVIEW);
console.log(`generated ${ICO_OUT}`);
console.log(`generated ${PNG_PREVIEW}`);
