// 生成最小可用的 32x32 ICO 资源，用于 Tauri Windows 构建。
// 仅生成图标，不参与业务逻辑。
import { writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const out = resolve(process.argv[2] ?? 'src-tauri/icons/icon.ico');
mkdirSync(dirname(out), { recursive: true });

const width = 32;
const height = 32;
const xorSize = width * height * 4;
const andSize = ((width + 31) >> 5) * 4 * height;
const dibSize = 40 + xorSize + andSize;
const ico = Buffer.alloc(22 + dibSize);

// ICONDIR
ico.writeUInt16LE(0, 0);
ico.writeUInt16LE(1, 2);
ico.writeUInt16LE(1, 4);

// ICONDIRENTRY
ico[6] = width;
ico[7] = height;
ico[8] = 0;
ico[9] = 0;
ico.writeUInt16LE(1, 10);
ico.writeUInt16LE(32, 12);
ico.writeUInt32LE(dibSize, 14);
ico.writeUInt32LE(22, 18);

// BITMAPINFOHEADER
const dib = 22;
ico.writeUInt32LE(40, dib);
ico.writeInt32LE(width, dib + 4);
ico.writeInt32LE(height * 2, dib + 8);
ico.writeUInt16LE(1, dib + 12);
ico.writeUInt16LE(32, dib + 14);
ico.writeUInt32LE(0, dib + 16);
ico.writeUInt32LE(xorSize + andSize, dib + 20);

// 深蓝底 + 青色方块（BGRA）
for (let y = 0; y < height; y++) {
  for (let x = 0; x < width; x++) {
    const offset = dib + 40 + (y * width + x) * 4;
    const inside = x >= 6 && x < 26 && y >= 6 && y < 26;
    ico[offset] = inside ? 204 : 28;
    ico[offset + 1] = inside ? 156 : 20;
    ico[offset + 2] = inside ? 46 : 16;
    ico[offset + 3] = 255;
  }
}

writeFileSync(out, ico);
console.log(`generated ${out} (${ico.length} bytes)`);
