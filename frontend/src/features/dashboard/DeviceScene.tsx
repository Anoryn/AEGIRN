import { useEffect, useRef, type RefObject } from 'react';

/**
 * 防护中心主视觉：把本机表现为工业芯片节点，事件沿五条光纤流向信号通道。
 * 端口移植自 AEGIRN-Windows 原型（最新的.html）的 chip() / paint()，静态部分模块级生成一次。
 */

type Metal = readonly [string, string, string, string];

const METALS: readonly Metal[] = [
  ['m', '#656d75', '#242933', '#11151c'],
  ['wall', '#363b48', '#11141a', '#363c48'],
  ['green', '#efffc7', '#bffc6a', '#75b637'],
  ['back', '#809679', '#3a5148', '#1b2723'],
  ['glass', '#eefde9', '#707f78', '#26362c'],
  ['glassWall', '#707f78', '#364339', '#7e927b'],
  ['gwall', '#ddff90', '#72b530', '#b2fc43'],
];

function chipFace(d: number, r = 16): string {
  return `M${-d + r} ${-r * 0.56} L${-r} ${-d * 0.56 + r * 0.56} Q0 ${-d * 0.56} ${r} ${-d * 0.56 + r * 0.56}L${d - r} ${-r * 0.56}Q${d} 0 ${d - r} ${r * 0.56}L${r} ${d * 0.56 - r * 0.56}Q0 ${d * 0.56} ${-r} ${d * 0.56 - r * 0.56}L${-d + r} ${r * 0.56}Q${-d} 0 ${-d + r} ${-r * 0.56}Z`;
}

function chipSlab(state: { t: number }, y: number, d: number, fill: string, side: string, h: number, edge: string, alpha = 1, r = 16): string {
  let layers = '';
  for (let k = h; k > 0; k -= 1.2) {
    layers += `<use href="#f${state.t}" y="${k}" fill="url(#${side})" stroke="url(#${side})"/>`;
  }
  const out = `<g transform="translate(0 ${y})" opacity="${alpha}"><defs><path id="f${state.t}" d="${chipFace(d, r)}"/></defs>${layers}<use href="#f${state.t}" fill="url(#${fill})" stroke="${edge}" stroke-width="1.3"/></g>`;
  state.t += 1;
  return out;
}

function buildChipSvg(): string {
  const state = { t: 0 };
  const grad = METALS.map(([id, a, b, c]) => {
    const wall = id.toLowerCase().includes('wall');
    return `<linearGradient id="${id}" x1="0" y1="0" x2="${wall ? '1' : '0.7'}" y2="${wall ? '0' : '1'}"><stop stop-color="${a}"/><stop offset=".52" stop-color="${b}"/><stop offset="1" stop-color="${c}"/></linearGradient>`;
  }).join('');
  let etch = '';
  let pins = '';
  let dots = '';
  for (let j = -1; j <= 1; j += 2) {
    for (let a = 0; a < 18; a++) {
      const x = j * (17 + a * 6.9);
      const y = 259 - Math.abs(x) * 0.56;
      pins += `<path d="M${x} ${y}v7" stroke="${a % 4 === 1 ? '#d5d8ca' : '#878e91'}" stroke-width="2.8"/>`;
      etch += `<path d="M${x} ${y - 24}l${j * 20} -12v-30" fill="none" stroke="#ffffff34"/>`;
    }
    for (let l = 0; l < 5; l++) {
      dots += `<circle cx="${j * (23 + l * 8)}" cy="${204 - l * 4.48}" r="1.9" fill="${l < 3 ? '#c9ff7a' : '#57695b'}"/>`;
    }
  }
  let tiles = '';
  for (const [x, y] of [[0, -34], [-61, 0], [61, 0], [0, 34]]) {
    tiles += `<g transform="translate(${x} ${y + 84})">${chipSlab(state, 0, 57, 'green', 'gwall', 9, '#eeffbc', 1, 4)}<path d="${chipFace(54, 4)}" fill="none" stroke="#fff" stroke-opacity=".46" stroke-width=".8"/></g>`;
  }
  return `<svg viewBox="0 0 320 280" aria-hidden="true"><defs>${grad}<radialGradient id="bloom"><stop stop-color="#c2ff6f" stop-opacity=".4"/><stop offset="1" stop-color="#acff52" stop-opacity="0"/></radialGradient><filter id="glow" x="-40%" y="-60%" width="180%" height="220%"><feGaussianBlur stdDeviation="6"/></filter></defs><g transform="translate(160 0)"><ellipse rx="272" ry="198" cy="126" fill="url(#bloom)" opacity=".28"/><path d="${chipFace(159)}" transform="translate(0 196)" fill="#07090d" stroke="#626b6c" stroke-width="1.3"/>${chipSlab(state, 181, 160, 'm', 'wall', 15, '#858996')}${pins}<path d="${chipFace(139)}" transform="translate(0 180)" stroke="#0c0d0e" stroke-width="3" fill="#222429"/>${etch}<path d="${chipFace(129)}" transform="translate(0 178)" stroke="#d0ff6e" stroke-width="5" fill="none" filter="url(#glow)"/><path d="${chipFace(129)}" transform="translate(0 178)" stroke="#c6ff6d" stroke-width="1.6" fill="none"/>${chipSlab(state, 157, 147, 'm', 'wall', 11, '#929da3')}${chipSlab(state, 153, 140, 'back', 'gwall', 3, '#c7fb87')}${chipSlab(state, 135, 151, 'm', 'wall', 16, '#9fa5af')}${dots}<path d="${chipFace(138)}" transform="translate(0 135)" stroke="#778680" fill="#2b3534"/>${chipSlab(state, 115, 150, 'glass', 'glassWall', 12, '#d1e8c8', .76)}<path d="${chipFace(138)}" transform="translate(0 115)" stroke="#deffbc" fill="#243420" opacity=".68"/><g filter="url(#glow)"><path d="${chipFace(119)}" transform="translate(0 98)" fill="#a4ff23" opacity=".86"/></g>${tiles}</g></svg>`;
}

/** 静态芯片主视觉，内容不含任何动态数据，可安全注入。 */
export const CHIP_SVG = buildChipSvg();

export function ChipArt() {
  return <span aria-hidden="true" dangerouslySetInnerHTML={{ __html: CHIP_SVG }} />;
}

const DEFAULT_COLORS = ['#c1fa71', '#7bd7ff', '#5ee5c9', '#b4a1ff', '#ffa77f'];

/**
 * 五条光纤事件流画布。
 * @param canvasRef 画布元素（置于 hero 背景层）
 * @param channelRefs 五个信号通道按钮，用于测量流线终点
 * @param hot 高亮的通道下标；-1 表示无高亮
 * @param paused 暂停粒子动画（保留静态流线）
 */
export function useFiberScene(
  canvasRef: RefObject<HTMLCanvasElement | null>,
  channelRefs: RefObject<Array<HTMLElement | null>>,
  colors: string[],
  hot: number,
  paused: boolean,
) {
  const colorsRef = useRef(colors);
  colorsRef.current = colors;

  useEffect(() => {
    const canvasNode = canvasRef.current;
    if (!canvasNode) return;
    const canvas: HTMLCanvasElement = canvasNode;
    let anim = 0;
    let disposed = false;
    let staticBuf: HTMLCanvasElement | null = null;
    let routes: number[][][] = [];
    let w = 0;
    let h = 0;
    let start = 0;

    const ctx = () => canvas.getContext('2d');

    function field(c: CanvasRenderingContext2D, x: number, y: number, rad: number, col: string) {
      const g = c.createRadialGradient(x, y, 1, x, y, rad);
      g.addColorStop(0, col);
      g.addColorStop(1, 'transparent');
      c.fillStyle = g;
      c.fillRect(x - rad, y - rad, rad * 2, rad * 2);
    }

    /** 重绘静态层：背景光斑、轨道、星点与五条流线，并缓存到离屏画布。 */
    function paintStatic() {
      const c = ctx();
      if (!c) return false;
      let seed = 8776;
      const rand = () => {
        seed = (seed * 16807) % 2147483647;
        return seed / 2147483647;
      };
      const ratio = Math.min(window.devicePixelRatio || 1, 1.8);
      w = canvas.clientWidth;
      h = canvas.clientHeight;
      if (!w || !h) return false;
      canvas.width = Math.round(w * ratio);
      canvas.height = Math.round(h * ratio);
      c.setTransform(ratio, 0, 0, ratio, 0, 0);
      const box = canvas.getBoundingClientRect();
      const nodes = (channelRefs.current ?? [])
        .filter((s): s is HTMLElement => Boolean(s))
        .map((s) => {
          const r = s.getBoundingClientRect();
          return [r.left - box.left - 9, r.top - box.top + r.height / 2];
        });
      if (!nodes.length) return false;
      const X = 0.24 * w;
      const Y = 0.49 * h;
      field(c, X, Y, h * 0.55, '#aeff5810');
      c.lineWidth = 1;
      for (const r of [1, 1.17, 1.65]) {
        c.beginPath();
        if (r === 1) c.setLineDash([1, 6]);
        else c.setLineDash([5, 11]);
        c.ellipse(X, Y + 7, Math.min(0.18 * w, h * 0.64) * r, Math.min(0.18 * w, h * 0.64) * r * 0.56, 0, 0, 7);
        c.strokeStyle = r < 1.2 ? '#c0ddba31' : '#c0ddba15';
        c.stroke();
      }
      c.setLineDash([]);
      for (let i = 0; i < 85; i++) {
        const x = rand() * w * 0.68;
        const y = rand() * h;
        c.fillStyle = i % 7 ? '#ffffff3a' : '#c3fc7877';
        c.fillRect(x, y, 1.8, 1.8);
        if (i % 13 === 0) {
          c.fillRect(x - 3, y, 8, 1);
          c.fillRect(x, y - 3, 1, 8);
        }
      }
      routes = [];
      nodes.forEach(([u, v], i) => {
        const col = colorsRef.current[i] ?? DEFAULT_COLORS[i] ?? '#c1fa71';
        const dim = hot >= 0 && hot !== i;
        const L = u - X;
        const yy = Y + (i - 2) * h * 0.045;
        const paths: number[][] = [];
        for (let j = 0; j < 40; j++) {
          const n = rand() - 0.5;
          const d = h * (i - 2) * 0.014;
          const hair = j % 10 === 0 ? 1.9 : 1;
          const x1 = X + L * (0.36 + n * 0.46 * hair);
          const x2 = u - L * (0.28 + rand() * 0.14);
          const y1 = yy - d + n * h * 0.16 * hair;
          const y2 = v + (rand() - 0.5) * h * 0.065 * hair;
          const end = v + (rand() - 0.5) * 5;
          paths.push([X, yy + rand() * 18 - 9, x1, y1, x2, y2, u, end]);
        }
        paths.forEach((a, j) => {
          c.beginPath();
          c.moveTo(a[0], a[1]);
          c.bezierCurveTo(a[2], a[3], a[4], a[5], a[6], a[7]);
          c.strokeStyle = col;
          c.lineWidth = j === 1 ? 13 : j % 8 === 0 ? 1.35 : 0.68;
          c.globalAlpha = Math.min(1, (dim ? 0.12 : 1) * (j === 1 ? 0.045 : j % 8 === 0 ? 0.51 : rand() * 0.21 + 0.06));
          c.stroke();
        });
        c.globalAlpha = dim ? 0.15 : 1;
        field(c, u, v, 30, `${col}28`);
        c.fillStyle = col;
        c.beginPath();
        c.arc(u, v, 3, 0, 7);
        c.fill();
        c.globalAlpha = 1;
        routes.push(paths);
      });
      staticBuf = document.createElement('canvas');
      staticBuf.width = canvas.width;
      staticBuf.height = canvas.height;
      staticBuf.getContext('2d')?.drawImage(canvas, 0, 0);
      return true;
    }

    function frame(t: number) {
      if (disposed) return;
      const play = !paused && !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (t - start > 36 || !start) {
        start = t;
        const c = ctx();
        if (c && staticBuf) {
          c.setTransform(1, 0, 0, 1, 0, 0);
          c.clearRect(0, 0, canvas.width, canvas.height);
          c.drawImage(staticBuf, 0, 0);
          const ratio = Math.min(window.devicePixelRatio || 1, 1.8);
          c.setTransform(ratio, 0, 0, ratio, 0, 0);
          c.globalCompositeOperation = 'lighter';
          routes.forEach((arr, i) => {
            if (hot >= 0 && hot !== i) return;
            const col = colorsRef.current[i] ?? DEFAULT_COLORS[i] ?? '#c1fa71';
            for (let j = 0; j < 25; j++) {
              const a = arr[j];
              if (!a) continue;
              const p = (j * 0.618 + i * 0.214 + t * (0.000045 + (j % 7) * 0.000013)) % 1;
              const q = 1 - p;
              const bez = (k: number) =>
                q * q * q * a[k] + 3 * q * q * p * a[k + 2] + 3 * q * p * p * a[k + 4] + p * p * p * a[k + 6];
              const x = bez(0);
              const y = bez(1);
              c.fillStyle = col + (j % 4 === 0 ? 'fc' : '99');
              c.beginPath();
              c.arc(x, y, j % 4 === 0 ? 1.7 : 0.92, 0, 7);
              c.fill();
            }
          });
          c.globalCompositeOperation = 'source-over';
        }
      }
      if (play) anim = requestAnimationFrame(frame);
    }

    function repaint() {
      cancelAnimationFrame(anim);
      if (!paintStatic()) return;
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches || paused) return;
      start = 0;
      anim = requestAnimationFrame(frame);
    }

    repaint();
    if (typeof ResizeObserver === 'undefined') return () => { disposed = true; cancelAnimationFrame(anim); };
    const observer = new ResizeObserver(() => repaint());
    observer.observe(canvas);
    const onVisible = () => {
      if (document.visibilityState === 'visible') repaint();
      else cancelAnimationFrame(anim);
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      disposed = true;
      cancelAnimationFrame(anim);
      observer.disconnect();
      document.removeEventListener('visibilitychange', onVisible);
    };
    // hot / paused 变化时整体重绘（重建静态缓存并按需重启动画）。
  }, [canvasRef, channelRefs, hot, paused]);
}
