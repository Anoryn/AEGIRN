/** 原型（最新的.html）图标路径表与渲染组件，逐项移植。 */

const PATHS: Record<string, string> = {
  home: 'M3 10 12 3l9 7v11h-7v-7h-4v7H3z',
  bell: 'M4 17h16l-2-4V9a6 6 0 1 0-12 0v4z M10 21h4',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  box: 'm3 7 9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5M12 12v10M7.5 4.5l9 5',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3M12 15v2',
  gear: 'M10 2h4l.6 2.5 2.3 1.3 2.5-.6 2 3.5L19.5 11v2l1.9 2.3-2 3.5-2.5-.6-2.3 1.3L14 22h-4l-.6-2.5-2.3-1.3-2.5.6-2-3.5 2-2.3v-2L2.6 8.7l2-3.5 2.5.6 2.3-1.3z M15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0',
  pc: 'M3 4h18v13H3zM12 17v3m-4 0h8',
  tune: 'M3 7h6m4 0h8M3 17h10m4 0h4M9 4h4v6H9zM13 14h4v6h-4z',
  file: 'M5 2h9l5 5v15H5zM14 2v6h5M9 13h6m-6 4h4',
  net: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2c-6 5-6 15 0 20 6-5 6-15 0-20',
  cpu: 'M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3',
  shield: 'M12 2q4 3 9 3v6q0 7-9 11-9-4-9-11V5q5 0 9-3M8 12l3 3 5-6',
  right: 'm9 5 7 7-7 7',
  down: 'm6 9 6 6 6-6',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  up: 'M12 20V4M6 10l6-6 6 6',
  x: 'M6 6l12 12M6 18 18 6',
  layers: 'm2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  data: 'M4 6a8 3 0 1 0 16 0 8 3 0 1 0-16 0M4 6v12a8 3 0 0 0 16 0V6M4 12a8 3 0 0 0 16 0',
  alert: 'M12 3 2 21h20zM12 9v5m0 3v.2',
  search: 'M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0M16 16l6 6',
  min: 'M2 12h20',
  restore: 'M3 7h14v14H3zM7 7V3h14v14h-4',
  vault: 'M3 5h18v16H3zM2 2h20v5H2zM9 12h6',
  trust: 'M12 2q4 3 9 3v6q0 7-9 11-9-4-9-11V5q5 0 9-3M8 12h8m-4-4v8',
  tree: 'M3 3h7v6H3zM14 15h7v6h-7zM6 9v9h8M14 3h7v6h-7zM10 6h4',
  dns: 'M4 4h16v6H4zM4 14h16v6H4zM7 7h.1M7 17h.1M11 7h5m-5 10h5',
  play: 'M6 4v16l14-8z',
  pause: 'M8 4v16M16 4v16',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M12 6v6l4 2',
  add: 'M4 12h16M12 4v16',
  check: 'm4 13 5 5L20 6',
  stop: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0M5 5l14 14',
  back: 'm10 5-7 7 7 7M3 12h18',
  trash: 'M3 6h18m-15 0 1 15h10l1-15M9 6V3h6v3M10 10v7m4-7v7',
  undo: 'm8 5-5 5 5 5M3 10h12a5 5 0 0 1 0 10h-4',
  spark: 'm12 2 3 7 7 3-7 3-3 7-3-7-7-3 7-3z',
};

export type IconName = keyof typeof PATHS | string;

export function Icon({ name, size = 18, color = 'currentColor' }: {
  name: IconName;
  size?: number;
  color?: string;
}) {
  const stroke = name === 'min' || name === 'restore' ? 1.6 : 1.75;
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke={color}
      strokeWidth={stroke}
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={PATHS[name] ?? ''} />
    </svg>
  );
}

/** 原型品牌标志（cap 左侧）。 */
export function BrandMark() {
  return (
    <svg viewBox="0 0 38 34" aria-hidden="true">
      <path fill="#c4fb75" d="M0 31 16 3h7L7 31zM13 31l7-12 3 6h5L20 11l4-7 14 27z" />
    </svg>
  );
}
