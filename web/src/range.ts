// "Exposure range" figure: an ordered dot lattice (keys hidden behind hashes) that breaks apart into a loose
// network to the right (public keys on-chain, breakable once large quantum computers exist).
// Pure SVG, deterministic (seeded), drawn in currentColor so it follows the theme. Chaotic dots drift slowly.

import { blobDots, blobGroup } from "./blobtext";

const NS = "http://www.w3.org/2000/svg";
const W = 1200;
const H = 560;
const X0 = 95;
const X1 = 1100;
const ROWS = 9;
const COLS = 78;
const BAND_TOP = 228;
const ROW_GAP = 12.5;
const AXIS_Y = 392;
const BRACKET_Y = 462;

/** Score ticks along the range (u = 0 … 1 from left to right). */
const TICKS: [number, string][] = [
  [0.07, "PQ"],
  [0.19, "0"],
  [0.32, "20"],
  [0.48, "45"],
  [0.79, "73"],
  [0.92, "100"],
];
const EXPOSED_FROM = 0.48;
const QDAY_AT = 0.79;

const xAt = (u: number) => X0 + u * (X1 - X0);

function rng(seed: number) {
  return () => {
    seed |= 0;
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const smooth = (a: number, b: number, x: number) => {
  const t = Math.max(0, Math.min(1, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

function el<K extends keyof SVGElementTagNameMap>(name: K, attrs: Record<string, string | number>, parent?: Element) {
  const e = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  parent?.appendChild(e);
  return e;
}

function text(parent: Element, x: number, y: number, s: string, cls = "", anchor = "start") {
  const t = el("text", { x, y, class: cls, "text-anchor": anchor }, parent);
  t.textContent = s;
  return t;
}

function arrowLine(g: Element, x1: number, x2: number, y: number) {
  el("line", { x1, y1: y, x2, y2: y, class: "ln" }, g);
  el("path", { d: `M${x1 + 8} ${y - 4.5} L${x1} ${y} L${x1 + 8} ${y + 4.5}`, class: "ln" }, g);
  el("path", { d: `M${x2 - 8} ${y - 4.5} L${x2} ${y} L${x2 - 8} ${y + 4.5}`, class: "ln" }, g);
}

interface Dot {
  node: SVGCircleElement;
  x: number;
  y: number;
  amp: number;
  phase: number;
  speed: number;
}

export function mountRange(svg: SVGSVGElement) {
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.replaceChildren();
  const r = rng(4663);

  // ------------------------------------------------------------------ labels
  const lab = el("g", {}, svg);
  text(lab, X0, 88, "QSI:  RANGE", "lab");
  text(lab, X0, 110, "Quantum Safety Index", "lab dim");
  // vertical blob-halftone wordmark, drawn once the display font is ready
  const defs = el("defs", {}, svg);
  void document.fonts
    .load('800 120px "Inter Tight"')
    .catch(() => undefined)
    .then(() => {
      const b = blobDots("QWARD", 10);
      const k = 46 / b.h; // ~46 viewBox units tall before rotation
      const g = blobGroup(b, defs);
      g.setAttribute("transform", `translate(${X1 + 70} 52) rotate(90) scale(${k.toFixed(3)})`);
      lab.appendChild(g);
    });

  // ------------------------------------------------------------------ ticks and axes
  const axes = el("g", {}, svg);
  for (const [u, s] of TICKS) {
    const x = xAt(u);
    text(axes, x, 184, s, "tick", "middle");
    const down = u >= EXPOSED_FROM && (u === EXPOSED_FROM || u === 0.92) ? BRACKET_Y : AXIS_Y;
    el("line", { x1: x, y1: 196, x2: x, y2: down, class: "dash" }, axes);
  }
  arrowLine(axes, X0, X1 + 8, AXIS_Y);
  arrowLine(axes, xAt(EXPOSED_FROM), xAt(0.92), BRACKET_Y);
  text(axes, xAt(0.92) + 14, BRACKET_Y + 5, "Q", "lab");
  // the Q-day ring
  const cx = xAt(QDAY_AT);
  const cy = BAND_TOP + ((ROWS - 1) * ROW_GAP) / 2;
  el("circle", { cx, cy, r: 82, class: "ring" }, axes);
  text(axes, cx + 62, cy - 78, "Q-DAY", "tiny");

  // ------------------------------------------------------------------ dots
  const links = el("g", { class: "links" }, svg);
  const dotsG = el("g", {}, svg);
  const dots: Dot[] = [];
  for (let c = 0; c < COLS; c++) {
    const u = c / (COLS - 1);
    const d = smooth(0.44, 1, u);
    for (let row = 0; row < ROWS; row++) {
      if (r() < d * 0.42) continue; // the lattice thins out as it breaks
      let x = xAt(u);
      let y = BAND_TOP + row * ROW_GAP;
      x += (r() - 0.5) * d * 30;
      y += (r() - 0.5) * d * (40 + d * 30);
      let rad = 4.3;
      // left: woven pattern inside the ordered lattice
      if (u < 0.27 && ((c + row) % 6 === 0 || (c - row + 90) % 6 === 0)) rad = 2.6;
      if (d > 0) rad = 4.3 - d * 1.2 + (r() - 0.5) * 2.2 * d;
      const hollow = u > 0.84 && r() < 0.45;
      const node = el("circle", { cx: x, cy: y, r: Math.max(1.6, hollow ? rad * 0.6 : rad), class: hollow ? "dot hollow" : "dot" }, dotsG);
      dots.push({ node, x, y, amp: d * 3.2, phase: r() * Math.PI * 2, speed: 0.4 + r() * 0.7 });
    }
  }
  // a few stray dots past the end of the range
  for (let i = 0; i < 9; i++) {
    const x = X1 - 10 + r() * 22;
    const y = BAND_TOP - 20 + r() * (ROWS * ROW_GAP + 40);
    const node = el("circle", { cx: x, cy: y, r: 2.2, class: "dot hollow" }, dotsG);
    dots.push({ node, x, y, amp: 3.5, phase: r() * 6.28, speed: 0.5 + r() * 0.6 });
  }

  // network lines between nearby dots in the broken part
  const loose = dots.filter((p) => p.amp > 0.6);
  const pairs: [Dot, Dot, SVGLineElement][] = [];
  for (const a of loose) {
    const near = loose
      .filter((b) => b !== a)
      .map((b) => [b, Math.hypot(a.x - b.x, a.y - b.y)] as const)
      .filter(([, dist]) => dist < 36)
      .sort((p, q) => p[1] - q[1])
      .slice(0, 2);
    for (const [b] of near) {
      if (pairs.some(([p, q]) => (p === b && q === a) || (p === a && q === b))) continue;
      pairs.push([a, b, el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: "link" }, links)]);
    }
  }

  // ------------------------------------------------------------------ bottom captions
  const foot = el("g", {}, svg);
  text(foot, X0, 518, "YOUR WALLET", "lab");
  text(foot, X0, 540, "secp256k1 · Ed25519 · Schnorr", "lab dim");
  arrowLine(foot, 318, 868, 518);
  text(foot, 890, 518, "( TYPE 01 )", "lab");
  text(foot, 890, 540, "Public key on-chain · score 45 → 100", "lab dim");

  // ------------------------------------------------------------------ motion: slow drift + cursor
  // Every dot is pushed away from the pointer and springs back to its place when it leaves.
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  const REACH = 110; // viewBox units
  const PUSH = 46;
  const state = new Map<Dot, { ox: number; oy: number; vx: number; vy: number; x: number; y: number }>();
  for (const p of dots) state.set(p, { ox: 0, oy: 0, vx: 0, vy: 0, x: p.x, y: p.y });

  let pointer: { x: number; y: number } | null = null;
  const toSvg = (e: PointerEvent) => {
    const m = svg.getScreenCTM();
    if (!m) return null;
    const pt = new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse());
    return { x: pt.x, y: pt.y };
  };
  svg.addEventListener("pointermove", (e) => (pointer = toSvg(e)));
  svg.addEventListener("pointerleave", () => (pointer = null));

  let visible = false;
  new IntersectionObserver(([e]) => (visible = e.isIntersecting)).observe(svg);

  const frame = (t: number) => {
    requestAnimationFrame(frame);
    if (!visible || document.hidden) return;
    const s = t / 1000;
    for (const p of dots) {
      const st = state.get(p)!;
      // target offset from the pointer: push outwards, stronger when closer
      let tx = 0;
      let ty = 0;
      if (pointer) {
        const dx = p.x - pointer.x;
        const dy = p.y - pointer.y;
        const dist = Math.hypot(dx, dy) || 1;
        if (dist < REACH) {
          const f = (1 - dist / REACH) ** 2 * PUSH;
          tx = (dx / dist) * f;
          ty = (dy / dist) * f;
        }
      }
      // damped spring toward the target, so dots wobble a little as they settle
      st.vx = (st.vx + (tx - st.ox) * 0.12) * 0.78;
      st.vy = (st.vy + (ty - st.oy) * 0.12) * 0.78;
      st.ox += st.vx;
      st.oy += st.vy;
      const drift = p.amp > 0.05;
      const x = p.x + st.ox + (drift ? Math.sin(s * p.speed + p.phase) * p.amp : 0);
      const y = p.y + st.oy + (drift ? Math.cos(s * p.speed * 0.8 + p.phase) * p.amp : 0);
      if (Math.abs(x - st.x) < 0.05 && Math.abs(y - st.y) < 0.05) continue;
      st.x = x;
      st.y = y;
      p.node.setAttribute("cx", x.toFixed(1));
      p.node.setAttribute("cy", y.toFixed(1));
    }
    for (const [a, b, ln] of pairs) {
      const sa = state.get(a)!;
      const sb = state.get(b)!;
      ln.setAttribute("x1", sa.x.toFixed(1));
      ln.setAttribute("y1", sa.y.toFixed(1));
      ln.setAttribute("x2", sb.x.toFixed(1));
      ln.setAttribute("y2", sb.y.toFixed(1));
    }
  };
  requestAnimationFrame(frame);
}
