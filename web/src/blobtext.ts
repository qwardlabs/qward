// "Blob halftone" wordmark: the text is rasterised on a canvas, sampled on a grid, each cell becomes a dot
// sized by how much ink it covers, and a goo filter (blur + alpha threshold) melts neighbouring dots together.
// Drawn in currentColor, so it follows the theme.

const NS = "http://www.w3.org/2000/svg";
const FONT = '800 120px "Inter Tight", "Inter", system-ui, sans-serif';
let uid = 0;

export interface BlobDots {
  w: number;
  h: number;
  step: number;
  dots: [number, number, number][];
}

function noise(i: number, j: number) {
  const s = Math.sin(i * 127.1 + j * 311.7) * 43758.5453;
  return s - Math.floor(s);
}

/** Dot layout for `text`, in canvas pixels (cap height ≈ 88px). */
export function blobDots(text: string, step = 10): BlobDots {
  const c = document.createElement("canvas");
  const ctx = c.getContext("2d", { willReadFrequently: true })!;
  ctx.font = FONT;
  const tw = Math.ceil(ctx.measureText(text).width);
  const pad = step * 2;
  c.width = tw + pad * 2;
  c.height = 150 + pad * 2;
  ctx.font = FONT;
  ctx.textBaseline = "alphabetic";
  ctx.fillStyle = "#000";
  ctx.fillText(text, pad, pad + 112);
  const px = ctx.getImageData(0, 0, c.width, c.height).data;

  const dots: [number, number, number][] = [];
  let minX = Infinity;
  let minY = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  for (let j = 0; j * step < c.height; j++) {
    for (let i = 0; i * step < c.width; i++) {
      // coverage of a cell 1.6× the step, so edge cells get small "spill" dots
      const cx = i * step + step / 2;
      const cy = j * step + step / 2;
      const r0 = step * 0.6;
      let ink = 0;
      let n = 0;
      for (let y = Math.max(0, cy - r0); y < Math.min(c.height, cy + r0); y += 2) {
        for (let x = Math.max(0, cx - r0); x < Math.min(c.width, cx + r0); x += 2) {
          ink += px[(Math.floor(y) * c.width + Math.floor(x)) * 4 + 3];
          n++;
        }
      }
      const cov = n ? ink / n / 255 : 0;
      if (cov < 0.05) continue;
      const jitter = 0.82 + noise(i, j) * 0.36;
      const r = step * 0.5 * Math.sqrt(cov) * 0.95 * jitter;
      if (r < 0.9) continue;
      dots.push([cx, cy, r]);
      minX = Math.min(minX, cx - r);
      minY = Math.min(minY, cy - r);
      maxX = Math.max(maxX, cx + r);
      maxY = Math.max(maxY, cy + r);
    }
  }
  const m = step * 0.6;
  for (const d of dots) {
    d[0] -= minX - m;
    d[1] -= minY - m;
  }
  return { w: maxX - minX + m * 2, h: maxY - minY + m * 2, step, dots };
}

/** A <g> of dots with the goo filter applied; the filter is appended to `defs`. */
export function blobGroup(b: BlobDots, defs: Element) {
  const id = `goo${++uid}`;
  const f = document.createElementNS(NS, "filter");
  f.setAttribute("id", id);
  f.setAttribute("x", "-10%");
  f.setAttribute("y", "-10%");
  f.setAttribute("width", "120%");
  f.setAttribute("height", "120%");
  f.innerHTML = `<feGaussianBlur in="SourceGraphic" stdDeviation="${(b.step * 0.16).toFixed(2)}" result="b"/><feColorMatrix in="b" mode="matrix" values="1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 18 -8"/>`;
  defs.appendChild(f);
  const g = document.createElementNS(NS, "g");
  g.setAttribute("filter", `url(#${id})`);
  g.setAttribute("fill", "currentColor");
  g.innerHTML = b.dots.map(([x, y, r]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r.toFixed(2)}"/>`).join("");
  return g;
}

/** Replace the text of every `[data-blob]` element with a blob-halftone SVG (text kept for screen readers). */
export async function mountBlobText(root: ParentNode = document) {
  try {
    await document.fonts.load(FONT);
  } catch {
    /* fall back to whatever font is available */
  }
  for (const elt of root.querySelectorAll<HTMLElement>("[data-blob]")) {
    const text = elt.dataset.blob || elt.textContent?.trim() || "";
    if (!text) continue;
    const b = blobDots(text);
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${b.w.toFixed(1)} ${b.h.toFixed(1)}`);
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", "blob-word");
    const defs = document.createElementNS(NS, "defs");
    svg.append(defs, blobGroup(b, defs));
    const label = document.createElement("span");
    label.className = "sr-only";
    label.textContent = text;
    elt.replaceChildren(svg, label);
  }
}
