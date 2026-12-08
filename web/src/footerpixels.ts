// Footer landscape with a pixel effect: the dithered penguin image is drawn on a canvas in square blocks.
// Blocks near the cursor scatter outward with a little glitch jitter and spring back when it leaves.
// Only the blocks that are moving are redrawn on top of the image, so the effect stays cheap.

const SRC = "/art/footer.png";
const CELL = 5; // image px per pixel block
const REACH = 70; // image px
const PUSH = 26;
const BG = "#0b0b0c";

interface Block {
  ox: number;
  oy: number;
  vx: number;
  vy: number;
}

export function mountFooterPixels(footer: HTMLElement) {
  const img = new Image();
  img.src = SRC;
  img.decode().then(() => start(footer, img), () => undefined);
}

function start(footer: HTMLElement, img: HTMLImageElement) {
  const IW = img.naturalWidth;
  const IH = img.naturalHeight;
  const COLS = Math.ceil(IW / CELL);
  const ROWS = Math.ceil(IH / CELL);

  const canvas = document.createElement("canvas");
  canvas.className = "foot-pixels";
  canvas.setAttribute("aria-hidden", "true");
  footer.appendChild(canvas);
  footer.classList.add("has-pixels");
  const ctx = canvas.getContext("2d")!;

  let scale = 1;
  let dpr = 1;
  const resize = () => {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    const w = canvas.clientWidth;
    scale = w / IW;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(IH * scale * dpr);
    paint();
  };

  const active = new Map<number, Block>(); // block index → spring state
  let pointer: { x: number; y: number } | null = null;

  function paint() {
    ctx.setTransform(dpr * scale, 0, 0, dpr * scale, 0, 0);
    ctx.imageSmoothingEnabled = false;
    ctx.drawImage(img, 0, 0);
    if (!active.size) return;
    // erase the home of every moving block, then draw the blocks at their offsets
    ctx.fillStyle = BG;
    for (const [k] of active) {
      const c = k % COLS;
      const r = (k / COLS) | 0;
      ctx.fillRect(c * CELL, r * CELL, CELL, CELL);
    }
    for (const [k, b] of active) {
      const c = k % COLS;
      const r = (k / COLS) | 0;
      const x = Math.round(c * CELL + b.ox);
      const y = Math.round(r * CELL + b.oy);
      ctx.drawImage(img, c * CELL, r * CELL, CELL, CELL, x, y, CELL, CELL);
    }
  }

  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  new ResizeObserver(resize).observe(canvas);
  resize();
  if (still) return;

  canvas.addEventListener("pointermove", (e) => {
    const r = canvas.getBoundingClientRect();
    pointer = { x: (e.clientX - r.left) / scale, y: (e.clientY - r.top) / scale };
  });
  canvas.addEventListener("pointerleave", () => (pointer = null));

  let visible = false;
  new IntersectionObserver(([e]) => (visible = e.isIntersecting)).observe(canvas);

  let last = 0;
  const loop = (t: number) => {
    requestAnimationFrame(loop);
    if (!visible || document.hidden || t - last < 33) return;
    last = t;
    if (!pointer && !active.size) return;

    // wake the blocks under the cursor
    if (pointer) {
      const c0 = Math.max(0, Math.floor((pointer.x - REACH) / CELL));
      const c1 = Math.min(COLS - 1, Math.floor((pointer.x + REACH) / CELL));
      const r0 = Math.max(0, Math.floor((pointer.y - REACH) / CELL));
      const r1 = Math.min(ROWS - 1, Math.floor((pointer.y + REACH) / CELL));
      for (let r = r0; r <= r1; r++) {
        for (let c = c0; c <= c1; c++) {
          const k = r * COLS + c;
          if (!active.has(k)) active.set(k, { ox: 0, oy: 0, vx: 0, vy: 0 });
        }
      }
    }

    for (const [k, b] of active) {
      const cx = (k % COLS) * CELL + CELL / 2;
      const cy = ((k / COLS) | 0) * CELL + CELL / 2;
      let tx = 0;
      let ty = 0;
      if (pointer) {
        const dx = cx - pointer.x;
        const dy = cy - pointer.y;
        const d = Math.hypot(dx, dy) || 1;
        if (d < REACH) {
          const f = (1 - d / REACH) ** 2 * PUSH;
          // push outward, snapped to the pixel grid, plus a little glitch jitter
          tx = Math.round(((dx / d) * f) / 2) * 2 + (Math.random() - 0.5) * f * 0.25;
          ty = Math.round(((dy / d) * f) / 2) * 2 + (Math.random() - 0.5) * f * 0.25;
        }
      }
      b.vx = (b.vx + (tx - b.ox) * 0.14) * 0.74;
      b.vy = (b.vy + (ty - b.oy) * 0.14) * 0.74;
      b.ox += b.vx;
      b.oy += b.vy;
      if (!pointer || tx === 0) {
        if (Math.abs(b.ox) < 0.3 && Math.abs(b.oy) < 0.3 && Math.abs(b.vx) < 0.2 && Math.abs(b.vy) < 0.2) active.delete(k);
      }
    }
    paint();
  };
  requestAnimationFrame(loop);
}
