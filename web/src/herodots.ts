// Hero mark as particles: an image (the logo) is rasterised, sampled on a grid, and every cell with ink becomes
// a small dot sized by how much ink it covers, so the shape stays exactly the same. Dots shimmer a little,
// are pushed away by the cursor and spring back, like the Quantum Safety Index figure. Drawn in --ink.
// <img data-raster="400" data-step="5"> sets the sampling size; without them the image's own size is used.

const REACH = 95; // image px
const PUSH = 34;

interface P {
  x: number; // home, image px
  y: number;
  r: number;
  ox: number;
  oy: number;
  vx: number;
  vy: number;
  ph: number;
}

export async function mountHeroDots(img: HTMLImageElement) {
  try {
    await img.decode();
  } catch {
    return; // keep the plain image
  }
  const raster = Number(img.dataset.raster) || 0;
  const ratio = (Number(img.getAttribute("height")) || img.naturalHeight) / (Number(img.getAttribute("width")) || img.naturalWidth);
  const IW = raster || img.naturalWidth;
  const IH = raster ? Math.round(raster * ratio) : img.naturalHeight;
  const STEP = Number(img.dataset.step) || 6; // image px per particle cell
  const src = document.createElement("canvas");
  src.width = IW;
  src.height = IH;
  const sctx = src.getContext("2d", { willReadFrequently: true })!;
  sctx.drawImage(img, 0, 0, IW, IH);
  const px = sctx.getImageData(0, 0, IW, IH).data;

  const pts: P[] = [];
  for (let y = 0; y < IH; y += STEP) {
    for (let x = 0; x < IW; x += STEP) {
      let ink = 0;
      let n = 0;
      for (let yy = y; yy < Math.min(IH, y + STEP); yy++) {
        for (let xx = x; xx < Math.min(IW, x + STEP); xx++) {
          const i = (yy * IW + xx) * 4;
          // ink = opacity × darkness (the image is dark ink on transparent)
          ink += (px[i + 3] / 255) * (1 - (px[i] + px[i + 1] + px[i + 2]) / 765);
          n++;
        }
      }
      const cov = ink / n;
      if (cov < 0.06) continue;
      pts.push({
        x: x + STEP / 2,
        y: y + STEP / 2,
        r: (STEP / 2) * Math.min(1, Math.sqrt(cov) * 1.08),
        ox: 0,
        oy: 0,
        vx: 0,
        vy: 0,
        ph: Math.random() * Math.PI * 2,
      });
    }
  }

  const canvas = document.createElement("canvas");
  canvas.className = "hero-dots";
  canvas.style.aspectRatio = `${IW} / ${IH}`;
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", img.getAttribute("aria-label") || "The Qward mark drawn in small particles");
  img.replaceWith(canvas);
  const ctx = canvas.getContext("2d")!;

  let cssW = 0;
  let scale = 1;
  let dpr = 1;
  const resize = () => {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    cssW = canvas.clientWidth;
    scale = cssW / IW;
    canvas.width = Math.round(cssW * dpr);
    canvas.height = Math.round(IH * scale * dpr);
    draw(performance.now(), true);
  };

  // pointer in image px, or null when it is away from the ring
  let pointer: { x: number; y: number } | null = null;
  window.addEventListener(
    "pointermove",
    (e) => {
      const r = canvas.getBoundingClientRect();
      const x = (e.clientX - r.left) / scale;
      const y = (e.clientY - r.top) / scale;
      pointer = x > -REACH && y > -REACH && x < IW + REACH && y < IH + REACH ? { x, y } : null;
    },
    { passive: true },
  );
  document.addEventListener("pointerleave", () => (pointer = null));

  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  function draw(t: number, force = false) {
    const ink = getComputedStyle(canvas).getPropertyValue("--ink").trim() || "#000";
    const s = t / 1000;
    ctx.setTransform(dpr * scale, 0, 0, dpr * scale, 0, 0);
    ctx.clearRect(0, 0, IW, IH);
    ctx.fillStyle = ink;
    ctx.beginPath();
    for (const p of pts) {
      if (!still && !force) {
        let tx = 0;
        let ty = 0;
        if (pointer) {
          const dx = p.x - pointer.x;
          const dy = p.y - pointer.y;
          const d = Math.hypot(dx, dy) || 1;
          if (d < REACH) {
            const f = (1 - d / REACH) ** 2 * PUSH;
            tx = (dx / d) * f;
            ty = (dy / d) * f;
          }
        }
        p.vx = (p.vx + (tx - p.ox) * 0.12) * 0.78;
        p.vy = (p.vy + (ty - p.oy) * 0.12) * 0.78;
        p.ox += p.vx;
        p.oy += p.vy;
      }
      const sh = still ? 0 : 0.7;
      const x = p.x + p.ox + Math.sin(s * 1.1 + p.ph) * sh;
      const y = p.y + p.oy + Math.cos(s * 0.9 + p.ph) * sh;
      ctx.moveTo(x + p.r, y);
      ctx.arc(x, y, p.r, 0, Math.PI * 2);
    }
    ctx.fill();
  }

  new ResizeObserver(resize).observe(canvas);
  resize();
  // redraw on theme change even when still
  new MutationObserver(() => draw(performance.now(), true)).observe(document.documentElement, {
    attributes: true,
    attributeFilter: ["data-theme"],
  });
  if (still) return;

  let visible = true;
  new IntersectionObserver(([e]) => (visible = e.isIntersecting)).observe(canvas);
  let last = 0;
  const loop = (t: number) => {
    requestAnimationFrame(loop);
    if (!visible || document.hidden || t - last < 33) return;
    last = t;
    draw(t);
  };
  requestAnimationFrame(loop);
}
