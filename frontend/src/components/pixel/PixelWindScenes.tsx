import { useEffect, useRef, type RefObject } from "react";
import type { PointerFieldState } from "./Motion3D";

interface CoverBox {
  dx: number;
  dy: number;
  dw: number;
  dh: number;
}

interface RipZone {
  u0: number;
  u1: number;
  v0: number;
  v1: number;
  ampPx: number;
  freqV: number;
  speed: number;
  stepPx: number;
  /** Keep left/right edge displacement zeroed next to solid subjects (laptop/notebook/trunk). */
  taperLeft?: number;
  taperRight?: number;
  /** Optional diagonal cutoff where v0 rises with u (for sloped paths/hills). */
  topSlope?: (u: number) => number;
}

interface BladeSeed {
  u: number;
  v: number;
  hNorm: number;
  thickMult: number;
  phase: number;
  bright: boolean;
  flowerColor?: string;
}

interface ParticleSeed {
  u0: number;
  v0: number;
  speedU: number;
  driftV: number;
  bobAmp: number;
  phase: number;
  color: string;
  sizeUnits: number;
  isStreak?: boolean;
}

const HERO_ZONES: RipZone[] = [
  // Left & center-left park meadow slope (tapering smoothly before the laptop at u=0.45)
  {
    u0: 0.0,
    u1: 0.448,
    v0: 0.72,
    v1: 1.0,
    ampPx: 4.5,
    freqV: 22,
    speed: 2.35,
    stepPx: 3,
    taperRight: 0.065,
    topSlope: (u) => 0.75 - Math.min(0.08, u * 0.2),
  },
  // Front-center dark grass below the laptop & notebook
  {
    u0: 0.34,
    u1: 0.87,
    v0: 0.905,
    v1: 1.0,
    ampPx: 5.0,
    freqV: 26,
    speed: 2.5,
    stepPx: 3,
    taperLeft: 0.05,
    taperRight: 0.04,
  },
  // Wildflower sunlit patch right of laptop, left of tree trunk
  {
    u0: 0.755,
    u1: 0.875,
    v0: 0.56,
    v1: 0.75,
    ampPx: 3.5,
    freqV: 20,
    speed: 2.2,
    stepPx: 3,
    taperLeft: 0.025,
    taperRight: 0.025,
  },
  // Bottom-right foreground tall grass tufts
  {
    u0: 0.84,
    u1: 1.0,
    v0: 0.86,
    v1: 1.0,
    ampPx: 5.5,
    freqV: 24,
    speed: 2.45,
    stepPx: 3,
    taperLeft: 0.03,
  },
  // Overhanging oak canopy leaves (excluding heavy right tree trunk at u > 0.9)
  {
    u0: 0.42,
    u1: 0.89,
    v0: 0.0,
    v1: 0.37,
    ampPx: 2.8,
    freqV: 16,
    speed: 1.9,
    stepPx: 3,
    taperLeft: 0.04,
    taperRight: 0.05,
  },
  // Left background tree crown
  {
    u0: 0.0,
    u1: 0.11,
    v0: 0.26,
    v1: 0.55,
    ampPx: 2.4,
    freqV: 18,
    speed: 2.0,
    stepPx: 3,
    taperRight: 0.03,
  },
];

const SUNFLOWER_ZONES: RipZone[] = [
  // Lower meadow horizon and lush foreground daisies
  {
    u0: 0.0,
    u1: 1.0,
    v0: 0.785,
    v1: 1.0,
    ampPx: 4.2,
    freqV: 24,
    speed: 2.25,
    stepPx: 3,
  },
  // Background right sunflowers swaying softly
  {
    u0: 0.60,
    u1: 0.98,
    v0: 0.43,
    v1: 0.75,
    ampPx: 2.5,
    freqV: 12,
    speed: 1.7,
    stepPx: 2,
    taperLeft: 0.04,
    taperRight: 0.02,
  },
];

function seeded(index: number): number {
  const x = Math.sin(index * 12.9898 + 78.233) * 43758.5453;
  return x - Math.floor(x);
}

function createHeroBlades(): BladeSeed[] {
  const out: BladeSeed[] = [];
  const zones: { uMin: number; uMax: number; vMin: number; vMax: number; count: number; hMin: number; hMax: number; bright: boolean; flowers?: boolean }[] = [
    // Left sunlit hill slopes
    { uMin: 0.02, uMax: 0.44, vMin: 0.74, vMax: 0.87, count: 34, hMin: 0.032, hMax: 0.054, bright: true },
    // Left foreground clover & grass rim
    { uMin: 0.01, uMax: 0.45, vMin: 0.88, vMax: 0.995, count: 44, hMin: 0.042, hMax: 0.072, bright: false, flowers: true },
    // Center foreground beneath laptop & notebook
    { uMin: 0.46, uMax: 0.84, vMin: 0.92, vMax: 0.995, count: 28, hMin: 0.038, hMax: 0.068, bright: false },
    // Mid-right wildflower sunlit hill behind notebook
    { uMin: 0.76, uMax: 0.86, vMin: 0.59, vMax: 0.73, count: 14, hMin: 0.028, hMax: 0.045, bright: true, flowers: true },
    // Right foreground deep grass blades under notebook & oak roots
    { uMin: 0.85, uMax: 0.99, vMin: 0.87, vMax: 0.995, count: 22, hMin: 0.045, hMax: 0.078, bright: false },
  ];

  let idx = 1;
  for (const z of zones) {
    for (let i = 0; i < z.count; i++) {
      const r1 = seeded(idx++);
      const r2 = seeded(idx++);
      const r3 = seeded(idx++);
      const r4 = seeded(idx++);
      const flowerRoll = seeded(idx++);
      let flowerColor: string | undefined;
      if (z.flowers && flowerRoll > 0.87) {
        flowerColor = flowerRoll > 0.95 ? "#f54c46" : flowerRoll > 0.91 ? "#ffd83b" : "#fffcf0";
      }
      out.push({
        u: z.uMin + r1 * (z.uMax - z.uMin),
        v: z.vMin + r2 * (z.vMax - z.vMin),
        hNorm: z.hMin + r3 * (z.hMax - z.hMin),
        thickMult: r4 > 0.6 ? 2 : 1,
        phase: r1 * 6.28 + r2 * 2.4,
        bright: z.bright || r4 > 0.55,
        flowerColor,
      });
    }
  }
  return out;
}

function createSunflowerBlades(): BladeSeed[] {
  const out: BladeSeed[] = [];
  let idx = 401;
  for (let i = 0; i < 40; i++) {
    const r1 = seeded(idx++);
    const r2 = seeded(idx++);
    const r3 = seeded(idx++);
    const r4 = seeded(idx++);
    out.push({
      u: 0.02 + r1 * 0.96,
      v: 0.81 + r2 * 0.185,
      hNorm: 0.045 + r3 * 0.065,
      thickMult: r4 > 0.55 ? 2 : 1,
      phase: r1 * 5.4,
      bright: r4 > 0.45,
      flowerColor: r3 > 0.85 ? "#ffffff" : undefined,
    });
  }
  return out;
}

function createHeroParticles(): ParticleSeed[] {
  const out: ParticleSeed[] = [];
  let idx = 801;
  // Drifting sunlit pollen motes & oak leaves
  for (let i = 0; i < 20; i++) {
    const r1 = seeded(idx++);
    const r2 = seeded(idx++);
    const r3 = seeded(idx++);
    const isLeaf = i % 4 === 0;
    out.push({
      u0: r1,
      v0: isLeaf ? 0.18 + r2 * 0.48 : 0.46 + r2 * 0.46,
      speedU: (isLeaf ? 0.042 : 0.055) + r3 * 0.035,
      driftV: isLeaf ? 0.022 : -0.008,
      bobAmp: isLeaf ? 0.014 : 0.009,
      phase: r2 * 6.28,
      color: isLeaf ? (i % 8 === 0 ? "#4ca82a" : "#7ee038") : "#f9ffcf",
      sizeUnits: isLeaf ? 2 : 1,
    });
  }
  // Subtle pixel wind gust streaks over meadow & sky
  for (let i = 0; i < 5; i++) {
    const r1 = seeded(idx++);
    const r2 = seeded(idx++);
    out.push({
      u0: r1,
      v0: 0.58 + r2 * 0.3,
      speedU: 0.14 + r1 * 0.05,
      driftV: -0.004,
      bobAmp: 0.006,
      phase: i * 1.4,
      color: "rgba(255, 255, 240, 0.34)",
      sizeUnits: 1,
      isStreak: true,
    });
  }
  return out;
}

function createSunflowerParticles(): ParticleSeed[] {
  const out: ParticleSeed[] = [];
  let idx = 950;
  for (let i = 0; i < 12; i++) {
    const r1 = seeded(idx++);
    const r2 = seeded(idx++);
    const r3 = seeded(idx++);
    out.push({
      u0: r1,
      v0: 0.18 + r2 * 0.65,
      speedU: 0.045 + r3 * 0.035,
      driftV: -0.006,
      bobAmp: 0.012,
      phase: r2 * 6.28,
      color: i % 3 === 0 ? "#ffe570" : "#ffffff",
      sizeUnits: 1,
    });
  }
  return out;
}

const HERO_BLADES = createHeroBlades();
const HERO_PARTICLES = createHeroParticles();
const SUNFLOWER_BLADES = createSunflowerBlades();
const SUNFLOWER_PARTICLES = createSunflowerParticles();

/** Compute the exact draw box matching CSS `background-size: cover` + alignY (`1` = bottom, `0.5` = center). */
function computeCoverBox(
  imgW: number,
  imgH: number,
  boxW: number,
  boxH: number,
  alignY: number,
  panNormX = 0,
  panNormY = 0,
  overscan = 1.022
): CoverBox {
  const imgRatio = imgW / imgH;
  const boxRatio = boxW / boxH;
  let dx = 0;
  let dy = 0;
  let dw = boxW;
  let dh = boxH;

  if (boxRatio > imgRatio) {
    dw = boxW * overscan;
    dh = dw / imgRatio;
    dx = (boxW - dw) * 0.5;
    dy = (boxH - dh) * alignY;
  } else {
    dh = boxH * overscan;
    dw = dh * imgRatio;
    dx = (boxW - dw) * 0.5;
    dy = (boxH - dh) * alignY;
  }

  const maxSlackX = Math.max(0, (dw - boxW) * 0.48);
  const maxSlackY = Math.max(0, (dh - boxH) * 0.42);
  return {
    dx: dx + panNormX * maxSlackX,
    dy: dy + panNormY * maxSlackY,
    dw,
    dh,
  };
}

/** Additional localized cursor wind impulse when hovering across meadow blades. */
function cursorGustAt(u: number, v: number, ptr?: PointerFieldState): number {
  if (!ptr || ptr.strength <= 0.01) return 0;
  const du = u - ptr.u;
  const dv = (v - ptr.v) * 0.65;
  const distSq = du * du + dv * dv;
  if (distSq > 0.048) return 0;
  const falloff = (1 - distSq / 0.048) * ptr.strength;
  // Push blades away from cursor center + follow sweep horizontal velocity
  const partBias = du >= 0 ? 0.55 : -0.55;
  return falloff * (partBias + ptr.vx * 0.9);
}

/** Compound natural gust field traveling predominantly left-to-right across the meadow. */
function gustAt(u: number, t: number): number {
  const primary = Math.sin(t * 2.15 - u * 4.4);
  const gust = Math.sin(t * 0.95 - u * 2.1 + 1.1);
  const harmonic = Math.sin(t * 4.1 - u * 7.6) * 0.28;
  // Wind mostly blows rightward (+offset) in rolling crests with brief spring-back pauses
  return Math.max(-0.18, (primary * 0.58 + gust * 0.42 + harmonic) * 0.65 + 0.35);
}

function smoothEnvelope(u: number, u0: number, u1: number, taperL: number, taperR: number): number {
  let e = 1;
  if (taperL > 0 && u < u0 + taperL) e = Math.min(e, Math.max(0, (u - u0) / taperL));
  if (taperR > 0 && u > u1 - taperR) e = Math.min(e, Math.max(0, (u1 - u) / taperR));
  return e;
}

/** Draw clipped horizontal slices shifted in quantized pixel steps so the raster foliage ripples seamlessly. */
function renderClippedRipples(
  ctx: CanvasRenderingContext2D,
  img: HTMLImageElement,
  cover: CoverBox,
  zones: RipZone[],
  t: number
) {
  const imgW = img.naturalWidth;
  const imgH = img.naturalHeight;
  const stripImgH = 4;

  for (const z of zones) {
    const yStartPx = Math.floor(z.v0 * imgH);
    const yEndPx = Math.ceil(z.v1 * imgH);

    // Sub-divide horizontally only if left/right tapering protects a neighboring crisp object (e.g. laptop)
    const segCount = z.taperLeft || z.taperRight ? 12 : 1;
    const uSpan = z.u1 - z.u0;

    for (let s = 0; s < segCount; s++) {
      const segU0 = z.u0 + (uSpan * s) / segCount;
      const segU1 = z.u0 + (uSpan * (s + 1)) / segCount;
      const uMid = (segU0 + segU1) * 0.5;
      const hEnv = smoothEnvelope(uMid, z.u0, z.u1, z.taperLeft ?? 0, z.taperRight ?? 0);
      if (hEnv <= 0.05) continue;

      const effectiveV0 = z.topSlope ? Math.max(z.v0, z.topSlope(uMid)) : z.v0;
      const segYStart = Math.max(yStartPx, Math.floor(effectiveV0 * imgH));

      const sx = segU0 * imgW;
      const sw = (segU1 - segU0) * imgW;
      const dx = cover.dx + segU0 * cover.dw;
      const dw = (segU1 - segU0) * cover.dw;

      const scaleX = cover.dw / imgW;
      const scaleY = cover.dh / imgH;

      for (let sy = segYStart; sy < yEndPx; sy += stripImgH) {
        const sh = Math.min(stripImgH, yEndPx - sy);
        const vNorm = sy / imgH;
        const vProgress = Math.min(1, Math.max(0, (vNorm - effectiveV0) / Math.max(0.05, z.v1 - effectiveV0)));
        // Taper top edge to 0 displacement so there is never a hard seam at horizon/path boundaries
        const vEnv = Math.min(1, vProgress * 3.2);
        const rawWave = gustAt(uMid + vNorm * 0.14, t * (z.speed / 2.25)) + Math.sin(t * 2.8 + vNorm * z.freqV) * 0.25;
        const shiftPx = Math.round((rawWave * z.ampPx * hEnv * vEnv) / z.stepPx) * z.stepPx;
        if (shiftPx === 0) continue;

        const dy = cover.dy + sy * scaleY;
        const dh = sh * scaleY + 0.5; // +0.5 subpixel bleed prevention
        ctx.drawImage(img, sx, sy, sw, sh, dx + shiftPx * scaleX, dy, dw, dh);
      }
    }
  }
}

/** Draw an individual pixel-art grass blade anchored at (rootX, rootY), bending smoothly in grid steps. */
function drawPixelBlade(
  ctx: CanvasRenderingContext2D,
  rootX: number,
  rootY: number,
  heightPx: number,
  pxSize: number,
  widthMult: number,
  bendPx: number,
  bright: boolean,
  flowerColor?: string
) {
  const steps = Math.max(4, Math.round(heightPx / pxSize));
  const darkCol = bright ? "#3b9615" : "#164d13";
  const midCol = bright ? "#7ad422" : "#2c800e";
  const tipCol = bright ? "#bbf249" : "#67c225";

  for (let s = 0; s < steps; s++) {
    const f = s / steps;
    const curve = f * f * bendPx;
    const x = Math.round((rootX + curve) / pxSize) * pxSize;
    const y = Math.round((rootY - s * pxSize) / pxSize) * pxSize;
    const baseW = f < 0.45 ? pxSize * widthMult * 1.25 : pxSize * Math.max(1, widthMult * 0.85);

    ctx.fillStyle = f < 0.35 ? darkCol : f < 0.78 ? midCol : tipCol;
    ctx.fillRect(x, y, Math.ceil(baseW), pxSize);
  }

  if (flowerColor) {
    const tipX = Math.round((rootX + bendPx) / pxSize) * pxSize;
    const tipY = Math.round((rootY - steps * pxSize) / pxSize) * pxSize;
    ctx.fillStyle = flowerColor;
    ctx.fillRect(tipX - pxSize, tipY - pxSize, pxSize * 2, pxSize * 2);
  }
}

function drawWindParticles(
  ctx: CanvasRenderingContext2D,
  cover: CoverBox,
  particles: ParticleSeed[],
  pxSize: number,
  t: number
) {
  for (const p of particles) {
    const prog = (p.u0 + t * p.speedU) % 1.08;
    const u = prog - 0.04;
    const v = p.v0 + Math.sin(t * 2.2 + p.phase) * p.bobAmp + prog * p.driftV * 2.2;
    const x = Math.round((cover.dx + u * cover.dw) / pxSize) * pxSize;
    const y = Math.round((cover.dy + v * cover.dh) / pxSize) * pxSize;

    ctx.fillStyle = p.color;
    if (p.isStreak) {
      // Crisp stepped wind gust curl (horizontal pixel dash + slight lifted tail)
      const len = pxSize * 12;
      ctx.fillRect(x, y, len, pxSize);
      ctx.fillRect(x - pxSize * 4, y + pxSize, pxSize * 5, pxSize);
    } else if (p.sizeUnits >= 2) {
      // Tumbling 2-step pixel oak leaf
      const flip = Math.sin(t * 4.5 + p.phase) > 0;
      ctx.fillRect(x, y, pxSize * 2, pxSize);
      ctx.fillRect(x + (flip ? pxSize : -pxSize), y + pxSize, pxSize * 2, pxSize);
    } else {
      ctx.fillRect(x, y, pxSize, pxSize);
    }
  }
}

/** Shared IntersectionObserver + prefers-reduced-motion RAF driver for pixel-art wind canvases. */
function usePixelWindLoop(
  canvasRef: RefObject<HTMLCanvasElement | null>,
  src: string,
  renderFrame: (ctx: CanvasRenderingContext2D, img: HTMLImageElement, w: number, h: number, tSec: number) => void
) {
  const frameRef = useRef(renderFrame);
  frameRef.current = renderFrame;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d", { alpha: false });
    if (!ctx) return;

    const img = new Image();
    img.src = src;

    let rafId = 0;
    let visible = true;
    let disposed = false;
    let cssW = 0;
    let cssH = 0;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const startMs = performance.now();

    const syncSize = () => {
      const rect = canvas.getBoundingClientRect();
      // Keep canvas bounded for crisp pixel scaling and light per-frame work
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      const nextW = Math.max(1, Math.round(rect.width * dpr));
      const nextH = Math.max(1, Math.round(rect.height * dpr));
      if (canvas.width !== nextW || canvas.height !== nextH) {
        canvas.width = nextW;
        canvas.height = nextH;
      }
      cssW = nextW;
      cssH = nextH;
    };

    const drawOnce = (nowMs: number) => {
      if (!img.complete || img.naturalWidth === 0 || cssW <= 0 || cssH <= 0) return;
      ctx.imageSmoothingEnabled = false;
      frameRef.current(ctx, img, cssW, cssH, reduced ? 0 : (nowMs - startMs) * 0.001);
    };

    const tick = (nowMs: number) => {
      if (disposed) return;
      if (visible && !document.hidden) {
        drawOnce(nowMs);
      }
      if (!reduced) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const startLoop = () => {
      syncSize();
      drawOnce(performance.now());
      if (!reduced && !rafId) {
        rafId = window.requestAnimationFrame(tick);
      }
    };

    const ro = new ResizeObserver(() => {
      syncSize();
      drawOnce(performance.now());
    });
    ro.observe(canvas);

    const io = new IntersectionObserver(
      (entries) => {
        visible = entries[0]?.isIntersecting ?? true;
      },
      { threshold: 0.02 }
    );
    io.observe(canvas);

    if (img.complete) {
      startLoop();
    } else {
      img.onload = startLoop;
    }

    return () => {
      disposed = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      ro.disconnect();
      io.disconnect();
    };
  }, [canvasRef, src]);
}

/**
 * Animated full-bleed hero pixel meadow canvas with 2.5D hover depth parallax.
 * Keeps the hero laptop, notebook, tree trunk, and sky rock-solid while swaying
 * meadow hills, tall grass blades, overhanging leaves, breeze wisps, and cursor gusts.
 */
export function HeroMeadowCanvas({
  src,
  pointerRef,
}: {
  src: string;
  pointerRef?: RefObject<PointerFieldState>;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  usePixelWindLoop(ref, src, (ctx, img, w, h, t) => {
    const ptr = pointerRef?.current;
    const panX = ptr ? (0.5 - ptr.u) * ptr.strength * 0.95 : 0;
    const panY = ptr ? (0.5 - ptr.v) * ptr.strength * 0.85 : 0;
    const cover = computeCoverBox(img.naturalWidth, img.naturalHeight, w, h, 1, panX, panY, 1.028);
    ctx.drawImage(img, cover.dx, cover.dy, cover.dw, cover.dh);

    if (t > 0) {
      // 1. Travel rolling wind wave ripples across meadow slopes, tall tufts, and canopy leaves
      renderClippedRipples(ctx, img, cover, HERO_ZONES, t);

      // 2. Foreground depth shift: anchored blades & leaves parallax further than background horizon
      const fgShiftX = ptr ? (0.5 - ptr.u) * ptr.strength * (cover.dw * 0.011) : 0;
      const fgShiftY = ptr ? (0.5 - ptr.v) * ptr.strength * (cover.dh * 0.008) : 0;

      // 3. Crisp pixel-grid grass blades reacting to ambient gusts + pointer breeze
      const px = Math.max(2, Math.round(cover.dw / 380));
      for (const b of HERO_BLADES) {
        const rx = cover.dx + b.u * cover.dw + fgShiftX;
        const ry = cover.dy + b.v * cover.dh + fgShiftY;
        if (ry < -20 || ry > h + 24 || rx < -20 || rx > w + 20) continue;

        const breeze = gustAt(b.u, t) + Math.sin(t * 3.3 + b.phase) * 0.25 + cursorGustAt(b.u, b.v, ptr);
        const height = b.hNorm * cover.dh;
        const bend = breeze * height * 0.58;
        drawPixelBlade(ctx, rx, ry, height, px, b.thickMult, bend, b.bright, b.flowerColor);
      }

      // 4. Passing breeze highlights & drifting oak leaves / sunlit pollen motes in front depth plane
      const particleBox: CoverBox = {
        dx: cover.dx + fgShiftX * 1.4,
        dy: cover.dy + fgShiftY * 1.4,
        dw: cover.dw,
        dh: cover.dh,
      };
      drawWindParticles(ctx, particleBox, HERO_PARTICLES, px, t);
    }
  });

  return <canvas ref={ref} className="lp-wind-canvas" aria-hidden="true" />;
}

/**
 * Animated footer sunflower pixel scene with 2.5D pointer parallax & cursor grass breeze.
 */
export function SunflowerWindCanvas({
  src,
  pointerRef,
}: {
  src: string;
  pointerRef?: RefObject<PointerFieldState>;
}) {
  const ref = useRef<HTMLCanvasElement | null>(null);

  usePixelWindLoop(ref, src, (ctx, img, w, h, t) => {
    const ptr = pointerRef?.current;
    const panX = ptr ? (0.5 - ptr.u) * ptr.strength * 0.9 : 0;
    const panY = ptr ? (0.5 - ptr.v) * ptr.strength * 0.9 : 0;
    const cover = computeCoverBox(img.naturalWidth, img.naturalHeight, w, h, 0.5, panX, panY, 1.036);
    ctx.drawImage(img, cover.dx, cover.dy, cover.dw, cover.dh);

    if (t > 0) {
      renderClippedRipples(ctx, img, cover, SUNFLOWER_ZONES, t);

      const fgShiftX = ptr ? (0.5 - ptr.u) * ptr.strength * (cover.dw * 0.015) : 0;
      const fgShiftY = ptr ? (0.5 - ptr.v) * ptr.strength * (cover.dh * 0.012) : 0;

      const px = Math.max(2, Math.round(cover.dw / 180));
      for (const b of SUNFLOWER_BLADES) {
        const rx = cover.dx + b.u * cover.dw + fgShiftX;
        const ry = cover.dy + b.v * cover.dh + fgShiftY;
        const breeze = gustAt(b.u, t * 0.92) + Math.sin(t * 3.1 + b.phase) * 0.22 + cursorGustAt(b.u, b.v, ptr);
        const height = b.hNorm * cover.dh;
        drawPixelBlade(ctx, rx, ry, height, px, b.thickMult, breeze * height * 0.55, b.bright, b.flowerColor);
      }

      // Translucent rapid wing-beat shimmer over the bumblebee perched on the large sunflower
      const wingPhase = Math.sin(t * (ptr && ptr.strength > 0.2 ? 48 : 38)) > 0;
      const bx = Math.round((cover.dx + 0.485 * cover.dw) / px) * px;
      const by = Math.round((cover.dy + (wingPhase ? 0.372 : 0.382) * cover.dh) / px) * px;
      ctx.fillStyle = wingPhase ? "rgba(245, 252, 255, 0.55)" : "rgba(205, 238, 255, 0.4)";
      ctx.fillRect(bx - px * 2, by, px * 4, px * 2);
      ctx.fillRect(bx + px, by - px, px * 3, px * 2);

      const particleBox: CoverBox = {
        dx: cover.dx + fgShiftX * 1.4,
        dy: cover.dy + fgShiftY * 1.4,
        dw: cover.dw,
        dh: cover.dh,
      };
      drawWindParticles(ctx, particleBox, SUNFLOWER_PARTICLES, px, t);
    }
  });

  return <canvas ref={ref} className="lp-wind-canvas" aria-hidden="true" />;
}
