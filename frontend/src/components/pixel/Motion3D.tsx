import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type HTMLAttributes,
  type ReactNode,
  type RefObject,
} from "react";

export interface PointerFieldState {
  /** Normalized cursor horizontal coordinate [0..1] over the target region. */
  u: number;
  /** Normalized cursor vertical coordinate [0..1] over the target region. */
  v: number;
  /** Signed horizontal sweep velocity [-1..1] for interactive wind gusts. */
  vx: number;
  /** Interaction strength [0..1], smoothly easing in on hover and out on leave. */
  strength: number;
}

function prefersReducedMotion(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function supportsHoverPointer(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(hover: hover) and (pointer: fine)").matches;
}

/**
 * Tracks smoothed normalized pointer coordinates across an element without triggering React re-renders.
 * Updates CSS variables `--px`, `--py` (`-1..1`) and `--gx`, `--gy` (`0%..100%`) plus an optional mutable ref.
 */
export function useSmoothPointerField(
  targetRef: RefObject<HTMLElement | null>,
  outRef?: RefObject<PointerFieldState>,
  maxShiftPx = 1
) {
  useEffect(() => {
    const el = targetRef.current;
    if (!el || prefersReducedMotion() || !supportsHoverPointer()) return;

    let targetU = 0.5;
    let targetV = 0.5;
    let curU = 0.5;
    let curV = 0.5;
    let lastU = 0.5;
    let curStrength = 0;
    let targetStrength = 0;
    let curVx = 0;
    let rafId = 0;

    const applyVars = () => {
      const nx = (curU - 0.5) * 2;
      const ny = (curV - 0.5) * 2;
      el.style.setProperty("--px", (nx * curStrength * maxShiftPx).toFixed(4));
      el.style.setProperty("--py", (ny * curStrength * maxShiftPx).toFixed(4));
      el.style.setProperty("--gx", `${(curU * 100).toFixed(1)}%`);
      el.style.setProperty("--gy", `${(curV * 100).toFixed(1)}%`);
      el.style.setProperty("--hover-on", curStrength.toFixed(3));

      if (outRef?.current) {
        outRef.current.u = curU;
        outRef.current.v = curV;
        outRef.current.vx = curVx;
        outRef.current.strength = curStrength;
      }
    };

    const step = () => {
      curU += (targetU - curU) * 0.14;
      curV += (targetV - curV) * 0.14;
      curStrength += (targetStrength - curStrength) * 0.12;
      const rawVx = (curU - lastU) * 32;
      curVx += (Math.max(-1.2, Math.min(1.2, rawVx)) - curVx) * 0.25;
      lastU = curU;

      applyVars();

      const moving =
        Math.abs(targetU - curU) > 0.001 ||
        Math.abs(targetV - curV) > 0.001 ||
        Math.abs(targetStrength - curStrength) > 0.005 ||
        Math.abs(curVx) > 0.01;
      if (moving) {
        rafId = window.requestAnimationFrame(step);
      } else {
        rafId = 0;
      }
    };

    const ensureLoop = () => {
      if (!rafId) rafId = window.requestAnimationFrame(step);
    };

    const onMove = (e: PointerEvent) => {
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return;
      targetU = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
      targetV = Math.min(1, Math.max(0, (e.clientY - rect.top) / rect.height));
      targetStrength = 1;
      ensureLoop();
    };

    const onLeave = () => {
      targetStrength = 0;
      targetU = 0.5;
      targetV = 0.5;
      ensureLoop();
    };

    applyVars();
    el.addEventListener("pointermove", onMove, { passive: true });
    el.addEventListener("pointerleave", onLeave, { passive: true });
    return () => {
      if (rafId) window.cancelAnimationFrame(rafId);
      el.removeEventListener("pointermove", onMove);
      el.removeEventListener("pointerleave", onLeave);
    };
  }, [targetRef, outRef, maxShiftPx]);
}

interface TiltSurfaceProps extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
  maxTiltDeg?: number;
  perspectivePx?: number;
  glare?: boolean;
  scaleHover?: number;
  pointerRef?: RefObject<PointerFieldState>;
}

/**
 * Tactile 3D tilt container that responds smoothly to pointer hovering via GPU CSS variables
 * while leaving internal z-layers cleanly preserved (`transform-style: preserve-3d`).
 */
export function TiltSurface({
  children,
  className = "",
  maxTiltDeg = 4,
  perspectivePx = 1200,
  glare = true,
  scaleHover = 1.01,
  pointerRef,
  style,
  ...rest
}: TiltSurfaceProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  useSmoothPointerField(ref, pointerRef);

  const mergedStyle = {
    "--m3d-max": `${maxTiltDeg}deg`,
    "--m3d-persp": `${perspectivePx}px`,
    "--m3d-scale": String(scaleHover),
    ...style,
  } as CSSProperties;

  return (
    <div ref={ref} className={`m3d-surface ${className}`.trim()} style={mergedStyle} {...rest}>
      {glare && <span className="m3d-glare" aria-hidden="true" />}
      {children}
    </div>
  );
}

/**
 * Scroll-driven 3D entrance container that gently unfolds sections into view once intersected.
 */
export function Reveal3D({
  children,
  className = "",
  delayMs = 0,
}: {
  children: ReactNode;
  className?: string;
  delayMs?: number;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [shown, setShown] = useState<boolean>(() => prefersReducedMotion());

  useEffect(() => {
    if (shown) return;
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") {
      setShown(true);
      return;
    }

    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setShown(true);
          io.disconnect();
        }
      },
      { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }
    );
    io.observe(el);
    return () => io.disconnect();
  }, [shown]);

  return (
    <div
      ref={ref}
      className={`m3d-reveal ${shown ? "is-inview" : ""} ${className}`.trim()}
      style={{ transitionDelay: `${delayMs}ms` }}
    >
      {children}
    </div>
  );
}
