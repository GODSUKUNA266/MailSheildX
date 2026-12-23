import { useEffect, useRef, type CSSProperties, type MouseEvent, type ReactNode } from 'react';

interface GlassTiltProps {
  children: ReactNode;
  className?: string;
  maxTilt?: number;
  perspective?: number;
}

interface SpringState {
  value: number;
  velocity: number;
}

function stepSpring(s: SpringState, target: number, stiffness: number, damping: number, dt: number) {
  const accel = (target - s.value) * stiffness - s.velocity * damping;
  s.velocity += accel * dt;
  s.value += s.velocity * dt;
}

/**
 * Gaming-grade 3D liquid-glass tilt surface driven by sub-stepped
 * critically-damped second-order springs, cached bounds (zero reflow),
 * and automatic sleep/will-change release when settled.
 */
export function GlassTilt({
  children,
  className = '',
  maxTilt = 2.8,
  perspective = 1150,
}: GlassTiltProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const rectRef = useRef<DOMRect | null>(null);
  const rafRef = useRef<number>(0);
  const lastTimeRef = useRef<number>(0);
  const reducedMotionRef = useRef<boolean>(false);

  const springsRef = useRef({
    rx: { value: 0, velocity: 0 },
    ry: { value: 0, velocity: 0 },
    lift: { value: 0, velocity: 0 },
    scale: { value: 1, velocity: 0 },
    mx: { value: 50, velocity: 0 },
    my: { value: 20, velocity: 0 },
    glare: { value: 0, velocity: 0 },
  });

  const targetRef = useRef({
    rx: 0,
    ry: 0,
    lift: 0,
    scale: 1,
    mx: 50,
    my: 20,
    glare: 0,
  });

  useEffect(() => {
    reducedMotionRef.current =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const clearRect = () => {
      rectRef.current = null;
    };
    window.addEventListener('scroll', clearRect, { passive: true });
    window.addEventListener('resize', clearRect, { passive: true });
    return () => {
      if (rafRef.current) window.cancelAnimationFrame(rafRef.current);
      window.removeEventListener('scroll', clearRect);
      window.removeEventListener('resize', clearRect);
    };
  }, []);

  const step = () => {
    const el = ref.current;
    if (!el) {
      rafRef.current = 0;
      return;
    }

    const now = performance.now();
    const dt = Math.min(Math.max((now - lastTimeRef.current) / 1000, 0.001), 0.033);
    lastTimeRef.current = now;

    const sp = springsRef.current;
    const tgt = targetRef.current;
    const subSteps = Math.max(1, Math.min(4, Math.ceil(dt / (1 / 120))));
    const subDt = dt / subSteps;

    for (let i = 0; i < subSteps; i += 1) {
      stepSpring(sp.rx, tgt.rx, 140, 23.5, subDt);
      stepSpring(sp.ry, tgt.ry, 140, 23.5, subDt);
      stepSpring(sp.lift, tgt.lift, 120, 22, subDt);
      stepSpring(sp.scale, tgt.scale, 130, 22.8, subDt);
      stepSpring(sp.mx, tgt.mx, 105, 20.5, subDt);
      stepSpring(sp.my, tgt.my, 105, 20.5, subDt);
      stepSpring(sp.glare, tgt.glare, 95, 19.5, subDt);
    }

    el.style.setProperty('--mx', `${sp.mx.value.toFixed(2)}%`);
    el.style.setProperty('--my', `${sp.my.value.toFixed(2)}%`);
    el.style.setProperty('--glare-opacity', Math.max(0, Math.min(1, sp.glare.value)).toFixed(3));
    el.style.transform = `perspective(${perspective}px) translate3d(0, ${sp.lift.value.toFixed(2)}px, 0) scale3d(${sp.scale.value.toFixed(4)}, ${sp.scale.value.toFixed(4)}, 1) rotateX(${sp.rx.value.toFixed(3)}deg) rotateY(${sp.ry.value.toFixed(3)}deg)`;

    const settled =
      Math.abs(tgt.rx - sp.rx.value) < 0.004 &&
      Math.abs(sp.rx.velocity) < 0.01 &&
      Math.abs(tgt.ry - sp.ry.value) < 0.004 &&
      Math.abs(sp.ry.velocity) < 0.01 &&
      Math.abs(tgt.lift - sp.lift.value) < 0.01 &&
      Math.abs(tgt.scale - sp.scale.value) < 0.0002 &&
      Math.abs(tgt.mx - sp.mx.value) < 0.06 &&
      Math.abs(tgt.my - sp.my.value) < 0.06 &&
      Math.abs(tgt.glare - sp.glare.value) < 0.004;

    if (!settled) {
      rafRef.current = window.requestAnimationFrame(step);
    } else {
      el.style.willChange = 'auto';
      rafRef.current = 0;
    }
  };

  const kickLoop = () => {
    const el = ref.current;
    if (!el || reducedMotionRef.current || rafRef.current) return;
    el.style.willChange = 'transform';
    lastTimeRef.current = performance.now();
    rafRef.current = window.requestAnimationFrame(step);
  };

  const handleMouseEnter = () => {
    const el = ref.current;
    if (el) rectRef.current = el.getBoundingClientRect();
  };

  const handleMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    if (reducedMotionRef.current) return;
    const el = ref.current;
    if (!el) return;
    const rect = rectRef.current ?? el.getBoundingClientRect();
    rectRef.current = rect;
    if (rect.width === 0 || rect.height === 0) return;

    const px = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    const py = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    const tgt = targetRef.current;

    tgt.ry = (px - 0.5) * maxTilt * 2;
    tgt.rx = (0.5 - py) * maxTilt * 2;
    tgt.lift = -2.5;
    tgt.scale = 1.006;
    tgt.mx = px * 100;
    tgt.my = py * 100;
    tgt.glare = 1;
    kickLoop();
  };

  const handleMouseLeave = () => {
    rectRef.current = null;
    const tgt = targetRef.current;
    tgt.rx = 0;
    tgt.ry = 0;
    tgt.lift = 0;
    tgt.scale = 1;
    tgt.glare = 0;
    kickLoop();
  };

  const style: CSSProperties = {
    transform: `perspective(${perspective}px) translate3d(0, 0, 0) scale3d(1, 1, 1) rotateX(0deg) rotateY(0deg)`,
  };

  return (
    <div
      ref={ref}
      onMouseEnter={handleMouseEnter}
      onMouseMove={handleMouseMove}
      onMouseLeave={handleMouseLeave}
      style={style}
      className={`glass-tilt-surface ${className}`}
    >
      <div className="relative z-10 h-full">{children}</div>
    </div>
  );
}
