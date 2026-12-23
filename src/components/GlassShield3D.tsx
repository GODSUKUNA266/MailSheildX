import { ShieldCheck } from 'lucide-react';

/**
 * Decorative CSS-3D layered Liquid Glass security prism that floats gently
 * beside the main Email Analyzer heading. Zero WebGL overhead.
 */
export function GlassShield3D() {
  return (
    <div
      aria-hidden="true"
      className="shield-stage hidden md:flex items-center justify-center w-32 h-28 shrink-0 select-none"
    >
      <div className="shield-float relative w-24 h-24">
        {/* Soft ambient ground refraction glow */}
        <div
          className="absolute inset-x-2 -bottom-3 h-6 rounded-full blur-xl opacity-55"
          style={{
            background:
              'radial-gradient(ellipse at center, rgba(37,99,235,0.45) 0%, rgba(56,189,248,0.22) 55%, transparent 75%)',
          }}
        />

        {/* Orbiting refractive glass ring */}
        <div
          className="shield-orbit absolute -inset-3 rounded-full pointer-events-none"
          style={{
            border: '1.5px solid rgba(255, 255, 255, 0.85)',
            boxShadow:
              '0 0 18px rgba(56, 189, 248, 0.3), inset 0 0 12px rgba(255, 255, 255, 0.5)',
            background:
              'conic-gradient(from 0deg, transparent 0deg, rgba(59,130,246,0.26) 90deg, transparent 180deg, rgba(14,165,233,0.22) 270deg, transparent 360deg)',
          }}
        />

        {/* Back depth glass plate */}
        <div
          className="absolute inset-1.5 rounded-2xl"
          style={{
            transform: 'translateZ(-18px) rotate(-6deg)',
            background:
              'linear-gradient(135deg, rgba(99, 102, 241, 0.24) 0%, rgba(56, 189, 248, 0.28) 100%)',
            border: '1px solid rgba(255, 255, 255, 0.65)',
            backdropFilter: 'blur(8px)',
            WebkitBackdropFilter: 'blur(8px)',
          }}
        />

        {/* Mid frosted glass plate */}
        <div
          className="absolute inset-1 rounded-2xl"
          style={{
            transform: 'translateZ(-7px) rotate(-2deg)',
            background:
              'linear-gradient(145deg, rgba(255, 255, 255, 0.48) 0%, rgba(191, 219, 254, 0.34) 100%)',
            border: '1px solid rgba(255, 255, 255, 0.8)',
            boxShadow: '0 8px 20px -8px rgba(29, 78, 216, 0.25)',
          }}
        />

        {/* Front specular liquid glass face */}
        <div
          className="absolute inset-0 rounded-2xl overflow-hidden flex items-center justify-center"
          style={{
            transform: 'translateZ(10px)',
            background:
              'linear-gradient(145deg, rgba(255, 255, 255, 0.88) 0%, rgba(239, 246, 255, 0.56) 52%, rgba(191, 219, 254, 0.45) 100%)',
            backdropFilter: 'blur(20px) saturate(200%)',
            WebkitBackdropFilter: 'blur(20px) saturate(200%)',
            border: '1px solid rgba(255, 255, 255, 0.96)',
            boxShadow:
              '0 18px 34px -14px rgba(29, 78, 216, 0.34), inset 0 1.5px 0 rgba(255,255,255,1), inset 1px 0 0 rgba(255,255,255,0.75), inset 0 -2px 8px rgba(37,99,235,0.12)',
          }}
        >
          {/* Sweeping liquid caustic sheen */}
          <div
            className="shield-sheen absolute inset-y-0 w-10 pointer-events-none"
            style={{
              background:
                'linear-gradient(90deg, transparent 0%, rgba(255,255,255,0.85) 50%, transparent 100%)',
            }}
          />

          {/* Sculpted inner emblem */}
          <div
            className="relative z-10 w-12 h-12 rounded-xl flex items-center justify-center"
            style={{
              transform: 'translateZ(18px)',
              background:
                'linear-gradient(155deg, #3b82f6 0%, #1d4ed8 60%, #1e3a8a 100%)',
              boxShadow:
                '0 10px 22px -6px rgba(29, 78, 216, 0.6), inset 0 1px 0 rgba(255, 255, 255, 0.55)',
            }}
          >
            <ShieldCheck className="w-6 h-6 text-white drop-shadow-sm" strokeWidth={2.2} />
          </div>
        </div>
      </div>
    </div>
  );
}
