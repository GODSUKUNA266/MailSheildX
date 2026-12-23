import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';

export type ThreatCoreState = 'ready' | 'legitimate' | 'suspicious' | 'phishing';
export type ThreatCorePreset = 'angle' | 'front' | 'top' | 'side';

export function toThreatCoreState(label?: string | null): ThreatCoreState {
  if (label === 'legitimate' || label === 'suspicious' || label === 'phishing') {
    return label;
  }
  if (label === 'inconclusive') return 'suspicious';
  return 'ready';
}

interface ThreatCore3DProps {
  threatState: ThreatCoreState;
  explode?: number; // 0 (assembled) .. 1 (exploded)
  cameraPreset?: ThreatCorePreset;
  interactive?: boolean;
  compact?: boolean;
  className?: string;
}

interface StatePalette {
  core: string;
  emissive: string;
  ringAccent: string;
  glassTint: string;
  wire: string;
}

interface Spring1D {
  value: number;
  velocity: number;
}

/**
 * Advances a critically-damped second-order spring (gaming-engine feel:
 * silky acceleration, weighty inertia, zero overshoot jitter at any refresh rate).
 */
function stepSpring(spring: Spring1D, target: number, stiffness: number, damping: number, dt: number): number {
  const force = (target - spring.value) * stiffness;
  const accel = force - spring.velocity * damping;
  spring.velocity += accel * dt;
  spring.value += spring.velocity * dt;
  return spring.value;
}

const STATE_PALETTES: Record<ThreatCoreState, StatePalette> = {
  ready: {
    core: '#2563EB',
    emissive: '#1D4ED8',
    ringAccent: '#3B82F6',
    glassTint: '#EAF2FF',
    wire: '#60A5FA',
  },
  legitimate: {
    core: '#059669',
    emissive: '#047857',
    ringAccent: '#10B981',
    glassTint: '#E6F9F2',
    wire: '#34D399',
  },
  suspicious: {
    core: '#D97706',
    emissive: '#B45309',
    ringAccent: '#F59E0B',
    glassTint: '#FEF6E7',
    wire: '#FBBF24',
  },
  phishing: {
    core: '#DC2626',
    emissive: '#B91C1C',
    ringAccent: '#EF4444',
    glassTint: '#FEECEC',
    wire: '#F87171',
  },
};

const CAMERA_PRESETS: Record<ThreatCorePreset, { pos: [number, number, number]; target: [number, number, number] }> = {
  angle: { pos: [4.9, 2.35, 6.9], target: [0, -0.42, 0] },
  front: { pos: [0, 0.25, 8.3], target: [0, -0.42, 0] },
  top: { pos: [0.01, 8.2, 2.4], target: [0, -0.1, 0] },
  side: { pos: [7.9, 0.85, 1.2], target: [0, -0.42, 0] },
};

function detectSoftwareGl(): boolean {
  try {
    const probe = document.createElement('canvas');
    const gl = probe.getContext('webgl2') || probe.getContext('webgl');
    if (!gl) return true;
    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
    const rendererName = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)) : String(gl.getParameter(gl.RENDERER));
    const isSw = /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(rendererName);
    const loseExt = gl.getExtension('WEBGL_lose_context');
    if (loseExt) loseExt.loseContext();
    return isSw;
  } catch {
    return true;
  }
}

function createShieldShape(scale: number): THREE.Shape {
  const s = scale;
  const shape = new THREE.Shape();
  shape.moveTo(0, 1.48 * s);
  shape.bezierCurveTo(0.45 * s, 1.38 * s, 0.88 * s, 1.24 * s, 1.12 * s, 1.05 * s);
  shape.bezierCurveTo(1.18 * s, 0.12 * s, 1.0 * s, -0.78 * s, 0, -1.52 * s);
  shape.bezierCurveTo(-1.0 * s, -0.78 * s, -1.18 * s, 0.12 * s, -1.12 * s, 1.05 * s);
  shape.bezierCurveTo(-0.88 * s, 1.24 * s, -0.45 * s, 1.38 * s, 0, 1.48 * s);
  return shape;
}

function createShieldFrameShape(): THREE.Shape {
  const outer = createShieldShape(1.06);
  const innerPath = createShieldShape(0.92).getPoints(44);
  outer.holes.push(new THREE.Path(innerPath));
  return outer;
}

function createChevronShape(): THREE.Shape {
  const shape = new THREE.Shape();
  shape.moveTo(0, -0.36);
  shape.lineTo(0.48, 0.14);
  shape.lineTo(0.36, 0.27);
  shape.lineTo(0, -0.1);
  shape.lineTo(-0.36, 0.27);
  shape.lineTo(-0.48, 0.14);
  shape.closePath();
  return shape;
}

function createContactShadowTexture(): THREE.CanvasTexture {
  const size = 192;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    const grad = ctx.createRadialGradient(size / 2, size / 2, size * 0.04, size / 2, size / 2, size * 0.48);
    grad.addColorStop(0, 'rgba(15, 23, 42, 0.24)');
    grad.addColorStop(0.35, 'rgba(30, 58, 138, 0.12)');
    grad.addColorStop(0.7, 'rgba(148, 163, 184, 0.04)');
    grad.addColorStop(1, 'rgba(255, 255, 255, 0)');
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, size, size);
  }
  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  return tex;
}

export function ThreatCore3D({
  threatState,
  explode = 0,
  cameraPreset = 'angle',
  interactive = false,
  compact = false,
  className = '',
}: ThreatCore3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [webglFailed, setWebglFailed] = useState(false);

  const stateRef = useRef<ThreatCoreState>(threatState);
  const explodeRef = useRef<number>(explode);
  const presetRef = useRef<ThreatCorePreset>(cameraPreset);
  const presetDirtyRef = useRef<boolean>(false);
  const interactiveRef = useRef<boolean>(interactive);
  const compactRef = useRef<boolean>(compact);
  const colorSettledRef = useRef<boolean>(true);
  const lastTargetStateRef = useRef<ThreatCoreState>(threatState);

  useEffect(() => {
    if (lastTargetStateRef.current !== threatState) {
      lastTargetStateRef.current = threatState;
      stateRef.current = threatState;
      colorSettledRef.current = false;
    }
  }, [threatState]);

  useEffect(() => {
    explodeRef.current = Math.max(0, Math.min(1, explode));
  }, [explode]);

  useEffect(() => {
    if (presetRef.current !== cameraPreset) {
      presetRef.current = cameraPreset;
      presetDirtyRef.current = true;
    }
  }, [cameraPreset]);

  useEffect(() => {
    interactiveRef.current = interactive;
  }, [interactive]);

  useEffect(() => {
    compactRef.current = compact;
  }, [compact]);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const isSoftwareGl = detectSoftwareGl();
    const width = Math.max(container.clientWidth, 120);
    const height = Math.max(container.clientHeight, 120);

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        alpha: true,
        powerPreference: isSoftwareGl ? 'default' : 'high-performance',
        stencil: false,
      });
    } catch {
      setWebglFailed(true);
      return;
    }

    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.setSize(width, height, false);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.09;
    renderer.shadowMap.enabled = false;
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.display = 'block';
    renderer.domElement.setAttribute('aria-label', 'Interactive 3D security shield and analysis core');
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();

    // Studio IBL via RoomEnvironment
    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmrem.dispose();

    const fov = compactRef.current ? 33 : 38;
    const camera = new THREE.PerspectiveCamera(fov, width / height, 0.1, 50);
    const startPreset = CAMERA_PRESETS[presetRef.current];
    const distScale = compactRef.current ? 1.05 : 1.0;
    const startTargetY = compactRef.current ? 0.0 : startPreset.target[1];
    camera.position.set(
      startPreset.pos[0] * distScale,
      startPreset.pos[1] * distScale,
      startPreset.pos[2] * distScale,
    );
    camera.lookAt(startPreset.target[0], startTargetY, startPreset.target[2]);

    let controls: OrbitControls | null = null;
    let transitionActive = false;
    const onControlStart = () => {
      transitionActive = false;
      presetDirtyRef.current = false;
    };
    if (interactiveRef.current) {
      controls = new OrbitControls(camera, renderer.domElement);
      controls.target.set(startPreset.target[0], startTargetY, startPreset.target[2]);
      controls.enablePan = false;
      controls.enableZoom = true;
      controls.enableRotate = true;
      controls.enableDamping = !isSoftwareGl;
      controls.dampingFactor = 0.055;
      controls.minDistance = 4.0;
      controls.maxDistance = 13.5;
      controls.maxPolarAngle = Math.PI * 0.85;
      controls.minPolarAngle = Math.PI * 0.12;
      controls.addEventListener('start', onControlStart);
      controls.update();
    }

    // Studio three-point lighting with gliding specular rim
    scene.add(new THREE.HemisphereLight('#eef5ff', '#cbd5e1', 0.96));

    const keyLight = new THREE.DirectionalLight('#fffbf2', 2.25);
    keyLight.position.set(5.5, 7.5, 6.0);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight('#bae6fd', 1.48);
    rimLight.position.set(-5.6, 3.0, -4.5);
    scene.add(rimLight);

    const fillLight = new THREE.DirectionalLight('#dbeafe', 0.8);
    fillLight.position.set(-3.5, -2.5, 4.0);
    scene.add(fillLight);

    const coreLight = new THREE.PointLight('#3B82F6', 1.9, 6.2, 2);
    coreLight.position.set(0, 0, 0.25);
    scene.add(coreLight);

    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    const initialPalette = STATE_PALETTES[stateRef.current];

    // 1. Back frosted glass backing plate
    const backGeo = new THREE.ExtrudeGeometry(createShieldShape(0.86), {
      depth: 0.09,
      bevelEnabled: true,
      bevelThickness: 0.04,
      bevelSize: 0.03,
      bevelSegments: 4,
      curveSegments: 28,
    });
    backGeo.center();
    const backMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color('#f1f5f9'),
      roughness: 0.24,
      metalness: 0.06,
      clearcoat: 0.78,
      clearcoatRoughness: 0.12,
      transparent: true,
      opacity: 0.8,
    });
    const backMesh = new THREE.Mesh(backGeo, backMat);
    backMesh.position.z = -0.22;
    rootGroup.add(backMesh);

    // 2. Brushed titanium perimeter bezel frame
    const frameGeo = new THREE.ExtrudeGeometry(createShieldFrameShape(), {
      depth: 0.18,
      bevelEnabled: true,
      bevelThickness: 0.045,
      bevelSize: 0.035,
      bevelSegments: 4,
      curveSegments: 30,
    });
    frameGeo.center();
    const frameMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color('#e2e8f0'),
      metalness: 0.9,
      roughness: 0.17,
      clearcoat: 0.6,
      clearcoatRoughness: 0.09,
    });
    const frameMesh = new THREE.Mesh(frameGeo, frameMat);
    frameMesh.position.z = -0.02;
    rootGroup.add(frameMesh);

    // 3. Single-pass iridescent optical liquid-glass shell
    const glassGeo = new THREE.ExtrudeGeometry(createShieldShape(0.95), {
      depth: 0.14,
      bevelEnabled: true,
      bevelThickness: 0.085,
      bevelSize: 0.048,
      bevelSegments: 4,
      curveSegments: 30,
    });
    glassGeo.center();
    const glassMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color(initialPalette.glassTint),
      metalness: 0.05,
      roughness: 0.04,
      ior: 1.56,
      clearcoat: 1.0,
      clearcoatRoughness: 0.025,
      iridescence: 0.62,
      iridescenceIOR: 1.38,
      transparent: true,
      opacity: 0.24,
      depthWrite: false,
      envMapIntensity: 1.55,
    });
    const glassMesh = new THREE.Mesh(glassGeo, glassMat);
    glassMesh.position.z = 0.14;
    glassMesh.renderOrder = 3;
    rootGroup.add(glassMesh);

    // 4. Inner crystalline core group (heart + faceted octahedron + precision wireframe cage)
    const coreGroup = new THREE.Group();
    coreGroup.position.z = 0.04;
    rootGroup.add(coreGroup);

    const crystalGeo = new THREE.OctahedronGeometry(0.58, 0);
    const crystalMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color(initialPalette.core),
      emissive: new THREE.Color(initialPalette.emissive),
      emissiveIntensity: 0.65,
      metalness: 0.24,
      roughness: 0.09,
      clearcoat: 1.0,
      clearcoatRoughness: 0.04,
      transparent: true,
      opacity: 0.94,
    });
    const crystalMesh = new THREE.Mesh(crystalGeo, crystalMat);
    coreGroup.add(crystalMesh);

    const innerHeartGeo = new THREE.IcosahedronGeometry(0.3, 1);
    const innerHeartMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color(initialPalette.ringAccent),
      emissive: new THREE.Color(initialPalette.emissive),
      emissiveIntensity: 1.4,
      roughness: 0.11,
      metalness: 0.1,
    });
    const innerHeartMesh = new THREE.Mesh(innerHeartGeo, innerHeartMat);
    coreGroup.add(innerHeartMesh);

    const cageEdgesGeo = new THREE.EdgesGeometry(new THREE.OctahedronGeometry(0.75, 0));
    const cageEdgesMat = new THREE.LineBasicMaterial({
      color: new THREE.Color(initialPalette.wire),
      transparent: true,
      opacity: 0.92,
    });
    const cageLines = new THREE.LineSegments(cageEdgesGeo, cageEdgesMat);
    coreGroup.add(cageLines);

    // 5. Inner precision collar ring behind crystal
    const collarGeo = new THREE.TorusGeometry(0.8, 0.024, 16, 64);
    const collarMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color('#94a3b8'),
      metalness: 0.88,
      roughness: 0.2,
    });
    const collarMesh = new THREE.Mesh(collarGeo, collarMat);
    rootGroup.add(collarMesh);

    // 6. Sculpted front metallic chevron crest
    const chevronGeo = new THREE.ExtrudeGeometry(createChevronShape(), {
      depth: 0.055,
      bevelEnabled: true,
      bevelThickness: 0.02,
      bevelSize: 0.015,
      bevelSegments: 3,
    });
    chevronGeo.center();
    const chevronMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color('#cbd5e1'),
      metalness: 0.92,
      roughness: 0.16,
      clearcoat: 0.9,
    });
    const chevronMesh = new THREE.Mesh(chevronGeo, chevronMat);
    chevronMesh.position.set(0, -0.04, 0.31);
    chevronMesh.renderOrder = 4;
    rootGroup.add(chevronMesh);

    // 7. Three counter-rotating gyroscopic pipeline rings
    const ringConfigs: Array<{
      radius: number;
      tube: number;
      tiltX: number;
      tiltY: number;
      color: string;
      metal: number;
      rough: number;
      nodes: number;
      speed: number;
      explodeOffset: [number, number, number];
    }> = [
      { radius: 1.66, tube: 0.032, tiltX: 0.98, tiltY: 0.35, color: '#1e3a8a', metal: 0.86, rough: 0.2, nodes: 3, speed: 0.36, explodeOffset: [0, 0.42, 0.85] },
      { radius: 1.98, tube: 0.026, tiltX: -0.62, tiltY: 0.92, color: '#334155', metal: 0.92, rough: 0.17, nodes: 2, speed: -0.27, explodeOffset: [-0.45, -0.18, -0.75] },
      { radius: 2.26, tube: 0.022, tiltX: 1.28, tiltY: -0.74, color: '#64748b', metal: 0.84, rough: 0.24, nodes: 3, speed: 0.22, explodeOffset: [0.42, -0.35, 0.55] },
    ];

    const ringGroups: Array<{
      group: THREE.Group;
      pivot: THREE.Group;
      speed: number;
      explodeOffset: [number, number, number];
      accentMat: THREE.MeshStandardMaterial;
    }> = [];

    const nodeGeo = new THREE.SphereGeometry(0.068, 12, 12);
    ringConfigs.forEach((cfg) => {
      const pivot = new THREE.Group();
      pivot.rotation.set(cfg.tiltX, cfg.tiltY, 0);
      const group = new THREE.Group();
      pivot.add(group);

      const torusGeo = new THREE.TorusGeometry(cfg.radius, cfg.tube, 18, 92);
      const torusMat = new THREE.MeshStandardMaterial({
        color: new THREE.Color(cfg.color),
        metalness: cfg.metal,
        roughness: cfg.rough,
      });
      group.add(new THREE.Mesh(torusGeo, torusMat));

      const accentMat = new THREE.MeshStandardMaterial({
        color: new THREE.Color(initialPalette.ringAccent),
        emissive: new THREE.Color(initialPalette.emissive),
        emissiveIntensity: 0.62,
        metalness: 0.4,
        roughness: 0.18,
      });

      for (let i = 0; i < cfg.nodes; i += 1) {
        const angle = (i / cfg.nodes) * Math.PI * 2;
        const bead = new THREE.Mesh(nodeGeo, accentMat);
        bead.position.set(Math.cos(angle) * cfg.radius, Math.sin(angle) * cfg.radius, 0);
        group.add(bead);
      }

      rootGroup.add(pivot);
      ringGroups.push({ group, pivot, speed: cfg.speed, explodeOffset: cfg.explodeOffset, accentMat });
    });

    // 8. Instanced orbiting micro-prisms (dual-frequency zero-G Lissajous orbits)
    const shardCount = 24;
    const shardGeo = new THREE.OctahedronGeometry(0.085, 0);
    const shardMat = new THREE.MeshPhysicalMaterial({
      color: new THREE.Color('#ffffff'),
      metalness: 0.18,
      roughness: 0.1,
      clearcoat: 1.0,
      transparent: true,
      opacity: 0.86,
    });
    const shardsMesh = new THREE.InstancedMesh(shardGeo, shardMat, shardCount);
    shardsMesh.frustumCulled = false;

    const shardData = Array.from({ length: shardCount }, (_, idx) => {
      const seed = (idx + 1) * 1.6180339;
      return {
        radius: 2.34 + ((seed * 17) % 1) * 0.7,
        angle: (idx / shardCount) * Math.PI * 2,
        phase: seed * 4.3,
        ampY: 0.55 + ((seed * 9) % 1) * 0.55,
        freqY: 0.55 + ((seed * 3) % 1) * 0.45,
        speed: (idx % 2 === 0 ? 1 : -1) * (0.16 + ((seed * 7) % 1) * 0.16),
        scale: 0.55 + ((seed * 11) % 1) * 0.82,
        rotSpeed: 0.55 + ((seed * 5) % 1) * 0.85,
      };
    });

    const tmpColor = new THREE.Color();
    for (let i = 0; i < shardCount; i += 1) {
      tmpColor.set(i % 3 === 0 ? initialPalette.wire : i % 3 === 1 ? '#e2e8f0' : '#f8fafc');
      shardsMesh.setColorAt(i, tmpColor);
    }
    if (shardsMesh.instanceColor) shardsMesh.instanceColor.needsUpdate = true;
    rootGroup.add(shardsMesh);

    // 9. Soft outer studio base ring beneath shield
    const baseRingGeo = new THREE.TorusGeometry(1.45, 0.012, 10, 64);
    const baseRingMat = new THREE.MeshStandardMaterial({
      color: new THREE.Color('#94a3b8'),
      metalness: 0.7,
      roughness: 0.32,
      transparent: true,
      opacity: 0.42,
    });
    const baseRing = new THREE.Mesh(baseRingGeo, baseRingMat);
    baseRing.rotation.x = Math.PI / 2;
    baseRing.position.y = -2.05;
    scene.add(baseRing);

    // 10. Procedural soft radial studio contact shadow plane
    const shadowTex = createContactShadowTexture();
    const shadowGeo = new THREE.PlaneGeometry(5.2, 5.2);
    const shadowMat = new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: 0.85,
    });
    const shadowPlane = new THREE.Mesh(shadowGeo, shadowMat);
    shadowPlane.rotation.x = -Math.PI / 2;
    shadowPlane.position.y = -2.18;
    scene.add(shadowPlane);

    // Cached bounding rect + kinetic mouse-velocity impulse tracking
    let pointerX = 0;
    let pointerY = 0;
    let lastPx = 0;
    let lastPy = 0;
    let hovered = false;
    let spinImpulse = 0;
    let cachedRect: DOMRect | null = null;
    const updateRect = () => {
      cachedRect = container.getBoundingClientRect();
    };
    const onPointerEnter = () => {
      hovered = true;
      if (!interactiveRef.current) updateRect();
    };
    const onPointerMove = (e: PointerEvent) => {
      if (interactiveRef.current) return;
      if (!cachedRect) updateRect();
      if (!cachedRect || cachedRect.width === 0 || cachedRect.height === 0) return;
      const nx = Math.max(-1, Math.min(1, ((e.clientX - cachedRect.left) / cachedRect.width - 0.5) * 2));
      const ny = Math.max(-1, Math.min(1, ((e.clientY - cachedRect.top) / cachedRect.height - 0.5) * 2));
      const vel = Math.hypot(nx - lastPx, ny - lastPy);
      spinImpulse = Math.min(spinImpulse + vel * 1.15, 2.6);
      lastPx = nx;
      lastPy = ny;
      pointerX = nx;
      pointerY = ny;
    };
    const onPointerLeave = () => {
      hovered = false;
      pointerX = 0;
      pointerY = 0;
      lastPx = 0;
      lastPy = 0;
    };
    container.addEventListener('pointerenter', onPointerEnter, { passive: true });
    container.addEventListener('pointermove', onPointerMove, { passive: true });
    container.addEventListener('pointerleave', onPointerLeave, { passive: true });

    const resizeObserver = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const nextW = Math.max(Math.floor(entry.contentRect.width), 1);
      const nextH = Math.max(Math.floor(entry.contentRect.height), 1);
      camera.aspect = nextW / nextH;
      camera.updateProjectionMatrix();
      renderer.setSize(nextW, nextH, false);
      cachedRect = null;
    });
    resizeObserver.observe(container);

    // Smart visibility pausing
    let disposed = false;
    let inViewport = true;
    let tabVisible = document.visibilityState !== 'hidden';
    let loopScheduled = false;
    let rafId = 0;
    let timerId: number | null = null;

    const gl = renderer.getContext();
    const afterDraw = (cb: () => void) => {
      if (disposed || !inViewport || !tabVisible) {
        loopScheduled = false;
        return;
      }
      loopScheduled = true;
      if (isSoftwareGl && typeof WebGL2RenderingContext !== 'undefined' && gl instanceof WebGL2RenderingContext) {
        const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
        gl.flush();
        const poll = () => {
          if (disposed || !inViewport || !tabVisible) {
            if (sync) gl.deleteSync(sync);
            loopScheduled = false;
            return;
          }
          if (!sync) {
            timerId = window.setTimeout(cb, 16);
            return;
          }
          const status = gl.getSyncParameter(sync, gl.SYNC_STATUS);
          if (status === gl.UNSIGNALED) {
            timerId = window.setTimeout(poll, 10);
          } else {
            gl.deleteSync(sync);
            timerId = window.setTimeout(cb, 16);
          }
        };
        timerId = window.setTimeout(poll, 10);
      } else {
        rafId = window.requestAnimationFrame(cb);
      }
    };

    const resumeIfActive = () => {
      if (!disposed && inViewport && tabVisible && !loopScheduled) {
        lastTime = performance.now();
        afterDraw(tick);
      }
    };

    const intersectionObserver = new IntersectionObserver(
      (entries) => {
        inViewport = Boolean(entries[0]?.isIntersecting ?? true);
        resumeIfActive();
      },
      { threshold: 0.01 },
    );
    intersectionObserver.observe(container);

    const onVisibilityChange = () => {
      tabVisible = document.visibilityState !== 'hidden';
      resumeIfActive();
    };
    document.addEventListener('visibilitychange', onVisibilityChange);

    // Pre-allocated math objects (zero GC allocations inside loop)
    const _dummy = new THREE.Object3D();
    const _targetCoreColor = new THREE.Color(initialPalette.core);
    const _targetEmissiveColor = new THREE.Color(initialPalette.emissive);
    const _targetRingAccent = new THREE.Color(initialPalette.ringAccent);
    const _targetGlassTint = new THREE.Color(initialPalette.glassTint);
    const _targetWireColor = new THREE.Color(initialPalette.wire);
    const _presetPos = new THREE.Vector3();
    const _presetTarget = new THREE.Vector3();

    // Critically-damped gaming-engine springs for ultra-fluid motion
    const rotXSpring: Spring1D = { value: 0, velocity: 0 };
    const rotYSpring: Spring1D = { value: 0, velocity: 0 };
    const rotZSpring: Spring1D = { value: 0, velocity: 0 };
    const scaleSpring: Spring1D = { value: 1, velocity: 0 };
    const spreadSpring: Spring1D = { value: explodeRef.current, velocity: 0 };
    const pointerXSpring: Spring1D = { value: 0, velocity: 0 };
    const pointerYSpring: Spring1D = { value: 0, velocity: 0 };

    let smoothDt = 1 / 60;
    let elapsed = 0;
    let lastTime = performance.now();

    const FIXED_STEP = 1 / 120;

    const tick = () => {
      loopScheduled = false;
      if (disposed || !inViewport || !tabVisible) return;

      const now = performance.now();
      const rawDt = Math.min(Math.max((now - lastTime) / 1000, 0.001), 0.033);
      lastTime = now;
      smoothDt = smoothDt * 0.78 + rawDt * 0.22;
      const dt = smoothDt;
      elapsed += dt;

      // Camera preset glide (only active during interactive view preset change)
      if (presetDirtyRef.current) {
        transitionActive = true;
        presetDirtyRef.current = false;
      }
      if (transitionActive && controls) {
        const p = CAMERA_PRESETS[presetRef.current];
        const s = compactRef.current ? 1.05 : 1.0;
        const targetY = compactRef.current ? 0.0 : p.target[1];
        _presetPos.set(p.pos[0] * s, p.pos[1] * s, p.pos[2] * s);
        _presetTarget.set(p.target[0], targetY, p.target[2]);
        const alpha = isSoftwareGl ? 0.52 : 1 - Math.exp(-dt * 8.2);
        camera.position.lerp(_presetPos, alpha);
        controls.target.lerp(_presetTarget, alpha);
        if (camera.position.distanceTo(_presetPos) < 0.025) {
          camera.position.copy(_presetPos);
          controls.target.copy(_presetTarget);
          transitionActive = false;
        }
      }

      // Exponential coast-down on kinetic mouse-velocity spin boost
      spinImpulse *= Math.exp(-dt * 2.8);

      // Sub-stepped critically-damped springs (identical physics at 60/120/240Hz)
      const hoverSpread = hovered && !interactiveRef.current ? 0.1 : 0;
      const targetSpread = Math.min(1, explodeRef.current + hoverSpread);
      const targetScale = hovered && !interactiveRef.current ? 1.045 : 1.0;

      const subSteps = Math.max(1, Math.min(4, Math.ceil(dt / FIXED_STEP)));
      const subDt = dt / subSteps;

      for (let s = 0; s < subSteps; s += 1) {
        const px = stepSpring(pointerXSpring, pointerX, 110, 21, subDt);
        const py = stepSpring(pointerYSpring, pointerY, 110, 21, subDt);

        const targetRotY = interactiveRef.current
          ? Math.sin(elapsed * 0.24) * 0.14
          : px * 0.36 + Math.sin(elapsed * 0.42) * 0.22;
        const targetRotX = interactiveRef.current
          ? Math.cos(elapsed * 0.19) * 0.05
          : py * 0.19 + Math.cos(elapsed * 0.33) * 0.055;
        const targetRotZ = interactiveRef.current ? 0 : -px * 0.045;

        stepSpring(rotYSpring, targetRotY, 48, 13.8, subDt);
        stepSpring(rotXSpring, targetRotX, 48, 13.8, subDt);
        stepSpring(rotZSpring, targetRotZ, 48, 13.8, subDt);
        stepSpring(scaleSpring, targetScale, 72, 17, subDt);
        stepSpring(spreadSpring, targetSpread, 58, 15.2, subDt);
      }

      const currentSpread = spreadSpring.value;

      // Apply root transform with silky levitation breathing
      const bob = Math.sin(elapsed * 0.96) * 0.085 + Math.sin(elapsed * 1.92) * 0.012;
      rootGroup.position.y = bob;
      rootGroup.rotation.set(rotXSpring.value, rotYSpring.value, rotZSpring.value);
      rootGroup.scale.setScalar(scaleSpring.value);

      // Update optical shield layer separation
      backMesh.position.z = -0.22 - currentSpread * 1.1;
      frameMesh.position.z = -0.02 - currentSpread * 0.24;
      collarMesh.position.z = 0.0 - currentSpread * 0.5;
      glassMesh.position.z = 0.14 + currentSpread * 0.88;
      chevronMesh.position.z = 0.31 + currentSpread * 1.48;
      coreGroup.position.z = 0.04 + currentSpread * 0.18;

      // Gliding specular rim sweep around optical glass bevels
      rimLight.position.set(
        -5.4 + Math.sin(elapsed * 0.58) * 1.7 + pointerXSpring.value * 0.8,
        3.0 + Math.cos(elapsed * 0.44) * 0.85,
        -4.5 + Math.sin(elapsed * 0.38) * 1.1,
      );

      // Smoothly interpolate threat-state colors until settled
      if (!colorSettledRef.current) {
        const palette = STATE_PALETTES[stateRef.current];
        _targetCoreColor.set(palette.core);
        _targetEmissiveColor.set(palette.emissive);
        _targetRingAccent.set(palette.ringAccent);
        _targetGlassTint.set(palette.glassTint);
        _targetWireColor.set(palette.wire);

        const cLambda = isSoftwareGl ? 0.55 : 1 - Math.exp(-dt * 7.2);
        crystalMat.color.lerp(_targetCoreColor, cLambda);
        crystalMat.emissive.lerp(_targetEmissiveColor, cLambda);
        innerHeartMat.color.lerp(_targetRingAccent, cLambda);
        innerHeartMat.emissive.lerp(_targetEmissiveColor, cLambda);
        glassMat.color.lerp(_targetGlassTint, cLambda);
        cageEdgesMat.color.lerp(_targetWireColor, cLambda);
        coreLight.color.lerp(_targetRingAccent, cLambda);
        baseRingMat.color.lerp(_targetRingAccent, cLambda * 0.6);
        for (let i = 0; i < ringGroups.length; i += 1) {
          ringGroups[i].accentMat.color.lerp(_targetRingAccent, cLambda);
          ringGroups[i].accentMat.emissive.lerp(_targetEmissiveColor, cLambda);
        }

        const dr = Math.abs(crystalMat.color.r - _targetCoreColor.r);
        const dg = Math.abs(crystalMat.color.g - _targetCoreColor.g);
        const db = Math.abs(crystalMat.color.b - _targetCoreColor.b);
        if (dr + dg + db < 0.008) {
          colorSettledRef.current = true;
        }
      }

      // Core crystalline kinetic spin + subtle hover energy boost
      const corePulse = (stateRef.current === 'phishing' ? 1.6 : 1.0) * (1 + spinImpulse * 0.55);
      crystalMesh.rotation.y += dt * 0.4 * corePulse;
      crystalMesh.rotation.x = Math.sin(elapsed * 0.5) * 0.26;
      cageLines.rotation.y -= dt * 0.25 * corePulse;
      cageLines.rotation.z += dt * 0.14;
      const heartPulse = 1 + Math.sin(elapsed * 2.15 * (stateRef.current === 'phishing' ? 1.45 : 1)) * 0.055 + spinImpulse * 0.03;
      innerHeartMesh.scale.setScalar(heartPulse);
      collarMesh.rotation.z += dt * (0.22 + spinImpulse * 0.28);

      // Smoothly boost inner glow slightly on hover impulse
      const glowTarget = 1.85 + spinImpulse * 0.45 + (hovered ? 0.35 : 0);
      coreLight.intensity = THREE.MathUtils.damp(coreLight.intensity, glowTarget, 6.5, dt);

      // Gyroscopic rings motion + harmonic precession + kinetic spin boost
      const ringBoost = 1 + spinImpulse * 0.95 + currentSpread * 0.35;
      for (let i = 0; i < ringGroups.length; i += 1) {
        const rg = ringGroups[i];
        rg.group.rotation.z += dt * rg.speed * ringBoost;
        rg.pivot.rotation.z = Math.sin(elapsed * (0.3 + i * 0.08) + i * 1.4) * 0.085;
        rg.pivot.position.set(
          rg.explodeOffset[0] * currentSpread * 0.65,
          rg.explodeOffset[1] * currentSpread * 0.65,
          rg.explodeOffset[2] * currentSpread * 0.85,
        );
      }

      // Instanced orbiting micro-prisms with dual-frequency Lissajous paths
      const shardBoost = 1 + spinImpulse * 0.5;
      for (let i = 0; i < shardCount; i += 1) {
        const sd = shardData[i];
        const a = sd.angle + elapsed * sd.speed * shardBoost;
        const r = sd.radius + currentSpread * 0.65 + Math.sin(elapsed * 0.45 + sd.phase) * 0.09;
        _dummy.position.set(
          Math.cos(a) * r,
          Math.sin(elapsed * sd.freqY + sd.phase) * sd.ampY,
          Math.sin(a) * r * 0.72,
        );
        _dummy.rotation.set(elapsed * sd.rotSpeed, elapsed * sd.rotSpeed * 0.68, elapsed * 0.18);
        _dummy.scale.setScalar(sd.scale * (1 + currentSpread * 0.12));
        _dummy.updateMatrix();
        shardsMesh.setMatrixAt(i, _dummy.matrix);
      }
      shardsMesh.instanceMatrix.needsUpdate = true;

      // Grounding contact shadow tracks levitation and hover scale smoothly
      const shadowScale = (1 - bob * 0.45 + currentSpread * 0.16) * (0.98 + (scaleSpring.value - 1) * 0.6);
      shadowPlane.scale.set(shadowScale, shadowScale, 1);
      shadowMat.opacity = 0.84 - bob * 0.62;

      if (controls) controls.update();
      renderer.render(scene, camera);
      afterDraw(tick);
    };

    // Paint initial frame synchronously
    tick();

    return () => {
      disposed = true;
      if (rafId) window.cancelAnimationFrame(rafId);
      if (timerId !== null) window.clearTimeout(timerId);
      resizeObserver.disconnect();
      intersectionObserver.disconnect();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      container.removeEventListener('pointerenter', onPointerEnter);
      container.removeEventListener('pointermove', onPointerMove);
      container.removeEventListener('pointerleave', onPointerLeave);
      if (controls) {
        controls.removeEventListener('start', onControlStart);
        controls.dispose();
      }
      scene.traverse((obj) => {
        if (obj instanceof THREE.Mesh || obj instanceof THREE.LineSegments) {
          obj.geometry.dispose();
          const mats = Array.isArray(obj.material) ? obj.material : [obj.material];
          mats.forEach((m) => m.dispose());
        }
      });
      shadowTex.dispose();
      envTex.dispose();
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
    };
  }, []);

  if (webglFailed) {
    return (
      <div className={`flex items-center justify-center text-xs text-slate-500 ${className}`}>
        3D preview unavailable in this browser
      </div>
    );
  }

  return <div ref={mountRef} className={`w-full h-full ${className}`} />;
}
