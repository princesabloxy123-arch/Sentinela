import type { ReactNode } from 'react';
import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import type { AttackVector, GeoLocationInfo, SeverityLevel } from '../types/security';
import {
  createCountryBorderSegmentsGeometry,
  createRealisticEarthTextures,
  findCountryAtLatLon,
  latLonToVector3,
  vector3ToLatLon,
} from '../utils/earthCountries';

interface ThreatGlobe3DProps {
  targetGeo?: GeoLocationInfo;
  targetName: string;
  attacks: AttackVector[];
  selectedAttackId: string | null;
  onSelectAttack: (attack: AttackVector) => void;
  autoRotate: boolean;
  isScanning: boolean;
  children?: ReactNode;
}

const GLOBE_RADIUS = 2.15;

// Reusable scratch math objects (zero GC in render loop)
const _v1 = new THREE.Vector3();
const _v2 = new THREE.Vector3();
const _mid = new THREE.Vector3();
const _targetCamPos = new THREE.Vector3();
const _hitLocal = new THREE.Vector3();
const _projVec = new THREE.Vector3();
const _surfNormal = new THREE.Vector3();
const _toCam = new THREE.Vector3();

function getSeverityHex(severity: SeverityLevel): number {
  switch (severity) {
    case 'critica':
      return 0xef4444;
    case 'alta':
      return 0xf59e0b;
    case 'media':
      return 0x38bdf8;
    case 'baixa':
      return 0x22c55e;
  }
}

export function ThreatGlobe3D({
  targetGeo,
  targetName,
  attacks,
  selectedAttackId,
  onSelectAttack,
  autoRotate,
  isScanning,
  children,
}: ThreatGlobe3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const serverCalloutRef = useRef<HTMLDivElement | null>(null);
  const prevTargetKeyRef = useRef<string | null>(null);
  const [contextLost, setContextLost] = useState(false);
  const [hoveredCountry, setHoveredCountry] = useState<string | null>(null);

  const propsRef = useRef({
    targetGeo,
    attacks,
    selectedAttackId,
    onSelectAttack,
    autoRotate,
    isScanning,
  });
  propsRef.current = {
    targetGeo,
    attacks,
    selectedAttackId,
    onSelectAttack,
    autoRotate,
    isScanning,
  };

  const sceneControlsRef = useRef<{
    rebuildOverlays: () => void;
    focusOnLatLon: (lat: number, lon: number) => void;
  } | null>(null);

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const isSoftwareGl = (() => {
      const gl = document.createElement('canvas').getContext('webgl2');
      if (!gl) return true;
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
      const gpu = String(gl.getParameter(param));
      gl.getExtension('WEBGL_lose_context')?.loseContext();
      return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
    })();

    const width = container.clientWidth || 760;
    const height = container.clientHeight || 540;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x0b0f17);
    scene.fog = new THREE.FogExp2(0x0b0f17, 0.036);

    const camera = new THREE.PerspectiveCamera(40, width / height, 0.1, 100);
    camera.position.set(0, 1.15, 6.35);

    const renderer = new THREE.WebGLRenderer({
      antialias: !isSoftwareGl,
      powerPreference: 'high-performance',
    });
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.setSize(width, height);
    renderer.shadowMap.enabled = false;
    container.appendChild(renderer.domElement);

    // Studio environment reflection for realistic ocean/metallic speculars
    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envTex = pmremGenerator.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmremGenerator.dispose();

    // 3-point sunlight + atmospheric fill lighting
    const hemiLight = new THREE.HemisphereLight(0xbae6fd, 0x0f172a, 0.95);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff4e6, 1.65);
    keyLight.position.set(6, 4.5, 6.5);
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.95);
    rimLight.position.set(-6, -2, -5);
    scene.add(rimLight);

    // Controls — target shifted slightly down so globe sits above embedded scanner dock
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.target.set(0, -0.35, 0);
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.enablePan = false;
    controls.minDistance = 3.5;
    controls.maxDistance = 9.5;
    controls.autoRotate = !isSoftwareGl && !prefersReducedMotion && propsRef.current.autoRotate;
    controls.autoRotateSpeed = 0.45;

    let focusing = false;
    controls.addEventListener('start', () => {
      focusing = false;
    });

    // Earth Globe Group
    const globeGroup = new THREE.Group();
    scene.add(globeGroup);

    const maxAnisotropy = renderer.capabilities.getMaxAnisotropy();
    const { albedoMap, bumpMap, roughnessMap } = createRealisticEarthTextures(maxAnisotropy);

    const earthGeo = new THREE.SphereGeometry(GLOBE_RADIUS, 72, 54);
    const earthMat = new THREE.MeshStandardMaterial({
      map: albedoMap,
      bumpMap,
      bumpScale: 0.045,
      roughnessMap,
      roughness: 1.0,
      metalness: 0.08,
    });
    const earthMesh = new THREE.Mesh(earthGeo, earthMat);
    globeGroup.add(earthMesh);

    // Raised 3D Country Borders (177 real countries from world-atlas)
    const allBordersGeo = createCountryBorderSegmentsGeometry(GLOBE_RADIUS + 0.01);
    const allBordersMat = new THREE.LineBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.34,
    });
    const allBordersMesh = new THREE.LineSegments(allBordersGeo, allBordersMat);
    globeGroup.add(allBordersMesh);

    // Fresnel Atmospheric Rim Glow Shader
    const atmosGeo = new THREE.SphereGeometry(GLOBE_RADIUS * 1.07, 64, 48);
    const atmosMat = new THREE.ShaderMaterial({
      uniforms: {
        glowColor: { value: new THREE.Color(0x38bdf8) },
      },
      vertexShader: `
        varying vec3 vNormal;
        varying vec3 vWorldPosition;
        void main() {
          vNormal = normalize(normalMatrix * normal);
          vWorldPosition = (modelMatrix * vec4(position, 1.0)).xyz;
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        uniform vec3 glowColor;
        varying vec3 vNormal;
        varying vec3 vWorldPosition;
        void main() {
          vec3 viewDir = normalize(cameraPosition - vWorldPosition);
          float intensity = pow(0.62 - dot(vNormal, viewDir), 3.4);
          gl_FragColor = vec4(glowColor, clamp(intensity, 0.0, 0.65));
        }
      `,
      side: THREE.BackSide,
      blending: THREE.AdditiveBlending,
      transparent: true,
      depthWrite: false,
    });
    const atmosMesh = new THREE.Mesh(atmosGeo, atmosMat);
    globeGroup.add(atmosMesh);

    // Outer orbital tracking ring
    const ringGeo = new THREE.TorusGeometry(GLOBE_RADIUS + 0.36, 0.007, 12, 128);
    const ringMat = new THREE.MeshStandardMaterial({
      color: 0x38bdf8,
      metalness: 0.85,
      roughness: 0.25,
      transparent: true,
      opacity: 0.25,
    });
    const equatorialRing = new THREE.Mesh(ringGeo, ringMat);
    equatorialRing.rotation.x = Math.PI / 2.25;
    equatorialRing.rotation.y = 0.22;
    globeGroup.add(equatorialRing);

    // 3D Active Radar Search Sweep Ring (visible while scanning for attacks)
    const radarGroup = new THREE.Group();
    const radarRingGeo = new THREE.TorusGeometry(GLOBE_RADIUS + 0.14, 0.016, 12, 96);
    const radarRingMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.85,
    });
    const radarRingMesh = new THREE.Mesh(radarRingGeo, radarRingMat);
    radarGroup.add(radarRingMesh);

    const radarMeridianGeo = new THREE.TorusGeometry(GLOBE_RADIUS + 0.16, 0.012, 10, 96);
    const radarMeridianMat = new THREE.MeshBasicMaterial({
      color: 0x22c55e,
      transparent: true,
      opacity: 0.7,
    });
    const radarMeridianMesh = new THREE.Mesh(radarMeridianGeo, radarMeridianMat);
    radarMeridianMesh.rotation.y = Math.PI / 2;
    radarGroup.add(radarMeridianMesh);
    radarGroup.visible = false;
    globeGroup.add(radarGroup);

    // Starfield InstancedMesh (> 20 stars)
    const starCount = 320;
    const starGeo = new THREE.SphereGeometry(0.02, 6, 6);
    const starMat = new THREE.MeshBasicMaterial({ color: 0x94a3b8 });
    const starMesh = new THREE.InstancedMesh(starGeo, starMat, starCount);
    const dummy = new THREE.Object3D();
    for (let i = 0; i < starCount; i++) {
      const r = 15 + (i % 7) * 2.4;
      const theta = ((i * 137.5) % 360) * (Math.PI / 180);
      const phi = Math.acos(2 * ((i * 0.6180339) % 1) - 1);
      dummy.position.set(
        r * Math.sin(phi) * Math.cos(theta),
        r * Math.cos(phi),
        r * Math.sin(phi) * Math.sin(theta),
      );
      const s = 0.55 + (i % 4) * 0.25;
      dummy.scale.set(s, s, s);
      dummy.updateMatrix();
      starMesh.setMatrixAt(i, dummy.matrix);
    }
    starMesh.instanceMatrix.needsUpdate = true;
    starMesh.computeBoundingSphere();
    scene.add(starMesh);

    // Overlay container for highlighted countries, target beacon, origin nodes, attack arcs & packets
    const overlaysGroup = new THREE.Group();
    globeGroup.add(overlaysGroup);

    const serverWorldPos = new THREE.Vector3();
    latLonToVector3(-23.5505, -46.6333, GLOBE_RADIUS + 0.3, serverWorldPos);

    const clickableMeshes: THREE.Mesh[] = [];
    const packetTrackers: Array<{
      curve: THREE.QuadraticBezierCurve3;
      mesh: THREE.Mesh;
      speed: number;
      offset: number;
    }> = [];

    let overlayDisposables: Array<{ dispose: () => void }> = [];

    function clearOverlays() {
      clickableMeshes.length = 0;
      packetTrackers.length = 0;
      while (overlaysGroup.children.length > 0) {
        overlaysGroup.remove(overlaysGroup.children[0]);
      }
      overlayDisposables.forEach((d) => d.dispose());
      overlayDisposables = [];
    }

    function createCompositeBeacon(
      pos: THREE.Vector3,
      colorHex: number,
      isTarget: boolean,
      attack?: AttackVector,
    ): THREE.Group {
      const group = new THREE.Group();
      group.position.copy(pos);
      group.lookAt(pos.clone().multiplyScalar(2));

      // Part 1: Base metallic ring flush to terrain (+ outer cyan halo for hosted server)
      const baseGeo = new THREE.RingGeometry(isTarget ? 0.055 : 0.03, isTarget ? 0.11 : 0.06, 24);
      const baseMat = new THREE.MeshStandardMaterial({
        color: colorHex,
        metalness: 0.75,
        roughness: 0.25,
        side: THREE.DoubleSide,
      });
      const baseRing = new THREE.Mesh(baseGeo, baseMat);
      baseRing.position.z = 0.018;
      group.add(baseRing);

      if (isTarget) {
        const haloGeo = new THREE.RingGeometry(0.145, 0.175, 32);
        const haloMat = new THREE.MeshBasicMaterial({
          color: 0x38bdf8,
          transparent: true,
          opacity: 0.85,
          side: THREE.DoubleSide,
        });
        const haloRing = new THREE.Mesh(haloGeo, haloMat);
        haloRing.position.z = 0.022;
        group.add(haloRing);
        overlayDisposables.push(haloGeo, haloMat);
      }

      // Part 2: Pylon stem
      const stemHeight = isTarget ? 0.3 : 0.14;
      const stemGeo = new THREE.CylinderGeometry(isTarget ? 0.015 : 0.012, isTarget ? 0.022 : 0.018, stemHeight, 10);
      stemGeo.rotateX(Math.PI / 2);
      const stemMat = new THREE.MeshStandardMaterial({
        color: 0xe2e8f0,
        metalness: 0.85,
        roughness: 0.2,
      });
      const stem = new THREE.Mesh(stemGeo, stemMat);
      stem.position.z = stemHeight / 2;
      group.add(stem);

      // Part 3: Crown beacon orb
      const orbGeo = new THREE.SphereGeometry(isTarget ? 0.07 : 0.04, 16, 16);
      const orbMat = new THREE.MeshStandardMaterial({
        color: colorHex,
        emissive: colorHex,
        emissiveIntensity: isTarget ? 0.95 : 0.7,
        roughness: 0.3,
        metalness: 0.2,
      });
      const orb = new THREE.Mesh(orbGeo, orbMat);
      orb.position.z = stemHeight;
      group.add(orb);

      overlayDisposables.push(baseGeo, baseMat, stemGeo, stemMat, orbGeo, orbMat);

      if (attack) {
        const hitGeo = new THREE.SphereGeometry(0.13, 10, 10);
        const hitMat = new THREE.MeshBasicMaterial({ visible: false });
        const hitProxy = new THREE.Mesh(hitGeo, hitMat);
        hitProxy.position.z = stemHeight;
        hitProxy.layers.set(1);
        hitProxy.userData.attack = attack;
        group.add(hitProxy);
        clickableMeshes.push(hitProxy);
        overlayDisposables.push(hitGeo, hitMat);
      }

      return group;
    }

    function rebuildOverlays() {
      clearOverlays();
      const { targetGeo: geo, attacks: attackList, selectedAttackId: activeId } = propsRef.current;

      const tLat = geo?.lat ?? -23.5505;
      const tLon = geo?.lon ?? -46.6333;
      const targetPos = latLonToVector3(tLat, tLon, GLOBE_RADIUS, new THREE.Vector3());
      latLonToVector3(tLat, tLon, GLOBE_RADIUS + 0.36, serverWorldPos);

      // Highlight 3D border of the target hosting country
      const hostCountry = findCountryAtLatLon(tLat, tLon);
      if (hostCountry) {
        const hostBorderGeo = createCountryBorderSegmentsGeometry(
          GLOBE_RADIUS + 0.028,
          (c) => c.id === hostCountry.id,
        );
        const hostBorderMat = new THREE.LineBasicMaterial({
          color: 0x38bdf8,
          transparent: true,
          opacity: 0.95,
        });
        overlaysGroup.add(new THREE.LineSegments(hostBorderGeo, hostBorderMat));
        overlayDisposables.push(hostBorderGeo, hostBorderMat);
      }

      // Target server composite beacon
      const targetBeacon = createCompositeBeacon(targetPos, 0x0ea5e9, true);
      overlaysGroup.add(targetBeacon);

      attackList.forEach((atk, idx) => {
        const originPos = latLonToVector3(atk.originLat, atk.originLon, GLOBE_RADIUS, new THREE.Vector3());
        const isSelected = atk.id === activeId;
        const colorHex = getSeverityHex(atk.severity);

        // Highlight 3D border of the attack origin country
        const originCountryFeat = findCountryAtLatLon(atk.originLat, atk.originLon);
        if (originCountryFeat) {
          const originBorderGeo = createCountryBorderSegmentsGeometry(
            GLOBE_RADIUS + (isSelected ? 0.032 : 0.022),
            (c) => c.id === originCountryFeat.id,
          );
          const originBorderMat = new THREE.LineBasicMaterial({
            color: colorHex,
            transparent: true,
            opacity: isSelected ? 0.98 : 0.65,
          });
          overlaysGroup.add(new THREE.LineSegments(originBorderGeo, originBorderMat));
          overlayDisposables.push(originBorderGeo, originBorderMat);
        }

        // Origin node composite beacon
        const originBeacon = createCompositeBeacon(originPos, colorHex, false, atk);
        overlaysGroup.add(originBeacon);

        // Elevated great-circle Bézier arc
        _v1.copy(originPos);
        _v2.copy(targetPos);
        const dist = _v1.distanceTo(_v2);
        const arcElevation = Math.max(0.35, dist * 0.44);
        _mid.addVectors(_v1, _v2).multiplyScalar(0.5).normalize().multiplyScalar(GLOBE_RADIUS + arcElevation);

        const curve = new THREE.QuadraticBezierCurve3(originPos.clone(), _mid.clone(), targetPos.clone());
        const tubeGeo = new THREE.TubeGeometry(curve, 44, isSelected ? 0.022 : 0.011, 8, false);
        const tubeMat = new THREE.MeshStandardMaterial({
          color: colorHex,
          emissive: colorHex,
          emissiveIntensity: isSelected ? 0.95 : 0.5,
          roughness: 0.35,
          metalness: 0.4,
          transparent: true,
          opacity: isSelected ? 0.96 : 0.68,
        });
        const tubeMesh = new THREE.Mesh(tubeGeo, tubeMat);
        tubeMesh.layers.set(1);
        tubeMesh.userData.attack = atk;
        clickableMeshes.push(tubeMesh);
        overlaysGroup.add(tubeMesh);

        // Traveling attack packet pulse along the arc
        const packetGeo = new THREE.SphereGeometry(isSelected ? 0.044 : 0.03, 12, 12);
        const packetMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
        const packetMesh = new THREE.Mesh(packetGeo, packetMat);
        overlaysGroup.add(packetMesh);

        packetTrackers.push({
          curve,
          mesh: packetMesh,
          speed: 0.3 + (idx % 4) * 0.08,
          offset: (idx * 0.23) % 1,
        });

        overlayDisposables.push(tubeGeo, tubeMat, packetGeo, packetMat);
      });
    }

    function focusOnLatLon(lat: number, lon: number) {
      const dest = latLonToVector3(lat, lon, camera.position.length(), new THREE.Vector3());
      _targetCamPos.copy(dest);
      focusing = true;
    }

    sceneControlsRef.current = { rebuildOverlays, focusOnLatLon };
    rebuildOverlays();

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Raycasting on pointer click (layer 1 = attack nodes/arcs) & hover (earth sphere + layer 1)
    const attackRaycaster = new THREE.Raycaster();
    attackRaycaster.layers.set(1);
    const globeRaycaster = new THREE.Raycaster();
    const mouse = new THREE.Vector2();
    let pointerDownPos = { x: 0, y: 0 };

    const onPointerDown = (e: PointerEvent) => {
      pointerDownPos = { x: e.clientX, y: e.clientY };
    };

    const onPointerUp = (e: PointerEvent) => {
      const dx = e.clientX - pointerDownPos.x;
      const dy = e.clientY - pointerDownPos.y;
      if (Math.hypot(dx, dy) > 6) return;

      const rect = renderer.domElement.getBoundingClientRect();
      mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

      attackRaycaster.setFromCamera(mouse, camera);
      const hits = attackRaycaster.intersectObjects(clickableMeshes, false);
      if (hits.length > 0) {
        const atk = hits[0].object.userData.attack as AttackVector | undefined;
        if (atk) {
          propsRef.current.onSelectAttack(atk);
        }
      }
    };

    let lastHoverCheck = 0;
    const onPointerMove = (e: PointerEvent) => {
      const now = performance.now();
      if (now - lastHoverCheck < 75) return;
      lastHoverCheck = now;

      const rect = renderer.domElement.getBoundingClientRect();
      mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;

      attackRaycaster.setFromCamera(mouse, camera);
      const attackHits = attackRaycaster.intersectObjects(clickableMeshes, false);
      renderer.domElement.style.cursor = attackHits.length > 0 ? 'pointer' : 'grab';

      globeRaycaster.setFromCamera(mouse, camera);
      const globeHits = globeRaycaster.intersectObject(earthMesh, false);
      if (globeHits.length > 0) {
        _hitLocal.copy(globeHits[0].point);
        earthMesh.worldToLocal(_hitLocal);
        const { lat, lon } = vector3ToLatLon(_hitLocal);
        const found = findCountryAtLatLon(lat, lon);
        setHoveredCountry(found ? found.namePt : 'Oceano');
      } else {
        setHoveredCountry(null);
      }
    };

    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointerup', onPointerUp);
    renderer.domElement.addEventListener('pointermove', onPointerMove);

    const onContextLost = (e: Event) => {
      e.preventDefault();
      setContextLost(true);
    };
    const onContextRestored = () => setContextLost(false);
    renderer.domElement.addEventListener('webglcontextlost', onContextLost);
    renderer.domElement.addEventListener('webglcontextrestored', onContextRestored);

    const resizeObserver = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(300, entry.contentRect.width);
        const h = Math.max(300, entry.contentRect.height);
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      }
    });
    resizeObserver.observe(container);

    let frameId = 0;
    let disposed = false;
    const clock = new THREE.Clock();

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) return;
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const delta = Math.min(clock.getDelta(), 0.1);
      const elapsed = clock.getElapsedTime();
      const scanningNow = propsRef.current.isScanning;

      controls.autoRotate =
        !isSoftwareGl &&
        !prefersReducedMotion &&
        (propsRef.current.autoRotate || scanningNow) &&
        !focusing;
      controls.autoRotateSpeed = scanningNow ? 2.4 : 0.45;

      // Active 3D Radar Search Sweep while scanning
      radarGroup.visible = scanningNow;
      if (scanningNow && !prefersReducedMotion) {
        radarGroup.rotation.y = elapsed * 2.2;
        radarGroup.rotation.x = Math.sin(elapsed * 1.4) * 0.65;
      }

      if (focusing) {
        camera.position.x = THREE.MathUtils.damp(camera.position.x, _targetCamPos.x, 4.5, delta);
        camera.position.y = THREE.MathUtils.damp(camera.position.y, _targetCamPos.y, 4.5, delta);
        camera.position.z = THREE.MathUtils.damp(camera.position.z, _targetCamPos.z, 4.5, delta);
        camera.lookAt(0, -0.35, 0);
        if (camera.position.distanceTo(_targetCamPos) < 0.08) {
          focusing = false;
        }
      }

      controls.update();

      if (!prefersReducedMotion) {
        for (const p of packetTrackers) {
          const t = (elapsed * p.speed + p.offset) % 1;
          p.curve.getPoint(t, _v1);
          p.mesh.position.copy(_v1);
        }
      }

      renderer.render(scene, camera);

      // Update 2D screen-space position for the 3D-projected Hosted Server Callout Pin
      const calloutEl = serverCalloutRef.current;
      if (calloutEl) {
        _surfNormal.copy(serverWorldPos).normalize();
        _toCam.copy(camera.position).sub(serverWorldPos).normalize();
        const frontFacing = _surfNormal.dot(_toCam) > 0.05;
        if (frontFacing) {
          _projVec.copy(serverWorldPos).project(camera);
          const canvasW = renderer.domElement.clientWidth || mountRef.current?.clientWidth || 760;
          const canvasH = renderer.domElement.clientHeight || mountRef.current?.clientHeight || 540;
          const sx = (_projVec.x * 0.5 + 0.5) * canvasW;
          const sy = (-_projVec.y * 0.5 + 0.5) * canvasH;
          calloutEl.style.transform = `translate3d(${sx.toFixed(1)}px, ${sy.toFixed(1)}px, 0) translate(-50%, -100%)`;
          calloutEl.style.opacity = '1';
        } else {
          calloutEl.style.opacity = '0';
        }
      }

      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }

    tick();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      resizeObserver.disconnect();
      controls.dispose();
      clearOverlays();
      earthGeo.dispose();
      earthMat.dispose();
      albedoMap.dispose();
      bumpMap.dispose();
      roughnessMap.dispose();
      allBordersGeo.dispose();
      allBordersMat.dispose();
      ringGeo.dispose();
      ringMat.dispose();
      radarRingGeo.dispose();
      radarRingMat.dispose();
      radarMeridianGeo.dispose();
      radarMeridianMat.dispose();
      atmosGeo.dispose();
      atmosMat.dispose();
      starGeo.dispose();
      starMat.dispose();
      envTex.dispose();
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      renderer.domElement.removeEventListener('webglcontextrestored', onContextRestored);
      renderer.dispose();
      if (renderer.domElement.parentNode === container) {
        container.removeChild(renderer.domElement);
      }
      sceneControlsRef.current = null;
    };
  }, []);

  // Update 3D arcs, highlighted country borders & beacons whenever target or attacks change
  useEffect(() => {
    sceneControlsRef.current?.rebuildOverlays();
  }, [targetGeo, attacks, selectedAttackId]);

  // Pan camera to hosted server first whenever targetGeo changes; pan to attack origin when an attack is selected
  useEffect(() => {
    const targetKey = targetGeo ? `${targetGeo.ip}:${targetGeo.lat}:${targetGeo.lon}` : null;
    if (targetKey && targetKey !== prevTargetKeyRef.current) {
      prevTargetKeyRef.current = targetKey;
      sceneControlsRef.current?.focusOnLatLon(targetGeo!.lat, targetGeo!.lon);
      return;
    }
    if (selectedAttackId) {
      const found = attacks.find((a) => a.id === selectedAttackId);
      if (found) {
        sceneControlsRef.current?.focusOnLatLon(found.originLat, found.originLon);
        return;
      }
    }
    if (targetGeo) {
      sceneControlsRef.current?.focusOnLatLon(targetGeo.lat, targetGeo.lon);
    }
  }, [selectedAttackId, attacks, targetGeo]);

  if (contextLost) {
    return (
      <div className="flex h-full min-h-[540px] items-center justify-center rounded-xl border border-slate-800 bg-[#0B0F17] p-6 text-center">
        <div>
          <p className="font-display text-base font-semibold text-slate-200">
            Contexto 3D temporariamente suspenso
          </p>
          <p className="mt-1 text-sm text-slate-400">
            Alvo monitorado: {targetName} ({targetGeo?.country ?? 'Global'})
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="relative h-full w-full min-h-[560px] overflow-hidden rounded-xl border border-slate-800/90 bg-[#0B0F17]">
      <div ref={mountRef} className="h-full w-full" aria-label="Globo 3D realista com países e origens de ataque" />

      {/* 3D-Projected Hosted Server Marker Pinned Over the Exact Globe Coordinates */}
      <div
        ref={serverCalloutRef}
        className="pointer-events-none absolute top-0 left-0 z-10 transition-opacity duration-150"
        style={{ opacity: 0 }}
      >
        <div className="rounded-lg border border-sky-400/70 bg-[#0B0F17]/95 px-2.5 py-1.5 shadow-lg">
          <p className="text-[10px] font-semibold tracking-wide text-sky-300 uppercase">
            {targetGeo ? 'Servidor Hospedado' : 'Ponto de Referência'}
          </p>
          <p className="max-w-[190px] truncate text-xs font-semibold text-slate-100">
            {targetGeo ? targetName : 'Brasil · Aguardando Alvo'}
          </p>
          <p className="max-w-[190px] truncate font-mono text-[10px] text-slate-300">
            {targetGeo
              ? `${targetGeo.city ? `${targetGeo.city}, ` : ''}${targetGeo.country} · ${targetGeo.ip}`
              : 'Insira um site ou device'}
          </p>
        </div>
        <div className="mx-auto h-2.5 w-px bg-sky-400/80" />
      </div>

      {/* Top-Left Hosting Server Details & Focus Action */}
      <div className="pointer-events-none absolute top-4 left-4 z-10 space-y-1.5">
        <div className="pointer-events-auto rounded-lg border border-slate-800 bg-[#0B0F17]/92 px-3.5 py-2.5">
          <div className="flex items-center justify-between gap-3">
            <p className="text-xs font-semibold text-slate-100">
              {isScanning
                ? 'Radar 3D buscando ameaças e portas abertas...'
                : targetGeo
                ? `Servidor: ${targetName}`
                : 'Servidor Hospedado: Aguardando varredura'}
            </p>
            {targetGeo && !isScanning && (
              <button
                type="button"
                onClick={() => sceneControlsRef.current?.focusOnLatLon(targetGeo.lat, targetGeo.lon)}
                className="rounded border border-sky-500/40 bg-sky-500/15 px-2 py-0.5 text-[10px] font-medium text-sky-300 hover:bg-sky-500/25"
              >
                Focar Servidor
              </button>
            )}
          </div>
          <p className="mt-0.5 text-[11px] text-sky-300">
            {targetGeo
              ? `${targetGeo.city ? `${targetGeo.city}, ` : ''}${targetGeo.country} (${targetGeo.countryCode})`
              : 'Mostra o país e provedor real no globo 3D'}
          </p>
          <p className="mt-0.5 font-mono text-[11px] text-slate-400">
            {targetGeo
              ? `IP ${targetGeo.ip} · ${targetGeo.isp}${targetGeo.asn ? ` (${targetGeo.asn})` : ''}`
              : 'Insira um link ou device abaixo'}
          </p>
        </div>

        {hoveredCountry && (
          <div className="inline-block rounded-md border border-slate-800 bg-[#0B0F17]/92 px-2.5 py-1 text-[11px] text-sky-300">
            País no globo: <span className="font-medium text-slate-100">{hoveredCountry}</span>
          </div>
        )}
      </div>

      {/* Top-Right Color Legend */}
      <div className="pointer-events-none absolute top-4 right-4 z-10 hidden flex-wrap items-center gap-3.5 rounded-lg border border-slate-800 bg-[#0B0F17]/92 px-3.5 py-2 text-xs text-slate-300 sm:flex">
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-sky-500" />
          <span>Servidor Hospedado</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-red-500" />
          <span>Crítico</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-amber-500" />
          <span>Alto</span>
        </span>
        <span className="flex items-center gap-1.5">
          <span className="inline-block h-2.5 w-2.5 rounded-sm bg-sky-400" />
          <span>Médio</span>
        </span>
      </div>

      {/* Embedded bottom dock & floating scan overlay slot */}
      {children}
    </div>
  );
}
