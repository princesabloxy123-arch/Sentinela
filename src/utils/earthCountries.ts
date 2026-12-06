import * as THREE from 'three';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import countriesAtlas from 'world-atlas/countries-110m.json';

export interface CountryFeature {
  id: string;
  nameEn: string;
  namePt: string;
  rings: Array<Array<[number, number]>>; // [lon, lat][]
  bbox: [number, number, number, number]; // minLon, minLat, maxLon, maxLat
}

const COUNTRY_NAME_PT: Record<string, string> = {
  Brazil: 'Brasil',
  'United States of America': 'Estados Unidos',
  Russia: 'Rússia',
  China: 'China',
  Germany: 'Alemanha',
  'United Kingdom': 'Reino Unido',
  France: 'França',
  Netherlands: 'Holanda',
  Spain: 'Espanha',
  Portugal: 'Portugal',
  Italy: 'Itália',
  Canada: 'Canadá',
  Mexico: 'México',
  Argentina: 'Argentina',
  Chile: 'Chile',
  Colombia: 'Colômbia',
  Peru: 'Peru',
  India: 'Índia',
  Japan: 'Japão',
  'South Korea': 'Coreia do Sul',
  Australia: 'Austrália',
  'South Africa': 'África do Sul',
  Ukraine: 'Ucrânia',
  Poland: 'Polônia',
  Turkey: 'Turquia',
  'Saudi Arabia': 'Arábia Saudita',
  Egypt: 'Egito',
  Nigeria: 'Nigéria',
  Indonesia: 'Indonésia',
  Vietnam: 'Vietnã',
  Thailand: 'Tailândia',
  Singapore: 'Singapura',
  Sweden: 'Suécia',
  Norway: 'Noruega',
  Finland: 'Finlândia',
  Switzerland: 'Suíça',
  Ireland: 'Irlanda',
  Romania: 'Romênia',
  Greenland: 'Groenlândia',
  Antarctica: 'Antártida',
};

let cachedCountries: CountryFeature[] | null = null;

export function getWorldCountries(): CountryFeature[] {
  if (cachedCountries) return cachedCountries;

  const topology = countriesAtlas as unknown as Topology<{
    countries: GeometryCollection<{ name?: string }>;
  }>;
  const geo = feature(topology, topology.objects.countries);

  const parsed: CountryFeature[] = [];

  for (const feat of geo.features) {
    const nameEn = String(feat.properties?.name || 'Desconhecido');
    const namePt = COUNTRY_NAME_PT[nameEn] || nameEn;
    const rings: Array<Array<[number, number]>> = [];

    if (feat.geometry.type === 'Polygon') {
      for (const ring of feat.geometry.coordinates) {
        rings.push(ring.map(([lon, lat]) => [lon, lat] as [number, number]));
      }
    } else if (feat.geometry.type === 'MultiPolygon') {
      for (const poly of feat.geometry.coordinates) {
        for (const ring of poly) {
          rings.push(ring.map(([lon, lat]) => [lon, lat] as [number, number]));
        }
      }
    }

    if (rings.length === 0) continue;

    let minLon = 180;
    let maxLon = -180;
    let minLat = 90;
    let maxLat = -90;
    for (const ring of rings) {
      for (const [lon, lat] of ring) {
        if (lon < minLon) minLon = lon;
        if (lon > maxLon) maxLon = lon;
        if (lat < minLat) minLat = lat;
        if (lat > maxLat) maxLat = lat;
      }
    }

    parsed.push({
      id: String(feat.id ?? nameEn),
      nameEn,
      namePt,
      rings,
      bbox: [minLon, minLat, maxLon, maxLat],
    });
  }

  cachedCountries = parsed;
  return parsed;
}

function pointInRing(lon: number, lat: number, ring: Array<[number, number]>): boolean {
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i];
    const [xj, yj] = ring[j];
    const intersect = yi > lat !== yj > lat && lon < ((xj - xi) * (lat - yi)) / (yj - yi + 1e-12) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

export function findCountryAtLatLon(lat: number, lon: number): CountryFeature | null {
  const countries = getWorldCountries();
  for (const c of countries) {
    const [minLon, minLat, maxLon, maxLat] = c.bbox;
    if (lon < minLon || lon > maxLon || lat < minLat || lat > maxLat) continue;
    for (const ring of c.rings) {
      if (pointInRing(lon, lat, ring)) {
        return c;
      }
    }
  }
  return null;
}

export function latLonToVector3(
  lat: number,
  lon: number,
  radius: number,
  out = new THREE.Vector3(),
): THREE.Vector3 {
  const phi = THREE.MathUtils.degToRad(90 - lat);
  const theta = THREE.MathUtils.degToRad(lon + 180);
  out.set(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
  return out;
}

export function vector3ToLatLon(vec: THREE.Vector3): { lat: number; lon: number } {
  const normalized = vec.clone().normalize();
  const lat = 90 - THREE.MathUtils.radToDeg(Math.acos(THREE.MathUtils.clamp(normalized.y, -1, 1)));
  const lon = THREE.MathUtils.radToDeg(Math.atan2(normalized.z, -normalized.x)) - 180;
  const wrappedLon = ((lon + 540) % 360) - 180;
  return { lat, lon: wrappedLon };
}

function hash2d(x: number, y: number): number {
  const s = Math.sin(x * 127.1 + y * 311.7) * 43758.5453123;
  return s - Math.floor(s);
}

export function createRealisticEarthTextures(maxAnisotropy: number): {
  albedoMap: THREE.CanvasTexture;
  bumpMap: THREE.CanvasTexture;
  roughnessMap: THREE.CanvasTexture;
} {
  const width = 2048;
  const height = 1024;
  const countries = getWorldCountries();

  const albedoCanvas = document.createElement('canvas');
  albedoCanvas.width = width;
  albedoCanvas.height = height;
  const aCtx = albedoCanvas.getContext('2d')!;

  const bumpCanvas = document.createElement('canvas');
  bumpCanvas.width = width;
  bumpCanvas.height = height;
  const bCtx = bumpCanvas.getContext('2d')!;

  const roughCanvas = document.createElement('canvas');
  roughCanvas.width = width;
  roughCanvas.height = height;
  const rCtx = roughCanvas.getContext('2d')!;

  const projX = (lon: number) => ((lon + 180) / 360) * width;
  const projY = (lat: number) => ((90 - lat) / 180) * height;

  // 1. Ocean Base (Deep bathymetry gradient + low roughness water reflection)
  const oceanGrad = aCtx.createLinearGradient(0, 0, 0, height);
  oceanGrad.addColorStop(0, '#0c233a');
  oceanGrad.addColorStop(0.14, '#081b33');
  oceanGrad.addColorStop(0.5, '#07182d');
  oceanGrad.addColorStop(0.86, '#081a30');
  oceanGrad.addColorStop(1, '#102840');
  aCtx.fillStyle = oceanGrad;
  aCtx.fillRect(0, 0, width, height);

  bCtx.fillStyle = '#141414';
  bCtx.fillRect(0, 0, width, height);

  rCtx.fillStyle = '#484848'; // Smooth reflective ocean (~0.28 roughness)
  rCtx.fillRect(0, 0, width, height);

  // Subtle continental shelf halo around all countries
  aCtx.save();
  aCtx.lineJoin = 'round';
  aCtx.lineCap = 'round';
  for (const country of countries) {
    aCtx.beginPath();
    for (const ring of country.rings) {
      ring.forEach(([lon, lat], idx) => {
        const x = projX(lon);
        const y = projY(lat);
        if (idx === 0) aCtx.moveTo(x, y);
        else aCtx.lineTo(x, y);
      });
    }
    aCtx.strokeStyle = 'rgba(14, 165, 233, 0.14)';
    aCtx.lineWidth = 7;
    aCtx.stroke();
  }
  aCtx.restore();

  // 2. Draw realistic biome-tinted land masses + bump elevation + matte land roughness
  for (const country of countries) {
    const midLat = (country.bbox[1] + country.bbox[3]) * 0.5;
    const absLat = Math.abs(midLat);
    const seed = hash2d(country.bbox[0], country.bbox[1]);

    let landColor = '#1e3a34'; // Temperate lush forest/plain
    if (absLat > 66) {
      landColor = '#cbd5e1'; // Polar / Greenland / Antarctica ice cap
    } else if (absLat > 52) {
      landColor = seed > 0.5 ? '#26413b' : '#2d473d'; // Boreal taiga
    } else if (absLat >= 18 && absLat <= 34 && seed > 0.35) {
      landColor = '#3f4534'; // Subtropical arid/savanna belt
    } else if (absLat < 18) {
      landColor = seed > 0.4 ? '#1b4332' : '#204a38'; // Tropical vegetation
    } else if (seed > 0.65) {
      landColor = '#2b473b';
    }

    const traceCountry = (ctx: CanvasRenderingContext2D) => {
      ctx.beginPath();
      for (const ring of country.rings) {
        ring.forEach(([lon, lat], idx) => {
          const x = projX(lon);
          const y = projY(lat);
          if (idx === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        });
        ctx.closePath();
      }
    };

    // Albedo fill + sharp border
    traceCountry(aCtx);
    aCtx.fillStyle = landColor;
    aCtx.fill();
    aCtx.strokeStyle = 'rgba(125, 211, 252, 0.34)';
    aCtx.lineWidth = 1.0;
    aCtx.stroke();

    // Bump elevation fill (land raised above ocean)
    traceCountry(bCtx);
    const elev = Math.round(135 + seed * 65);
    bCtx.fillStyle = `rgb(${elev},${elev},${elev})`;
    bCtx.fill();
    bCtx.strokeStyle = '#606060';
    bCtx.lineWidth = 1.5;
    bCtx.stroke();

    // Roughness map (land matte ~0.85)
    traceCountry(rCtx);
    rCtx.fillStyle = '#dadada';
    rCtx.fill();
  }

  // 3. Subtle terrain relief noise & populated coastal city specks
  for (let i = 0; i < 4200; i++) {
    const x = Math.floor(hash2d(i, 1.3) * width);
    const y = Math.floor(hash2d(i, 7.9) * height);
    const bumpVal = bCtx.getImageData(x, y, 1, 1).data[0];
    if (bumpVal > 100) {
      const r = hash2d(x, y);
      if (r > 0.72) {
        // Subtle mountain ridge highlight on bump & albedo
        bCtx.fillStyle = 'rgba(255, 255, 255, 0.28)';
        bCtx.fillRect(x, y, 3, 2);
        aCtx.fillStyle = 'rgba(226, 232, 240, 0.08)';
        aCtx.fillRect(x, y, 2, 2);
      } else if (r < 0.06) {
        // Subtle warm coastal/urban light node
        aCtx.fillStyle = 'rgba(251, 191, 36, 0.45)';
        aCtx.fillRect(x, y, 2, 2);
      }
    }
  }

  // 4. Subtle lat/lon tactical graticule over ocean & continents
  aCtx.strokeStyle = 'rgba(56, 189, 248, 0.07)';
  aCtx.lineWidth = 1;
  for (let lon = -180; lon <= 180; lon += 15) {
    const x = projX(lon);
    aCtx.beginPath();
    aCtx.moveTo(x, 0);
    aCtx.lineTo(x, height);
    aCtx.stroke();
  }
  for (let lat = -75; lat <= 75; lat += 15) {
    const y = projY(lat);
    aCtx.beginPath();
    aCtx.moveTo(0, y);
    aCtx.lineTo(width, y);
    aCtx.stroke();
  }

  const albedoMap = new THREE.CanvasTexture(albedoCanvas);
  albedoMap.colorSpace = THREE.SRGBColorSpace;
  albedoMap.anisotropy = maxAnisotropy;
  albedoMap.needsUpdate = true;

  const bumpMap = new THREE.CanvasTexture(bumpCanvas);
  bumpMap.colorSpace = THREE.NoColorSpace;
  bumpMap.anisotropy = maxAnisotropy;
  bumpMap.needsUpdate = true;

  const roughnessMap = new THREE.CanvasTexture(roughCanvas);
  roughnessMap.colorSpace = THREE.NoColorSpace;
  roughnessMap.anisotropy = maxAnisotropy;
  roughnessMap.needsUpdate = true;

  return { albedoMap, bumpMap, roughnessMap };
}

export function createCountryBorderSegmentsGeometry(
  radius: number,
  filterCountries?: (c: CountryFeature) => boolean,
): THREE.BufferGeometry {
  const countries = getWorldCountries();
  const positions: number[] = [];
  const pA = new THREE.Vector3();
  const pB = new THREE.Vector3();

  for (const country of countries) {
    if (filterCountries && !filterCountries(country)) continue;
    for (const ring of country.rings) {
      for (let i = 0; i < ring.length - 1; i++) {
        const [lonA, latA] = ring[i];
        const [lonB, latB] = ring[i + 1];
        // Skip antimeridian wrap artifacts
        if (Math.abs(lonA - lonB) > 90) continue;
        latLonToVector3(latA, lonA, radius, pA);
        latLonToVector3(latB, lonB, radius, pB);
        positions.push(pA.x, pA.y, pA.z, pB.x, pB.y, pB.z);
      }
    }
  }

  const geometry = new THREE.BufferGeometry();
  geometry.setAttribute('position', new THREE.Float32BufferAttribute(positions, 3));
  return geometry;
}
