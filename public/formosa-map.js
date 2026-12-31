/* Motor de mapa vectorial offline estilo Google Maps para Ciudad de Formosa y alrededores.
   Usa exclusivamente datos locales precompilados (window.FORMOSA_MAP_DATA) — CERO llamadas a API en runtime.
   Soporta zoom profundo hasta 22x (nivel 2–4 manzanas / esquina exacta), arrastre, pinch-to-zoom,
   sugerencias offline de calles/barrios y geocodificación inversa offline. */

window.FormosaMap = (() => {
  'use strict';

  const DATA = window.FORMOSA_MAP_DATA;
  const W = DATA.w;
  const H = DATA.h;
  const BOUNDS = DATA.bounds;

  // Índice precomputado de segmentos nombrados + índice único de calles/barrios para búsqueda instantánea offline
  const namedSegments = [];
  const streetCenters = new Map();

  function formatRoadLabel(name) {
    if (!name) return '';
    const trimmed = name.trim();
    if (!trimmed || trimmed.toUpperCase() === 'NO' || trimmed.length < 2) return '';
    return trimmed
      .replace(/^Avenida\s+/i, 'Av. ')
      .replace(/\bDoctor\s+/gi, 'Dr. ')
      .replace(/\bGeneral\s+/gi, 'Gral. ')
      .replace(/\bPresidente\s+/gi, 'Pres. ')
      .replace(/^Pasaje\s+/i, 'Pje. ')
      .replace(/^Ruta Nacional\s+/i, 'RN ');
  }

  for (let tier = 0; tier < DATA.roads.length; tier++) {
    for (const [nameIdx, flat] of DATA.roads[tier]) {
      if (!nameIdx || flat.length < 4) continue;
      const name = DATA.names[nameIdx];
      const shortName = formatRoadLabel(name);
      if (!shortName) continue;
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      for (let i = 0; i < flat.length; i += 2) {
        const x = flat[i], y = flat[i + 1];
        if (x < minX) minX = x;
        if (x > maxX) maxX = x;
        if (y < minY) minY = y;
        if (y > maxY) maxY = y;
      }
      namedSegments.push({ tier, name, shortName, flat, minX, maxX, minY, maxY });

      const mid = Math.floor(flat.length / 4) * 2;
      const mx = flat[mid], my = flat[mid + 1];
      const existing = streetCenters.get(name);
      if (!existing) {
        streetCenters.set(name, { name, tier, sx: mx, sy: my, n: 1 });
      } else {
        existing.sx += mx;
        existing.sy += my;
        existing.n += 1;
        if (tier < existing.tier) existing.tier = tier;
      }
    }
  }

  const searchIndex = [];
  for (const [px, py, pname, kind] of DATA.places) {
    if (kind === 0) continue;
    searchIndex.push({
      label: pname,
      sub: 'Barrio / Zona',
      low: pname.toLowerCase(),
      x: px,
      y: py,
      zoom: 7.5,
      priority: kind === 1 ? 1 : 2
    });
  }
  for (const s of streetCenters.values()) {
    searchIndex.push({
      label: s.name,
      sub: s.tier <= 1 ? 'Ruta / Avenida principal' : 'Calle',
      low: s.name.toLowerCase(),
      x: Math.round(s.sx / s.n),
      y: Math.round(s.sy / s.n),
      zoom: s.tier <= 1 ? 8.5 : 12.0,
      priority: s.tier <= 1 ? 1 : 3
    });
  }

  function latLngToXY(lat, lng) {
    const nx = (lng - BOUNDS.west) / (BOUNDS.east - BOUNDS.west);
    const ny = (BOUNDS.north - lat) / (BOUNDS.north - BOUNDS.south);
    return {
      x: Math.round(Math.max(10, Math.min(W - 10, nx * W))),
      y: Math.round(Math.max(10, Math.min(H - 10, ny * H))),
      inBounds: nx >= -0.05 && nx <= 1.05 && ny >= -0.05 && ny <= 1.05
    };
  }

  function xyToLatLng(x, y) {
    const lng = BOUNDS.west + (x / W) * (BOUNDS.east - BOUNDS.west);
    const lat = BOUNDS.north - (y / H) * (BOUNDS.north - BOUNDS.south);
    return { lat: Number(lat.toFixed(5)), lng: Number(lng.toFixed(5)) };
  }

  function distToSegmentSq(px, py, x1, y1, x2, y2) {
    let dx = x2 - x1, dy = y2 - y1;
    let t = 0;
    if (dx !== 0 || dy !== 0) {
      t = ((px - x1) * dx + (py - y1) * dy) / (dx * dx + dy * dy);
      if (t < 0) t = 0;
      else if (t > 1) t = 1;
    }
    const cx = x1 + t * dx;
    const cy = y1 + t * dy;
    const ex = px - cx;
    const ey = py - cy;
    return ex * ex + ey * ey;
  }

  // Geocodificación inversa 100% offline: devuelve calle exacta, cruce cercano y barrio real
  function describeLocation(x, y) {
    const bestByStreet = new Map();
    const searchPad = 48;
    for (const seg of namedSegments) {
      if (x < seg.minX - searchPad || x > seg.maxX + searchPad || y < seg.minY - searchPad || y > seg.maxY + searchPad) {
        continue;
      }
      const f = seg.flat;
      let minSq = Infinity;
      for (let i = 0; i < f.length - 2; i += 2) {
        const sq = distToSegmentSq(x, y, f[i], f[i + 1], f[i + 2], f[i + 3]);
        if (sq < minSq) minSq = sq;
      }
      const prev = bestByStreet.get(seg.name);
      if (prev === undefined || minSq < prev) bestByStreet.set(seg.name, minSq);
    }

    const sortedStreets = [...bestByStreet.entries()]
      .map(([name, sq]) => ({ name, dist: Math.sqrt(sq) }))
      .sort((a, b) => a.dist - b.dist);

    let nearestPlace = null;
    let placeDist = Infinity;
    for (const [px, py, pname, kind] of DATA.places) {
      if (kind === 0) continue;
      const d = Math.hypot(px - x, py - y);
      if (d < placeDist) {
        placeDist = d;
        nearestPlace = pname;
      }
    }

    const geo = xyToLatLng(x, y);
    const s1 = sortedStreets[0] && sortedStreets[0].dist < 22 ? sortedStreets[0] : null;
    const s2 = sortedStreets[1] && sortedStreets[1].dist < 24 && s1 && sortedStreets[1].name !== s1.name ? sortedStreets[1] : null;

    let streetText = '';
    if (s1 && s2 && s2.dist < 14) {
      streetText = `${s1.name} y ${s2.name}`;
    } else if (s1) {
      streetText = s1.name;
    }

    const barrioText = placeDist < 190 && nearestPlace ? nearestPlace : 'Zona rural / alrededores de Formosa';
    const fullText = streetText
      ? (placeDist < 190 && nearestPlace ? `${streetText} · ${nearestPlace}` : `${streetText} · Alrededores`)
      : (placeDist < 190 && nearestPlace ? `Zona ${nearestPlace}` : 'Zona rural / campo · Alrededores de Formosa');

    return {
      x: Math.round(x),
      y: Math.round(y),
      lat: geo.lat,
      lng: geo.lng,
      street: streetText,
      barrio: barrioText,
      text: fullText
    };
  }

  function suggestPlaces(query, limit = 6) {
    const q = (query || '').trim().toLowerCase();
    if (q.length < 2) return [];
    const scored = [];
    for (const item of searchIndex) {
      const idx = item.low.indexOf(q);
      if (idx === -1) continue;
      const score = (idx === 0 ? 0 : 10) + item.priority;
      scored.push({ ...item, score });
    }
    scored.sort((a, b) => a.score - b.score || a.label.length - b.label.length);
    return scored.slice(0, limit);
  }

  function searchPlace(query) {
    const list = suggestPlaces(query, 1);
    return list.length ? list[0] : null;
  }

  function createController(containerEl, opts = {}) {
    containerEl.replaceChildren();
    const canvas = document.createElement('canvas');
    canvas.className = 'formosa-map-canvas';
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', 'Mapa interactivo vectorial de Ciudad de Formosa y alrededores');
    containerEl.appendChild(canvas);
    const ctx = canvas.getContext('2d');

    const MIN_ZOOM = 0.95;
    const MAX_ZOOM = 22.0; // Acercamiento hasta 2–4 manzanas / esquina exacta

    let zoom = opts.initialZoom || 1.2;
    let cx = 1120;
    let cy = 1040;
    let pickerPin = null;
    let pickerIsLost = false;
    let petPins = [];
    let selectedPetId = null;
    let onSelectPet = null;

    let cw = 640;
    let ch = 400;
    let dpr = 1;

    function resize() {
      const rect = containerEl.getBoundingClientRect();
      const rawW = rect.width || containerEl.clientWidth || 640;
      if (rawW < 40) return; // contenedor oculto todavía
      cw = Math.round(rawW);
      ch = Math.max(280, Math.round(opts.height || Math.min(480, cw * 0.74)));
      dpr = Math.max(1, Math.min(2, window.devicePixelRatio || 1));
      canvas.style.width = cw + 'px';
      canvas.style.height = ch + 'px';
      canvas.width = Math.round(cw * dpr);
      canvas.height = Math.round(ch * dpr);
      draw();
    }

    function baseScale() {
      return Math.min(cw / W, ch / H);
    }

    function worldToScreen(wx, wy) {
      const s = baseScale() * zoom;
      return [(wx - cx) * s + cw / 2, (wy - cy) * s + ch / 2];
    }

    function screenToWorld(sx, sy) {
      const s = baseScale() * zoom;
      return { x: (sx - cw / 2) / s + cx, y: (sy - ch / 2) / s + cy };
    }

    function clampCamera() {
      zoom = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, zoom));
      const pad = 120;
      cx = Math.max(-pad, Math.min(W + pad, cx));
      cy = Math.max(-pad, Math.min(H + pad, cy));
    }

    function drawPoly(flat) {
      if (flat.length < 6) return;
      ctx.beginPath();
      ctx.moveTo(flat[0], flat[1]);
      for (let i = 2; i < flat.length; i += 2) ctx.lineTo(flat[i], flat[i + 1]);
      ctx.closePath();
      ctx.fill();
    }

    function drawLine(flat) {
      if (flat.length < 4) return;
      ctx.beginPath();
      ctx.moveTo(flat[0], flat[1]);
      for (let i = 2; i < flat.length; i += 2) ctx.lineTo(flat[i], flat[i + 1]);
      ctx.stroke();
    }

    function draw() {
      if (!cw || !ch) return;
      const s = baseScale() * zoom;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      // 1. Fondo terreno estilo Google Maps
      ctx.fillStyle = '#f2f1ec';
      ctx.fillRect(0, 0, cw, ch);

      const visMinX = cx - (cw / 2) / s - 80;
      const visMaxX = cx + (cw / 2) / s + 80;
      const visMinY = cy - (ch / 2) / s - 80;
      const visMaxY = cy + (ch / 2) / s + 80;

      ctx.save();
      ctx.translate(cw / 2, ch / 2);
      ctx.scale(s, s);
      ctx.translate(-cx, -cy);

      // 2. Parques y plazas
      ctx.fillStyle = '#cdeac6';
      for (const p of DATA.parks) drawPoly(p);

      // 3. Agua (Río Paraguay, Laguna Oca, Riacho Formosa)
      ctx.fillStyle = '#aadaff';
      for (const wp of DATA.waterPolys) drawPoly(wp);
      ctx.fillStyle = '#e7ecdf';
      for (const wi of DATA.waterIslands || []) drawPoly(wi);

      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';
      for (const [isRiver, , flat] of DATA.waterLines) {
        ctx.strokeStyle = '#9acff8';
        ctx.lineWidth = isRiver ? Math.max(2.6, 5.2 / Math.sqrt(zoom)) : Math.max(1.2, 2.4 / Math.sqrt(zoom));
        drawLine(flat);
      }

      // 4. Pista Aeropuerto El Pucú
      ctx.strokeStyle = '#d3d5d9';
      ctx.lineWidth = 7;
      for (const rw of DATA.runways) drawLine(rw);

      // 5. Calles y avenidas (ancho proporcional al zoom hasta 22x para que a nivel manzana parezca Maps)
      const px = 1 / s; // 1 pixel de pantalla en unidades del mundo

      // Tier 4: Calles residenciales
      const resScreenPx = Math.min(11, Math.max(1.1, zoom * 0.78));
      const resW = resScreenPx * px;
      ctx.strokeStyle = zoom < 2.2 ? '#dfddd5' : '#cfcdc4';
      ctx.lineWidth = resW + (zoom < 2.2 ? 0.6 : 1.8) * px;
      for (const [, flat] of DATA.roads[4]) drawLine(flat);
      if (zoom >= 1.7) {
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = resW;
        for (const [, flat] of DATA.roads[4]) drawLine(flat);
      }

      // Tier 3 y Tier 2: Terciarias y secundarias
      const secScreenPx = Math.min(14, Math.max(2.2, zoom * 1.05));
      const secW = secScreenPx * px;
      ctx.strokeStyle = '#c8c5ba';
      ctx.lineWidth = secW + 2.0 * px;
      for (const [, flat] of DATA.roads[3]) drawLine(flat);
      for (const [, flat] of DATA.roads[2]) drawLine(flat);
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = secW;
      for (const [, flat] of DATA.roads[3]) drawLine(flat);
      for (const [, flat] of DATA.roads[2]) drawLine(flat);

      // Tier 1: Avenidas primarias
      const priScreenPx = Math.min(16, Math.max(3.2, zoom * 1.25));
      const priW = priScreenPx * px;
      ctx.strokeStyle = '#ddb857';
      ctx.lineWidth = priW + 2.2 * px;
      for (const [, flat] of DATA.roads[1]) drawLine(flat);
      ctx.strokeStyle = '#fff5cc';
      ctx.lineWidth = priW;
      for (const [, flat] of DATA.roads[1]) drawLine(flat);

      // Tier 0: Rutas troncales (RN 11, RN 81, Circunvalación)
      const trkScreenPx = Math.min(18, Math.max(4.0, zoom * 1.4));
      const trkW = trkScreenPx * px;
      ctx.strokeStyle = '#cf9427';
      ctx.lineWidth = trkW + 2.4 * px;
      for (const [, flat] of DATA.roads[0]) drawLine(flat);
      ctx.strokeStyle = '#fad976';
      ctx.lineWidth = trkW;
      for (const [, flat] of DATA.roads[0]) drawLine(flat);

      ctx.restore();

      // ==================== ETIQUETAS RESPONSIVAS CON COLISIÓN ROTADA REAL (OBB / SAT) ====================
      // Usa cajas orientadas (OBB) en lugar de cuadrados alineados a ejes:
      // vital en Formosa porque el casco céntrico está trazado a ~45° y así calles paralelas
      // contiguas (ej: Maipú, Juan José Silva y Corrientes) NUNCA se bloquean entre sí.
      const placedOBBs = [];

      function makeOBB(cx0, cy0, w, h, ang) {
        const hw = w * 0.5 + 3;
        const hh = h * 0.5 + 2;
        const c = Math.cos(ang);
        const s = Math.sin(ang);
        const r = Math.hypot(hw, hh);
        return { cx: cx0, cy: cy0, hw, hh, c, s, r };
      }

      function obbsOverlap(a, b) {
        const dx = b.cx - a.cx;
        const dy = b.cy - a.cy;
        // Filtro rápido por radio envolvente
        const rr = a.r + b.r;
        if (dx * dx + dy * dy > rr * rr) return false;

        // 4 ejes separadores (2 de A, 2 de B)
        const axes = [
          [a.c, a.s],
          [-a.s, a.c],
          [b.c, b.s],
          [-b.s, b.c]
        ];
        for (const [ax, ay] of axes) {
          const dist = Math.abs(dx * ax + dy * ay);
          const ra = a.hw * Math.abs(a.c * ax + a.s * ay) + a.hh * Math.abs(-a.s * ax + a.c * ay);
          const rb = b.hw * Math.abs(b.c * ax + b.s * ay) + b.hh * Math.abs(-b.s * ax + b.c * ay);
          if (dist > ra + rb) return false;
        }
        return true;
      }

      function canPlaceOBB(cx0, cy0, w, h, ang = 0) {
        const obb = makeOBB(cx0, cy0, w, h, ang);
        if (cx0 + obb.r < 0 || cx0 - obb.r > cw || cy0 + obb.r < 0 || cy0 - obb.r > ch) return false;
        for (const other of placedOBBs) {
          if (obbsOverlap(obb, other)) return false;
        }
        placedOBBs.push(obb);
        return true;
      }

      ctx.textAlign = 'center';
      ctx.textBaseline = 'middle';

      // Etiqueta Río Paraguay
      const [rx, ry] = worldToScreen(1560, 1180);
      if (rx > -40 && rx < cw + 40 && ry > -40 && ry < ch + 40) {
        ctx.save();
        ctx.translate(rx, ry);
        ctx.rotate(-0.9);
        ctx.font = 'italic 700 12px "Plus Jakarta Sans", sans-serif';
        ctx.fillStyle = '#256b9c';
        ctx.fillText('RÍO PARAGUAY', 0, 0);
        ctx.restore();
      }

      // Al acercar (>= 3.5x), los barrios pasan a ser marcas suaves de fondo para que NINGUNA calle quede tapada
      const streetPriorityMode = zoom >= 3.5;

      function drawBarrioLabels() {
        const placesOrdered = [...DATA.places].sort((a, b) => a[3] - b[3]);
        for (const [px0, py0, pname, kind] of placesOrdered) {
          if (kind === 0 && zoom > 2.2) continue;
          if (kind === 2 && zoom < 1.05) continue;
          if (px0 < visMinX || px0 > visMaxX || py0 < visMinY || py0 > visMaxY) continue;
          const [sx, sy] = worldToScreen(px0, py0);
          const fontSize = streetPriorityMode
            ? (kind <= 1 ? 12.5 : 11)
            : (kind === 0 ? 14 : kind === 1 ? 11.5 : 10);
          ctx.font = `${kind <= 1 ? '800' : '700'} ${fontSize}px "Plus Jakarta Sans", sans-serif`;
          const labelTxt = streetPriorityMode ? pname.toUpperCase() : pname;
          const tw = ctx.measureText(labelTxt).width;
          if (!streetPriorityMode && !canPlaceOBB(sx, sy, tw, fontSize + 2, 0)) continue;
          ctx.lineWidth = streetPriorityMode ? 2.4 : 3.5;
          ctx.strokeStyle = streetPriorityMode ? 'rgba(242,241,236,0.62)' : 'rgba(255,255,255,0.92)';
          ctx.strokeText(labelTxt, sx, sy);
          ctx.fillStyle = streetPriorityMode
            ? 'rgba(40, 56, 52, 0.30)'
            : (kind === 0 ? '#161e1c' : kind === 1 ? '#253531' : '#4a5a56');
          ctx.fillText(labelTxt, sx, sy);
        }
      }

      if (streetPriorityMode) drawBarrioLabels();

      // Etiquetas de calles RESPONSIVAS con múltiples puntos candidatos por calle:
      // si un cruce ocupa el punto medio, desliza automáticamente a la cuadra siguiente sin omitir la calle.
      const maxRoadTier = zoom >= 2.2 ? 4 : zoom >= 1.55 ? 3 : zoom >= 1.15 ? 1 : 0;
      const placedByStreet = new Map();
      const sameStreetMinDist = zoom >= 9 ? 165 : zoom >= 5 ? 190 : 220;

      // Agrupar subtramos visibles por segmento
      const streetCandidates = [];
      for (const seg of namedSegments) {
        if (seg.tier > maxRoadTier) continue;
        if (seg.maxX < visMinX || seg.minX > visMaxX || seg.maxY < visMinY || seg.minY > visMaxY) continue;

        const f = seg.flat;
        const slots = [];
        let maxLenSq = 0;
        for (let i = 0; i < f.length - 2; i += 2) {
          const [x1, y1] = worldToScreen(f[i], f[i + 1]);
          const [x2, y2] = worldToScreen(f[i + 2], f[i + 3]);
          // Ignorar tramos totalmente fuera de pantalla
          if (Math.max(x1, x2) < 8 || Math.min(x1, x2) > cw - 8 || Math.max(y1, y2) < 8 || Math.min(y1, y2) > ch - 8) continue;
          const dx = x2 - x1, dy = y2 - y1;
          const lsq = dx * dx + dy * dy;
          const minPx = zoom >= 6 ? 12 : (seg.tier <= 1 ? 16 : 20);
          if (lsq < minPx * minPx) continue;
          if (lsq > maxLenSq) maxLenSq = lsq;

          let ang = Math.atan2(dy, dx);
          if (ang > Math.PI / 2) ang -= Math.PI;
          if (ang < -Math.PI / 2) ang += Math.PI;

          // Probar centro y, en tramos largos, también 28% y 72% para sortear cruces ocupados
          const fracs = lsq > 140 * 140 ? [0.5, 0.28, 0.72] : [0.5];
          for (const fr of fracs) {
            const sx = x1 + dx * fr;
            const sy = y1 + dy * fr;
            if (sx >= 16 && sx <= cw - 16 && sy >= 12 && sy <= ch - 12) {
              slots.push({ sx, sy, ang, lsq });
            }
          }
        }
        if (slots.length === 0) continue;
        slots.sort((a, b) => b.lsq - a.lsq);
        streetCandidates.push({ seg, slots, maxLenSq });
      }

      streetCandidates.sort((a, b) => a.seg.tier - b.seg.tier || b.maxLenSq - a.maxLenSq);

      // Escala tipográfica responsiva y fluida según zoom
      const zMajor = Math.max(0, Math.min(1, (zoom - 1.2) / 9.5));
      const zSec = Math.max(0, Math.min(1, (zoom - 1.6) / 9.5));
      const zRes = Math.max(0, Math.min(1, (zoom - 2.2) / 9.5));

      for (const c of streetCandidates) {
        const { seg, slots } = c;
        const fs = seg.tier <= 1
          ? (9.5 + zMajor * 4.0)   // 9.5px -> 13.5px
          : seg.tier <= 3
            ? (9.0 + zSec * 3.8)   // 9.0px -> 12.8px
            : (8.4 + zRes * 3.8);  // 8.4px -> 12.2px

        const roundedFs = Math.round(fs * 10) / 10;
        ctx.font = `${seg.tier <= 1 ? '800' : '700'} ${roundedFs}px "Plus Jakarta Sans", sans-serif`;
        const tw = ctx.measureText(seg.shortName).width;

        const prevPts = placedByStreet.get(seg.shortName);
        for (const slot of slots) {
          if (prevPts) {
            let tooClose = false;
            for (const [ox, oy] of prevPts) {
              if (Math.hypot(ox - slot.sx, oy - slot.sy) < sameStreetMinDist) { tooClose = true; break; }
            }
            if (tooClose) continue;
          }

          if (!canPlaceOBB(slot.sx, slot.sy, tw, roundedFs + 1, slot.ang)) continue;

          ctx.save();
          ctx.translate(slot.sx, slot.sy);
          ctx.rotate(slot.ang);
          ctx.lineWidth = roundedFs >= 11 ? 3.8 : 3.0;
          ctx.strokeStyle = 'rgba(255,255,255,0.96)';
          ctx.strokeText(seg.shortName, 0, 0);
          ctx.fillStyle = seg.tier === 0 ? '#7d4f00' : seg.tier <= 2 ? '#1f2629' : '#313a3e';
          ctx.fillText(seg.shortName, 0, 0);
          ctx.restore();

          if (!prevPts) placedByStreet.set(seg.shortName, [[slot.sx, slot.sy]]);
          else prevPts.push([slot.sx, slot.sy]);
          break; // ya colocamos esta porción de calle en un espacio libre
        }
      }

      if (!streetPriorityMode) drawBarrioLabels();

      // ==================== PINES ====================
      for (const pet of petPins) {
        if (!pet.coords) continue;
        const [sx, sy] = worldToScreen(pet.coords.x, pet.coords.y);
        if (sx < -25 || sx > cw + 25 || sy < -25 || sy > ch + 25) continue;
        const isLost = pet.kind === 'lost';
        const color = isLost ? '#187544' : '#c62828';
        const isSel = pet.id === selectedPetId;

        ctx.beginPath();
        ctx.arc(sx, sy, isSel ? 22 : 16, 0, Math.PI * 2);
        ctx.fillStyle = isLost ? 'rgba(24,117,68,0.22)' : 'rgba(198,40,40,0.22)';
        ctx.fill();

        ctx.beginPath();
        ctx.arc(sx, sy, isSel ? 13 : 10.5, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();
        ctx.lineWidth = isSel ? 3 : 2.2;
        ctx.strokeStyle = '#ffffff';
        ctx.stroke();

        ctx.font = '800 9px "JetBrains Mono", monospace';
        ctx.fillStyle = '#ffffff';
        ctx.fillText(pet.code.slice(-2), sx, sy + 0.5);

        if (isSel) {
          ctx.fillStyle = '#161e1c';
          ctx.beginPath();
          ctx.roundRect(sx - 23, sy - 34, 46, 18, 6);
          ctx.fill();
          ctx.fillStyle = '#ffffff';
          ctx.font = '700 10px "JetBrains Mono", monospace';
          ctx.fillText(`#${pet.code}`, sx, sy - 25);
        }
      }

      if (pickerPin) {
        const [sx, sy] = worldToScreen(pickerPin.x, pickerPin.y);
        const color = pickerIsLost ? '#187544' : '#c62828';
        ctx.beginPath();
        ctx.arc(sx, sy, 20, 0, Math.PI * 2);
        ctx.fillStyle = pickerIsLost ? 'rgba(24,117,68,0.22)' : 'rgba(198,40,40,0.22)';
        ctx.fill();

        ctx.save();
        ctx.translate(sx, sy);
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.bezierCurveTo(-13, -12, -14, -29, 0, -29);
        ctx.bezierCurveTo(14, -29, 13, -12, 0, 0);
        ctx.closePath();
        ctx.fillStyle = color;
        ctx.fill();
        ctx.lineWidth = 2.5;
        ctx.strokeStyle = '#ffffff';
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(0, -18, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = '#ffffff';
        ctx.fill();
        ctx.restore();
      }

      // Badge sutil de escala y modo offline
      const zoomLabel = zoom >= 12 ? 'Nivel manzana' : zoom >= 5 ? 'Nivel barrio' : 'Vista ciudad';
      ctx.textAlign = 'right';
      ctx.font = '600 10px "Plus Jakarta Sans", sans-serif';
      ctx.fillStyle = 'rgba(22,30,28,0.62)';
      ctx.fillText(`${zoomLabel} (${zoom.toFixed(1)}×) · Mapa offline`, cw - 8, ch - 10);
    }

    // ==================== INTERACCIÓN ====================
    const pointers = new Map();
    let dragging = false;
    let moved = false;
    let lastX = 0, lastY = 0;
    let pinchDist = 0;

    canvas.addEventListener('pointerdown', (e) => {
      canvas.setPointerCapture(e.pointerId);
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pointers.size === 1) {
        dragging = true;
        moved = false;
        lastX = e.clientX;
        lastY = e.clientY;
      } else if (pointers.size === 2) {
        dragging = false;
        moved = true;
        const [a, b] = [...pointers.values()];
        pinchDist = Math.hypot(a.x - b.x, a.y - b.y);
      }
    });

    canvas.addEventListener('pointermove', (e) => {
      if (!pointers.has(e.pointerId)) return;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });

      if (pointers.size === 2) {
        const [a, b] = [...pointers.values()];
        const dist = Math.hypot(a.x - b.x, a.y - b.y);
        if (pinchDist > 10) {
          zoom *= dist / pinchDist;
          clampCamera();
          draw();
        }
        pinchDist = dist;
        return;
      }

      if (!dragging) return;
      const dx = e.clientX - lastX;
      const dy = e.clientY - lastY;
      if (Math.hypot(dx, dy) > 4) moved = true;
      lastX = e.clientX;
      lastY = e.clientY;
      const s = baseScale() * zoom;
      cx -= dx / s;
      cy -= dy / s;
      clampCamera();
      draw();
    });

    function endPointer(e) {
      if (!pointers.has(e.pointerId)) return;
      const wasTap = pointers.size === 1 && !moved;
      pointers.delete(e.pointerId);
      if (pointers.size === 0) dragging = false;

      if (wasTap) {
        const rect = canvas.getBoundingClientRect();
        const sx = e.clientX - rect.left;
        const sy = e.clientY - rect.top;

        if (petPins.length > 0 && onSelectPet) {
          let hit = null, bestD = 24;
          for (const pet of petPins) {
            if (!pet.coords) continue;
            const [px0, py0] = worldToScreen(pet.coords.x, pet.coords.y);
            const d = Math.hypot(px0 - sx, py0 - sy);
            if (d < bestD) { bestD = d; hit = pet; }
          }
          if (hit) {
            onSelectPet(hit);
            return;
          }
        }

        if (opts.onPick) {
          const world = screenToWorld(sx, sy);
          const wx = Math.max(10, Math.min(W - 10, world.x));
          const wy = Math.max(10, Math.min(H - 10, world.y));
          const info = describeLocation(wx, wy);
          opts.onPick(info);
        }
      }
    }

    canvas.addEventListener('pointerup', endPointer);
    canvas.addEventListener('pointercancel', endPointer);

    canvas.addEventListener('wheel', (e) => {
      e.preventDefault();
      const rect = canvas.getBoundingClientRect();
      const sx = e.clientX - rect.left;
      const sy = e.clientY - rect.top;
      const before = screenToWorld(sx, sy);
      const factor = e.deltaY < 0 ? 1.32 : 0.76;
      zoom *= factor;
      clampCamera();
      const after = screenToWorld(sx, sy);
      cx += before.x - after.x;
      cy += before.y - after.y;
      clampCamera();
      draw();
    }, { passive: false });

    const ro = new ResizeObserver(resize);
    ro.observe(containerEl);
    resize();
    requestAnimationFrame(resize);

    return {
      resize,
      zoomIn: () => { zoom *= 1.65; clampCamera(); draw(); },
      zoomOut: () => { zoom /= 1.65; clampCamera(); draw(); },
      resetView: () => { zoom = 1.1; cx = 1100; cy = 1030; clampCamera(); draw(); },
      focusAt: (x, y, nextZoom = 8.5) => { cx = x; cy = y; zoom = nextZoom; clampCamera(); draw(); },
      renderPickerPin: (pt, isLost = false) => {
        pickerPin = pt;
        pickerIsLost = isLost;
        draw();
      },
      renderPetPins: (pets, selId, cb) => {
        petPins = pets || [];
        selectedPetId = selId;
        onSelectPet = cb;
        draw();
      }
    };
  }

  return {
    DATA,
    BOUNDS,
    latLngToXY,
    xyToLatLng,
    describeLocation,
    suggestPlaces,
    searchPlace,
    createController
  };
})();
