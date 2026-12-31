/* Patitas Mojadas Formosa — Frontend conectado a API real (Node.js + SQLite WAL)
   Cero datos privados en el navegador público. Validación WebP, mapa offline 22x, denuncias y roles Admin/Mod. */

(() => {
  'use strict';

  const SITE_DOMAIN = 'patitasmojadas.codss.com.ar';

  const STATUS_META = {
    foster: { label: 'En casa', cls: 'status-pill--foster' },
    shelter: { label: 'En refugio', cls: 'status-pill--shelter' },
    lost: { label: 'Buscado', cls: 'status-pill--lost' },
    reunited: { label: 'Reunido', cls: 'status-pill--reunited' }
  };

  const $ = (id) => document.getElementById(id);

  const state = {
    emergencyMode: true,
    activeCount: 0,
    reunitedCount: 0,
    pets: [],
    currentDetailPet: null,
    authUser: null, // null | { username, role, displayName }
    adminData: null
  };

  let currentView = 'home';
  let viewHistory = ['home'];
  let selectedPetCode = null;
  let lastCreatedPet = null;
  let activePanelTab = 'reports';

  let reportMode = 'found';
  let draftSpecies = 'Perro';
  let draftStatus = 'foster';
  let draftSize = 'Mediano';
  let draftColor = 'Marrón';
  let draftPhotoDataUrl = '';
  let draftCoords = null;
  let claimPhotoDataUrl = '';

  let pickerMap = null;
  let explorerMap = null;
  let selectedMapPetId = null;

  const filters = {
    tab: 'all',
    query: '',
    species: 'Todos',
    size: 'Todos',
    color: 'Todos'
  };

  // ==================== CANAL ENCRIPTADO WEBCRYPTO (ECDH P-256 + HKDF + AES-256-GCM) ====================
  const HKDF_INFO = new TextEncoder().encode('patitas-mojadas-formosa-rpc-v1');
  const HKDF_SALT = new TextEncoder().encode('pmf-ecdh-hkdf-salt-2026');
  let aesKeyPromise = null;

  function bytesToB64(bytes) {
    let bin = '';
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const chunk = 0x8000;
    for (let i = 0; i < arr.length; i += chunk) {
      bin += String.fromCharCode(...arr.subarray(i, i + chunk));
    }
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function initCryptoChannel() {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const clientPubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const res = await fetch('/api/handshake', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pub: { kty: clientPubJwk.kty, crv: clientPubJwk.crv, x: clientPubJwk.x, y: clientPubJwk.y } })
    });
    if (!res.ok) throw new Error('No se pudo establecer el canal cifrado.');
    const { pub: serverPubJwk } = await res.json();
    const serverPubKey = await crypto.subtle.importKey('jwk', serverPubJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverPubKey }, pair.privateKey, 256);
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: HKDF_SALT, info: HKDF_INFO },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  function getChannelKey(forceNew = false) {
    if (forceNew || !aesKeyPromise) {
      aesKeyPromise = initCryptoChannel().catch((err) => {
        aesKeyPromise = null;
        throw err;
      });
    }
    return aesKeyPromise;
  }

  async function rpc(action, params = {}, retried = false) {
    const key = await getChannelKey(false);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = new TextEncoder().encode(JSON.stringify({ action, params }));
    const encBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plain);

    const res = await fetch('/api/rpc', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ iv: bytesToB64(iv), ct: bytesToB64(encBuf) })
    });

    if (res.status === 440 && !retried) {
      await getChannelKey(true);
      return rpc(action, params, true);
    }

    let raw = {};
    try { raw = await res.json(); } catch { /* ignore */ }

    let data = raw;
    if (raw && typeof raw.iv === 'string' && typeof raw.ct === 'string') {
      const decBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(raw.iv) },
        key,
        b64ToBytes(raw.ct)
      );
      data = JSON.parse(new TextDecoder().decode(decBuf));
    }

    if (!res.ok) {
      throw new Error(data.error || `Error ${res.status}`);
    }
    return data;
  }

  function timeAgo(ts) {
    const mins = Math.max(1, Math.round((Date.now() - ts) / 60000));
    if (mins < 60) return `Hace ${mins} min`;
    const hrs = Math.round(mins / 60);
    if (hrs < 24) return `Hace ${hrs} h`;
    return `Hace ${Math.round(hrs / 24)} d`;
  }

  function cleanPhoneForWa(phone) {
    const digits = (phone || '').replace(/\D/g, '');
    if (!digits) return '';
    return digits.startsWith('54') ? digits : `549${digits}`;
  }

  function getDeepLink(pet) {
    return `https://${SITE_DOMAIN}/?ficha=${encodeURIComponent(pet.code)}`;
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  // Conversión directa en el celular a WebP liviano (borra metadatos EXIF/GPS al redibujar en Canvas)
  function convertImageToWebP(file, maxSide = 1080, quality = 0.78) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onerror = () => reject(new Error('read_error'));
      reader.onload = () => {
        const img = new Image();
        img.onerror = () => reject(new Error('img_error'));
        img.onload = () => {
          const ratio = Math.min(1, maxSide / Math.max(img.width, img.height));
          const w = Math.max(1, Math.round(img.width * ratio));
          const h = Math.max(1, Math.round(img.height * ratio));
          const cv = document.createElement('canvas');
          cv.width = w;
          cv.height = h;
          cv.getContext('2d').drawImage(img, 0, 0, w, h);

          let q = quality;
          let dataUrl = cv.toDataURL('image/webp', q);
          let format = 'WebP';
          if (!dataUrl.startsWith('data:image/webp')) {
            dataUrl = cv.toDataURL('image/jpeg', q);
            format = 'JPEG';
          }
          // Si supera 320 KB, recomprimir automáticamente un paso más para entrar bajo el tope del servidor (350 KB)
          while ((dataUrl.length * 3) / 4 > 320 * 1024 && q > 0.4) {
            q -= 0.12;
            dataUrl = cv.toDataURL(format === 'WebP' ? 'image/webp' : 'image/jpeg', q);
          }
          const kb = Math.max(1, Math.round((dataUrl.length * 3) / 4 / 1024));
          resolve({ dataUrl, kb, format });
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    });
  }

  function isActiveMainPet(pet) {
    return pet.status === 'lost' || pet.status === 'foster' || pet.status === 'shelter';
  }

  async function refreshPublicPets() {
    try {
      const data = await rpc('pets.list', { limit: 60, offset: 0 });
      state.pets = data.pets || [];
      state.activeCount = data.activeCount || 0;
      state.reunitedCount = data.reunitedCount || 0;
      state.emergencyMode = Boolean(data.emergencyMode);
      renderGlobalChrome();
      if (currentView === 'home') renderHome();
      else if (currentView === 'search') renderSearch();
    } catch (err) {
      showToast(err.message || 'No se pudieron cargar las fichas.');
    }
  }

  // ==================== NAVEGACIÓN ====================
  function navigate(viewName, opts = {}) {
    currentView = viewName;
    if (!opts.back) {
      if (opts.replace) viewHistory[viewHistory.length - 1] = viewName;
      else if (viewHistory[viewHistory.length - 1] !== viewName) viewHistory.push(viewName);
    }

    document.querySelectorAll('.view').forEach((v) => v.classList.add('hidden'));
    const target = $(`view-${viewName}`);
    if (target) target.classList.remove('hidden');

    try {
      if (viewName !== 'admin') {
        const url = new URL(window.location.origin + '/');
        if (viewName === 'detail' && selectedPetCode) url.searchParams.set('ficha', selectedPetCode);
        window.history.replaceState({}, '', url.toString());
      }
    } catch { /* ignore */ }

    renderGlobalChrome();
    renderCurrentView();
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  function renderGlobalChrome() {
    $('btn-back').classList.toggle('hidden', currentView === 'home');
    $('emergency-banner').classList.toggle('hidden', !state.emergencyMode);
    $('live-stats-pill').textContent = `${state.activeCount} activos · ${state.reunitedCount} reunidos`;
    const pill = $('admin-active-pill');
    if (state.authUser) {
      pill.textContent = state.authUser.role === 'admin' ? 'Superadmin' : 'Moderador';
      pill.classList.remove('hidden');
    } else {
      pill.classList.add('hidden');
    }
  }

  function renderCurrentView() {
    if (currentView === 'home') renderHome();
    else if (currentView === 'report') renderReportView();
    else if (currentView === 'report-success') renderSuccess();
    else if (currentView === 'search') renderSearch();
    else if (currentView === 'detail') loadAndRenderDetail();
    else if (currentView === 'admin') loadAndRenderAdmin();
  }

  // ==================== TARJETAS ====================
  function createPetCard(pet) {
    const meta = STATUS_META[pet.status] || STATUS_META.foster;
    const card = document.createElement('button');
    card.type = 'button';
    card.className = 'pet-card';
    card.addEventListener('click', () => {
      selectedPetCode = pet.code;
      state.currentDetailPet = pet;
      navigate('detail');
    });

    const media = document.createElement('div');
    media.className = 'pet-card-media';
    const img = document.createElement('img');
    img.src = pet.photo;
    img.alt = `${pet.species} ${pet.color} en ${pet.zone}`;
    img.loading = 'lazy';
    const code = document.createElement('span');
    code.className = 'card-code';
    code.textContent = `#${pet.code}`;
    const species = document.createElement('span');
    species.className = 'card-species';
    species.textContent = pet.species;
    const pill = document.createElement('span');
    pill.className = `status-pill ${meta.cls}`;
    pill.textContent = meta.label;
    media.append(img, code, species, pill);

    const body = document.createElement('div');
    body.className = 'pet-card-body';
    const zone = document.createElement('div');
    zone.className = 'pet-card-zone';
    zone.textContent = pet.zone;
    const specs = document.createElement('div');
    specs.className = 'pet-card-meta';
    specs.textContent = pet.status === 'shelter' && pet.shelterPlace
      ? `${pet.size} · ${pet.color} · ${pet.shelterPlace}`
      : `${pet.size} · ${pet.color}`;
    const foot = document.createElement('div');
    foot.className = 'pet-card-foot';
    const timeEl = document.createElement('span');
    timeEl.textContent = timeAgo(pet.createdAt);
    const areaEl = document.createElement('span');
    areaEl.textContent = pet.nearBarrio ? `Zona ${pet.nearBarrio}` : 'Formosa';
    foot.append(timeEl, areaEl);

    body.append(zone, specs, foot);
    card.append(media, body);
    return card;
  }

  function renderHome() {
    $('home-reunited-count').textContent = String(state.reunitedCount);
    const grid = $('home-recent-grid');
    grid.replaceChildren();
    const active = state.pets.filter(isActiveMainPet).slice(0, 6);
    active.forEach((pet) => grid.appendChild(createPetCard(pet)));
    $('home-empty').classList.toggle('hidden', active.length > 0);
  }

  // ==================== REPORTE + MAP PICKER ====================
  function ensurePickerMap() {
    if (pickerMap) {
      pickerMap.resize();
      return;
    }
    pickerMap = window.FormosaMap.createController($('report-map-container'), {
      initialZoom: 1.25,
      height: 360,
      onPick: (info) => {
        draftCoords = info;
        pickerMap.renderPickerPin(info, reportMode === 'lost');
        $('picker-pin-status').textContent = `Pin exacto: ${info.text} (${info.lat}, ${info.lng})`;
        $('btn-apply-pin-text').classList.remove('hidden');
        if (!$('report-zone').value.trim()) $('report-zone').value = info.text;
      }
    });
  }

  function renderReportView() {
    const isLost = reportMode === 'lost';
    $('report-heading').textContent = isLost ? 'Perdí a mi animalito' : 'Encontré un animalito';
    $('report-subheading').textContent = isLost
      ? 'Publicá su foto (WebP sin metadatos) y marcá en el mapa por dónde se perdió.'
      : 'Cargá foto (WebP sin metadatos), ubicación exacta en el mapa y si lo tenés en casa o en refugio.';
    $('zone-label').textContent = isLost
      ? '3. ¿Dónde se perdió? Escribí calle, barrio o referencia *'
      : '3. ¿Dónde lo encontraste? Escribí calle, barrio o referencia *';
    $('hidden-trait-label').textContent = isLost
      ? 'Dato útil para confirmar cuando te escriban (opcional)'
      : 'Detalle útil para confirmar cuando charlen (opcional)';

    const submitBtn = $('btn-submit-report');
    submitBtn.textContent = isLost ? 'Publicar alerta de búsqueda' : 'Publicar ficha ahora';
    submitBtn.className = `btn ${isLost ? 'btn--green' : 'btn--red'} btn--lg btn--full`;
    $('status-field-group').classList.toggle('hidden', isLost);

    ensurePickerMap();
    requestAnimationFrame(() => {
      if (pickerMap) {
        pickerMap.resize();
        if (draftCoords) pickerMap.renderPickerPin(draftCoords, isLost);
      }
    });
  }

  function updateShelterVisibility() {
    const showShelter = draftStatus === 'shelter';
    $('shelter-details-box').classList.toggle('hidden', !showShelter);
    document.querySelectorAll('#status-tiles .status-tile').forEach((t) => {
      t.classList.toggle('active', t.dataset.status === draftStatus);
    });
  }

  function resetReportForm() {
    $('report-form').reset();
    draftSpecies = 'Perro';
    draftStatus = 'foster';
    draftSize = 'Mediano';
    draftColor = 'Marrón';
    draftPhotoDataUrl = '';
    draftCoords = null;
    $('photo-empty-state').classList.remove('hidden');
    $('photo-preview-wrap').classList.add('hidden');
    $('btn-clear-photo').classList.add('hidden');
    $('report-error').classList.add('hidden');
    $('shelter-details-box').classList.add('hidden');
    $('picker-pin-status').textContent = 'Acercá hasta nivel esquina (+ / pellizco) y tocá el punto exacto';
    $('btn-apply-pin-text').classList.add('hidden');
    if (pickerMap) { pickerMap.renderPickerPin(null); pickerMap.resetView(); }
    document.querySelectorAll('#species-pills .pill').forEach((p) => p.classList.toggle('active', p.dataset.species === 'Perro'));
    document.querySelectorAll('#status-tiles .status-tile').forEach((t) => t.classList.toggle('active', t.dataset.status === 'foster'));
    document.querySelectorAll('#size-pills .pill').forEach((p) => p.classList.toggle('active', p.dataset.size === 'Mediano'));
    document.querySelectorAll('#color-pills .pill').forEach((p) => p.classList.toggle('active', p.dataset.color === 'Marrón'));
  }

  function renderSuccess() {
    if (!lastCreatedPet) return;
    $('success-title').textContent = lastCreatedPet.pendingModeration
      ? '¡Ficha recibida (en revisión)!'
      : '¡Ficha publicada!';
    $('success-sub').textContent = lastCreatedPet.pendingModeration
      ? 'El modo pre-moderación está activo: un moderador revisará la foto y la publicará en breve.'
      : 'Descargá la Historia de Instagram o compartí el enlace en WhatsApp y grupos de Formosa.';
    $('success-code').textContent = `#${lastCreatedPet.pet.code}`;
    $('btn-success-view').classList.toggle('hidden', Boolean(lastCreatedPet.pendingModeration));
  }

  // ==================== BUSCAR Y MAPA ====================
  function ensureExplorerMap() {
    if (explorerMap) {
      explorerMap.resize();
      return;
    }
    explorerMap = window.FormosaMap.createController($('explorer-map-container'), {
      initialZoom: 1.15,
      height: 440
    });
  }

  function renderMapPinPreview(pet) {
    const box = $('map-pin-preview');
    box.replaceChildren();
    if (!pet) { box.classList.add('hidden'); return; }
    const meta = STATUS_META[pet.status] || STATUS_META.foster;
    const img = document.createElement('img');
    img.src = pet.photo;
    img.alt = pet.zone;
    const info = document.createElement('div');
    info.className = 'map-pin-preview-info';
    const title = document.createElement('strong');
    title.textContent = `#${pet.code} · ${pet.species} ${pet.color} (${meta.label})`;
    const sub = document.createElement('span');
    sub.textContent = pet.status === 'shelter' && pet.shelterPlace ? `${pet.zone} · Refugio: ${pet.shelterPlace}` : pet.zone;
    info.append(title, sub);
    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'btn btn--green btn--sm';
    openBtn.textContent = 'Abrir ficha';
    openBtn.addEventListener('click', () => {
      selectedPetCode = pet.code;
      state.currentDetailPet = pet;
      navigate('detail');
    });
    box.append(img, info, openBtn);
    box.classList.remove('hidden');
  }

  function renderSearch() {
    document.querySelectorAll('.search-tab').forEach((t) => t.classList.toggle('active', t.dataset.searchTab === filters.tab));
    const isMap = filters.tab === 'map';
    $('formosa-map-box').classList.toggle('hidden', !isMap);

    const q = filters.query.trim().toLowerCase().replace(/^#/, '');
    const list = state.pets.filter((p) => {
      if (filters.tab === 'all' || filters.tab === 'map') {
        if (!isActiveMainPet(p)) return false;
      } else if (filters.tab === 'found') {
        if (p.status !== 'foster' && p.status !== 'shelter') return false;
      } else if (filters.tab === 'lost') {
        if (p.status !== 'lost') return false;
      } else if (filters.tab === 'reunited') {
        if (p.status !== 'reunited') return false;
      }
      if (filters.species !== 'Todos' && p.species !== filters.species) return false;
      if (filters.size !== 'Todos' && p.size !== filters.size) return false;
      if (filters.color !== 'Todos' && p.color !== filters.color) return false;
      if (q) {
        const hay = `${p.code} ${p.zone} ${p.nearBarrio || ''} ${p.shelterPlace || ''} ${p.color} ${p.species} ${p.publicNotes}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (isMap) {
      ensureExplorerMap();
      const handlePinSelect = (pet) => {
        selectedMapPetId = pet.id;
        explorerMap.renderPetPins(list, selectedMapPetId, handlePinSelect);
        renderMapPinPreview(pet);
      };
      requestAnimationFrame(() => {
        if (!explorerMap) return;
        explorerMap.resize();
        explorerMap.renderPetPins(list, selectedMapPetId, handlePinSelect);
      });
      renderMapPinPreview(list.find((p) => p.id === selectedMapPetId) || null);
    }

    const hasFilters = Boolean(q || filters.species !== 'Todos' || filters.size !== 'Todos' || filters.color !== 'Todos');
    $('btn-clear-filters').classList.toggle('hidden', !hasFilters);
    $('search-results-count').textContent = `${list.length} ${filters.tab === 'reunited' ? 'reencuentros' : 'fichas activas'}`;

    const grid = $('search-results-grid');
    grid.replaceChildren();
    list.forEach((pet) => grid.appendChild(createPetCard(pet)));
    $('search-empty').classList.toggle('hidden', list.length > 0);
  }

  // ==================== DETALLE ====================
  async function loadAndRenderDetail() {
    if (!selectedPetCode) { navigate('home', { replace: true }); return; }
    let pet = state.pets.find((p) => p.code === selectedPetCode) || state.currentDetailPet;
    if (!pet || pet.code !== selectedPetCode) {
      try {
        const res = await rpc('pets.get', { code: selectedPetCode });
        pet = res.pet;
      } catch {
        showToast(`No encontramos la ficha #${selectedPetCode}`);
        navigate('home', { replace: true });
        return;
      }
    }
    state.currentDetailPet = pet;
    const meta = STATUS_META[pet.status] || STATUS_META.foster;
    $('detail-photo').src = pet.photo;
    $('detail-code-badge').textContent = `#${pet.code}`;
    const badge = $('detail-status-badge');
    badge.className = `status-pill ${meta.cls}`;
    badge.textContent = meta.label;
    $('detail-species-tag').textContent = pet.species;
    $('detail-size-tag').textContent = pet.size;
    $('detail-color-tag').textContent = pet.color;
    $('detail-zone').textContent = pet.zone;
    $('detail-time').textContent = `${pet.nearBarrio ? `Zona ${pet.nearBarrio} · ` : ''}Publicado ${timeAgo(pet.createdAt).toLowerCase()}`;
    $('detail-notes').textContent = pet.publicNotes || 'Sin observaciones adicionales.';

    const shelterBox = $('detail-shelter-info');
    shelterBox.replaceChildren();
    if (pet.status === 'shelter' && (pet.shelterPlace || pet.shelterResponsible)) {
      const b = document.createElement('strong');
      b.textContent = `Refugio: ${pet.shelterPlace || 'No especificado'}`;
      const br = document.createElement('br');
      const sp = document.createElement('span');
      sp.textContent = `Responsable / a nombre de: ${pet.shelterResponsible || 'Guardia del refugio'}`;
      shelterBox.append(b, br, sp);
      shelterBox.classList.remove('hidden');
    } else {
      shelterBox.classList.add('hidden');
    }

    const isReunited = pet.status === 'reunited';
    $('detail-reunited-banner').classList.toggle('hidden', !isReunited);
    $('detail-reunited-ribbon').classList.toggle('hidden', !isReunited);
    $('detail-privacy-notice').classList.toggle('hidden', isReunited);
    $('btn-abuse-open').classList.toggle('hidden', isReunited);
    $('detail-share-menu').classList.add('hidden');

    const cta = $('btn-claim-open');
    cta.classList.toggle('hidden', isReunited);
    if (!isReunited) {
      cta.textContent = pet.kind === 'lost'
        ? '¡Lo tengo o lo vi! Hablar por WhatsApp'
        : '¡Creo que es mi animalito! Hablar por WhatsApp';
    }

    const storyBtn = $('btn-detail-story');
    storyBtn.classList.toggle('is-reunited', isReunited);
    storyBtn.textContent = isReunited ? 'Historia de Instagram (Reencuentro)' : 'Historia de Instagram';
    $('detail-share-label').textContent = isReunited ? 'Compartir el reencuentro' : 'Difundir esta ficha';
  }

  // ==================== COMPARTIR LINK & PLACA INSTAGRAM / ESTADOS ====================
  function sharePetViaWhatsApp(pet) {
    const prefix = pet.status === 'reunited'
      ? '¡YA SE REENCONTRÓ CON SU FAMILIA!'
      : pet.kind === 'lost'
        ? 'SE BUSCA ANIMALITO PERDIDO'
        : 'ANIMALITO ENCONTRADO · BUSCA SU FAMILIA';
    const msg = [
      `🐾 *Patitas Mojadas Formosa*`,
      `*${prefix}* (Ficha #${pet.code})`,
      `• ${pet.species} · ${pet.size} · ${pet.color}`,
      `• Ubicación: ${pet.zone}`,
      pet.status === 'shelter' && pet.shelterPlace ? `• Refugio: ${pet.shelterPlace} (${pet.shelterResponsible})` : '',
      pet.publicNotes ? `• Detalle: ${pet.publicNotes}` : '',
      `Ver ficha completa: ${getDeepLink(pet)}`
    ].filter(Boolean).join('\n');
    window.open(`https://wa.me/?text=${encodeURIComponent(msg)}`, '_blank', 'noopener,noreferrer');
  }

  function wrapCanvasLines(ctx, text, maxWidth, maxLines = 2) {
    const words = (text || '').split(/\s+/).filter(Boolean);
    const lines = [];
    let current = '';
    for (const w of words) {
      const test = current ? `${current} ${w}` : w;
      if (ctx.measureText(test).width <= maxWidth) current = test;
      else {
        if (current) lines.push(current);
        current = w;
        if (lines.length === maxLines - 1) break;
      }
    }
    if (current && lines.length < maxLines) lines.push(current);
    if (lines.length === maxLines && words.join(' ').length > lines.join(' ').length) {
      lines[maxLines - 1] = lines[maxLines - 1].replace(/\s*\S*$/, '') + '…';
    }
    return lines;
  }

  function downloadStoryCard(pet) {
    const cv = document.createElement('canvas');
    cv.width = 1080;
    cv.height = 1920;
    const ctx = cv.getContext('2d');
    const isReunited = pet.status === 'reunited';
    const brandBg = isReunited ? '#187544' : '#c62828';
    const softTint = isReunited ? '#eef8f2' : '#fdf2f2';
    const accentText = isReunited ? '#115732' : '#9e1b1b';

    ctx.fillStyle = softTint;
    ctx.fillRect(0, 0, 1080, 1920);
    ctx.fillStyle = brandBg;
    ctx.fillRect(0, 0, 1080, 150);

    // Zona segura Instagram / Estados (y = 235..1612)
    ctx.fillStyle = brandBg;
    ctx.beginPath();
    ctx.roundRect(70, 235, 690, 92, 46);
    ctx.fill();

    ctx.fillStyle = '#ffffff';
    ctx.font = '800 34px "Plus Jakarta Sans", sans-serif';
    const pillLabel = isReunited
      ? '✓  SE REENCONTRÓ CON SU FAMILIA'
      : pet.kind === 'lost'
        ? 'SE BUSCA · ANIMALITO PERDIDO'
        : 'ENCONTRADO · BUSCA SU FAMILIA';
    ctx.fillText(pillLabel, 110, 293);

    ctx.fillStyle = '#161e1c';
    ctx.beginPath();
    ctx.roundRect(785, 235, 225, 92, 46);
    ctx.fill();
    ctx.fillStyle = '#ffffff';
    ctx.font = '700 44px "JetBrains Mono", monospace';
    ctx.fillText(`#${pet.code}`, 834, 296);

    const finish = (imgObj) => {
      ctx.save();
      ctx.shadowColor = 'rgba(22,30,28,0.12)';
      ctx.shadowBlur = 32;
      ctx.shadowOffsetY = 14;
      ctx.fillStyle = '#ffffff';
      ctx.beginPath();
      ctx.roundRect(70, 360, 940, 760, 40);
      ctx.fill();
      ctx.restore();

      ctx.save();
      ctx.beginPath();
      ctx.roundRect(82, 372, 916, 736, 32);
      ctx.clip();
      if (imgObj) {
        const s = Math.max(916 / imgObj.width, 736 / imgObj.height);
        ctx.drawImage(imgObj, 82 + (916 - imgObj.width * s) / 2, 372 + (736 - imgObj.height * s) / 2, imgObj.width * s, imgObj.height * s);
      } else {
        ctx.fillStyle = '#e2e0d8';
        ctx.fillRect(82, 372, 916, 736);
      }
      ctx.restore();

      ctx.fillStyle = '#ffffff';
      ctx.beginPath();
      ctx.roundRect(70, 1152, 940, 316, 34);
      ctx.fill();
      ctx.lineWidth = 3;
      ctx.strokeStyle = isReunited ? '#b5e3c8' : '#f2c4c4';
      ctx.stroke();

      ctx.fillStyle = accentText;
      ctx.font = '800 32px "Plus Jakarta Sans", sans-serif';
      ctx.fillText(`${pet.species.toUpperCase()}  ·  ${pet.size.toUpperCase()}  ·  ${pet.color.toUpperCase()}`, 114, 1216);

      ctx.fillStyle = '#161e1c';
      ctx.font = '800 42px "Plus Jakarta Sans", sans-serif';
      const zoneLines = wrapCanvasLines(ctx, pet.zone, 850, 2);
      zoneLines.forEach((line, idx) => ctx.fillText(line, 114, 1280 + idx * 54));

      ctx.fillStyle = '#52605d';
      ctx.font = '600 31px "Plus Jakarta Sans", sans-serif';
      const extraText = isReunited
        ? '¡Gracias Formosa por ayudar a compartir y difundir!'
        : pet.status === 'shelter' && pet.shelterPlace
          ? `Refugio: ${pet.shelterPlace} (${pet.shelterResponsible || 'Guardia'})`
          : (pet.publicNotes || 'Patitas Mojadas Formosa · Compartí para ayudar a encontrar a su familia.');
      const extraLines = wrapCanvasLines(ctx, extraText, 850, 2);
      const extraY = zoneLines.length > 1 ? 1392 : 1352;
      extraLines.forEach((line, idx) => ctx.fillText(line, 114, extraY + idx * 42));

      // Pie de marca jerarquizado SIN exponer dominio técnico
      ctx.fillStyle = '#161e1c';
      ctx.beginPath();
      ctx.roundRect(70, 1498, 940, 118, 28);
      ctx.fill();
      ctx.fillStyle = '#ffffff';
      ctx.font = '800 38px "Plus Jakarta Sans", sans-serif';
      ctx.fillText('PATITAS MOJADAS FORMOSA', 114, 1552);
      ctx.fillStyle = isReunited ? '#8ee0b0' : '#ffb8b8';
      ctx.font = '600 26px "Plus Jakarta Sans", sans-serif';
      ctx.fillText(
        isReunited
          ? `Ficha #${pet.code} · Reencuentro confirmado en Formosa`
          : `Ficha #${pet.code} · Colaboradores de la Ciudad de Formosa y alrededores`,
        114,
        1594
      );

      const fileName = `patitas-mojadas-formosa-${isReunited ? 'reunido' : 'historia'}-${pet.code}.png`;
      cv.toBlob(async (blob) => {
        if (!blob) return;
        try {
          const file = new File([blob], fileName, { type: 'image/png' });
          if (navigator.canShare && navigator.canShare({ files: [file] })) {
            await navigator.share({ files: [file], title: `Patitas Mojadas Formosa #${pet.code}`, text: `${pillLabel} · ${getDeepLink(pet)}` });
            return;
          }
        } catch { /* fallback to download */ }
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.download = fileName;
        link.href = url;
        link.click();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        showToast(`Historia de Instagram descargada (#${pet.code})`);
      }, 'image/png');
    };

    const img = new Image();
    img.crossOrigin = 'anonymous';
    img.onload = () => finish(img);
    img.onerror = () => finish(null);
    img.src = pet.photo;
  }

  // ==================== PANEL EQUIPO (ROLES ADMIN Y MOD) ====================
  function computeAdminMatches(pets) {
    const foundPets = pets.filter((p) => p.moderationStatus === 'approved' && (p.status === 'foster' || p.status === 'shelter'));
    const lostPets = pets.filter((p) => p.moderationStatus === 'approved' && p.status === 'lost');
    const pairs = [];
    for (const lost of lostPets) {
      for (const found of foundPets) {
        if (found.species !== lost.species) continue;
        let score = 0;
        const reasons = [];
        if (found.color === lost.color) { score += 45; reasons.push(`color ${found.color}`); }
        if (found.size === lost.size) { score += 20; reasons.push(`tamaño ${found.size}`); }
        if (found.coords && lost.coords && Math.hypot(found.coords.x - lost.coords.x, found.coords.y - lost.coords.y) < 260) {
          score += 35;
          reasons.push('zona cercana');
        }
        if (score >= 60) pairs.push({ lost, found, score, reasons });
      }
    }
    return pairs.sort((a, b) => b.score - a.score);
  }

  async function loadAndRenderAdmin() {
    if (!state.authUser) {
      try {
        const me = await rpc('auth.me');
        state.authUser = me.user;
      } catch {
        state.authUser = null;
      }
    }

    $('admin-login-screen').classList.toggle('hidden', Boolean(state.authUser));
    $('admin-unlocked-content').classList.toggle('hidden', !state.authUser);
    renderGlobalChrome();
    if (!state.authUser) return;

    try {
      const dash = await rpc('admin.dashboard');
      state.adminData = dash;
      state.authUser = dash.user;
      renderAdminDashboard();
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderAdminDashboard() {
    const d = state.adminData;
    if (!d || !state.authUser) return;
    const isAdmin = state.authUser.role === 'admin';

    $('admin-who').textContent = `${state.authUser.displayName} (${isAdmin ? 'Superadmin' : 'Moderador'})`;
    $('admin-role-desc').textContent = isAdmin
      ? 'Control total: denuncias, reclamos privados, fichas, cuentas del equipo y bloqueo de IPs.'
      : 'Moderación: revisión de denuncias, validación de señas ocultas y gestión de estados de fichas.';

    $('tab-btn-security').classList.toggle('hidden', !isAdmin);
    if (!isAdmin && activePanelTab === 'security') activePanelTab = 'reports';

    const matches = computeAdminMatches(d.pets || []);
    $('tab-reports-count').textContent = String((d.reports || []).length);
    $('tab-claims-count').textContent = String((d.claims || []).length);
    $('tab-matches-count').textContent = String(matches.length);
    $('tab-pets-count').textContent = String((d.pets || []).length);

    document.querySelectorAll('.panel-tab').forEach((t) => t.classList.toggle('active', t.dataset.panelTab === activePanelTab));
    ['reports', 'claims', 'matches', 'pets', 'security'].forEach((name) => {
      $(`panel-tab-${name}`).classList.toggle('hidden', activePanelTab !== name);
    });

    // ---- TAB DENUNCIAS ----
    const repBox = $('panel-tab-reports');
    repBox.replaceChildren();
    if (!d.reports.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No hay denuncias abiertas.';
      repBox.appendChild(empty);
    } else {
      d.reports.forEach((r) => {
        const card = document.createElement('div');
        card.className = 'admin-card';
        const head = document.createElement('div');
        head.className = 'admin-card-head';
        const title = document.createElement('strong');
        title.textContent = `Ficha #${r.pet_code} · ${r.reason} (${r.reports_count} reportes)`;
        const st = document.createElement('span');
        st.className = 'pet-card-meta';
        st.textContent = r.pet_mod_status === 'hidden_review' ? 'Auto-ocultada' : timeAgo(r.created_at);
        head.append(title, st);

        const row = document.createElement('div');
        row.className = 'match-mini';
        const img = document.createElement('img');
        img.src = r.pet_photo;
        img.alt = r.pet_zone;
        const info = document.createElement('div');
        const z = document.createElement('strong');
        z.textContent = r.pet_zone;
        const det = document.createElement('div');
        det.className = 'pet-card-meta';
        det.textContent = r.details || 'Sin detalle adicional.';
        info.append(z, det);
        row.append(img, info);

        const actions = document.createElement('div');
        actions.className = 'admin-actions';

        const btnKeep = document.createElement('button');
        btnKeep.type = 'button';
        btnKeep.className = 'btn btn--green btn--sm';
        btnKeep.textContent = 'Aprobar / Restaurar ficha';
        btnKeep.addEventListener('click', async () => {
          await rpc('admin.updatePet', { petId: r.pet_id, moderationStatus: 'approved' });
          showToast(`Ficha #${r.pet_code} restaurada`);
          await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
        });

        const btnDel = document.createElement('button');
        btnDel.type = 'button';
        btnDel.className = 'btn btn--red btn--sm';
        btnDel.textContent = 'Eliminar publicación';
        btnDel.addEventListener('click', async () => {
          await rpc('admin.updatePet', { petId: r.pet_id, moderationStatus: 'deleted' });
          showToast(`Ficha #${r.pet_code} eliminada`);
          await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
        });

        actions.append(btnKeep, btnDel);

        if (isAdmin && r.reporter_ip_hash) {
          const btnBan = document.createElement('button');
          btnBan.type = 'button';
          btnBan.className = 'btn btn--outline btn--sm';
          btnBan.textContent = 'Eliminar y bloquear IP';
          btnBan.addEventListener('click', async () => {
            await rpc('admin.updatePet', { petId: r.pet_id, moderationStatus: 'deleted' });
            await rpc('admin.banIp', { ipHash: r.reporter_ip_hash, reason: `Ficha #${r.pet_code}: ${r.reason}` });
            showToast(`Ficha #${r.pet_code} eliminada e IP bloqueada`);
            await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
          });
          actions.appendChild(btnBan);
        }

        card.append(head, row, actions);
        repBox.appendChild(card);
      });
    }

    // ---- TAB RECLAMOS ----
    const claimsBox = $('panel-tab-claims');
    claimsBox.replaceChildren();
    if (!d.claims.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'No hay reclamos pendientes.';
      claimsBox.appendChild(empty);
    } else {
      d.claims.forEach((claim) => {
        const card = document.createElement('div');
        card.className = 'admin-card';
        const head = document.createElement('div');
        head.className = 'admin-card-head';
        const title = document.createElement('strong');
        title.textContent = `Ficha #${claim.pet_code} · ${claim.claimant_name} (${claim.claimant_phone})`;
        const t = document.createElement('span');
        t.className = 'pet-card-meta';
        t.textContent = timeAgo(claim.created_at);
        head.append(title, t);

        const cmp = document.createElement('div');
        cmp.className = 'compare-grid';
        const sBox = document.createElement('div');
        sBox.className = 'compare-box compare-box--secret';
        const sLbl = document.createElement('small');
        sLbl.textContent = `Seña oculta (Tel reporte: ${claim.reporter_phone})`;
        const sVal = document.createElement('div');
        sVal.textContent = claim.hidden_trait || 'Sin seña cargada';
        sBox.append(sLbl, sVal);

        const pBox = document.createElement('div');
        pBox.className = 'compare-box';
        const pLbl = document.createElement('small');
        pLbl.textContent = 'Prueba enviada por quien reclama';
        const pVal = document.createElement('div');
        pVal.textContent = claim.proof_text;
        pBox.append(pLbl, pVal);
        cmp.append(sBox, pBox);

        const actions = document.createElement('div');
        actions.className = 'admin-actions';
        const okBtn = document.createElement('button');
        okBtn.type = 'button';
        okBtn.className = 'btn btn--whatsapp btn--sm';
        okBtn.textContent = 'Confirmar reencuentro y abrir WhatsApp';
        okBtn.addEventListener('click', async () => {
          await rpc('admin.updateClaim', { claimId: claim.id, status: 'verified' });
          const waNum = cleanPhoneForWa(claim.claimant_phone);
          const msg = `Hola ${claim.claimant_name}, te escribimos de Patitas Mojadas Formosa por la ficha #${claim.pet_code}. Confirmamos el reencuentro. Contacto de resguardo: ${claim.reporter_phone}.`;
          if (waNum) window.open(`https://wa.me/${waNum}?text=${encodeURIComponent(msg)}`, '_blank', 'noopener,noreferrer');
          showToast(`Reencuentro confirmado para #${claim.pet_code}`);
          await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
        });

        const noBtn = document.createElement('button');
        noBtn.type = 'button';
        noBtn.className = 'btn btn--outline btn--sm';
        noBtn.textContent = 'Descartar';
        noBtn.addEventListener('click', async () => {
          await rpc('admin.updateClaim', { claimId: claim.id, status: 'rejected' });
          showToast('Reclamo descartado');
          await loadAndRenderAdmin();
        });
        actions.append(okBtn, noBtn);
        card.append(head, cmp, actions);
        claimsBox.appendChild(card);
      });
    }

    // ---- TAB COINCIDENCIAS ----
    const matchesBox = $('panel-tab-matches');
    matchesBox.replaceChildren();
    if (!matches.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      empty.textContent = 'Sin coincidencias automáticas por ahora.';
      matchesBox.appendChild(empty);
    } else {
      matches.forEach((m) => {
        const card = document.createElement('div');
        card.className = 'admin-card';
        const head = document.createElement('strong');
        head.textContent = `Coincidencia ${m.score}% · ${m.reasons.join(' + ')}`;
        const pair = document.createElement('div');
        pair.className = 'match-pair';
        [{ label: 'ENCONTRADO', pet: m.found }, { label: 'BUSCADO', pet: m.lost }].forEach(({ label, pet }) => {
          const mini = document.createElement('div');
          mini.className = 'match-mini';
          const img = document.createElement('img');
          img.src = pet.photo;
          img.alt = pet.zone;
          const info = document.createElement('div');
          const b = document.createElement('strong');
          b.textContent = `${label} #${pet.code}`;
          const sp = document.createElement('div');
          sp.className = 'pet-card-meta';
          sp.textContent = `${pet.zone} · WhatsApp: ${pet.reporterPhone}`;
          const tr = document.createElement('div');
          tr.className = 'pet-card-meta';
          tr.textContent = `Seña: ${pet.hiddenTrait || '—'}`;
          info.append(b, sp, tr);
          mini.append(img, info);
          pair.appendChild(mini);
        });
        card.append(head, pair);
        matchesBox.appendChild(card);
      });
    }

    // ---- TAB FICHAS ----
    const petsBox = $('panel-tab-pets');
    petsBox.replaceChildren();
    d.pets.forEach((pet) => {
      const row = document.createElement('div');
      row.className = 'panel-pet-row';
      const img = document.createElement('img');
      img.src = pet.photo;
      img.alt = pet.zone;
      const info = document.createElement('div');
      info.className = 'panel-pet-info';
      const st = document.createElement('strong');
      const modTag = pet.moderationStatus !== 'approved' ? ` [${pet.moderationStatus}]` : '';
      st.textContent = `#${pet.code} · ${pet.species} · ${pet.zone}${modTag}`;
      const sub = document.createElement('span');
      sub.textContent = `WhatsApp: ${pet.reporterPhone} · Seña: ${pet.hiddenTrait || '—'}`;
      info.append(st, sub);

      const sel = document.createElement('select');
      Object.entries(STATUS_META).forEach(([k, v]) => {
        const opt = document.createElement('option');
        opt.value = k;
        opt.textContent = v.label;
        opt.selected = pet.status === k;
        sel.appendChild(opt);
      });
      sel.addEventListener('change', async () => {
        await rpc('admin.updatePet', { petId: pet.id, status: sel.value });
        showToast(`Ficha #${pet.code} actualizada`);
        await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
      });

      row.append(img, info, sel);

      if (pet.moderationStatus !== 'approved') {
        const appBtn = document.createElement('button');
        appBtn.type = 'button';
        appBtn.className = 'btn btn--green btn--xs';
        appBtn.textContent = 'Aprobar';
        appBtn.addEventListener('click', async () => {
          await rpc('admin.updatePet', { petId: pet.id, moderationStatus: 'approved' });
          showToast(`Ficha #${pet.code} aprobada`);
          await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
        });
        row.appendChild(appBtn);
      }

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn--outline btn--xs';
      delBtn.textContent = 'Ocultar';
      delBtn.addEventListener('click', async () => {
        await rpc('admin.updatePet', { petId: pet.id, moderationStatus: 'deleted' });
        showToast(`Ficha #${pet.code} ocultada`);
        await Promise.all([loadAndRenderAdmin(), refreshPublicPets()]);
      });
      row.appendChild(delBtn);
      petsBox.appendChild(row);
    });

    // ---- TAB EQUIPO Y SEGURIDAD (SOLO SUPERADMIN) ----
    if (isAdmin) {
      $('toggle-emergency').checked = Boolean(d.settings.emergencyMode);
      $('toggle-premoderation').checked = Boolean(d.settings.premoderationMode);

      const uList = $('admin-users-list');
      uList.replaceChildren();
      (d.users || []).forEach((u) => {
        const r = document.createElement('div');
        r.className = 'sub-row';
        const txt = document.createElement('span');
        txt.textContent = `${u.display_name} (@${u.username}) · ${u.role === 'admin' ? 'Superadmin' : 'Moderador'} · ${u.active ? 'Activo' : 'Desactivado'}`;
        r.appendChild(txt);
        if (u.username !== state.authUser.username) {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn--outline btn--xs';
          btn.textContent = u.active ? 'Desactivar' : 'Reactivar';
          btn.addEventListener('click', async () => {
            await rpc('admin.toggleUser', { userId: u.id, active: !u.active });
            showToast(`Cuenta @${u.username} actualizada`);
            await loadAndRenderAdmin();
          });
          r.appendChild(btn);
        }
        uList.appendChild(r);
      });

      const bList = $('admin-bans-list');
      bList.replaceChildren();
      if (!(d.bannedIps || []).length) {
        bList.textContent = 'No hay IPs bloqueadas.';
      } else {
        d.bannedIps.forEach((b) => {
          const r = document.createElement('div');
          r.className = 'sub-row';
          const txt = document.createElement('span');
          txt.textContent = `IP #${b.ip_hash.slice(0, 10)} · ${b.reason} (por ${b.banned_by})`;
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn--outline btn--xs';
          btn.textContent = 'Desbloquear';
          btn.addEventListener('click', async () => {
            await rpc('admin.unbanIp', { ipHash: b.ip_hash });
            showToast('IP desbloqueada');
            await loadAndRenderAdmin();
          });
          r.append(txt, btn);
          bList.appendChild(r);
        });
      }

      const aList = $('admin-audit-list');
      aList.replaceChildren();
      (d.audit || []).slice(0, 15).forEach((a) => {
        const r = document.createElement('div');
        r.className = 'sub-row';
        r.textContent = `${timeAgo(a.created_at)} · @${a.actor} → ${a.action} ${a.target} ${a.detail}`.trim();
        aList.appendChild(r);
      });
    }
  }

  // ==================== EVENTOS ====================
  $('btn-home').addEventListener('click', () => { viewHistory = ['home']; navigate('home', { replace: true }); });
  $('btn-back').addEventListener('click', () => {
    if (viewHistory.length > 1) { viewHistory.pop(); navigate(viewHistory[viewHistory.length - 1], { back: true }); }
    else navigate('home', { replace: true });
  });
  $('btn-go-found').addEventListener('click', () => { reportMode = 'found'; navigate('report'); });
  $('btn-go-lost').addEventListener('click', () => { reportMode = 'lost'; navigate('report'); });
  $('btn-go-search').addEventListener('click', () => { filters.tab = 'all'; navigate('search'); });
  $('btn-see-all').addEventListener('click', () => { filters.tab = 'all'; navigate('search'); });
  $('btn-go-map-shortcut').addEventListener('click', () => { filters.tab = 'map'; navigate('search'); });
  $('btn-empty-report-lost').addEventListener('click', () => { reportMode = 'lost'; navigate('report'); });

  $('code-lookup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const raw = $('code-lookup-input').value.trim().replace(/^#/, '');
    const err = $('code-lookup-error');
    if (!/^\d+$/.test(raw)) {
      err.textContent = 'Ingresá solo el número de ficha (ej: 481).';
      err.classList.remove('hidden');
      return;
    }
    try {
      const res = await rpc('pets.get', { code: raw });
      err.classList.add('hidden');
      $('code-lookup-input').value = '';
      selectedPetCode = res.pet.code;
      state.currentDetailPet = res.pet;
      navigate('detail');
    } catch {
      err.textContent = `No encontramos la ficha #${raw}.`;
      err.classList.remove('hidden');
    }
  });

  // Pills formulario
  $('species-pills').addEventListener('click', (e) => {
    const p = e.target.closest('[data-species]');
    if (!p) return;
    draftSpecies = p.dataset.species;
    document.querySelectorAll('#species-pills .pill').forEach((x) => x.classList.toggle('active', x === p));
  });
  $('status-tiles').addEventListener('click', (e) => {
    const t = e.target.closest('[data-status]');
    if (!t) return;
    draftStatus = t.dataset.status;
    updateShelterVisibility();
  });
  $('size-pills').addEventListener('click', (e) => {
    const p = e.target.closest('[data-size]');
    if (!p) return;
    draftSize = p.dataset.size;
    document.querySelectorAll('#size-pills .pill').forEach((x) => x.classList.toggle('active', x === p));
  });
  $('color-pills').addEventListener('click', (e) => {
    const p = e.target.closest('[data-color]');
    if (!p) return;
    draftColor = p.dataset.color;
    document.querySelectorAll('#color-pills .pill').forEach((x) => x.classList.toggle('active', x === p));
  });

  $('picker-zoom-in').addEventListener('click', () => pickerMap && pickerMap.zoomIn());
  $('picker-zoom-out').addEventListener('click', () => pickerMap && pickerMap.zoomOut());
  $('picker-zoom-reset').addEventListener('click', () => pickerMap && pickerMap.resetView());
  $('explorer-zoom-in').addEventListener('click', () => explorerMap && explorerMap.zoomIn());
  $('explorer-zoom-out').addEventListener('click', () => explorerMap && explorerMap.zoomOut());
  $('explorer-zoom-reset').addEventListener('click', () => explorerMap && explorerMap.resetView());

  // Sugerencias offline calles/barrios
  const zoneSugBox = $('zone-suggestions');
  $('report-zone').addEventListener('input', (e) => {
    const matches = window.FormosaMap.suggestPlaces(e.target.value, 5);
    zoneSugBox.replaceChildren();
    if (!matches.length) { zoneSugBox.classList.add('hidden'); return; }
    matches.forEach((m) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'zone-suggestion-btn';
      const strong = document.createElement('strong');
      strong.textContent = m.label;
      const sub = document.createElement('span');
      sub.textContent = m.sub;
      btn.append(strong, sub);
      btn.addEventListener('click', () => {
        ensurePickerMap();
        const info = window.FormosaMap.describeLocation(m.x, m.y);
        draftCoords = info;
        $('report-zone').value = m.label;
        zoneSugBox.classList.add('hidden');
        pickerMap.focusAt(m.x, m.y, m.zoom);
        pickerMap.renderPickerPin(info, reportMode === 'lost');
        $('picker-pin-status').textContent = `Acercado a ${m.label} · Tocá la esquina exacta para ajustar`;
        $('btn-apply-pin-text').classList.remove('hidden');
      });
      zoneSugBox.appendChild(btn);
    });
    zoneSugBox.classList.remove('hidden');
  });
  document.addEventListener('click', (e) => {
    if (!e.target.closest('#zone-suggestions') && e.target !== $('report-zone')) zoneSugBox.classList.add('hidden');
  });

  $('btn-apply-pin-text').addEventListener('click', () => {
    if (draftCoords && draftCoords.text) {
      $('report-zone').value = draftCoords.text;
      zoneSugBox.classList.add('hidden');
      showToast('Dirección completada desde el pin');
    }
  });
  $('btn-locate-text-on-map').addEventListener('click', () => {
    ensurePickerMap();
    const found = window.FormosaMap.searchPlace($('report-zone').value.trim());
    if (!found) { showToast('Escribí una calle o barrio de Formosa (ej: Juan José Silva, San Miguel)'); return; }
    const info = window.FormosaMap.describeLocation(found.x, found.y);
    draftCoords = info;
    zoneSugBox.classList.add('hidden');
    pickerMap.focusAt(found.x, found.y, found.zoom);
    pickerMap.renderPickerPin(info, reportMode === 'lost');
    $('picker-pin-status').textContent = `Acercado a ${found.label} · Tocá la esquina exacta`;
    $('btn-apply-pin-text').classList.remove('hidden');
  });

  $('btn-gps').addEventListener('click', () => {
    ensurePickerMap();
    if (!navigator.geolocation) { showToast('GPS no disponible en este navegador; tocá el mapa.'); return; }
    showToast('Obteniendo ubicación GPS...');
    navigator.geolocation.getCurrentPosition(
      (pos) => {
        const proj = window.FormosaMap.latLngToXY(pos.coords.latitude, pos.coords.longitude);
        if (!proj.inBounds) { showToast('Tu GPS está fuera de Formosa; acercá y tocá el mapa.'); return; }
        const info = window.FormosaMap.describeLocation(proj.x, proj.y);
        draftCoords = info;
        pickerMap.focusAt(info.x, info.y, 11.5);
        pickerMap.renderPickerPin(info, reportMode === 'lost');
        $('picker-pin-status').textContent = `GPS exacto: ${info.text}`;
        $('btn-apply-pin-text').classList.remove('hidden');
        if (!$('report-zone').value.trim()) $('report-zone').value = info.text;
      },
      () => showToast('No se obtuvo permiso GPS; podés arrastrar y tocar el mapa.'),
      { enableHighAccuracy: true, timeout: 4500 }
    );
  });

  // Foto -> WebP client-side
  $('report-photo-input').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const { dataUrl, kb, format } = await convertImageToWebP(file, 1080, 0.78);
      draftPhotoDataUrl = dataUrl;
      $('photo-preview-img').src = dataUrl;
      $('photo-meta-badge').textContent = `${format} · ${kb} KB (lista)`;
      $('photo-empty-state').classList.add('hidden');
      $('photo-preview-wrap').classList.remove('hidden');
      $('btn-clear-photo').classList.remove('hidden');
    } catch { showToast('No se pudo procesar la foto.'); }
  });

  $('btn-clear-photo').addEventListener('click', () => {
    draftPhotoDataUrl = '';
    $('report-photo-input').value = '';
    $('photo-empty-state').classList.remove('hidden');
    $('photo-preview-wrap').classList.add('hidden');
    $('btn-clear-photo').classList.add('hidden');
  });

  // Envío real al servidor POST /api/pets
  $('report-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('report-error');
    const zone = $('report-zone').value.trim();
    const phone = $('report-phone').value.trim();
    const isLost = reportMode === 'lost';
    const finalStatus = isLost ? 'lost' : draftStatus;

    if (!draftPhotoDataUrl) { err.textContent = 'Subí una foto clara del animalito.'; err.classList.remove('hidden'); return; }
    if (!zone) { err.textContent = 'Escribí la calle, barrio o referencia.'; err.classList.remove('hidden'); $('report-zone').focus(); return; }

    let shelterPlace = '';
    let shelterResponsible = '';
    if (finalStatus === 'shelter') {
      shelterPlace = $('shelter-place-input').value.trim();
      shelterResponsible = $('shelter-owner').value.trim();
      if (!shelterPlace || !shelterResponsible) {
        err.textContent = 'Escribí el nombre/dirección del refugio y a nombre de quién quedó.';
        err.classList.remove('hidden');
        return;
      }
    }
    if (!phone) { err.textContent = 'Dejá tu WhatsApp privado para coordinar el reencuentro.'; err.classList.remove('hidden'); return; }

    let coords = draftCoords;
    if (!coords) {
      const guessed = window.FormosaMap.searchPlace(zone);
      coords = guessed ? window.FormosaMap.describeLocation(guessed.x, guessed.y) : window.FormosaMap.describeLocation(1160, 1080);
    }

    const submitBtn = $('btn-submit-report');
    submitBtn.disabled = true;
    err.classList.add('hidden');
    try {
      const created = await rpc('pets.create', {
        website: $('report-hp').value,
        kind: isLost ? 'lost' : 'found',
        species: draftSpecies,
        photoDataUrl: draftPhotoDataUrl,
        zone,
        nearBarrio: coords.barrio || 'Formosa',
        coordX: coords.x,
        coordY: coords.y,
        size: draftSize,
        color: draftColor,
        status: finalStatus,
        shelterPlace,
        shelterResponsible,
        publicNotes: $('report-notes').value.trim(),
        hiddenTrait: $('report-hidden-trait').value.trim(),
        reporterPhone: phone
      });
      lastCreatedPet = created;
      selectedPetCode = created.pet.code;
      state.currentDetailPet = created.pet;
      resetReportForm();
      await refreshPublicPets();
      navigate('report-success', { replace: true });
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
    }
  });

  async function copyPetLink(pet) {
    if (!pet) return;
    const link = getDeepLink(pet);
    try {
      await navigator.clipboard.writeText(link);
      showToast(`Enlace copiado (Ficha #${pet.code})`);
    } catch {
      showToast(link);
    }
  }

  $('btn-success-story').addEventListener('click', () => lastCreatedPet && downloadStoryCard(lastCreatedPet.pet));
  $('btn-success-share').addEventListener('click', () => lastCreatedPet && copyPetLink(lastCreatedPet.pet));
  $('btn-success-view').addEventListener('click', () => {
    if (!lastCreatedPet) return;
    selectedPetCode = lastCreatedPet.pet.code;
    state.currentDetailPet = lastCreatedPet.pet;
    navigate('detail');
  });

  // Filtros búsqueda
  document.querySelectorAll('.search-tab').forEach((tab) => {
    tab.addEventListener('click', () => { filters.tab = tab.dataset.searchTab; renderSearch(); });
  });
  $('filter-query').addEventListener('input', (e) => { filters.query = e.target.value; renderSearch(); });
  $('filter-species-row').addEventListener('click', (e) => {
    const c = e.target.closest('[data-filter-species]');
    if (!c) return;
    filters.species = c.dataset.filterSpecies;
    document.querySelectorAll('#filter-species-row .filter-chip').forEach((x) => x.classList.toggle('active', x === c));
    renderSearch();
  });
  $('filter-size-row').addEventListener('click', (e) => {
    const c = e.target.closest('[data-filter-size]');
    if (!c) return;
    filters.size = c.dataset.filterSize;
    document.querySelectorAll('#filter-size-row .filter-chip').forEach((x) => x.classList.toggle('active', x === c));
    renderSearch();
  });
  $('filter-color-row').addEventListener('click', (e) => {
    const c = e.target.closest('[data-filter-color]');
    if (!c) return;
    filters.color = c.dataset.filterColor;
    document.querySelectorAll('#filter-color-row .filter-chip').forEach((x) => x.classList.toggle('active', x === c));
    renderSearch();
  });
  $('btn-clear-filters').addEventListener('click', () => {
    filters.query = ''; filters.species = 'Todos'; filters.size = 'Todos'; filters.color = 'Todos';
    $('filter-query').value = '';
    document.querySelectorAll('#filter-species-row .filter-chip').forEach((c) => c.classList.toggle('active', c.dataset.filterSpecies === 'Todos'));
    document.querySelectorAll('#filter-size-row .filter-chip').forEach((c) => c.classList.toggle('active', c.dataset.filterSize === 'Todos'));
    document.querySelectorAll('#filter-color-row .filter-chip').forEach((c) => c.classList.toggle('active', c.dataset.filterColor === 'Todos'));
    renderSearch();
  });

  // Acciones detalle: Story de Insta + botón fusionado Compartir enlace (Copiar o WhatsApp/Estados)
  $('btn-detail-story').addEventListener('click', () => state.currentDetailPet && downloadStoryCard(state.currentDetailPet));
  $('btn-detail-share').addEventListener('click', () => {
    $('detail-share-menu').classList.toggle('hidden');
  });
  $('btn-share-copy').addEventListener('click', () => {
    $('detail-share-menu').classList.add('hidden');
    copyPetLink(state.currentDetailPet);
  });
  $('btn-share-wa').addEventListener('click', () => {
    $('detail-share-menu').classList.add('hidden');
    if (state.currentDetailPet) sharePetViaWhatsApp(state.currentDetailPet);
  });

  // Modal Reclamo -> POST /api/pets/:code/claims
  $('btn-claim-open').addEventListener('click', () => {
    const pet = state.currentDetailPet;
    if (!pet) return;
    claimPhotoDataUrl = '';
    $('claim-form').reset();
    $('claim-photo-label').textContent = 'Adjuntar foto anterior (WebP, opcional)';
    $('claim-error').classList.add('hidden');
    $('claim-form').classList.remove('hidden');
    $('claim-sent-state').classList.add('hidden');
    $('claim-modal-code').textContent = `Ficha #${pet.code} · ${pet.zone}`;
    $('claim-modal').classList.remove('hidden');
  });
  const closeClaimModal = () => $('claim-modal').classList.add('hidden');
  $('btn-claim-close').addEventListener('click', closeClaimModal);
  $('btn-claim-done').addEventListener('click', closeClaimModal);
  $('claim-modal').addEventListener('click', (e) => { if (e.target === $('claim-modal')) closeClaimModal(); });
  $('claim-photo-input').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const { dataUrl, kb, format } = await convertImageToWebP(file, 720, 0.75);
      claimPhotoDataUrl = dataUrl;
      $('claim-photo-label').textContent = `Foto lista (${format} · ${kb} KB)`;
    } catch { showToast('No se pudo procesar la foto.'); }
  });
  $('claim-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('claim-error');
    const pet = state.currentDetailPet;
    if (!pet) return;
    const btn = $('btn-claim-submit');
    btn.disabled = true;
    err.classList.add('hidden');
    try {
      const res = await rpc('pets.claim', {
        code: pet.code,
        website: $('claim-hp').value,
        claimantName: $('claim-name').value.trim(),
        claimantPhone: $('claim-phone').value.trim(),
        proofText: $('claim-proof').value.trim(),
        proofPhotoDataUrl: claimPhotoDataUrl
      });
      $('claim-sent-desc').textContent = res.message;
      const waBtn = $('btn-claim-open-wa');
      if (res.waUrl) {
        waBtn.href = res.waUrl;
        waBtn.classList.remove('hidden');
      } else {
        waBtn.classList.add('hidden');
      }
      $('claim-form').classList.add('hidden');
      $('claim-sent-state').classList.remove('hidden');
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Modal Reportar publicación -> POST /api/pets/:code/report
  $('btn-abuse-open').addEventListener('click', () => {
    const pet = state.currentDetailPet;
    if (!pet) return;
    $('abuse-form').reset();
    $('abuse-error').classList.add('hidden');
    $('abuse-modal-code').textContent = `Ficha #${pet.code} · ${pet.zone}`;
    $('abuse-modal').classList.remove('hidden');
  });
  const closeAbuseModal = () => $('abuse-modal').classList.add('hidden');
  $('btn-abuse-close').addEventListener('click', closeAbuseModal);
  $('abuse-modal').addEventListener('click', (e) => { if (e.target === $('abuse-modal')) closeAbuseModal(); });
  $('abuse-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pet = state.currentDetailPet;
    if (!pet) return;
    const err = $('abuse-error');
    const btn = $('btn-abuse-submit');
    const checked = document.querySelector('input[name="abuseReason"]:checked');
    const reason = checked ? checked.value : 'Otro';
    btn.disabled = true;
    err.classList.add('hidden');
    try {
      const res = await rpc('pets.report', {
        code: pet.code,
        reason,
        details: $('abuse-details').value.trim()
      });
      closeAbuseModal();
      showToast(res.message);
      if (res.autoHidden) {
        await refreshPublicPets();
        navigate('home', { replace: true });
      }
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Auth & Panel Equipo
  $('admin-login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('admin-login-error');
    err.classList.add('hidden');
    try {
      const res = await rpc('auth.login', {
        username: $('admin-user-input').value.trim(),
        password: $('admin-pass-input').value
      });
      $('admin-login-form').reset();
      state.authUser = res.user;
      await loadAndRenderAdmin();
      showToast(`Sesión iniciada: ${res.user.displayName}`);
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
    }
  });

  $('btn-admin-logout').addEventListener('click', async () => {
    await rpc('auth.logout');
    state.authUser = null;
    state.adminData = null;
    renderGlobalChrome();
    loadAndRenderAdmin();
    showToast('Sesión cerrada');
  });

  $('btn-admin-refresh').addEventListener('click', () => loadAndRenderAdmin());

  document.querySelectorAll('.panel-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      activePanelTab = tab.dataset.panelTab;
      renderAdminDashboard();
    });
  });

  $('toggle-emergency').addEventListener('change', async (e) => {
    await rpc('admin.settings', { emergencyMode: e.target.checked });
    await refreshPublicPets();
    showToast(e.target.checked ? 'Franja superior activada' : 'Franja superior ocultada');
  });

  $('toggle-premoderation').addEventListener('change', async (e) => {
    await rpc('admin.settings', { premoderationMode: e.target.checked });
    showToast(e.target.checked ? 'Pre-moderación obligatoria activada' : 'Publicación directa activada');
  });

  $('create-user-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const err = $('create-user-error');
    err.classList.add('hidden');
    try {
      await rpc('admin.createUser', {
        username: $('new-user-username').value.trim(),
        displayName: $('new-user-name').value.trim(),
        role: $('new-user-role').value,
        password: $('new-user-pass').value
      });
      $('create-user-form').reset();
      showToast('Usuario creado correctamente');
      await loadAndRenderAdmin();
    } catch (ex) {
      err.textContent = ex.message;
      err.classList.remove('hidden');
    }
  });

  function updateOnlineStatus() { $('offline-banner').classList.toggle('hidden', navigator.onLine); }
  window.addEventListener('online', updateOnlineStatus);
  window.addEventListener('offline', updateOnlineStatus);

  async function init() {
    updateOnlineStatus();
    if (document.body.dataset.portal === 'staff') {
      navigate('admin', { replace: true });
      return;
    }
    await refreshPublicPets();
    const params = new URLSearchParams(window.location.search);
    const code = params.get('ficha');
    if (code && /^\d+$/.test(code.replace(/^#/, ''))) {
      selectedPetCode = code.replace(/^#/, '');
      navigate('detail', { replace: true });
      return;
    }
    renderHome();
  }

  init();
})();
