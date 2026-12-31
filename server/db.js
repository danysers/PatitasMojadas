import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { hashPassword } from './security.js';

// Columnas públicas permitidas (JAMÁS incluye reporter_phone, hidden_trait ni reporter_ip_hash)
const PUBLIC_PET_FIELDS = `
  id, code, kind, species, photo_url, zone, near_barrio,
  coord_x, coord_y, size, color, status,
  shelter_place, shelter_responsible, public_notes,
  moderation_status, reports_count, created_at
`;

export function openDatabase(config) {
  fs.mkdirSync(config.dataDir, { recursive: true });
  fs.mkdirSync(config.uploadsDir, { recursive: true });

  const db = new DatabaseSync(config.dbPath);

  // Modo WAL para alta concurrencia de lectura/escritura sin bloqueos
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      role TEXT NOT NULL CHECK(role IN ('admin', 'mod')),
      display_name TEXT NOT NULL,
      pass_hash TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pets (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT UNIQUE NOT NULL,
      kind TEXT NOT NULL CHECK(kind IN ('found', 'lost')),
      species TEXT NOT NULL,
      photo_url TEXT NOT NULL,
      zone TEXT NOT NULL,
      near_barrio TEXT NOT NULL DEFAULT '',
      coord_x REAL NOT NULL DEFAULT 1120,
      coord_y REAL NOT NULL DEFAULT 1040,
      size TEXT NOT NULL,
      color TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('foster', 'shelter', 'lost', 'sighted', 'reunited')),
      shelter_place TEXT NOT NULL DEFAULT '',
      shelter_responsible TEXT NOT NULL DEFAULT '',
      public_notes TEXT NOT NULL DEFAULT '',
      hidden_trait TEXT NOT NULL DEFAULT '',
      reporter_phone TEXT NOT NULL DEFAULT '',
      reporter_ip_hash TEXT NOT NULL DEFAULT '',
      moderation_status TEXT NOT NULL DEFAULT 'approved' CHECK(moderation_status IN ('approved', 'pending', 'hidden_review', 'deleted')),
      reports_count INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_pets_mod_status ON pets(moderation_status, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_pets_code ON pets(code);

    CREATE TABLE IF NOT EXISTS claims (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      pet_id INTEGER NOT NULL REFERENCES pets(id) ON DELETE CASCADE,
      claimant_name TEXT NOT NULL,
      claimant_phone TEXT NOT NULL,
      proof_text TEXT NOT NULL,
      proof_photo_url TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending', 'verified', 'rejected')),
      ip_hash TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      pet_id INTEGER NOT NULL REFERENCES pets(id) ON DELETE CASCADE,
      reason TEXT NOT NULL,
      details TEXT NOT NULL DEFAULT '',
      ip_hash TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'resolved', 'dismissed')),
      created_at INTEGER NOT NULL,
      UNIQUE(pet_id, ip_hash)
    );

    CREATE TABLE IF NOT EXISTS banned_ips (
      ip_hash TEXT PRIMARY KEY,
      reason TEXT NOT NULL DEFAULT '',
      banned_by TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      target TEXT NOT NULL DEFAULT '',
      detail TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL
    );
  `);

  // Configuración inicial por defecto
  const insertSetting = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
  insertSetting.run('emergency_mode', '1');
  insertSetting.run('premoderation_mode', '0');

  // Bootstrap de cuentas iniciales (admin / mod) desde variables de entorno
  const now = Date.now();
  const findUser = db.prepare('SELECT id FROM users WHERE username = ?');
  const insertUser = db.prepare(
    'INSERT INTO users (username, role, display_name, pass_hash, active, created_at) VALUES (?, ?, ?, ?, 1, ?)'
  );
  for (const u of config.bootstrapUsers) {
    if (!u.username || !u.password) continue;
    const uname = u.username.toLowerCase().trim();
    if (!findUser.get(uname)) {
      insertUser.run(uname, u.role, u.displayName || uname, hashPassword(u.password), now);
    }
  }

  function getSetting(key, fallback = '') {
    const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return row ? row.value : fallback;
  }

  function setSetting(key, value) {
    db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(
      key,
      String(value)
    );
  }

  function logAudit(actor, action, target = '', detail = '') {
    db.prepare('INSERT INTO audit_log (actor, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)').run(
      actor,
      action,
      String(target),
      String(detail).slice(0, 240),
      Date.now()
    );
  }

  function mapPublicPet(row) {
    if (!row) return null;
    return {
      id: row.id,
      code: row.code,
      kind: row.kind,
      species: row.species,
      photo: row.photo_url,
      zone: row.zone,
      nearBarrio: row.near_barrio,
      coords: { x: row.coord_x, y: row.coord_y },
      size: row.size,
      color: row.color,
      status: row.status,
      shelterPlace: row.shelter_place,
      shelterResponsible: row.shelter_responsible,
      publicNotes: row.public_notes,
      reportsCount: row.reports_count,
      createdAt: row.created_at
    };
  }

  function mapAdminPet(row) {
    if (!row) return null;
    return {
      ...mapPublicPet(row),
      hiddenTrait: row.hidden_trait,
      reporterPhone: row.reporter_phone,
      reporterIpHash: row.reporter_ip_hash,
      moderationStatus: row.moderation_status
    };
  }

  return {
    db,
    getSetting,
    setSetting,
    logAudit,

    isIpBanned(ipHash) {
      return Boolean(db.prepare('SELECT 1 FROM banned_ips WHERE ip_hash = ?').get(ipHash));
    },

    banIp(ipHash, reason, actor) {
      db.prepare('INSERT OR REPLACE INTO banned_ips (ip_hash, reason, banned_by, created_at) VALUES (?, ?, ?, ?)').run(
        ipHash,
        reason || 'Abuso / spam',
        actor,
        Date.now()
      );
      logAudit(actor, 'ban_ip', ipHash.slice(0, 10), reason);
    },

    unbanIp(ipHash, actor) {
      db.prepare('DELETE FROM banned_ips WHERE ip_hash = ?').run(ipHash);
      logAudit(actor, 'unban_ip', ipHash.slice(0, 10), '');
    },

    listBannedIps() {
      return db.prepare('SELECT ip_hash, reason, banned_by, created_at FROM banned_ips ORDER BY created_at DESC LIMIT 100').all();
    },

    listPublicPets({ limit = 60, offset = 0 } = {}) {
      const safeLimit = Math.max(1, Math.min(60, Number(limit) || 60));
      const safeOffset = Math.max(0, Number(offset) || 0);
      const rows = db
        .prepare(
          `SELECT ${PUBLIC_PET_FIELDS} FROM pets
           WHERE moderation_status = 'approved'
           ORDER BY created_at DESC
           LIMIT ? OFFSET ?`
        )
        .all(safeLimit, safeOffset);
      const counts = db
        .prepare(
          `SELECT
             SUM(CASE WHEN moderation_status = 'approved' AND status IN ('foster','shelter','lost') THEN 1 ELSE 0 END) AS activeCount,
             SUM(CASE WHEN moderation_status = 'approved' AND status = 'reunited' THEN 1 ELSE 0 END) AS reunitedCount
           FROM pets`
        )
        .get();
      return {
        pets: rows.map(mapPublicPet),
        activeCount: Number(counts?.activeCount || 0),
        reunitedCount: Number(counts?.reunitedCount || 0)
      };
    },

    getPublicPetByCode(code) {
      const row = db
        .prepare(`SELECT ${PUBLIC_PET_FIELDS} FROM pets WHERE code = ? AND moderation_status = 'approved'`)
        .get(String(code));
      return mapPublicPet(row);
    },

    getInternalPetByCode(code) {
      return db.prepare('SELECT * FROM pets WHERE code = ?').get(String(code));
    },

    createPet(input) {
      const premod = getSetting('premoderation_mode', '0') === '1';
      const modStatus = premod ? 'pending' : 'approved';
      const createdAt = Date.now();
      // Inserción atómica y código secuencial único basado en el ID autoincremental (+480 para numeración amigable)
      const tempCode = `TMP-${createdAt}-${Math.random().toString(36).slice(2, 7)}`;
      const res = db
        .prepare(
          `INSERT INTO pets (
            code, kind, species, photo_url, zone, near_barrio,
            coord_x, coord_y, size, color, status,
            shelter_place, shelter_responsible, public_notes,
            hidden_trait, reporter_phone, reporter_ip_hash,
            moderation_status, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          tempCode,
          input.kind,
          input.species,
          input.photoUrl,
          input.zone,
          input.nearBarrio,
          input.coordX,
          input.coordY,
          input.size,
          input.color,
          input.status,
          input.shelterPlace,
          input.shelterResponsible,
          input.publicNotes,
          input.hiddenTrait,
          input.reporterPhone,
          input.reporterIpHash,
          modStatus,
          createdAt
        );
      const id = Number(res.lastInsertRowid);
      const finalCode = String(480 + id);
      db.prepare('UPDATE pets SET code = ? WHERE id = ?').run(finalCode, id);
      const row = db.prepare(`SELECT ${PUBLIC_PET_FIELDS} FROM pets WHERE id = ?`).get(id);
      return { pet: mapPublicPet(row), pendingModeration: premod };
    },

    createClaim(petId, input) {
      const res = db
        .prepare(
          `INSERT INTO claims (pet_id, claimant_name, claimant_phone, proof_text, proof_photo_url, status, ip_hash, created_at)
           VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)`
        )
        .run(
          petId,
          input.claimantName,
          input.claimantPhone,
          input.proofText,
          input.proofPhotoUrl || '',
          input.ipHash,
          Date.now()
        );
      return Number(res.lastInsertRowid);
    },

    addCommunityReport(petId, reason, details, ipHash, autoHideThreshold) {
      const existing = db.prepare('SELECT id FROM reports WHERE pet_id = ? AND ip_hash = ?').get(petId, ipHash);
      if (existing) {
        return { duplicate: true };
      }
      db.prepare(
        `INSERT INTO reports (pet_id, reason, details, ip_hash, status, created_at)
         VALUES (?, ?, ?, ?, 'open', ?)`
      ).run(petId, reason, details, ipHash, Date.now());

      const countRow = db
        .prepare(`SELECT COUNT(*) AS cnt FROM reports WHERE pet_id = ? AND status = 'open'`)
        .get(petId);
      const cnt = Number(countRow?.cnt || 0);
      db.prepare('UPDATE pets SET reports_count = ? WHERE id = ?').run(cnt, petId);

      let autoHidden = false;
      if (cnt >= autoHideThreshold) {
        db.prepare(`UPDATE pets SET moderation_status = 'hidden_review' WHERE id = ? AND moderation_status = 'approved'`).run(petId);
        autoHidden = true;
      }
      return { duplicate: false, count: cnt, autoHidden };
    },

    // ==================== ADMIN / MOD QUERIES ====================
    getUserByUsername(username) {
      return db.prepare('SELECT * FROM users WHERE username = ? AND active = 1').get(String(username).toLowerCase().trim());
    },

    createSession(token, userId, ttlMs) {
      const nowTs = Date.now();
      db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(nowTs);
      db.prepare('INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)').run(
        token,
        userId,
        nowTs + ttlMs,
        nowTs
      );
    },

    getSessionUser(token) {
      if (!token) return null;
      const row = db
        .prepare(
          `SELECT u.id, u.username, u.role, u.display_name, s.expires_at
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token = ? AND u.active = 1`
        )
        .get(token);
      if (!row) return null;
      if (row.expires_at < Date.now()) {
        db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
        return null;
      }
      return { id: row.id, username: row.username, role: row.role, displayName: row.display_name };
    },

    deleteSession(token) {
      if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    },

    getAdminDashboard(includeAdminOnly = false) {
      const pets = db
        .prepare(`SELECT * FROM pets WHERE moderation_status != 'deleted' ORDER BY created_at DESC LIMIT 200`)
        .all()
        .map(mapAdminPet);

      const claims = db
        .prepare(
          `SELECT c.*, p.code AS pet_code, p.zone AS pet_zone, p.hidden_trait, p.reporter_phone
           FROM claims c JOIN pets p ON p.id = c.pet_id
           WHERE c.status = 'pending'
           ORDER BY c.created_at DESC LIMIT 100`
        )
        .all();

      const reports = db
        .prepare(
          `SELECT r.*, p.code AS pet_code, p.zone AS pet_zone, p.photo_url AS pet_photo,
                  p.moderation_status AS pet_mod_status, p.reporter_ip_hash, p.reports_count
           FROM reports r JOIN pets p ON p.id = r.pet_id
           WHERE r.status = 'open'
           ORDER BY r.created_at DESC LIMIT 100`
        )
        .all();

      const base = {
        settings: {
          emergencyMode: getSetting('emergency_mode', '1') === '1',
          premoderationMode: getSetting('premoderation_mode', '0') === '1'
        },
        pets,
        claims,
        reports
      };

      if (includeAdminOnly) {
        base.users = db
          .prepare('SELECT id, username, role, display_name, active, created_at FROM users ORDER BY id ASC')
          .all();
        base.bannedIps = db
          .prepare('SELECT ip_hash, reason, banned_by, created_at FROM banned_ips ORDER BY created_at DESC LIMIT 100')
          .all();
        base.audit = db
          .prepare('SELECT actor, action, target, detail, created_at FROM audit_log ORDER BY id DESC LIMIT 40')
          .all();
      }
      return base;
    }
  };
}
