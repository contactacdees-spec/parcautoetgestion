/**
 * ACDEES — Serveur unifié RH + Parc Automobile
 * Aucune dépendance externe : modules Node.js intégrés uniquement.
 */
const http   = require('http');
const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');

const PORT       = process.env.PORT || 3000;
const ROOT       = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_FILE  = process.env.DATA_FILE || path.join(ROOT, 'data.json');
const BACKUP_DIR = path.join(ROOT, 'sauvegardes');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js':   'application/javascript; charset=utf-8',
  '.css':  'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png':  'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg',
  '.svg':  'image/svg+xml', '.ico': 'image/x-icon'
};

// ── SÉCURITÉ ──────────────────────────────────────────────
function makeSalt()            { return crypto.randomBytes(16).toString('hex'); }
function hashPassword(p, s)    { return crypto.scryptSync(String(p), s, 64).toString('hex'); }
function safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}
function randomPassword() {
  const c = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  let s = ''; for (let i = 0; i < 12; i++) s += c[crypto.randomInt(c.length)]; return s;
}
function randomKioskCode() {
  const c = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let s = ''; for (let i = 0; i < 8; i++) s += c[crypto.randomInt(c.length)]; return s;
}

// Sessions
const sessions = new Map();
const SESSION_TTL = 12 * 60 * 60 * 1000;
function createSession(u)  { const sid = crypto.randomBytes(24).toString('hex'); sessions.set(sid, { username: u, expires: Date.now() + SESSION_TTL }); return sid; }
function getSession(sid)   { if (!sid) return null; const s = sessions.get(sid); if (!s) return null; if (Date.now() > s.expires) { sessions.delete(sid); return null; } return s; }
function destroySession(sid) { sessions.delete(sid); }
setInterval(() => { const n = Date.now(); for (const [k, v] of sessions) if (n > v.expires) sessions.delete(k); }, 60 * 60 * 1000);

// Anti brute-force
const loginAttempts = new Map();
function checkRateLimit(ip) {
  const n = Date.now(), r = loginAttempts.get(ip);
  if (!r || n > r.resetAt) { loginAttempts.set(ip, { count: 1, resetAt: n + 15 * 60 * 1000 }); return true; }
  r.count++; return r.count <= 8;
}

// Cookies
function parseCookies(req) {
  const h = req.headers.cookie, o = {};
  if (!h) return o;
  h.split(';').forEach(p => { const i = p.indexOf('='); if (i < 0) return; o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); });
  return o;
}
function setCookie(req, res, name, value, opts = {}) {
  const https = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted;
  let s = `${name}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax`;
  if (opts.maxAge) s += `; Max-Age=${opts.maxAge}`; if (https) s += '; Secure';
  res.setHeader('Set-Cookie', s);
}
function clearCookie(res, name) { res.setHeader('Set-Cookie', `${name}=; Path=/; HttpOnly; Max-Age=0`); }

// ── DONNÉES ───────────────────────────────────────────────
const PARC_DEFAULT = () => ({
  vehicules: [], chauffeurs: [], missions: [], carburant: [],
  maintenance: [], documents: [], depenses: [], incidents: [], gpsEvents: [], zones: []
});

function defaultData() {
  const salt = makeSalt(), pwd = randomPassword(), kiosk = randomKioskCode();
  const d = {
    employes: [], retards: [], absences: [], lid: 0,
    parc: PARC_DEFAULT(),
    settings: { rhUsername: 'admin', rhPasswordSalt: salt, rhPasswordHash: hashPassword(pwd, salt), kioskToken: kiosk }
  };
  console.log('\n======================================================');
  console.log(' Premiere installation :');
  console.log('   Utilisateur   : admin');
  console.log('   Mot de passe  : ' + pwd);
  console.log('   Code tablette : ' + kiosk);
  console.log(' -> Notez-les ! Changez le mot de passe apres connexion.');
  console.log('======================================================\n');
  return d;
}

function readData() {
  let d;
  try { d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')); }
  catch (e) { d = defaultData(); writeData(d); return d; }
  let ch = false;
  if (!d.settings) { d.settings = {}; ch = true; }
  if (!d.settings.kioskToken) { d.settings.kioskToken = randomKioskCode(); ch = true; }
  if (!d.settings.rhPasswordHash) {
    const salt = makeSalt(), pwd = randomPassword();
    d.settings.rhUsername = d.settings.rhUsername || 'admin';
    d.settings.rhPasswordSalt = salt; d.settings.rhPasswordHash = hashPassword(pwd, salt);
    delete d.settings.pin; ch = true;
    console.log('\n Migration : User=' + d.settings.rhUsername + ' MDP=' + pwd + '\n');
  }
  if (!Array.isArray(d.employes))  { d.employes = []; ch = true; }
  if (!Array.isArray(d.retards))   { d.retards = []; ch = true; }
  if (!Array.isArray(d.absences))  { d.absences = []; ch = true; }
  if (typeof d.lid !== 'number')   { d.lid = 0; ch = true; }
  if (!d.parc || typeof d.parc !== 'object') { d.parc = PARC_DEFAULT(); ch = true; }
  else { Object.keys(PARC_DEFAULT()).forEach(k => { if (!Array.isArray(d.parc[k])) { d.parc[k] = []; ch = true; } }); }
  if (ch) writeData(d);
  return d;
}
function writeData(obj) {
  const t = DATA_FILE + '.tmp';
  fs.writeFileSync(t, JSON.stringify(obj));
  fs.renameSync(t, DATA_FILE);
}
function backupIfNeeded() {
  try {
    if (!fs.existsSync(DATA_FILE)) return;
    if (!fs.existsSync(BACKUP_DIR)) fs.mkdirSync(BACKUP_DIR);
    const day = new Date().toISOString().split('T')[0];
    const dest = path.join(BACKUP_DIR, `data-${day}.json`);
    if (!fs.existsSync(dest)) fs.copyFileSync(DATA_FILE, dest);
  } catch (e) { console.error('Backup:', e.message); }
}

// ── HTTP UTILS ────────────────────────────────────────────
function sendJSON(res, status, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(b) });
  res.end(b);
}
function readBody(req, max = 60 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const ch = []; let sz = 0;
    req.on('data', c => { sz += c.length; if (sz > max) { reject(new Error('PAYLOAD_TOO_LARGE')); req.destroy(); return; } ch.push(c); });
    req.on('end', () => { const r = Buffer.concat(ch).toString('utf8'); if (!r) { resolve({}); return; } try { resolve(JSON.parse(r)); } catch (e) { reject(new Error('INVALID_JSON')); } });
    req.on('error', reject);
  });
}
function serveStatic(req, res, urlPath) {
  const sp = urlPath === '/' ? '/index.html' : urlPath;
  const fp = path.join(PUBLIC_DIR, sp);
  if (!fp.startsWith(PUBLIC_DIR)) { res.writeHead(403); res.end('Interdit'); return; }
  fs.readFile(fp, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); res.end('Introuvable : ' + urlPath); return; }
    const ext = path.extname(fp).toLowerCase();
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
    res.end(data);
  });
}
function requireRH(req)     { return getSession(parseCookies(req).sid); }
function requireKiosk(req)  { const t = req.headers['x-kiosk-token']; if (!t) return false; return safeEqual(t, readData().settings.kioskToken); }

// ── SERVEUR UNIQUE ────────────────────────────────────────
http.createServer(async (req, res) => {
  try {
    const pu = new URL(req.url, 'http://localhost');
    const up = decodeURIComponent(pu.pathname);
    const ip = req.socket.remoteAddress || '?';

    // ── AUTH ──
    if (up === '/api/login' && req.method === 'POST') {
      if (!checkRateLimit(ip)) return sendJSON(res, 429, { ok: false, error: 'Trop de tentatives. Reessayez plus tard.' });
      const b = await readBody(req); const d = readData();
      const { username, password } = b || {};
      if (!username || !password) return sendJSON(res, 400, { ok: false, error: 'Identifiants manquants' });
      const ok = safeEqual(username, d.settings.rhUsername) && safeEqual(hashPassword(password, d.settings.rhPasswordSalt), d.settings.rhPasswordHash);
      if (!ok) return sendJSON(res, 401, { ok: false, error: 'Identifiant ou mot de passe incorrect' });
      const sid = createSession(d.settings.rhUsername);
      setCookie(req, res, 'sid', sid, { maxAge: 12 * 60 * 60 });
      return sendJSON(res, 200, { ok: true, username: d.settings.rhUsername });
    }
    if (up === '/api/logout' && req.method === 'POST') {
      const c = parseCookies(req); if (c.sid) destroySession(c.sid); clearCookie(res, 'sid');
      return sendJSON(res, 200, { ok: true });
    }
    if (up === '/api/session' && req.method === 'GET') {
      const s = requireRH(req);
      return sendJSON(res, 200, s ? { loggedIn: true, username: s.username } : { loggedIn: false });
    }

    // ── DONNÉES RH ──
    if (up === '/api/data' && req.method === 'GET') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const d = readData();
      return sendJSON(res, 200, Object.assign({}, d, { settings: { rhUsername: d.settings.rhUsername, kioskToken: d.settings.kioskToken } }));
    }
    if (up === '/api/data' && req.method === 'POST') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const b = await readBody(req, 60 * 1024 * 1024); const cur = readData();
      b.settings = { rhUsername: cur.settings.rhUsername, rhPasswordHash: cur.settings.rhPasswordHash, rhPasswordSalt: cur.settings.rhPasswordSalt, kioskToken: cur.settings.kioskToken };
      if (!b.parc) b.parc = cur.parc;
      backupIfNeeded(); writeData(b);
      return sendJSON(res, 200, { ok: true });
    }
    if (up === '/api/settings/password' && req.method === 'POST') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const b = await readBody(req); const d = readData();
      const { currentPassword, newUsername, newPassword } = b || {};
      if (!safeEqual(hashPassword(currentPassword || '', d.settings.rhPasswordSalt), d.settings.rhPasswordHash))
        return sendJSON(res, 401, { ok: false, error: 'Mot de passe actuel incorrect' });
      if (newUsername && newUsername.trim()) d.settings.rhUsername = newUsername.trim();
      if (newPassword) {
        if (newPassword.length < 8) return sendJSON(res, 400, { ok: false, error: 'Minimum 8 caracteres' });
        const salt = makeSalt(); d.settings.rhPasswordSalt = salt; d.settings.rhPasswordHash = hashPassword(newPassword, salt);
      }
      writeData(d); return sendJSON(res, 200, { ok: true, username: d.settings.rhUsername });
    }
    if (up === '/api/settings/kiosk-token' && req.method === 'POST') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const d = readData(); d.settings.kioskToken = randomKioskCode(); writeData(d);
      return sendJSON(res, 200, { ok: true, kioskToken: d.settings.kioskToken });
    }

    // ── PARC AUTO (session RH requise) ──
    if (up === '/api/parc/data' && req.method === 'GET') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const d = readData();
      return sendJSON(res, 200, { ok: true, parc: d.parc });
    }
    if (up === '/api/parc/data' && req.method === 'POST') {
      if (!requireRH(req)) return sendJSON(res, 401, { ok: false, error: 'Non authentifie' });
      const b = await readBody(req, 30 * 1024 * 1024); const d = readData();
      d.parc = b.parc || b;
      Object.keys(PARC_DEFAULT()).forEach(k => { if (!Array.isArray(d.parc[k])) d.parc[k] = []; });
      writeData(d); return sendJSON(res, 200, { ok: true });
    }

    // ── KIOSQUE TABLETTE ──
    if (up === '/api/employees' && req.method === 'GET') {
      if (!requireKiosk(req)) return sendJSON(res, 401, { ok: false, error: 'Tablette non activee' });
      const d = readData();
      return sendJSON(res, 200, { employes: d.employes.filter(e => e.statut === 'Actif').map(e => ({ id: e.id, nom: e.nom, href: e.href, hdep: e.hdep, faceDescriptor: e.faceDescriptor || null })) });
    }
    if (up === '/api/my-records' && req.method === 'GET') {
      if (!requireKiosk(req)) return sendJSON(res, 401, { ok: false, error: 'Tablette non activee' });
      const empId = pu.searchParams.get('empId'); const d = readData();
      const lim = new Date(); lim.setDate(lim.getDate() - 30); const limStr = lim.toISOString().split('T')[0];
      return sendJSON(res, 200, { records: d.retards.filter(r => r.empId === empId && r.totalMn > 0 && r.justifie !== 'Oui' && r.date >= limStr).sort((a, b) => b.date.localeCompare(a.date)).map(r => ({ id: r.id, type: r.type, date: r.date, hprev: r.hprev, harr: r.harr, totalMn: r.totalMn, motif: r.motif })) });
    }
    if (up === '/api/pointage' && req.method === 'POST') {
      if (!requireKiosk(req)) return sendJSON(res, 401, { ok: false, error: 'Tablette non activee' });
      const b = await readBody(req, 15 * 1024 * 1024);
      const { empId, type, photo, motif } = b || {};
      if (!empId || !['arrivee', 'depart'].includes(type)) return sendJSON(res, 400, { ok: false, error: 'Requete invalide' });
      const d = readData(); const emp = d.employes.find(e => e.id === empId && e.statut === 'Actif');
      if (!emp) return sendJSON(res, 404, { ok: false, error: 'Employe introuvable' });
      const now = new Date();
      const dateStr = now.toISOString().split('T')[0];
      const timeStr = String(now.getHours()).padStart(2, '0') + ':' + String(now.getMinutes()).padStart(2, '0');
      const deja = d.retards.find(r => r.empId === empId && r.date === dateStr && (r.type || 'arrivee') === type);
      if (deja) return sendJSON(res, 409, { ok: false, error: 'Deja pointe', already: { harr: deja.harr } });
      let hRef, diffMn, estAnom;
      if (type === 'depart') { hRef = emp.hdep || '17:30'; const [rh, rm] = hRef.split(':').map(Number); diffMn = (rh * 60 + rm) - (now.getHours() * 60 + now.getMinutes()); estAnom = diffMn > 0; }
      else { hRef = emp.href || '08:00'; const [rh, rm] = hRef.split(':').map(Number); diffMn = (now.getHours() * 60 + now.getMinutes()) - (rh * 60 + rm); estAnom = diffMn > 0; }
      const totalMn = estAnom ? diffMn : 0;
      const finalMotif = (motif || '').trim().slice(0, 500);
      const justifie = (!estAnom) ? 'Oui' : (finalMotif ? 'Oui' : 'Non');
      d.lid++;
      d.retards.push({ id: 'I' + d.lid, empId, empNom: emp.nom, date: dateStr, type, hprev: hRef, harr: timeStr, rh: Math.floor(totalMn / 60), rm: totalMn % 60, totalMn, motif: finalMotif, justifie, photo: photo || null, ts: Date.now(), source: 'tablette' });
      writeData(d);
      return sendJSON(res, 200, { ok: true, estAnomalie: estAnom, record: { harr: timeStr, hprev: hRef, totalMn, justifie } });
    }
    if (up === '/api/justify' && req.method === 'POST') {
      if (!requireKiosk(req)) return sendJSON(res, 401, { ok: false, error: 'Tablette non activee' });
      const b = await readBody(req);
      const { recordId, motif } = b || {};
      if (!recordId || !motif || !motif.trim()) return sendJSON(res, 400, { ok: false, error: 'Motif requis' });
      const d = readData(); const rec = d.retards.find(r => r.id === recordId);
      if (!rec) return sendJSON(res, 404, { ok: false, error: 'Introuvable' });
      rec.motif = motif.trim().slice(0, 500); rec.justifie = 'Oui'; writeData(d);
      return sendJSON(res, 200, { ok: true });
    }

    // ── FICHIERS STATIQUES ──
    if (req.method === 'GET') return serveStatic(req, res, up);
    res.writeHead(405); res.end('Methode non autorisee');

  } catch (e) {
    if (e.message === 'PAYLOAD_TOO_LARGE') return sendJSON(res, 413, { ok: false, error: 'Fichier trop volumineux' });
    if (e.message === 'INVALID_JSON')      return sendJSON(res, 400, { ok: false, error: 'Donnees invalides' });
    console.error(e);
    sendJSON(res, 500, { ok: false, error: 'Erreur serveur' });
  }
}).listen(PORT, () => {
  console.log('\n==========================================================');
  console.log('   ACDEES — Serveur demarre sur le port ' + PORT);
  console.log('==========================================================\n');
  readData(); // Genere les identifiants si premier demarrage
});
