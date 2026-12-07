"use strict";
const express = require("express"), Database = require("better-sqlite3"), archiver = require("archiver");
const crypto = require("crypto"), fs = require("fs"), path = require("path");

const PORT = process.env.PORT || 3000, PROD = process.env.NODE_ENV === "production";
const DATA = process.env.DATA_DIR || path.join(__dirname, "data"), UP = path.join(DATA, "uploads");
const SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const TZ = process.env.TZ_NAME || "Africa/Casablanca";
const TYPES = ["Défauts mineurs", "Absence des conditions de base", "Zones difficiles d’accès (HTR - Hard to Reach)", "Source de contamination", "Défauts qualité", "Équipements / éléments inutiles", "Conditions dangereuses / situations à risque"];
fs.mkdirSync(UP, { recursive: true });

const db = new Database(path.join(DATA, "app.db"));
db.pragma("journal_mode = WAL"); db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, role TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS organs(id TEXT PRIMARY KEY, name TEXT NOT NULL, location TEXT NOT NULL, equipment TEXT NOT NULL, hours REAL NOT NULL, commissioned TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS failures(id INTEGER PRIMARY KEY AUTOINCREMENT, organ_id TEXT NOT NULL REFERENCES organs(id) ON DELETE CASCADE, date TEXT NOT NULL, description TEXT NOT NULL, technician TEXT NOT NULL, replaced_hours REAL);
CREATE TABLE IF NOT EXISTS tags(id INTEGER PRIMARY KEY AUTOINCREMENT, organ_id TEXT NOT NULL REFERENCES organs(id) ON DELETE CASCADE, created TEXT NOT NULL, type TEXT NOT NULL, description TEXT NOT NULL, observed TEXT NOT NULL, found_by TEXT NOT NULL, closed TEXT, photo TEXT);
`);

// ---------- users (passwords hashed with scrypt; override defaults with env vars) ----------
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString("hex");
function setUser(u, role, pw) {
  const salt = crypto.randomBytes(16).toString("hex");
  db.prepare("INSERT INTO users(username,role,salt,hash) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET role=excluded.role,salt=excluded.salt,hash=excluded.hash").run(u, role, salt, hashPw(pw, salt));
}
setUser("admin", "admin", process.env.ADMIN_PASSWORD || "admin");
setUser("oper", "operator", process.env.OPER_PASSWORD || "oper");

// ---------- signed session cookie ----------
const sign = o => { const p = Buffer.from(JSON.stringify(o)).toString("base64url"); return p + "." + crypto.createHmac("sha256", SECRET).update(p).digest("base64url"); };
function verify(t) {
  if (!t) return null; const [p, s] = t.split("."); if (!s) return null;
  const e = crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
  if (e.length !== s.length || !crypto.timingSafeEqual(Buffer.from(e), Buffer.from(s))) return null;
  try { const o = JSON.parse(Buffer.from(p, "base64url").toString()); return o.exp > Date.now() ? o : null; } catch { return null; }
}
const getCookie = (q, n) => { const m = (q.headers.cookie || "").split(";").map(x => x.trim()).find(x => x.startsWith(n + "=")); return m ? decodeURIComponent(m.slice(n.length + 1)) : null; };
const tries = new Map();
const blocked = ip => { const r = tries.get(ip); return r && Date.now() - r.t < 6e5 && r.c >= 10; };
const failed = ip => { const n = Date.now(); let r = tries.get(ip); if (!r || n - r.t >= 6e5) r = { c: 0, t: n }; r.c++; tries.set(ip, r); };

// ---------- helpers ----------
const today = () => new Date().toLocaleDateString("en-CA", { timeZone: TZ });
const dOK = s => typeof s === "string" && /^\d{4}-\d{2}-\d{2}$/.test(s) && !isNaN(new Date(s));
const S = (s, max) => typeof s === "string" && s.trim().length > 0 && s.length <= max ? s.trim() : null;
const num = v => v === null || v === undefined || v === "" ? null : (Number.isFinite(+v) && +v >= 0 ? +v : undefined);
const bad = (r, m) => r.status(400).json({ error: m });
const nf = r => r.status(404).json({ error: "Introuvable" });
const PHOTO = /^[a-f0-9]{32}\.jpg$/;
const rmPhoto = f => { if (PHOTO.test(f || "")) fs.rm(path.join(UP, f), () => {}); };
function savePhoto(d) {
  if (d === undefined || d === null || d === "") return null;
  const m = /^data:image\/jpeg;base64,([A-Za-z0-9+\/=]+)$/.exec(String(d));
  const buf = m && Buffer.from(m[1], "base64");
  if (!buf || buf.length > 2e6 || buf[0] !== 0xff || buf[1] !== 0xd8) throw new Error("Photo invalide");
  const f = crypto.randomBytes(16).toString("hex") + ".jpg"; fs.writeFileSync(path.join(UP, f), buf); return f;
}
const organ = id => db.prepare("SELECT * FROM organs WHERE id=?").get(id);

// ---------- app ----------
const app = express(); app.set("trust proxy", 1);
app.use((q, r, n) => {
  r.set({ "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'" });
  if (q.path.startsWith("/api")) r.set("Cache-Control", "no-store"); n();
});
app.use(express.json({ limit: "3mb" }));
const auth = (q, r, n) => { const s = verify(getCookie(q, "sid")); if (!s) return r.status(401).json({ error: "Non connecté" }); q.user = { username: s.u, role: s.r }; n(); };
const admin = (q, r, n) => q.user.role === "admin" ? n() : r.status(403).json({ error: "Accès refusé" });

app.post("/api/login", (q, r) => {
  if (blocked(q.ip)) return r.status(429).json({ error: "Trop de tentatives, réessayez dans 10 minutes" });
  const { username, password } = q.body || {}, ok = typeof username === "string" && typeof password === "string";
  const u = ok ? db.prepare("SELECT * FROM users WHERE username=?").get(username.trim().toLowerCase()) : null;
  const h = hashPw(ok ? password : "", u ? u.salt : "00");
  if (!u || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.hash))) { failed(q.ip); return r.status(401).json({ error: "Identifiant ou mot de passe incorrect" }); }
  tries.delete(q.ip);
  r.cookie("sid", sign({ u: u.username, r: u.role, exp: Date.now() + 8 * 36e5 }), { httpOnly: true, sameSite: "lax", secure: PROD, maxAge: 8 * 36e5 });
  r.json({ username: u.username, role: u.role });
});
app.post("/api/logout", (q, r) => { r.clearCookie("sid"); r.json({ ok: true }); });
app.get("/api/me", auth, (q, r) => r.json(q.user));

// organs + history of failures (admin sees everything, operator only the organ identity)
app.get("/api/organs", auth, (q, r) => r.json(db.prepare("SELECT id,name FROM organs ORDER BY rowid").all()));
app.get("/api/organs/:id", auth, (q, r) => {
  const o = organ(q.params.id); if (!o) return nf(r);
  if (q.user.role !== "admin") return r.json({ organ: { id: o.id, name: o.name, location: o.location, equipment: o.equipment } });
  r.json({ organ: o, failures: db.prepare("SELECT * FROM failures WHERE organ_id=? ORDER BY date,id").all(o.id) });
});
app.put("/api/organs/:id", auth, admin, (q, r) => {
  const o = organ(q.params.id); if (!o) return nf(r);
  const b = q.body || {}, name = S(b.name, 120), loc = S(b.location, 120), eq = S(b.equipment, 40), h = num(b.hours);
  if (!name || !loc || !eq || h === undefined || h === null || !dOK(b.commissioned)) return bad(r, "Champs invalides");
  db.prepare("UPDATE organs SET name=?,location=?,equipment=?,hours=?,commissioned=? WHERE id=?").run(name, loc, eq, h, b.commissioned, o.id);
  r.json({ ok: true });
});
const failBody = b => { b = b || {}; const d = S(b.description, 300), t = S(b.technician, 80), h = num(b.replaced_hours); return dOK(b.date) && d && t && h !== undefined ? [b.date, d, t, h || null] : null; };
app.post("/api/organs/:id/failures", auth, admin, (q, r) => {
  if (!organ(q.params.id)) return nf(r); const f = failBody(q.body); if (!f) return bad(r, "Champs invalides");
  const i = db.prepare("INSERT INTO failures(organ_id,date,description,technician,replaced_hours) VALUES(?,?,?,?,?)").run(q.params.id, ...f);
  r.status(201).json({ id: i.lastInsertRowid });
});
app.put("/api/failures/:id", auth, admin, (q, r) => {
  const f = failBody(q.body); if (!f) return bad(r, "Champs invalides");
  db.prepare("UPDATE failures SET date=?,description=?,technician=?,replaced_hours=? WHERE id=?").run(...f, q.params.id).changes ? r.json({ ok: true }) : nf(r);
});
app.delete("/api/failures/:id", auth, admin, (q, r) => db.prepare("DELETE FROM failures WHERE id=?").run(q.params.id).changes ? r.json({ ok: true }) : nf(r));

// tags (operator: create + read list WITHOUT found_by; admin: everything)
app.get("/api/organs/:id/tags", auth, (q, r) => {
  if (!organ(q.params.id)) return nf(r);
  const cols = q.user.role === "admin" ? "*" : "id,created,type,description,observed,closed,photo";
  r.json(db.prepare(`SELECT ${cols} FROM tags WHERE organ_id=? ORDER BY created,id`).all(q.params.id));
});
app.post("/api/organs/:id/tags", auth, (q, r) => {
  if (!organ(q.params.id)) return nf(r);
  const b = q.body || {}, d = S(b.description, 2000);
  if (!TYPES.includes(b.type) || !d || !dOK(b.observed) || b.observed > today()) return bad(r, "Champs invalides");
  let ph; try { ph = savePhoto(b.photo); } catch (e) { return bad(r, e.message); }
  const i = db.prepare("INSERT INTO tags(organ_id,created,type,description,observed,found_by,closed,photo) VALUES(?,?,?,?,?,?,NULL,?)").run(q.params.id, today(), b.type, d, b.observed, q.user.username, ph);
  r.status(201).json({ id: i.lastInsertRowid });
});
app.put("/api/tags/:id", auth, admin, (q, r) => {
  const t = db.prepare("SELECT * FROM tags WHERE id=?").get(q.params.id); if (!t) return nf(r);
  const b = q.body || {}, d = S(b.description, 2000), fb = S(b.found_by, 60), cl = b.closed || null;
  if (!TYPES.includes(b.type) || !d || !fb || !dOK(b.observed) || (cl && !dOK(cl))) return bad(r, "Champs invalides");
  let ph = t.photo; if (b.remove_photo && ph) { rmPhoto(ph); ph = null; }
  db.prepare("UPDATE tags SET type=?,description=?,observed=?,found_by=?,closed=?,photo=? WHERE id=?").run(b.type, d, b.observed, fb, cl, ph, t.id);
  r.json({ ok: true });
});
app.delete("/api/tags/:id", auth, admin, (q, r) => {
  const t = db.prepare("SELECT * FROM tags WHERE id=?").get(q.params.id); if (!t) return nf(r);
  db.prepare("DELETE FROM tags WHERE id=?").run(t.id); rmPhoto(t.photo); r.json({ ok: true });
});
app.get("/api/photos/:f", auth, (q, r) => {
  if (!PHOTO.test(q.params.f)) return r.sendStatus(400);
  const p = path.join(UP, q.params.f); fs.existsSync(p) ? r.type("image/jpeg").sendFile(p) : r.sendStatus(404);
});

// admin: ZIP with tags.csv + photos/
const csv = v => { let s = String(v ?? ""); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
app.get("/api/export", auth, admin, (q, r) => {
  const rows = db.prepare("SELECT t.*,o.name AS organ,o.equipment FROM tags t JOIN organs o ON o.id=t.organ_id ORDER BY o.rowid,t.created,t.id").all();
  const head = ["ID", "Organe", "Équipement", "Date de création", "Date d’observation", "Type d’anomalie", "Description", "Découvert par", "Date de clôture", "Photo"];
  const lines = [head.map(csv).join(";")].concat(rows.map(t => [t.id, t.organ, t.equipment, t.created, t.observed, t.type, t.description, t.found_by, t.closed || "", t.photo ? "photos/" + t.photo : ""].map(csv).join(";")));
  r.set({ "Content-Type": "application/zip", "Content-Disposition": `attachment; filename="tags-${today()}.zip"` });
  const z = archiver("zip"); z.on("error", () => r.end()); z.pipe(r);
  z.append("\ufeff" + lines.join("\r\n"), { name: "tags.csv" });
  rows.forEach(t => { if (PHOTO.test(t.photo || "") && fs.existsSync(path.join(UP, t.photo))) z.file(path.join(UP, t.photo), { name: "photos/" + t.photo }); });
  z.finalize();
});

app.get("/healthz", (q, r) => r.send("ok"));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api", (q, r) => nf(r));
app.use((e, q, r, n) => r.status(e.status || 500).json({ error: e.type === "entity.too.large" ? "Fichier trop volumineux" : "Erreur serveur" }));

// ---------- demo data on first start (fictional) ----------
if (!db.prepare("SELECT 1 FROM organs").get()) {
  const SEED = [
    ["roulement-c3", "Roulement côté sortie, motoréducteur C3", "Ligne PET 1, souffleuse", "10004582", 800, "2023-09-04",
      [["2024-05-12", "Bruit anormal, roulement usé", "K. Idrissi", 4000], ["2024-11-05", "Graissage insuffisant, surchauffe", "M. Benali"], ["2025-03-20", "Jeu axial", "Y. Amrani", 5000], ["2025-12-20", "Vibrations élevées", "K. Idrissi", 4400], ["2026-10-16", "Bruit anormal", "Y. Amrani", 4800], ["2026-11-20", "Fuite de graisse à la bague", "K. Idrissi"]],
      [["2026-07-14", 0, "Vis de capot desserrée", "A. Lahlou", "2026-07-14"], ["2026-08-03", 3, "Graisseur sale, à nettoyer", "A. Lahlou", "2026-08-04"], ["2026-08-27", 0, "Bruit inhabituel côté sortie", "R. Zahidi", "2026-09-02"], ["2026-09-21", 6, "Protecteur d’accouplement mal fixé", "A. Lahlou", "2026-09-22"], ["2026-10-08", 0, "Température élevée du carter", "R. Zahidi", "2026-10-16"], ["2026-11-12", 3, "Fuite de graisse à la bague", "R. Zahidi", "2026-11-20"], ["2026-11-30", 0, "Vibration sur le capot", "A. Lahlou"]]],
    ["garniture-p12", "Garniture mécanique, pompe de rinçage P12", "Ligne PET 1, rinceuse", "10004611", 3470, "2024-03-11",
      [["2024-09-15", "Fuite à la garniture", "M. Benali", 3000], ["2025-04-22", "Fuite à l’arrêt", "M. Benali", 3500], ["2025-07-30", "Fuite légère, resserrage", "S. Tazi"], ["2025-10-14", "Fuite importante", "M. Benali", 2800], ["2026-05-02", "Fuite à la garniture", "M. Benali", 3200]],
      [["2026-07-09", 0, "Collier de tuyau à resserrer", "N. Saidi", "2026-07-09"], ["2026-08-18", 3, "Suintement à la garniture", "N. Saidi", "2026-08-25"], ["2026-09-30", 3, "Goutte à goutte persistant", "N. Saidi"], ["2026-10-22", 0, "Manomètre embué", "H. Amine", "2026-10-23"], ["2026-11-17", 0, "Pression de refoulement instable", "H. Amine"], ["2026-11-28", 1, "Étiquette de sens de rotation effacée", "N. Saidi"]]],
    ["joint-verin", "Joint de tige, vérin de poussée", "Ligne PET 1, encaisseuse", "10004703", 860, "2024-07-01",
      [["2024-12-23", "Fuite d’air à la tige", "K. Idrissi", 2800], ["2025-02-14", "Capteur de fin de course déréglé", "S. Tazi"], ["2025-05-28", "Fuite d’air à la tige", "K. Idrissi", 2500], ["2025-10-06", "Fuite d’air à la tige", "K. Idrissi", 2100], ["2026-03-01", "Fuite d’air à la tige", "K. Idrissi", 2300], ["2026-06-28", "Fuite d’air à la tige", "K. Idrissi", 1900], ["2026-10-12", "Fuite d’air à la tige", "K. Idrissi", 1700]],
      [["2026-07-02", 0, "Raccord d’air à resserrer", "A. Lahlou", "2026-07-02"], ["2026-07-28", 0, "Fuite d’air audible à la tige", "A. Lahlou", "2026-08-05"], ["2026-09-15", 3, "Détecteur de fin de course sale", "R. Zahidi", "2026-09-16"], ["2026-10-05", 4, "Course du vérin irrégulière", "R. Zahidi", "2026-10-12"], ["2026-11-10", 6, "Flexible frotte sur le châssis", "A. Lahlou", "2026-11-12"], ["2026-12-01", 0, "Fuite d’air légère au joint", "A. Lahlou"]]]
  ];
  db.transaction(() => SEED.forEach(([id, n, l, e, h, c, fs_, ts]) => {
    db.prepare("INSERT INTO organs VALUES(?,?,?,?,?,?)").run(id, n, l, e, h, c);
    fs_.forEach(f => db.prepare("INSERT INTO failures(organ_id,date,description,technician,replaced_hours) VALUES(?,?,?,?,?)").run(id, f[0], f[1], f[2], f[3] || null));
    ts.forEach(t => db.prepare("INSERT INTO tags(organ_id,created,type,description,observed,found_by,closed) VALUES(?,?,?,?,?,?,?)").run(id, t[0], TYPES[t[1]], t[2], t[0], t[3], t[4] || null));
  }))();
}

app.listen(PORT, () => console.log(`Fiche organe: http://localhost:${PORT}`));
