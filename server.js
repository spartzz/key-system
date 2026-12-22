import express from "express";
import postgres from "postgres";
import path from "node:path";
import fs from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { createHmac, randomBytes, randomInt, scryptSync, timingSafeEqual } from "node:crypto";

const env = process.env;
if (!env.DATABASE_URL) throw new Error("DATABASE_URL is not set.");
const LINKS = (env.LINKVERTISE_LINKS || "").split(",").map((s) => s.trim()).filter(Boolean);
const TOKEN = env.LINKVERTISE_TOKEN || "";
const VIDEO = env.VIDEO_URL || "https://www.youtube.com/";
const VERIFY = env.LINKVERTISE_VERIFY_URL || "https://publisher.linkvertise.com/api/v1/anti_bypassing";
// Optional: route Linkvertise links through RED-SQUARE B.Y.P.A.S.S for much stronger bypass detection
// (https://kys.linkvertise.lol). Set both to switch the whole site onto it automatically.
const BYPASS_KEY = env.BYPASS_API_KEY || "";
const LV_USER_ID = env.LINKVERTISE_USER_ID || "";
const BYPASS_API = env.BYPASS_API_URL || "https://kys.linkvertise.lol/api/v3/links";
const PUBLIC_URL = (env.PUBLIC_URL || "").replace(/\/$/, "");
const bypassConfigured = () => !!(BYPASS_KEY && LV_USER_ID);

// Admin dashboard: separate login, set up the same way as the key system's own setup page.
const ADMIN_HASH = env.ADMIN_PASSWORD_HASH || "";
const ADMIN_SECRET = env.ADMIN_SESSION_SECRET || "";
const adminConfigured = () => !!ADMIN_HASH && ADMIN_SECRET.length >= 32;
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_FILE = path.join(ROOT, "main.lua"); // your main script: never served directly
const TIERS = { 24: 3, 12: 2, 6: 1 }; // key hours -> checkpoints required

const sql = postgres(env.DATABASE_URL, { ssl: "prefer", max: 5, onnotice: () => {} });
await sql`create table if not exists clients (cid text primary key, active_tier int)`;
await sql`create table if not exists progress (cid text not null, tier int not null, done int not null default 0, key text, primary key (cid, tier))`;
await sql`create table if not exists keys (key text primary key, hours int not null, created_at timestamptz not null default now(), expires_at timestamptz, is_lifetime boolean not null default false)`;
  await sql`alter table keys alter column expires_at drop not null`;
  await sql`alter table keys add column if not exists is_lifetime boolean not null default false`;
  await sql`alter table keys add column if not exists owner text`;
  await sql`create index if not exists keys_created_at_idx on keys (created_at desc)`;
await sql`create table if not exists used_hashes (hash text primary key, used_at timestamptz not null default now())`;
await sql`create table if not exists tickets (nonce text primary key, cid text not null, tier int not null, step int not null, used boolean not null default false, expires_at timestamptz not null, created_at timestamptz not null default now())`;

/* ───────── helpers ───────── */
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O/1/I, so keys are easy to type
const part = () => Array.from({ length: 3 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("");
const makeKey = () => `CKBY-${part()}-${part()}`;
const KEY_RE = /^CKBY-[A-Z0-9]{3}-[A-Z0-9]{3}$/;
const USER_COOKIE = "ks_user";
const USER_RE = /^[A-Za-z0-9_]{2,20}$/; // simple username: 2-20 letters, numbers, underscores

const readCookie = (req, name) => (req.headers.cookie || "").split(";").map((c) => c.trim().split("=")).find(([k]) => k === name)?.[1];
const validCid = (c) => /^[a-f0-9]{48}$/.test(c || "");
const usernameOf = (req) => { const u = readCookie(req, USER_COOKIE) || ""; return USER_RE.test(u) ? u : null; };
function client(req, res) {
  let cid = readCookie(req, "cb_cid");
  if (!validCid(cid)) {
    cid = randomBytes(24).toString("hex");
    res.cookie("cb_cid", cid, { httpOnly: true, secure: req.secure, sameSite: "lax", maxAge: 365 * 864e5, path: "/" });
  }
  return cid;
}

const hits = new Map();
const limit = (name, max) => (req, res, next) => {
  const k = name + req.ip, now = Date.now(), e = hits.get(k);
  if (!e || now > e.reset) { hits.set(k, { n: 1, reset: now + 60000 }); return next(); }
  if (++e.n > max) return res.status(429).json({ error: "Too many requests. Try again in a minute." });
  next();
};
setInterval(() => { const now = Date.now(); for (const [k, e] of hits) if (now > e.reset) hits.delete(k); }, 60000).unref();

// Linkvertise only keeps the hash for about 10 seconds, so this runs the moment the visitor returns.
async function checkHash(hash) {
  if (!TOKEN) return { ok: false, why: "LINKVERTISE_TOKEN is not set in Railway Variables" };
  try {
    const r = await fetch(`${VERIFY}?token=${encodeURIComponent(TOKEN)}&hash=${encodeURIComponent(hash)}`, { method: "POST", signal: AbortSignal.timeout(8000) });
    const text = (await r.text()).trim();
    // Linkvertise answers {"status":true} (older docs say plain TRUE), so accept both.
    let ok = text.replace(/"/g, "").toUpperCase() === "TRUE";
    try { const j = JSON.parse(text); if (typeof j === "boolean") ok = j; else if (j && typeof j === "object") ok = j.status === true; } catch { /* plain text */ }
    return { ok: ok && r.ok, why: `Linkvertise answered HTTP ${r.status}: ${text.slice(0, 160)}` };
  } catch (e) { return { ok: false, why: "Could not reach Linkvertise: " + e.message }; }
}

async function stateOf(cid, tier) {
  const [p] = await sql`select done, key from progress where cid = ${cid} and tier = ${tier}`;
  if (!p) return { done: 0, key: null };
  if (!p.key) return { done: p.done, key: null };
  const [k] = await sql`select expires_at, is_lifetime from keys where key = ${p.key} and (expires_at is null or expires_at > now())`;
  if (!k) { await sql`update progress set done = 0, key = null where cid = ${cid} and tier = ${tier}`; return { done: 0, key: null }; }
  return { done: p.done, key: p.key, expiresAt: k.expires_at, lifetime: k.is_lifetime };
}

/* ───────── app ───────── */
const app = express();
app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(express.json({ limit: "2kb" }));
app.use(express.urlencoded({ extended: false, limit: "2kb" }));
app.use((req, res, next) => { res.set({ "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY" }); next(); });
app.use("/api", (req, res, next) => { res.set("Cache-Control", "no-store"); next(); });
const wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
const tierOf = (v) => (TIERS[Number(v)] ? Number(v) : null);

app.get("/api/state", limit("state", 120), wrap(async (req, res) => {
  const tier = tierOf(req.query.tier);
  if (!tier) return res.status(400).json({ error: "Unknown key length." });
  res.json({ n: TIERS[tier], video: VIDEO, ...(await stateOf(client(req, res), tier)) });
}));

app.post("/api/start", limit("start", 30), wrap(async (req, res) => {
  const tier = tierOf(req.body?.tier);
  if (!tier) return res.status(400).json({ error: "Unknown key length." });
  const cid = client(req, res);
  const s = await stateOf(cid, tier);
  if (s.done >= TIERS[tier]) return res.status(400).json({ error: "All checkpoints are already complete." });
  await sql`insert into progress (cid, tier) values (${cid}, ${tier}) on conflict do nothing`;
  await sql`insert into clients (cid, active_tier) values (${cid}, ${tier}) on conflict (cid) do update set active_tier = excluded.active_tier`;

  if (bypassConfigured()) {
    const step = s.done + 1;
    const nonce = randomBytes(20).toString("hex");
    const base = PUBLIC_URL || `${req.protocol}://${req.get("host")}`;
    const dest = `${base}/done/${tier}/${step}?t=${nonce}`;
    await sql`insert into tickets (nonce, cid, tier, step, expires_at) values (${nonce}, ${cid}, ${tier}, ${step}, now() + interval '25 minutes')`;
    try {
      const r = await fetch(BYPASS_API, {
        method: "POST",
        headers: { "c-api-key": BYPASS_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({
          destination_url: dest,
          monetization: { provider: "linkvertise", provider_key: LV_USER_ID },
          protection: { honeypot: true, detect_userscripts: true, detect_unicode_userscripts: true, bypass_presets: ["bypass.vip", "bypass.city", "trw-api"], min_completion_seconds: 1 },
        }),
        signal: AbortSignal.timeout(8000),
      });
      const d = await r.json().catch(() => ({}));
      if (d.warnings?.length) console.warn("[bypass] link warnings:", JSON.stringify(d.warnings));
      if (!r.ok || !d.success || !d.link) { console.warn("[bypass] link creation failed:", r.status, JSON.stringify(d).slice(0, 300)); return res.status(503).json({ error: "This checkpoint isn’t set up yet." }); }
      return res.json({ url: d.link });
    } catch (e) { console.warn("[bypass] request failed:", e.message); return res.status(503).json({ error: "This checkpoint isn’t set up yet." }); }
  }

  const url = LINKS[s.done];
  if (!url) return res.status(503).json({ error: "This checkpoint isn’t set up yet." });
  res.json({ url });
}));

// Link destinations: https://YOUR-SITE/done/1, /done/2 and /done/3 (Linkvertise needs a different one per link).
app.get(["/done", "/done/:n"], limit("done", 30), wrap(async (req, res) => {
  const cid = readCookie(req, "cb_cid");
  const [c] = validCid(cid) ? await sql`select active_tier from clients where cid = ${cid}` : [];
  if (!c?.active_tier) return res.redirect("/?e=session");
  const tier = c.active_tier, back = `#key-${tier}`;
  const hash = String(req.query.hash || "");
  const fail = (why) => { console.warn(`[done] checkpoint rejected (${req.path}): ${why}`); return res.redirect(`/?e=verify${back}`); };
  if (!hash) return fail(`no hash in the URL (query keys: ${Object.keys(req.query).join(", ") || "none"}). Is Anti-Bypassing turned on in Linkvertise, and does this link point at the /done address?`);
  if (!/^[A-Za-z0-9_-]{6,200}$/.test(hash)) return fail(`hash has an unexpected format (length ${hash.length})`);
  const v = await checkHash(hash);
  if (!v.ok) return fail(v.why);
  const fresh = await sql`insert into used_hashes (hash) values (${hash}) on conflict do nothing returning hash`;
  if (!fresh.length) return fail("this hash was already used");
  await sql`update progress set done = done + 1 where cid = ${cid} and tier = ${tier} and done < ${TIERS[tier]}`;
  res.redirect("/" + back);
}));

// Ticket-based checkpoint return, used when B.Y.P.A.S.S is configured: /done/<tier>/<step>?t=<nonce>
app.get("/done/:tier/:step", limit("done", 30), wrap(async (req, res) => {
  const cid = readCookie(req, "cb_cid");
  const tier = tierOf(req.params.tier);
  const step = Number(req.params.step);
  const nonce = String(req.query.t || "");
  const back = tier ? `#key-${tier}` : "";
  const fail = (why) => { console.warn(`[done] ticket rejected (tier ${req.params.tier}, step ${req.params.step}): ${why}`); return res.redirect(`/?e=verify${back}`); };
  if (!validCid(cid)) return fail("no session cookie");
  if (!tier) return fail("unknown tier");
  if (!Number.isInteger(step) || step < 1) return fail("bad step");
  if (!/^[a-f0-9]{30,50}$/.test(nonce)) return fail("missing or malformed ticket");
  const [row] = await sql`update tickets set used = true where nonce = ${nonce} and cid = ${cid} and tier = ${tier} and step = ${step} and used = false and expires_at > now() returning 1`;
  if (!row) return fail("ticket already used, expired, or does not match this session");
  await sql`update progress set done = done + 1 where cid = ${cid} and tier = ${tier} and done = ${step - 1} and done < ${TIERS[tier]}`;
  res.redirect(`/${back}`);
}));

// Simple username. It is not a real login: there is no password. It tells the admin who claimed a key.
app.get("/api/me", wrap(async (req, res) => {
  res.json({ user: usernameOf(req) });
}));

app.post("/api/me", limit("me", 30), wrap(async (req, res) => {
  const user = String(req.body?.user || "").trim();
  if (!USER_RE.test(user)) return res.status(400).json({ error: "Use 2 to 20 letters, numbers, or underscores." });
  res.cookie(USER_COOKIE, user, { httpOnly: true, secure: req.secure, sameSite: "lax", maxAge: 365 * 864e5, path: "/" });
  res.json({ user });
}));

app.post("/api/claim", limit("claim", 30), wrap(async (req, res) => {
  const tier = tierOf(req.body?.tier);
  if (!tier) return res.status(400).json({ error: "Unknown key length." });
  const cid = client(req, res);
  const user = usernameOf(req);
  if (!user) return res.status(401).json({ error: "Set your username first." });
  let s = await stateOf(cid, tier);
  if (s.done < TIERS[tier]) return res.status(403).json({ error: "Finish every checkpoint first." });
  if (!s.key) {
    for (let i = 0; i < 8; i++) {
      const key = makeKey();
      try { await sql`insert into keys (key, hours, expires_at, owner) values (${key}, ${tier}, now() + make_interval(hours => ${tier}), ${user})`; }
      catch (e) { if (e.code === "23505") continue; throw e; }
      const [u] = await sql`update progress set key = ${key} where cid = ${cid} and tier = ${tier} and key is null returning key`;
      if (!u) await sql`delete from keys where key = ${key}`; // two claims at once: keep the first key
      break;
    }
    s = await stateOf(cid, tier);
  }
  if (!s.key) return res.status(500).json({ error: "Could not create a key. Try again." });
  res.json({ key: s.key, expiresAt: s.expiresAt });
}));

// For your script: GET /api/validate?key=CKBY-ABC-123
app.get("/api/validate", limit("validate", 60), wrap(async (req, res) => {
  res.set("Access-Control-Allow-Origin", "*");
  const key = String(req.query.key || "").trim().toUpperCase();
  const [k] = KEY_RE.test(key) ? await sql`select hours, expires_at, is_lifetime from keys where key = ${key} and (expires_at is null or expires_at > now())` : [];
  res.json(k ? { valid: true, hours: k.hours, expiresAt: k.expires_at, lifetime: k.is_lifetime } : { valid: false });
}));

// The loader in the Roblox window downloads your main script from here, only with a valid key.
app.get("/api/script", limit("script", 20), wrap(async (req, res) => {
  const key = String(req.query.key || "").trim().toUpperCase();
  const [k] = KEY_RE.test(key) ? await sql`select 1 from keys where key = ${key} and (expires_at is null or expires_at > now())` : [];
  if (!k) return res.status(403).type("text/plain").send("-- invalid or expired key");
  let code;
  try { code = await fs.readFile(SCRIPT_FILE, "utf8"); } catch { return res.status(404).type("text/plain").send("-- script not set up"); }
  res.set("Cache-Control", "no-store").type("text/plain").send(code);
}));

/* ───────── Admin dashboard: view, renew, delete and create lifetime keys ───────── */
const ADMIN_COOKIE = "ks_admin";
const signAdmin = (v) => createHmac("sha256", ADMIN_SECRET).update(v).digest("hex");
function verifyAdminPassword(pw) {
  const [salt, hash] = ADMIN_HASH.split(".");
  if (!salt || !hash) return false;
  const a = scryptSync(pw, salt, 64), b = Buffer.from(hash, "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}
function isAdminReq(req) {
  if (!adminConfigured()) return false;
  const raw = readCookie(req, ADMIN_COOKIE) || "";
  const i = raw.indexOf(".");
  if (i < 0) return false;
  const exp = raw.slice(0, i), sig = raw.slice(i + 1);
  if (!/^\d+$/.test(exp) || !/^[0-9a-f]{64}$/.test(sig)) return false;
  return timingSafeEqual(Buffer.from(sig), Buffer.from(signAdmin(exp))) && Number(exp) > Date.now();
}
function adminPage(body) {
  return `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cokeboys admin</title>
<style>
*{box-sizing:border-box}
:root{color-scheme:dark}
body{margin:0;min-height:100vh;position:relative;overflow-x:hidden;background:radial-gradient(60% 46% at 50% 0%,rgba(40,100,255,.2),transparent 70%),radial-gradient(36% 36% at 100% 100%,rgba(0,220,255,.08),transparent 70%),#04060d;color:#f2f6ff;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
.wrap{max-width:960px;margin:0 auto;padding:36px 20px;animation:rise .6s cubic-bezier(.16,1,.3,1) both}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.card{max-width:380px;margin:12vh auto;padding:30px;border-radius:20px;border:1px solid rgba(96,150,255,.22);background:linear-gradient(165deg,rgba(18,28,54,.94),rgba(8,14,30,.96));box-shadow:0 30px 80px rgba(0,0,0,.65),0 0 90px rgba(47,107,255,.13),inset 0 1px 0 rgba(255,255,255,.06);animation:rise .7s cubic-bezier(.16,1,.3,1) both}
h1{font-size:24px;letter-spacing:-.02em;margin:0 0 6px}
p.sub{color:#8793ad;font-size:13px;margin:0 0 20px}
input,textarea{width:100%;margin-top:6px;padding:0 12px;border-radius:10px;border:1px solid rgba(96,150,255,.28);background:#04060d;color:#f2f6ff;font-family:inherit;font-size:15px;transition:border-color .25s,box-shadow .25s}
input{height:44px}
textarea{padding:10px 12px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;resize:vertical}
input:focus,textarea:focus{outline:none;border-color:rgba(96,150,255,.7);box-shadow:0 0 0 3px rgba(47,107,255,.2)}
button{height:42px;padding:0 18px;border:0;border-radius:10px;background:linear-gradient(180deg,#5cb0ff,#2f6bff);color:#fff;font:inherit;font-weight:700;font-size:14px;cursor:pointer;box-shadow:0 8px 24px rgba(47,107,255,.35),inset 0 1px 0 rgba(255,255,255,.3);transition:transform .2s cubic-bezier(.16,1,.3,1),filter .2s,box-shadow .2s,opacity .2s}
button:hover{filter:brightness(1.08);transform:translateY(-1px);box-shadow:0 12px 30px rgba(47,107,255,.5),inset 0 1px 0 rgba(255,255,255,.35)}
button:active{transform:translateY(1px)}
button:disabled{opacity:.65;cursor:progress;transform:none}
.err{color:#ff9797;font-size:13px;margin-top:10px}
a{color:#8cc4ff}
.tw{overflow-x:auto;margin-top:16px;border:1px solid rgba(96,150,255,.12);border-radius:14px;background:rgba(255,255,255,.02)}
table{width:100%;border-collapse:collapse;font-size:13px;min-width:760px}
th,td{padding:12px 10px;text-align:left;border-bottom:1px solid rgba(255,255,255,.06)}
tbody tr:last-child td{border-bottom:0}
th{color:#8793ad;font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.06em}
tbody tr{transition:background .2s;animation:rowIn .4s cubic-bezier(.16,1,.3,1) both}
tbody tr:hover{background:rgba(96,150,255,.05)}
@keyframes rowIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
td.key{font-family:ui-monospace,Menlo,Consolas,monospace;letter-spacing:.02em;color:#dbe7ff}
.pill{display:inline-block;padding:3px 9px;border-radius:999px;font-size:11px;font-weight:700}
.pill-active{background:rgba(110,231,183,.15);color:#6ee7b7}
.pill-expired{background:rgba(255,120,120,.15);color:#ff9797}
.pill-life{background:rgba(77,163,255,.18);color:#8cc4ff;box-shadow:0 0 14px rgba(77,163,255,.25)}
.row{display:flex;gap:8px;align-items:center}
.row input{width:74px;height:34px;margin:0;text-align:center;font-size:13px}
.row button{height:34px;padding:0 12px;font-size:12px}
.danger{background:linear-gradient(180deg,#4a1b28,#2f111a);color:#ffb0b0;box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 6px 18px rgba(0,0,0,.35)}
.danger:hover{filter:brightness(1.15);box-shadow:0 8px 22px rgba(120,30,50,.45),inset 0 1px 0 rgba(255,255,255,.1)}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.msg{margin:14px 0 0;font-size:13px;color:#8cc4ff;min-height:20px;opacity:0;transform:translateY(-4px);transition:opacity .25s,transform .25s}
.msg.show{opacity:1;transform:none}
.msg.bad{color:#ff9797}
input#search{max-width:280px;margin-top:16px}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
</style></head><body><div class="wrap">${body}</div></body></html>`;
}

app.get("/admin/setup", wrap(async (req, res) => {
  if (adminConfigured()) return res.redirect("/admin/login");
  res.send(adminPage(`
    <div class="card">
      <h1>Set up the admin</h1>
      <p class="sub">Choose a password of 12 characters or more.</p>
      <form method="POST" action="/admin/setup">
        <input type="password" name="password" minlength="12" required autofocus>
        <div style="margin-top:14px"><button type="submit">Generate</button></div>
      </form>
      ${req.query.e ? `<p class="err">${req.query.e === "short" ? "Use at least 12 characters." : "Something went wrong."}</p>` : ""}
    </div>`));
}));

app.post("/admin/setup", wrap(async (req, res) => {
  if (adminConfigured()) return res.redirect("/admin/login");
  const pw = String(req.body?.password || "");
  if (pw.length < 12) return res.redirect("/admin/setup?e=short");
  const salt = randomBytes(16).toString("hex");
  const hash = `${salt}.${scryptSync(pw, salt, 64).toString("hex")}`;
  const secret = randomBytes(32).toString("hex");
  res.send(adminPage(`
    <div class="card" style="max-width:520px">
      <h1>Add these to Railway</h1>
      <p class="sub">Copy both now. This page cannot show them again. Add them as Variables on this service, then deploy and sign in at <a href="/admin/login">/admin/login</a>.</p>
      <textarea readonly style="width:100%;height:90px;background:#04060d;color:#f2f6ff;border:1px solid rgba(96,150,255,.3);border-radius:8px;padding:10px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;box-sizing:border-box">ADMIN_PASSWORD_HASH=${hash}
ADMIN_SESSION_SECRET=${secret}</textarea>
      <p class="sub" style="margin-top:12px">Your password itself is never stored anywhere.</p>
    </div>`));
}));

app.get("/admin/login", wrap(async (req, res) => {
  if (!adminConfigured()) return res.redirect("/admin/setup");
  if (isAdminReq(req)) return res.redirect("/admin");
  res.send(adminPage(`
    <div class="card">
      <h1>Admin sign in</h1>
      <p class="sub">Cokeboys key system</p>
      <form method="POST" action="/admin/login">
        <input type="password" name="password" required autofocus autocomplete="current-password">
        <div style="margin-top:14px"><button type="submit">Sign in</button></div>
      </form>
      ${req.query.e ? `<p class="err">${req.query.e === "rate" ? "Too many attempts. Try again in a minute." : "That password is not correct."}</p>` : ""}
    </div>`));
}));

app.post("/admin/login", limit("adminlogin", 8), wrap(async (req, res) => {
  if (!adminConfigured()) return res.redirect("/admin/setup");
  if (!verifyAdminPassword(String(req.body?.password || ""))) { await new Promise((r) => setTimeout(r, 500)); return res.redirect("/admin/login?e=bad"); }
  const exp = String(Date.now() + 7 * 864e5);
  res.cookie("ks_admin", `${exp}.${signAdmin(exp)}`, { httpOnly: true, secure: req.secure, sameSite: "strict", path: "/", maxAge: 7 * 86400000 });
  res.redirect("/admin");
}));

app.post("/admin/logout", wrap(async (req, res) => { res.clearCookie(ADMIN_COOKIE, { path: "/" }); res.redirect("/admin/login"); }));

app.get("/admin", wrap(async (req, res) => {
  if (!adminConfigured()) return res.redirect("/admin/setup");
  if (!isAdminReq(req)) return res.redirect("/admin/login");
  res.send(adminPage(`
    <div class="top">
      <div><h1>Keys</h1><p class="sub">Cokeboys key system</p></div>
      <div class="row">
        <button id="life">Generate lifetime key</button>
        <form method="POST" action="/admin/logout"><button type="submit" style="background:#1a2235">Sign out</button></form>
      </div>
    </div>
    <input id="search" placeholder="Search a key" style="margin-top:16px">
    <p class="msg" id="msg"></p>
    <div class="tw"><table>
      <thead><tr><th>Key</th><th>User</th><th>Hours</th><th>Created</th><th>Expires</th><th>Status</th><th>Renew</th><th></th></tr></thead>
      <tbody id="rows"></tbody>
    </table></div>
    <script>
      const msg = document.getElementById("msg"), rows = document.getElementById("rows");
      let sayTimer;
      const say = (t, bad) => {
        clearTimeout(sayTimer);
        msg.textContent = t;
        msg.classList.toggle("bad", !!bad);
        msg.classList.remove("show"); void msg.offsetWidth; msg.classList.add("show");
        sayTimer = setTimeout(() => { msg.classList.remove("show"); if (msg.textContent === t) msg.textContent = ""; }, 3200);
      };
      let all = [];
      const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
      function render() {
        const q = document.getElementById("search").value.trim().toUpperCase();
        const list = q ? all.filter((k) => k.key.includes(q)) : all;
        rows.innerHTML = list.map((k) => {
          const expired = !k.is_lifetime && new Date(k.expires_at) <= new Date();
          const status = k.is_lifetime ? '<span class="pill pill-life">Lifetime</span>' : expired ? '<span class="pill pill-expired">Expired</span>' : '<span class="pill pill-active">Active</span>';
          return '<tr><td class="key">' + esc(k.key) + '</td><td>' + (k.owner ? esc(k.owner) : (k.is_lifetime ? "Admin" : "—")) + '</td><td>' + (k.is_lifetime ? "—" : k.hours) + '</td><td>' + new Date(k.created_at).toLocaleString() + '</td><td>' + (k.is_lifetime ? "Never" : new Date(k.expires_at).toLocaleString()) + '</td><td>' + status + '</td>' +
            '<td><div class="row"><input type="number" min="1" max="8760" value="24" id="h-' + k.key + '"><button onclick="renew(\\'' + k.key + '\\')">Renew</button></div></td>' +
            '<td><button class="danger" onclick="del(\\'' + k.key + '\\')">Delete</button></td></tr>';
        }).join("") || '<tr><td colspan="8" style="color:#8793ad">No keys yet.</td></tr>';
      }
      async function api(url, opts) {
        let r;
        try { r = await fetch(url, opts); } catch (e) { throw new Error("Could not reach the server. Check your connection."); }
        if (r.status === 401) return (location.href = "/admin/login");
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || "The server did not accept that. Try again.");
        return d;
      }
      async function load() {
        const d = await api("/api/admin/keys");
        all = d.keys; render();
      }
      async function renew(key) {
        const hours = Number(document.getElementById("h-" + key).value);
        if (!Number.isFinite(hours) || hours <= 0 || hours > 8760) return say("Enter a number of hours between 1 and 8760.", true);
        try {
          await api("/api/admin/keys/" + key + "/renew", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hours }) });
          say("Renewed " + key); await load();
        } catch (e) { say(e.message, true); }
      }
      async function del(key) {
        if (!confirm("Delete " + key + "? This cannot be undone.")) return;
        try {
          await api("/api/admin/keys/" + key, { method: "DELETE" });
          say("Deleted " + key); await load();
        } catch (e) { say(e.message, true); }
      }
      document.getElementById("life").onclick = async (ev) => {
        const btn = ev.currentTarget;
        if (btn.disabled) return;
        btn.disabled = true;
        const label = btn.textContent; btn.textContent = "Generating…";
        try {
          const d = await api("/api/admin/keys/lifetime", { method: "POST" });
          say("Created " + d.key + " — copied to clipboard");
          try { await navigator.clipboard.writeText(d.key); } catch (e) {}
          await load();
        } catch (e) { say(e.message, true); }
        btn.textContent = label; btn.disabled = false;
      };
      document.getElementById("search").oninput = render;
      load().catch((e) => say(e.message, true));
    </script>`));
}));

function requireAdminApi(req, res, next) { if (!isAdminReq(req)) return res.status(401).json({ error: "Sign in again." }); next(); }

app.get("/api/admin/keys", requireAdminApi, wrap(async (req, res) => {
  const rows = await sql`select key, hours, created_at, expires_at, is_lifetime, owner from keys order by created_at desc limit 500`;
  res.json({ keys: rows });
}));

app.post("/api/admin/keys/lifetime", requireAdminApi, wrap(async (req, res) => {
  for (let i = 0; i < 8; i++) {
    const key = makeKey();
    try { await sql`insert into keys (key, hours, expires_at, is_lifetime) values (${key}, 0, null, true)`; return res.json({ key }); }
    catch (e) { if (e.code === "23505") continue; throw e; }
  }
  res.status(500).json({ error: "Could not create a key. Try again." });
}));

app.post("/api/admin/keys/:key/renew", requireAdminApi, wrap(async (req, res) => {
  const key = String(req.params.key || "").trim().toUpperCase();
  if (!KEY_RE.test(key)) return res.status(400).json({ error: "That isn’t a valid key format." });
  const hours = Number(req.body?.hours);
  if (!Number.isFinite(hours) || hours <= 0 || hours > 8760) return res.status(400).json({ error: "Enter a number of hours between 1 and 8760." });
  const r = await sql`update keys set expires_at = now() + make_interval(hours => ${hours}), hours = ${hours}, is_lifetime = false where key = ${key} returning key`;
  if (!r.length) return res.status(404).json({ error: "That key was not found." });
  res.json({ ok: true });
}));

app.delete("/api/admin/keys/:key", requireAdminApi, wrap(async (req, res) => {
  const key = String(req.params.key || "").trim().toUpperCase();
  if (!KEY_RE.test(key)) return res.status(400).json({ error: "That isn’t a valid key format." });
  const r = await sql`delete from keys where key = ${key} returning key`;
  if (!r.length) return res.status(404).json({ error: "That key was not found." });
  res.json({ ok: true });
}));

app.get("/healthz", (req, res) => res.send("ok"));
app.use(express.static(path.join(path.dirname(fileURLToPath(import.meta.url)), "public")));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: "Something went wrong." }); });

app.listen(Number(env.PORT) || 3000, "0.0.0.0", () => console.log("Key system running"));
