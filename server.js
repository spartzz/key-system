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
// User feedback: messages and suggestions from the public page, shown on the admin page.
await sql`create table if not exists feedback (id serial primary key, username text not null, body text not null, created_at timestamptz not null default now())`;
// Keys the admin gifted to a user. The public page shows unseen gifts first.
await sql`create table if not exists gifts (id serial primary key, username text not null, key text not null, created_at timestamptz not null default now(), seen_at timestamptz)`;
// Tracks the first user to reach 10 generated keys and win the special gift.
await sql`create table if not exists leaderboard_prize (id int primary key, username text not null, awarded_at timestamptz not null default now())`;
// One username belongs to one browser (cb_cid). The same name, in any upper/lower case, cannot be reused by another browser.
await sql`create table if not exists users (username text primary key, cid text not null, created_at timestamptz not null default now())`;
await sql`create unique index if not exists users_username_lower_idx on users (lower(username))`;
// Old claims: give each existing username to the browser that claimed its first key.
await sql`insert into users (username, cid) select distinct on (lower(k.owner)) k.owner, p.cid from keys k join progress p on p.key = k.key where k.owner is not null order by lower(k.owner), k.created_at asc on conflict do nothing`;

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
const userOwned = async (cid, user) => !!(await sql`select 1 from users where lower(username) = lower(${user}) and cid = ${cid}`).length;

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
  const user = usernameOf(req);
  if (user && (await userOwned(cid, user))) {
    const [active] = await sql`select 1 from keys where lower(owner) = lower(${user}) and key not in (select key from gifts) and (is_lifetime or expires_at > now()) limit 1`;
    if (active) return res.status(409).json({ error: "You already have an active key. Wait for it to expire before you make a new one." });
  }
  const s = await stateOf(cid, tier);
  if (s.done >= TIERS[tier]) return res.status(400).json({ error: "All checkpoints are already complete." });
  await sql`insert into progress (cid, tier) values (${cid}, ${tier}) on conflict do nothing`;
  await sql`insert into clients (cid, active_tier) values (${cid}, ${tier}) on conflict (cid) do update set active_tier = excluded.active_tier`;

  if (bypassConfigured()) {
    const step = s.done + 1;
    const nonce = randomBytes(20).toString("hex");
    // Proxy copies (for example Cloudflare Pages) send X-Public-Origin. Use it so the
    // Linkvertise return link comes back to the proxy copy, not to this server.
    // Railway can replace X-Forwarded-Host with its own address, so the custom header is first.
    const cleanOrigin = (v) => {
      try {
        const u = new URL(String(v || "").trim());
        return (u.protocol === "https:" || u.protocol === "http:") && /^[A-Za-z0-9.-]+(:\d+)?$/.test(u.host) ? u.origin : "";
      } catch { return ""; }
    };
    const rawFwd = String(req.get("x-forwarded-host") || "").split(",")[0].trim();
    const fwdHost = /^[A-Za-z0-9.-]+(:\d+)?$/.test(rawFwd) ? rawFwd : "";
    const proto = String(req.get("x-forwarded-proto") || req.protocol).split(",")[0].trim() || "https";
    const base = cleanOrigin(req.get("x-public-origin")) || (fwdHost ? `${proto}://${fwdHost}` : "") || cleanOrigin(PUBLIC_URL) || `${req.protocol}://${req.get("host")}`;
    const dest = `${base}/done/${tier}/${step}?t=${nonce}`;
    await sql`insert into tickets (nonce, cid, tier, step, expires_at) values (${nonce}, ${cid}, ${tier}, ${step}, now() + interval '25 minutes')`;
    try {
      const r = await fetch(BYPASS_API, {
        method: "POST",
        headers: { "c-api-key": BYPASS_KEY, "Content-Type": "application/json" },
        body: JSON.stringify({
          destination_url: dest,
          // Skip the extra Red-Square gateway page; visitors go straight to the Linkvertise task.
          gateway: { rs_invisible: true },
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
  const tier = tierOf(req.params.tier);
  const step = Number(req.params.step);
  const rawT = String(req.query.t || "");
  // The ticket nonce is 40 hex chars. Take the leading part, so extra query text
  // added by Linkvertise on the return (for example ?hash=...) does not break it.
  const nonce = (rawT.match(/^[a-f0-9]{40}/) || [""])[0];
  const back = tier ? `#key-${tier}` : "";
  const fail = (why) => { console.warn(`[done] ticket rejected (tier ${req.params.tier}, step ${req.params.step}): ${why}`); return res.redirect(`/?e=verify${back}`); };
  if (!tier) return fail("unknown tier");
  if (!Number.isInteger(step) || step < 1) return fail("bad step");
  if (!nonce) return fail(`missing or malformed ticket (t: ${rawT.slice(0, 80) || "none"})`);
  // The ticket knows its own session, so the return works even if the browser
  // lost the cookie or came back on another address (for example the Railway one).
  const [row] = await sql`update tickets set used = true where nonce = ${nonce} and tier = ${tier} and step = ${step} and used = false and expires_at > now() returning cid`;
  if (!row) return fail("ticket already used, expired, or not found");
  res.cookie("cb_cid", row.cid, { httpOnly: true, secure: req.secure, sameSite: "lax", maxAge: 365 * 864e5, path: "/" });
  await sql`update progress set done = done + 1 where cid = ${row.cid} and tier = ${tier} and done = ${step - 1} and done < ${TIERS[tier]}`;
  res.redirect(`/${back}`);
}));

// Username: no password, but each username is locked to the browser that first used it.
const TAKEN = "That username is already taken. Choose another one.";
app.get("/api/me", limit("meget", 240), wrap(async (req, res) => {
  const cid = client(req, res);
  const user = usernameOf(req);
  if (!user) return res.json({ user: null });
  let owned = await userOwned(cid, user);
  if (!owned) {
    // Old cookie from before usernames were locked: keep the name if nobody has it yet.
    const [existing] = await sql`select 1 from users where lower(username) = lower(${user})`;
    if (!existing) {
      try { await sql`insert into users (username, cid) values (${user}, ${cid})`; } catch (e) { if (e.code !== "23505") throw e; }
      owned = await userOwned(cid, user);
    }
  }
  if (!owned) { res.clearCookie(USER_COOKIE, { path: "/" }); return res.json({ user: null }); }
  res.json({ user });
}));

app.post("/api/me", limit("me", 30), wrap(async (req, res) => {
  const user = String(req.body?.user || "").trim();
  if (!USER_RE.test(user)) return res.status(400).json({ error: "Use 2 to 20 letters, numbers, or underscores." });
  const cid = client(req, res);
  for (let i = 0; i < 3; i++) {
    const [existing] = await sql`select username, cid from users where lower(username) = lower(${user})`;
    if (existing) {
      if (existing.cid !== cid) return res.status(409).json({ error: TAKEN });
      break;
    }
    try { await sql`insert into users (username, cid) values (${user}, ${cid})`; break; }
    catch (e) {
      if (e.code !== "23505") throw e;
      if (i === 2) return res.status(409).json({ error: TAKEN });
    }
  }
  res.cookie(USER_COOKIE, user, { httpOnly: true, secure: req.secure, sameSite: "lax", maxAge: 365 * 864e5, path: "/" });
  res.json({ user });
}));

// User dashboard: only the keys claimed with this browser's username.
app.get("/api/my-keys", limit("mykeys", 60), wrap(async (req, res) => {
  const user = usernameOf(req), cid = client(req, res);
  if (!user || !(await userOwned(cid, user))) return res.status(401).json({ error: "Set your username first." });
  const keys = await sql`select key, hours, created_at, expires_at, is_lifetime from keys where lower(owner) = lower(${user}) order by created_at desc limit 100`;
  res.json({ user, keys });
}));

app.post("/api/claim", limit("claim", 30), wrap(async (req, res) => {
  const tier = tierOf(req.body?.tier);
  if (!tier) return res.status(400).json({ error: "Unknown key length." });
  const cid = client(req, res);
  const user = usernameOf(req);
  if (!user || !(await userOwned(cid, user))) return res.status(401).json({ error: "Set your username first." });
  let s = await stateOf(cid, tier);
  if (s.done < TIERS[tier]) return res.status(403).json({ error: "Finish every checkpoint first." });
  if (!s.key) {
    // A user may only generate one key at a time. Wait for the last generated key to expire.
    const [active] = await sql`select 1 from keys where lower(owner) = lower(${user}) and key not in (select key from gifts) and (is_lifetime or expires_at > now()) limit 1`;
    if (active) return res.status(409).json({ error: "You already have an active key. Wait for it to expire before you make a new one." });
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

// Feedback from the public page. The admin sees the message and the username that wrote it.
app.post("/api/feedback", limit("feedback", 10), wrap(async (req, res) => {
  const cid = client(req, res);
  const user = usernameOf(req);
  if (!user || !(await userOwned(cid, user))) return res.status(401).json({ error: "Set your username first." });
  const body = String(req.body?.body || "").trim();
  if (body.length < 3) return res.status(400).json({ error: "Write a little more first." });
  if (body.length > 600) return res.status(400).json({ error: "Keep it under 600 characters." });
  await sql`insert into feedback (username, body) values (${user}, ${body})`;
  res.json({ ok: true });
}));

// Gift from the owner: the newest unseen gift for this signed-in user.
app.get("/api/gift", limit("giftcheck", 120), wrap(async (req, res) => {
  const user = usernameOf(req), cid = client(req, res);
  if (!user || !(await userOwned(cid, user))) return res.json({ gift: null });
  // Only show gifts whose key still exists. An unseen timed gift starts its time when the user first sees it,
  // so a gift cannot expire before the user opens the website.
  const [g] = await sql`select g.id, g.key, g.created_at, k.hours, k.expires_at, k.is_lifetime from gifts g join keys k on k.key = g.key where lower(g.username) = lower(${user}) and g.seen_at is null order by g.created_at desc limit 1`;
  if (!g) return res.json({ gift: null });
  if (!g.is_lifetime && g.hours > 0) {
    // Give the full time when the user first opens the gift, not from when the admin sent it.
    const [k] = await sql`update keys set expires_at = now() + make_interval(hours => ${g.hours}) where key = ${g.key} returning expires_at`;
    if (k) g.expires_at = k.expires_at;
  }
  res.json({ gift: g });
}));

app.post("/api/gift/:id/seen", limit("giftseen", 120), wrap(async (req, res) => {
  const user = usernameOf(req), cid = client(req, res);
  if (!user || !(await userOwned(cid, user))) return res.status(401).json({ error: "Set your username first." });
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "That gift was not found." });
  await sql`update gifts set seen_at = now() where id = ${id} and lower(username) = lower(${user}) and seen_at is null`;
  res.json({ ok: true });
}));

// Leaderboard: top 5 users by keys they generated. The first to reach 10 wins a special gift.
app.get("/api/leaderboard", limit("leaderboard", 60), wrap(async (req, res) => {
  const user = usernameOf(req), cid = client(req, res);
  if (!user || !(await userOwned(cid, user))) return res.status(401).json({ error: "Set your username first." });
  // Find the first user to reach 10 generated (non-gifted) keys.
  const [cand] = await sql`
    with earned as (
      select owner, created_at,
        row_number() over (partition by lower(owner) order by created_at) as rn
      from keys
      where owner is not null and key not in (select key from gifts)
    )
    select owner as username from earned where rn = 10
    order by created_at asc
    limit 1
  `;
  if (cand) {
    const [inserted] = await sql`insert into leaderboard_prize (id, username) values (1, ${cand.username}) on conflict (id) do nothing returning id`;
    if (inserted) {
      const owner = cand.username;
      for (let i = 0; i < 8; i++) {
        const key = makeKey();
        try { await sql`insert into keys (key, hours, expires_at, is_lifetime, owner) values (${key}, 0, null, true, ${owner})`; }
        catch (e) { if (e.code === "23505") continue; throw e; }
        await sql`insert into gifts (username, key) values (${owner}, ${key})`;
        break;
      }
    }
  }
  const top = await sql`
    select (array_agg(owner order by created_at asc))[1] as username, count(*)::int as count
    from keys
    where owner is not null and key not in (select key from gifts)
    group by lower(owner)
    order by count desc, min(created_at) asc
    limit 5
  `;
  const [meRow] = await sql`select count(*)::int as count from keys where lower(owner) = lower(${user}) and key not in (select key from gifts)`;
  const [prize] = await sql`select username, awarded_at from leaderboard_prize where id = 1`;
  res.json({ top, me: { username: user, count: meRow.count }, prize: prize || null });
}));

// For your script: GET /api/validate?key=CKBY-ABC-123
// The Discord bot checks keys from one server IP, so this limit is higher than the other routes.
app.get("/api/validate", limit("validate", 1000), wrap(async (req, res) => {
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

/* ───────── Admin dashboard: view, renew, delete and create lifetime or timed keys ───────── */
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
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cokeboys admin</title>
<link rel="icon" type="image/png" href="/favicon.png">
<meta name="theme-color" content="#0a0520">
<style>
*{box-sizing:border-box}
:root{color-scheme:dark;--bg:#0a0520;--line:rgba(170,130,255,.22);--line-hi:rgba(200,160,255,.5);--acc:#c084fc;--acc-text:#e9b8ff;--text:#f2ebff;--muted:#b8a6e6;--dim:#8b79bd;--ease-out:cubic-bezier(.16,1,.3,1)}
body{margin:0;min-height:100vh;position:relative;overflow-x:hidden;background:radial-gradient(60% 46% at 50% 0%,rgba(168,85,247,.38),transparent 70%),radial-gradient(40% 34% at 85% 20%,rgba(232,121,249,.25),transparent 70%),radial-gradient(45% 40% at 10% 90%,rgba(99,102,241,.35),transparent 70%),#0a0520;background-attachment:fixed;color:var(--text);font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;-webkit-font-smoothing:antialiased}
body::before,body::after{content:"";position:fixed;z-index:0;border-radius:50%;filter:blur(100px);pointer-events:none;opacity:.45}
body::before{width:52vmax;height:52vmax;left:-18vmax;top:-22vmax;background:radial-gradient(circle,rgba(168,85,247,.55),transparent 62%);animation:drift1 18s ease-in-out infinite alternate;opacity:.6}
body::after{width:44vmax;height:44vmax;right:-16vmax;bottom:-18vmax;background:radial-gradient(circle,rgba(236,72,153,.5),transparent 62%);animation:drift2 22s ease-in-out infinite alternate;opacity:.6}
@keyframes drift1{from{transform:translate3d(0,0,0) scale(1)}to{transform:translate3d(7vmax,5vmax,0) scale(1.12)}}
@keyframes drift2{from{transform:translate3d(0,0,0) scale(1)}to{transform:translate3d(-6vmax,-4vmax,0) scale(1.1)}}
.snow{position:fixed;inset:0;z-index:3;pointer-events:none;overflow:hidden}
.snow i{position:absolute;top:-6vh;display:block;border-radius:50%;background:radial-gradient(circle at 35% 30%,#fff,#cfe3ff 60%,rgba(207,227,255,0) 72%);box-shadow:0 1px 4px rgba(90,140,220,.45);animation:snowFall linear infinite;will-change:transform}
@keyframes snowFall{0%{transform:translate3d(0,-10vh,0) rotate(0deg);opacity:0}8%{opacity:.9}100%{transform:translate3d(var(--sx,0px),110vh,0) rotate(var(--sr,360deg));opacity:.9}}
.xmas{position:relative;z-index:1;text-align:center;margin:0 0 20px;font-weight:800;font-size:clamp(28px,5vw,44px);line-height:1;letter-spacing:-.02em;color:#d7263d;text-shadow:0 2px 0 #fff,0 4px 0 rgba(255,255,255,.9),0 6px 0 rgba(214,38,57,.2),0 12px 28px rgba(30,60,120,.26);animation:xmasBob 4.5s ease-in-out infinite;user-select:none;-webkit-user-select:none}
.xmas .g{color:#1f8a4c}
@keyframes xmasBob{0%,100%{transform:translateY(0) rotate(-.6deg)}50%{transform:translateY(-5px) rotate(.6deg)}}
.wrap{position:relative;z-index:1;max-width:1040px;margin:0 auto;padding:36px 20px;animation:rise .6s var(--ease-out) both}
@keyframes rise{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.card{position:relative;max-width:380px;margin:12vh auto;padding:30px;border-radius:20px;border:1px solid var(--line);background:linear-gradient(160deg,rgba(255,255,255,.94),rgba(240,247,255,.96));box-shadow:0 30px 80px rgba(30,60,120,.22),0 0 100px rgba(140,185,255,.25),inset 0 1px 0 rgba(255,255,255,.9);animation:rise .7s var(--ease-out) both;overflow:hidden}
.card::before{content:"";position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,var(--acc),#2e9e5b,var(--acc),transparent);background-size:200% 100%;animation:borderSlide 5s linear infinite}
@keyframes borderSlide{to{background-position:-200% 0}}
.card button[type=submit]{width:100%}
h1{font-size:26px;letter-spacing:-.025em;margin:0 0 6px;background:linear-gradient(100deg,#17243b 0%,#2b4a7a 35%,#d7263d 55%,#17243b 80%);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shine 7s linear infinite}
@keyframes shine{to{background-position:-200% 0}}
p.sub{color:var(--muted);font-size:13px;margin:0 0 20px}
input,textarea{width:100%;margin-top:6px;padding:0 12px;border-radius:10px;border:1px solid var(--line-hi);background:#fff;color:var(--text);font-family:inherit;font-size:15px;box-shadow:0 2px 8px rgba(30,60,120,.06);transition:border-color .25s,box-shadow .25s,background .25s}
input:hover,textarea:hover{border-color:rgba(47,92,170,.5)}
input{height:44px}
textarea{padding:10px 12px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;resize:vertical}
input:focus,textarea:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px rgba(47,107,255,.22),0 0 24px rgba(47,107,255,.18)}
button{height:42px;padding:0 18px;border:0;border-radius:10px;background:linear-gradient(180deg,#ff5a6e,#c8203a);color:#fff;font:inherit;font-weight:700;font-size:14px;cursor:pointer;box-shadow:0 8px 24px rgba(214,38,57,.32),inset 0 2px 0 rgba(255,255,255,.8),inset 0 10px 14px -10px rgba(255,255,255,.7);transition:transform .2s var(--ease-out),filter .2s,box-shadow .2s,opacity .2s}
button:hover{filter:brightness(1.07);transform:translateY(-1px);box-shadow:0 12px 30px rgba(214,38,57,.42),inset 0 2px 0 rgba(255,255,255,.9)}
button:active{transform:translateY(1px)}
button:disabled{opacity:.65;cursor:progress;transform:none}
.ghost{background:rgba(255,255,255,.8);color:var(--muted);border:1px solid var(--line-hi);box-shadow:inset 0 2px 0 #fff,0 4px 12px rgba(30,60,120,.08)}
.ghost:hover{background:#fff;filter:none;box-shadow:inset 0 2px 0 #fff,0 8px 20px rgba(30,60,120,.16)}
.err{color:#c8203a;font-size:13px;margin-top:10px}
a{color:#1f5fd6}
.actions{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.actions form{display:flex}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:22px}
.stat{position:relative;height:auto;text-align:left;padding:14px 16px;border-radius:14px;border:1px solid var(--line);background:linear-gradient(180deg,#fbfdff,#e8f2ff);color:var(--text);font-weight:600;box-shadow:0 6px 16px rgba(30,60,120,.08),inset 0 2px 0 #fff,inset 0 10px 12px -10px rgba(255,255,255,.9);overflow:hidden;transition:border-color .25s,background .25s,transform .25s var(--ease-out),box-shadow .25s}
.stat b{display:block;font-size:24px;font-weight:800;letter-spacing:-.02em;color:var(--acc-text);line-height:1.1}
.stat span{display:block;margin-top:4px;font-size:10px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.stat:hover{transform:translateY(-2px);border-color:var(--line-hi);filter:none;box-shadow:0 12px 30px rgba(30,60,120,.14),inset 0 2px 0 #fff}
.stat.on{border-color:rgba(214,38,57,.4);background:linear-gradient(180deg,#fff7f8,#ffe9ec);box-shadow:0 0 30px rgba(214,38,57,.16),inset 0 2px 0 #fff}
.stat.on b{color:#a3122a}
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:12px;margin-top:16px}
.search{position:relative;flex:1;min-width:220px}
.search input{width:100%;margin:0;padding:0 12px 0 38px;height:44px}
.search svg{position:absolute;left:13px;top:50%;width:16px;height:16px;margin-top:-8px;color:var(--dim);pointer-events:none}
.showing{margin-left:auto;font-size:12px;color:var(--muted);white-space:nowrap}
.showing b{color:var(--acc-text)}
.tw{overflow:auto;max-height:62vh;margin-top:14px;border:1px solid var(--line);border-radius:16px;background:rgba(255,255,255,.78);box-shadow:0 20px 50px rgba(30,60,120,.12),inset 0 2px 0 #fff;overscroll-behavior:contain}
table{width:100%;border-collapse:separate;border-spacing:0;font-size:13px;min-width:900px}
th,td{padding:12px 14px;text-align:left;border-bottom:1px solid rgba(47,92,170,.08);vertical-align:middle}
thead th{position:sticky;top:0;z-index:2;background:#f3f8ff;color:var(--muted);font-weight:600;font-size:10.5px;text-transform:uppercase;letter-spacing:.08em;border-bottom:1px solid var(--line-hi);white-space:nowrap}
tbody tr:last-child td{border-bottom:0}
tbody tr{transition:background .2s;animation:rowIn .45s var(--ease-out) both}
tbody tr:hover{background:rgba(214,38,57,.045)}
@keyframes rowIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
td.key{font-family:ui-monospace,Menlo,Consolas,monospace;letter-spacing:.02em;color:#17243b;white-space:nowrap}
.copy{display:inline-flex;align-items:center;gap:7px;height:auto;padding:4px 8px;margin:-4px -8px;border-radius:8px;background:transparent;border:1px solid transparent;color:inherit;font:inherit;letter-spacing:inherit;box-shadow:none;cursor:pointer;transition:background .2s,border-color .2s,color .2s}
.copy svg{width:13px;height:13px;color:var(--dim);transition:color .2s}
.copy:hover{background:rgba(214,38,57,.08);border-color:rgba(214,38,57,.25);box-shadow:none;transform:none;filter:none}
.copy:hover svg,.copy.done svg{color:var(--acc-text)}
.copy.done{color:#0e9f6e}
.owner{display:inline-flex;align-items:center;gap:8px;font-weight:600}
.owner i{display:grid;place-items:center;width:22px;height:22px;border-radius:50%;background:linear-gradient(140deg,#ff5a6e,#c8203a);color:#fff;font-style:normal;font-size:10px;font-weight:800;text-transform:uppercase;box-shadow:0 4px 10px rgba(214,38,57,.3)}
.owner.none{color:var(--dim);font-weight:500}
.pill{display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}
.pill-active{background:rgba(16,185,129,.14);color:#0e9f6e;box-shadow:inset 0 0 0 1px rgba(16,185,129,.3)}
.pill-expired{background:rgba(214,38,57,.12);color:#c8203a;box-shadow:inset 0 0 0 1px rgba(214,38,57,.28)}
.pill-life{background:rgba(47,107,255,.12);color:#1f5fd6;box-shadow:inset 0 0 0 1px rgba(47,107,255,.3)}
.pill::before{content:"";width:6px;height:6px;border-radius:50%;background:currentColor}
.pill-active::before{animation:blink 2.4s ease-in-out infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
.row{display:flex;gap:8px;align-items:center}
.row input{width:74px;height:34px;margin:0;text-align:center;font-size:13px}
.row button{height:34px;padding:0 12px;font-size:12px}
.danger{background:linear-gradient(180deg,#fff3f4,#ffe1e5);color:#a3122a;border:1px solid rgba(214,38,57,.3);box-shadow:inset 0 2px 0 #fff,0 4px 12px rgba(214,38,57,.12)}
.danger:hover{filter:none;box-shadow:inset 0 2px 0 #fff,0 8px 18px rgba(214,38,57,.2)}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.msg{margin:14px 0 0;font-size:13px;color:var(--acc-text);min-height:20px;opacity:0;transform:translateY(-4px);transition:opacity .25s,transform .25s}
.msg.show{opacity:1;transform:none}
.msg.bad{color:#c8203a}
.fbs{margin-top:30px}
.fbhead{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
.fbh{font-size:20px;font-weight:800;letter-spacing:-.02em;margin:0;background:linear-gradient(100deg,#17243b 0%,#2b4a7a 35%,#d7263d 55%,#17243b 80%);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;animation:shine 7s linear infinite}
.fblist{display:grid;gap:10px;margin-top:12px}
.fbcard{position:relative;padding:14px 16px;border-radius:14px;border:1px solid var(--line);background:linear-gradient(180deg,#fbfdff,#eef5ff);box-shadow:0 6px 16px rgba(30,60,120,.08),inset 0 2px 0 #fff;animation:rowIn .45s var(--ease-out) both}
.fbmeta{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.fbmeta time{margin-left:auto;font-size:11px;color:var(--muted)}
.fbtext{margin:10px 0 0;font-size:13px;line-height:1.55;color:var(--text);white-space:pre-wrap;word-break:break-word}
.fbcard .danger{margin-top:12px;height:32px;padding:0 12px;font-size:12px}
.fbempty{color:var(--muted);padding:18px 16px;border:1px dashed var(--line-hi);border-radius:14px;font-size:13px}
.ugrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:10px;margin-top:12px}
.ucard{display:flex;flex-direction:column;gap:8px;padding:14px 16px;border-radius:14px;border:1px solid var(--line);background:linear-gradient(180deg,#fbfdff,#eef5ff);box-shadow:0 6px 16px rgba(30,60,120,.08),inset 0 2px 0 #fff;animation:rowIn .45s var(--ease-out) both}
.umeta{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.umeta time{margin-left:auto;font-size:11px;color:var(--muted)}
.ustat{font-size:11.5px;color:var(--muted)}
.ucard button{align-self:flex-start;height:34px;padding:0 12px;font-size:12px}
dialog.gen{width:min(380px,calc(100vw - 32px));padding:0;border-radius:18px;border:1px solid var(--line);background:linear-gradient(160deg,rgba(255,255,255,.98),rgba(240,247,255,.99));color:var(--text);box-shadow:0 30px 90px rgba(30,60,120,.28),0 0 80px rgba(140,185,255,.25);animation:pop .3s var(--ease-out)}
dialog.gen::backdrop{background:rgba(23,36,59,.35);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px)}
dialog.gen form{padding:24px}
tr.fresh td{background:rgba(214,38,57,.08)}
tr.fresh td:first-child{box-shadow:inset 3px 0 0 #d7263d}
.loading{color:var(--muted);padding:22px 14px;animation:blink 1.6s ease-in-out infinite}
.tw::-webkit-scrollbar{width:10px;height:10px}
.tw::-webkit-scrollbar-thumb{background:rgba(47,92,170,.25);border-radius:10px;border:3px solid transparent;background-clip:content-box}
.tw::-webkit-scrollbar-thumb:hover{background:rgba(47,92,170,.45);background-clip:content-box}
.tw::-webkit-scrollbar-track{background:transparent}
@keyframes pop{from{opacity:0;transform:translateY(10px) scale(.97)}to{opacity:1;transform:none}}
dialog.gen h2{font-size:18px;margin:0 0 4px;letter-spacing:-.02em}
dialog.gen .sub{margin-bottom:0}
.genrow{display:flex;gap:10px;margin-top:14px}
.genrow input{flex:1;margin:0;text-align:center;font-size:18px;font-weight:700}
.genrow select{flex:1;height:44px;padding:0 10px;border-radius:10px;border:1px solid var(--line-hi);background:#fff;color:var(--text);font:inherit;font-size:15px;cursor:pointer;box-shadow:0 2px 8px rgba(30,60,120,.06);transition:border-color .25s,box-shadow .25s}
.genrow select:hover{border-color:rgba(47,92,170,.5)}
.genrow select:focus{outline:none;border-color:var(--acc);box-shadow:0 0 0 3px rgba(47,107,255,.22),0 0 24px rgba(47,107,255,.18)}
.hint{color:var(--muted);font-size:12px;margin:10px 0 0;min-height:16px}
.hint.bad{color:#c8203a}
.genactions{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}
@media (max-width:640px){
  .wrap{padding:24px 14px}
  .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
  .top{align-items:flex-start}
  .top .actions{width:100%}
  .top .actions>button,.top .actions>form{flex:1}
  .top .actions>form button{width:100%}
  .showing{margin-left:0}
}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation-duration:.01ms!important;transition-duration:.01ms!important}}
/* Galaxy purple theme + New Year 2027 */
.card{background:linear-gradient(160deg,rgba(34,17,74,.94),rgba(18,9,44,.96));border-color:rgba(170,130,255,.25);box-shadow:0 30px 80px rgba(5,0,25,.65),0 0 100px rgba(147,51,234,.35),inset 0 1px 0 rgba(255,255,255,.08)}
.card::before{background:linear-gradient(90deg,transparent,#c084fc,#22d3ee,#f0abfc,#c084fc,transparent)}
h1,.fbh{background:linear-gradient(100deg,#f5edff 0%,#c084fc 35%,#f0abfc 55%,#f5edff 80%);background-size:200% auto}
input,textarea{background:rgba(12,6,32,.75);border-color:rgba(170,130,255,.3);color:#f2ebff;box-shadow:inset 0 1px 0 rgba(255,255,255,.05)}
input:hover,textarea:hover{border-color:rgba(200,160,255,.55)}
input:focus,textarea:focus{border-color:#c084fc;box-shadow:0 0 0 3px rgba(192,132,252,.25),0 0 24px rgba(192,132,252,.25)}
button{background:linear-gradient(180deg,#c084fc,#7e22ce);box-shadow:0 8px 24px rgba(147,51,234,.45),inset 0 2px 0 rgba(255,255,255,.28)}
button:hover{box-shadow:0 12px 30px rgba(147,51,234,.6),inset 0 2px 0 rgba(255,255,255,.32)}
.ghost{background:rgba(38,20,86,.8);color:#d7c9ff;border-color:rgba(200,160,255,.35);box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
.ghost:hover{background:rgba(56,30,120,.9);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.1)}
a{color:#c4b5fd}
.err,.msg.bad,.hint.bad{color:#fca5a5}
.stat{background:rgba(38,20,86,.55);border-color:rgba(170,130,255,.2);color:var(--text);box-shadow:0 6px 16px rgba(5,0,25,.25),inset 0 1px 0 rgba(255,255,255,.06)}
.stat:hover{box-shadow:0 12px 30px rgba(5,0,25,.4),inset 0 1px 0 rgba(255,255,255,.08)}
.stat b{color:#f0abfc}
.stat.on{background:linear-gradient(180deg,rgba(76,26,120,.9),rgba(44,16,84,.95));border-color:rgba(232,121,249,.5)}
.stat.on b{color:#f5d0fe}
.tw{background:rgba(20,10,50,.72);border-color:rgba(170,130,255,.22);box-shadow:0 20px 50px rgba(5,0,25,.4),inset 0 1px 0 rgba(255,255,255,.06)}
th,td{border-bottom-color:rgba(170,130,255,.12)}
thead th{background:#241458;color:#cbb8f5}
tbody tr:hover{background:rgba(192,132,252,.08)}
td.key{color:#f2ebff}
.copy:hover{background:rgba(192,132,252,.12);border-color:rgba(192,132,252,.35)}
.owner i{background:linear-gradient(140deg,#e879f9,#7e22ce);box-shadow:0 4px 10px rgba(147,51,234,.45)}
.pill-active{background:rgba(52,211,153,.16);color:#6ee7b7;box-shadow:inset 0 0 0 1px rgba(52,211,153,.35)}
.pill-expired{background:rgba(248,113,113,.16);color:#fca5a5;box-shadow:inset 0 0 0 1px rgba(248,113,113,.35)}
.pill-life{background:rgba(192,132,252,.16);color:#e9b8ff;box-shadow:inset 0 0 0 1px rgba(192,132,252,.4)}
.danger{background:linear-gradient(180deg,rgba(248,113,113,.2),rgba(248,113,113,.1));color:#fca5a5;border-color:rgba(248,113,113,.4);box-shadow:inset 0 1px 0 rgba(255,255,255,.06)}
.danger:hover{box-shadow:inset 0 1px 0 rgba(255,255,255,.08),0 8px 18px rgba(248,113,113,.2)}
.fbcard,.ucard{background:rgba(38,20,86,.55);border-color:rgba(170,130,255,.2);box-shadow:0 6px 16px rgba(5,0,25,.25),inset 0 1px 0 rgba(255,255,255,.06)}
.fbempty{color:var(--muted);border-color:rgba(200,160,255,.4)}
dialog.gen{background:linear-gradient(160deg,rgba(34,17,74,.98),rgba(18,9,44,.99));border-color:rgba(200,160,255,.3);color:var(--text);box-shadow:0 30px 90px rgba(0,0,0,.6),0 0 80px rgba(147,51,234,.45)}
dialog.gen::backdrop{background:rgba(6,2,20,.65)}
.genrow select{background:rgba(12,6,32,.75);border-color:rgba(170,130,255,.3);color:#f2ebff}
.genrow select:hover{border-color:rgba(200,160,255,.55)}
.genrow select:focus{border-color:#c084fc;box-shadow:0 0 0 3px rgba(192,132,252,.25),0 0 24px rgba(192,132,252,.25)}
tr.fresh td{background:rgba(192,132,252,.14)}
tr.fresh td:first-child{box-shadow:inset 3px 0 0 #c084fc}
.tw::-webkit-scrollbar-thumb{background:rgba(170,130,255,.35);background-clip:content-box}
.tw::-webkit-scrollbar-thumb:hover{background:rgba(200,160,255,.55);background-clip:content-box}
/* New Year 2027 fireworks + big text */
.fireworks{position:fixed;inset:0;z-index:2;width:100%;height:100%;pointer-events:none}
.ny{position:relative;z-index:4;text-align:center;margin:0 0 22px;font-weight:900;font-size:clamp(30px,5vw,52px);line-height:1.04;letter-spacing:-.02em;background:linear-gradient(100deg,#ffffff 0%,#e9d5ff 25%,#f0abfc 50%,#c084fc 75%,#ffffff 100%);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;filter:drop-shadow(0 0 18px rgba(192,132,252,.75));animation:nyShine 5s linear infinite,nyBob 4.5s ease-in-out infinite;user-select:none;-webkit-user-select:none}
.ny .g{background:linear-gradient(90deg,#f0abfc,#a5b4fc,#f0abfc);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;animation:nyShine 3s linear infinite}
.ny b{font-weight:900;background:linear-gradient(90deg,#fde68a,#fbbf24,#fde68a);background-size:200% auto;-webkit-background-clip:text;background-clip:text;color:transparent;animation:nyShine 3.5s linear infinite}
@keyframes nyShine{to{background-position:-200% 0}}
@keyframes nyBob{0%,100%{transform:translateY(0) rotate(-.5deg)}50%{transform:translateY(-5px) rotate(.5deg)}}
</style></head><body><canvas class="fireworks" id="fw" aria-hidden="true"></canvas><div class="wrap"><div class="ny" aria-hidden="true">Happy <span class="g">New Year</span> <b>2027</b></div>${body}</div><script>
(function () {
  var cv = document.getElementById("fw");
  if (!cv || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  var ctx = cv.getContext("2d");
  var w = 0, h = 0, parts = [], rockets = [], days = [270, 290, 310, 195, 45, 330];
  function size() {
    var d = Math.min(2, window.devicePixelRatio || 1);
    w = innerWidth; h = innerHeight;
    cv.width = w * d; cv.height = h * d;
    ctx.setTransform(d, 0, 0, d, 0, 0);
  }
  size(); addEventListener("resize", size);
  function burst(x, y, hue) {
    var n = 42 + Math.random() * 26;
    for (var i = 0; i < n; i++) {
      var a = Math.random() * Math.PI * 2, sp = Math.random() * 5.2 + 1.4;
      parts.push({ x: x, y: y, px: x, py: y, vx: Math.cos(a) * sp, vy: Math.sin(a) * sp, life: 1, decay: 0.012 + Math.random() * 0.012, hue: hue + (Math.random() * 30 - 15) });
    }
  }
  function launch() {
    var x = w * (0.15 + Math.random() * 0.7);
    rockets.push({ x: x, y: h + 10, ty: h * (0.12 + Math.random() * 0.35), vy: -(h * 0.012 + Math.random() * h * 0.004), hue: days[(Math.random() * days.length) | 0] });
  }
  burst(w * 0.3, h * 0.3, 280); burst(w * 0.7, h * 0.25, 320); burst(w * 0.5, h * 0.4, 200);
  var next = 0;
  function frame(t) {
    requestAnimationFrame(frame);
    if (document.hidden) return;
    ctx.clearRect(0, 0, w, h);
    ctx.globalCompositeOperation = "lighter";
    if (t > next) { launch(); if (Math.random() < 0.5) launch(); next = t + 500 + Math.random() * 700; }
    for (var i = rockets.length - 1; i >= 0; i--) {
      var r = rockets[i];
      r.y += r.vy; r.vy *= 0.985;
      ctx.strokeStyle = "hsl(" + r.hue + " 100% 80%)";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(r.x, r.y); ctx.lineTo(r.x, r.y - r.vy * 3); ctx.stroke();
      if (r.y <= r.ty || r.vy > -1.2) { burst(r.x, r.y, r.hue); rockets.splice(i, 1); }
    }
    for (var j = parts.length - 1; j >= 0; j--) {
      var p = parts[j];
      p.px = p.x; p.py = p.y;
      p.vx *= 0.985; p.vy = p.vy * 0.985 + 0.05;
      p.x += p.vx; p.y += p.vy;
      p.life -= p.decay;
      if (p.life <= 0) { parts.splice(j, 1); continue; }
      ctx.strokeStyle = "hsla(" + p.hue + " 100% " + (60 + p.life * 25) + "% / " + p.life.toFixed(2) + ")";
      ctx.lineWidth = 2;
      ctx.beginPath(); ctx.moveTo(p.px, p.py); ctx.lineTo(p.x, p.y); ctx.stroke();
    }
    ctx.globalCompositeOperation = "source-over";
  }
  requestAnimationFrame(frame);
})();
</script></body></html>`;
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
      <textarea readonly style="width:100%;height:90px;background:#f8fbff;color:#17243b;border:1px solid rgba(47,92,170,.3);border-radius:8px;padding:10px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;box-sizing:border-box">ADMIN_PASSWORD_HASH=${hash}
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
  // One cookie per admin path root, so the browser sends it only to /admin pages and /api/admin routes.
  const val = `${exp}.${signAdmin(exp)}`;
  const opts = { httpOnly: true, secure: req.secure, sameSite: "strict", maxAge: 7 * 86400000 };
  res.cookie(ADMIN_COOKIE, val, { ...opts, path: "/admin" });
  res.cookie(ADMIN_COOKIE, val, { ...opts, path: "/api/admin" });
  res.redirect("/admin");
}));

app.post("/admin/logout", wrap(async (req, res) => {
  res.clearCookie(ADMIN_COOKIE, { path: "/admin" });
  res.clearCookie(ADMIN_COOKIE, { path: "/api/admin" });
  res.redirect("/admin/login");
}));

app.get("/admin", wrap(async (req, res) => {
  if (!adminConfigured()) return res.redirect("/admin/setup");
  if (!isAdminReq(req)) return res.redirect("/admin/login");
  res.send(adminPage(`
    <div class="top">
      <div><h1>Keys</h1><p class="sub">Cokeboys key system</p></div>
      <div class="actions">
        <button id="life">Generate lifetime key</button>
        <button id="custom">Generate custom key</button>
        <form method="POST" action="/admin/logout"><button type="submit" class="ghost">Sign out</button></form>
      </div>
    </div>
    <div class="stats" id="stats">
      <button type="button" class="stat on" data-f="all"><b id="s-all">–</b><span>Total keys</span></button>
      <button type="button" class="stat" data-f="active"><b id="s-active">–</b><span>Active</span></button>
      <button type="button" class="stat" data-f="expired"><b id="s-expired">–</b><span>Expired</span></button>
      <button type="button" class="stat" data-f="lifetime"><b id="s-lifetime">–</b><span>Lifetime</span></button>
    </div>
    <div class="toolbar">
      <div class="search">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>
        <input id="search" placeholder="Search by key or user" autocomplete="off" spellcheck="false" aria-label="Search by key or user">
      </div>
      <span class="showing" id="showing"></span>
    </div>
    <p class="msg" id="msg" role="status"></p>
    <div class="tw"><table>
      <thead><tr><th>Key</th><th>User</th><th>Hours</th><th>Created</th><th>Expires</th><th>Status</th><th>Renew</th><th></th></tr></thead>
      <tbody id="rows"></tbody>
    </table></div>
    <section class="fbs" aria-label="Users">
      <div class="fbhead"><h2 class="fbh">Users</h2><span class="showing" id="ushowing"></span></div>
      <div class="fblist" id="ulist"><div class="loading">Loading users…</div></div>
    </section>
    <section class="fbs" aria-label="Feedback">
      <div class="fbhead"><h2 class="fbh">Feedback</h2><span class="showing" id="fbshowing"></span></div>
      <div class="fblist" id="fblist"><div class="loading">Loading feedback…</div></div>
    </section>
    <dialog id="gen" class="gen" aria-label="Generate a custom key">
      <form id="genForm" novalidate>
        <h2>Generate a custom key</h2>
        <p class="sub">How long should the key last?</p>
        <div class="genrow">
          <input id="genAmt" type="number" min="1" step="1" value="1" required inputmode="numeric" aria-label="Amount">
          <select id="genUnit" aria-label="Unit">
            <option value="hours">Hours</option>
            <option value="days" selected>Days</option>
            <option value="months">Months</option>
          </select>
        </div>
        <p class="hint" id="genHint"></p>
        <div class="genactions">
          <button type="button" class="ghost" id="genCancel">Cancel</button>
          <button type="submit" id="genGo">Generate</button>
        </div>
      </form>
    </dialog>
    <dialog id="gift" class="gen" aria-label="Gift a key">
      <form id="giftForm" novalidate>
        <h2>Gift a key</h2>
        <p class="sub">Give a key to <b id="giftWho"></b>. They will see it first when they open the website again.</p>
        <div class="genrow">
          <input id="giftAmt" type="number" min="1" step="1" value="1" required inputmode="numeric" aria-label="Amount">
          <select id="giftUnit" aria-label="Unit">
            <option value="hours">Hours</option>
            <option value="days" selected>Days</option>
            <option value="months">Months</option>
            <option value="lifetime">Lifetime</option>
          </select>
        </div>
        <p class="hint" id="giftHint"></p>
        <div class="genactions">
          <button type="button" class="ghost" id="giftCancel">Cancel</button>
          <button type="submit" id="giftGo">Send gift</button>
        </div>
      </form>
    </dialog>
    <script>
      const msg = document.getElementById("msg"), rows = document.getElementById("rows");
      const searchEl = document.getElementById("search"), showing = document.getElementById("showing");
      const statEls = Array.from(document.querySelectorAll(".stat"));
      let sayTimer, filter = "all";
      const say = (t, bad) => {
        clearTimeout(sayTimer);
        msg.textContent = t;
        msg.classList.toggle("bad", !!bad);
        msg.classList.remove("show"); void msg.offsetWidth; msg.classList.add("show");
        sayTimer = setTimeout(() => { msg.classList.remove("show"); if (msg.textContent === t) msg.textContent = ""; }, 3200);
      };
      let all = [], stats = null;
      const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
      const iconCopy = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>';
      const iconCheck = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>';
      const isExpired = (k) => !k.is_lifetime && new Date(k.expires_at) <= new Date();
      const state = (k) => k.is_lifetime ? "lifetime" : isExpired(k) ? "expired" : "active";
      function counts() {
        let c = stats;
        if (!c) {
          c = { total: all.length, active: 0, expired: 0, lifetime: 0 };
          all.forEach((k) => { const st = state(k); c[st]++; });
        }
        document.getElementById("s-all").textContent = c.total;
        document.getElementById("s-active").textContent = c.active;
        document.getElementById("s-expired").textContent = c.expired;
        document.getElementById("s-lifetime").textContent = c.lifetime;
      }
      function ownerCell(k) {
        if (k.owner) return '<span class="owner"><i>' + esc(k.owner.charAt(0)) + '</i>' + esc(k.owner) + '</span>';
        if (k.is_lifetime) return '<span class="owner"><i>a</i>Admin</span>';
        return '<span class="owner none">—</span>';
      }
      function render(fresh) {
        counts();
        const q = searchEl.value.trim().toUpperCase();
        const list = all.filter((k) => (filter === "all" || state(k) === filter) && (!q || k.key.toUpperCase().includes(q) || (k.owner || "").toUpperCase().includes(q)));
        const total = stats ? stats.total : all.length;
        showing.innerHTML = total && list.length === total ? "Showing all " + total + " key" + (total === 1 ? "" : "s") : "Showing <b>" + list.length + "</b> of " + total + " key" + (total === 1 ? "" : "s");
        rows.innerHTML = list.map((k, i) => {
          const st = state(k);
          const pill = st === "lifetime" ? '<span class="pill pill-life">Lifetime</span>' : st === "expired" ? '<span class="pill pill-expired">Expired</span>' : '<span class="pill pill-active">Active</span>';
          return '<tr class="' + (k.key === fresh ? "fresh" : "") + '" style="animation-delay:' + Math.min(i * 22, 330) + 'ms">' +
            '<td class="key"><button type="button" class="copy" data-act="copy" data-key="' + esc(k.key) + '" title="Copy key">' + esc(k.key) + iconCopy + '</button></td>' +
            '<td>' + ownerCell(k) + '</td>' +
            '<td>' + (k.is_lifetime ? "—" : k.hours) + '</td>' +
            '<td>' + new Date(k.created_at).toLocaleString() + '</td>' +
            '<td>' + (k.is_lifetime ? "Never" : new Date(k.expires_at).toLocaleString()) + '</td>' +
            '<td>' + pill + '</td>' +
            '<td><div class="row"><input type="number" min="1" max="8760" value="24" data-h="' + esc(k.key) + '" aria-label="Hours"><button type="button" data-act="renew" data-key="' + esc(k.key) + '">Renew</button></div></td>' +
            '<td><button type="button" class="danger" data-act="del" data-key="' + esc(k.key) + '">Delete</button></td></tr>';
        }).join("") || '<tr><td colspan="8" style="color:#5b6b84;padding:22px 14px">' + (total ? "No keys match your search." : "No keys yet.") + '</td></tr>';
      }
      async function api(url, opts) {
        let r;
        try { r = await fetch(url, opts); } catch (e) { throw new Error("Could not reach the server. Check your connection."); }
        if (r.status === 401) { location.href = "/admin/login"; throw new Error("Sign in again."); }
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.error || "The server did not accept that. Try again.");
        return d;
      }
      async function load(fresh) {
        const d = await api("/api/admin/keys");
        all = d.keys; stats = d.counts || null; render(fresh);
      }
      function mark(btn, ok) {
        if (!btn) return;
        const key = esc(btn.getAttribute("data-key"));
        btn.classList.toggle("done", ok);
        btn.innerHTML = key + (ok ? iconCheck : iconCopy);
        setTimeout(() => { btn.classList.remove("done"); btn.innerHTML = key + iconCopy; }, 1600);
      }
      async function copyKey(key, btn) {
        let ok = false;
        try { await navigator.clipboard.writeText(key); ok = true; }
        catch (e) {
          try {
            const ta = document.createElement("textarea"); ta.value = key; ta.setAttribute("readonly", "");
            ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
            document.body.appendChild(ta); ta.select(); ok = document.execCommand("copy"); ta.remove();
          } catch (e2) {}
        }
        mark(btn, ok);
        say(ok ? "Copied " + key : "Could not copy. Select the key and copy it.");
      }
      async function renew(key, btn) {
        const input = rows.querySelector('input[data-h="' + key + '"]');
        const hours = Number(input && input.value);
        if (!Number.isInteger(hours) || hours < 1 || hours > 8760) return say("Enter a whole number of hours between 1 and 8760.", true);
        if (btn) { btn.disabled = true; btn.textContent = "…"; }
        try {
          await api("/api/admin/keys/" + key + "/renew", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ hours }) });
          say("Renewed " + key); await load();
        } catch (e) { say(e.message, true); if (btn) { btn.disabled = false; btn.textContent = "Renew"; } }
      }
      async function del(key, btn) {
        if (!confirm("Delete " + key + "? This cannot be undone.")) return;
        if (btn) btn.disabled = true;
        try {
          await api("/api/admin/keys/" + key, { method: "DELETE" });
          say("Deleted " + key); await load();
        } catch (e) { say(e.message, true); if (btn) btn.disabled = false; }
      }
      rows.addEventListener("click", (ev) => {
        const b = ev.target.closest("button[data-act]");
        if (!b) return;
        const key = b.getAttribute("data-key"), act = b.getAttribute("data-act");
        if (act === "copy") copyKey(key, b);
        else if (act === "renew") renew(key, b);
        else if (act === "del") del(key, b);
      });
      rows.addEventListener("keydown", (ev) => {
        if (ev.key !== "Enter") return;
        const input = ev.target.closest && ev.target.closest("input[data-h]");
        if (!input) return;
        ev.preventDefault();
        const key = input.getAttribute("data-h");
        renew(key, rows.querySelector('button[data-act="renew"][data-key="' + key + '"]'));
      });
      statEls.forEach((el) => {
        el.onclick = () => {
          filter = el.getAttribute("data-f");
          statEls.forEach((x) => x.classList.toggle("on", x === el));
          render();
        };
      });
      document.getElementById("life").onclick = async (ev) => {
        const btn = ev.currentTarget;
        if (btn.disabled) return;
        btn.disabled = true;
        const label = btn.textContent; btn.textContent = "Generating…";
        try {
          const d = await api("/api/admin/keys/lifetime", { method: "POST" });
          let copied = false;
          try { await navigator.clipboard.writeText(d.key); copied = true; } catch (e) {}
          say("Created " + d.key + (copied ? " — copied to clipboard" : ""));
          await load(d.key);
        } catch (e) { say(e.message, true); }
        btn.textContent = label; btn.disabled = false;
      };
      const gen = document.getElementById("gen"), genForm = document.getElementById("genForm");
      const genAmt = document.getElementById("genAmt"), genUnit = document.getElementById("genUnit");
      const genHint = document.getElementById("genHint"), genGo = document.getElementById("genGo");
      const MAX = { hours: 8760, days: 3650, months: 120 };
      function genTip(bad) {
        genHint.classList.toggle("bad", !!bad);
        genHint.textContent = bad ? "Enter a whole number from 1 to " + MAX[genUnit.value] + " " + genUnit.value + "." : "1 month = 30 days.";
      }
      document.getElementById("custom").onclick = () => { genAmt.value = 1; genUnit.value = "days"; genTip(false); gen.showModal(); genAmt.focus(); genAmt.select(); };
      document.getElementById("genCancel").onclick = () => gen.close();
      genUnit.onchange = () => genTip(false);
      genAmt.oninput = () => { if (genHint.classList.contains("bad")) genTip(false); };
      gen.addEventListener("click", (ev) => { if (ev.target === gen) gen.close(); });
      genForm.onsubmit = async (ev) => {
        ev.preventDefault();
        if (genGo.disabled) return;
        const unit = genUnit.value, amount = Number(genAmt.value);
        if (!Number.isInteger(amount) || amount < 1 || amount > MAX[unit]) return genTip(true);
        genGo.disabled = true;
        const label = genGo.textContent; genGo.textContent = "Generating…";
        try {
          const d = await api("/api/admin/keys/custom", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount, unit }) });
          gen.close();
          let copied = false;
          try { await navigator.clipboard.writeText(d.key); copied = true; } catch (e) {}
          say("Created " + d.key + (copied ? " — copied to clipboard" : ""));
          try { await load(d.key); } catch (e) { say(e.message, true); }
        } catch (e) { genHint.classList.add("bad"); genHint.textContent = e.message; }
        genGo.textContent = label; genGo.disabled = false;
      };
      const fbList = document.getElementById("fblist"), fbShowing = document.getElementById("fbshowing");
      let feedback = [];
      function renderFb() {
        fbShowing.textContent = feedback.length ? feedback.length + " message" + (feedback.length === 1 ? "" : "s") : "";
        fbList.innerHTML = feedback.map((f, i) =>
          '<article class="fbcard" style="animation-delay:' + Math.min(i * 22, 330) + 'ms">' +
          '<div class="fbmeta"><span class="owner"><i>' + esc(String(f.username || "?").charAt(0)) + '</i>' + esc(f.username) + '</span><time>' + new Date(f.created_at).toLocaleString() + '</time></div>' +
          '<p class="fbtext">' + esc(f.body) + '</p>' +
          '<button type="button" class="danger" data-fbdel="' + esc(f.id) + '">Delete</button></article>'
        ).join("") || '<div class="fbempty">No feedback yet.</div>';
      }
      async function loadFb() {
        const d = await api("/api/admin/feedback");
        feedback = d.feedback || [];
        renderFb();
      }
      fbList.addEventListener("click", async (ev) => {
        const b = ev.target.closest("button[data-fbdel]");
        if (!b) return;
        const id = b.getAttribute("data-fbdel");
        const item = feedback.find((f) => String(f.id) === id);
        if (!confirm("Delete this feedback" + (item ? " from " + item.username : "") + "?")) return;
        b.disabled = true;
        try { await api("/api/admin/feedback/" + id, { method: "DELETE" }); say("Deleted the feedback"); await loadFb(); }
        catch (e) { say(e.message, true); b.disabled = false; }
      });
      const uList = document.getElementById("ulist"), uShowing = document.getElementById("ushowing");
      let users = [], usersTotal = 0;
      function renderUsers() {
        const n = usersTotal || users.length;
        uShowing.textContent = n ? n + " user" + (n === 1 ? "" : "s") : "";
        uList.innerHTML = users.length ? '<div class="ugrid">' + users.map((u, i) =>
          '<article class="ucard" style="animation-delay:' + Math.min(i * 22, 330) + 'ms">' +
          '<div class="umeta"><span class="owner"><i>' + esc(String(u.username || "?").charAt(0)) + '</i>' + esc(u.username) + '</span><time>' + new Date(u.created_at).toLocaleDateString() + '</time></div>' +
          '<div class="ustat">' + (Number(u.key_count) || 0) + ' key' + (Number(u.key_count) === 1 ? '' : 's') + '</div>' +
          '<button type="button" data-gift="' + esc(u.username) + '">🎁 Gift a key</button></article>'
        ).join("") + '</div>' : '<div class="fbempty">No users yet.</div>';
      }
      async function loadUsers() {
        const d = await api("/api/admin/users");
        users = d.users || []; usersTotal = d.total || users.length;
        renderUsers();
      }
      const gift = document.getElementById("gift"), giftForm = document.getElementById("giftForm");
      const giftAmt = document.getElementById("giftAmt"), giftUnit = document.getElementById("giftUnit");
      const giftHint = document.getElementById("giftHint"), giftGo = document.getElementById("giftGo"), giftWho = document.getElementById("giftWho");
      let giftTarget = "";
      function giftTip(bad, text) {
        const life = giftUnit.value === "lifetime";
        giftAmt.disabled = life;
        giftHint.classList.toggle("bad", !!bad);
        giftHint.textContent = bad ? text : life ? "This key never expires." : "1 month = 30 days.";
      }
      giftUnit.onchange = () => giftTip(false);
      giftAmt.oninput = () => { if (giftHint.classList.contains("bad")) giftTip(false); };
      document.getElementById("giftCancel").onclick = () => gift.close();
      gift.addEventListener("click", (ev) => { if (ev.target === gift) gift.close(); });
      giftForm.onsubmit = async (ev) => {
        ev.preventDefault();
        if (giftGo.disabled || !giftTarget) return;
        const unit = giftUnit.value, amount = Number(giftAmt.value);
        if (unit !== "lifetime" && (!Number.isInteger(amount) || amount < 1 || amount > MAX[unit])) return giftTip(true, "Enter a whole number from 1 to " + MAX[unit] + " " + unit + ".");
        giftGo.disabled = true;
        const label = giftGo.textContent; giftGo.textContent = "Sending…";
        try {
          const d = await api("/api/admin/users/" + encodeURIComponent(giftTarget) + "/gift", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ amount, unit }) });
          gift.close();
          say("Gifted " + d.key + " to " + giftTarget);
        } catch (e) { giftTip(true, e.message); giftGo.textContent = label; giftGo.disabled = false; return; }
        giftGo.textContent = label; giftGo.disabled = false;
        Promise.all([load(), loadUsers()]).catch((e) => say(e.message, true));
      };
      uList.addEventListener("click", (ev) => {
        const b = ev.target.closest("button[data-gift]");
        if (!b) return;
        giftTarget = b.getAttribute("data-gift");
        giftWho.textContent = giftTarget;
        giftAmt.value = 1; giftUnit.value = "days";
        giftGo.disabled = false; giftGo.textContent = "Send gift";
        giftTip(false);
        gift.showModal(); giftAmt.focus(); giftAmt.select();
      });
      searchEl.oninput = () => render();
      rows.innerHTML = '<tr><td colspan="8" class="loading">Loading keys…</td></tr>';
      load().catch((e) => { rows.innerHTML = ''; say(e.message, true); });
      loadFb().catch((e) => { fbList.innerHTML = ''; say(e.message, true); });
      loadUsers().catch((e) => { uList.innerHTML = ''; say(e.message, true); });
    </script>`));
}));

function requireAdminApi(req, res, next) { if (!isAdminReq(req)) return res.status(401).json({ error: "Sign in again." }); next(); }

app.get("/api/admin/keys", requireAdminApi, wrap(async (req, res) => {
  const rows = await sql`select key, hours, created_at, expires_at, is_lifetime, owner from keys order by created_at desc limit 500`;
  // Counts come from the whole table, not only the 500 keys shown in the list.
  const [c] = await sql`select count(*)::int as total, count(*) filter (where is_lifetime)::int as lifetime, count(*) filter (where not is_lifetime and expires_at > now())::int as active, count(*) filter (where not is_lifetime and expires_at <= now())::int as expired from keys`;
  res.json({ keys: rows, counts: c });
}));

app.get("/api/admin/users", requireAdminApi, wrap(async (req, res) => {
  const rows = await sql`select u.username, u.created_at, (select count(*)::int from keys k where lower(k.owner) = lower(u.username)) as key_count from users u order by u.created_at desc limit 500`;
  const [c] = await sql`select count(*)::int as total from users`;
  res.json({ users: rows, total: c.total });
}));

// Give a user a key for any length of time. The key also shows in their My keys tab.
app.post("/api/admin/users/:username/gift", requireAdminApi, wrap(async (req, res) => {
  const name = String(req.params.username || "");
  const [u] = await sql`select username from users where lower(username) = lower(${name})`;
  if (!u) return res.status(404).json({ error: "That user was not found." });
  const owner = u.username;
  const unit = String(req.body?.unit || "");
  let hours = 0, lifetime = false;
  if (unit === "lifetime") lifetime = true;
  else {
    const max = UNIT_MAX[unit];
    const amount = Number(req.body?.amount);
    if (!max) return res.status(400).json({ error: "Choose hours, days, months, or lifetime." });
    if (!Number.isInteger(amount) || amount < 1 || amount > max) return res.status(400).json({ error: `Enter a whole number from 1 to ${max} ${unit}.` });
    hours = amount * UNIT_HOURS[unit];
  }
  for (let i = 0; i < 8; i++) {
    const key = makeKey();
    try {
      if (lifetime) await sql`insert into keys (key, hours, expires_at, is_lifetime, owner) values (${key}, 0, null, true, ${owner})`;
      else await sql`insert into keys (key, hours, expires_at, owner) values (${key}, ${hours}, now() + make_interval(hours => ${hours}), ${owner})`;
    } catch (e) { if (e.code === "23505") continue; throw e; }
    await sql`insert into gifts (username, key) values (${owner}, ${key})`;
    return res.json({ key, hours, lifetime, username: owner });
  }
  res.status(500).json({ error: "Could not create a key. Try again." });
}));

app.get("/api/admin/feedback", requireAdminApi, wrap(async (req, res) => {
  const rows = await sql`select id, username, body, created_at from feedback order by created_at desc limit 500`;
  res.json({ feedback: rows });
}));

app.delete("/api/admin/feedback/:id", requireAdminApi, wrap(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "That feedback was not found." });
  const r = await sql`delete from feedback where id = ${id} returning id`;
  if (!r.length) return res.status(404).json({ error: "That feedback was not found." });
  res.json({ ok: true });
}));

app.post("/api/admin/keys/lifetime", requireAdminApi, wrap(async (req, res) => {
  for (let i = 0; i < 8; i++) {
    const key = makeKey();
    try { await sql`insert into keys (key, hours, expires_at, is_lifetime) values (${key}, 0, null, true)`; return res.json({ key }); }
    catch (e) { if (e.code === "23505") continue; throw e; }
  }
  res.status(500).json({ error: "Could not create a key. Try again." });
}));

// Timed key chosen by the admin. 1 month counts as 30 days.
const UNIT_HOURS = { hours: 1, days: 24, months: 720 };
const UNIT_MAX = { hours: 8760, days: 3650, months: 120 };
app.post("/api/admin/keys/custom", requireAdminApi, wrap(async (req, res) => {
  const unit = String(req.body?.unit || "");
  const max = UNIT_MAX[unit];
  const amount = Number(req.body?.amount);
  if (!max) return res.status(400).json({ error: "Choose hours, days, or months." });
  if (!Number.isInteger(amount) || amount < 1 || amount > max) return res.status(400).json({ error: `Enter a whole number from 1 to ${max} ${unit}.` });
  const hours = amount * UNIT_HOURS[unit];
  for (let i = 0; i < 8; i++) {
    const key = makeKey();
    try { await sql`insert into keys (key, hours, expires_at) values (${key}, ${hours}, now() + make_interval(hours => ${hours}))`; return res.json({ key, hours }); }
    catch (e) { if (e.code === "23505") continue; throw e; }
  }
  res.status(500).json({ error: "Could not create a key. Try again." });
}));

app.post("/api/admin/keys/:key/renew", requireAdminApi, wrap(async (req, res) => {
  const key = String(req.params.key || "").trim().toUpperCase();
  if (!KEY_RE.test(key)) return res.status(400).json({ error: "That isn’t a valid key format." });
  const hours = Number(req.body?.hours);
  if (!Number.isInteger(hours) || hours < 1 || hours > 8760) return res.status(400).json({ error: "Enter a whole number of hours between 1 and 8760." });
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
app.use((err, req, res, next) => {
  if (err && err.type === "entity.too.large") return res.status(413).json({ error: "That is too large." });
  if (err && err.type === "entity.parse.failed") return res.status(400).json({ error: "Bad request." });
  console.error(err);
  res.status(500).json({ error: "Something went wrong." });
});

app.listen(Number(env.PORT) || 3000, "0.0.0.0", () => console.log("Key system running"));
