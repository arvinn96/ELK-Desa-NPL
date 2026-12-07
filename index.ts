// ELK-DESA Business Command Centre — secure access portal
// Bun service deployed on Railway from GitHub. Postgres via DATABASE_URL.
import { SQL } from "bun";

// The dashboard HTML is stored in Postgres (app_dashboard_versions) and published by an
// administrator from the User access page. Refreshing month-end data needs no redeploy.

// ---------------------------------------------------------------- config
const PORT = Number(Bun.env.PORT || 3000);
const SESSION_HOURS = 8; // absolute session lifetime
const IDLE_MINUTES = 60; // idle timeout
const MAX_FAILED = 5; // failed logins before account lockout
const LOCK_MINUTES = 15;
const IP_WINDOW_MS = 15 * 60 * 1000;
const IP_MAX_ATTEMPTS = 30;
const COOKIE = "elk_sid";
const SECURE_COOKIE = (Bun.env.COOKIE_SECURE ?? "true") !== "false";

if (!Bun.env.DATABASE_URL) { console.error("DATABASE_URL is not set"); process.exit(1); }
const db = new SQL(Bun.env.DATABASE_URL);

// Wait for the database (Railway may start this service before Postgres is ready).
for (let i = 1; ; i++) {
  try { await db`SELECT 1`; break; } catch (e) {
    if (i >= 30) throw e;
    console.log(`Waiting for database (attempt ${i}/30)…`);
    await Bun.sleep(2000);
  }
}

// ---------------------------------------------------------------- schema
await db`CREATE TABLE IF NOT EXISTS app_users (
  id SERIAL PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  full_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','viewer')),
  password_hash TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  must_change BOOLEAN NOT NULL DEFAULT TRUE,
  failed_attempts INT NOT NULL DEFAULT 0,
  locked_until TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_by TEXT,
  last_login_at TIMESTAMPTZ,
  password_changed_at TIMESTAMPTZ
)`;
await db`CREATE TABLE IF NOT EXISTS app_sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INT NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  ip TEXT,
  user_agent TEXT
)`;
await db`CREATE TABLE IF NOT EXISTS audit_log (
  id BIGSERIAL PRIMARY KEY,
  at TIMESTAMPTZ NOT NULL DEFAULT now(),
  actor TEXT,
  action TEXT NOT NULL,
  target TEXT,
  ip TEXT,
  detail TEXT
)`;

await db`CREATE TABLE IF NOT EXISTS app_dashboard_versions (
  id SERIAL PRIMARY KEY,
  content TEXT NOT NULL,
  file_name TEXT,
  bytes INT NOT NULL,
  sha256 TEXT NOT NULL,
  note TEXT,
  published_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  published_by TEXT,
  is_live BOOLEAN NOT NULL DEFAULT FALSE
)`;

// Bootstrap the first administrator from environment variables (only if no admin exists).
{
  const [{ n }] = await db`SELECT count(*)::int AS n FROM app_users WHERE role = 'admin'`;
  const u = (Bun.env.ADMIN_USERNAME || "").trim().toLowerCase();
  const p = Bun.env.ADMIN_PASSWORD || "";
  if (n === 0 && u && p) {
    const hash = await Bun.password.hash(p, { algorithm: "argon2id" });
    await db`INSERT INTO app_users (username, full_name, role, password_hash, must_change, created_by)
             VALUES (${u}, ${Bun.env.ADMIN_FULL_NAME || "Administrator"}, 'admin', ${hash}, TRUE, 'system')
             ON CONFLICT (username) DO NOTHING`;
    await audit("system", "ADMIN_BOOTSTRAP", u, null, "Initial administrator provisioned from environment");
    console.log(`Bootstrapped administrator account: ${u}`);
  }
}

// Publish the dashboard.html committed in the repository whenever it changes.
// A file already in the version history (same SHA-256) is never re-published, so a
// rollback done in the admin console survives restarts and redeploys.
{
  const seed = Bun.file(import.meta.dir + "/dashboard.html");
  if (await seed.exists()) {
    const content = await seed.text();
    const hash = new Bun.CryptoHasher("sha256").update(content).digest("hex");
    const [known] = await db`SELECT id FROM app_dashboard_versions WHERE sha256 = ${hash} LIMIT 1`;
    if (!known) {
      await db.begin(async (tx) => {
        await tx`UPDATE app_dashboard_versions SET is_live = FALSE WHERE is_live`;
        await tx`INSERT INTO app_dashboard_versions (content, file_name, bytes, sha256, note, published_by, is_live)
                 VALUES (${content}, 'dashboard.html', ${Buffer.byteLength(content)}, ${hash}, 'Deployed from GitHub repository', 'system', TRUE)`;
      });
      await audit("system", "DASHBOARD_PUBLISHED", "dashboard.html", null, `sha256 ${hash.slice(0, 16)}…; deployed from repository`);
      console.log(`Published dashboard.html from repository (sha256 ${hash.slice(0, 12)})`);
    }
  }
}

// Break-glass: ADMIN_RESET_PASSWORD resets ADMIN_USERNAME's password (forced change at next
// sign-in). Each distinct value is applied once only, so restarts never undo the user's own
// password. Remove the variable after use.
{
  await db`CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TIMESTAMPTZ NOT NULL DEFAULT now())`;
  const u = (Bun.env.ADMIN_USERNAME || "").trim().toLowerCase();
  const p = Bun.env.ADMIN_RESET_PASSWORD || "";
  if (u && p) {
    const marker = new Bun.CryptoHasher("sha256").update(`${u}:${p}`).digest("hex");
    const [done] = await db`SELECT 1 FROM app_settings WHERE key = 'admin_reset_applied' AND value = ${marker}`;
    if (!done) {
      const hash = await Bun.password.hash(p, { algorithm: "argon2id" });
      const res = await db`UPDATE app_users SET password_hash = ${hash}, must_change = TRUE, active = TRUE, role = 'admin',
                           failed_attempts = 0, locked_until = NULL WHERE username = ${u} RETURNING id`;
      if (res.length) {
        await db`DELETE FROM app_sessions WHERE user_id = ${res[0].id}`;
        await db`INSERT INTO app_settings (key, value) VALUES ('admin_reset_applied', ${marker})
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`;
        await audit("system", "PASSWORD_RESET", u, null, "Break-glass reset from ADMIN_RESET_PASSWORD; sessions revoked; change required at next sign-in");
        console.log(`Break-glass password reset applied for ${u}`);
      }
    }
  }
}

const DUMMY_HASH = await Bun.password.hash("dummy-password-for-timing", { algorithm: "argon2id" });

// ---------------------------------------------------------------- helpers
type User = {
  id: number; username: string; full_name: string; role: "admin" | "viewer";
  active: boolean; must_change: boolean;
};

function esc(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}
function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] || "") + (parts.length > 1 ? parts[parts.length - 1][0] : parts[0]?.[1] || "")).toUpperCase();
}
function sha256(s: string): string {
  return new Bun.CryptoHasher("sha256").update(s).digest("hex");
}
function newToken(): string {
  const b = new Uint8Array(32); crypto.getRandomValues(b);
  return Buffer.from(b).toString("base64url");
}
function clientIp(req: Request, server: any): string {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return server?.requestIP?.(req)?.address || "unknown";
}
function fmt(d: any): string {
  if (!d) return "—";
  const dt = new Date(d);
  return dt.toLocaleString("en-GB", { timeZone: "Asia/Kuala_Lumpur", day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: false });
}
async function audit(actor: string | null, action: string, target: string | null, ip: string | null, detail: string | null = null) {
  await db`INSERT INTO audit_log (actor, action, target, ip, detail) VALUES (${actor}, ${action}, ${target}, ${ip}, ${detail})`;
}
function passwordProblem(p: string): string | null {
  if (p.length < 10) return "Password must be at least 10 characters.";
  if (p.length > 200) return "Password is too long.";
  if (!/[a-z]/.test(p) || !/[A-Z]/.test(p) || !/[0-9]/.test(p))
    return "Password must contain upper-case, lower-case and a number.";
  return null;
}
const USERNAME_RE = /^[a-z0-9][a-z0-9._@-]{2,63}$/;

const SEC_HEADERS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "same-origin",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cache-Control": "no-store",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'",
};
function html(body: string, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(body, { status, headers: { "Content-Type": "text/html; charset=utf-8", ...SEC_HEADERS, ...extra } });
}
function redirect(to: string, extra: Record<string, string> = {}): Response {
  return new Response(null, { status: 303, headers: { Location: to, ...SEC_HEADERS, ...extra } });
}
function sessionCookie(token: string, maxAge: number): string {
  return `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${SECURE_COOKIE ? "; Secure" : ""}`;
}
function readCookie(req: Request, name: string): string | null {
  const c = req.headers.get("cookie") || "";
  for (const part of c.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}
// CSRF defence (in addition to SameSite=Strict): POSTs must originate from this host.
function sameOrigin(req: Request): boolean {
  const host = req.headers.get("x-forwarded-host") || req.headers.get("host");
  const src = req.headers.get("origin") || req.headers.get("referer");
  if (!src || !host) return false;
  try { return new URL(src).host === host; } catch { return false; }
}

async function currentUser(req: Request): Promise<{ user: User; tokenHash: string } | null> {
  const tok = readCookie(req, COOKIE);
  if (!tok || tok.length > 100) return null;
  const th = sha256(tok);
  const rows = await db`
    SELECT u.id, u.username, u.full_name, u.role, u.active, u.must_change, s.last_seen_at
    FROM app_sessions s JOIN app_users u ON u.id = s.user_id
    WHERE s.token_hash = ${th} AND s.expires_at > now()
      AND s.last_seen_at > now() - make_interval(mins => ${IDLE_MINUTES})`;
  if (!rows.length || !rows[0].active) return null;
  if (Date.now() - new Date(rows[0].last_seen_at).getTime() > 60_000)
    await db`UPDATE app_sessions SET last_seen_at = now() WHERE token_hash = ${th}`;
  return { user: rows[0] as User, tokenHash: th };
}

const ipAttempts = new Map<string, number[]>();
function ipLimited(ip: string): boolean {
  const now = Date.now();
  const arr = (ipAttempts.get(ip) || []).filter((t) => now - t < IP_WINDOW_MS);
  ipAttempts.set(ip, arr);
  return arr.length >= IP_MAX_ATTEMPTS;
}
function ipRecord(ip: string) {
  const arr = ipAttempts.get(ip) || []; arr.push(Date.now()); ipAttempts.set(ip, arr);
}

// ---------------------------------------------------------------- design system (mirrors dashboard tokens)
const BASE_CSS = `
:root{--red:#C0001D;--red-ink:#9E0018;--red-soft:#FCE8EB;--black:#0B0B0C;--ink:#18181B;--ink-2:#52525B;--ink-3:#71717A;--ink-4:#A1A1AA;--line:#E7E7EA;--line-2:#F1F1F3;--bg:#F5F5F6;--card:#FFFFFF;--good:#15803D;--good-soft:#E8F5EC;--bad:#B42318;--r:14px}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--ink);font-family:Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;font-size:13px;-webkit-font-smoothing:antialiased}
button,select,input{font-family:inherit}
a{color:var(--red);text-decoration:none}a:hover{text-decoration:underline}
.num{font-variant-numeric:tabular-nums}
.topbar{background:var(--black);color:#fff;height:56px;display:flex;align-items:center;padding:0 28px;gap:18px;position:sticky;top:0;z-index:30}
.brand{font-weight:800;font-size:19px;color:#fff;display:flex;align-items:center;gap:10px}
.brand .mark{width:28px;height:28px;border-radius:7px;background:var(--red);display:grid;place-items:center;font-size:13px}
.brand sup{font-size:9px;font-weight:600;opacity:.7}
.topbar .divider{width:1px;height:22px;background:#2E2E33}
.topbar .app{font-weight:500;color:#D4D4D8}
.topbar nav{display:flex;gap:4px;margin-left:18px}
.topbar nav a{color:#A1A1AA;font-weight:600;padding:7px 12px;border-radius:8px;text-decoration:none}
.topbar nav a:hover{color:#fff;background:#1C1C1F}
.topbar nav a.on{color:#fff;background:#27272A}
.topbar .right{margin-left:auto;display:flex;align-items:center;gap:16px;color:#A1A1AA}
.f{display:flex;flex-direction:column;gap:5px}
.f label{font-size:10.5px;font-weight:600;color:var(--ink-3);text-transform:uppercase;letter-spacing:.6px}
.f input,.f select{appearance:none;border:1px solid var(--line);background:#fff;padding:10px 12px;border-radius:9px;font-size:13.5px;color:var(--ink);width:100%}
.f select{background:#fff url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='10' height='6'%3E%3Cpath d='M1 1l4 4 4-4' stroke='%2371717A' stroke-width='1.5' fill='none'/%3E%3C/svg%3E") no-repeat right 11px center;padding-right:30px;cursor:pointer}
.f input:focus,.f select:focus{outline:2px solid var(--red);outline-offset:1px;border-color:transparent}
.f .help{font-size:11.5px;color:var(--ink-3)}
.btn{border:0;background:var(--red);color:#fff;font-weight:700;font-size:13px;padding:10px 16px;border-radius:9px;cursor:pointer;display:inline-flex;align-items:center;gap:8px;justify-content:center}
.btn:hover{background:var(--red-ink)}
.btn:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
.btn.dark{background:var(--black)}.btn.dark:hover{background:#27272A}
.btn.line{background:#fff;color:var(--ink);border:1px solid var(--line)}.btn.line:hover{background:var(--line-2)}
.btn.sm{padding:6px 10px;font-size:12px;border-radius:7px}
.btn-ghost{border:0;background:none;color:var(--red);font-weight:600;cursor:pointer;padding:6px 4px;font-size:12px}
.card{background:#fff;border:1px solid var(--line);border-radius:var(--r);display:flex;flex-direction:column;min-width:0}
.card-h{display:flex;align-items:flex-start;gap:12px;padding:16px 18px 6px}
.card-h h3{margin:0;font-size:15px;font-weight:700}
.card-h .sub{color:var(--ink-3);font-size:12px;margin-top:3px}
.card-h .tools{margin-left:auto;display:flex;gap:8px;align-items:center}
.card-b{padding:10px 18px 18px}
.card-f{border-top:1px solid var(--line-2);padding:10px 18px;color:var(--ink-2);font-size:12px;display:flex;gap:8px;align-items:flex-start;line-height:1.5}
.tag{flex:none;align-self:flex-start;background:var(--red-soft);color:var(--red-ink);font-weight:700;font-size:10px;letter-spacing:.6px;border-radius:5px;padding:2px 6px;text-transform:uppercase;display:inline-block}
.tag.dark{background:#27272A;color:#fff}.tag.grey{background:var(--line-2);color:var(--ink-2)}.tag.good{background:var(--good-soft);color:var(--good)}
.alert{border-radius:10px;padding:10px 12px;font-size:12.5px;line-height:1.45;display:flex;gap:8px;align-items:flex-start}
.alert.err{background:var(--red-soft);color:var(--red-ink);border:1px solid #F5C2CA}
.alert.ok{background:var(--good-soft);color:var(--good);border:1px solid #BFE3CB}
.chapter{display:flex;align-items:baseline;gap:14px;margin:22px 0 12px}
.chapter .no{font-size:12px;font-weight:800;color:#fff;background:var(--red);border-radius:7px;padding:3px 8px}
.chapter h2{margin:0;font-size:19px;letter-spacing:-.2px}
.chapter p{margin:0;color:var(--ink-3)}
table.t{width:100%;border-collapse:collapse;font-size:12.5px}
table.t th{text-align:left;font-size:10.5px;font-weight:600;color:var(--ink-3);text-transform:uppercase;letter-spacing:.6px;padding:9px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
table.t td{padding:10px;border-bottom:1px solid var(--line-2);vertical-align:middle}
table.t tr:last-child td{border-bottom:0}
table.t tr:hover td{background:#FAFAFB}
.who b{display:block;font-weight:600}.who small{color:var(--ink-3)}
.avatar{width:30px;height:30px;border-radius:50%;background:#27272A;color:#fff;display:grid;place-items:center;font-weight:600;font-size:11px;flex:none}
.usermenu{position:relative}
.usermenu>button{background:none;border:0;padding:0;display:flex;align-items:center;gap:10px;color:#D4D4D8;cursor:pointer;font-weight:500;font-size:13px}
.usermenu>button:focus-visible{outline:2px solid var(--red);outline-offset:3px;border-radius:20px}
.usermenu .um-name{max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.usermenu .menu{position:absolute;right:0;top:calc(100% + 10px);background:#fff;color:var(--ink);border:1px solid var(--line);border-radius:12px;box-shadow:0 12px 32px rgba(0,0,0,.16);min-width:230px;padding:6px;display:none;z-index:60}
.usermenu.open .menu{display:block}
.usermenu .menu .hd{padding:10px 10px 8px;border-bottom:1px solid var(--line-2);margin-bottom:4px}
.usermenu .menu .hd b{display:block;font-size:13px}.usermenu .menu .hd small{color:var(--ink-3)}
.usermenu .menu a,.usermenu .menu button{display:block;width:100%;text-align:left;background:none;border:0;padding:9px 10px;border-radius:8px;color:var(--ink);font-size:13px;font-weight:500;cursor:pointer;text-decoration:none}
.usermenu .menu a:hover,.usermenu .menu button:hover{background:var(--red-soft);color:var(--red-ink)}
.usermenu .menu form{margin:0}
.pw{position:relative}.pw input{padding-right:64px}
.pw button{position:absolute;right:6px;top:50%;transform:translateY(-50%);border:0;background:none;color:var(--ink-3);font-size:11.5px;font-weight:600;cursor:pointer;padding:6px 8px;border-radius:6px}
.pw button:hover{color:var(--ink);background:var(--line-2)}
.footnote{color:var(--ink-4);font-size:11px;text-align:center;padding:24px 0}
@media (max-width:720px){.topbar{padding:0 16px;gap:10px}.topbar .app,.topbar .divider,.usermenu .um-name{display:none}.topbar nav{margin-left:0}.topbar nav a{padding:7px 8px}}
`;

const FONT_LINKS = `<link rel="preconnect" href="https://fonts.googleapis.com"><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">`;

const MENU_JS = `<script>
(function(){var m=document.querySelector('.usermenu');if(!m)return;var b=m.querySelector('button');
b.addEventListener('click',function(e){e.stopPropagation();var o=m.classList.toggle('open');b.setAttribute('aria-expanded',o)});
document.addEventListener('click',function(e){if(!m.contains(e.target)){m.classList.remove('open');b.setAttribute('aria-expanded','false')}});
document.addEventListener('keydown',function(e){if(e.key==='Escape'){m.classList.remove('open');b.setAttribute('aria-expanded','false')}});})();
</script>`;

function userMenu(u: User): string {
  return `<div class="usermenu"><button type="button" aria-haspopup="true" aria-expanded="false"><span class="um-name">${esc(u.full_name)}</span><span class="avatar">${esc(initials(u.full_name))}</span></button>
<div class="menu" role="menu"><div class="hd"><b>${esc(u.full_name)}</b><small>${esc(u.username)} · ${u.role === "admin" ? "Administrator" : "Viewer"}</small></div>
<a href="/">Dashboard</a>${u.role === "admin" ? `<a href="/admin">User access</a><a href="/admin/audit">Audit trail</a>` : ""}<a href="/account/password">Change password</a>
<form method="post" action="/logout"><button type="submit">Sign out</button></form></div></div>`;
}

function topbar(u: User | null, active: string): string {
  const nav = u ? `<nav><a href="/" class="${active === "dash" ? "on" : ""}">Dashboard</a>${u.role === "admin" ? `<a href="/admin" class="${active === "users" ? "on" : ""}">User access</a><a href="/admin/audit" class="${active === "audit" ? "on" : ""}">Audit trail</a>` : ""}</nav>` : "<nav></nav>";
  return `<header class="topbar"><div class="brand"><span class="mark">E</span>ELK-DESA<sup>®</sup></div><span class="divider"></span><span class="app">Business Command Centre</span>${nav}<div class="right">${u ? userMenu(u) : ""}</div></header>`;
}

function page(title: string, body: string, extraCss = ""): string {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${esc(title)}</title>${FONT_LINKS}<style>${BASE_CSS}${extraCss}</style></head><body>${body}${MENU_JS}</body></html>`;
}

// ---------------------------------------------------------------- login page
const LOGIN_CSS = `
body{min-height:100vh}
.auth{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,1fr);min-height:100vh}
.auth-side{background:var(--black);color:#fff;padding:36px 48px;display:flex;flex-direction:column;position:relative;overflow:hidden}
.auth-side::after{content:"";position:absolute;right:-120px;bottom:-120px;width:420px;height:420px;border-radius:50%;border:1px solid #232327;box-shadow:0 0 0 60px rgba(192,0,29,.05),0 0 0 120px rgba(192,0,29,.035)}
.auth-side .brand{font-size:21px}
.auth-side .hero{margin:auto 0;max-width:470px;position:relative;z-index:1}
.auth-side .eyebrow{display:inline-flex;align-items:center;gap:8px;color:#D4D4D8;font-weight:600;font-size:11px;letter-spacing:.8px;text-transform:uppercase;margin-bottom:16px}
.auth-side .eyebrow i{width:7px;height:7px;border-radius:50%;background:#22C55E;box-shadow:0 0 0 3px rgba(34,197,94,.18)}
.auth-side h1{font-size:34px;line-height:1.15;letter-spacing:-.6px;margin:0 0 14px;font-weight:800}
.auth-side h1 em{font-style:normal;color:#FF4D63}
.auth-side p{color:#A1A1AA;font-size:14px;line-height:1.6;margin:0}
.auth-side .pills{display:flex;gap:8px;flex-wrap:wrap;margin-top:26px}
.auth-side .pills span{border:1px solid #2E2E33;color:#D4D4D8;border-radius:999px;padding:6px 11px;font-size:12px;font-weight:500}
.auth-side .legal{color:#71717A;font-size:11.5px;position:relative;z-index:1}
.auth-main{display:flex;align-items:center;justify-content:center;padding:40px 24px}
.auth-card{width:100%;max-width:400px}
.auth-card .card-b{padding:28px}
.auth-card h2{margin:0 0 4px;font-size:22px;letter-spacing:-.3px}
.auth-card .lead{color:var(--ink-3);margin:0 0 22px;font-size:13px}
.auth-card form{display:flex;flex-direction:column;gap:14px}
.auth-card .btn{width:100%;padding:12px 16px;font-size:14px;margin-top:4px}
.notice{margin-top:18px;padding-top:16px;border-top:1px solid var(--line-2);display:flex;gap:10px;color:var(--ink-3);font-size:11.5px;line-height:1.5}
@media (max-width:900px){.auth{grid-template-columns:1fr}.auth-side{padding:24px 20px;min-height:auto}.auth-side .hero{margin:28px 0 8px}.auth-side h1{font-size:26px}.auth-side .pills,.auth-side .legal{display:none}.auth-main{padding:24px 16px 40px;align-items:flex-start}}
`;

const PW_TOGGLE_JS = `<script>document.querySelectorAll('.pw button').forEach(function(b){b.addEventListener('click',function(){var i=b.parentNode.querySelector('input');var s=i.type==='password';i.type=s?'text':'password';b.textContent=s?'Hide':'Show';b.setAttribute('aria-pressed',s)})});</script>`;

function loginPage(opts: { error?: string; info?: string; username?: string; next?: string }): string {
  const body = `<div class="auth">
  <aside class="auth-side">
    <div class="brand"><span class="mark">E</span>ELK-DESA<sup>®</sup></div>
    <div class="hero">
      <div class="eyebrow"><i></i>Business Command Centre</div>
      <h1>NPL projection &amp; <em>portfolio quality</em>, in one view.</h1>
      <p>Month-end NPL projection, roll-rate movement and collections performance across EDH, EDB, EDD and EDS — restricted to authorised personnel.</p>
      <div class="pills"><span>NPL ratio trend</span><span>Bucket roll-rates</span><span>Entity &amp; team drill-down</span></div>
    </div>
    <div class="legal">© ${new Date().getFullYear()} ELK-DESA. Confidential — internal use only.</div>
  </aside>
  <main class="auth-main">
    <div class="auth-card">
      <div class="card"><div class="card-b">
        <h2>Sign in</h2>
        <p class="lead">Use the credentials issued by your administrator.</p>
        ${opts.error ? `<div class="alert err" role="alert" style="margin-bottom:14px">${esc(opts.error)}</div>` : ""}
        ${opts.info ? `<div class="alert ok" role="status" style="margin-bottom:14px">${esc(opts.info)}</div>` : ""}
        <form method="post" action="/login" autocomplete="on">
          <input type="hidden" name="next" value="${esc(opts.next || "/")}">
          <div class="f"><label for="u">Username</label><input id="u" name="username" autocomplete="username" autocapitalize="none" spellcheck="false" required maxlength="64" value="${esc(opts.username || "")}" ${opts.username ? "" : "autofocus"}></div>
          <div class="f"><label for="p">Password</label><div class="pw"><input id="p" name="password" type="password" autocomplete="current-password" required maxlength="200" ${opts.username ? "autofocus" : ""}><button type="button" aria-pressed="false" aria-label="Show password">Show</button></div></div>
          <button class="btn" type="submit">Sign in</button>
        </form>
        <div class="notice"><span class="tag">Notice</span><span>Access is monitored and recorded. Accounts lock for ${LOCK_MINUTES} minutes after ${MAX_FAILED} failed attempts. Contact your administrator to request or reset access.</span></div>
      </div></div>
    </div>
  </main>
</div>${PW_TOGGLE_JS}`;
  return page("Sign in · ELK-DESA", body, LOGIN_CSS);
}

// ---------------------------------------------------------------- change password page
function changePasswordPage(u: User, opts: { error?: string; forced?: boolean }): string {
  const body = `${topbar(u.must_change ? null : u, "")}
<div class="auth-main" style="min-height:calc(100vh - 56px)"><div class="auth-card"><div class="card"><div class="card-b">
  <h2>${opts.forced ? "Set a new password" : "Change password"}</h2>
  <p class="lead">${opts.forced ? "Your password was issued by an administrator. Set a personal password to continue." : `Signed in as <b>${esc(u.username)}</b>.`}</p>
  ${opts.error ? `<div class="alert err" role="alert" style="margin-bottom:14px">${esc(opts.error)}</div>` : ""}
  <form method="post" action="/account/password">
    <div class="f"><label for="c">Current password</label><div class="pw"><input id="c" name="current" type="password" autocomplete="current-password" required autofocus><button type="button" aria-label="Show password">Show</button></div></div>
    <div class="f"><label for="n1">New password</label><div class="pw"><input id="n1" name="new1" type="password" autocomplete="new-password" required minlength="10" maxlength="200"><button type="button" aria-label="Show password">Show</button></div><span class="help">At least 10 characters, with upper-case, lower-case and a number.</span></div>
    <div class="f"><label for="n2">Confirm new password</label><div class="pw"><input id="n2" name="new2" type="password" autocomplete="new-password" required minlength="10" maxlength="200"><button type="button" aria-label="Show password">Show</button></div></div>
    <button class="btn" type="submit">Update password</button>
  </form>
  ${opts.forced ? `<form method="post" action="/logout" style="margin-top:10px"><button class="btn line" style="width:100%" type="submit">Sign out</button></form>` : `<p style="margin:14px 0 0;text-align:center"><a href="/">← Back to dashboard</a></p>`}
</div></div></div></div>${PW_TOGGLE_JS}`;
  return page("Password · ELK-DESA", body, LOGIN_CSS + "body{min-height:auto}");
}

// ---------------------------------------------------------------- admin pages
const ADMIN_CSS = `
main{padding:22px 28px 48px;max-width:1400px;margin:0 auto}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:16px;margin-top:6px}
.kpi{background:#fff;border:1px solid var(--line);border-radius:var(--r);padding:16px 18px}
.kpi .l{font-size:10.5px;font-weight:600;color:var(--ink-3);text-transform:uppercase;letter-spacing:.6px}
.kpi .v{font-size:26px;font-weight:800;letter-spacing:-.5px;margin-top:6px}
.kpi .s{color:var(--ink-3);font-size:12px;margin-top:2px}
.grid2{display:grid;grid-template-columns:minmax(0,380px) minmax(0,1fr);gap:16px;align-items:start}
.create form{display:flex;flex-direction:column;gap:12px}
.row2{display:grid;grid-template-columns:1fr 1fr;gap:10px}
.genrow{display:flex;gap:8px}.genrow .pw{flex:1}
.acts{display:flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.acts form{margin:0}
.tablewrap{overflow-x:auto}
.toolbar{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap}
.toolbar .f input{min-width:220px}
dialog{border:1px solid var(--line);border-radius:var(--r);padding:0;width:min(420px,calc(100vw - 32px));box-shadow:0 24px 60px rgba(0,0,0,.25)}
dialog::backdrop{background:rgba(11,11,12,.55)}
dialog .card-b{display:flex;flex-direction:column;gap:12px;padding:20px}
dialog h3{margin:0;font-size:16px}
.status{display:inline-flex;align-items:center;gap:6px;font-weight:600;font-size:12px}
.status i{width:7px;height:7px;border-radius:50%}
.status.on i{background:#22C55E}.status.off i{background:var(--ink-4)}.status.lock i{background:var(--red)}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
@media (max-width:1100px){.grid2{grid-template-columns:1fr}.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:720px){main{padding:16px 16px 40px}.row2{grid-template-columns:1fr}}
`;

const MSGS: Record<string, [string, string]> = {
  created: ["ok", "User access created. Share the temporary password through a secure channel; the user must change it on first sign-in."],
  reset: ["ok", "Temporary password set. All of the user's sessions were signed out."],
  disabled: ["ok", "Access disabled and active sessions revoked."],
  enabled: ["ok", "Access re-enabled."],
  role: ["ok", "Role updated."],
  deleted: ["ok", "User deleted."],
  unlocked: ["ok", "Account unlocked."],
  revoked: ["ok", "Sessions revoked."],
  exists: ["err", "That username is already in use."],
  badname: ["err", "Username must be 3–64 characters: lower-case letters, numbers, dot, dash, underscore or @."],
  badfull: ["err", "Full name is required (max 100 characters)."],
  self: ["err", "You cannot perform that action on your own account. Ask another administrator."],
  lastadmin: ["err", "At least one active administrator must remain."],
  notfound: ["err", "User not found."],
  published: ["ok", "Dashboard published. All users now see the new version."],
  restored: ["ok", "Dashboard version restored as live."],
  badfile: ["err", "Upload a non-empty .html file (max 15 MB)."],
};

const GEN_JS = `<script>
function genPw(){var U='ABCDEFGHJKLMNPQRSTUVWXYZ',L='abcdefghijkmnopqrstuvwxyz',D='23456789',S='!@#$%*?-',A=U+L+D+S;var r=new Uint32Array(16);crypto.getRandomValues(r);
var p=[U[r[0]%U.length],L[r[1]%L.length],D[r[2]%D.length],S[r[3]%S.length]];for(var i=4;i<14;i++)p.push(A[r[i]%A.length]);
for(var j=p.length-1;j>0;j--){var k=r[j%16]%(j+1);var t=p[j];p[j]=p[k];p[k]=t}return p.join('')}
document.querySelectorAll('[data-gen]').forEach(function(b){b.addEventListener('click',function(){var i=document.getElementById(b.dataset.gen);i.value=genPw();i.type='text';var t=i.parentNode.querySelector('.pw button');if(t)t.textContent='Hide';i.select()})});
document.querySelectorAll('[data-confirm]').forEach(function(f){f.addEventListener('submit',function(e){if(!confirm(f.dataset.confirm))e.preventDefault()})});
var dlg=document.getElementById('resetDlg');
document.querySelectorAll('[data-reset]').forEach(function(b){b.addEventListener('click',function(){dlg.querySelector('form').action='/admin/users/'+b.dataset.reset+'/reset';dlg.querySelector('#rName').textContent=b.dataset.name;dlg.querySelector('#rp').value='';dlg.showModal()})});
document.querySelectorAll('[data-close]').forEach(function(b){b.addEventListener('click',function(){dlg.close()})});
var q=document.getElementById('q');if(q)q.addEventListener('input',function(){var v=q.value.toLowerCase();document.querySelectorAll('#users tbody tr').forEach(function(tr){tr.style.display=tr.textContent.toLowerCase().indexOf(v)>-1?'':'none'})});
</script>`;

async function adminPage(me: User, msg: string | null, form: { username?: string; full_name?: string; role?: string; error?: string } = {}): Promise<string> {
  const users = await db`
    SELECT u.*, (SELECT count(*)::int FROM app_sessions s WHERE s.user_id = u.id AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(mins => ${IDLE_MINUTES})) AS live
    FROM app_users u ORDER BY u.role, lower(u.full_name)`;
  const total = users.length;
  const active = users.filter((u: any) => u.active).length;
  const admins = users.filter((u: any) => u.role === "admin" && u.active).length;
  const [{ n: logins }] = await db`SELECT count(*)::int AS n FROM audit_log WHERE action = 'LOGIN_SUCCESS' AND at > now() - interval '30 days'`;
  const [{ n: fails }] = await db`SELECT count(*)::int AS n FROM audit_log WHERE action IN ('LOGIN_FAILED','LOGIN_LOCKED') AND at > now() - interval '30 days'`;

  const versions = await db`SELECT id, file_name, bytes, sha256, note, published_at, published_by, is_live FROM app_dashboard_versions ORDER BY id DESC LIMIT 10`;
  const m = msg && MSGS[msg];
  const alert = form.error ? `<div class="alert err" role="alert">${esc(form.error)}</div>` : m ? `<div class="alert ${m[0]}" role="${m[0] === "err" ? "alert" : "status"}">${esc(m[1])}</div>` : "";

  const rows = users.map((u: any) => {
    const locked = u.locked_until && new Date(u.locked_until) > new Date();
    const status = !u.active ? `<span class="status off"><i></i>Disabled</span>` : locked ? `<span class="status lock"><i></i>Locked</span>` : `<span class="status on"><i></i>Active</span>`;
    const isMe = u.id === me.id;
    const acts = isMe ? `<span class="hint" style="color:var(--ink-3);font-size:11.5px">This is you · <a href="/account/password">change password</a></span>` : `
      <button class="btn sm line" type="button" data-reset="${u.id}" data-name="${esc(u.full_name)} (${esc(u.username)})">Reset password</button>
      ${locked ? `<form method="post" action="/admin/users/${u.id}/unlock"><button class="btn sm line" type="submit">Unlock</button></form>` : ""}
      <form method="post" action="/admin/users/${u.id}/role"><input type="hidden" name="role" value="${u.role === "admin" ? "viewer" : "admin"}"><button class="btn sm line" type="submit">${u.role === "admin" ? "Make viewer" : "Make admin"}</button></form>
      ${u.live ? `<form method="post" action="/admin/users/${u.id}/revoke"><button class="btn sm line" type="submit">Sign out</button></form>` : ""}
      <form method="post" action="/admin/users/${u.id}/${u.active ? "disable" : "enable"}"><button class="btn sm ${u.active ? "line" : "dark"}" type="submit">${u.active ? "Disable" : "Enable"}</button></form>
      <form method="post" action="/admin/users/${u.id}/delete" data-confirm="Permanently delete ${esc(u.username)}? Audit history is retained."><button class="btn sm" type="submit">Delete</button></form>`;
    return `<tr>
      <td class="who"><div style="display:flex;gap:10px;align-items:center"><span class="avatar" style="background:${u.role === "admin" ? "var(--red)" : "#27272A"}">${esc(initials(u.full_name))}</span><div><b>${esc(u.full_name)}</b><small>${esc(u.username)}</small></div></div></td>
      <td>${u.role === "admin" ? `<span class="tag">Admin</span>` : `<span class="tag grey">Viewer</span>`}</td>
      <td>${status}${u.must_change && u.active ? `<div style="color:var(--ink-3);font-size:11px;margin-top:3px">Pending first sign-in</div>` : ""}</td>
      <td class="num">${fmt(u.last_login_at)}${u.live ? ` <span class="tag good" style="margin-left:4px">Online</span>` : ""}</td>
      <td class="num">${fmt(u.created_at)}<div style="color:var(--ink-3);font-size:11px">by ${esc(u.created_by || "—")}</div></td>
      <td><div class="acts">${acts}</div></td></tr>`;
  }).join("");

  const body = `${topbar(me, "users")}
<main>
  <div class="chapter"><span class="no">A</span><h2>User access</h2><p>Provision, review and revoke access to the Business Command Centre.</p></div>
  <div class="kpis">
    <div class="kpi"><div class="l">Users</div><div class="v num">${total}</div><div class="s">${active} active · ${total - active} disabled</div></div>
    <div class="kpi"><div class="l">Administrators</div><div class="v num">${admins}</div><div class="s">Active admin accounts</div></div>
    <div class="kpi"><div class="l">Sign-ins, 30 days</div><div class="v num">${logins}</div><div class="s">Successful authentications</div></div>
    <div class="kpi"><div class="l">Failed attempts, 30 days</div><div class="v num" style="color:${fails ? "var(--bad)" : "inherit"}">${fails}</div><div class="s"><a href="/admin/audit?f=fail">Review in audit trail →</a></div></div>
  </div>
  ${alert ? `<div style="margin-top:16px">${alert}</div>` : ""}
  <div class="chapter"><span class="no">1</span><h2>Grant access</h2><p>New users must change the temporary password at first sign-in.</p></div>
  <div class="grid2">
    <div class="card create"><div class="card-h"><div><h3>Create user</h3><div class="sub">Least privilege: grant Admin only where required.</div></div></div>
      <div class="card-b"><form method="post" action="/admin/users" autocomplete="off">
        <div class="f"><label for="fn">Full name</label><input id="fn" name="full_name" required maxlength="100" value="${esc(form.full_name || "")}"></div>
        <div class="f"><label for="un">Username</label><input id="un" name="username" required maxlength="64" autocapitalize="none" spellcheck="false" placeholder="e.g. j.tan or j.tan@elk-desa.com.my" value="${esc(form.username || "")}"></div>
        <div class="f"><label for="rl">Role</label><select id="rl" name="role"><option value="viewer" ${form.role !== "admin" ? "selected" : ""}>Viewer — dashboard only</option><option value="admin" ${form.role === "admin" ? "selected" : ""}>Admin — dashboard + user management</option></select></div>
        <div class="f"><label for="np">Temporary password</label><div class="genrow"><div class="pw"><input id="np" name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"><button type="button">Show</button></div><button class="btn line" type="button" data-gen="np">Generate</button></div><span class="help">Min. 10 characters with upper, lower and number.</span></div>
        <button class="btn" type="submit">Create access</button>
      </form></div>
      <div class="card-f"><span class="tag">Control</span><span>Every action on this page is written to the <a href="/admin/audit">audit trail</a> with actor, timestamp and source IP.</span></div>
    </div>
    <div class="card"><div class="card-h"><div><h3>Access register</h3><div class="sub">${total} account${total === 1 ? "" : "s"} · times in MYT (UTC+8)</div></div>
      <div class="tools"><div class="f"><input id="q" placeholder="Filter users…" aria-label="Filter users" style="padding:7px 11px;min-width:180px"></div></div></div>
      <div class="card-b tablewrap"><table class="t" id="users"><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th>Created</th><th style="text-align:right">Actions</th></tr></thead><tbody>${rows}</tbody></table></div>
    </div>
  </div>
  <div class="chapter" id="publish"><span class="no">2</span><h2>Dashboard content</h2><p>Publish a new month-end dashboard file. Previous versions are retained for rollback.</p></div>
  <div class="grid2">
    <div class="card create"><div class="card-h"><div><h3>Publish dashboard</h3><div class="sub">Upload the standalone dashboard <b>.html</b> file.</div></div></div>
      <div class="card-b"><form method="post" action="/admin/dashboard" enctype="multipart/form-data">
        <div class="f"><label for="df">HTML file</label><input id="df" name="file" type="file" accept=".html,.htm,text/html" required style="padding:8px"></div>
        <div class="f"><label for="dn">Version note</label><input id="dn" name="note" maxlength="200" placeholder="e.g. Nov 2026 month-end projection"></div>
        <button class="btn" type="submit">Publish to all users</button>
      </form></div>
      <div class="card-f"><span class="tag">Control</span><span>Each publication is recorded with its SHA-256 fingerprint, publisher and timestamp.</span></div>
    </div>
    <div class="card"><div class="card-h"><div><h3>Version history</h3><div class="sub">Latest 10 publications</div></div></div>
      <div class="card-b tablewrap"><table class="t"><thead><tr><th>Version</th><th>Note</th><th>Published</th><th>Size</th><th>SHA-256</th><th style="text-align:right">Status</th></tr></thead><tbody>${versions.map((v: any) => `<tr>
        <td class="num"><b>v${v.id}</b><div style="color:var(--ink-3);font-size:11px">${esc(v.file_name || "")}</div></td>
        <td>${esc(v.note || "—")}</td>
        <td class="num">${fmt(v.published_at)}<div style="color:var(--ink-3);font-size:11px">by ${esc(v.published_by || "—")}</div></td>
        <td class="num">${(v.bytes / 1024).toFixed(0)} KB</td>
        <td class="mono" title="${esc(v.sha256)}">${esc(v.sha256.slice(0, 12))}…</td>
        <td><div class="acts">${v.is_live ? `<span class="tag good">Live</span>` : `<form method="post" action="/admin/dashboard/${v.id}/restore" data-confirm="Make v${v.id} the live dashboard for all users?"><button class="btn sm line" type="submit">Restore</button></form>`}</div></td></tr>`).join("") || `<tr><td colspan="6" style="color:var(--ink-3);text-align:center;padding:24px">Nothing published yet.</td></tr>`}</tbody></table></div>
    </div>
  </div>
  <div class="footnote">Sessions expire after ${SESSION_HOURS} hours, or ${IDLE_MINUTES} minutes of inactivity.</div>
</main>
<dialog id="resetDlg"><form method="post" class="card-b">
  <h3>Reset password</h3><div style="color:var(--ink-3)">For <b id="rName" style="color:var(--ink)"></b>. The user will be signed out everywhere and must set a new password at next sign-in.</div>
  <div class="f"><label for="rp">Temporary password</label><div class="genrow"><div class="pw"><input id="rp" name="password" type="password" required minlength="10" maxlength="200" autocomplete="new-password"><button type="button">Show</button></div><button class="btn line" type="button" data-gen="rp">Generate</button></div></div>
  <div style="display:flex;gap:8px;justify-content:flex-end"><button class="btn line" type="button" data-close>Cancel</button><button class="btn" type="submit">Set password</button></div>
</form></dialog>
${PW_TOGGLE_JS}${GEN_JS}`;
  return page("User access · ELK-DESA", body, ADMIN_CSS);
}

const ACTION_LABEL: Record<string, string> = {
  LOGIN_SUCCESS: "Sign-in", LOGIN_FAILED: "Failed sign-in", LOGIN_LOCKED: "Account locked", LOGIN_BLOCKED_IP: "IP rate-limited", LOGIN_DISABLED: "Sign-in to disabled account",
  LOGOUT: "Sign-out", PASSWORD_CHANGED: "Password changed", PASSWORD_CHANGE_FAILED: "Password change failed",
  USER_CREATED: "User created", PASSWORD_RESET: "Password reset", USER_DISABLED: "User disabled", USER_ENABLED: "User enabled",
  ROLE_CHANGED: "Role changed", USER_DELETED: "User deleted", USER_UNLOCKED: "User unlocked", SESSIONS_REVOKED: "Sessions revoked", ADMIN_BOOTSTRAP: "Admin bootstrapped", AUDIT_EXPORTED: "Audit log exported", DASHBOARD_PUBLISHED: "Dashboard published", DASHBOARD_RESTORED: "Dashboard restored",
};

async function auditPage(me: User, filter: string): Promise<string> {
  const rows = filter === "fail"
    ? await db`SELECT * FROM audit_log WHERE action IN ('LOGIN_FAILED','LOGIN_LOCKED','LOGIN_BLOCKED_IP','LOGIN_DISABLED','PASSWORD_CHANGE_FAILED') ORDER BY id DESC LIMIT 500`
    : filter === "admin"
    ? await db`SELECT * FROM audit_log WHERE action NOT IN ('LOGIN_SUCCESS','LOGIN_FAILED','LOGOUT','LOGIN_LOCKED','LOGIN_BLOCKED_IP','LOGIN_DISABLED') ORDER BY id DESC LIMIT 500`
    : await db`SELECT * FROM audit_log ORDER BY id DESC LIMIT 500`;
  const bad = new Set(["LOGIN_FAILED", "LOGIN_LOCKED", "LOGIN_BLOCKED_IP", "LOGIN_DISABLED", "PASSWORD_CHANGE_FAILED", "USER_DELETED", "USER_DISABLED"]);
  const tr = rows.map((r: any) => `<tr><td class="num" style="white-space:nowrap">${fmt(r.at)}</td><td>${bad.has(r.action) ? `<span class="tag">${esc(ACTION_LABEL[r.action] || r.action)}</span>` : `<span class="tag grey">${esc(ACTION_LABEL[r.action] || r.action)}</span>`}</td><td>${esc(r.actor || "—")}</td><td>${esc(r.target || "—")}</td><td class="mono">${esc(r.ip || "—")}</td><td style="color:var(--ink-2)">${esc(r.detail || "")}</td></tr>`).join("");
  const tab = (k: string, l: string) => `<a class="btn sm ${filter === k ? "dark" : "line"}" href="/admin/audit${k ? `?f=${k}` : ""}" style="text-decoration:none">${l}</a>`;
  const body = `${topbar(me, "audit")}
<main>
  <div class="chapter"><span class="no">B</span><h2>Audit trail</h2><p>Immutable log of authentication and access-management events (latest 500 shown).</p></div>
  <div class="card"><div class="card-h"><div><h3>Events</h3><div class="sub">Times in MYT (UTC+8). Export provides the complete log.</div></div>
    <div class="tools">${tab("", "All")}${tab("fail", "Exceptions")}${tab("admin", "Access changes")}<a class="btn sm" href="/admin/audit.csv" style="text-decoration:none">Export CSV</a></div></div>
    <div class="card-b tablewrap"><table class="t"><thead><tr><th>Timestamp</th><th>Event</th><th>Actor</th><th>Target</th><th>Source IP</th><th>Detail</th></tr></thead><tbody>${tr || `<tr><td colspan="6" style="color:var(--ink-3);text-align:center;padding:24px">No events.</td></tr>`}</tbody></table></div>
  </div>
</main>`;
  return page("Audit trail · ELK-DESA", body, ADMIN_CSS);
}

// ---------------------------------------------------------------- dashboard store
let dashCache: { id: number; html: string } | null = null;
async function liveDashboard(): Promise<{ id: number; html: string } | null> {
  const [r] = await db`SELECT id FROM app_dashboard_versions WHERE is_live ORDER BY id DESC LIMIT 1`;
  if (!r) return (dashCache = null);
  if (dashCache?.id === r.id) return dashCache;
  const [c] = await db`SELECT content FROM app_dashboard_versions WHERE id = ${r.id}`;
  return (dashCache = { id: r.id, html: c.content });
}
const MAX_DASH_BYTES = 15 * 1024 * 1024;

// ---------------------------------------------------------------- dashboard injection
// Inherit the host top bar's text colour so the menu reads on both dark and light top bars.
const DASH_INJECT_CSS = `<style>${BASE_CSS.split("\n").filter((l) => /usermenu|^\.topbar nav a/.test(l)).join("\n")}
.topbar .usermenu>button{color:inherit}.topbar .usermenu .um-name{font-weight:600}</style>`;
function dashboardFor(u: User, DASHBOARD_HTML: string): string {
  const tpl = (x: string) => esc(x).replace(/`/g, "&#96;").replace(/\$/g, "&#36;");
  let out = DASHBOARD_HTML.replace(/<span class="avatar">[^<]*<\/span>/, userMenu(u))
    .replace(`<span class="av">CO</span><div class="txt"><b>Collections Office</b>`,
      `<span class="av">${tpl(initials(u.full_name))}</span><div class="txt"><b>${tpl(u.full_name)}</b>`);
  if (u.role === "admin") out = out.replace(/<nav><\/nav>/, `<nav><a href="/" class="on">Dashboard</a><a href="/admin">User access</a><a href="/admin/audit">Audit trail</a></nav>`);
  out = out.replace("</head>", `${DASH_INJECT_CSS}</head>`).replace(/<\/body>(?![\s\S]*<\/body>)/, `${MENU_JS}</body>`);
  return out;
}

// ---------------------------------------------------------------- handlers
async function startSession(userId: number, ip: string, ua: string): Promise<string> {
  const tok = newToken();
  await db`INSERT INTO app_sessions (token_hash, user_id, expires_at, ip, user_agent)
           VALUES (${sha256(tok)}, ${userId}, now() + make_interval(hours => ${SESSION_HOURS}), ${ip}, ${ua.slice(0, 300)})`;
  await db`DELETE FROM app_sessions WHERE expires_at < now() OR last_seen_at < now() - make_interval(mins => ${IDLE_MINUTES})`;
  return tok;
}

function safeNext(n: string | null): string {
  return n && n.startsWith("/") && !n.startsWith("//") && !n.startsWith("/\\") ? n : "/";
}

async function handleLogin(req: Request, ip: string): Promise<Response> {
  const fd = await req.formData();
  const username = String(fd.get("username") || "").trim().toLowerCase().slice(0, 64);
  const password = String(fd.get("password") || "").slice(0, 200);
  const next = safeNext(String(fd.get("next") || "/"));
  const generic = "Invalid username or password.";

  if (ipLimited(ip)) {
    await audit(username || null, "LOGIN_BLOCKED_IP", username || null, ip, "Too many attempts from this IP");
    return html(loginPage({ error: "Too many sign-in attempts. Please wait 15 minutes and try again.", username, next }), 429);
  }
  ipRecord(ip);

  const [u] = await db`SELECT * FROM app_users WHERE username = ${username}`;
  if (!u) {
    await Bun.password.verify(password, DUMMY_HASH);
    await audit(username || null, "LOGIN_FAILED", username || null, ip, "Unknown username");
    return html(loginPage({ error: generic, username, next }), 401);
  }
  if (u.locked_until && new Date(u.locked_until) > new Date()) {
    await audit(username, "LOGIN_LOCKED", username, ip, "Attempt while account locked");
    return html(loginPage({ error: `Account temporarily locked after repeated failed attempts. Try again later or contact your administrator.`, username, next }), 423);
  }
  const ok = await Bun.password.verify(password, u.password_hash);
  if (!ok) {
    const attempts = u.failed_attempts + 1;
    if (attempts >= MAX_FAILED) {
      await db`UPDATE app_users SET failed_attempts = 0, locked_until = now() + make_interval(mins => ${LOCK_MINUTES}) WHERE id = ${u.id}`;
      await audit(username, "LOGIN_LOCKED", username, ip, `Locked for ${LOCK_MINUTES} min after ${MAX_FAILED} failed attempts`);
    } else {
      await db`UPDATE app_users SET failed_attempts = ${attempts} WHERE id = ${u.id}`;
      await audit(username, "LOGIN_FAILED", username, ip, `Wrong password (${attempts}/${MAX_FAILED})`);
    }
    return html(loginPage({ error: generic, username, next }), 401);
  }
  if (!u.active) {
    await audit(username, "LOGIN_DISABLED", username, ip, "Correct credentials, account disabled");
    return html(loginPage({ error: "This account has been disabled. Contact your administrator.", username, next }), 403);
  }
  await db`UPDATE app_users SET failed_attempts = 0, locked_until = NULL, last_login_at = now() WHERE id = ${u.id}`;
  const tok = await startSession(u.id, ip, req.headers.get("user-agent") || "");
  await audit(username, "LOGIN_SUCCESS", username, ip, null);
  return redirect(u.must_change ? "/account/password" : next, { "Set-Cookie": sessionCookie(tok, SESSION_HOURS * 3600) });
}

async function handleChangePassword(req: Request, me: User, ip: string): Promise<Response> {
  const fd = await req.formData();
  const cur = String(fd.get("current") || ""), n1 = String(fd.get("new1") || ""), n2 = String(fd.get("new2") || "");
  const [row] = await db`SELECT password_hash FROM app_users WHERE id = ${me.id}`;
  const fail = async (e: string) => {
    await audit(me.username, "PASSWORD_CHANGE_FAILED", me.username, ip, e);
    return html(changePasswordPage(me, { error: e, forced: me.must_change }), 400);
  };
  if (!(await Bun.password.verify(cur, row.password_hash))) return fail("Current password is incorrect.");
  if (n1 !== n2) return fail("New passwords do not match.");
  const prob = passwordProblem(n1); if (prob) return fail(prob);
  if (n1 === cur) return fail("New password must differ from the current password.");
  const hash = await Bun.password.hash(n1, { algorithm: "argon2id" });
  await db`UPDATE app_users SET password_hash = ${hash}, must_change = FALSE, password_changed_at = now() WHERE id = ${me.id}`;
  // Rotate: sign out every session, then issue a fresh one.
  await db`DELETE FROM app_sessions WHERE user_id = ${me.id}`;
  const tok = await startSession(me.id, ip, req.headers.get("user-agent") || "");
  await audit(me.username, "PASSWORD_CHANGED", me.username, ip, "Self-service; other sessions revoked");
  return redirect("/", { "Set-Cookie": sessionCookie(tok, SESSION_HOURS * 3600) });
}

async function otherActiveAdmins(excludeId: number): Promise<number> {
  const [{ n }] = await db`SELECT count(*)::int AS n FROM app_users WHERE role = 'admin' AND active AND id <> ${excludeId}`;
  return n;
}

async function handleAdminPost(req: Request, me: User, ip: string, path: string): Promise<Response> {
  if (path === "/admin/users") {
    const fd = await req.formData();
    const full_name = String(fd.get("full_name") || "").trim();
    const username = String(fd.get("username") || "").trim().toLowerCase();
    const role = fd.get("role") === "admin" ? "admin" : "viewer";
    const password = String(fd.get("password") || "");
    const back = (error: string, status = 400) => adminPage(me, null, { full_name, username, role, error }).then((b) => html(b, status));
    if (!full_name || full_name.length > 100) return back(MSGS.badfull[1]);
    if (!USERNAME_RE.test(username)) return back(MSGS.badname[1]);
    const prob = passwordProblem(password); if (prob) return back(prob);
    const [exists] = await db`SELECT 1 FROM app_users WHERE username = ${username}`;
    if (exists) return back(MSGS.exists[1], 409);
    const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
    await db`INSERT INTO app_users (username, full_name, role, password_hash, must_change, created_by) VALUES (${username}, ${full_name}, ${role}, ${hash}, TRUE, ${me.username})`;
    await audit(me.username, "USER_CREATED", username, ip, `Role: ${role}; name: ${full_name}`);
    return redirect("/admin?m=created");
  }
  if (path === "/admin/dashboard") {
    const fd = await req.formData();
    const f = fd.get("file");
    if (!(f instanceof Blob) || f.size === 0 || f.size > MAX_DASH_BYTES) return redirect("/admin?m=badfile#publish");
    const content = await f.text();
    const name = ((f as File).name || "dashboard.html").slice(0, 200);
    if (!/<html[\s>]/i.test(content) || !/\.html?$/i.test(name)) return redirect("/admin?m=badfile#publish");
    const note = String(fd.get("note") || "").trim().slice(0, 200) || null;
    const hash = sha256(content);
    await db.begin(async (tx) => {
      await tx`UPDATE app_dashboard_versions SET is_live = FALSE WHERE is_live`;
      await tx`INSERT INTO app_dashboard_versions (content, file_name, bytes, sha256, note, published_by, is_live)
               VALUES (${content}, ${name}, ${Buffer.byteLength(content)}, ${hash}, ${note}, ${me.username}, TRUE)`;
    });
    await audit(me.username, "DASHBOARD_PUBLISHED", name, ip, `sha256 ${hash.slice(0, 16)}…; ${note || "no note"}`);
    return redirect("/admin?m=published#publish");
  }
  const rv = path.match(/^\/admin\/dashboard\/(\d+)\/restore$/);
  if (rv) {
    const id = Number(rv[1]);
    const [v] = await db`SELECT id, file_name FROM app_dashboard_versions WHERE id = ${id}`;
    if (!v) return redirect("/admin?m=notfound");
    await db.begin(async (tx) => {
      await tx`UPDATE app_dashboard_versions SET is_live = FALSE WHERE is_live`;
      await tx`UPDATE app_dashboard_versions SET is_live = TRUE WHERE id = ${id}`;
    });
    await audit(me.username, "DASHBOARD_RESTORED", `v${id} ${v.file_name || ""}`, ip, null);
    return redirect("/admin?m=restored#publish");
  }
  const m = path.match(/^\/admin\/users\/(\d+)\/(reset|disable|enable|role|delete|unlock|revoke)$/);
  if (!m) return html("Not found", 404);
  const id = Number(m[1]), act = m[2];
  const [t] = await db`SELECT * FROM app_users WHERE id = ${id}`;
  if (!t) return redirect("/admin?m=notfound");
  if (t.id === me.id) return redirect("/admin?m=self");
  const fd = await req.formData();

  switch (act) {
    case "reset": {
      const pw = String(fd.get("password") || "");
      const prob = passwordProblem(pw);
      if (prob) return html(await adminPage(me, null, { error: `Reset for ${t.username} not applied: ${prob}` }), 400);
      const hash = await Bun.password.hash(pw, { algorithm: "argon2id" });
      await db`UPDATE app_users SET password_hash = ${hash}, must_change = TRUE, failed_attempts = 0, locked_until = NULL WHERE id = ${id}`;
      await db`DELETE FROM app_sessions WHERE user_id = ${id}`;
      await audit(me.username, "PASSWORD_RESET", t.username, ip, "Temporary password issued; sessions revoked");
      return redirect("/admin?m=reset");
    }
    case "disable": {
      if (t.role === "admin" && (await otherActiveAdmins(id)) < 1) return redirect("/admin?m=lastadmin");
      await db`UPDATE app_users SET active = FALSE WHERE id = ${id}`;
      await db`DELETE FROM app_sessions WHERE user_id = ${id}`;
      await audit(me.username, "USER_DISABLED", t.username, ip, null);
      return redirect("/admin?m=disabled");
    }
    case "enable":
      await db`UPDATE app_users SET active = TRUE, failed_attempts = 0, locked_until = NULL WHERE id = ${id}`;
      await audit(me.username, "USER_ENABLED", t.username, ip, null);
      return redirect("/admin?m=enabled");
    case "role": {
      const role = fd.get("role") === "admin" ? "admin" : "viewer";
      if (t.role === "admin" && role !== "admin" && (await otherActiveAdmins(id)) < 1) return redirect("/admin?m=lastadmin");
      await db`UPDATE app_users SET role = ${role} WHERE id = ${id}`;
      await audit(me.username, "ROLE_CHANGED", t.username, ip, `${t.role} → ${role}`);
      return redirect("/admin?m=role");
    }
    case "delete":
      if (t.role === "admin" && (await otherActiveAdmins(id)) < 1) return redirect("/admin?m=lastadmin");
      await db`DELETE FROM app_users WHERE id = ${id}`;
      await audit(me.username, "USER_DELETED", t.username, ip, `Role was ${t.role}; name: ${t.full_name}`);
      return redirect("/admin?m=deleted");
    case "unlock":
      await db`UPDATE app_users SET failed_attempts = 0, locked_until = NULL WHERE id = ${id}`;
      await audit(me.username, "USER_UNLOCKED", t.username, ip, null);
      return redirect("/admin?m=unlocked");
    case "revoke":
      await db`DELETE FROM app_sessions WHERE user_id = ${id}`;
      await audit(me.username, "SESSIONS_REVOKED", t.username, ip, null);
      return redirect("/admin?m=revoked");
  }
  return html("Not found", 404);
}

function csvCell(v: unknown): string {
  let s = String(v ?? "");
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; // spreadsheet formula-injection guard
  return `"${s.replace(/"/g, '""')}"`;
}

// ---------------------------------------------------------------- router
// Listen dual-stack ("::") so Railway's IPv6 healthcheck and proxy can reach us;
// fall back to IPv4 where the host has no IPv6 (e.g. some local machines).
const serveOptions = {
  port: PORT,
  async fetch(req: Request, server: any): Promise<Response> {
    const url = new URL(req.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";
    const ip = clientIp(req, server);
    try {
      if (path === "/healthz") return new Response("ok");
      if (path === "/favicon.ico") return new Response(null, { status: 204 });

      if (req.method === "POST" && !sameOrigin(req)) return html("Forbidden: cross-origin request", 403);

      if (path === "/login") {
        if (req.method === "POST") return await handleLogin(req, ip);
        const s = await currentUser(req);
        if (s) return redirect("/");
        return html(loginPage({ next: safeNext(url.searchParams.get("next")), info: url.searchParams.get("m") === "out" ? "You have been signed out." : undefined }));
      }
      if (path === "/logout" && req.method === "POST") {
        const s = await currentUser(req);
        if (s) {
          await db`DELETE FROM app_sessions WHERE token_hash = ${s.tokenHash}`;
          await audit(s.user.username, "LOGOUT", s.user.username, ip, null);
        }
        return redirect("/login?m=out", { "Set-Cookie": sessionCookie("", 0) });
      }

      const s = await currentUser(req);
      if (!s) {
        if (req.method !== "GET") return redirect("/login");
        return redirect(path === "/" ? "/login" : `/login?next=${encodeURIComponent(path + url.search)}`);
      }
      const me = s.user;

      if (path === "/account/password") {
        if (req.method === "POST") return await handleChangePassword(req, me, ip);
        return html(changePasswordPage(me, { forced: me.must_change }));
      }
      if (me.must_change) return redirect("/account/password");

      if (path === "/" && req.method === "GET") {
        const d = await liveDashboard();
        if (d) return html(dashboardFor(me, d.html));
        return html(page("Dashboard · ELK-DESA", `${topbar(me, "dash")}<main style="padding:80px 16px;text-align:center;max-width:560px;margin:0 auto"><span class="tag">Pending</span><h2 style="margin:12px 0 6px">No dashboard has been published yet</h2><p style="color:var(--ink-3);line-height:1.6">${me.role === "admin" ? `Publish the dashboard HTML file from <a href="/admin#publish">User access → Dashboard content</a>.` : "An administrator has not yet published the dashboard. Please check back later."}</p></main>`));
      }

      if (path.startsWith("/admin")) {
        if (me.role !== "admin") return html(page("Forbidden", `${topbar(me, "")}<main style="padding:60px 16px;text-align:center"><h2>Administrator access required</h2><p style="color:var(--ink-3)">Your account does not have permission to view this page.</p><a class="btn" href="/" style="text-decoration:none">Back to dashboard</a></main>`), 403);
        if (req.method === "POST") return await handleAdminPost(req, me, ip, path);
        if (path === "/admin") return html(await adminPage(me, url.searchParams.get("m")));
        if (path === "/admin/audit") return html(await auditPage(me, url.searchParams.get("f") || ""));
        if (path === "/admin/audit.csv") {
          const rows = await db`SELECT * FROM audit_log ORDER BY id DESC`;
          const csv = ["id,timestamp_utc,event,actor,target,source_ip,detail", ...rows.map((r: any) => [r.id, new Date(r.at).toISOString(), r.action, r.actor, r.target, r.ip, r.detail].map(csvCell).join(","))].join("\r\n");
          await audit(me.username, "AUDIT_EXPORTED", null, ip, `${rows.length} rows`);
          return new Response(csv, { headers: { ...SEC_HEADERS, "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="elk-desa-audit-${new Date().toISOString().slice(0, 10)}.csv"` } });
        }
      }
      return html(page("Not found", `${topbar(me, "")}<main style="padding:60px 16px;text-align:center"><h2>Page not found</h2><a class="btn" href="/" style="text-decoration:none">Back to dashboard</a></main>`), 404);
    } catch (e) {
      console.error(e);
      return html(page("Error", `<main style="padding:60px 16px;text-align:center"><h2>Something went wrong</h2><p style="color:var(--ink-3)">The error has been logged. Please try again.</p><a class="btn" href="/" style="text-decoration:none">Back</a></main>`), 500);
    }
  },
};
try {
  Bun.serve({ ...serveOptions, hostname: Bun.env.HOST || "::" });
} catch (e: any) {
  if (Bun.env.HOST || e?.code !== "EAFNOSUPPORT") throw e;
  Bun.serve({ ...serveOptions, hostname: "0.0.0.0" });
}
console.log(`ELK-DESA portal listening on :${PORT}`);
