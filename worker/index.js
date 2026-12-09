const textEncoder = new TextEncoder();
const COOKIE_NAME = "rp_tg_session";
const SESSION_MAX_AGE = 30 * 86400;

function json(value, status = 200, headers = {}) {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers },
  });
}

function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64urlText(value) {
  return b64url(textEncoder.encode(value));
}

function fromB64url(value) {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(base64);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function hmac(secret, value) {
  const key = await crypto.subtle.importKey("raw", textEncoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, textEncoder.encode(value))));
}

async function constantTimeEqual(a, b) {
  const left = textEncoder.encode(String(a));
  const right = textEncoder.encode(String(b));
  if (left.length !== right.length) return false;
  let result = 0;
  for (let i = 0; i < left.length; i++) result |= left[i] ^ right[i];
  return result === 0;
}

function cookieValue(request) {
  const header = request.headers.get("Cookie") || "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === COOKIE_NAME) return rest.join("=");
  }
  return "";
}

async function readSession(request, env) {
  const raw = cookieValue(request);
  if (!raw || !env.SESSION_SECRET) return null;
  const dot = raw.lastIndexOf(".");
  if (dot <= 0) return null;
  const payload = raw.slice(0, dot);
  const signature = raw.slice(dot + 1);
  if (!await constantTimeEqual(signature, await hmac(env.SESSION_SECRET, payload))) return null;
  try {
    const data = JSON.parse(new TextDecoder().decode(fromB64url(payload)));
    if (!data || !data.u || Date.now() / 1000 - Number(data.iat || 0) > SESSION_MAX_AGE) return null;
    return data.u;
  } catch {
    return null;
  }
}

async function sessionCookie(user, env) {
  const payload = b64urlText(JSON.stringify({ u: user, iat: Math.floor(Date.now() / 1000) }));
  const signature = await hmac(env.SESSION_SECRET, payload);
  return `${COOKIE_NAME}=${payload}.${signature}; Path=/; Max-Age=${SESSION_MAX_AGE}; HttpOnly; Secure; SameSite=Lax`;
}

async function telegramUser(initData, env) {
  if (!env.TELEGRAM_BOT_TOKEN || !initData) return [null, "Telegram authentication is not configured."];
  const params = new URLSearchParams(initData);
  const supplied = params.get("hash") || "";
  params.delete("hash");
  if (!supplied) return [null, "Telegram authentication data is missing."];
  const authDate = Number(params.get("auth_date") || 0);
  const maxAge = Number(env.TELEGRAM_INIT_DATA_MAX_AGE || 86400);
  if (!authDate || Date.now() / 1000 - authDate > maxAge) return [null, "Telegram authentication data has expired."];
  const dataCheck = [...params.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([key, value]) => `${key}=${value}`).join("\n");
  const secretKey = await crypto.subtle.importKey("raw", textEncoder.encode("WebAppData"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const secret = new Uint8Array(await crypto.subtle.sign("HMAC", secretKey, textEncoder.encode(env.TELEGRAM_BOT_TOKEN)));
  const checkKey = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const expected = [...new Uint8Array(await crypto.subtle.sign("HMAC", checkKey, textEncoder.encode(dataCheck)))].map((x) => x.toString(16).padStart(2, "0")).join("");
  if (!await constantTimeEqual(expected, supplied)) return [null, "Telegram authentication data is invalid."];
  let tg;
  try { tg = JSON.parse(params.get("user") || "{}"); } catch { return [null, "Telegram user data is invalid."]; }
  if (!tg.id) return [null, "Telegram user data is invalid."];
  const displayName = [tg.first_name, tg.last_name].filter(Boolean).join(" ").trim() || tg.username || `Telegram ${tg.id}`;
  let username = String(tg.username || "").toLowerCase().replace(/[^a-z0-9_]/g, "").slice(0, 16);
  if (username.length < 3) username = `tg_${tg.id}`.slice(0, 16);
  return [{ username, displayName: displayName.slice(0, 40), avatar: 0, hasRecovery: true, telegramId: Number(tg.id), telegramUsername: String(tg.username || "") }, null];
}

async function accessConfig(env) {
  if (!env.DB) return { approveAll: true, approvedIds: [] };
  try {
    const row = await env.DB.prepare("SELECT approve_all, approved_ids FROM settings WHERE id = 1").first();
    if (!row) return { approveAll: true, approvedIds: [] };
    return { approveAll: !!row.approve_all, approvedIds: JSON.parse(row.approved_ids || "[]") };
  } catch {
    return { approveAll: true, approvedIds: [] };
  }
}

async function saveAccessConfig(env, approveAll, approvedIds) {
  const ids = [...new Set(approvedIds.map(String).filter((id) => /^\d+$/.test(id)))].slice(0, 20);
  if (env.DB) await env.DB.prepare("INSERT INTO settings (id, approve_all, approved_ids) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET approve_all = excluded.approve_all, approved_ids = excluded.approved_ids").bind(approveAll ? 1 : 0, JSON.stringify(ids)).run();
  return { approveAll: !!approveAll, approvedIds: ids };
}

async function accessFor(user, env) {
  const config = await accessConfig(env);
  const owner = !!user && String(user.telegramId) === String(env.OWNER_TELEGRAM_ID || "1735522859");
  return { owner, allowed: owner || config.approveAll || (!!user && config.approvedIds.includes(String(user.telegramId))), approveAll: config.approveAll, approvedIds: owner ? config.approvedIds : [] };
}

async function accountResponse(user, env) {
  const normalized = user ? { ...user, owner: String(user.telegramId) === String(env.OWNER_TELEGRAM_ID || "1735522859") } : null;
  return { user: normalized, access: await accessFor(normalized, env), level: { level: 1, xp: 0, into: 0, need: 100 }, stats: {}, recent: [] };
}

async function api(request, env) {
  const url = new URL(request.url);
  const user = await readSession(request, env);
  if (url.pathname === "/healthz" && request.method === "GET") return json({ ok: true });
  if (url.pathname === "/api/me" && request.method === "GET") return json(await accountResponse(user, env));
  if (url.pathname === "/api/telegram-auth" && request.method === "POST") {
    let body;
    try { body = await request.json(); } catch { return json({ error: "Invalid JSON." }, 400); }
    const [nextUser, error] = await telegramUser(body.initData, env);
    if (error) return json({ error }, 401);
    return json(await accountResponse(nextUser, env), 200, { "Set-Cookie": await sessionCookie(nextUser, env) });
  }
  if (url.pathname === "/api/logout" && request.method === "POST") return json({ ok: true }, 200, { "Set-Cookie": `${COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` });
  if (url.pathname === "/api/owner-access") {
    const access = await accessFor(user, env);
    if (!user || !access.owner) return json({ error: "Owner access required." }, 403);
    if (request.method === "GET") return json({ access });
    if (request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Invalid JSON." }, 400); }
      const current = await accessConfig(env);
      if (body.action === "toggle-all") {
        const saved = await saveAccessConfig(env, !current.approveAll, current.approveAll ? [] : current.approvedIds);
        return json({ access: { ...access, ...saved, owner: true, allowed: true } });
      }
      if (body.action === "save-ids") {
        if (current.approveAll) return json({ error: "Turn off Approve all before adding approved IDs." }, 409);
        if (!Array.isArray(body.approvedIds)) return json({ error: "Approved IDs must be a list." }, 400);
        const saved = await saveAccessConfig(env, false, body.approvedIds);
        return json({ access: { ...access, ...saved, owner: true, allowed: true } });
      }
      return json({ error: "Unknown owner access action." }, 400);
    }
  }
  return json({ error: "API endpoint not found." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz" || url.pathname.startsWith("/api/")) return api(request, env);
    return env.ASSETS.fetch(request);
  },
};
