/**
 * MOBIN KEY SERVER — Cloudflare Worker
 * Compatible with Mobin-Key-Manager.html endpoints:
 *   GET/POST /admin/keys
 *   GET/PATCH/DELETE /admin/keys/:code
 *   GET/POST /admin/servers
 *   PATCH/DELETE /admin/servers/:id
 *   GET /k/:code
 *   POST /k/:code/use
 *
 * Required bindings:
 *   KV namespace: KEYS
 *   Secret: ADMIN
 *   Variable: ALLOWED_ORIGIN (exact origin, e.g. https://yourname.github.io)
 *
 * Optional:
 *   Rate Limiting binding: RATE_LIMITER
 *
 * IMPORTANT: Never put ADMIN in this file or in a GitHub repository.
 */

const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store, max-age=0",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer"
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...JSON_HEADERS, ...extra }
  });
}
function text(data, status = 200, extra = {}) {
  return new Response(data, {
    status,
    headers: {
      "content-type": "text/plain; charset=utf-8",
      "cache-control": "no-store, max-age=0",
      "x-content-type-options": "nosniff",
      ...extra
    }
  });
}
function originAllowed(request, env) {
  const origin = request.headers.get("Origin");
  if (!origin) return true; // server-to-server tools; admin still needs bearer secret
  const allowed = String(env.ALLOWED_ORIGIN || "").trim().replace(/\/+$/, "");
  return !!allowed && origin === allowed;
}
function corsHeaders(request, env) {
  const origin = request.headers.get("Origin");
  const allowed = String(env.ALLOWED_ORIGIN || "").trim().replace(/\/+$/, "");
  const h = {
    "access-control-allow-methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "access-control-allow-headers": "Authorization,Content-Type",
    "access-control-max-age": "600",
    "vary": "Origin"
  };
  if (origin && allowed && origin === allowed) h["access-control-allow-origin"] = origin;
  return h;
}
function fail(message, status = 400, request, env) {
  return json({ error: message }, status, request && env ? corsHeaders(request, env) : {});
}
function safeEqual(a, b) {
  const x = new TextEncoder().encode(String(a));
  const y = new TextEncoder().encode(String(b));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}
function bearer(request) {
  const h = request.headers.get("Authorization") || "";
  const m = h.match(/^Bearer\s+(.+)$/i);
  return m ? m[1] : "";
}
async function requireAdmin(request, env) {
  if (!env.ADMIN || String(env.ADMIN).length < 32) return false;
  return safeEqual(bearer(request), env.ADMIN);
}
async function readJson(request, max = 1024 * 1024) {
  const len = Number(request.headers.get("content-length") || 0);
  if (len > max) throw new Error("درخواست بیش از حد بزرگ است");
  const raw = await request.text();
  if (raw.length > max) throw new Error("درخواست بیش از حد بزرگ است");
  return raw ? JSON.parse(raw) : {};
}
function validCode(s) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s);
}
function validLines(type, body) {
  const value = String(body || "").trim();
  if (!value || value.length > 500000) return false;
  const lines = value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  if (!lines.length) return false;
  if (type === "sub") return lines.every(x => /^https:\/\/[^\s]+$/i.test(x));
  return lines.every(x => /^(vless|vmess|trojan|ss):\/\/\S+$/i.test(x));
}
function keyName(code) { return "key:" + code; }
function serverName(id) { return "server:" + id; }
async function getRecord(env, key) {
  const raw = await env.KEYS.get(key);
  return raw ? JSON.parse(raw) : null;
}
async function putRecord(env, key, value) {
  await env.KEYS.put(key, JSON.stringify(value));
}
async function allRecords(env, prefix) {
  const out = [];
  let cursor;
  do {
    const page = await env.KEYS.list({ prefix, cursor, limit: 1000 });
    for (const item of page.keys) {
      const value = await getRecord(env, item.name);
      if (value) out.push(value);
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return out;
}
async function ipRateLimit(request, env) {
  if (!env.RATE_LIMITER || typeof env.RATE_LIMITER.limit !== "function") return true;
  const ip = request.headers.get("CF-Connecting-IP") || "unknown";
  const result = await env.RATE_LIMITER.limit({ key: ip });
  return !!result.success;
}
function normalizeBase(url) {
  return url.replace(/\/+$/, "");
}
async function fetchSubscription(body) {
  const lines = String(body).split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  const chunks = [];
  for (const item of lines) {
    const u = new URL(item);
    if (u.protocol !== "https:" || u.username || u.password) throw new Error("آدرس اشتراک معتبر نیست");
    const response = await fetch(u.href, {
      headers: { "user-agent": "MobinVPN-Subscription-Proxy/1.0" },
      redirect: "error",
      signal: AbortSignal.timeout(10000)
    });
    if (!response.ok) throw new Error("دریافت اشتراک ناموفق بود");
    const value = await response.text();
    if (value.length > 500000) throw new Error("حجم اشتراک بیش از حد مجاز است");
    chunks.push(value.trim());
  }
  return chunks.filter(Boolean).join("\n");
}
async function publicKeyResponse(record, request, env) {
  const now = Date.now();
  if (record.off) return text("key disabled", 403, { "access-control-allow-origin": "*" });
  if (record.exp && record.exp <= now) return text("key expired", 410, { "access-control-allow-origin": "*" });
  if (record.limit && record.used >= record.limit) return text("key quota exceeded", 410, { "access-control-allow-origin": "*" });

  // Device parameters are supplied by the Mobin app for short subscriptions.
  // If a maximum device count is configured, first-use device registration is enabled.
  if (record.max > 0) {
    const u = new URL(request.url);
    const device = u.searchParams.get("d") || "";
    const deviceKey = u.searchParams.get("k") || "";
    if (!device || !deviceKey || device.length > 180 || deviceKey.length > 300) {
      return text("device identity required", 401, { "access-control-allow-origin": "*" });
    }
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(device + ":" + deviceKey)
    );
    const fingerprint = [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, "0")).join("");
    record.devices = Array.isArray(record.devices) ? record.devices : [];
    if (!record.devices.includes(fingerprint)) {
      if (record.devices.length >= record.max) return text("device limit reached", 403, { "access-control-allow-origin": "*" });
      record.devices.push(fingerprint);
      await putRecord(env, keyName(record.code), record);
    }
  }

  try {
    const output = record.type === "sub" ? await fetchSubscription(record.body) : record.body;
    return text(output, 200, {
      "access-control-allow-origin": "*",
      "profile-title": encodeURIComponent(record.name || "Mobin VPN"),
      "profile-update-interval": "12",
      "content-disposition": "inline",
    });
  } catch {
    return text("subscription fetch failed", 502, { "access-control-allow-origin": "*" });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = decodeURIComponent(url.pathname.replace(/\/+$/, "") || "/");
    const method = request.method.toUpperCase();

    const isAdminPath = path.startsWith("/admin/");
    const publicCors = {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET,POST,OPTIONS",
      "access-control-allow-headers": "Content-Type",
      "access-control-max-age": "600",
      "cache-control": "no-store, max-age=0",
      "vary": "Origin"
    };
    if (method === "OPTIONS") {
      if (isAdminPath && !originAllowed(request, env)) return new Response(null, { status: 403 });
      return new Response(null, { status: 204, headers: isAdminPath ? corsHeaders(request, env) : publicCors });
    }
    if (isAdminPath && !originAllowed(request, env)) return json({ error: "origin not allowed" }, 403);

    if (path === "/health" && method === "GET") {
      return json({ ok: true, service: "Mobin Key Server", time: Date.now() }, 200, publicCors);
    }

    if (path.startsWith("/admin/")) {
      if (!(await ipRateLimit(request, env))) return fail("تعداد درخواست زیاد است", 429, request, env);
      if (!(await requireAdmin(request, env))) return fail("دسترسی غیرمجاز", 401, request, env);
    }

    // Explicit publish action: bump feed revision after panel edits.
    if (path === "/admin/publish" && method === "POST") {
      const revision = Date.now();
      await env.KEYS.put("meta:publish", String(revision));
      return json({ ok: true, revision }, 200, corsHeaders(request, env));
    }

    // Admin key collection
    if (path === "/admin/keys" && method === "GET") {
      const keys = await allRecords(env, "key:");
      keys.sort((a, b) => (b.created || 0) - (a.created || 0));
      return json({ keys, now: Date.now() }, 200, corsHeaders(request, env));
    }
    if (path === "/admin/keys" && method === "POST") {
      let data;
      try { data = await readJson(request); } catch { return fail("JSON نامعتبر است", 400, request, env); }
      const type = data.type === "sub" ? "sub" : "config";
      if (!validLines(type, data.body)) return fail("محتوای کلید معتبر نیست", 422, request, env);
      const code = crypto.randomUUID().toLowerCase();
      const now = Date.now();
      const minutes = Math.max(0, Math.min(5256000, Number(data.minutes) || 0));
      const record = {
        code, name: String(data.name || "").slice(0, 80),
        type, body: String(data.body).trim(),
        created: now, exp: minutes ? now + minutes * 60000 : 0,
        max: Math.max(0, Math.min(10000, Math.floor(Number(data.max) || 0))),
        limit: Math.max(0, Number(data.limit) || 0),
        used: 0, off: false, devices: []
      };
      await putRecord(env, keyName(code), record);
      return json(record, 201, corsHeaders(request, env));
    }

    const keyMatch = path.match(/^\/admin\/keys\/([0-9a-f-]{36})$/i);
    if (keyMatch) {
      const code = keyMatch[1].toLowerCase();
      const record = await getRecord(env, keyName(code));
      if (!record) return fail("not found", 404, request, env);
      if (method === "GET") return json(record, 200, corsHeaders(request, env));
      if (method === "PATCH") {
        let data;
        try { data = await readJson(request); } catch { return fail("JSON نامعتبر است", 400, request, env); }
        if (data.name !== undefined) record.name = String(data.name).slice(0, 80);
        if (data.body !== undefined) {
          if (!validLines(record.type, data.body)) return fail("محتوای کلید معتبر نیست", 422, request, env);
          record.body = String(data.body).trim();
        }
        if (data.exp !== undefined) record.exp = Math.max(0, Number(data.exp) || 0);
        if (data.max !== undefined) record.max = Math.max(0, Math.min(10000, Math.floor(Number(data.max) || 0)));
        if (data.limit !== undefined) record.limit = Math.max(0, Number(data.limit) || 0);
        if (data.off !== undefined) record.off = !!data.off;
        if (data.addMinutes !== undefined) {
          const add = Math.max(0, Math.min(5256000, Number(data.addMinutes) || 0));
          record.exp = Math.max(Date.now(), record.exp || 0) + add * 60000;
        }
        if (data.addBytes !== undefined) {
          record.limit = Math.max(record.limit || 0, record.used || 0) + Math.max(0, Number(data.addBytes) || 0);
        }
        record.updated = Date.now();
        await putRecord(env, keyName(code), record);
        return json(record, 200, corsHeaders(request, env));
      }
      if (method === "DELETE") {
        await env.KEYS.delete(keyName(code));
        return new Response(null, { status: 204, headers: corsHeaders(request, env) });
      }
    }

    // Admin server collection
    if (path === "/admin/servers" && method === "GET") {
      const servers = await allRecords(env, "server:");
      servers.sort((a, b) => (b.created || 0) - (a.created || 0));
      return json({ servers }, 200, corsHeaders(request, env));
    }
    if (path === "/admin/servers" && method === "POST") {
      let data;
      try { data = await readJson(request); } catch { return fail("JSON نامعتبر است", 400, request, env); }
      const type = data.type === "sub" ? "sub" : "config";
      if (!validLines(type, data.body)) return fail("محتوای سرور معتبر نیست", 422, request, env);
      const id = crypto.randomUUID();
      const record = {
        id, name: String(data.name || "").slice(0, 80),
        body: String(data.body).trim(), type, pub: !!data.pub,
        country: String(data.country || "other").slice(0, 12),
        flag: String(data.flag || "🌐").slice(0, 12),
        countryName: String(data.countryName || "سایر").slice(0, 32),
        off: false, created: Date.now()
      };
      await putRecord(env, serverName(id), record);
      return json(record, 201, corsHeaders(request, env));
    }
    const serverMatch = path.match(/^\/admin\/servers\/([0-9a-f-]{36})$/i);
    if (serverMatch) {
      const id = serverMatch[1].toLowerCase();
      const record = await getRecord(env, serverName(id));
      if (!record) return fail("not found", 404, request, env);
      if (method === "PATCH") {
        let data;
        try { data = await readJson(request); } catch { return fail("JSON نامعتبر است", 400, request, env); }
        if (data.name !== undefined) record.name = String(data.name).slice(0, 80);
        if (data.body !== undefined) {
          if (!validLines(record.type, data.body)) return fail("محتوای سرور معتبر نیست", 422, request, env);
          record.body = String(data.body).trim();
        }
        if (data.type !== undefined) {
          const nextType = data.type === "sub" ? "sub" : "config";
          if (!validLines(nextType, record.body)) return fail("نوع جدید با محتوا سازگار نیست", 422, request, env);
          record.type = nextType;
        }
        if (data.pub !== undefined) record.pub = !!data.pub;
        if (data.country !== undefined) record.country = String(data.country).slice(0, 12);
        if (data.flag !== undefined) record.flag = String(data.flag).slice(0, 12);
        if (data.countryName !== undefined) record.countryName = String(data.countryName).slice(0, 32);
        if (data.off !== undefined) record.off = !!data.off;
        record.updated = Date.now();
        await putRecord(env, serverName(id), record);
        return json(record, 200, corsHeaders(request, env));
      }
      if (method === "DELETE") {
        await env.KEYS.delete(serverName(id));
        return new Response(null, { status: 204, headers: corsHeaders(request, env) });
      }
    }

    // Public app feed: app polls this endpoint silently and receives only published servers.
    // Raw config is intentionally public; administrative writes remain protected by ADMIN.
    if (path === "/public/config.json" && method === "GET") {
      const servers = await allRecords(env, "server:");
      const items = servers.filter(s => s.pub && !s.off && s.type === "config").flatMap(s => {
        const lines = String(s.body || "").split(/\r?\n/).map(x => x.trim()).filter(Boolean);
        return lines.map((line, index) => ({
          id: s.id + ":" + index,
          name: lines.length > 1 ? (s.name || "سرور") + " " + (index + 1) : (s.name || "سرور"),
          key: line,
          cat: s.countryName || "سایر",
          country: s.country || "other",
          flag: s.flag || "🌐"
        }));
      });
      const revision = Number(await env.KEYS.get("meta:publish")) || 0;
      return json({ version: 1, updatedAt: revision, servers: items }, 200, publicCors);
    }

    // Legacy raw list endpoint retained for older clients.
    if (path === "/public/servers" && method === "GET") {
      const servers = await allRecords(env, "server:");
      const items = servers.filter(s => s.pub && !s.off && s.type === "config").map(s => s.body);
      return json(items, 200, publicCors);
    }

    // Public short-key resolver used by Mobin VPN.
    const publicMatch = path.match(/^\/k\/([0-9a-f-]{36})$/i);
    if (publicMatch && method === "GET") {
      const record = await getRecord(env, keyName(publicMatch[1].toLowerCase()));
      if (!record) return text("key not found", 404, { "access-control-allow-origin": "*" });
      return publicKeyResponse(record, request, env);
    }

    const useMatch = path.match(/^\/k\/([0-9a-f-]{36})\/use$/i);
    if (useMatch && method === "POST") {
      const record = await getRecord(env, keyName(useMatch[1].toLowerCase()));
      if (!record) return json({ error: "not found" }, 404, publicCors);
      let data;
      try { data = await readJson(request, 4096); } catch { return json({ error: "bad request" }, 400, corsHeaders(request, env)); }
      const n = Math.max(0, Math.min(1024 * 1024 * 1024, Number(data.n) || 0));
      if (record.limit && record.used + n > record.limit) record.used = record.limit;
      else record.used = (record.used || 0) + n;
      await putRecord(env, keyName(record.code), record);
      return json({ used: record.used, limit: record.limit || 0 }, 200, publicCors);
    }

    return fail("not found", 404, request, env);
  }
};
