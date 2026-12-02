// Public vouch API. GET = approved vouches. POST = submit a new vouch (saved as pending until you approve it).
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
const AVATAR_OK = /^data:image\/jpeg;base64,[A-Za-z0-9+/=]{20,14000}$/;

export async function onRequestGet({ env }) {
  if (!env.DB) return json({ error: "no_db" }, 500);
  const { results } = await env.DB.prepare(
    "SELECT id, name, handle, text, avatar, created_at AS createdAt FROM vouches WHERE approved = 1 ORDER BY created_at DESC LIMIT 200"
  ).all();
  return json(results);
}

export async function onRequestPost({ request, env }) {
  if (!env.DB) return json({ error: "no_db" }, 500);
  const raw = await request.text();
  if (raw.length > 30000) return json({ error: "too_big" }, 413);
  let b; try { b = JSON.parse(raw); } catch { return json({ error: "bad_json" }, 400); }
  if (!b || typeof b !== "object") return json({ error: "bad_json" }, 400);
  if (typeof b.website === "string" && b.website) return json({ ok: true }); // honeypot: bots fill this in
  const name = typeof b.name === "string" ? b.name.trim().slice(0, 32) : "";
  const text = typeof b.text === "string" ? b.text.trim().slice(0, 400) : "";
  const handle = typeof b.handle === "string" ? b.handle.replace(/^@+/, "").replace(/[^A-Za-z0-9_.\-]/g, "").slice(0, 32) : "";
  const avatar = typeof b.avatar === "string" && AVATAR_OK.test(b.avatar) ? b.avatar : "";
  if (!name) return json({ error: "name_required" }, 400);
  if (text.length < 10) return json({ error: "text_too_short" }, 400);

  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(ip + "|vouch-salt"));
  const ipHash = [...new Uint8Array(buf)].map(x => x.toString(16).padStart(2, "0")).join("").slice(0, 32);
  const hourAgo = new Date(Date.now() - 3600e3).toISOString();
  const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM vouches WHERE ip_hash = ? AND created_at > ?").bind(ipHash, hourAgo).first();
  if (recent && recent.n >= 3) return json({ error: "rate_limited" }, 429);
  const pending = await env.DB.prepare("SELECT COUNT(*) AS n FROM vouches WHERE approved = 0").first();
  if (pending && pending.n >= 300) return json({ error: "inbox_full" }, 429);

  await env.DB.prepare("INSERT INTO vouches (name, handle, text, avatar, approved, ip_hash, created_at) VALUES (?, ?, ?, ?, 0, ?, ?)")
    .bind(name, handle, text, avatar, ipHash, new Date().toISOString()).run();
  return json({ ok: true, pending: true });
}
