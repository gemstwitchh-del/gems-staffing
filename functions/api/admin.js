// Private moderation API. Every request needs the ADMIN_KEY secret in the x-admin-key header.
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json", "cache-control": "no-store" } });
function authed(request, env) {
  const k = request.headers.get("x-admin-key") || "";
  const real = env.ADMIN_KEY || "";
  if (!real || k.length !== real.length) return false;
  let d = 0; for (let i = 0; i < k.length; i++) d |= k.charCodeAt(i) ^ real.charCodeAt(i);
  return d === 0;
}

export async function onRequestGet({ request, env }) {
  if (!authed(request, env)) return json({ error: "unauthorized" }, 401);
  const { results } = await env.DB.prepare(
    "SELECT id, name, handle, text, avatar, approved, created_at AS createdAt FROM vouches ORDER BY approved ASC, created_at DESC LIMIT 500"
  ).all();
  return json(results);
}

export async function onRequestPost({ request, env }) {
  if (!authed(request, env)) return json({ error: "unauthorized" }, 401);
  let b; try { b = await request.json(); } catch { return json({ error: "bad_json" }, 400); }
  const id = Number(b && b.id);
  if (!Number.isInteger(id)) return json({ error: "bad_id" }, 400);
  if (b.action === "approve") await env.DB.prepare("UPDATE vouches SET approved = 1 WHERE id = ?").bind(id).run();
  else if (b.action === "unapprove") await env.DB.prepare("UPDATE vouches SET approved = 0 WHERE id = ?").bind(id).run();
  else if (b.action === "delete") await env.DB.prepare("DELETE FROM vouches WHERE id = ?").bind(id).run();
  else return json({ error: "bad_action" }, 400);
  return json({ ok: true });
}
