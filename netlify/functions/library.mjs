import { getStore } from "@netlify/blobs";
import { randomBytes, pbkdf2Sync, timingSafeEqual } from "node:crypto";

const NAME = /^[a-z0-9 ._-]{2,30}$/;
const ID = /^[\w-]{3,40}$/;
const hash = (pw, salt) => pbkdf2Sync(pw, salt, 100000, 32, "sha256").toString("hex");
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

export default async (req) => {
  const store = getStore("learnlink");
  const json = (o, s = 200) =>
    new Response(JSON.stringify(o), {
      status: s,
      headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
    });
  const getMeta = async () => (await store.get("_meta", { type: "json" })) || {};

  if (req.method === "GET") {
    const since = Number(new URL(req.url).searchParams.get("since") || 0);
    const meta = await getMeta();
    const gone = [], items = [];
    for (const [id, t] of Object.entries(meta)) {
      if (t < 0) gone.push(id);
      else if (t > since) {
        const it = await store.get("item:" + id, { type: "json" });
        if (it) items.push(it);
      }
    }
    return json({ gone, items, now: Date.now() });
  }

  let b;
  try { b = await req.json(); } catch { return json({ ok: false }, 400); }
  const ADMIN_USER = (Netlify.env.get("ADMIN_USERNAME") || "admin").trim().toLowerCase();
  const ADMIN_PW = Netlify.env.get("ADMIN_PASSWORD");
  const isAdmin = !!ADMIN_PW && typeof b.pw === "string" && same(b.pw, ADMIN_PW);
  const name = String(b.name || "").trim().toLowerCase();

  if (b.action === "login") {
    if (name === ADMIN_USER) return isAdmin ? json({ ok: true, role: "admin" }) : json({ ok: false }, 401);
    if (!NAME.test(name) || typeof b.pw !== "string") return json({ ok: false }, 401);
    const u = await store.get("user:" + name, { type: "json" });
    if (!u || !same(hash(b.pw, u.salt), u.hash)) return json({ ok: false }, 401);
    u.tok = randomBytes(16).toString("hex");
    u.last = Date.now();
    await store.setJSON("user:" + name, u);
    return json({ ok: true, role: "student", tok: u.tok, profile: { school: u.school || "", age: u.age || "" } });
  }

  if (b.action === "signup") {
    if (!NAME.test(name)) return json({ ok: false, error: "invalid" }, 400);
    if (typeof b.pw !== "string" || b.pw.length < 4 || b.pw.length > 100) return json({ ok: false, error: "invalid" }, 400);
    if (name === ADMIN_USER) return json({ ok: false, error: "taken" }, 409);
    if (await store.get("user:" + name, { type: "json" })) return json({ ok: false, error: "taken" }, 409);
    const salt = randomBytes(16).toString("hex"), tok = randomBytes(16).toString("hex"), now = Date.now();
    await store.setJSON("user:" + name, { name, salt, hash: hash(b.pw, salt), tok, created: now, last: now, school: "", age: "" });
    return json({ ok: true, tok });
  }

  if (b.action === "profile") {
    const u = NAME.test(name) ? await store.get("user:" + name, { type: "json" }) : null;
    if (!u || typeof b.tok !== "string" || !same(b.tok, u.tok || "")) return json({ ok: false }, 401);
    u.school = String(b.school || "").slice(0, 80);
    u.age = String(b.age || "").slice(0, 3);
    await store.setJSON("user:" + name, u);
    return json({ ok: true });
  }

  if (!isAdmin) return json({ ok: false }, 401);

  if (b.action === "users") {
    const { blobs } = await store.list({ prefix: "user:" });
    const users = [];
    for (const k of blobs) {
      const u = await store.get(k.key, { type: "json" });
      if (u) users.push({ name: u.name, school: u.school, age: u.age, created: u.created, last: u.last });
    }
    users.sort((a, c) => (c.created || 0) - (a.created || 0));
    return json({ ok: true, users });
  }

  if (b.action === "save" && b.item && ID.test(b.item.id || "")) {
    const meta = await getMeta(), t = Date.now();
    b.item.updated = t;
    await store.setJSON("item:" + b.item.id, b.item);
    meta[b.item.id] = t;
    await store.setJSON("_meta", meta);
    return json({ ok: true, updated: t });
  }

  if (b.action === "delete" && ID.test(b.id || "")) {
    const meta = await getMeta();
    await store.delete("item:" + b.id);
    meta[b.id] = -Date.now();
    await store.setJSON("_meta", meta);
    return json({ ok: true });
  }
  return json({ ok: false }, 400);
};

export const config = { path: "/api/library" };
