// Fanoos sync: a small box per family, holding one encrypted text the TVs read and write.
// The key never comes here, so nothing in a box can be read here, not even by its owner.
import { DurableObject } from "cloudflare:workers";

const MAX = 1_500_000;              // characters in a box
const PAIR_MS = 10 * 60_000;        // a pairing code lives ten minutes and is used once
const FORGET_MS = 400 * 86_400_000; // a family that stopped using it is forgotten

const say = (o, status = 200) => Response.json(o, { status, headers: { "cache-control": "no-store" } });
const same = async (a, b) => {
  const h = (s) => crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  const [x, y] = await Promise.all([h(a), h(b)]);
  return crypto.subtle.timingSafeEqual(x, y);
};

export class Box extends DurableObject {
  async read(token, have) {
    const v = await this.ctx.storage.get(["ver", "blob", "token"]);
    if (!v.get("token")) return { s: 404 };
    if (!(await same(v.get("token"), token))) return { s: 403 };
    return v.get("ver") === have ? { s: 200, ver: have } : { s: 200, ver: v.get("ver"), blob: v.get("blob") };
  }

  // the write is taken only when it was made on top of what is here now
  async write(token, base, blob) {
    const v = await this.ctx.storage.get(["ver", "blob", "token"]);
    const t = v.get("token");
    if (t && !(await same(t, token))) return { s: 403 };
    const now = v.get("ver") ?? 0;
    if (now !== base) return { s: 409, ver: now, blob: v.get("blob") ?? null };
    await this.ctx.storage.put({ token: t ?? token, ver: now + 1, blob });
    await this.ctx.storage.setAlarm(Date.now() + FORGET_MS);
    return { s: 200, ver: now + 1 };
  }

  async wipe(token) {
    const t = await this.ctx.storage.get("token");
    if (!t) return { s: 200 };
    if (!(await same(t, token))) return { s: 403 };
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    return { s: 200 };
  }

  async leave(blob) {
    const old = await this.ctx.storage.get("pair");
    if (old && old.until > Date.now()) return { s: 409 };
    await this.ctx.storage.put("pair", { blob, until: Date.now() + PAIR_MS });
    await this.ctx.storage.setAlarm(Date.now() + PAIR_MS);
    return { s: 200 };
  }

  async take() {
    const p = await this.ctx.storage.get("pair");
    if (!p) return { s: 404 };
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
    return p.until > Date.now() ? { s: 200, blob: p.blob } : { s: 404 };
  }

  async alarm() { await this.ctx.storage.deleteAll(); }
}

export default {
  async fetch(req, env) {
    const [, v, kind, id, extra] = new URL(req.url).pathname.split("/");
    if (v !== "v1") return say({ fanoos: "sync", ok: true });
    if (!/^[0-9a-f]{32}$/.test(id ?? "") || extra) return say({ e: "address" }, 404);
    const box = env.BOX.get(env.BOX.idFromName(kind + ":" + id));
    const token = (req.headers.get("authorization") ?? "").replace(/^Bearer /, "");
    const done = ({ s, ...o }) => say(o, s);
    let body = {};
    if (req.method === "PUT") {
      if (Number(req.headers.get("content-length") ?? 0) > MAX + 1000) return say({ e: "size" }, 413);
      const text = await req.text();
      if (text.length > MAX + 1000) return say({ e: "size" }, 413);
      try { body = JSON.parse(text); } catch { return say({ e: "body" }, 400); }
      if (typeof body?.blob !== "string" || !body.blob) return say({ e: "body" }, 400);
    }
    if (kind === "g") {
      if (token.length < 32 || token.length > 128) return say({ e: "key" }, 401);
      if (req.method === "GET") return done(await box.read(token, Number(new URL(req.url).searchParams.get("have") ?? -1)));
      if (req.method === "PUT") return Number.isInteger(body.base) ? done(await box.write(token, body.base, body.blob)) : say({ e: "body" }, 400);
      if (req.method === "DELETE") return done(await box.wipe(token));
    }
    if (kind === "p") {
      if (req.method === "PUT") return body.blob.length > 4000 ? say({ e: "size" }, 413) : done(await box.leave(body.blob));
      if (req.method === "POST") return done(await box.take());
    }
    return say({ e: "method" }, 405);
  },
};
