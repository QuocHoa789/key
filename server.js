import { createServer } from "node:http";
import {
  webcrypto,
  randomInt,
  randomBytes,
  createHash,
  timingSafeEqual,
} from "node:crypto";
import { isIP } from "node:net";
import { readFileSync } from "node:fs";
const {
  MONGODB_URI,
  ADMIN_PASSWORD,
  EDGE_SECRET,
  LOCAL,
  PORT = 3000,
} = process.env;
const local = LOCAL === "1" && !process.env.RENDER;
if (!ADMIN_PASSWORD || ADMIN_PASSWORD.trim().length < 12)
  throw Error("ADMIN_PASSWORD cần ít nhất 12 ký tự");

import { MongoClient } from "mongodb";
if (!MONGODB_URI) throw Error("Thiếu MONGODB_URI");
if (ADMIN_PASSWORD.trim().length > 512) throw Error("ADMIN_PASSWORD quá dài");
let client, db;
try {
  client = new MongoClient(MONGODB_URI, {
    maxPoolSize: 10,
    serverSelectionTimeoutMS: 15000,
    appName: "NoaAccess",
  });
  await client.connect();
  db = client.db("noa");
  await db.command({ ping: 1 });
  await Promise.all([
    db
      .collection("licenses")
      .createIndexes([
        { key: { digest: 1 }, unique: true },
        { key: { created: -1 } },
      ]),
    db.collection("files").createIndex({ updated: -1 }),
    db.collection("events").createIndex({ created: -1 }),
    db
      .collection("sessions")
      .createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
  ]);
} catch (e) {
  const reason =
    e.code === 18 || e.code === 8000
      ? "Kiểm tra database user và password đã mã hóa trong URI."
      : e.code === 13
        ? "Database user cần quyền readWrite trên noa."
        : e.name === "MongoParseError"
          ? "Sai định dạng MONGODB_URI."
          : e.name === "MongoServerSelectionError"
            ? "Kiểm tra các dải Outbound Render trong Atlas IP Access List, hostname và trạng thái cluster."
            : "Kiểm tra MONGODB_URI, quyền readWrite trên noa và mạng.";
  console.error("MongoDB startup failed", e.name, e.code ?? "", reason);
  process.exit(1);
}
const licenses = db.collection("licenses"),
  files = db.collection("files"),
  sessions = db.collection("sessions"),
  blocks = db.collection("blocks"),
  events = db.collection("events");
const hash = (s) => createHash("sha256").update(s).digest("hex");
const same = (a, b) =>
  timingSafeEqual(Buffer.from(hash(a || "")), Buffer.from(hash(b || "")));
const uid = () => randomBytes(16).toString("hex");
function check(ok, msg = "Dữ liệu không hợp lệ", status = 400) {
  if (!ok) throw Object.assign(Error(msg), { status });
}
function str(v, n = 120, min = 1) {
  check(
    typeof v === "string" &&
      v.trim().length >= min &&
      v.length <= n &&
      !/[\x00-\x1f]/.test(v),
  );
  return v.trim();
}
const rates = new Map();
function limit(id, n) {
  const now = Date.now();
  if (!rates.has(id) || rates.get(id).end < now)
    rates.set(id, { count: 0, end: now + 60000 });
  check(++rates.get(id).count <= n, "Thử lại sau một phút", 429);
}
setInterval(() => {
  for (const [k, v] of rates) if (v.end < Date.now()) rates.delete(k);
}, 60000).unref();
async function audit(action) {
  try {
    await events.insertOne({ action, created: Date.now() });
    const stale = await events
      .find({}, { projection: { _id: 1 } })
      .sort({ created: -1, _id: -1 })
      .skip(1000)
      .limit(100)
      .toArray();
    if (stale.length)
      await events.deleteMany({ _id: { $in: stale.map((x) => x._id) } });
  } catch (e) {
    console.error("Audit failed", e.name);
  }
}
const challenges = db.collection("challenges");
await challenges.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
function newKey() {
  const chars =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  let key;
  do {
    key = Array.from({ length: 24 }, () => chars[randomInt(chars.length)]).join(
      "",
    );
  } while (!/[0-9]/.test(key) || !/[a-zA-Z]/.test(key));
  return key;
}
const signedRoutes = [
  "/api/redeem",
  "/api/verify-key",
  "/api/verify",
  "/api/check",
];
const rawPath = /^\/raw\/[0-9a-f]{32}$/;
async function issue(b) {
  const digest = hash(str(b.key, 100)),
    path = str(b.path, 80);
  check(signedRoutes.includes(path) || rawPath.test(path));
  const entry = await licenses.findOne({ digest }, { projection: { _id: 1 } });
  check(entry, "Không tìm thấy key", 404);
  const nonce = randomBytes(32).toString("base64url");
  await challenges.insertOne({
    _id: nonce,
    digest,
    path,
    expiresAt: new Date(Date.now() + 90000),
  });
  return { nonce };
}
async function verify(b, path) {
  const digest = hash(str(b.key, 100));
  const denied =
    "Thiếu hoặc sai xác thực thiết bị. Hãy dùng đúng trình duyệt đã Redeem.";
  check(
    [b.nonce, b.publicKey, b.signature].every(
      (x) => typeof x === "string" && x.length < 150 && /^[\w-]+$/.test(x),
    ),
    denied,
    403,
  );
  const nonce = await challenges.findOneAndDelete({
    _id: b.nonce,
    digest,
    path,
    expiresAt: { $gt: new Date() },
  });
  check(nonce, "Mã xác thực đã dùng hoặc hết hạn. Thử lại.", 403);
  const raw = Buffer.from(b.publicKey, "base64url"),
    sig = Buffer.from(b.signature, "base64url");
  check(raw.length === 65 && raw[0] === 4 && sig.length === 64, denied, 403);
  let ok = false;
  try {
    const key = await webcrypto.subtle.importKey(
      "raw",
      raw,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    ok = await webcrypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sig,
      Buffer.from(b.nonce),
    );
  } catch {}
  check(ok, denied, 403);
  const device = hash(raw),
    now = Date.now();
  check(!(await blocks.findOne({ _id: device })), "Thiết bị đã bị chặn", 403);
  const redeem = path === "/api/redeem";
  const filter = {
    digest,
    state: "allow",
    device: redeem ? { $in: [null, device] } : device,
    $or: [{ expiry: 0 }, { expiry: { $gt: now } }],
  };
  const row = await licenses.findOneAndUpdate(
    filter,
    { $set: { device, lastuse: now, binding: "p256" }, $inc: { hits: 1 } },
    { projection: { expiry: 1, device: 1 } },
  );
  if (!row) {
    const current = await licenses.findOne({ digest });
    check(
      current &&
        current.state === "allow" &&
        (!current.expiry || current.expiry > now),
      "Key đã bị khóa, xóa hoặc hết hạn",
      403,
    );
    check(current.device, "Bạn cần Redeem key trước.", 403);
    check(
      false,
      "Key đã gắn với thiết bị khác. Liên hệ admin để đặt lại.",
      403,
    );
  }
  return {
    valid: true,
    exists: true,
    redeemed: true,
    firstRedeem: !row.device,
    expiry: Number(row.expiry),
  };
}
const cookies = local ? "noa" : "__Host-noa";
// Load only the public UI. Secrets, test files and server source stay private.
const version = "noa-render-v5";
const ui = new Map();
for (const [file, type] of [
  ["index.html", "text/html"],
  ["style.css", "text/css"],
  ["app.js", "text/javascript"],
]) {
  const body = readFileSync(new URL("./ui/" + file, import.meta.url), "utf8");
  const page = file === "index.html";
  const resource = { body, type };
  for (const route of page
    ? ["/", "/admin", "/admin/"]
    : ["/" + file, "/noa-dark-v3/" + file]) {
    ui.set(route, resource);
  }
}
createServer(async (req, res) => {
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Noa-Version", version);
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; connect-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  );
  const send = (data, type = "application/json") => {
    res.setHeader("Content-Type", type + "; charset=utf-8");
    res.end(type === "application/json" ? JSON.stringify(data) : data);
  };
  try {
    const path = req.url.split("?")[0],
      post = req.method === "POST",
      now = Date.now();
    if (path === "/health" || path === "/api/status") {
      await db.command({ ping: 1 });
      return send({ ok: true });
    }
    if (!post && ["GET", "HEAD"].includes(req.method)) {
      if (path === "/version") return send(version, "text/plain");
      if (path === "/admin/") {
        res.writeHead(308, { Location: "/admin" });
        return res.end();
      }
      const resource = ui.get(path);
      if (resource) return send(resource.body, resource.type);
    }
    check(
      path.startsWith("/api/") || path.startsWith("/raw/"),
      "Không tìm thấy",
      404,
    );
    check(post || req.method === "GET", "Method", 405);
    if (post && req.headers.origin) {
      const origin = (local ? "http://" : "https://") + req.headers.host;
      check(req.headers.origin === origin, "Nguồn yêu cầu không hợp lệ", 403);
    }
    // EDGE_SECRET authenticates forwarded IP metadata only. Both hosts require
    // identical admin sessions and key checks, even on requests via the proxy.
    const trustedProxy =
      EDGE_SECRET?.length >= 32 &&
      same(req.headers["x-edge-secret"], EDGE_SECRET);
    const forwarded = req.headers["x-forwarded-for"]?.split(",").at(-1)?.trim();
    const candidates = local
      ? []
      : [
          trustedProxy ? req.headers["x-client-ip"] : null,
          req.headers["cf-connecting-ip"],
          forwarded,
        ];
    const ip =
      candidates.find((x) => typeof x === "string" && isIP(x)) ||
      req.socket.remoteAddress;
    limit(ip, 180);
    let b = {};
    if (post) {
      check(
        req.headers["content-type"]?.split(";")[0] === "application/json",
        "Cần JSON",
        415,
      );
      let size = 0,
        parts = [];
      for await (const p of req) {
        size += p.length;
        check(size <= 6500000, "File quá lớn", 413);
        parts.push(p);
      }
      try {
        b = JSON.parse(Buffer.concat(parts).toString());
      } catch {
        check(false);
      }
      check(b && typeof b === "object");
    }
    const token = hash(
      ADMIN_PASSWORD +
        "|" +
        (req.headers.cookie
          ?.split(/; */)
          .find((i) => i.startsWith(cookies + "="))
          ?.slice(cookies.length + 1) || ""),
    );
    function cookie(v, age) {
      res.setHeader(
        "Set-Cookie",
        cookies +
          "=" +
          v +
          "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" +
          age +
          (local ? "" : "; Secure"),
      );
    }
    if (path === "/api/login" && post) {
      limit("login" + ip, 8);
      limit("login:global", 60);
      check(
        same(str(b.password, 512), ADMIN_PASSWORD.trim()),
        "Sai mật khẩu",
        401,
      );
      const secret = uid() + uid();
      await sessions.insertOne({
        _id: hash(ADMIN_PASSWORD + "|" + secret),
        expiresAt: new Date(now + 28800000),
      });
      cookie(secret, 28800);
      return send({ ok: true });
    }
    if (post && path === "/api/exists") {
      limit("exists:" + ip, 30);
      return send({
        exists: Boolean(
          await licenses.findOne(
            { digest: hash(str(b.key, 100)) },
            { projection: { _id: 1 } },
          ),
        ),
      });
    }
    if (post && path === "/api/challenge") {
      limit("proof:" + ip, 45);
      return send(await issue(b));
    }
    if (post && signedRoutes.includes(path)) return send(await verify(b, path));
    if (/^\/raw\/[a-f0-9]{32}$/.test(path)) {
      const f = await files.findOne({ _id: path.slice(5) });
      check(f, "Không tìm thấy file", 404);
      if (f.scope === "private") {
        check(post, "Cần xác thực thiết bị", 403);
        await verify(b, path);
      }
      return send(f.body, "text/plain");
    }
    check(
      await sessions.findOne({ _id: token, expiresAt: { $gt: new Date(now) } }),
      "Cần đăng nhập",
      401,
    );
    if (path === "/api/logout" && post) {
      await sessions.deleteOne({ _id: token });
      cookie("", 0);
      return send({ ok: true });
    }
    if (path === "/api/dashboard") {
      const [keys, docs, blocked, log] = await Promise.all([
        licenses
          .find({}, { projection: { digest: 0, _id: 0 } })
          .sort({ created: -1 })
          .toArray(),
        files
          .find({}, { projection: { body: 0, _id: 0 } })
          .sort({ updated: -1 })
          .toArray(),
        blocks.find({}, { projection: { _id: 0 } }).toArray(),
        events
          .find({}, { projection: { _id: 0 } })
          .sort({ created: -1 })
          .limit(100)
          .toArray(),
      ]);
      return send({ keys, files: docs, blocks: blocked, events: log });
    }
    check(post, "Không tìm thấy", 404);
    const id = b.id === undefined ? uid() : str(b.id, 32);
    check(/^[a-f0-9]{32}$/.test(id));
    const expiry = () => {
      check(Number.isInteger(b.days) && b.days >= 0 && b.days <= 36500);
      return b.days ? now + b.days * 86400000 : 0;
    };
    const label = () => str(b.label ?? "", 80, 0);

    if (path === "/api/create") {
      const count = b.count ?? 1,
        keys = [],
        end = expiry(),
        device = null,
        note = label();
      check(Number.isInteger(count) && count >= 1 && count <= 50);
      const docs = [];
      for (let i = 0; i < count; i++) {
        const k = newKey(),
          id = uid();
        keys.push(k);
        docs.push({
          _id: id,
          id,
          digest: hash(k),
          hint: k.slice(-8),
          label: note,
          state: "allow",
          device,
          expiry: end,
          created: now,
          hits: 0,
          lastuse: null,
        });
      }
      await licenses.insertMany(docs);
      await audit("Tạo " + count + " key · " + note);
      return send({ keys });
    }
    if (path === "/api/key") {
      const action = b.action;
      let row;
      if (action === "delete")
        row = await licenses.findOneAndDelete({ _id: id });
      else {
        let patch;
        if (["allow", "deny"].includes(action)) patch = { state: action };
        else if (action === "expiry") patch = { expiry: expiry() };
        else if (action === "device") patch = { device: null, binding: null };
        else check(false);
        row = await licenses.findOneAndUpdate({ _id: id }, { $set: patch });
      }
      check(row, "Không tìm thấy key", 404);
      await audit(
        {
          delete: "Xóa",
          allow: "Whitelist",
          deny: "Blacklist",
          expiry: "Đổi hạn",
          device: "Đặt lại thiết bị",
        }[action] +
          " · " +
          row.hint,
      );
    } else if (path === "/api/block") {
      const device = str(b.digest, 64);
      check(device && /^[0-9a-f]{64}$/.test(device));
      if (b.remove === true) await blocks.deleteOne({ _id: device });
      else
        await blocks.updateOne(
          { _id: device },
          { $set: { device, label: label() } },
          { upsert: true },
        );
      await audit(
        (b.remove === true ? "Bỏ chặn " : "Chặn ") + device.slice(0, 12),
      );
    } else if (path === "/api/file") {
      if (b.action === "read") {
        const f = await files.findOne({ _id: id }, { projection: { _id: 0 } });
        check(f, "File đã bị xóa", 404);
        return send(f);
      }
      if (b.action === "delete") {
        await files.deleteOne({ _id: id });
        await audit("Xóa file · " + id.slice(0, 8));
      } else {
        const name = str(b.name);
        check(
          ["private", "public"].includes(b.scope) &&
            typeof b.body === "string" &&
            !b.body.includes("\0") &&
            Buffer.byteLength(b.body) <= 1048576,
          "Chỉ hỗ trợ văn bản UTF-8 tối đa 1 MiB",
        );
        const doc = { name, body: b.body, scope: b.scope, updated: now };
        if (b.id) {
          check(Number.isSafeInteger(b.updated));
          doc.updated = Math.max(now, b.updated + 1);
          check(
            (
              await files.updateOne(
                { _id: id, updated: b.updated },
                { $set: doc },
              )
            ).matchedCount,
            "File đã thay đổi, hãy mở lại",
            409,
          );
        } else await files.insertOne({ _id: id, id, ...doc });
        await audit("Lưu file · " + name + " · " + b.scope);
      }
    } else check(false, "Không tìm thấy", 404);
    send({ ok: true, id });
  } catch (e) {
    res.statusCode = e.status || 500;
    if (!e.status) console.error(e.code || e.name);
    send({ error: e.status ? e.message : "Lỗi máy chủ" });
  }
}).listen(Number(PORT), local ? "127.0.0.1" : "0.0.0.0");
