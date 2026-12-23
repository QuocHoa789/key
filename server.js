import { createServer } from "node:http";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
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
if (!local && (!MONGODB_URI || !EDGE_SECRET || EDGE_SECRET.length < 32))
  throw Error("Thiếu MONGODB_URI hoặc EDGE_SECRET (32+ ký tự)");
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
  const reason = e.code === 18 || e.code === 8000 ? 'Kiểm tra database user và password đã mã hóa trong URI.'
    : e.code === 13 ? 'Database user cần quyền readWrite trên noa.'
    : e.name === 'MongoParseError' ? 'Sai định dạng MONGODB_URI.'
    : e.name === 'MongoServerSelectionError' ? 'Kiểm tra các dải Outbound Render trong Atlas IP Access List, hostname và trạng thái cluster.'
    : 'Kiểm tra MONGODB_URI, quyền readWrite trên noa và mạng.'
  console.error('MongoDB startup failed', e.name, e.code ?? '', reason)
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
async function verify(b, bind) {
  const digest = hash(str(b.key, 100)),
    device = hash(str(b.hwid, 256)),
    now = Date.now();
  check(
    !(await blocks.findOne({ _id: device })),
    "Key hoặc HWID không hợp lệ, đã bị chặn hoặc hết hạn",
    403,
  );
  // Match and bind in one operation so concurrent devices cannot claim the same key.
  const filter = {
    digest,
    state: "allow",
    device: { $in: [null, device] },
    $or: [{ expiry: 0 }, { expiry: { $gt: now } }],
  };
  const opt = { projection: { expiry: 1 } };
  const row = bind
    ? await licenses.findOneAndUpdate(
        filter,
        { $set: { device, lastuse: now }, $inc: { hits: 1 } },
        opt,
      )
    : await licenses.findOne(filter, opt);
  check(row, "Key hoặc HWID không hợp lệ, đã bị chặn hoặc hết hạn", 403);
  return { valid: true, expiry: Number(row.expiry) };
}
const cookies = local ? "noa" : "__Host-noa";
createServer(async (req, res) => {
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
    if (local && ["/", "/admin", "/app.js", "/style.css"].includes(path)) {
      const page = ["/", "/admin"].includes(path);
      return send(
        readFileSync("ui" + (page ? "/index.html" : path)),
        page
          ? "text/html"
          : path.endsWith("js")
            ? "text/javascript"
            : "text/css",
      );
    }
    check(
      local || same(req.headers["x-edge-secret"], EDGE_SECRET),
      "Forbidden",
      403,
    );
    const ip = local ? req.socket.remoteAddress : req.headers["x-client-ip"];
    limit(ip, 180);
    check(post || req.method === "GET", "Method", 405);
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
    if (post && ["/api/check", "/api/verify"].includes(path))
      return send(await verify(b, path === "/api/verify"));
    if (/^\/raw\/[a-f0-9]{32}$/.test(path)) {
      const f = await files.findOne({ _id: path.slice(5) });
      check(f, "Không tìm thấy file", 404);
      if (f.scope === "private") {
        check(post, "Cần key và HWID", 403);
        await verify(b, true);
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
    const hwid = () => (b.hwid ? hash(str(b.hwid, 256)) : null);
    if (path === "/api/create") {
      const count = b.count ?? 1,
        keys = [],
        end = expiry(),
        device = hwid(),
        note = label();
      check(Number.isInteger(count) && count >= 1 && count <= 50);
      const docs = [];
      for (let i = 0; i < count; i++) {
        const k = "NOA-" + randomBytes(18).toString("base64url"),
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
        else if (action === "device") patch = { device: hwid() };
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
          device: "Đổi HWID",
        }[action] +
          " · " +
          row.hint,
      );
    } else if (path === "/api/block") {
      const device = b.digest ? str(b.digest, 64) : hwid();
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
