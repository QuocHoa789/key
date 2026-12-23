import { createServer } from "node:http";
import {
  createCipheriv,
  createDecipheriv,
  hkdfSync,
  scryptSync,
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

import { MongoClient, ObjectId } from "mongodb";
if (!MONGODB_URI) throw Error("Thiếu MONGODB_URI");
if (ADMIN_PASSWORD.trim().length > 512) throw Error("ADMIN_PASSWORD quá dài");
let client, db;
try {
  client = new MongoClient(MONGODB_URI, {
    maxPoolSize: 10,
    serverSelectionTimeoutMS: 15000,
    appName: "VexzKey",
  });
  await client.connect();
  db = client.db("noa");
  await db.command({ ping: 1 });
  await Promise.all([
    db
      .collection("licenses")
      .createIndexes([
        { key: { digest: 1 }, unique: true },
        {
          key: { rbToken: 1 },
          partialFilterExpression: { rbToken: { $type: "string" } },
        },
        { key: { created: -1 } },
      ]),
    db.collection("links").createIndex({ created: -1 }),
    db
      .collection("passes")
      .createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 }),
    db.collection("claims").createIndex({ link: 1 }),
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
  links = db.collection("links"),
  claims = db.collection("claims"),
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
const MAX_FILE = 10 * 1024 * 1024;
const dedicated = process.env.KEY_ENCRYPTION_KEY;
if (dedicated && Buffer.byteLength(dedicated) < 32)
  throw Error("KEY_ENCRYPTION_KEY cần ít nhất 32 byte");
if (process.env.PROXY_ONLY === "1" && !local && !(EDGE_SECRET?.length >= 32))
  throw Error("PROXY_ONLY cần EDGE_SECRET");
const keyring = new Map();
for (const [name, secret] of [
  ["vault", dedicated],
  ["edge", EDGE_SECRET?.length >= 32 ? EDGE_SECRET : null],
]) {
  if (secret)
    keyring.set(
      name,
      hkdfSync("sha256", secret, "vexzkey-v6", "license-display", 32),
    );
}
keyring.set("password", scryptSync(ADMIN_PASSWORD, "vexzkey-backup-v6", 32));
function seal(id, value) {
  const source = keyring.keys().next().value,
    iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", keyring.get(source), iv);
  cipher.setAAD(Buffer.from(id));
  const data = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final(),
    cipher.getAuthTag(),
  ]);
  return { source, iv: iv.toString("base64"), data: data.toString("base64") };
}
function displayKey({ sealed, ...row }) {
  let key = null;
  if (sealed) {
    try {
      const bytes = Buffer.from(sealed.data, "base64");
      const dec = createDecipheriv(
        "aes-256-gcm",
        keyring.get(sealed.source),
        Buffer.from(sealed.iv, "base64"),
      );
      dec.setAAD(Buffer.from(row.id));
      dec.setAuthTag(bytes.subarray(-16));
      key = Buffer.concat([
        dec.update(bytes.subarray(0, -16)),
        dec.final(),
      ]).toString("utf8");
    } catch {}
  }
  return { ...row, key, unreadable: Boolean(sealed && !key) };
}
let active = 0,
  heavy = 0,
  healthUntil = 0;
function reserve(res, large = false) {
  check(large ? heavy < 3 : active < 64, "Máy chủ đang bận. Hãy thử lại.", 503);
  if (large) heavy++;
  else active++;
  let released = false;
  const free = () => {
    if (!released) {
      released = true;
      if (large) heavy--;
      else active--;
    }
  };
  res.once("finish", free);
  res.once("close", free);
}
const rates = new Map();
function limit(id, n) {
  const now = Date.now();
  check(rates.has(id) || rates.size < 25000, "Quá nhiều yêu cầu", 429);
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
  "/api/reset-hwid",
  "/api/roblox-pair",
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
  const reset = path === "/api/reset-hwid";
  const redeem = path === "/api/redeem";
  const filter = {
    digest,
    state: "allow",
    device: redeem ? { $in: [null, device] } : device,
    $or: [{ expiry: 0 }, { expiry: { $gt: now } }],
  };
  if (path === "/api/roblox-pair") {
    const pair = uid();
    const linked = await licenses.findOneAndUpdate(
      { ...filter, binding: "p256", rbDevice: null },
      { $set: { pairHash: hash(pair), pairUntil: now + 300000 } },
    );
    check(
      linked,
      "Dùng trình duyệt đã Redeem. Nếu đã ghép Roblox, cần reset trước khi đổi máy.",
      403,
    );
    return { pair, seconds: 300 };
  }
  const row = await licenses.findOneAndUpdate(
    filter,
    reset
      ? { $set: clearBinding }
      : { $set: { device, lastuse: now, binding: "p256" }, $inc: { hits: 1 } },
    { projection: { expiry: 1, device: 1, id: 1, sealed: 1 } },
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
  // Only remember a legacy key after successful device and license checks.
  if (!row.sealed) {
    await licenses.updateOne(
      { _id: row._id, digest, sealed: null },
      { $set: { sealed: seal(row.id, str(b.key, 100)) } },
    );
  }
  if (reset) {
    await audit("Người dùng đặt lại HWID · " + row.id.slice(-8));
    return { reset: true };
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
// API credentials stay on Render. Never send the shortening request URL to the client.
const services = [
  {
    name: "Link4M",
    endpoint: "https://link4m.co/api-shorten/v2",
    param: "api",
    key: process.env.LINK4M_API_KEY?.trim(),
    hosts:
      process.env.LINK4M_SHORT_HOSTS ||
      "link4m.co,link4m.com,link4m.net,link4m.org",
  },
  {
    name: "AzLink",
    endpoint: "https://azlink.io/st",
    param: "apikey",
    key: process.env.AZLINK_API_KEY?.trim(),
    hosts: process.env.AZLINK_SHORT_HOSTS || "azlink.io",
  },
].filter((x) => x.key);
function readShortURL(obj) {
  if (typeof obj === "string") return obj;
  if (
    !obj ||
    typeof obj !== "object" ||
    obj.success === false ||
    ["error", "failed", "fail"].includes(String(obj.status).toLowerCase())
  )
    throw Error();
  const item = obj.data ?? obj.result;
  return (
    obj.shortenedUrl ||
    obj.short_url ||
    obj.shortened_url ||
    obj.shortUrl ||
    obj.shortlink ||
    obj.short_link ||
    obj.link ||
    obj.url ||
    (item && readShortURL(item))
  );
}
// Public errors and logs never include request URLs, API credentials or callback tokens.
async function shortenLink4M(service, dest, secret) {
  let http = 0;
  function fail(code, message) {
    console.warn("Link4M", code, "HTTP", http);
    check(false, "Link4M [" + code + "] " + message, 502);
  }
  let key = service.key.replace(/^(['"])(.*)\1$/, "$2").trim();
  if (key.startsWith("https://")) {
    let parsed;
    try {
      parsed = new URL(key);
    } catch {}
    if (
      parsed?.origin !== "https://link4m.co" ||
      parsed.pathname !== "/api-shorten/v2"
    )
      fail("CONFIG", "Kiểm tra LINK4M_API_KEY trên Render.");
    key = parsed.searchParams.get("api")?.trim() || "";
  }
  if (!key || /[\s?&#]/.test(key))
    fail("CONFIG", "LINK4M_API_KEY chỉ cần chứa khóa.");
  const endpoint = new URL(service.endpoint);
  endpoint.searchParams.set("api", key);
  endpoint.searchParams.set("url", dest);
  let resp, body;
  try {
    resp = await fetch(endpoint.href, {
      signal: AbortSignal.timeout(30000),
      redirect: "manual",
      headers: { Accept: "application/json, text/plain, */*" },
    });
    http = resp.status;
    body = (await resp.text()).trim();
  } catch (e) {
    if (e.name === "TimeoutError" || e.name === "AbortError")
      fail("TIMEOUT", "Máy chủ Link4M chưa phản hồi sau 30 giây.");
    fail("NETWORK", "Render chưa kết nối được tới Link4M.");
  }
  if (http === 429) fail("RATE", "Quá nhiều yêu cầu. Vui lòng thử lại sau.");
  if (
    resp.headers.get("cf-mitigated") === "challenge" ||
    (/^</.test(body) &&
      /cf-chl-|cf-error-details|Attention Required! \| Cloudflare|challenge-platform|cf-browser-verification/i.test(
        body,
      ) &&
      [200, 403, 503].includes(http))
  )
    fail(
      "CF-" + http,
      "Cloudflare phía Link4M chặn hoặc yêu cầu xác minh kết nối từ máy chủ.",
    );
  if (http >= 500) fail("HTTP-" + http, "Dịch vụ Link4M đang gặp lỗi.");
  let value, obj;
  if ([301, 302, 303, 307, 308].includes(http)) {
    const location = resp.headers.get("location");
    if (location)
      try {
        value = new URL(location, service.endpoint).href;
      } catch {}
  } else {
    if (/^https?:\/\//i.test(body)) value = body;
    else
      try {
        obj = JSON.parse(body);
      } catch {}
    if (
      !resp.ok ||
      obj?.success === false ||
      ["error", "failed", "fail"].includes(String(obj?.status).toLowerCase())
    ) {
      const msg = String(obj?.message || obj?.error || "").toLowerCase();
      if (
        http === 401 ||
        /api[ _-]?key|invalid api|api token|invalid token|khóa api|token không/.test(
          msg,
        )
      )
        fail("AUTH", "Kiểm tra LINK4M_API_KEY trên Render.");
      if (/domain|destination|url|tên miền|liên kết/.test(msg))
        fail(
          "DEST",
          "Link4M từ chối URL đích. Kiểm tra PUBLIC_ORIGIN và quy định tên miền.",
        );
      if (/limit|quota|giới hạn/.test(msg))
        fail("LIMIT", "Tài khoản Link4M đã chạm hạn mức.");
      if (!resp.ok) fail("HTTP-" + http, "Link4M từ chối yêu cầu từ máy chủ.");
      fail(
        "REJECTED",
        "Link4M trả trạng thái lỗi. Kiểm tra tài khoản và quyền API.",
      );
    }
    if (/^</.test(body))
      fail("HTML", "Link4M trả về trang web thay vì dữ liệu API.");
    if (!value)
      try {
        value = readShortURL(obj);
      } catch {}
  }
  if (typeof value !== "string" || !value.trim())
    fail("FORMAT", "Phản hồi thiếu URL rút gọn.");
  value = value.trim();
  if (value.length > 2048 || /\s/.test(value))
    fail("FORMAT", "URL rút gọn không hợp lệ.");
  let out, decoded;
  try {
    out = new URL(value.startsWith("//") ? "https:" + value : value);
    decoded = decodeURIComponent(out.href);
  } catch {
    fail("FORMAT", "Không đọc được URL rút gọn.");
  }
  if (
    decoded.includes(secret) ||
    decoded.includes(key) ||
    out.username ||
    out.password ||
    out.port ||
    out.search ||
    out.hash ||
    !["https:", "http:"].includes(out.protocol) ||
    out.pathname === "/" ||
    out.pathname === endpoint.pathname
  )
    fail("URL", "Link4M trả về URL không an toàn hoặc không phải link ngắn.");
  const hosts = service.hosts.split(",").map((x) => x.trim().toLowerCase());
  if (
    !hosts.includes(out.hostname) &&
    !(out.hostname.startsWith("www.") && hosts.includes(out.hostname.slice(4)))
  ) {
    console.warn("Link4M HOST", out.hostname);
    fail(
      "HOST",
      "Tên miền link ngắn chưa được cho phép. Admin kiểm tra Render Logs.",
    );
  }
  out.protocol = "https:";
  return out.href;
}
async function shorten(service, dest, secret) {
  if (service.name === "Link4M") return shortenLink4M(service, dest, secret);
  try {
    const requestURL = new URL(service.endpoint);
    requestURL.searchParams.set(service.param, service.key);
    requestURL.searchParams.set("url", dest);
    const resp = await fetch(requestURL.href, {
      signal: AbortSignal.timeout(12000),
      redirect: "manual",
      headers: { Accept: "application/json, text/plain, */*" },
    });
    let value;
    if ([301, 302, 303, 307, 308].includes(resp.status)) {
      const loc = resp.headers.get("location");
      if (!loc) throw Error();
      value = new URL(loc, service.endpoint).href;
    } else {
      if (!resp.ok) throw Error();
      const body = (await resp.text()).trim();
      value = body.startsWith("https://")
        ? body
        : readShortURL(JSON.parse(body));
    }
    if (typeof value !== "string" || value.length > 2048 || /\s/.test(value))
      throw Error();
    const out = new URL(value);
    if (
      out.protocol !== "https:" ||
      out.username ||
      out.password ||
      out.port ||
      !service.hosts
        .split(",")
        .map((x) => x.trim())
        .includes(out.hostname) ||
      out.search ||
      out.hash ||
      out.pathname === "/" ||
      out.pathname === new URL(service.endpoint).pathname ||
      decodeURIComponent(out.href).includes(service.key) ||
      decodeURIComponent(out.href).includes(secret)
    )
      throw Error();
    return out.href;
  } catch {
    check(
      false,
      "Không tạo được link. Kiểm tra khóa API, định dạng phản hồi và tên miền link ngắn.",
      502,
    );
  }
}
// One active lease per license. The client receives a new bearer token on each check.
const leaseMs = 150000;
const clearRoblox = {
  rbToken: null,
  rbUntil: 0,
  rbSeen: 0,
  pairHash: null,
  pairUntil: 0,
};
const clearBinding = {
  device: null,
  binding: null,
  rbDevice: null,
  ...clearRoblox,
};
function activeLicense(now) {
  return { state: "allow", $or: [{ expiry: 0 }, { expiry: { $gt: now } }] };
}
async function roblox(b, heartbeat) {
  const now = Date.now();
  const next = randomBytes(32).toString("hex");
  const lease = {
    rbToken: hash(next),
    rbUntil: now + leaseMs,
    rbSeen: now,
    lastuse: now,
  };
  let row;
  if (heartbeat) {
    const token = str(b.token, 64);
    check(/^[a-f0-9]{64}$/.test(token), "Mã phiên không hợp lệ", 403);
    const filter = {
      rbToken: hash(token),
      rbUntil: { $gt: now },
      ...activeLicense(now),
    };
    const current = await licenses.findOne(filter, {
      projection: { device: 1, rbDevice: 1 },
    });
    check(
      current && current.rbDevice,
      "Phiên đã hết hạn, bị thay thế hoặc key đã bị thu hồi.",
      403,
    );
    check(
      !(await blocks.findOne({
        _id: { $in: [current.device, current.rbDevice] },
      })),
      "Thiết bị đã bị chặn",
      403,
    );
    row = await licenses.findOneAndUpdate(
      { ...filter, _id: current._id },
      { $set: lease },
      { projection: { expiry: 1 } },
    );
  } else {
    const key = str(b.key, 100),
      digest = hash(key),
      installation = str(b.installation, 64);
    check(/^[a-f0-9]{64}$/.test(installation), "Mã cài đặt không hợp lệ");
    const rbDevice = hash("roblox:" + installation);
    const current = await licenses.findOne({ digest, ...activeLicense(now) });
    check(current, "Key không tồn tại, bị khóa hoặc hết hạn.", 403);
    check(
      !(await blocks.findOne({
        _id: { $in: [rbDevice, current.device].filter(Boolean) },
      })),
      "Thiết bị đã bị chặn",
      403,
    );
    const filter = {
      _id: current._id,
      digest,
      ...activeLicense(now),
      device: current.device ?? null,
      rbDevice: current.rbDevice ?? null,
    };
    const patch = { ...lease, rbDevice, pairHash: null, pairUntil: 0 };
    if (!current.device) {
      Object.assign(patch, { device: rbDevice, binding: "roblox" });
    } else if (current.rbDevice !== rbDevice) {
      check(
        current.binding === "p256" && !current.rbDevice,
        "Key đã liên kết với thiết bị khác.",
        403,
      );
      check(
        typeof b.pair === "string" && /^[a-f0-9]{32}$/.test(b.pair),
        "Hãy lấy mã Ghép Roblox trên trình duyệt đã Redeem.",
        403,
      );
      filter.pairHash = hash(b.pair);
      filter.pairUntil = { $gt: now };
    }
    if (!current.sealed) patch.sealed = seal(current.id, key);
    row = await licenses.findOneAndUpdate(
      filter,
      { $set: patch, $inc: { hits: 1 } },
      { projection: { expiry: 1 } },
    );
  }
  check(row, "Phiên đã thay đổi hoặc mã ghép không hợp lệ. Hãy thử lại.", 403);
  const ttlMs = Math.min(leaseMs, (row.expiry || now + leaseMs) - now);
  return { valid: true, token: next, expiry: row.expiry, interval: 60, ttlMs };
}

const version = "vexzkey-v14";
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
ui.set("/api/sdk", {
  type: "text/plain",
  body: readFileSync(new URL("./sdk.lua", import.meta.url), "utf8"),
});
const server = createServer(
  {
    requestTimeout: 90000,
    headersTimeout: 12000,
    keepAliveTimeout: 5000,
    maxHeaderSize: 16384,
    connectionsCheckingInterval: 5000,
  },
  async (req, res) => {
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-VexzKey-Version", version);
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
      if (path === "/health" && !post) {
        if (healthUntil < Date.now()) {
          await db.command({ ping: 1 });
          healthUntil = Date.now() + 5000;
        }
        return send({ ok: true });
      }
      const trustedProxy =
        EDGE_SECRET?.length >= 32 &&
        same(req.headers["x-edge-secret"], EDGE_SECRET);
      if (!local && process.env.PROXY_ONLY === "1")
        check(trustedProxy, "Chỉ truy cập qua Cloudflare", 403);
      const forwarded = req.headers["x-forwarded-for"]
        ?.split(",")
        .at(-1)
        ?.trim();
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
      limit(ip, 240);

      reserve(res);
      if (path === "/api/status" && !post) {
        if (healthUntil < Date.now()) {
          await db.command({ ping: 1 });
          healthUntil = Date.now() + 5000;
        }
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
      const token = hash(
        ADMIN_PASSWORD +
          "|" +
          (req.headers.cookie
            ?.split(/; */)
            .find((i) => i.startsWith(cookies + "="))
            ?.slice(cookies.length + 1) || ""),
      );

      const fileRequest = path === "/api/file";
      if (fileRequest) {
        check(post, "Method", 405);
        limit("file:" + ip, 30);
        check(
          await sessions.findOne({
            _id: token,
            expiresAt: { $gt: new Date() },
          }),
          "Cần đăng nhập",
          401,
        );
        reserve(res, true);
      }
      let b = {};
      if (post) {
        const type = req.headers["content-type"]?.split(";")[0];
        const framed = fileRequest && type === "application/octet-stream";
        check(framed || type === "application/json", "Cần JSON", 415);
        const max = fileRequest ? MAX_FILE + 4096 : 16384;
        check(
          Number(req.headers["content-length"] || 0) <= max,
          "Yêu cầu quá lớn",
          413,
        );
        let size = 0;
        const chunks = [];
        for await (const part of req) {
          size += part.length;
          check(size <= max, "Yêu cầu quá lớn", 413);
          chunks.push(part);
        }
        const buf = Buffer.concat(chunks, size);
        try {
          const decoder = new TextDecoder("utf-8", {
            fatal: true,
            ignoreBOM: true,
          });
          if (framed) {
            const i = buf.indexOf(10);
            if (i < 1 || i > 4095) throw Error();
            b = JSON.parse(decoder.decode(buf.subarray(0, i)));
            b.action = "save";
            b.body = decoder.decode(buf.subarray(i + 1));
          } else b = JSON.parse(decoder.decode(buf));
        } catch {
          check(false, "Nội dung không hợp lệ");
        }
        check(b && typeof b === "object" && !Array.isArray(b));
      }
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
      if (post && path === "/api/start") {
        limit("start:" + ip, 15);
        const link = str(b.link, 32),
          ticket = str(b.ticket, 64);
        check(/^[a-f0-9]{32}$/.test(link) && /^[a-f0-9]{64}$/.test(ticket));
        const receipt = hash(link + ":" + ticket);
        check(
          await links.findOne({ _id: link }, { projection: { _id: 1 } }),
          "Link đã bị xóa hoặc không tồn tại.",
          410,
        );
        if (await claims.findOne({ _id: receipt }))
          return send({ existing: true });
        check(
          await links.findOne({
            _id: link,
            active: true,
            $expr: { $lt: ["$used", "$quota"] },
          }),
          "Link đã tạm dừng, hết lượt hoặc không tồn tại.",
          410,
        );
        check(
          services.length,
          "Chưa cấu hình dịch vụ vượt link trên Render.",
          503,
        );
        if (!b.provider)
          return send({ providers: services.map((x) => x.name) });
        const service = services.find((x) => x.name === b.provider);
        check(service, "Dịch vụ không khả dụng");
        limit("short:" + ip, 6);
        limit("short:global", 120);
        const code = randomBytes(32).toString("hex");
        const origin =
          process.env.PUBLIC_ORIGIN || "https://key.qh123.workers.dev";
        check(
          /^https:\/\/[a-z0-9.-]+$/.test(origin),
          "PUBLIC_ORIGIN không hợp lệ",
          503,
        );
        const url = await shorten(
          service,
          origin + "/?start=" + link + "&pass=" + code,
          code,
        );
        await db.collection("passes").insertOne({
          _id: hash(code),
          receipt,
          provider: service.name,
          expiresAt: new Date(Date.now() + 300000),
        });
        return send({ url });
      }
      if (post && path === "/api/claim") {
        limit("claim:" + ip, 12);
        const personal = b.claim !== undefined;
        let source = b.link;
        if (personal) {
          const claim = str(b.claim, 64);
          check(/^[a-f0-9]{64}$/.test(claim));
          source = (
            await claims.findOne({ _id: claim }, { projection: { link: 1 } })
          )?.link;
          check(
            source && claim === hash(source + ":" + str(b.ticket, 64)),
            "Link này chỉ dùng được trên trình duyệt đã nhận key.",
            403,
          );
        }
        const link = str(source, 32),
          ticket = str(b.ticket, 64);
        check(/^[a-f0-9]{32}$/.test(link) && /^[a-f0-9]{64}$/.test(ticket));
        const receipt = hash(link + ":" + ticket);
        const result = await client.withSession((session) =>
          session.withTransaction(
            async () => {
              const prior = await claims.findOne({ _id: receipt }, { session });
              if (prior) {
                const saved = await licenses.findOne(
                  { _id: prior.license },
                  { session },
                );
                check(
                  saved &&
                    saved.state === "allow" &&
                    (!saved.expiry || saved.expiry > Date.now()),
                  "Key đã bị thu hồi hoặc hết hạn.",
                  410,
                );
                const { key } = displayKey(saved);
                check(key, "Không thể đọc key. Liên hệ quản trị viên.", 503);
                return { key, expiry: saved.expiry };
              }
              check(!personal, "Link không còn hiệu lực.", 410);
              check(
                typeof b.pass === "string" && /^[0-9a-f]{64}$/.test(b.pass),
                "Bạn cần vượt link trước.",
                403,
              );
              const pass = await db.collection("passes").findOneAndDelete(
                {
                  _id: hash(b.pass),
                  receipt,
                  expiresAt: { $gt: new Date() },
                  provider: { $in: services.map((x) => x.name) },
                },
                { session },
              );
              check(pass, "Mã đã hết hạn, đã dùng hoặc sai trình duyệt.", 403);
              const campaign = await links.findOneAndUpdate(
                {
                  _id: link,
                  active: true,
                  $expr: { $lt: ["$used", "$quota"] },
                },
                { $inc: { used: 1 } },
                { session },
              );
              check(
                campaign,
                "Link đã tạm dừng, hết lượt hoặc không tồn tại.",
                410,
              );
              const id = uid(),
                key = newKey(),
                created = Date.now(),
                expiry = campaign.days ? created + campaign.days * 86400000 : 0;
              await licenses.insertOne(
                {
                  _id: id,
                  id,
                  digest: hash(key),
                  sealed: seal(id, key),
                  hint: key.slice(-8),
                  label: "Link · " + campaign.label,
                  link,
                  state: "allow",
                  device: null,
                  expiry,
                  created,
                  hits: 0,
                  lastuse: null,
                },
                { session },
              );
              await claims.insertOne(
                { _id: receipt, license: id, link },
                { session },
              );
              return { key, expiry };
            },
            {
              readConcern: { level: "snapshot" },
              writeConcern: { w: "majority" },
            },
          ),
        );
        return send({ ...result, claim: receipt });
      }
      if (
        post &&
        (path === "/api/roblox-verify" || path === "/api/roblox-heartbeat")
      ) {
        const heartbeat = path.endsWith("heartbeat");
        limit((heartbeat ? "beat:" : "rb:") + ip, heartbeat ? 120 : 20);
        return send(await roblox(b, heartbeat));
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
      if (post && signedRoutes.includes(path))
        return send(await verify(b, path));
      if (/^\/raw\/[a-f0-9]{32}$/.test(path)) {
        limit("raw:" + ip, 40);
        const id = path.slice(5);
        const f = await files.findOne(
          { _id: id },
          { projection: { scope: 1, updated: 1, disabled: 1 } },
        );

        check(f, "Không tìm thấy file", 404);
        check(!f.disabled, "Raw đã tắt", 404);
        if (f.scope === "private") {
          check(post, "Cần xác thực thiết bị", 403);
          await verify(b, path);
        }
        reserve(res, true);
        const current = await files.findOne(
          {
            _id: id,
            scope: f.scope,
            updated: f.updated,
            disabled: { $ne: true },
          },
          { projection: { body: 1 } },
        );
        check(current, "File đã thay đổi", 409);
        return send(current.body, "text/plain");
      }
      check(
        await sessions.findOne({
          _id: token,
          expiresAt: { $gt: new Date(now) },
        }),
        "Cần đăng nhập",
        401,
      );
      if (path === "/api/logout" && post) {
        await sessions.deleteOne({ _id: token });
        cookie("", 0);
        return send({ ok: true });
      }
      if (path === "/api/dashboard") {
        limit("dash:" + ip, 60);
        const [keys, docs, blocked, log, campaigns] = await Promise.all([
          licenses
            .find(
              {},
              {
                projection: {
                  digest: 0,
                  _id: 0,
                  rbToken: 0,
                  pairHash: 0,
                  pairUntil: 0,
                  rbDevice: 0,
                },
              },
            )
            .sort({ created: -1 })
            .toArray(),
          files
            .find({}, { projection: { body: 0, _id: 0 } })
            .sort({ updated: -1 })
            .toArray(),
          blocks.find({}, { projection: { _id: 0 } }).toArray(),
          events
            .find({}, { projection: { action: 1, created: 1 } })
            .sort({ created: -1 })
            .limit(100)
            .toArray(),
          links
            .find({}, { projection: { _id: 0 } })
            .sort({ created: -1 })
            .toArray(),
        ]);
        return send({
          links: campaigns,
          keys: keys.map(displayKey),
          files: docs,
          blocks: blocked,
          events: log.map(({ _id, ...item }) => ({ ...item, id: String(_id) })),
        });
      }
      check(post, "Không tìm thấy", 404);
      if (path === "/api/events") {
        if (b.action === "clear") {
          check(b.confirm === true, "Cần xác nhận xóa toàn bộ nhật ký");
          await events.deleteMany({});
        } else {
          check(
            b.action === "delete" &&
              typeof b.id === "string" &&
              /^[a-f0-9]{24}$/.test(b.id),
          );
          check(
            (await events.deleteOne({ _id: new ObjectId(b.id) })).deletedCount,
            "Mục đã bị xóa",
            404,
          );
        }
        return send({ ok: true });
      }
      const id = b.id === undefined ? uid() : str(b.id, 32);
      check(/^[a-f0-9]{32}$/.test(id));
      const expiry = () => {
        check(Number.isInteger(b.days) && b.days >= 0 && b.days <= 36500);
        return b.days ? now + b.days * 86400000 : 0;
      };
      const label = () => str(b.label ?? "", 80, 0);

      if (path === "/api/link") {
        if (b.action === "delete") {
          const removed = await links.findOneAndDelete({ _id: id });
          check(removed, "Link đã bị xóa", 404);
          await audit("Xóa link · " + removed.label);
          return send({ ok: true, id });
        }
        if (b.action === "pause" || b.action === "resume") {
          check(
            (
              await links.updateOne(
                { _id: id },
                { $set: { active: b.action === "resume" } },
              )
            ).matchedCount,
            "Không tìm thấy link",
            404,
          );
        } else {
          check(["create", "edit"].includes(b.action));
          expiry();
          const quota = b.quota;
          check(
            Number.isInteger(quota) && quota >= 1 && quota <= 100000,
            "Số lượng phải từ 1 đến 100.000",
          );
          const config = { label: str(b.label, 60), days: b.days, quota };
          if (b.action === "create") {
            check(b.id === undefined);
            await links.insertOne({
              _id: id,
              id,
              ...config,
              used: 0,
              active: true,
              created: now,
            });
          } else
            check(
              (
                await links.updateOne(
                  { _id: id, used: { $lte: quota } },
                  { $set: config },
                )
              ).matchedCount,
              "Hạn mức không được thấp hơn số key đã cấp.",
              409,
            );
        }
        await audit(
          { create: "Tạo", edit: "Sửa", pause: "Tạm dừng", resume: "Mở lại" }[
            b.action
          ] +
            " link · " +
            id.slice(-6),
        );
        return send({ ok: true, id });
      }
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
            sealed: seal(id, k),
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
        if (action === "restore") {
          const original = str(b.key, 100);
          row = await licenses.findOneAndUpdate(
            { _id: id, digest: hash(original) },
            { $set: { sealed: seal(id, original) } },
          );
          check(row, "Key không khớp bản ghi", 400);
        } else if (action === "delete")
          row = await licenses.findOneAndDelete({ _id: id });
        else {
          let patch;
          if (["allow", "deny"].includes(action))
            patch =
              action === "deny"
                ? { state: action, ...clearRoblox }
                : { state: action };
          else if (action === "expiry") patch = { expiry: expiry() };
          else if (action === "device") patch = clearBinding;
          else check(false);
          row = await licenses.findOneAndUpdate({ _id: id }, { $set: patch });
        }
        check(row, "Không tìm thấy key", 404);
        await audit(
          {
            restore: "Lưu lại key",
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
        if (b.remove !== true)
          await licenses.updateMany(
            { $or: [{ device }, { rbDevice: device }] },
            { $set: clearRoblox },
          );
        await audit(
          (b.remove === true ? "Bỏ chặn " : "Chặn ") + device.slice(0, 12),
        );
      } else if (path === "/api/file") {
        if (b.action === "set-raw") {
          check(typeof b.disabled === "boolean");
          const file = await files.findOneAndUpdate(
            { _id: id },
            { $set: { disabled: b.disabled } },
            { projection: { name: 1 } },
          );
          check(file, "File đã bị xóa", 404);
          await audit((b.disabled ? "Tắt raw · " : "Bật raw · ") + file.name);
          return send({ ok: true, id });
        }
        if (b.action === "read") {
          const f = await files.findOne(
            { _id: id },
            { projection: { _id: 0 } },
          );
          check(f, "File đã bị xóa", 404);
          return send(f);
        }
        if (b.action === "delete") {
          await files.deleteOne({ _id: id });
          await audit("Xóa file · " + id.slice(0, 8));
        } else {
          const name = str(b.name);
          if (typeof b.body === "string")
            check(
              Buffer.byteLength(b.body) <= MAX_FILE,
              "File vượt quá 10 MB",
              413,
            );
          check(
            ["private", "public"].includes(b.scope) &&
              typeof b.body === "string" &&
              !b.body.includes("\0") &&
              Buffer.byteLength(b.body) <= MAX_FILE,
            "Chỉ hỗ trợ văn bản UTF-8 tối đa 10 MB",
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
      if (res.destroyed || res.writableEnded) return;
      res.statusCode = e.status || 500;
      if (e.status === 429 || e.status === 503)
        res.setHeader("Retry-After", "60");
      if (!req.complete) res.setHeader("Connection", "close");
      if (!e.status) console.error(e.code || e.name);
      send({ error: e.status ? e.message : "Lỗi máy chủ" });
    }
  },
);
server.maxConnections = 256;
server.maxRequestsPerSocket = 100;
server.listen(Number(PORT), local ? "127.0.0.1" : "0.0.0.0");
