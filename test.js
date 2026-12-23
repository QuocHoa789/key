import { MongoMemoryServer } from "mongodb-memory-server-core";
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import worker from "./worker.js";
const root = "http://127.0.0.1:3107";
test("API and access rules", async (t) => {
  const mongo = await MongoMemoryServer.create({
    binary: { version: process.env.MONGOMS_VERSION || "7.0.24" },
    instance: {
      args: [
        "--nounixsocket",
        "--setParameter",
        "diagnosticDataCollectionEnabled=false",
      ],
    },
  });
  t.after(async () => {
    await mongo.stop();
  });
  const password = "temporary-" + crypto.randomUUID();
  const edge = crypto.randomUUID();
  let proc;
  async function launch(local) {
    proc = spawn(process.execPath, ["server.js"], {
      env: {
        ...process.env,
        LOCAL: local ? "1" : "0",
        RENDER: local ? "" : "true",
        PORT: "3107",
        MONGODB_URI: mongo.getUri(),
        ADMIN_PASSWORD: password,
        EDGE_SECRET: edge,
      },
      stdio: "inherit",
    });
    for (let i = 0; i < 200; i++) {
      try {
        if ((await fetch(root + "/health")).ok) return;
      } catch {}
      await new Promise((r) => setTimeout(r, 50));
    }
    throw Error("API startup timeout");
  }
  t.after(() => proc?.kill());
  await launch(true);
  let cookie = "";
  async function call(path, body, status = 200) {
    const r = await fetch(root + path, {
      method: body ? "POST" : "GET",
      headers: { cookie, "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    if (r.headers.has("set-cookie"))
      cookie = r.headers.get("set-cookie").split(";")[0];
    const text = await r.text();
    assert.equal(r.status, status, text);
    return r.headers.get("content-type").includes("json")
      ? JSON.parse(text)
      : text;
  }
  const dash = () => call("/api/dashboard");
  await call("/api/dashboard", undefined, 401);
  await call("/api/login", { password: "no" }, 401);
  await call("/api/login", { password });
  const { keys } = await call("/api/create", { days: 0, count: 2 });
  assert.equal(keys.length, 2);
  const a = { key: keys[0], hwid: "a" },
    b = { ...a, hwid: "b" };
  const id = (await dash()).keys.find((k) => a.key.endsWith(k.hint)).id;
  await call("/api/check", a);
  await call("/api/check", b);
  const results = await Promise.all(
    [a, b].map((body) =>
      fetch(root + "/api/verify", {
        method: "POST",
        body: JSON.stringify(body),
        headers: { "content-type": "application/json" },
      }),
    ),
  );
  assert.deepEqual(results.map((r) => r.status).sort(), [200, 403]);
  const key = (action, extra = {}) =>
    call("/api/key", { id, action, ...extra });
  await key("device", { hwid: "a" });
  await call("/api/verify", b, 403);
  await call("/api/verify", a);
  await key("deny");
  await call("/api/verify", a, 403);
  await key("allow");
  await call("/api/block", { hwid: "a" });
  await call("/api/verify", a, 403);
  await call("/api/block", { hwid: "a", remove: true });
  await key("device");
  await call("/api/verify", b);
  await key("expiry", { days: 1 });
  assert.ok((await call("/api/verify", b)).expiry > Date.now());
  const file = { name: "demo.lua", scope: "private", body: "hello" };
  const f = await call("/api/file", file),
    raw = "/raw/" + f.id;
  await call(raw, undefined, 403);
  await call(raw, a, 403);
  assert.equal(await call(raw, b), "hello");
  const old = await call("/api/file", { id: f.id, action: "read" });
  await call("/api/file", { ...old, body: "updated", scope: "public" });
  await call("/api/file", old, 409);
  assert.equal(await call(raw), "updated");
  await call("/api/file", { id: f.id, action: "delete" });
  await call(raw, undefined, 404);
  await new Promise((resolve) => {
    proc.once("exit", resolve);
    proc.kill();
  });
  await launch(false);
  assert.equal((await fetch(root + "/api/dashboard")).status, 403);
  const headers = {
    "x-edge-secret": edge,
    "x-client-ip": "127.0.0.1",
    "content-type": "application/json",
  };
  const login = await fetch(root + "/api/login", {
    method: "POST",
    headers,
    body: JSON.stringify({ password }),
  });
  assert.match(login.headers.get("set-cookie"), /__Host-noa=.*Secure/);
  const persisted = await (
    await fetch(root + "/api/dashboard", {
      headers: {
        ...headers,
        cookie: login.headers.get("set-cookie").split(";")[0],
      },
    })
  ).json();
  assert.equal(persisted.keys.length, 2);
  assert(!persisted.keys.some((x) => "digest" in x));
  await new Promise((resolve) => {
    proc.once("exit", resolve);
    proc.kill();
  });
  await launch(true);
  await key("delete");
  await call("/api/verify", b, 403);
  await call("/api/logout", {});
  await call("/api/dashboard", undefined, 401);
});
test("Worker pages and origin", async () => {
  const request = (path, init) =>
    worker.fetch(new Request("https://test.workers.dev" + path, init), {});
  for (const path of ["/", "/admin", "/app.js", "/style.css"])
    assert.equal((await request(path)).status, 200);
  assert.equal(
    (
      await request("/api/login", {
        method: "POST",
        headers: { Origin: "https://other.test" },
      })
    ).status,
    403,
  );
  assert.equal((await request("/api/check")).status, 503);
});
test('Cloudflare status and Render error handling',async t=>{
 const env={API_ORIGIN:'https://key-98a9.onrender.com',EDGE_SECRET:'x'.repeat(48)}
 const check=()=>worker.fetch(new Request('https://key.qh123.workers.dev/api/status',{headers:{cookie:'private=abc'}}),env)
 const mock=t.mock.method(globalThis,'fetch',async()=>new Response('<html>502</html>',{status:502,headers:{'x-render-routing':'no-deploy'}}))
 const failure=await check()
 assert.equal(failure.status,502)
 assert.match((await failure.json()).error,/triển khai/)
 mock.mock.mockImplementation(async(url,opts)=>{
  assert.equal(opts.headers.cookie,'')
  return Response.json({error:'Cần đăng nhập'},{status:401})
 })
 assert.equal((await (await check()).json()).ok,true)
 mock.mock.mockImplementation(async()=>new Response('Forbidden',{status:403}))
 assert.equal((await check()).status,403)
})
test("V3 release marker, both pages and versioned assets",async()=>{
 const get=path=>worker.fetch(new Request("https://key.qh123.workers.dev"+path),{})
 assert.equal(await (await get('/version')).text(),'noa-dark-v3')
 for(const page of ['/','/admin']){
  const html=await (await get(page)).text()
  for(const file of ['style.css','app.js']){
   const path='/noa-dark-v3/'+file
   assert.ok(html.includes(path))
   const res=await get(path)
   assert.equal(res.status,200)
   assert.equal(res.headers.get('Cache-Control'),'no-store')
   assert.equal(await res.text(),await (await get('/'+file)).text())
  }
 }
})
