const paths = {
  links:
    "M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7 M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7",
  keys: "M14 12a5 5 0 1 0-2-2L3 19v3h4v-3h3v-3h2z M17 6h.1",
  files: "M5 2h9l5 5v15H5z M14 2v6h5 M9 13h6 M9 17h4",
  blocks: "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M6 6l12 12",
  events: "M3 11a9 9 0 1 1 2 7 M3 5v6h6 M12 7v5l3 2",
  shield: "M12 2 3 6v5q0 7 9 11 9-4 9-11V6z M8 12l3 3 5-6",
  device: "M2 4h20v13H2z M12 17v4 M8 21h8",
  arrow: "M3 12h17m-6-6 6 6-6 6",
  lock: "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 15v2",
  search: "M16 16l5 5 M18 10a8 8 0 1 1-16 0 8 8 0 1 1 16 0",
};
const icon = (id) =>
  `<svg aria-hidden="true" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[id]}"/></svg>`;
const $ = (s) => document.querySelector(s),
  main = $("main"),
  modal = $("dialog"),
  box = $("#box");
const esc = (v) =>
  String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
const date = (v) =>
  Number(v) ? new Date(Number(v)).toLocaleString("vi-VN") : "Vĩnh viễn";
const btn = (title, action, id = "", cls = "") =>
  `<button type="button" class="${cls}" data-do="${action}" data-id="${id}">${title}</button>`;
const field = (title, name, attrs = "required") =>
  `<label>${title}<input name="${name}" ${attrs}></label>`;
const days = field(
  "Thời hạn từ bây giờ (ngày, 0 là vĩnh viễn)",
  "days",
  'required type="number" min="0" max="36500" value="30"',
);
let state,
  tab = "keys",
  timer;
function notice(s) {
  if (modal.open) {
    $("#box output").textContent = s;
    return;
  }
  const t = $("#toast");
  t.textContent = s;
  t.hidden = false;
  clearTimeout(timer);
  timer = setTimeout(() => (t.hidden = true), 3500);
}
async function api(route, data) {
  let r;
  let upload;
  if (route === "file" && typeof data?.body === "string") {
    const { body, ...meta } = data;
    const bytes = new Blob([body]);
    if (bytes.size > 10485760) throw Error("File vượt quá 10 MB");
    upload = new Blob([JSON.stringify(meta), "\n", bytes], {
      type: "application/octet-stream",
    });
  }
  try {
    r = await fetch("/api/" + route, {
      ...(data
        ? {
            method: "POST",
            headers: {
              "Content-Type": upload
                ? "application/octet-stream"
                : "application/json",
            },
            body: upload || JSON.stringify(data),
          }
        : {}),
      signal: AbortSignal.timeout(70000),
    });
  } catch (e) {
    throw Error(
      e.name === "TimeoutError"
        ? "Kết nối quá lâu. Kiểm tra trạng thái trước khi gửi lại."
        : "Không kết nối được. Kiểm tra mạng rồi thử lại.",
    );
  }
  const j = await r.json().catch(() => ({
    error:
      "Máy chủ trả sai định dạng (HTTP " +
      r.status +
      "). Kiểm tra địa chỉ API.",
  }));
  if (r.status === 401 && state) location.reload();
  if (!r.ok || j.error) throw Error(j.error || "Có lỗi xảy ra");
  return j;
}
// Persist one non-exportable signing key per origin. Concurrent tabs share the winner.
async function browserPair(link, remember) {
  const slot = link ? "claim:" + link : "pair";
  if (!window.isSecureContext || !crypto.subtle || !window.indexedDB)
    throw Error("Cần HTTPS và trình duyệt cho phép lưu dữ liệu.");
  const db = await new Promise((resolve, reject) => {
    const r = indexedDB.open("noa-device", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("keys");
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
  function load(candidate) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction("keys", candidate ? "readwrite" : "readonly"),
        store = tx.objectStore("keys");
      const req = store.get(slot);
      let result;
      req.onsuccess = () => {
        result = req.result || candidate;
        if (!req.result && candidate) store.put(candidate, slot);
      };
      tx.oncomplete = () => resolve(result);
      tx.onabort = () => reject(tx.error);
    });
  }
  try {
    if (link?.length === 64) return await load(remember);
    return (
      (await load()) ||
      (await load(
        link
          ? Array.from(crypto.getRandomValues(new Uint8Array(32)), (n) =>
              n.toString(16).padStart(2, "0"),
            ).join("")
          : await crypto.subtle.generateKey(
              { name: "ECDSA", namedCurve: "P-256" },
              false,
              ["sign", "verify"],
            ),
      ))
    );
  } finally {
    db.close();
  }
}
const encodeBytes = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");
async function proof(key, path) {
  let pair;
  try {
    pair = await browserPair();
  } catch {
    throw Error(
      "Không lưu được thiết bị. Hãy bật lưu dữ liệu và mở trang bằng HTTPS.",
    );
  }
  const { nonce } = await api("challenge", { key, path });
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    pair.privateKey,
    new TextEncoder().encode(nonce),
  );
  return {
    key,
    nonce,
    signature: encodeBytes(signature),
    publicKey: encodeBytes(
      await crypto.subtle.exportKey("raw", pair.publicKey),
    ),
  };
}
window.VexzKey = window.Noa = Object.freeze({
  redeem: async (key) => api("redeem", await proof(key, "/api/redeem")),
  verify: async (key) => api("verify-key", await proof(key, "/api/verify-key")),
  exists: (key) => api("exists", { key }),
  raw: async (key, id) => {
    if (!/^[a-f0-9]{32}$/.test(id)) throw Error("ID file không hợp lệ");
    const path = "/raw/" + id;
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(await proof(key, path)),
    });
    if (!r.ok) throw Error((await r.json()).error);
    return r.text();
  },
});

function submit(form, fn) {
  form.onsubmit = async (e) => {
    e.preventDefault();
    const button = form.querySelector(".primary");
    button.disabled = true;
    const rbButton = form.querySelector("#robloxPair");
    if (rbButton) rbButton.disabled = true;
    const resetButton = form.querySelector("#resetHwid");
    if (resetButton) resetButton.disabled = true;
    const verifyButton = form.querySelector("#verifyKey");
    if (verifyButton) verifyButton.disabled = true;
    const out = form.querySelector("output");
    out.className = "";
    out.textContent = "Đang xử lý…";
    try {
      await fn(Object.fromEntries(new FormData(form)), e.submitter);
    } catch (err) {
      out.textContent = err.message;
    } finally {
      button.disabled = false;
      if (verifyButton) verifyButton.disabled = false;
      if (resetButton) resetButton.disabled = false;
      if (rbButton) rbButton.disabled = false;
    }
  };
}
function portal(admin) {
  main.replaceChildren($("#portal").content.cloneNode(true));
  $(".rings").innerHTML = Array.from(
    { length: 75 },
    (_, i) =>
      `<path opacity="${0.16 + 0.44 * Math.sin((Math.PI * i) / 75)}" d="M-20 ${230 + i * 4} C 300 ${-170 + i * 9} 410 ${840 - i * 5} 750 ${470 + i * 2} S 1180 ${-90 + i * 11} 1460 ${370 - i * 2}"/>`,
  ).join("");
  $("#symbol").innerHTML = icon(admin ? "lock" : "keys");
  const c = $("#connection");
  c.onclick = async () => {
    c.disabled = true;
    c.textContent = "Đang kết nối…";
    c.className = "";
    try {
      const r = await api("status");
      if (!r.ok) throw Error("Không có kết nối");
      c.className = "online";
      c.textContent = "Đã kết nối";
    } catch (e) {
      c.className = "offline";
      c.textContent = "Mất kết nối · Thử lại";
      c.title = e.message;
      if (!$("#entry output").textContent)
        $("#entry output").textContent = e.message;
    } finally {
      c.disabled = false;
    }
    if (c.className === "online" && $("#entry output").textContent === c.title)
      $("#entry output").textContent = "";
  };
  if (!admin) c.click();
  $("#entry h1").textContent = admin ? "Đăng nhập" : "Redeem key";
  $("#entry p").textContent = admin
    ? "Nhập mật khẩu để tiếp tục."
    : "Nhập key để kích hoạt trên trình duyệt này.";
  $("#inputs").innerHTML = admin
    ? field(
        "Mật khẩu",
        "password",
        'type="password" placeholder="Nhập mật khẩu" autocomplete="current-password" required',
      )
    : field(
        "Key truy cập",
        "key",
        'placeholder="Nhập key của bạn" required maxlength="100" spellcheck="false" autocapitalize="none" autocomplete="off"',
      );
  $("#entry button").innerHTML =
    (admin ? "Đăng nhập" : "Redeem") + icon("arrow");
  $("#inputs")
    .querySelectorAll("label")
    .forEach((l, i) =>
      l.insertAdjacentHTML("beforeend", icon(admin ? "lock" : "keys")),
    );
  if (!admin) {
    $("#entry .primary").insertAdjacentHTML(
      "afterend",
      '<div class="keyTools"><button id="verifyKey" type="submit">Kiểm tra key</button><button id="resetHwid" type="submit">Reset HWID</button></div><button type="submit" id="robloxPair">Ghép Roblox</button><div id="rbCode" hidden><label>Mã dùng một lần · 5 phút<input readonly autocomplete="off" spellcheck="false"></label><button type="button">Sao chép mã</button></div>',
    );
    $("#entry").insertAdjacentHTML(
      "beforeend",
      "<small>" +
        icon("shield") +
        "Dùng Reset HWID trên trình duyệt đã Redeem trước khi chuyển thiết bị. Nếu mất thiết bị, hãy liên hệ quản trị viên.</small>",
    );
    $("#rbCode button").onclick = async () => {
      const input = $("#rbCode input");
      try {
        await navigator.clipboard.writeText(input.value);
        notice("Đã sao chép mã ghép");
      } catch {
        input.select();
      }
    };
    $("#inputs input").oninput = () => {
      $("#rbCode").hidden = true;
      $("#rbCode input").value = "";
      $("#entry output").textContent = "";
    };
  }
  if (admin) {
    $("#account").href = "/";
    $("#account").textContent = "Redeem key";
  }
  submit($("#entry"), async (data, trigger) => {
    if (admin) {
      await api("login", data);
      await refresh();
      return;
    }
    $("#rbCode").hidden = true;
    $("#rbCode input").value = "";
    if (trigger?.id === "robloxPair") {
      const raw = data.key.trim();
      const { pair } = await api(
        "roblox-pair",
        await proof(raw, "/api/roblox-pair"),
      );
      if ($("#inputs input").value.trim() !== raw) return;
      $("#rbCode input").value = pair;
      $("#rbCode").hidden = false;
      $("#entry output").textContent =
        "Nhập mã cùng key trong script lần đầu. Không chia sẻ mã này.";
      setTimeout(() => {
        if ($("#rbCode input")?.value === pair) {
          $("#rbCode input").value = "";
          $("#rbCode").hidden = true;
        }
      }, 300000);
      return;
    }
    if (trigger?.id === "resetHwid") {
      const out = $("#entry output");
      if (
        !confirm(
          "Gỡ liên kết với trình duyệt này? Sau đó người có key có thể Redeem trên thiết bị khác.",
        )
      ) {
        out.textContent = "";
        return;
      }
      await api("reset-hwid", await proof(data.key.trim(), "/api/reset-hwid"));
      out.className = "good";
      out.textContent =
        "Đã reset HWID. Bạn có thể Redeem key trên thiết bị mới.";
      return;
    }
    const verifyOnly = trigger?.id === "verifyKey";
    const r = await (verifyOnly
      ? Noa.verify(data.key.trim())
      : Noa.redeem(data.key.trim()));
    if ($("#inputs input").value.trim() !== data.key.trim()) return;
    $("output").className = "good";
    $("output").textContent =
      (verifyOnly
        ? "Key hợp lệ"
        : r.firstRedeem
          ? "Kích hoạt thành công"
          : "Đã kích hoạt trên trình duyệt này") +
      " · " +
      (r.expiry ? "Hết hạn lúc " : "") +
      date(r.expiry);
  });
}
const sections = {
  keys: ["Key truy cập", "Tạo key"],
  links: ["Link key", "Tạo link"],
  files: ["File raw", "Tải file lên"],
  blocks: ["Chặn thiết bị", "Chặn thiết bị"],
  events: ["Nhật ký", ""],
};
let revision = 0,
  loading = false;
async function syncList() {
  if (
    !state ||
    loading ||
    modal.open ||
    document.hidden ||
    !["keys", "links"].includes(tab)
  )
    return;
  const rev = revision,
    view = tab;
  loading = true;
  try {
    const next = await api("dashboard");
    if (
      rev !== revision ||
      modal.open ||
      view !== tab ||
      document.hidden ||
      !$("#syncTime")
    )
      return;
    const changed =
      JSON.stringify(state[tab]) !== JSON.stringify(next[tab]) ||
      JSON.stringify(state.blocks) !== JSON.stringify(next.blocks);
    state = next;
    if (changed) {
      if (tab === "keys") $(".stats").innerHTML = statsHTML();
      rows();
    }
    $("#syncTime").textContent =
      "Cập nhật " + new Date().toLocaleTimeString("vi-VN");
  } catch {
    if ($("#syncTime")) $("#syncTime").textContent = "Chưa đồng bộ được";
  } finally {
    loading = false;
  }
}
if (location.pathname === "/admin") {
  setInterval(syncList, 10000);
  document.addEventListener("visibilitychange", syncList);
  window.addEventListener("focus", syncList);
}
async function refresh() {
  const rev = ++revision;
  const next = await api("dashboard");
  if (rev !== revision) return;
  state = next;
  $("#account").textContent = "Đăng xuất";
  $("#account").onclick = async (e) => {
    e.preventDefault();
    try {
      await api("logout", {});
      location.reload();
    } catch (e) {
      notice(e.message);
    }
  };
  draw();
}
function status(k) {
  return k.state === "deny"
    ? "Blacklist"
    : state.blocks.some((b) => b.device === k.device)
      ? "Thiết bị bị chặn"
      : Number(k.expiry) && Number(k.expiry) <= Date.now()
        ? "Hết hạn"
        : "Whitelist";
}
function statsHTML() {
  return ["Tổng key", "Whitelist", "Blacklist", "Hết hạn"]
    .map(
      (s, i) =>
        `<div>${icon(["keys", "shield", "blocks", "events"][i])}${s}<strong>${state.keys.filter((k) => !i || status(k) === s).length}</strong></div>`,
    )
    .join("");
}
function draw() {
  $("nav").innerHTML = Object.entries(sections)
    .map(([id, [t]]) =>
      btn(icon(id) + t, "tab", id, tab === id ? "active" : ""),
    )
    .join("");
  const [title, action] = sections[tab];
  document.body.classList.add("admin");
  main.innerHTML = `<div class="top"><h1>${title}</h1>${action ? btn("+ " + action, "new", "", "primary") : btn("Làm mới", "refresh")}</div>
 ${tab === "keys" ? '<section class="stats">' + statsHTML() + "</section>" : ""}
 ${["keys", "links"].includes(tab) ? '<div class="listTools"><small id="syncTime">Tự cập nhật mỗi 10 giây</small>' + btn("Làm mới", "refresh") + "</div>" : tab === "events" ? '<div class="listTools"><small>100 mục gần nhất</small>' + btn("Xóa tất cả", "clearlog", "", "danger") + "</div>" : ""}
 <div class="tools">${icon("search")}<input id="search" type="search" aria-label="Tìm kiếm" placeholder="${tab === "keys" ? "Tìm key, ghi chú, thiết bị…" : "Tìm kiếm…"}">
 ${tab === "keys" ? '<select id="filter" aria-label="Trạng thái"><option>Tất cả</option><option>Whitelist</option><option>Blacklist</option><option>Hết hạn</option><option>Thiết bị bị chặn</option></select>' : ""}
 </div><section class="panel"></section>`;
  $("#search").oninput = rows;
  if ($("#filter")) $("#filter").onchange = rows;
  rows();
}
function rows() {
  const q = $("#search").value.trim().toLowerCase(),
    s = $("#filter")?.value;
  $(".panel").innerHTML =
    state[tab]
      .filter(
        (r) =>
          JSON.stringify(r).toLowerCase().includes(q) &&
          (!s || s === "Tất cả" || s === status(r)),
      )
      .map((r) => {
        let title = "",
          sub = "",
          tag = "",
          actions = "",
          bad = false;
        if (tab === "keys") {
          title =
            '<code class="license">' +
            esc(
              r.key ||
                (r.unreadable ? "Chưa giải mã được · " : "Đuôi key · ") +
                  r.hint,
            ) +
            "</code>" +
            (r.key
              ? ""
              : r.unreadable
                ? "<small>Kiểm tra lại khóa mã hóa trên Render hoặc nhập key gốc.</small>"
                : "<small>Bản cũ chỉ lưu mã băm. Sau khi người dùng Redeem hoặc kiểm tra thành công, tải lại trang để xem đủ key.</small>") +
            "<small>" +
            esc(
              r.link
                ? r.label || "Qua link"
                : "Tạo thủ công" + (r.label ? " · " + r.label : ""),
            ) +
            "</small>";
          sub =
            (r.device
              ? (r.binding === "roblox" ? "Roblox #" : "Thiết bị #") +
                r.device.slice(0, 12)
              : "Chưa kích hoạt") +
            " · " +
            r.hits +
            " lượt · " +
            (r.rbSeen
              ? r.rbUntil > Date.now() &&
                r.state === "allow" &&
                (!r.expiry || r.expiry > Date.now())
                ? "Roblox vừa xác nhận · "
                : "Roblox đã ngắt · "
              : "") +
            date(r.expiry);
          tag = status(r);
          bad = tag !== "Whitelist";
          actions =
            (r.key
              ? btn("Sao chép", "copykey", r.id)
              : btn("Nhập key gốc", "restore", r.id)) +
            btn("Quản lý", "manage", r.id) +
            btn(r.state === "deny" ? "Whitelist" : "Blacklist", "toggle", r.id);
        } else if (tab === "links") {
          title = esc(r.label);
          sub =
            r.used +
            " / " +
            r.quota +
            " key đã cấp · " +
            (r.days ? r.days + " ngày mỗi key" : "Key vĩnh viễn");
          tag = !r.active
            ? "Tạm dừng"
            : r.used >= r.quota
              ? "Hết lượt"
              : "Đang mở";
          bad = tag !== "Đang mở";
          actions =
            btn("Lấy link", "showlink", r.id) +
            btn("Sửa", "editlink", r.id) +
            btn(r.active ? "Tạm dừng" : "Mở lại", "togglelink", r.id) +
            btn("Xóa link", "deletelink", r.id, "danger");
        } else if (tab === "files") {
          title = esc(r.name);
          sub = "Cập nhật " + date(r.updated);
          bad = !!r.disabled;
          tag = bad
            ? "Đã tắt"
            : r.scope === "private"
              ? "Cần key"
              : "Công khai";
          if (r.disabled)
            sub += r.scope === "private" ? " · Cần key" : " · Công khai";
          actions =
            btn("Sao chép URL", "link", r.id) +
            (r.scope === "public" && !r.disabled
              ? btn("Sao chép loadstring", "lua", r.id)
              : "") +
            btn(r.disabled ? "Bật raw" : "Tắt raw", "rawtoggle", r.id) +
            btn("Sửa", "edit", r.id) +
            btn("Xóa", "remove", r.id, "red");
        } else if (tab === "blocks") {
          title = esc(r.label) || "Thiết bị bị chặn";
          sub = r.device;
          actions = btn("Bỏ chặn", "unblock", r.device);
        } else {
          actions = btn("Xóa", "deletelog", r.id, "danger");
          title = esc(r.action);
          sub = date(r.created);
        }
        return `<div class="row"><span class="rowicon">${icon(tab)}</span><div class="info"><b>${title}</b><small>${sub}</small></div>${tag ? '<span class="badge ' + (bad ? "red" : "") + '">' + tag + "</span>" : ""}<div class="actions">${actions}</div></div>`;
      })
      .join("") || '<div class="empty">Chưa có dữ liệu phù hợp.</div>';
}
function openForm(title, body, save, fn) {
  box.innerHTML = `<form><h2>${esc(title)}</h2>${body}<output></output><div class="actions">${btn("Đóng", "close")}${save ? '<button class="primary">' + save + "</button>" : ""}</div></form>`;
  if (fn) submit($("#box form"), fn);
  if (!modal.open) modal.showModal();
}
async function change(path, data) {
  await api(path, data);
  modal.close();
  await refresh();
  notice("Đã cập nhật");
}
function editor(f = {}) {
  openForm(
    f.id ? "Sửa file raw" : "Tải file raw lên",
    `<label>Chọn file văn bản UTF-8 · tối đa 10 MB<input type="file" id="upload"></label>
 ${field("Tên file", "name", 'required maxlength="120" value="' + esc(f.name) + '"')}
 <label>Quyền đọc<select name="scope"><option value="private">Cần key và thiết bị đã kích hoạt · POST</option><option value="public">Công khai · ai có link đều đọc được</option></select></label>
 <label>Nội dung<textarea id="editor" spellcheck="false" rows="11" name="body" placeholder="Dán nội dung vào đây…"></textarea></label>`,
    "Lưu file",
    (b) => change("file", { ...b, id: f.id, updated: f.updated }),
  );
  $("#editor").value = f.body || "";
  $("[name=scope]").value = f.scope || "private";
  $("#upload").onchange = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    if (file.size > 10485760) return notice("Quá 10 MB");
    try {
      const text = new TextDecoder("utf-8", { fatal: true }).decode(
        await file.arrayBuffer(),
      );
      if (text.includes("\0")) throw Error();
      $("#editor").value = text;
      $("[name=name]").value = file.name;
      notice("Đã đọc file");
    } catch {
      notice("Cần file văn bản UTF-8");
    }
  };
}
function showLink(id) {
  openForm(
    "Link nhận key",
    "<p>Chia sẻ trực tiếp URL này. Người dùng chọn một dịch vụ, rồi quay lại trong cùng trình duyệt. Không rút gọn URL này lần nữa.</p><textarea readonly>" +
      esc(location.origin + "/?start=" + id) +
      "</textarea>" +
      btn("Sao chép link", "copy"),
  );
}
function linkForm(r) {
  openForm(
    r ? "Sửa link" : "Tạo link",
    field(
      "Tên link",
      "label",
      'required maxlength="60" placeholder="Ví dụ: Key hằng ngày" value="' +
        esc(r?.label) +
        '"',
    ) +
      field(
        "Thời hạn mỗi key (ngày, 0 là vĩnh viễn)",
        "days",
        'required type="number" min="0" max="36500" value="' +
          (r?.days ?? 1) +
          '"',
      ) +
      field(
        "Tổng số key có thể cấp",
        "quota",
        'required type="number" min="' +
          Math.max(1, r?.used || 0) +
          '" max="100000" value="' +
          (r?.quota ?? 50) +
          '"',
      ) +
      "<p>Mỗi trình duyệt nhận một key cho link này. Thời hạn tính từ lúc nhận. Thay đổi chỉ áp dụng cho lượt cấp mới.</p>",
    r ? "Lưu" : "Tạo link",
    async (data) => {
      const result = await api("link", {
        action: r ? "edit" : "create",
        id: r?.id,
        ...data,
        days: +data.days,
        quota: +data.quota,
      });
      if (!r) showLink(result.id);
      else modal.close();
      await refresh();
    },
  );
}
document.addEventListener("click", async (e) => {
  const a = e.target.dataset.do,
    id = e.target.dataset.id;
  if (!a) return;
  const k = state.keys.find((x) => x.id === id);
  try {
    if (a === "tab") {
      tab = id;
      await refresh();
    }
    if (a === "refresh") await refresh();
    if (a === "close") modal.close();
    if (a === "deletelog" && confirm("Xóa mục nhật ký này?"))
      await change("events", { id, action: "delete" });
    if (
      a === "clearlog" &&
      confirm(
        "Xóa toàn bộ nhật ký, kể cả các mục cũ không hiển thị? Thao tác này không thể hoàn tác.",
      )
    )
      await change("events", { action: "clear", confirm: true });
    if (tab === "links") {
      const link = state.links.find((x) => x.id === id);
      if (
        a === "deletelink" &&
        link &&
        confirm(
          "Xóa link “" +
            link.label +
            "”? Link sẽ ngừng cấp key. Các key đã cấp vẫn được giữ nguyên.",
        )
      )
        await change("link", { id, action: "delete" });
      if (a === "new") linkForm();
      if (a === "editlink") linkForm(link);
      if (a === "showlink") showLink(id);
      if (a === "togglelink")
        await change("link", { id, action: link.active ? "pause" : "resume" });
    }
    if (a === "new" && tab === "keys")
      openForm(
        "Tạo key",
        field("Ghi chú", "label", 'maxlength="80"') +
          field(
            "Số lượng",
            "count",
            'type="number" required min="1" max="50" value="1"',
          ) +
          days,
        "Tạo key",
        async (b) => {
          const { keys } = await api("create", {
            ...b,
            count: +b.count,
            days: +b.days,
          });
          openForm(
            "Đã tạo " + keys.length + " key",
            "<p>Bạn có thể xem và sao chép lại trong mục Key truy cập.</p><textarea readonly>" +
              keys.join("\n") +
              "</textarea>" +
              btn("Sao chép tất cả", "copy"),
          );
          await refresh();
        },
      );
    if (a === "copy") {
      await navigator.clipboard.writeText($("#box textarea").value);
      notice("Đã sao chép");
    }
    if (a === "copykey") {
      await navigator.clipboard.writeText(k.key);
      notice("Đã sao chép key");
    }
    if (a === "restore")
      openForm(
        "Nhập lại key",
        "<p>Nhập key gốc để đối chiếu với đuôi " +
          esc(k.hint) +
          ". Thiết bị và thời hạn được giữ nguyên.</p>" +
          field(
            "Key gốc",
            "key",
            'required autocomplete="off" spellcheck="false" autocapitalize="none" maxlength="100"',
          ),
        "Đối chiếu và lưu",
        (data) => change("key", { id, action: "restore", key: data.key }),
      );
    if (a === "toggle")
      await change("key", {
        id,
        action: k.state === "deny" ? "allow" : "deny",
      });
    if (a === "manage")
      openForm(
        k.key || "Đuôi key · " + k.hint,
        `<p>${esc(k.label)}<br>Tạo lúc ${date(k.created)}<br>Roblox · ${k.rbSeen ? date(k.rbSeen) : "Chưa có phiên"}<br>Lần cuối · ${k.lastuse ? date(k.lastuse) : "Chưa dùng"}<br>Hạn · ${date(k.expiry)}<br>Mã băm thiết bị · ${k.device || "Chưa gắn"}${k.device && !k.binding ? "<br>Key HWID cũ. Đặt lại thiết bị trước khi Redeem." : ""}</p><div class="actions">${btn("Đổi hạn", "expiry", id) + (k.device ? btn("Đặt lại thiết bị", "reset", id) + btn("Chặn thiết bị", "ban", id) : "") + btn("Xóa key", "remove", id, "red")}</div>`,
      );
    if (a === "expiry")
      openForm("Đặt lại thời hạn", days, "Lưu", (b) =>
        change("key", { id, action: a, days: +b.days }),
      );
    if (
      a === "reset" &&
      confirm("Gỡ thiết bị hiện tại để key có thể Redeem lại?")
    )
      await change("key", { id, action: "device" });
    if (a === "ban" && confirm("Chặn thiết bị này trên tất cả key?"))
      await change("block", { digest: k.device, label: k.label });
    if (a === "new" && tab === "blocks")
      openForm(
        "Chặn trên mọi key",
        field(
          "Mã băm thiết bị từ mục Quản lý key",
          "digest",
          'required pattern="[0-9a-f]{64}"',
        ) + field("Ghi chú", "label", 'maxlength="80"'),
        "Chặn",
        (b) => change("block", b),
      );
    if (a === "unblock") await change("block", { digest: id, remove: true });
    if (a === "new" && tab === "files") editor();
    if (a === "edit") editor(await api("file", { action: "read", id }));
    if (a === "rawtoggle") {
      const file = state.files.find((f) => f.id === id);
      await change("file", { id, action: "set-raw", disabled: !file.disabled });
    }
    if (a === "link" || a === "lua") {
      const url = location.origin + "/raw/" + id;
      const value =
        a === "lua" ? 'loadstring(game:HttpGet("' + url + '"))()' : url;
      try {
        await navigator.clipboard.writeText(value);
        notice(a === "lua" ? "Đã sao chép loadstring" : "Đã sao chép URL");
      } catch {
        openForm(
          "Nhấn giữ để sao chép",
          "<textarea readonly>" + esc(value) + "</textarea>",
        );
      }
    }
    if (a === "remove" && confirm("Xóa vĩnh viễn?"))
      await change(k ? "key" : "file", { id, action: "delete" });
  } catch (err) {
    notice(err.message);
  }
});
if (location.pathname === "/admin") {
  main.innerHTML = '<div class="empty">Đang kiểm tra phiên đăng nhập…</div>';
  refresh().catch((e) => {
    portal(true);
    const c = $("#connection");
    if (e.message === "Cần đăng nhập") {
      c.className = "online";
      c.textContent = "Đã kết nối";
    } else {
      c.title = e.message;
      c.textContent = "Mất kết nối · Thử lại";
      c.className = "offline";
      $("#entry output").textContent = e.message;
    }
  });
} else {
  const params = new URLSearchParams(location.search);
  const link = params.get("claim") ?? params.get("start");
  if (link === null) portal(false);
  else receive(link);
}
async function receive(link) {
  main.innerHTML =
    '<section class="portal"><div id="entry"><h1>Đang nhận key…</h1><p>Vui lòng đợi một chút.</p></div></section>';
  try {
    if (!/^(?:[0-9a-f]{32}|[0-9a-f]{64})$/.test(link))
      throw Error("Link không hợp lệ.");
    if (document.prerendering)
      await new Promise((resolve) =>
        document.addEventListener("prerenderingchange", resolve, {
          once: true,
        }),
      );
    const ticket = await browserPair(link);
    if (!ticket) throw Error("Mở link này trong trình duyệt đã nhận key.");
    const pass = new URLSearchParams(location.search).get("pass");
    if (link.length === 32 && !pass) {
      const info = await api("start", { link, ticket });
      if (!info.existing) {
        $("#entry h1").textContent = "Nhận key";
        $("#entry p").textContent =
          "Chọn một dịch vụ. Hoàn thành trong 5 phút và quay lại bằng trình duyệt này.";
        for (const provider of info.providers) {
          const button = document.createElement("button");
          button.className = "primary";
          button.textContent = "Vượt link qua " + provider;
          button.onclick = async () => {
            const buttons = $("#entry").querySelectorAll("button");
            buttons.forEach((x) => (x.disabled = true));
            try {
              const result = await api("start", { link, ticket, provider });
              if (result.existing) return location.reload();
              location.assign(result.url);
            } catch (e) {
              $("#entry p").textContent = e.message;
              buttons.forEach((x) => (x.disabled = false));
            }
          };
          $("#entry").append(button);
        }
        return;
      }
    }
    const { key, expiry, claim } = await api(
      "claim",
      link.length === 64 ? { claim: link, ticket } : { link, ticket, pass },
    );
    if (!/^[a-f0-9]{64}$/.test(claim))
      throw Error("Máy chủ chưa cập nhật. Hãy tải lại trang.");
    await browserPair(claim, ticket);
    history.replaceState(null, "", "/?claim=" + claim);
    portal(false);
    $("#entry h1").textContent = "Key của bạn";
    $("#entry p").textContent =
      (expiry ? "Hết hạn lúc " + date(expiry) : "Key vĩnh viễn") +
      ". Nhấn Redeem để kích hoạt.";
    const input = $("#inputs input");
    input.value = key;
    input.readOnly = true;
    $("#inputs").insertAdjacentHTML(
      "beforeend",
      '<button type="button" id="copyClaim">Sao chép key</button>',
    );
    $("#copyClaim").onclick = async () => {
      try {
        await navigator.clipboard.writeText(key);
        notice("Đã sao chép key");
      } catch {
        input.select();
        notice("Nhấn giữ để sao chép");
      }
    };
  } catch (err) {
    $("#entry h1").textContent = "Chưa nhận được key";
    $("#entry p").textContent = err.message;
    if (/^[a-f0-9]{32}$/.test(link)) {
      const retry = document.createElement("button");
      retry.className = "primary";
      retry.textContent = "Thử lại";
      retry.onclick = () => location.replace("/?start=" + link);
      $("#entry").append(retry);
    }
    $("#entry").insertAdjacentHTML(
      "beforeend",
      '<a href="/">Về trang Redeem</a>',
    );
  }
}
