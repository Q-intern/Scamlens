/* ScamLens — Giao diện Web (Vanilla JS, Hash Routing, Hỗ trợ Người lớn tuổi & Bảo vệ dữ liệu cá nhân) */
"use strict";

// ---------- tiện ích ----------
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const icon = (n, cls = "") => `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch {} },
  del(k) { try { localStorage.removeItem(k); } catch {} },
};
const fmtDate = (ts) => ts ? new Date(ts * 1000).toLocaleString("vi-VN", { dateStyle: "short", timeStyle: "short" }) : "";
const LEVEL = { low: "Thấp", medium: "Trung bình", high: "Cao" };
const LEVEL_ICON = { low: "check", medium: "alert", high: "alert" };
const STATUS = { pending: "Chờ duyệt", approved: "Đã duyệt", rejected: "Không duyệt" };
const app = $("#app");

const state = { user: null, meta: null };
let lastCopy = "";
let lastResultObj = null;

function toast(msg) {
  const t = document.createElement("div");
  t.className = "toast";
  t.textContent = msg;
  $("#toasts").appendChild(t);
  setTimeout(() => t.remove(), 3600);
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function api(path, { method = "GET", body } = {}) {
  const headers = {};
  const token = store.get("sl-token");
  if (token) headers.Authorization = "Bearer " + token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch {
    throw new Error("Không kết nối được máy chủ. Hãy kiểm tra mạng rồi thử lại.");
  }
  let data = null;
  try { data = await res.json(); } catch {}
  if (!res.ok) {
    if (res.status === 401 && token && !path.startsWith("/api/auth/login") && !path.startsWith("/api/auth/password")) {
      store.del("sl-token");
      state.user = null;
      renderChrome();
    }
    const d = data && data.detail;
    throw new Error(typeof d === "string" ? d : `Máy chủ gặp lỗi (${res.status}). Vui lòng thử lại.`);
  }
  return data;
}

async function busy(btn, fn) {
  if (!btn || btn.disabled) return;
  const html = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> Đang xử lý…`;
  try { return await fn(); } finally { btn.disabled = false; btn.innerHTML = html; }
}

const errBox = (el, msg) => { if (!el) return; el.hidden = !msg; el.innerHTML = msg ? `${icon("alert")}<span>${esc(msg)}</span>` : ""; };
const errAlert = (id = "err") => `<div class="alert err" id="${id}" role="alert" hidden></div>`;

// ---------- Đọc giọng nói tiếng Việt & Tạo thẻ ảnh cảnh báo PNG cho người thân ----------
function toggleSpeakResult(r, btn) {
  if (!("speechSynthesis" in window)) {
    toast("Trình duyệt của bạn chưa hỗ trợ đọc giọng nói.");
    return;
  }
  if (window.speechSynthesis.speaking) {
    window.speechSynthesis.cancel();
    if (btn) btn.innerHTML = `${icon("volume", "sm")}Đọc to kết quả`;
    return;
  }
  const scenText = r.scenario ? `Kịch bản khớp nhất: ${r.scenario.name}.` : "";
  const advText = (r.advice || []).slice(0, 3).join(" ");
  const textToSpeak = `Kết quả từ ScamLens. ${r.summary} Điểm rủi ro ${r.score} trên 100. ${scenText} Việc nên làm: ${advText}`;
  const ut = new SpeechSynthesisUtterance(textToSpeak);
  ut.lang = "vi-VN";
  ut.rate = 0.95;
  ut.onend = () => { if (btn) btn.innerHTML = `${icon("volume", "sm")}Đọc to kết quả`; };
  ut.onerror = () => { if (btn) btn.innerHTML = `${icon("volume", "sm")}Đọc to kết quả`; };
  if (btn) btn.innerHTML = `${icon("volume", "sm")}Dừng đọc`;
  window.speechSynthesis.speak(ut);
}

function wrapCanvasText(ctx, text, x, y, maxWidth, lineHeight, maxLines = 4) {
  const words = String(text || "").split(/\s+/);
  let line = "", count = 0;
  for (let n = 0; n < words.length; n++) {
    const test = line ? line + " " + words[n] : words[n];
    if (ctx.measureText(test).width > maxWidth && line) {
      ctx.fillText(line, x, y);
      line = words[n];
      y += lineHeight;
      count++;
      if (count >= maxLines - 1) break;
    } else {
      line = test;
    }
  }
  if (line) {
    ctx.fillText(count >= maxLines - 1 && line.length > 55 ? line.slice(0, 55) + "…" : line, x, y);
    y += lineHeight;
  }
  return y;
}

function downloadSafetyCard(r) {
  const canvas = document.createElement("canvas");
  canvas.width = 920;
  canvas.height = 560;
  const ctx = canvas.getContext("2d");

  const palette = {
    high: { bg: "#FFF5F5", banner: "#BA1A1A", fg: "#FFFFFF", tag: "#93000A" },
    medium: { bg: "#FFFBEB", banner: "#B45309", fg: "#FFFFFF", tag: "#78350F" },
    low: { bg: "#F0FDF4", banner: "#15803D", fg: "#FFFFFF", tag: "#14532D" },
  }[r.risk_level] || { bg: "#FBFAF9", banner: "#C2410C", fg: "#FFFFFF", tag: "#1C1917" };

  ctx.fillStyle = palette.bg;
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // Header
  ctx.fillStyle = palette.banner;
  ctx.fillRect(0, 0, canvas.width, 130);
  ctx.fillStyle = palette.fg;
  ctx.font = "bold 24px sans-serif";
  ctx.fillText("SCAMLENS — CẢNH BÁO AN TOÀN CHO NGƯỜI THÂN", 40, 48);
  ctx.font = "bold 40px sans-serif";
  ctx.fillText(`MỨC RỦI RO: ${LEVEL[r.risk_level].toUpperCase()} (${r.score}/100)`, 40, 100);

  let y = 175;
  ctx.fillStyle = "#1C1917";
  if (r.scenario) {
    ctx.font = "bold 23px sans-serif";
    ctx.fillStyle = palette.tag;
    ctx.fillText(`Dấu hiệu: ${r.scenario.name}`, 40, y);
    y += 38;
  }

  ctx.fillStyle = "#1C1917";
  ctx.font = "20px sans-serif";
  y = wrapCanvasText(ctx, r.summary, 40, y, 840, 30, 3) + 16;

  ctx.font = "bold 22px sans-serif";
  ctx.fillText("Việc nên làm ngay:", 40, y);
  y += 34;

  ctx.font = "19px sans-serif";
  for (const adv of (r.advice || []).slice(0, 3)) {
    y = wrapCanvasText(ctx, "• " + adv, 48, y, 830, 28, 2) + 6;
    if (y > 495) break;
  }

  ctx.fillStyle = "#57534E";
  ctx.font = "15px sans-serif";
  ctx.fillText(`${r.disclaimer} (Tạo lúc ${new Date().toLocaleString("vi-VN")})`, 40, 535);

  const a = document.createElement("a");
  a.href = canvas.toDataURL("image/png");
  a.download = `scamlens-canh-bao-${r.risk_level}.png`;
  a.click();
  toast("Đã tải thẻ ảnh cảnh báo (PNG) để gửi cho người thân.");
}

// ---------- khung trang ----------
const NAV = [
  ["/", "Kiểm tra nội dung", "scan"],
  ["/lookup", "Tra cứu SĐT / URL", "search"],
  ["/report", "Báo cáo lừa đảo", "flag"],
  ["/history", "Lịch sử", "history"],
  ["/chat", "Hỏi đáp", "chat"],
];
const BOTTOM = [["/", "Kiểm tra", "scan"], ["/lookup", "Tra cứu", "search"], ["/report", "Báo cáo", "flag"], ["/history", "Lịch sử", "history"], ["/chat", "Hỏi đáp", "chat"]];

function renderChrome() {
  const cur = route().path;
  const nav = [...NAV];
  if (state.user && state.user.role === "admin") nav.push(["/admin", "Quản trị", "admin"]);
  $("#nav").innerHTML = nav.map(([p, l, i]) => `<a href="#${p}" ${p === cur ? 'aria-current="page"' : ""}>${icon(i, "sm")}${l}</a>`).join("");
  $("#bottom-nav").innerHTML = BOTTOM.map(([p, l, i]) => `<a href="#${p}" ${p === cur ? 'aria-current="page"' : ""}>${icon(i)}<span>${l}</span></a>`).join("");
  const dark = document.documentElement.dataset.theme === "dark";
  const large = document.documentElement.dataset.scale === "large";
  $("#actions").innerHTML = `
    <button class="icon-btn ${large ? "active" : ""}" id="scale-btn" title="Chế độ chữ to dễ đọc cho người lớn tuổi" aria-pressed="${large}" aria-label="Bật hoặc tắt chế độ chữ to">A+</button>
    <button class="icon-btn" id="theme" aria-label="${dark ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}">${icon(dark ? "sun" : "moon")}</button>
    ${state.user
      ? `<a class="btn btn-secondary btn-sm" href="#/history" title="${esc(state.user.email)}">${icon("user", "sm")}<span class="hide-sm">${esc(state.user.name || "Tài khoản")}</span></a>
         <button class="btn btn-ghost btn-sm" id="logout">Đăng xuất</button>`
      : `<a class="btn btn-secondary btn-sm" href="#/login">${icon("user", "sm")}Đăng nhập</a>`}`;

  $("#scale-btn").onclick = () => {
    const next = document.documentElement.dataset.scale === "large" ? "normal" : "large";
    if (next === "large") document.documentElement.dataset.scale = "large";
    else delete document.documentElement.dataset.scale;
    store.set("sl-scale", next);
    toast(next === "large" ? "Đã bật chế độ Chữ to dễ đọc." : "Đã về cỡ chữ tiêu chuẩn.");
    renderChrome();
  };
  $("#theme").onclick = () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    store.set("sl-theme", next);
    renderChrome();
  };
  const lo = $("#logout");
  if (lo) lo.onclick = () => {
    store.del("sl-token");
    state.user = null;
    toast("Đã đăng xuất.");
    renderChrome();
    location.hash = "#/";
    render();
  };
}

function route() {
  const h = location.hash.replace(/^#/, "") || "/";
  const [path, qs] = h.split("?");
  return { path: path || "/", q: new URLSearchParams(qs || "") };
}

const VIEWS = {
  "/": viewAnalyze, "/lookup": viewLookup, "/report": viewReport, "/history": viewHistory,
  "/chat": viewChat, "/privacy": viewPrivacy, "/login": viewAuth, "/admin": viewAdmin,
};

async function render() {
  if ("speechSynthesis" in window && window.speechSynthesis.speaking) window.speechSynthesis.cancel();
  const { path, q } = route();
  renderChrome();
  const v = VIEWS[path] || viewAnalyze;
  app.innerHTML = `<div class="view"><p class="muted">Đang tải…</p></div>`;
  window.scrollTo(0, 0);
  try { await v(q); } catch (e) { app.innerHTML = `<div class="view">${errAlert()}</div>`; errBox($("#err"), e.message); }
  document.title = (($("h1", app) || {}).textContent ? $("h1", app).textContent + " — " : "") + "ScamLens";
}

function needLogin(msg) {
  app.innerHTML = `<div class="view narrow"><h1>Cần đăng nhập</h1>
    <div class="card stack"><p>${esc(msg)}</p>
    <div class="row"><a class="btn btn-primary" href="#/login?next=${encodeURIComponent(location.hash.slice(1))}">Đăng nhập / Đăng ký</a><a class="btn btn-secondary" href="#/">Về trang kiểm tra</a></div></div></div>`;
}

// ---------- Hiển thị kết quả phân tích ----------
function highlight(text, hs) {
  const ranges = [];
  for (const h of hs || []) {
    if (!h.text) continue;
    let i = 0;
    while ((i = text.indexOf(h.text, i)) >= 0) { ranges.push([i, i + h.text.length, h.label]); i += h.text.length; }
  }
  ranges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  let out = "", pos = 0;
  for (const [s, e, label] of ranges) {
    if (s < pos) continue;
    out += esc(text.slice(pos, s)) + `<mark title="${esc(label)}">${esc(text.slice(s, e))}</mark>`;
    pos = e;
  }
  return out + esc(text.slice(pos));
}

const meter = (w, lvl = "") => `<div class="meter ${lvl}" role="img" aria-label="Mức đóng góp ${w}%"><i style="width:${Math.min(100, w)}%"></i></div>`;
const levelOfW = (w) => (w >= 50 ? "high" : w <= 15 ? "low" : "");

function riskBanner(r) {
  return `<div class="risk ${r.risk_level}" role="group" aria-label="Kết quả đánh giá">
    <div>${icon(LEVEL_ICON[r.risk_level], "lg")}</div>
    <div class="stack" style="gap:4px;flex:1;min-width:0">
      <h3>Rủi ro ${esc(LEVEL[r.risk_level]).toUpperCase()}</h3>
      <p class="small">${esc((r.summary || "").replace(/^Rủi ro [^:]+:\s*/, ""))}</p>
    </div>
    <div class="big num" aria-label="Điểm rủi ro ${r.score} trên 100">${r.score}<small>/100</small></div>
  </div>`;
}

function renderHotlines(hotlines) {
  if (!hotlines || !hotlines.length) return "";
  return `<div class="card flat stack">
    <h3>${icon("phone", "sm")} Đường dây nóng chính thức (liên hệ ngay nếu cần xác minh / khóa thẻ)</h3>
    <div class="hotline-grid">${hotlines.map((h) => {
      const isTel = /^[\d\s+]+$/.test(h.phone);
      const href = isTel ? `tel:${h.phone.replace(/\s+/g, "")}` : `https://${h.phone}`;
      return `<a class="hotline-card" href="${esc(href)}" ${isTel ? "" : 'target="_blank" rel="noopener"'}>
        <div><strong>${esc(h.name)}</strong><div class="xs muted">${esc(h.note || "")}</div></div>
        <span class="mono" style="color:var(--primary)">${esc(h.phone)}</span>
      </a>`;
    }).join("")}</div>
  </div>`;
}

function renderPillars(pillars) {
  if (!pillars) return "";
  const items = [
    ["Nội dung ngữ nghĩa", pillars.content ?? 0],
    ["Đường link (URL)", pillars.url ?? 0],
    ["Định danh & Cộng đồng", pillars.identity ?? 0],
    ["Tổ hợp tín hiệu", pillars.combo ?? 0],
  ];
  return `<div class="pillars" aria-label="Bốn nhóm tín hiệu đóng góp">
    ${items.map(([label, val]) => `<div class="pillar-box">
      <div class="row between"><span class="xs muted">${esc(label)}</span><strong class="xs num">${val}%</strong></div>
      ${meter(val, levelOfW(val))}
    </div>`).join("")}
  </div>`;
}

function entityCard(e, { actions = true } = {}) {
  const raw = e.raw_text || e.value || e.display;
  let com = "";
  if (e.community && e.community.published) {
    com = e.community.verified_official
      ? `<p class="small"><strong>Nguồn cảnh báo đã xác minh:</strong> ${esc(e.community.source_note || "Cơ quan chức năng / Quản trị viên")}.</p>`
      : `<p class="small"><strong>Đã bị báo cáo ${e.community.count} lần</strong>${e.community.last ? ` (gần nhất ${new Date(e.community.last * 1000).toLocaleDateString("vi-VN")})` : ""}. Đây là báo cáo cộng đồng đã được Admin duyệt, chưa phải kết luận của cơ quan chức năng.</p>`;
  }
  const reasons = (e.reasons || []).filter((x) => x.label).map((x) => `<li>${esc(x.label)}</li>`).join("");
  return `<div class="ent">
    <div class="row between"><span class="chip">${esc(e.kind_label)}</span><span class="badge ${e.risk_level}">${esc(e.risk_label)} · ${e.score}</span></div>
    <div class="mono">${esc(e.display)}</div>
    ${reasons ? `<ul class="plain small">${reasons}</ul>` : `<p class="small muted">Chưa thấy dấu hiệu bất thường riêng cho mục này.</p>`}
    ${com}
    ${actions && ["url", "phone", "email", "bank_account"].includes(e.kind) ? `<div class="row">
      <a class="btn btn-secondary btn-sm" href="#/lookup?v=${encodeURIComponent(raw)}">Tra cứu</a>
      <a class="btn btn-ghost btn-sm" href="#/report?v=${encodeURIComponent(raw)}">${icon("flag", "sm")}Báo cáo</a></div>` : ""}
  </div>`;
}

function engineLabel(engine) {
  const parts = ["Quy tắc kịch bản & chống lách ký tự"];
  if (engine.includes("phobert")) parts.push("PhoBERT");
  if (engine.includes("tfidf-svm")) parts.push("TF-IDF+SVM");
  if (engine.includes("url-ml")) parts.push("URL ML");
  else parts.push("17 đặc trưng URL");
  return parts.join(" + ");
}

function renderResult(r, text) {
  lastResultObj = r;
  const shownText = r.cleaned_text || text;
  const sigs = (r.signals || []).filter((s) => s.id !== "combo");
  lastCopy = `⚠️ CẢNH BÁO SCAMLENS — Rủi ro ${LEVEL[r.risk_level].toUpperCase()} (${r.score}/100)\n${r.summary}${r.scenario ? `\nKịch bản: ${r.scenario.name}` : ""}\n\nViệc nên làm:\n- ${(r.advice || []).join("\n- ")}\n\n${r.disclaimer}`;
  return `<section class="stack" aria-labelledby="res-h" id="result-area">
    <h2 id="res-h" tabindex="-1" class="sr-only">Kết quả phân tích</h2>
    ${riskBanner(r)}
    <div class="row">
      <button class="btn btn-secondary btn-sm" id="speak-res" type="button">${icon("volume", "sm")}Đọc to kết quả</button>
      <button class="btn btn-secondary btn-sm" id="card-res" type="button">${icon("download", "sm")}Tải thẻ cảnh báo (gửi người thân)</button>
      <button class="btn btn-secondary btn-sm" id="copy-res" type="button">${icon("copy", "sm")}Sao chép</button>
    </div>
    ${r.scenario ? `<div class="stack" style="gap:4px">
      <div class="row"><span class="chip">Kịch bản khớp nhất</span><strong>${esc(r.scenario.name)}</strong></div>
      ${r.scenario.bca_group ? `<div class="xs muted">Đối chiếu phân loại: ${esc(r.scenario.bca_group)}</div>` : ""}
    </div>` : ""}
    ${r.scenarios && r.scenarios.length > 1 ? `<div class="row small muted">Cũng có dấu hiệu: ${r.scenarios.slice(1, 3).map((s) => esc(s.name)).join("; ")}</div>` : ""}
    ${renderPillars(r.pillars)}
    <div class="card flat stack"><h3>Nên làm gì tiếp theo</h3>
      <ul class="advice">${(r.advice || []).map((a) => `<li>${icon("check")}<span>${esc(a)}</span></li>`).join("")}</ul></div>
    ${renderHotlines(r.hotlines)}
    ${shownText ? `<div class="card flat stack"><h3>Nội dung đã phân tích</h3>
      ${r.ocr_fixes && r.ocr_fixes.length ? `<div class="xs muted">Làm sạch ảnh OCR: ${r.ocr_fixes.map(esc).join(" · ")}</div>` : ""}
      <div class="msg-view">${highlight(shownText, r.highlights)}</div>
      ${r.highlights && r.highlights.length ? `<p class="xs muted">Phần tô vàng là cụm từ hoặc định danh đáng ngờ; chạm hoặc rê chuột để xem lý do.</p>` : ""}</div>` : ""}
    <div class="card flat stack"><h3>Vì sao có cảnh báo này</h3>
      ${sigs.length ? `<div>${sigs.map((s) => `<div class="sig"><div><div>${esc(s.label)}</div>${s.evidence ? `<div class="xs muted">“${esc(s.evidence)}”</div>` : ""}</div>${meter(s.weight, levelOfW(s.weight))}<span class="num small">${s.weight}%</span></div>`).join("")}</div>`
        : `<p class="muted">Không có tín hiệu rủi ro nào được kích hoạt. Điều này không đồng nghĩa an toàn tuyệt đối.</p>`}
      <p class="xs muted">Hợp nhất 4 nhóm tín hiệu (nội dung, URL, định danh/cộng đồng, tổ hợp). Chế độ đang chạy: ${esc(engineLabel(r.engine || ""))}.</p></div>
    ${r.entities && r.entities.length ? `<div class="stack"><h3>Định danh tìm thấy trong nội dung</h3><div class="grid2">${r.entities.map((e) => entityCard(e)).join("")}</div></div>` : ""}
    ${r.saved_id ? `<div class="row"><span class="chip">${icon("check", "sm")}Đã lưu vào lịch sử (đã tự động che OTP, thẻ, CCCD, SĐT)</span></div>` : ""}
    <p class="xs muted">${esc(r.disclaimer)}</p>
  </section>`;
}

function bindResultActions(root) {
  const bCopy = $("#copy-res", root);
  if (bCopy) {
    bCopy.onclick = async () => {
      try { await navigator.clipboard.writeText(lastCopy); toast("Đã sao chép tóm tắt cảnh báo."); }
      catch { toast("Không sao chép tự động được, vui lòng sao chép thủ công."); }
    };
  }
  const bSpeak = $("#speak-res", root);
  if (bSpeak && lastResultObj) {
    bSpeak.onclick = () => toggleSpeakResult(lastResultObj, bSpeak);
  }
  const bCard = $("#card-res", root);
  if (bCard && lastResultObj) {
    bCard.onclick = () => downloadSafetyCard(lastResultObj);
  }
}

// ---------- OCR phía trình duyệt + Tiền xử lý Dark Mode + Quét QR ----------
async function loadTesseract() {
  if (window.Tesseract) return;
  await new Promise((res, rej) => {
    const s = document.createElement("script");
    s.src = "https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js";
    s.onload = res;
    s.onerror = () => rej(new Error("Không tải được bộ đọc chữ (OCR). Hãy kiểm tra mạng hoặc dán văn bản trực tiếp."));
    document.head.appendChild(s);
  });
}

async function tryDecodeQR(file) {
  if (!("BarcodeDetector" in window)) return [];
  try {
    const bmp = await createImageBitmap(file);
    const det = new window.BarcodeDetector({ formats: ["qr_code"] });
    const codes = await det.detect(bmp);
    return codes.map((c) => (c.rawValue || "").trim()).filter(Boolean);
  } catch {
    return [];
  }
}

async function preprocessImageForOCR(file) {
  try {
    const bmp = await createImageBitmap(file);
    const scale = bmp.width < 900 ? 1.5 : 1;
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(bmp.width * scale);
    canvas.height = Math.round(bmp.height * scale);
    const ctx = canvas.getContext("2d");
    ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);

    const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
    const d = imgData.data;
    let lumSum = 0;
    const step = 16;
    let samples = 0;
    for (let i = 0; i < d.length; i += 4 * step) {
      lumSum += 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      samples++;
    }
    const avgLum = samples ? lumSum / samples : 180;
    const isDarkMode = avgLum < 105; // Ảnh chụp màn hình Zalo/Messenger giao diện tối

    for (let i = 0; i < d.length; i += 4) {
      let g = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
      if (isDarkMode) g = 255 - g;
      // Tăng độ tương phản chữ
      g = Math.max(0, Math.min(255, (g - 128) * 1.35 + 128));
      d[i] = d[i + 1] = d[i + 2] = g;
    }
    ctx.putImageData(imgData, 0, 0);
    return await new Promise((res) => canvas.toBlob((b) => res(b || file), "image/png"));
  } catch {
    return file;
  }
}

async function runOCR(file, onProgress) {
  await loadTesseract();
  const processed = await preprocessImageForOCR(file);
  const worker = await window.Tesseract.createWorker("vie+eng", 1, {
    logger: (m) => { if (m.status === "recognizing text") onProgress(m.progress); },
  });
  try {
    const { data } = await worker.recognize(processed);
    return (data.text || "").trim();
  } finally {
    await worker.terminate();
  }
}

// ---------- Trang: Kiểm tra nội dung (Văn bản, Ảnh chụp OCR/QR, Hàng loạt) ----------
const SAMPLES = [
  ["Mạo danh công an", "Công an phường thông báo bạn liên quan vụ án rửa tiền. Không được tiết lộ cho ai. Chuyển ngay 50 triệu vào tài khoản an toàn trong vòng 24 giờ, liên hệ Zalo 0912 345 678."],
  ["Giả VNeID / Thuế", "Chi cuc Thue thong bao quyet toan hoan thue TNCN. Truy cap http://dichvucong-hoanthue.top/vneid.apk de tai ung dung xac thuc dinh danh muc 2 ngay hom nay."],
  ["Giả ngân hàng", "[Vietcombank] Tai khoan cua ban sap bi khoa. Vui long xac thuc tai http://vietcombank-xacthuc.top/login va cung cap ma OTP."],
  ["Bán hàng: Link nhận tiền giả", "Shop ơi mình chuyển khoản tiền hàng rồi nhưng hệ thống báo tiền đang bị treo, shop bấm link http://nhantien-donhang.shop xác nhận tài khoản để giải ngân tiền hàng nhé."],
  ["Việc làm nhiệm vụ", "Tuyển CTV làm việc nhẹ tại nhà, thu nhập 500k/ngày, nhiệm vụ thả tim video. Nạp tiền nhận hoàn tiền, liên hệ Telegram."],
  ["Tin OTP thật", "Mã OTP của bạn là 482913. Tuyệt đối không chia sẻ mã này cho bất kỳ ai."],
];

function viewAnalyze() {
  const logged = !!state.user;
  let fromOcrFlag = false;

  app.innerHTML = `<div class="view">
    <div class="stack" style="gap:8px"><h1 class="narrow">Kiểm tra tin nhắn, ảnh chụp hoặc đường link nghi ngờ lừa đảo</h1>
      <p class="lead">Dán nội dung hoặc tải ảnh chụp màn hình Zalo, Messenger, SMS. ScamLens tự tách URL, mã QR, số điện thoại, email, đánh giá rủi ro và hướng dẫn cụ thể bằng tiếng Việt.</p></div>
    <div class="alert" id="privacy-alert">${icon("lock")}<div class="small"><strong>Bảo vệ dữ liệu cá nhân:</strong> hãy che mã OTP, số thẻ, CCCD trước khi gửi. Mọi định danh nhạy cảm đều được che tự động trước khi lưu lịch sử; ảnh chụp được đọc chữ ngay trên trình duyệt của bạn, không tải lên máy chủ. <a href="#/privacy">Chính sách quyền riêng tư</a></div></div>
    <div class="grid-main">
      <div class="card stack">
        <div class="tabs" role="tablist" aria-label="Cách nhập">
          <button role="tab" id="tab-text" aria-selected="true" aria-controls="pane-single">${icon("chat", "sm")}Dán văn bản</button>
          <button role="tab" id="tab-img" aria-selected="false" aria-controls="pane-img">${icon("image", "sm")}Ảnh chụp (OCR &amp; QR)</button>
          <button role="tab" id="tab-batch" aria-selected="false" aria-controls="pane-batch">${icon("list", "sm")}Kiểm tra nhiều mục</button>
        </div>

        <div id="pane-img" role="tabpanel" aria-labelledby="tab-img" hidden class="stack">
          <label class="drop" id="drop" for="file">${icon("image", "lg")}<strong>Chọn, kéo thả hoặc dán (Ctrl+V) ảnh chụp màn hình</strong><span class="small muted">PNG, JPG · tự động tăng tương phản ảnh nền tối &amp; quét mã QR ngay trên máy bạn</span></label>
          <input type="file" id="file" accept="image/*" class="sr-only">
          <img id="preview" class="preview" alt="Ảnh chụp đã chọn" hidden>
          <div class="progress" id="ocr-prog" hidden><i></i></div>
          <p class="small muted" id="ocr-msg" role="status"></p>
        </div>

        <form id="form" class="stack" novalidate>
          <label class="field" for="msg">Nội dung cần kiểm tra
            <textarea class="input" id="msg" maxlength="10000" placeholder="Dán nội dung tin nhắn, link, số điện thoại tại đây…" aria-describedby="count"></textarea></label>
          <div class="row between"><span class="xs muted num" id="count">0 / 10.000 ký tự</span>
            ${logged ? `<label class="row small"><input type="checkbox" id="save" ${state.user.save_history ? "checked" : ""}> Lưu vào lịch sử</label>` : `<span class="xs muted"><a href="#/login">Đăng nhập</a> để lưu lịch sử</span>`}</div>
          ${errAlert()}
          <div class="row"><button class="btn btn-primary" type="submit" id="go">${icon("search", "sm")}Phân tích ngay</button><button type="button" class="btn btn-secondary" id="clear">Xóa</button></div>
          <div><p class="xs muted" style="margin-bottom:6px">Thử nhanh kịch bản mẫu:</p><div class="row" style="gap:8px">${SAMPLES.map(([l], i) => `<button type="button" class="chip" data-s="${i}">${esc(l)}</button>`).join("")}</div></div>
        </form>

        <form id="batch-form" class="stack" hidden novalidate>
          <label class="field" for="batch-msg">Nhập mỗi dòng một tin nhắn, URL hoặc số điện thoại (tối đa 20 dòng)
            <textarea class="input" id="batch-msg" placeholder="vietcornbank.com&#10;+85512345678&#10;Tuyển CTV nạp tiền nhận hoa hồng 500k/ngày"></textarea>
          </label>
          ${errAlert("batch-err")}
          <div class="row"><button class="btn btn-primary" type="submit" id="batch-go">${icon("list", "sm")}Kiểm tra hàng loạt</button></div>
        </form>
      </div>

      <div id="out" aria-live="polite"><div class="card flat stack"><h3>Kết quả phân tích sẽ hiện ở đây</h3>
        <p class="muted small">ScamLens hợp nhất 4 nhóm tín hiệu (ngữ nghĩa nội dung, 17 đặc trưng URL, đối chiếu cộng đồng và quy tắc kịch bản), hỗ trợ đọc to giọng nói tiếng Việt và tải thẻ ảnh cảnh báo gửi cho ông bà, cha mẹ.</p>
        <div class="hero-stats"><div class="stat"><b>12.000 tỷ</b><span class="small muted">đồng thiệt hại năm 2024 (Bộ Công an)</span></div><div class="stat"><b>~70%</b><span class="small muted">người dân gặp tin/cuộc gọi lừa đảo mỗi tháng</span></div></div></div></div>
    </div></div>`;

  const msg = $("#msg"), out = $("#out"), err = $("#err");
  const upd = () => { $("#count").textContent = `${msg.value.length.toLocaleString("vi-VN")} / 10.000 ký tự`; };
  msg.oninput = () => { upd(); };

  const tabs = { text: $("#tab-text"), img: $("#tab-img"), batch: $("#tab-batch") };
  const pick = (k) => {
    Object.entries(tabs).forEach(([name, el]) => el.setAttribute("aria-selected", name === k));
    $("#pane-img").hidden = k !== "img";
    $("#form").hidden = k === "batch";
    $("#batch-form").hidden = k !== "batch";
  };
  tabs.text.onclick = () => pick("text");
  tabs.img.onclick = () => pick("img");
  tabs.batch.onclick = () => pick("batch");

  $$("[data-s]").forEach((b) => (b.onclick = () => {
    fromOcrFlag = false;
    msg.value = SAMPLES[+b.dataset.s][1];
    upd();
    pick("text");
    msg.focus();
  }));
  $("#clear").onclick = () => { fromOcrFlag = false; msg.value = ""; upd(); errBox(err, ""); msg.focus(); };

  async function handleFile(file) {
    if (!file || !file.type.startsWith("image/")) return errBox(err, "Vui lòng chọn một tệp ảnh (PNG, JPG…).");
    if (file.size > 12 * 1024 * 1024) return errBox(err, "Ảnh quá lớn (tối đa 12 MB).");
    errBox(err, "");
    pick("img");
    const pv = $("#preview");
    pv.src = URL.createObjectURL(file);
    pv.hidden = false;
    const prog = $("#ocr-prog"), pm = $("#ocr-msg");
    prog.hidden = false;
    $("i", prog).style.width = "8%";
    pm.textContent = "Đang xử lý ảnh, quét mã QR và đọc chữ tiếng Việt…";
    try {
      const [qrValues, ocrText] = await Promise.all([
        tryDecodeQR(file),
        runOCR(file, (p) => { $("i", prog).style.width = Math.round(12 + p * 88) + "%"; }),
      ]);
      const pieces = [];
      if (qrValues.length) pieces.push("Nội dung mã QR trong ảnh: " + qrValues.join(" "));
      if (ocrText) pieces.push(ocrText);
      const rawCombined = pieces.join("\n").trim();

      if (!rawCombined) {
        pm.textContent = "Không đọc được chữ hoặc mã QR trong ảnh. Hãy thử ảnh rõ hơn hoặc dán văn bản.";
      } else {
        let cleaned = rawCombined;
        let fixNote = "";
        try {
          const cr = await api("/api/ocr/clean", { method: "POST", body: { text: rawCombined } });
          cleaned = cr.cleaned_text || rawCombined;
          if (cr.fixes && cr.fixes.length) fixNote = ` (${cr.fixes.join(", ")})`;
        } catch {}
        fromOcrFlag = true;
        msg.value = (msg.value ? msg.value + "\n" : "") + cleaned;
        upd();
        pm.textContent = `Đã trích xuất xong${qrValues.length ? " (phát hiện cả mã QR)" : ""}${fixNote}. Hãy rà lại nội dung bên dưới (che OTP/số thẻ nếu có) rồi bấm Phân tích ngay.`;
        msg.focus();
      }
    } catch (e) {
      pm.textContent = e.message || "Không đọc được ảnh.";
    } finally {
      prog.hidden = true;
    }
  }

  $("#file").onchange = (e) => handleFile(e.target.files[0]);
  const drop = $("#drop");
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", (e) => handleFile(e.dataTransfer.files[0]));
  const onPaste = (e) => {
    if (route().path !== "/") return document.removeEventListener("paste", onPaste);
    const f = [...(e.clipboardData?.files || [])].find((x) => x.type.startsWith("image/"));
    if (f) { e.preventDefault(); handleFile(f); }
  };
  document.addEventListener("paste", onPaste);

  $("#form").onsubmit = async (e) => {
    e.preventDefault();
    const text = msg.value.normalize("NFC").trim();
    if (!text) { errBox(err, "Bạn cần nhập nội dung cần kiểm tra."); msg.focus(); return; }
    errBox(err, "");
    await busy($("#go"), async () => {
      try {
        const body = { text, from_ocr: fromOcrFlag };
        if (state.user) body.save = $("#save").checked;
        const r = await api("/api/analyses/text", { method: "POST", body });
        out.innerHTML = renderResult(r, text);
        bindResultActions(out);
        out.scrollIntoView({ behavior: "smooth", block: "start" });
        $("#res-h", out).focus({ preventScroll: true });
      } catch (ex) { errBox(err, ex.message); }
    });
  };

  $("#batch-form").onsubmit = async (e) => {
    e.preventDefault();
    const bErr = $("#batch-err");
    const lines = $("#batch-msg").value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    if (!lines.length) return errBox(bErr, "Vui lòng nhập ít nhất 1 dòng cần kiểm tra.");
    if (lines.length > 20) return errBox(bErr, "Tối đa 20 dòng mỗi lần kiểm tra hàng loạt.");
    errBox(bErr, "");
    await busy($("#batch-go"), async () => {
      try {
        const res = await api("/api/analyses/batch", { method: "POST", body: { items: lines } });
        out.innerHTML = `<section class="stack">
          <div class="card flat stack">
            <h3>Kết quả kiểm tra hàng loạt (${res.count} mục · ${res.high_risk_count} rủi ro cao)</h3>
            <div class="stack">${res.items.map((item, idx) => `<div class="item">
              <div class="body stack" style="gap:6px">
                <div class="row"><span class="badge ${item.risk_level}">${esc(item.risk_label)} · ${item.score}</span>${item.scenario ? `<span class="chip">${esc(item.scenario.name)}</span>` : ""}</div>
                <div class="mono xs">${esc(lines[idx])}</div>
                <div class="small muted">${esc(item.summary)}</div>
              </div>
            </div>`).join("")}</div>
          </div>
        </section>`;
        out.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (ex) { errBox(bErr, ex.message); }
    });
  };

  upd();
}

// ---------- Trang: Tra cứu ----------
async function viewLookup(q) {
  app.innerHTML = `<div class="view narrow">
    <div class="stack" style="gap:8px"><h1>Tra cứu số điện thoại, email, đường link, số tài khoản</h1>
      <p class="lead">Kiểm tra riêng một định danh: ScamLens chấm 17 đặc trưng bất thường và đối chiếu cơ sở dữ liệu báo cáo cộng đồng đã duyệt cùng nguồn xác minh chính thức.</p></div>
    <form class="card stack" id="lf" novalidate>
      <label class="field" for="lv">Số điện thoại, email, URL hoặc số tài khoản<input class="input" id="lv" maxlength="500" placeholder="VD: 0912345678, cskh.bank@gmail.com, vietcombank-xacthuc.top" autocomplete="off"></label>
      <label class="field" for="lk">Loại<select class="input" id="lk"><option value="auto">Tự nhận dạng</option><option value="phone">Số điện thoại</option><option value="email">Email</option><option value="url">URL / tên miền</option><option value="bank_account">Số tài khoản</option></select></label>
      ${errAlert()}<div><button class="btn btn-primary" id="lgo" type="submit">${icon("search", "sm")}Tra cứu</button></div>
    </form>
    <div id="lout" aria-live="polite"></div>
    <div class="alert">${icon("info")}<span class="small">Cảnh báo cộng đồng chỉ hiển thị sau khi Admin duyệt và có từ ${state.meta?.publish_threshold ?? 3} báo cáo của các tài khoản khác nhau. Không có dữ liệu không đồng nghĩa an toàn.</span></div>
  </div>`;
  const run = async () => {
    const v = $("#lv").value.trim(), err = $("#err");
    if (v.length < 3) return errBox(err, "Vui lòng nhập ít nhất 3 ký tự.");
    errBox(err, "");
    await busy($("#lgo"), async () => {
      try {
        const e = await api("/api/lookup", { method: "POST", body: { value: v, kind: $("#lk").value } });
        e.raw_text = v;
        $("#lout").innerHTML = `<div class="stack">${riskBanner({ ...e, summary: e.reasons.find((r) => r.weight)?.label || "Chưa thấy dấu hiệu bất thường rõ ràng." })}
          ${entityCard(e)}<div class="card flat stack"><h3>Nên làm gì</h3><ul class="advice">${e.advice.map((a) => `<li>${icon("check")}<span>${esc(a)}</span></li>`).join("")}</ul></div><p class="xs muted">${esc(e.disclaimer)}</p></div>`;
      } catch (ex) { errBox(err, ex.message); }
    });
  };
  $("#lf").onsubmit = (e) => { e.preventDefault(); run(); };
  const pre = q.get("v");
  if (pre) { $("#lv").value = pre; run(); }
}

// ---------- Trang: Báo cáo ----------
async function viewReport(q) {
  if (!state.user) return needLogin("Bạn cần đăng nhập để gửi báo cáo, giúp chúng tôi hạn chế báo cáo giả hoặc ác ý.");
  const cats = Object.entries(state.meta?.scenarios || {});
  app.innerHTML = `<div class="view"><div class="stack" style="gap:8px"><h1>Gửi báo cáo lừa đảo</h1>
    <p class="lead">Báo cáo của bạn được Admin duyệt trước khi dùng để cảnh báo người khác. Chúng tôi lưu định danh dạng mã băm có khóa (HMAC) và không bao giờ công khai người báo cáo.</p></div>
    <div class="grid-main">
    <form class="card stack" id="rf" novalidate>
      <label class="field" for="rv">Số điện thoại, email, URL hoặc số tài khoản<input class="input" id="rv" maxlength="500" autocomplete="off" value="${esc(q.get("v") || "")}"></label>
      <div class="grid2"><label class="field" for="rk">Loại<select class="input" id="rk"><option value="auto">Tự nhận dạng</option><option value="phone">Số điện thoại</option><option value="email">Email</option><option value="url">URL / tên miền</option><option value="bank_account">Số tài khoản</option></select></label>
      <label class="field" for="rc">Kịch bản<select class="input" id="rc">${cats.map(([k, n]) => `<option value="${k}">${esc(n)}</option>`).join("")}<option value="khac">Khác</option></select></label></div>
      <label class="field" for="rd">Mô tả ngắn (không ghi OTP, số thẻ)<textarea class="input" id="rd" maxlength="500" style="min-height:100px" placeholder="Họ liên hệ bằng cách nào, yêu cầu điều gì…"></textarea></label>
      <label class="row small"><input type="checkbox" id="rcs"> Tôi đồng ý để ScamLens lưu và xét duyệt báo cáo này; tôi hiểu thông tin chỉ nêu việc “đã bị báo cáo”, không khẳng định ai là kẻ lừa đảo.</label>
      ${errAlert()}<div class="row"><button class="btn btn-primary" id="rgo" type="submit">${icon("flag", "sm")}Gửi báo cáo lừa đảo</button></div>
    </form>
    <div class="stack"><h3>Báo cáo của tôi</h3><div id="mine" class="stack"><p class="muted small">Đang tải…</p></div></div></div></div>`;
  const loadMine = async () => {
    const { items } = await api("/api/reports/mine");
    $("#mine").innerHTML = items.length ? items.map((r) => `<div class="item"><div class="body"><div class="mono">${esc(r.value_masked)}</div><div class="xs muted">${fmtDate(r.created_at)} · ${esc(state.meta?.scenarios?.[r.category] || "Khác")}</div>${r.reviewer_note ? `<div class="xs muted">Ghi chú duyệt: ${esc(r.reviewer_note)}</div>` : ""}</div><span class="badge ${r.status}">${STATUS[r.status]}</span></div>`).join("")
      : `<p class="muted small">Bạn chưa gửi báo cáo nào.</p>`;
  };
  loadMine().catch(() => {});
  $("#rf").onsubmit = async (e) => {
    e.preventDefault();
    const err = $("#err");
    if ($("#rv").value.trim().length < 3) return errBox(err, "Vui lòng nhập giá trị cần báo cáo.");
    if (!$("#rcs").checked) return errBox(err, "Bạn cần tích đồng ý trước khi gửi.");
    errBox(err, "");
    await busy($("#rgo"), async () => {
      try {
        const r = await api("/api/reports", { method: "POST", body: { value: $("#rv").value, kind: $("#rk").value, category: $("#rc").value, description: $("#rd").value, consent: true } });
        toast(`Đã gửi báo cáo cho ${r.masked}. Cảm ơn bạn!`);
        $("#rv").value = ""; $("#rd").value = ""; $("#rcs").checked = false;
        loadMine();
      } catch (ex) { errBox(err, ex.message); }
    });
  };
}

// ---------- Trang: Lịch sử & Quyền chủ thể dữ liệu ----------
async function viewHistory() {
  if (!state.user) return needLogin("Đăng nhập để xem lại các lần kiểm tra và quản lý dữ liệu cá nhân của bạn.");
  const days = state.meta?.history_days ?? 90;
  let curRisk = "", curQ = "";

  app.innerHTML = `<div class="view"><div class="stack" style="gap:8px"><h1>Lịch sử kiểm tra &amp; Dữ liệu cá nhân</h1>
    <p class="lead">Lịch sử mặc định giữ ${days} ngày và chỉ lưu bản đã che dữ liệu nhạy cảm (` + "`[OTP]`" + `, ` + "`[CARD]`" + `, ` + "`[CCCD]`" + `, ` + "`[PHONE]`" + `, ` + "`[BANK_ACC]`" + `).</p></div>
    <div class="grid2">
      <div class="card stack"><h3>Quyền kiểm soát dữ liệu (Luật BVDLCN)</h3>
        <label class="row small"><input type="checkbox" id="s-hist" ${state.user.save_history ? "checked" : ""}> Mặc định lưu kết quả vào lịch sử</label>
        <label class="row small"><input type="checkbox" id="s-train" ${state.user.allow_training ? "checked" : ""}> Đồng ý (opt-in) cho phép dùng bản đã che định danh để huấn luyện cải thiện AI</label>
        <div class="row">
          <button class="btn btn-secondary btn-sm" id="exp-me" type="button">${icon("download", "sm")}Tải dữ liệu của tôi (JSON)</button>
          <button class="btn btn-danger btn-sm" id="clr" type="button">${icon("trash", "sm")}Xóa toàn bộ lịch sử</button>
          ${state.user.role !== "admin" ? `<button class="btn btn-danger btn-sm" id="del-acc" type="button">Xóa tài khoản</button>` : ""}
        </div>
      </div>
      <details class="card stack"><summary>Đổi mật khẩu &amp; bảo mật phiên đăng nhập</summary>
        <form class="stack" id="pw-form" style="margin-top:12px" novalidate>
          <label class="field" for="pw-old">Mật khẩu hiện tại<input class="input" id="pw-old" type="password" autocomplete="current-password" required></label>
          <label class="field" for="pw-new">Mật khẩu mới (tối thiểu 8 ký tự)<input class="input" id="pw-new" type="password" autocomplete="new-password" required></label>
          ${errAlert("pw-err")}
          <div><button class="btn btn-primary btn-sm" id="pw-go" type="submit">Cập nhật mật khẩu</button></div>
        </form>
      </details>
    </div>

    <div class="card flat stack">
      <div class="row between">
        <div class="row" id="risk-filters">
          ${[["", "Tất cả"], ["high", "Rủi ro Cao"], ["medium", "Trung bình"], ["low", "Thấp"]].map(([k, l]) => `<button type="button" class="chip" data-rf="${k}">${l}</button>`).join("")}
        </div>
        <form class="row" id="h-search" style="flex-wrap:nowrap">
          <input class="input" id="hq" placeholder="Tìm trong lịch sử…" style="padding:8px 12px;max-width:240px">
          <button class="btn btn-secondary btn-sm" type="submit">${icon("search", "sm")}Lọc</button>
        </form>
      </div>
      <div class="stack" id="list"><p class="muted small">Đang tải…</p></div>
    </div>
  </div>`;

  const loadList = async () => {
    const qs = new URLSearchParams();
    if (curRisk) qs.set("risk_level", curRisk);
    if (curQ) qs.set("q", curQ);
    const { items } = await api("/api/history" + (qs.toString() ? "?" + qs.toString() : ""));
    $$("[data-rf]").forEach((b) => { b.style.borderColor = b.dataset.rf === curRisk ? "var(--primary)" : ""; b.style.color = b.dataset.rf === curRisk ? "var(--primary)" : ""; });
    $("#list").innerHTML = items.length ? items.map(histItem).join("") : `<p class="muted">Không có mục lịch sử nào khớp bộ lọc. <a href="#/">Kiểm tra nội dung mới</a></p>`;
    $$("[data-del]").forEach((b) => (b.onclick = async () => {
      await api("/api/history/" + b.dataset.del, { method: "DELETE" });
      b.closest(".item").remove();
      toast("Đã xóa khỏi lịch sử.");
    }));
  };

  $$("[data-rf]").forEach((b) => (b.onclick = () => { curRisk = b.dataset.rf; loadList(); }));
  $("#h-search").onsubmit = (e) => { e.preventDefault(); curQ = $("#hq").value.trim(); loadList(); };

  const patch = async (b) => { try { state.user = await api("/api/auth/me", { method: "PATCH", body: b }); toast("Đã lưu tùy chọn quyền riêng tư."); } catch (e) { toast(e.message); } };
  $("#s-hist").onchange = (e) => patch({ save_history: e.target.checked });
  $("#s-train").onchange = (e) => patch({ allow_training: e.target.checked });

  $("#exp-me").onclick = async () => {
    try {
      const data = await api("/api/auth/export");
      downloadJson(`scamlens-du-lieu-ca-nhan-${state.user.id}.json`, data);
      toast("Đã tải xuống tệp dữ liệu cá nhân của bạn.");
    } catch (e) { toast(e.message); }
  };

  $("#pw-form").onsubmit = async (e) => {
    e.preventDefault();
    const pErr = $("#pw-err");
    const oldPw = $("#pw-old").value, newPw = $("#pw-new").value;
    if (newPw.length < 8) return errBox(pErr, "Mật khẩu mới cần ít nhất 8 ký tự.");
    errBox(pErr, "");
    await busy($("#pw-go"), async () => {
      try {
        const res = await api("/api/auth/password", { method: "POST", body: { current_password: oldPw, new_password: newPw } });
        store.set("sl-token", res.token);
        $("#pw-form").reset();
        toast(res.message);
      } catch (ex) { errBox(pErr, ex.message); }
    });
  };

  $("#clr").onclick = async () => {
    if (confirm("Xóa toàn bộ lịch sử kiểm tra? Không thể hoàn tác.")) {
      await api("/api/history", { method: "DELETE" });
      toast("Đã xóa toàn bộ lịch sử.");
      loadList();
    }
  };
  const delAcc = $("#del-acc");
  if (delAcc) {
    delAcc.onclick = async () => {
      if (!confirm("Xóa tài khoản cùng toàn bộ lịch sử và báo cáo của bạn? Không thể hoàn tác.")) return;
      try { await api("/api/auth/me", { method: "DELETE" }); store.del("sl-token"); state.user = null; toast("Đã xóa tài khoản."); location.hash = "#/"; render(); }
      catch (e) { toast(e.message); }
    };
  }
  loadList();
}

function histItem(h) {
  const r = h.result || {};
  return `<div class="item"><div class="body stack" style="gap:8px">
    <div class="row"><span class="badge ${h.risk_level}">${LEVEL[h.risk_level]} · ${h.score}</span><span class="xs muted">${fmtDate(h.created_at)}</span>${h.scenario ? `<span class="chip">${esc(h.scenario)}</span>` : ""}</div>
    <div class="excerpt">${esc(h.masked_text)}</div>
    <details><summary class="small" style="cursor:pointer;color:var(--primary)">Xem chi tiết lý do và lời khuyên</summary>
      <div class="stack small" style="margin-top:8px"><p>${esc(h.summary)}</p>
      ${(r.signals || []).length ? `<ul class="plain">${r.signals.map((s) => `<li>${esc(s.label)} (${s.weight}%)</li>`).join("")}</ul>` : ""}
      ${(r.advice || []).length ? `<p><strong>Nên làm:</strong></p><ul class="plain">${r.advice.map((a) => `<li>${esc(a)}</li>`).join("")}</ul>` : ""}</div></details></div>
    <button class="icon-btn" data-del="${h.id}" aria-label="Xóa khỏi lịch sử">${icon("trash")}</button></div>`;
}

// ---------- Trang: Hỏi đáp RAG ----------
function viewChat() {
  const chatHistory = [];
  app.innerHTML = `<div class="view narrow"><div class="stack" style="gap:8px"><h1>Hỏi đáp phòng chống lừa đảo</h1>
    <p class="lead">Trợ lý trích xuất từ kho khuyến cáo chính thức của Bộ Công an, Cục An toàn thông tin &amp; các ngân hàng, tự động kèm tổng đài khẩn cấp 24/7 và phát hiện nếu bạn dán trực tiếp tin nhắn nghi ngờ.</p></div>
    <div class="card stack"><div class="chat-log" id="log" role="log" aria-live="polite"><div class="bubble a">Chào bạn, mình có thể giải đáp cách nhận biết và xử lý khẩn cấp các chiêu lừa đảo trực tuyến (VNeID, ngân hàng, việc làm, khóa thẻ, lỡ cài file .APK…). Bạn đang gặp tình huống gì?</div></div>
      <div class="row" id="sugg" style="gap:8px">${(state.meta?.chat_suggestions || []).map((s) => `<button class="chip" type="button">${esc(s)}</button>`).join("")}</div>
      <form class="row" id="cf" style="flex-wrap:nowrap"><input class="input" id="cq" maxlength="1000" placeholder="Nhập câu hỏi hoặc dán tin nhắn nghi ngờ…" aria-label="Câu hỏi" autocomplete="off"><button class="btn btn-primary" aria-label="Gửi">${icon("send", "sm")}<span class="hide-sm">Gửi</span></button></form></div>
    <p class="xs muted">${esc("Chỉ mang tính tham khảo, luôn đối chiếu thông báo chính thức của cơ quan chức năng và ngân hàng.")}</p></div>`;
  const log = $("#log");
  const md = (t) => esc(t).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").split(/\n\n/).map((p) => `<p>${p}</p>`).join("");
  const add = (cls, html) => { const d = document.createElement("div"); d.className = "bubble " + cls; d.innerHTML = html; log.appendChild(d); log.scrollTop = log.scrollHeight; return d; };
  async function ask(q) {
    q = q.trim();
    if (q.length < 2) return;
    add("u", esc(q));
    $("#cq").value = "";
    const wait = add("a", `<span class="spinner"></span>`);
    try {
      const r = await api("/api/chat", { method: "POST", body: { question: q, history: chatHistory.slice(-4) } });
      chatHistory.push(q);
      const hotHtml = r.hotlines?.length
        ? `<div class="xs" style="margin-top:10px;padding-top:8px;border-top:1px solid var(--line)"><strong>Đường dây nóng chính thức:</strong> ${r.hotlines.map((h) => `${esc(h.name)}: <strong class="mono">${esc(h.phone)}</strong>`).join(" · ")}</div>`
        : "";
      const srcHtml = r.sources?.length
        ? `<p class="xs muted" style="margin-top:8px">Nguồn: ${r.sources.map((s) => esc(s.source)).filter((v, i, a) => a.indexOf(v) === i).join("; ")}</p>`
        : "";
      wait.innerHTML = md(r.answer) + hotHtml + srcHtml;
      log.scrollTop = log.scrollHeight;
    } catch (e) { wait.innerHTML = esc(e.message); }
  }
  $("#cf").onsubmit = (e) => { e.preventDefault(); ask($("#cq").value); };
  $$("#sugg .chip").forEach((b) => (b.onclick = () => ask(b.textContent)));
}

// ---------- Trang: Quyền riêng tư & Khiếu nại ----------
function viewPrivacy() {
  app.innerHTML = `<div class="view narrow"><div class="stack" style="gap:8px"><h1>Quyền riêng tư và khiếu nại</h1>
    <p class="lead">ScamLens thiết kế theo nguyên tắc Bảo vệ dữ liệu ngay từ đầu (Privacy by Design), bám sát Luật Bảo vệ dữ liệu cá nhân số 91/2025/QH15 và Nghị định 356/2025/NĐ-CP.</p></div>
    <div class="card stack"><h3>Biện pháp bảo vệ theo vòng đời dữ liệu</h3>
      <div class="table-wrap"><table><thead><tr><th>Khâu</th><th>Biện pháp kỹ thuật &amp; quản trị của ScamLens</th></tr></thead><tbody>
      <tr><td>Thu thập tối thiểu</td><td>Chỉ xử lý nội dung bạn gửi để phân tích; không bao giờ yêu cầu mật khẩu hay mã OTP. Dữ liệu chỉ dùng huấn luyện lại mô hình khi bạn chủ động bật đồng ý riêng (opt-in).</td></tr>
      <tr><td>Ảnh chụp màn hình</td><td>Đọc chữ (OCR) và giải mã QR ngay trên trình duyệt của bạn; tệp ảnh gốc không tải lên máy chủ.</td></tr>
      <tr><td>Che dữ liệu &amp; Mã băm</td><td>OTP, số thẻ (kiểm tra Luhn), CCCD, STK, SĐT, email, URL được thay bằng token chuẩn trước khi lưu lịch sử. Định danh cộng đồng chỉ lưu dạng mã băm có khóa HMAC-SHA256. Nhật ký vận hành tuyệt đối không ghi nội dung tin nhắn.</td></tr>
      <tr><td>Ngưỡng công bố &amp; Gỡ nhầm</td><td>Cảnh báo cộng đồng chỉ hiển thị sau khi Admin duyệt và đạt từ ${state.meta?.publish_threshold ?? 3} tài khoản báo cáo độc lập; dùng cách diễn đạt trung lập “đã bị báo cáo”. Khi có khiếu nại xác thực bị báo nhầm, Admin gỡ cảnh báo ngay trên hệ thống.</td></tr>
      <tr><td>Quyền của bạn</td><td>Xem, lọc, trích xuất toàn bộ dữ liệu cá nhân (JSON), xóa từng mục hoặc toàn bộ lịch sử, rút lại đồng ý huấn luyện, đổi mật khẩu thu hồi phiên cũ và xóa tài khoản bất cứ lúc nào. Lịch sử tự động xóa sau ${state.meta?.history_days ?? 90} ngày.</td></tr></tbody></table></div>
      <p class="small muted">ScamLens chỉ hỗ trợ tham khảo, không thay thế kết luận của cơ quan chức năng.</p></div>
    <form class="card stack" id="cmp" novalidate><h3>Khiếu nại: số điện thoại / website bị mạo danh hoặc báo cáo nhầm</h3>
      <p class="small muted">Nếu định danh của bạn bị kẻ gian mạo danh dẫn tới bị cảnh báo nhầm, hãy gửi yêu cầu bên dưới; chúng tôi xác minh và gỡ hoặc điều chỉnh trong tối đa 7 ngày.</p>
      <label class="field" for="cc">Email hoặc SĐT liên hệ của bạn<input class="input" id="cc" maxlength="120"></label>
      <label class="field" for="cv">Số điện thoại / email / website bị báo cáo nhầm (rất quan trọng để gỡ nhanh)<input class="input" id="cv" maxlength="500"></label>
      <label class="field" for="cm">Nội dung khiếu nại &amp; thông tin đối chứng<textarea class="input" id="cm" maxlength="1000" style="min-height:110px"></textarea></label>
      ${errAlert()}<div><button class="btn btn-primary" id="cgo">Gửi khiếu nại</button></div></form></div>`;
  $("#cmp").onsubmit = async (e) => {
    e.preventDefault();
    const err = $("#err");
    if ($("#cc").value.trim().length < 3) return errBox(err, "Vui lòng nhập thông tin liên hệ.");
    if ($("#cm").value.trim().length < 10) return errBox(err, "Nội dung khiếu nại cần ít nhất 10 ký tự.");
    errBox(err, "");
    await busy($("#cgo"), async () => {
      try {
        const r = await api("/api/complaints", { method: "POST", body: { contact: $("#cc").value, value: $("#cv").value, message: $("#cm").value } });
        toast(r.message);
        e.target.reset();
      } catch (ex) { errBox(err, ex.message); }
    });
  };
}

// ---------- Trang: Đăng nhập / Đăng ký ----------
function viewAuth(q) {
  let mode = q.get("mode") === "register" ? "register" : "login";
  const next = q.get("next") || "/";
  const draw = () => {
    app.innerHTML = `<div class="view narrow"><h1>${mode === "login" ? "Đăng nhập" : "Tạo tài khoản"}</h1>
      <div class="card stack">
        <div class="tabs" role="tablist"><button role="tab" aria-selected="${mode === "login"}" id="t-l">Đăng nhập</button><button role="tab" aria-selected="${mode === "register"}" id="t-r">Đăng ký</button></div>
        <form class="stack" id="af" novalidate>
          ${mode === "register" ? `<label class="field" for="an">Tên hiển thị<input class="input" id="an" maxlength="60" autocomplete="nickname"></label>` : ""}
          <label class="field" for="ae">Email<input class="input" id="ae" type="email" maxlength="120" autocomplete="email" required></label>
          <label class="field" for="ap">Mật khẩu${mode === "register" ? " (tối thiểu 8 ký tự)" : ""}<input class="input" id="ap" type="password" maxlength="128" autocomplete="${mode === "login" ? "current-password" : "new-password"}" required></label>
          ${errAlert()}<button class="btn btn-primary" id="ago">${mode === "login" ? "Đăng nhập" : "Tạo tài khoản"}</button>
        </form>
        <p class="xs muted">Bằng việc tiếp tục, bạn đồng ý với <a href="#/privacy">chính sách quyền riêng tư</a>. ScamLens không bao giờ hỏi OTP hay mật khẩu ngân hàng của bạn.</p></div></div>`;
    $("#t-l").onclick = () => { mode = "login"; draw(); };
    $("#t-r").onclick = () => { mode = "register"; draw(); };
    $("#af").onsubmit = async (e) => {
      e.preventDefault();
      const err = $("#err"), email = $("#ae").value.trim(), pw = $("#ap").value;
      if (!/^\S+@\S+\.\S+$/.test(email)) return errBox(err, "Email không hợp lệ.");
      if (mode === "register" && pw.length < 8) return errBox(err, "Mật khẩu cần ít nhất 8 ký tự.");
      if (!pw) return errBox(err, "Vui lòng nhập mật khẩu.");
      errBox(err, "");
      await busy($("#ago"), async () => {
        try {
          const body = mode === "login" ? { email, password: pw } : { email, password: pw, name: $("#an").value };
          const r = await api("/api/auth/" + mode, { method: "POST", body });
          store.set("sl-token", r.token);
          state.user = r.user;
          toast(mode === "login" ? "Đăng nhập thành công." : "Tạo tài khoản thành công.");
          location.hash = "#" + (next.startsWith("/") ? next : "/");
        } catch (ex) { errBox(err, ex.message); }
      });
    };
  };
  draw();
}

// ---------- Trang: Quản trị (Duyệt báo cáo, Gỡ khiếu nại, Nguồn xác minh & Xuất huấn luyện) ----------
async function viewAdmin() {
  if (!state.user) return needLogin("Khu vực dành cho quản trị viên.");
  if (state.user.role !== "admin") {
    app.innerHTML = `<div class="view narrow"><h1>Không có quyền truy cập</h1><div class="alert err">${icon("alert")}<span>Bạn không có quyền vào khu vực quản trị.</span></div></div>`;
    return;
  }
  const st = await api("/api/admin/stats");
  let tab = "pending", filterKind = "", filterQ = "";
  const eng = st.engines || {};
  const activeEngines = Object.entries(eng).filter(([, ok]) => ok).map(([k]) => k).join(", ");

  app.innerHTML = `<div class="view">
    <div class="row between">
      <h1>Quản trị hệ thống &amp; Dữ liệu cộng đồng</h1>
      <button class="btn btn-secondary btn-sm" id="exp-train" type="button">${icon("download", "sm")}Xuất mẫu huấn luyện opt-in (${st.opt_in_analyses ?? 0})</button>
    </div>
    <div class="hero-stats">
      ${[
        ["Người dùng", st.users],
        ["Lượt kiểm tra đã lưu", st.analyses],
        ["Báo cáo chờ duyệt", st.reports_pending],
        ["Báo cáo đã duyệt", st.reports_approved],
        ["Khiếu nại đang mở", st.complaints_open],
        ["Nguồn xác minh / Tạm gỡ", `${st.verified_blacklist ?? 0} / ${st.suppressed_count ?? 0}`],
      ].map(([l, n]) => `<div class="stat"><b class="num">${n}</b><span class="small muted">${l}</span></div>`).join("")}
    </div>
    <div class="card flat row between small">
      <div><strong>Phân bố rủi ro đã lưu:</strong> Cao <span class="badge high">${st.risk_breakdown?.high ?? 0}</span> · Trung bình <span class="badge medium">${st.risk_breakdown?.medium ?? 0}</span> · Thấp <span class="badge low">${st.risk_breakdown?.low ?? 0}</span></div>
      <div class="muted"><strong>Engine hoạt động:</strong> <span class="mono">${esc(activeEngines || "rules")}</span></div>
    </div>

    <div class="card stack">
      <div class="tabs" role="tablist">
        ${[
          ["pending", "Báo cáo chờ duyệt"],
          ["approved", "Đã duyệt"],
          ["rejected", "Không duyệt"],
          ["complaints", "Khiếu nại (Gỡ nhầm)"],
          ["verified", "Nguồn xác minh / Tạm gỡ"],
        ].map(([k, l]) => `<button role="tab" data-t="${k}" aria-selected="${k === tab}">${l}</button>`).join("")}
      </div>
      <div id="adm-toolbar"></div>
      <div id="adm" class="stack"></div>
    </div>
    <p class="xs muted">Bảo mật dữ liệu: Admin chỉ xem được định danh đã che một phần và văn bản đã ẩn thông tin nhạy cảm. Định danh cộng đồng chỉ công bố khi đạt từ ${state.meta?.publish_threshold ?? 3} tài khoản báo cáo khác nhau đã được duyệt.</p>
  </div>`;

  $("#exp-train").onclick = async () => {
    try {
      const data = await api("/api/admin/export/training");
      downloadJson(`scamlens-training-optin-${data.count}.json`, data);
      toast(`Đã xuất ${data.count} mẫu huấn luyện đã ẩn danh.`);
    } catch (e) { toast(e.message); }
  };

  const load = async () => {
    $$("[data-t]").forEach((b) => b.setAttribute("aria-selected", b.dataset.t === tab));
    const box = $("#adm"), tb = $("#adm-toolbar");
    box.innerHTML = `<p class="muted small">Đang tải…</p>`;

    if (tab === "complaints") {
      tb.innerHTML = "";
      const { items } = await api("/api/admin/complaints");
      box.innerHTML = items.length ? items.map((c) => `<div class="item">
        <div class="body stack" style="gap:4px">
          <div class="row">
            <span class="badge ${c.status === "open" ? "pending" : "approved"}">${c.status === "open" ? "Đang mở" : "Đã xử lý"}</span>
            ${c.resolution === "suppress" ? `<span class="chip">Đã gỡ cảnh báo</span>` : ""}
            <span class="xs muted">${fmtDate(c.created_at)} · Liên hệ: ${esc(c.contact)}</span>
          </div>
          ${c.value_masked ? `<div class="mono">${esc(c.value_masked)} <span class="xs muted">(${esc(c.kind || "")})</span></div>` : ""}
          <div class="small">${esc(c.message)}</div>
          ${c.resolution_note ? `<div class="xs muted">Ghi chú xử lý: ${esc(c.resolution_note)}</div>` : ""}
        </div>
        ${c.status === "open" ? `<div class="row">
          ${c.value_masked ? `<button class="btn btn-primary btn-sm" data-act="suppress" data-res="${c.id}">Gỡ cảnh báo</button>` : ""}
          <button class="btn btn-secondary btn-sm" data-act="dismiss" data-res="${c.id}">Đóng (giữ nguyên)</button>
        </div>` : ""}
      </div>`).join("") : `<p class="muted">Không có khiếu nại nào.</p>`;
      $$("[data-res]").forEach((b) => (b.onclick = async () => {
        const act = b.dataset.act;
        const note = act === "suppress" ? "Đã xác minh khiếu nại và gỡ cảnh báo" : "Đã xem xét và đóng khiếu nại";
        await api(`/api/admin/complaints/${b.dataset.res}/resolve`, { method: "POST", body: { action: act, note } });
        toast(act === "suppress" ? "Đã gỡ cảnh báo cho định danh này." : "Đã đóng khiếu nại.");
        load();
      }));
    } else if (tab === "verified") {
      const cats = Object.entries(state.meta?.scenarios || {});
      tb.innerHTML = `<form class="card flat stack" id="vf-form" style="margin-bottom:12px" novalidate>
        <h3>Thêm định danh xác minh chính thức hoặc tạm gỡ cảnh báo</h3>
        <div class="grid2">
          <label class="field" for="vv">Định danh (SĐT, URL, email, STK)<input class="input" id="vv" placeholder="VD: vneid-capnhat.top hoặc 0912345678"></label>
          <label class="field" for="vtype">Loại danh sách<select class="input" id="vtype">
            <option value="blacklist">Nguồn cảnh báo chính thức (công bố ngay)</option>
            <option value="suppress">Tạm gỡ cảnh báo (chống báo cáo nhầm)</option>
          </select></label>
        </div>
        <div class="grid2">
          <label class="field" for="vcat">Kịch bản<select class="input" id="vcat">${cats.map(([k, n]) => `<option value="${k}">${esc(n)}</option>`).join("")}<option value="khac">Khác</option></select></label>
          <label class="field" for="vnote">Nguồn / Ghi chú công bố<input class="input" id="vnote" value="Cảnh báo công khai của cơ quan chức năng"></label>
        </div>
        ${errAlert("ver-err")}
        <div><button class="btn btn-primary btn-sm" type="submit" id="vgo">Lưu vào danh sách</button></div>
      </form>`;
      $("#vf-form").onsubmit = async (e) => {
        e.preventDefault();
        const vErr = $("#ver-err");
        if ($("#vv").value.trim().length < 3) return errBox(vErr, "Vui lòng nhập định danh hợp lệ.");
        errBox(vErr, "");
        await busy($("#vgo"), async () => {
          try {
            await api("/api/admin/verified", {
              method: "POST",
              body: { value: $("#vv").value, list_type: $("#vtype").value, category: $("#vcat").value, source_note: $("#vnote").value },
            });
            toast("Đã cập nhật danh sách xác minh.");
            load();
          } catch (ex) { errBox(vErr, ex.message); }
        });
      };
      const { items } = await api("/api/admin/verified");
      box.innerHTML = items.length ? items.map((v) => `<div class="item">
        <div class="body stack" style="gap:4px">
          <div class="row">
            <span class="badge ${v.list_type === "blacklist" ? "high" : "low"}">${v.list_type === "blacklist" ? "Cảnh báo chính thức" : "Đang tạm gỡ"}</span>
            <span class="chip">${esc(v.kind)}</span>
            <span class="mono">${esc(v.value_masked)}</span>
          </div>
          <div class="xs muted">${fmtDate(v.created_at)} · ${esc(v.source_note || "")}</div>
        </div>
        <button class="icon-btn" data-vdel="${v.id}" aria-label="Xóa khỏi danh sách">${icon("trash")}</button>
      </div>`).join("") : `<p class="muted">Chưa có bản ghi nào trong danh sách xác minh / tạm gỡ.</p>`;
      $$("[data-vdel]").forEach((b) => (b.onclick = async () => {
        await api(`/api/admin/verified/${b.dataset.vdel}`, { method: "DELETE" });
        toast("Đã xóa bản ghi.");
        load();
      }));
    } else {
      tb.innerHTML = `<form class="row" id="adm-filter" style="margin-bottom:8px">
        <select class="input" id="akind" style="max-width:170px;padding:8px 12px">
          <option value="">Mọi loại định danh</option>
          <option value="phone" ${filterKind === "phone" ? "selected" : ""}>Số điện thoại</option>
          <option value="url" ${filterKind === "url" ? "selected" : ""}>URL / tên miền</option>
          <option value="email" ${filterKind === "email" ? "selected" : ""}>Email</option>
          <option value="bank_account" ${filterKind === "bank_account" ? "selected" : ""}>Số tài khoản</option>
        </select>
        <input class="input" id="aq" value="${esc(filterQ)}" placeholder="Tìm theo định danh đã che / mô tả…" style="max-width:280px;padding:8px 12px">
        <button class="btn btn-secondary btn-sm" type="submit">${icon("search", "sm")}Lọc</button>
      </form>`;
      $("#adm-filter").onsubmit = (e) => { e.preventDefault(); filterKind = $("#akind").value; filterQ = $("#aq").value.trim(); load(); };

      const qs = new URLSearchParams({ status: tab });
      if (filterKind) qs.set("kind", filterKind);
      if (filterQ) qs.set("q", filterQ);
      const { items } = await api("/api/admin/reports?" + qs.toString());
      box.innerHTML = items.length ? items.map((r) => `<div class="item">
        <div class="body stack" style="gap:4px">
          <div class="row">
            <span class="chip">${esc(r.kind)}</span>
            <span class="mono">${esc(r.value_masked)}</span>
            ${r.is_suppressed ? `<span class="badge low">Đang tạm gỡ do khiếu nại</span>` : ""}
          </div>
          <div class="xs muted">${fmtDate(r.created_at)} · ${esc(state.meta?.scenarios?.[r.category] || "Khác")} · ${r.total_count} tài khoản báo cáo, ${r.approved_count} đã duyệt</div>
          ${r.description ? `<div class="small">${esc(r.description)}</div>` : ""}
        </div>
        <div class="row">
          ${tab === "pending" ? `<button class="btn btn-primary btn-sm" data-rv="approve" data-id="${r.id}">Duyệt</button><button class="btn btn-secondary btn-sm" data-rv="reject" data-id="${r.id}">Từ chối</button>` : ""}
          ${tab === "approved" ? `<button class="btn btn-secondary btn-sm" data-rv="revoke" data-id="${r.id}">Thu hồi duyệt</button>` : ""}
        </div>
      </div>`).join("") : `<p class="muted">Không có báo cáo nào trong mục này.</p>`;
      $$("[data-rv]").forEach((b) => (b.onclick = async () => {
        await api(`/api/admin/reports/${b.dataset.id}/review`, { method: "POST", body: { decision: b.dataset.rv } });
        toast("Đã cập nhật trạng thái báo cáo.");
        load();
      }));
    }
  };
  $$("[data-t]").forEach((b) => (b.onclick = () => { tab = b.dataset.t; load(); }));
  load();
}

// ---------- khởi động ----------
(async function init() {
  try { state.meta = await api("/api/meta"); } catch {}
  if (store.get("sl-token")) { try { state.user = await api("/api/auth/me"); } catch { store.del("sl-token"); } }
  window.addEventListener("hashchange", render);
  render();
})();
