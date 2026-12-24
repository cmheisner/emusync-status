// EmuSync dashboard. Two modes, same page:
//   local  - served by web/server.py on the Deck or phone: live "on this device" + Download buttons
//   hosted - the encrypted GitHub Pages copy: reads status.enc (openssl enc -aes-256-cbc -pbkdf2), view only
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const ITER = 300000;
const PHONE_URL = "http://localhost:8765/";
const DOCS = [
  ["Architecture & data flow", "architecture.md"], ["Drive folder layout", "drive-layout.md"],
  ["Phone setup", "phone-setup.md"], ["Deck setup", "deck-setup.md"], ["Dashboard (this page)", "web.md"],
  ["Sync rules & conflicts", "rules.md"], ["Restoring ROMs", "RESTORE-roms.md"], ["Troubleshooting", "troubleshooting.md"],
];
const DOCS_BASE = "https://github.com/cmheisner/emusync/blob/main/docs/";

let S = null;            // payload: {device, mode, snapshot, games, free_bytes, system_art}
let filter = "all";
let pollTimer = null;
let shown = [];          // Library games in display order: the preview's ‹ › arrows step through this

// Display names for ES-DE system folders (anything missing just shows the folder name).
const SYS_NAMES = {
  "3do": "3DO", amiga: "Amiga", arcade: "Arcade", atari2600: "Atari 2600", atarilynx: "Atari Lynx", c64: "Commodore 64",
  doom: "Doom", dos: "DOS", dreamcast: "Sega Dreamcast", fbneo: "FinalBurn Neo", gamegear: "Sega Game Gear", gb: "Game Boy",
  gba: "Game Boy Advance", gbc: "Game Boy Color", gc: "Nintendo GameCube", genesis: "Sega Genesis", mame: "MAME",
  mastersystem: "Sega Master System", megadrive: "Sega Mega Drive", mugen: "M.U.G.E.N", n3ds: "Nintendo 3DS",
  n64: "Nintendo 64", nds: "Nintendo DS", neogeo: "Neo Geo", nes: "Nintendo (NES)", openbor: "OpenBOR",
  pcengine: "PC Engine", portmaster: "PortMaster", ps2: "PlayStation 2", ps3: "PlayStation 3", ps4: "PlayStation 4", ps5: "PlayStation 5",
  psp: "PlayStation Portable", psvita: "PlayStation Vita", psx: "PlayStation", saturn: "Sega Saturn", scummvm: "ScummVM",
  segacd: "Sega CD", sega32x: "Sega 32X", snes: "Super Nintendo", switch: "Nintendo Switch", wii: "Nintendo Wii",
  wiiu: "Nintendo Wii U", xbox: "Xbox", xbox360: "Xbox 360",
};
const sysName = s => SYS_NAMES[s] || s;

// ---------- formatting ----------
function bytes(n) {
  if (n == null) return "";
  if (n < 1 << 20) return Math.max(1, Math.round(n / 1024)) + " KB";
  if (n < 1 << 30) return Math.round(n / (1 << 20)) + " MB";
  return (n / (1 << 30)).toFixed(n < 10 * (1 << 30) ? 1 : 0) + " GB";
}
function ago(iso) {
  if (!iso) return "never";
  const t = Date.parse(iso.replace(/([+-]\d\d)(\d\d)$/, "$1:$2"));
  if (isNaN(t)) return iso;
  const s = (Date.now() - t) / 1000;
  if (s < 90) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400 * 2) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " days ago";
}
function toast(msg, ms = 2600) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), ms);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied: " + text); }
  catch { prompt("Copy this:", text); }
}

// ---------- loading ----------
async function load(refresh = false) {
  try {
    const r = await fetch("api/status" + (refresh ? "?refresh=1" : ""), { cache: "no-store" });
    if (r.ok) { S = await r.json(); return render(); }
  } catch { /* not served by server.py: hosted mode */ }
  return loadHosted();
}

async function loadHosted() {
  const pass = localStorage.getItem("emusync-pass");
  if (!pass) return showLock();
  try {
    const r = await fetch("status.enc?" + Date.now(), { cache: "no-store" });
    if (!r.ok) throw new Error("no data published yet (" + r.status + ")");
    const snap = JSON.parse(await decrypt(new Uint8Array(await r.arrayBuffer()), pass));
    S = { device: "web", mode: "hosted", snapshot: snap, games: snap.games.map(g => ({ ...g, here: false })), system_art: snap.system_art || {} };
    $("#lock").hidden = true;
    render();
  } catch (e) {
    localStorage.removeItem("emusync-pass");
    showLock(e.name === "OperationError" || e instanceof SyntaxError ? "Wrong passphrase." : String(e.message || e));
  }
}

function showLock(err = "") {
  document.querySelectorAll(".tab").forEach(t => (t.hidden = true));
  $("#tabs").hidden = true;
  $("#lock").hidden = false; $("#lockerr").textContent = err;
  $("#device").textContent = "web";
}

// openssl enc -aes-256-cbc -pbkdf2 -iter ITER -md sha256 -salt  =>  "Salted__" + salt(8) + ciphertext
async function decrypt(buf, pass) {
  if (new TextDecoder().decode(buf.slice(0, 8)) !== "Salted__") throw new Error("unexpected data format");
  const salt = buf.slice(8, 16), ct = buf.slice(16);
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" }, base, 384));
  const key = await crypto.subtle.importKey("raw", bits.slice(0, 32), "AES-CBC", false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt({ name: "AES-CBC", iv: bits.slice(32, 48) }, key, ct);
  return new TextDecoder().decode(pt);
}

// ---------- render ----------
function render() {
  const snap = S.snapshot;
  $("#tabs").hidden = false;
  $("#device").textContent = S.mode === "hosted" ? "web · view only" : "on " + S.device;
  showTab(location.hash.match(/^#(home|library|commands)$/)?.[1] || currentTab());
  if (!snap) {
    $("#cards").innerHTML = `<div class="card wide bad"><div class="k">No snapshot yet</div>
      <div class="s">The Deck writes it after each sync (or run <code>emu snapshot</code> on the Deck).</div></div>`;
    renderLibrary(); return;
  }
  renderHome(snap); renderSystems(); renderLibrary(); renderCommands(snap);
  refreshPreviewFoot();
  handleGetLink();
}

function card(k, v, s = "", cls = "", extra = "") {
  return `<div class="card ${cls}"><div class="k">${esc(k)}</div><div class="v">${v}</div><div class="s">${s}</div>${extra}</div>`;
}

function renderHome(snap) {
  const sy = snap.sync || {}, last = sy.last, st = snap.stats || {};
  const ok = last && last.rc === 0;
  const nConf = (snap.conflicts || []).filter(c => c.kind === "conflict").length;
  const rb = snap.rom_backup?.backup;
  let rbV = "—", rbS = "never run", rbCls = "", rbExtra = "";
  const pct = st.deck ? Math.round(100 * st.deck_backed_up / st.deck) : 0;
  if (rb) {
    if (rb.finished) { rbV = pct + "%"; rbS = `last backup ${ago(rb.started?.replace(/T(\d\d)(\d\d)(\d\d)$/, "T$1:$2:$3"))}`; rbCls = pct === 100 ? "ok" : "warn"; }
    else { rbV = pct + "%"; rbS = "backup running: " + esc((rb.progress || "").replace(/^.*INFO\s*:\s*/, "")); rbCls = "warn"; }
  }
  rbExtra = `<div class="meter"><div style="width:${pct}%"></div></div>`;
  const cards = [
    card("Last sync", last ? ago(last.end) : "never",
      last ? (ok ? "OK" : "failed (rc " + last.rc + ")") + (sy.running ? " · running now" : "") : "", last ? (ok ? "ok" : "bad") : "warn"),
    card("Conflicts", nConf, nConf ? "review on the Deck: emu conflicts" : "all clear", nConf ? "warn" : "ok"),
    card("Saves in sync", sy.files_agreed ?? "—", "save/state files matching Drive"),
    card("ROMs on Drive", `${st.deck_backed_up ?? 0}/${st.deck ?? 0}`, rbS, rbCls, rbExtra),
    card("Deck", st.deck ?? 0, bytes(st.deck_bytes) + " of games"),
    card("Phone", st.phone ?? 0, S.device === "phone" ? "live" : "seen " + ago(snap.phone_seen_at)),
    card("Drive", st.drive ?? 0, "full ROM copies"),
  ];
  if (S.mode === "local") cards.push(card("Free here", bytes(S.free_bytes), esc(S.roms)));
  cards.push(card("Snapshot", ago(snap.generated_at), "built by the Deck after each sync"));
  $("#cards").innerHTML = cards.join("");
  const probs = (sy.recent_problems || []).slice(-3);
  if (probs.length) $("#cards").insertAdjacentHTML("beforeend",
    card("Recent errors", probs.length, probs.map(esc).join("<br>"), "bad wide"));

  $("#recent").innerHTML = (snap.recent_played || []).map(r =>
    `<li><span class="sys">${esc(r.system)}</span><span>${esc(r.game)}</span><span class="when">${ago(r.at)}</span></li>`).join("")
    || `<li class="muted">Nothing yet</li>`;
  $("#history").innerHTML = (sy.history || []).map(h => {
    const sm = h.summary ? Object.entries(h.summary).filter(([, v]) => v !== "0").map(([k, v]) => `${v} ${k}`).join(", ") : "";
    return `<li><span style="color:var(--${h.rc === 0 ? "ok" : "bad"})">${h.rc === 0 ? "✓" : "✗"}</span>
      <span>${esc(sm || "no changes")}${h.errors ? ` · ${h.errors} errors` : ""}</span><span class="when">${ago(h.end)}</span></li>`;
  }).join("") || `<li class="muted">No syncs logged</li>`;
  $("#conflicts").innerHTML = (snap.conflicts || []).slice().reverse().map(c =>
    `<li><span class="sys">${c.kind}</span><span>${esc(c.name)} · ${c.files} files</span></li>`).join("")
    || `<li class="muted">None. All clear.</li>`;
}

function renderSystems() {
  const per = S.snapshot.stats?.per_system || {};
  const phoneSys = S.snapshot.phone_systems || {};
  const rows = Object.entries(per).sort((a, b) => b[1].deck_bytes - a[1].deck_bytes);
  $("#systems").innerHTML = `<tr><th>System</th><th>Deck</th><th>Phone</th><th>Drive</th><th>Size</th></tr>` +
    rows.map(([s, p]) => `<tr class="click" data-sys="${esc(s)}"><td><span class="syscell">${sysThumb(s, "mini")}${esc(sysName(s))}${phoneSys[s] ? " 📱" : ""}</span></td>
      <td>${p.deck}</td><td>${p.phone || ""}</td><td>${p.drive}${p.drive < p.deck ? " ⚠" : ""}</td><td>${bytes(p.deck_bytes)}</td></tr>`).join("");
  $("#systems").onclick = e => {
    const tr = e.target.closest("tr[data-sys]"); if (!tr) return;
    $("#sys").value = tr.dataset.sys; filter = "all"; showTab("library"); renderLibrary();
  };
  wireSysThumbs($("#systems"));
}

function hereLabel() { return S.mode === "hosted" ? "" : S.device === "phone" ? "On phone" : "On Deck"; }

function renderLibrary() {
  const games = S.games || [];
  const phoneSys = S.snapshot?.phone_systems || {};
  const sysSel = $("#sys");
  if (sysSel.options.length <= 1) {
    [...new Set(games.map(g => g.system))].sort().forEach(s => sysSel.add(new Option(`${sysName(s)}${phoneSys[s] ? " 📱" : ""}`, s)));
  }
  const local = S.mode === "local";
  const F = local
    ? { all: "All", missing: `Not on ${S.device}`, here: hereLabel(), phone: "Phone-playable", nodrive: "Not on Drive" }
    : { all: "All", phoneonly: "On phone", notphone: "Not on phone", phone: "Phone-playable", nodrive: "Not on Drive" };
  if (!F[filter]) filter = "all";
  $("#chips").innerHTML = Object.entries(F).map(([k, v]) => `<button data-f="${k}" class="${k === filter ? "on" : ""}">${esc(v)}</button>`).join("");

  fillGenreSelects(games);
  const q = $("#q").value.trim().toLowerCase(), sys = sysSel.value;
  const genre = $("#genre").value.trim().toLowerCase(), view = $("#view").value, group = $("#group").value;
  const list = games.filter(g =>
    (!sys || g.system === sys) && (!genre || (g.genres || []).some(x => x.toLowerCase().includes(genre))) && (!view || g.view === view) &&
    (!q || g.name.toLowerCase().includes(q) || (g.genres || []).some(x => x.toLowerCase().includes(q)) ||
      (g.view || "").toLowerCase().includes(q)) && ({
      all: true, missing: !g.here, here: g.here, phone: !!phoneSys[g.system], nodrive: !g.drive,
      phoneonly: g.phone, notphone: !g.phone,
    })[filter]);
  $("#libcount").textContent = `${list.length} game${list.length === 1 ? "" : "s"}`;
  const by = {};
  if (group !== "system") return renderByGenre(list, group);
  list.forEach(g => (by[g.system] ||= []).push(g));
  const notes = S.snapshot?.notes || {};
  const order = Object.keys(by).sort();
  shown = order.flatMap(s => by[s]);
  $("#games").innerHTML = order.map(s => `<div class="sysgroup">
    <div class="syshead" data-con="${esc(s)}" title="Console preview">${sysThumb(s)}<div><h3>${esc(sysName(s))}</h3>
      <span class="muted">${esc(s)} · ${by[s].length} game${by[s].length === 1 ? "" : "s"}</span></div></div>
    ${notes[s] ? `<p class="muted" style="margin:0 0 6px;font-size:13px">${esc(notes[s])}</p>` : ""}
    <div class="glist">${by[s].map(g => gameRow(g)).join("")}</div></div>`).join("") || `<p class="muted">No games match.</p>`;
  wireThumbs(); wireSysThumbs($("#games"));
}

// ---------- genres (web/genres.json, merged in by the server / publish.sh) ----------
const NOT_GAME = "Not a game (guides, BIOS, loose files)";
function genreKey(g, group) {
  if (g.kind === "file") return NOT_GAME;
  return (group === "view" ? g.view : g.genres?.[0]) || "Unsorted";
}
function fillGenreSelects(games) {
  const fill = (sel, vals) => {
    if (sel.options.length > 1) return;
    [...vals].sort((a, b) => a.localeCompare(b)).forEach(v => sel.add(new Option(v, v)));
  };
  const dl = $("#genrelist");
  if (!dl.options.length) {
    const count = {};
    games.forEach(g => (g.genres || []).forEach(x => count[x] = (count[x] || 0) + 1));
    Object.keys(count).sort((a, b) => a.localeCompare(b)).forEach(x => dl.append(new Option(`${count[x]} games`, x)));
  }
  fill($("#view"), new Set(games.map(g => g.view).filter(Boolean)));
}
function cleanName(n) {  // for sorting: "Legend of Zelda, The - X (USA).z64" sorts as "Legend of Zelda - X"
  return n.replace(/\.[a-z0-9]+$/i, "").replace(/\([^)]*\)|\[[^\]]*\]/g, "").replace(/^the\s+|,\s*the\b/ig, "").trim().toLowerCase();
}
function renderByGenre(list, group) {
  const by = {};
  list.forEach(g => (by[genreKey(g, group)] ||= []).push(g));
  const last = k => k === NOT_GAME ? 2 : k === "Unsorted" ? 1 : 0;
  const order = Object.keys(by).sort((a, b) => last(a) - last(b) || a.localeCompare(b));
  order.forEach(k => by[k].sort((a, b) => cleanName(a.name).localeCompare(cleanName(b.name))));
  shown = order.flatMap(k => by[k]);
  $("#games").innerHTML = order.map(k => `<div class="sysgroup">
    <div class="genrehead"><h3>${esc(k)}</h3><span class="muted">${by[k].length} game${by[k].length === 1 ? "" : "s"}</span></div>
    <div class="glist">${by[k].map(g => gameRow(g, true)).join("")}</div></div>`).join("") || `<p class="muted">No games match.</p>`;
  wireThumbs(); wireSysThumbs($("#games"));
}

// ---------- console artwork (ES-DE theme) ----------
function sysThumb(s, size = "") {
  const has = S.system_art?.[s];
  return has ? `<img class="systhumb ${size}" alt="" data-sysimg="${esc(s)}"${S.mode === "hosted" ? "" : ` src="api/sysart?system=${encodeURIComponent(s)}"`}>`
    : `<span class="systhumb ${size} none">🕹</span>`;
}
// kind: "thumb" (small) or "artwork" (preview). Local mode serves one size for both.
function setSysArt(img, s, kind) {
  if (S.mode !== "hosted") { img.src = "api/sysart?system=" + encodeURIComponent(s); return; }
  img.dataset.want = kind;
  hostedArt({ art_id: S.system_art[s] }, kind).then(u => { if (img.dataset.want === kind) img.src = u; })
    .catch(() => img.dispatchEvent(new Event("error")));
}
function wireSysThumbs(root) {
  root.querySelectorAll("img.systhumb").forEach(img => {
    img.onerror = () => { const d = document.createElement("span"); d.className = img.className + " none"; d.textContent = "🕹"; img.replaceWith(d); };
    if (S.mode === "hosted" && !img.getAttribute("src")) setSysArt(img, img.dataset.sysimg, "thumb");
  });
}

function gameRow(g, showSys = false) {
  const b = (cls, on, t, title) => `<span class="b ${cls} ${on}" title="${title}">${t}</span>`;
  const badges = `<span class="badges">${b("deck", g.deck ? "y" : "", "D", g.deck ? "On the Deck" : "Not on the Deck")}${
    b("phone", g.phone ? "y" : "", "P", g.phone ? "On the phone" : "Not on the phone")}${
    b("drive", g.drive ? "y" : g.drive_partial ? "p" : "", "☁", g.drive ? "Backed up on Drive" : g.drive_partial ? "Upload in progress" : "Not on Drive")}</span>`;
  let action = "";
  const id = esc(JSON.stringify([g.system, g.name]));
  if (S.mode === "local") {
    if (g.here) action = `<span class="here">✓ here</span>`;
    else if (g.drive) action = `<button data-dl="${id}">Download</button>`;
    else action = `<span class="size">${g.drive_partial ? "uploading…" : "not on Drive"}</span>`;
  } else if (!g.phone && g.drive) {
    action = `<button class="ghost" data-phone="${id}" title="Opens the EmuSync app on your phone and downloads it there">Get on phone</button>`;
  }
  const thumb = g.art?.length
    ? `<img class="thumb" loading="lazy" decoding="async" alt="" data-art="${id}"${S.mode === "hosted" ? "" : ` src="${artUrl(g, "thumb")}"`}>`
    : `<div class="thumb none" data-art="${id}">🎮</div>`;
  const tags = [showSys ? sysName(g.system) : "", ...(g.genres || []), g.view || ""].filter(Boolean);
  const meta = tags.length ? `<div class="gmeta">${tags.map(esc).join(" · ")}</div>` : "";
  return `<div class="game">${thumb}<div class="name">${esc(g.name)} <span class="size">${bytes(g.size)}</span>${meta}</div>${badges}${action}</div>`;
}

function artUrl(g, kind) {
  return `api/art?kind=${kind}&system=${encodeURIComponent(g.system)}&name=${encodeURIComponent(g.name)}`;
}

// Hosted mode: art/<art_id>-<kind>.enc = IV(16) + AES-256-CBC ciphertext, key = PBKDF2(pass, "emusync-art")
// derived once (see web/publish_art.py). Decrypted into blob: URLs, cached for the session.
let artKey = null;
const artBlobs = new Map();
async function hostedArt(g, kind) {
  const f = `art/${g.art_id}-${kind}.enc`;
  if (!artBlobs.has(f)) artBlobs.set(f, (async () => {
    artKey ||= (async () => {
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(localStorage.getItem("emusync-pass") || ""), "PBKDF2", false, ["deriveKey"]);
      return crypto.subtle.deriveKey({ name: "PBKDF2", salt: new TextEncoder().encode("emusync-art"), iterations: ITER, hash: "SHA-256" },
        base, { name: "AES-CBC", length: 256 }, false, ["decrypt"]);
    })();
    const r = await fetch(f); if (!r.ok) throw new Error(r.status);
    const buf = new Uint8Array(await r.arrayBuffer());
    const pt = await crypto.subtle.decrypt({ name: "AES-CBC", iv: buf.slice(0, 16) }, await artKey, buf.slice(16));
    return URL.createObjectURL(new Blob([pt], { type: "image/jpeg" }));
  })());
  return artBlobs.get(f);
}
// Sets an <img>'s picture in either mode; on failure the img fires "error" like a broken src would.
function setArt(img, g, kind) {
  if (S.mode !== "hosted") { img.src = artUrl(g, kind); return; }
  hostedArt(g, kind).then(u => { if (img.dataset.want === kind) img.src = u; })
    .catch(() => img.dispatchEvent(new Event("error")));
  img.dataset.want = kind;
}
// Hosted thumbs are decrypted only when scrolled near (the stand-in for loading="lazy").
const thumbObs = new IntersectionObserver(es => es.forEach(e => {
  if (!e.isIntersecting) return;
  thumbObs.unobserve(e.target);
  const [s, n] = JSON.parse(e.target.dataset.art);
  const g = S.games.find(x => x.system === s && x.name === n);
  if (g) setArt(e.target, g, "thumb");
}), { rootMargin: "400px" });
function wireThumbs() {
  if (S.mode !== "hosted") return;
  thumbObs.disconnect();
  document.querySelectorAll("#games img.thumb:not([src])").forEach(img => thumbObs.observe(img));
}

// ---------- preview modal ----------
// Two views in one modal: a game (‹ › step through the Library list) or a console (‹ › step through consoles).
// The dropdown at the top jumps to a console; in the game view it also filters the Library to that console.
const ART_LABEL = { cover: "Cover", miximage: "Mix", screenshot: "Screenshot" };
const consoles = () => [...new Set((S.games || []).map(g => g.system))].sort();
const findGame = (s, n) => S.games.find(x => x.system === s && x.name === n);

function modalShell(view, sysValue, count) {
  const opts = consoles().map(s => `<option value="${esc(s)}"${s === sysValue ? " selected" : ""}>${esc(sysName(s))}</option>`).join("");
  return `<div class="mtop"><select id="msys" aria-label="Console">${view === "game" ? `<option value="">All consoles</option>` : ""}${opts}</select>
    <span class="mcount">${count}</span></div>`;
}
function stage(inner, nav) {
  return `<div class="mstage">${nav ? `<button class="mnav prev" data-nav="-1" aria-label="Previous">‹</button>` : ""}${inner}${
    nav ? `<button class="mnav next" data-nav="1" aria-label="Next">›</button>` : ""}</div>`;
}
function showModal() { $("#modal").hidden = false; document.body.style.overflow = "hidden"; }

function openPreview(system, name) {
  const g = findGame(system, name); if (!g) return;
  let i = shown.findIndex(x => x === g);
  const list = i >= 0 ? shown : [g]; if (i < 0) i = 0;
  const kinds = ["cover", "miximage", "screenshot"].filter(k => g.art?.includes(k));
  $("#modal-body").innerHTML = modalShell("game", $("#sys").value, `${i + 1} / ${list.length}`) +
    stage(kinds.length ? `<img id="mimg" alt="${esc(g.name)}">` : `<div class="noart">No artwork for this game</div>`, list.length > 1) + `
    ${kinds.length > 1 ? `<div class="mtabs">${kinds.map((k, j) => `<button class="${j ? "ghost" : ""}" data-k="${k}">${ART_LABEL[k]}</button>`).join("")}</div>` : ""}
    <h3 id="mtitle">${esc(g.name)}</h3>
    <p class="muted"><button class="conlink" data-con="${esc(g.system)}" title="Console preview">${sysThumb(g.system, "mini")}${esc(sysName(g.system))}</button>${
      g.size ? " · " + bytes(g.size) : ""}${S.snapshot?.notes?.[g.system] ? "<br>" + esc(S.snapshot.notes[g.system]) : ""}</p>
    <div class="mfoot" id="mfoot">${footHtml(g)}</div>`;
  if (kinds.length) {
    $("#mimg").onerror = () => ($("#mimg").outerHTML = `<div class="noart">Couldn't load the picture</div>`);
    setArt($("#mimg"), g, kinds[0]);
  }
  wireSysThumbs($("#modal-body"));
  const m = $("#modal"); m.dataset.view = "game"; m.dataset.game = JSON.stringify([system, name]);
  showModal();
}

// Download buttons. "to phone" hands off to the phone's own EmuSync page (localhost:8765), so it works when
// this page is open in the phone's browser; the phone server then copies the ROM from Drive.
function footHtml(g) {
  const toPhone = `<button data-phone="${esc(JSON.stringify([g.system, g.name]))}" title="Opens the EmuSync app on this phone and downloads the game there">⬇ Download to phone</button>`;
  const notReady = `<span class="muted">${g.drive_partial ? "Still uploading to Drive…" : "Not on Drive yet, so it can't be downloaded"}</span>`;
  if (S.mode === "local" && S.device === "phone")
    return g.here ? `<span class="here">✓ on this phone</span>` : g.drive ? `<button data-mdl>⬇ Download to phone</button>` : notReady;
  const out = [];
  if (S.mode === "local") out.push(g.here ? `<span class="here">✓ on the Deck</span>` : g.drive ? `<button class="ghost" data-mdl>⬇ Download to Deck</button>` : "");
  out.push(g.phone ? `<span class="here">✓ on phone</span>` : g.drive ? toPhone : notReady);
  return out.filter(Boolean).join("");
}
function refreshPreviewFoot() {
  const m = $("#modal"); if (m.hidden || m.dataset.view !== "game") return;
  const g = findGame(...JSON.parse(m.dataset.game)); if (g && $("#mfoot")) $("#mfoot").innerHTML = footHtml(g);
}

function openConsole(s) {
  const all = consoles(); let i = all.indexOf(s); if (i < 0) return;
  const games = S.games.filter(g => g.system === s);
  const n = k => games.filter(g => g[k]).length;
  const info = S.snapshot?.notes?.[s];
  $("#modal-body").innerHTML = modalShell("console", s, `${i + 1} / ${all.length}`) +
    stage(S.system_art?.[s] ? `<img id="mimg" alt="${esc(sysName(s))}">` : `<div class="noart">🕹 No console picture in the ES-DE theme</div>`, all.length > 1) + `
    <h3 id="mtitle">${esc(sysName(s))}</h3>
    <p class="muted">${esc(s)} · ${games.length} game${games.length === 1 ? "" : "s"} · Deck ${n("deck")} · phone ${n("phone")} · Drive ${n("drive")}${
      S.snapshot?.phone_systems?.[s] ? " · playable on phone 📱" : ""}${info ? "<br>" + esc(info) : ""}</p>
    <div class="mfoot"><button data-browse>Browse games ›</button></div>`;
  if (S.system_art?.[s]) {
    $("#mimg").onerror = () => ($("#mimg").outerHTML = `<div class="noart">Couldn't load the picture</div>`);
    setSysArt($("#mimg"), s, "artwork");
  }
  const m = $("#modal"); m.dataset.view = "console"; m.dataset.sys = s;
  showModal();
}

// Show only console s in the Library (relaxing search/filter if they'd hide it all), then preview its first game.
function browseConsole(s) {
  $("#sys").value = s; renderLibrary();
  if (!shown.length) { $("#q").value = ""; filter = "all"; renderLibrary(); }
  showTab("library");
  if (shown.length) openPreview(shown[0].system, shown[0].name); else openConsole(s);
}

function step(d) {
  const m = $("#modal");
  if (m.dataset.view === "console") {
    const all = consoles(); return openConsole(all[(all.indexOf(m.dataset.sys) + d + all.length) % all.length]);
  }
  const g = findGame(...JSON.parse(m.dataset.game)), i = shown.indexOf(g);
  if (i < 0 || shown.length < 2) return;
  const n = shown[(i + d + shown.length) % shown.length];
  openPreview(n.system, n.name);
}

function closePreview() { $("#modal").hidden = true; document.body.style.overflow = ""; }
$("#modal").onclick = e => {
  if (e.target.closest("[data-close]") || e.target.id === "modal") return closePreview();
  const nav = e.target.closest("[data-nav]"); if (nav) return step(+nav.dataset.nav);
  const con = e.target.closest("[data-con]"); if (con) return openConsole(con.dataset.con);
  if (e.target.closest("[data-browse]")) return browseConsole($("#modal").dataset.sys);
  const k = e.target.closest("button[data-k]");
  if (k) {
    setArt($("#mimg"), findGame(...JSON.parse($("#modal").dataset.game)), k.dataset.k);
    document.querySelectorAll("#modal .mtabs button").forEach(b => b.classList.toggle("ghost", b !== k));
  }
  const ph = e.target.closest("[data-phone]");
  if (ph) { const [s, n] = JSON.parse(ph.dataset.phone); location.href = PHONE_URL + "#get=" + encodeURIComponent(s) + "/" + encodeURIComponent(n); }
  if (e.target.closest("[data-mdl]")) download(...JSON.parse($("#modal").dataset.game));
};
$("#modal").onchange = e => {
  if (e.target.id !== "msys") return;
  const s = e.target.value, m = $("#modal");
  if (m.dataset.view === "console") return openConsole(s);
  if (s) return browseConsole(s);
  $("#sys").value = ""; renderLibrary();   // "All consoles": stay on this game, arrows now cross consoles
  openPreview(...JSON.parse(m.dataset.game));
};
document.addEventListener("keydown", e => {
  if ($("#modal").hidden) return;
  if (e.key === "Escape") closePreview();
  else if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && e.target.tagName !== "SELECT") step(e.key === "ArrowLeft" ? -1 : 1);
});
// Swipe left/right on the picture (phone).
let touchX = null;
$("#modal").addEventListener("touchstart", e => { touchX = e.target.closest(".mstage") ? e.touches[0].clientX : null; }, { passive: true });
$("#modal").addEventListener("touchend", e => {
  if (touchX == null) return;
  const dx = e.changedTouches[0].clientX - touchX; touchX = null;
  if (Math.abs(dx) > 50) step(dx < 0 ? 1 : -1);
});

function renderCommands(snap) {
  $("#cmds").innerHTML = (snap.commands || []).map(c =>
    `<li data-copy="${esc(c.cmd.replace(/ [<\[].*$/, ""))}"><code>${esc(c.cmd)}</code><span class="muted">${esc(c.desc)}</span></li>`).join("");
  $("#docs").innerHTML = DOCS.map(([t, f]) => `<li><a href="${DOCS_BASE + f}" target="_blank" rel="noopener">${esc(t)}</a></li>`).join("");
}

// ---------- tabs ----------
function currentTab() { return document.querySelector("#tabs .on")?.dataset.tab || "home"; }
function showTab(t) {
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("on", b.dataset.tab === t));
  document.querySelectorAll(".tab").forEach(s => (s.hidden = s.id !== t));
}

// ---------- downloads ----------
async function download(system, name) {
  const g = S.games.find(x => x.system === system && x.name === name);
  if (!confirm(`Download "${name}" (${bytes(g?.size) || "size unknown"}) from Drive to this ${S.device}?\n\n→ ${S.roms}/${system}/`)) return;
  const r = await fetch("api/download", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ system, name }) });
  const out = await r.json();
  if (!r.ok) return toast(out.error || "Download refused", 5000);
  pollJobs();
}

async function pollJobs() {
  clearTimeout(pollTimer);
  if (S?.mode !== "local") return;
  let j;
  try { j = (await (await fetch("api/jobs", { cache: "no-store" })).json()).jobs[0]; } catch { return; }
  const box = $("#job");
  if (!j) { box.hidden = true; return; }
  const recent = j.finished && Date.now() / 1000 - j.finished < 8;
  box.hidden = !(j.state === "running" || recent);
  $(".jobtext", box).textContent = j.state === "running" ? `Downloading ${j.name} · ${j.progress}`
    : j.state === "done" ? `✓ ${j.name} is on this ${S.device}` : `✗ ${j.name}: ${j.error}`;
  $(".bar div", box).style.width = (j.state === "done" ? 100 : j.pct) + "%";
  if (j.state === "running") pollTimer = setTimeout(pollJobs, 2000);
  else if (recent) {
    if (!pollJobs.reloaded) { pollJobs.reloaded = j.id; load(); }
    pollTimer = setTimeout(pollJobs, 3000);
  }
  if (j.state === "running") pollJobs.reloaded = null;
}

// #get=<system>/<name>: handed over from the hosted page ("Get on phone").
function handleGetLink() {
  const m = location.hash.match(/^#get=([^/]+)\/(.+)$/);
  if (!m || S.mode !== "local") return;
  history.replaceState(null, "", location.pathname);
  const [system, name] = [decodeURIComponent(m[1]), decodeURIComponent(m[2])];
  const g = S.games.find(x => x.system === system && x.name === name);
  if (!g) return toast("That game isn't in the library list.", 4000);
  if (g.here) return toast(`${name} is already here.`, 4000);
  showTab("library"); $("#q").value = name; renderLibrary();
  download(system, name);
}

// ---------- events ----------
$("#tabs").onclick = e => { const b = e.target.closest("button"); if (b) { showTab(b.dataset.tab); history.replaceState(null, "", "#" + b.dataset.tab); } };
$("#refresh").onclick = () => { toast("Refreshing…", 1200); load(true); };
$("#q").oninput = () => renderLibrary();
$("#sys").onchange = () => renderLibrary();
["#view", "#group"].forEach(s => $(s).onchange = () => renderLibrary());
$("#genre").oninput = () => renderLibrary();
$("#chips").onclick = e => { const b = e.target.closest("button[data-f]"); if (b) { filter = b.dataset.f; renderLibrary(); } };
$("#games").onclick = e => {
  const th = e.target.closest("[data-art]");
  if (th) return openPreview(...JSON.parse(th.dataset.art));
  const con = e.target.closest("[data-con]");
  if (con) return openConsole(con.dataset.con);
  const dl = e.target.closest("[data-dl]"), ph = e.target.closest("[data-phone]");
  if (dl) download(...JSON.parse(dl.dataset.dl));
  if (ph) {
    const [s, n] = JSON.parse(ph.dataset.phone);
    location.href = PHONE_URL + "#get=" + encodeURIComponent(s) + "/" + encodeURIComponent(n);
  }
};
$("#games").addEventListener("error", e => {  // art that fails to load falls back to the placeholder
  if (e.target.classList?.contains("thumb")) { const d = document.createElement("div"); d.className = "thumb none"; d.textContent = "🎮"; d.dataset.art = e.target.dataset.art; e.target.replaceWith(d); }
}, true);
$("#cmds").onclick = e => { const li = e.target.closest("li[data-copy]"); if (li) copy(li.dataset.copy); };
$("#lockform").onsubmit = e => { e.preventDefault(); localStorage.setItem("emusync-pass", $("#pass").value); $("#pass").value = ""; loadHosted(); };

load().then(pollJobs);
setInterval(() => { if (!document.hidden && S) load(); }, 60000);
