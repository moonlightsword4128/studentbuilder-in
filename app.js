"use strict";
/* Frame-busting: GitHub Pages cannot send X-Frame-Options, so refuse framing. */
try {
  if (window.top !== window.self) window.top.location.href = window.self.location.href;
} catch (e) { document.documentElement.style.display = "none"; }
/* StudentBuilder-IN frontend. Vanilla JS, no external assets.
   Resume data never leaves the browser; only a random counter token is stored. */

const CONFIG = window.SITE_CONFIG || {};
const API_BASE = String(CONFIG.apiBase || "").replace(/\/+$/, "");
const MAX_UPLOAD = Number(CONFIG.maxUploadBytes) || 100 * 1024 * 1024;
const MAX_EXPIRY = Number(CONFIG.maxExpirySeconds) || 3 * 24 * 60 * 60;

const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

const state = {
  authenticated: false,
  csrfToken: null,
  displayName: null,
  sharingClosed: false,
  resumeChecksClosed: false,
  motion: true,
  look: 0,
  openShareExpiresAt: null,
  resumeTemplate: "classic",
  resumeStage: "student",
  resumePhotoDataUrl: null,
  firstIssueField: null,
  authNotice: null,
  pendingDraft: null
};

function setText(el, text) { if (el) el.textContent = text == null ? "" : String(text); }
function globalStatus(msg) { setText($("#global-status"), msg); }
function escapeHtml(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}
function formatBytes(n) {
  const v = Number(n) || 0;
  if (v < 1024) return v + " B";
  if (v < 1024 * 1024) return (v / 1024).toFixed(1) + " KB";
  if (v < 1024 * 1024 * 1024) return (v / (1024 * 1024)).toFixed(1) + " MB";
  return (v / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}
function formatDuration(sec) {
  sec = Math.max(0, Math.floor(sec));
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60), s = sec % 60;
  const parts = [];
  if (d) parts.push(d + "d");
  if (h) parts.push(h + "h");
  if (m) parts.push(m + "m");
  if (s || !parts.length) parts.push(s + "s");
  return parts.join(" ");
}

/* Share codes: exactly 8 characters, displayed XXXX-XXXX. */
function normalizeCode(raw) {
  return String(raw || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
}
function isValidCode(raw) { return /^[A-Z0-9]{8}$/.test(normalizeCode(raw)); }
function formatCode(raw) {
  const c = normalizeCode(raw);
  return c.length === 8 ? c.slice(0, 4) + "-" + c.slice(4) : String(raw || "");
}
function bindCodeInput(input) {
  if (!input) return;
  input.addEventListener("input", () => {
    const c = normalizeCode(input.value).slice(0, 8);
    input.value = c.length > 4 ? c.slice(0, 4) + "-" + c.slice(4) : c;
  });
}

/* ---------- Session token (cookie fallback) ---------- */
const SESSION_TOKEN_KEY = "sb_session_token";
function validTokenFormat(t) { return /^[A-Za-z0-9_-]{32,128}$/.test(String(t || "")); }
function sessionToken() {
  try {
    const t = localStorage.getItem(SESSION_TOKEN_KEY) || "";
    if (t && !validTokenFormat(t)) { localStorage.removeItem(SESSION_TOKEN_KEY); return ""; }
    return t;
  } catch (e) { return ""; }
}
function setSessionToken(t) {
  try {
    if (t && validTokenFormat(t)) localStorage.setItem(SESSION_TOKEN_KEY, t);
    else localStorage.removeItem(SESSION_TOKEN_KEY);
  } catch (e) {}
}
/* Sign-in returns a one-time code in the fragment, never the session token.
   Exchange it via POST, store the returned token, strip the URL. A raw
   #token= fragment is ignored (not stored) and stripped. */
async function captureAuthFragment() {
  if (!window.location.hash) return;
  const params = new URLSearchParams(window.location.hash.slice(1));
  const code = params.get("code");
  const isAuthReturn = params.get("auth") === "success";
  if (params.has("token") || params.has("code") || isAuthReturn) {
    history.replaceState(null, "", window.location.pathname + window.location.search);
  }
  if (!isAuthReturn || !code || !validTokenFormat(code)) return;
  try {
    const res = await fetch(API_BASE + "/api/auth/exchange", {
      method: "POST", credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: code })
    });
    const data = await res.json().catch(() => null);
    if (res.ok && data && validTokenFormat(data.token)) setSessionToken(data.token);
    else state.authNotice = "Sign-in could not finish. Please sign in again.";
  } catch (e) {
    state.authNotice = "Sign-in could not finish. Please sign in again.";
  }
}

/* ---------- API ---------- */
async function apiFetch(path, options) {
  const opts = Object.assign({ credentials: "include", headers: {} }, options || {});
  if (opts.body && typeof opts.body !== "string") {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(opts.body);
  }
  const bearer = sessionToken();
  if (bearer) opts.headers["Authorization"] = "Bearer " + bearer;
  if (opts.method && opts.method !== "GET" && state.csrfToken) {
    opts.headers["X-CSRF-Token"] = state.csrfToken;
  }
  let res;
  try {
    res = await fetch(API_BASE + path, opts);
  } catch (e) {
    const err = new Error("Could not reach the server. Check your connection and try again.");
    err.code = "network_unavailable";
    throw err;
  }
  let data = null;
  const text = await res.text();
  if (text) { try { data = JSON.parse(text); } catch (e) { data = null; } }
  if (!res.ok) {
    const apiErr = data && data.error ? data.error : {};
    const err = new Error(apiErr.message || ("Request failed (" + res.status + ")."));
    err.code = apiErr.code || "request_failed";
    err.status = res.status;
    throw err;
  }
  return data || {};
}
function returnToUrl() {
  const origin = String(CONFIG.frontendOrigin || "");
  if (origin && origin.indexOf("REPLACE") === -1) return origin.replace(/\/+$/, "") + window.location.pathname;
  return window.location.href.split("#")[0];
}
function saveUploadDraft() {
  try {
    const file = $("#share-file") && $("#share-file").files[0];
    sessionStorage.setItem("sb_upload_draft", JSON.stringify({
      kind: shareKind(), title: $("#share-title").value, text: $("#share-text").value,
      expD: $("#exp-d").value, expH: $("#exp-h").value, expM: $("#exp-m").value, expS: $("#exp-s").value,
      fileName: file ? file.name : ""
    }));
  } catch (e) {}
}
function restoreUploadDraft() {
  let draft = null;
  try { draft = JSON.parse(sessionStorage.getItem("sb_upload_draft") || "null"); } catch (e) {}
  if (!draft) return;
  try { sessionStorage.removeItem("sb_upload_draft"); } catch (e) {}
  const radio = document.querySelector('input[name="share-kind"][value="' + draft.kind + '"]');
  if (radio) { radio.checked = true; syncShareKind(); }
  if (draft.title) $("#share-title").value = draft.title;
  if (draft.text) $("#share-text").value = draft.text;
  $("#exp-d").value = draft.expD || 0; $("#exp-h").value = draft.expH || 0;
  $("#exp-m").value = draft.expM || 0; $("#exp-s").value = draft.expS || 0;
  updateExpiryPreview();
  if (draft.title || draft.text || draft.fileName) state.pendingDraft = draft;
}
function showDraftRestoredMessage() {
  const draft = state.pendingDraft;
  if (!draft) return;
  state.pendingDraft = null;
  const fileNote = draft.fileName
    ? " Please select the file again (" + draft.fileName + ") — files cannot be kept across sign-in." : "";
  setText($("#upload-status"), state.authenticated
    ? "Your draft was restored after sign-in." + fileNote
    : "Your draft is still here. Sign in to create the share code." + fileNote);
}
function startLogin() {
  saveUploadDraft();
  window.location.href = API_BASE + "/api/auth/google/start?return_to=" + encodeURIComponent(returnToUrl());
}

async function loadAuth() {
  try {
    const data = await apiFetch("/api/auth/me");
    state.authenticated = !!data.authenticated;
    if (!state.authenticated && sessionToken()) setSessionToken("");
    state.csrfToken = data.csrfToken || null;
    state.displayName = data.user && data.user.displayName ? data.user.displayName : null;
  } catch (e) {
    state.authenticated = false;
    state.csrfToken = null;
    setText($("#auth-status"), "Sign-in status unavailable right now. Opening codes and the resume builder still work without login.");
  }
  renderAuth();
  showDraftRestoredMessage();
}
function renderAuth() {
  const status = $("#auth-status");
  if (state.authenticated) {
    setText(status, "Signed in" + (state.displayName ? " as " + state.displayName : "") + ". You can upload and manage your shares.");
  } else if (state.authNotice) {
    setText(status, state.authNotice);
  } else if (status && !/unavailable/i.test(status.textContent)) {
    setText(status, "Not signed in. Sign in only to upload or manage shares.");
  }
  $("#login-btn").hidden = state.authenticated;
  $("#logout-btn").hidden = !state.authenticated;
  $("#upload-login-gate").hidden = state.authenticated;
  $("#mine-login-gate").hidden = state.authenticated;
  updateUploadAvailability();
}

function limitLine(label, info) {
  if (!info) return "unavailable";
  const pct = Math.round(Number(info.percent) || 0);
  if (info.closed || pct >= 90) return pct + "% — closed at the safe limit" + (info.message ? ": " + info.message : "");
  if (pct >= 80) return pct + "% — warning, nearly full" + (info.message ? ": " + info.message : "");
  return pct + "% used";
}
async function loadLimits() {
  try {
    const data = await apiFetch("/api/limits");
    const sharing = data.sharing || {}, resume = data.resume || {}, storage = data.storage || {};
    setText($("#limit-sharing"), limitLine("sharing", sharing));
    setText($("#limit-resume"), limitLine("resume", resume));
    setText($("#limit-storage"), Math.round(Number(storage.percent) || 0) + "% used" + (storage.provider ? " (" + storage.provider + ")" : ""));

    const storageFull = (Number(storage.percent) || 0) >= 90;
    state.sharingClosed = !!(sharing.closed || (Number(sharing.percent) || 0) >= 90 || storageFull);
    state.resumeChecksClosed = !!(resume.closed || (Number(resume.percent) || 0) >= 90);

    const warnings = [];
    if ((Number(sharing.percent) || 0) >= 80 && !state.sharingClosed) warnings.push("Sharing is over 80% full.");
    if ((Number(resume.percent) || 0) >= 80 && !state.resumeChecksClosed) warnings.push("Resume checks are over 80% used.");
    if ((Number(storage.percent) || 0) >= 80 && !storageFull) warnings.push("Storage is over 80% full.");
    setText($("#limits-status"), warnings.length ? warnings.join(" ") : "All services are within their safe limits.");

    const shareNote = $("#sharing-closed-note");
    if (state.sharingClosed) {
      shareNote.hidden = false;
      setText(shareNote, (sharing.message || "New uploads are closed at the storage safe limit.") +
        " Existing downloads, My Uploads, reporting, the creator profile, and resume editing/downloading stay open.");
    } else shareNote.hidden = true;

    const resumeNote = $("#resume-closed-note");
    if (state.resumeChecksClosed) {
      resumeNote.hidden = false;
      setText(resumeNote, (resume.message || "Resume checks are closed for now.") +
        " You can still edit, preview, and download your resume.");
    } else resumeNote.hidden = true;
  } catch (e) {
    setText($("#limits-status"), "Limits unavailable right now — the counter/service status could not be loaded. Nothing here is guessed.");
    setText($("#limit-sharing"), "unavailable");
    setText($("#limit-resume"), "unavailable");
    setText($("#limit-storage"), "unavailable");
  }
  updateUploadAvailability();
  updateCheckAvailability();
}
function updateUploadAvailability() {
  const btn = $("#upload-submit");
  if (!btn) return;
  btn.disabled = state.sharingClosed;
  btn.textContent = state.sharingClosed ? "New uploads closed (safe limit)" : "Create share code";
}
function updateCheckAvailability() {
  const btn = $("#run-check");
  if (!btn) return;
  btn.disabled = state.resumeChecksClosed;
  btn.textContent = state.resumeChecksClosed ? "Checks closed — editing & download still open" : "Run local check";
}

/* ---------- Rooms & tabs ---------- */
const ROOMS = ["profile", "sharing", "resume", "about", "rules"];
function showRoom(name, focusTab) {
  if (name && ROOMS.includes(name)) {
    const room = $("#room-" + name);
    room.classList.add("in-view");
    room.scrollIntoView({ behavior: state.motion ? "smooth" : "auto", block: "start" });
    try { history.replaceState(null, "", "#" + name); } catch (e) { /* file preview */ }
  } else {
    try { history.replaceState(null, "", window.location.pathname); } catch (e) { /* ignore */ }
    window.scrollTo({ top: 0, behavior: state.motion ? "smooth" : "auto" });
  }
}
function openRoomWithZoom(name) { showRoom(name, false); }
function selectTab(group, index, focus) {
  const tabs = $$('[data-tab-group="' + group + '"]');
  const panels = $$('[data-panel-group="' + group + '"]');
  tabs.forEach((t, i) => {
    t.setAttribute("aria-selected", i === index ? "true" : "false");
    t.tabIndex = i === index ? 0 : -1;
    if (i === index && focus) t.focus();
  });
  panels.forEach((p, i) => { p.hidden = i !== index; });
  if (group === "resume" && index === 2) renderResumePreview();
  if (group === "sharing" && index === 2 && state.authenticated) loadMine();
}

/* ---------- Motion ---------- */
function setMotion(on, announce) {
  state.motion = !!on;
  document.body.classList.toggle("motion-on", state.motion);
  const btn = $("#motion-toggle");
  btn.setAttribute("aria-pressed", state.motion ? "true" : "false");
  btn.textContent = "Motion: " + (state.motion ? "On" : "Off");
  if (!state.motion) $$(".reveal").forEach((el) => el.classList.add("in-view"));
  if (announce) setText($("#motion-note"), state.motion ? "Motion on. Scroll to see sections animate in." : "Motion off. Everything stays still and still works.");
  startParticles();
}
let particleRaf = null;
function startParticles() {
  const canvas = $("#particles");
  if (!canvas || !canvas.getContext) return;
  const ctx = canvas.getContext("2d");
  const resize = () => { canvas.width = canvas.clientWidth; canvas.height = canvas.clientHeight; };
  resize();
  const dots = Array.from({ length: 70 }, () => ({
    x: Math.random(), y: Math.random(), r: Math.random() * 1.8 + .4,
    vx: (Math.random() - .5) * .0006, vy: -Math.random() * .0008 - .0002
  }));
  const draw = () => {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    dots.forEach((d) => {
      if (state.motion) {
        d.x += d.vx; d.y += d.vy;
        if (d.y < 0) { d.y = 1; d.x = Math.random(); }
        if (d.x < 0 || d.x > 1) d.vx *= -1;
      }
      ctx.beginPath();
      ctx.arc(d.x * canvas.width, d.y * canvas.height, d.r, 0, Math.PI * 2);
      ctx.fillStyle = "rgba(160,225,255,.75)";
      ctx.fill();
    });
    if (state.motion) particleRaf = requestAnimationFrame(draw);
  };
  if (particleRaf) cancelAnimationFrame(particleRaf);
  draw();
}
let typeTimer = null;
function initMotion() {
  $("#motion-toggle").addEventListener("click", () => setMotion(!state.motion, true));

  /* Reveal on scroll, staggered within each section */
  const revealEls = $$(".reveal");
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((en) => {
        if (en.isIntersecting) { en.target.classList.add("in-view"); io.unobserve(en.target); }
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
    revealEls.forEach((el, i) => { el.style.setProperty("--d", (i % 4) * 90 + "ms"); io.observe(el); });
  } else revealEls.forEach((el) => el.classList.add("in-view"));

  /* Animated counters */
  const counters = $$("[data-count]");
  const runCounter = (el) => {
    const target = Number(el.dataset.count) || 0;
    if (!state.motion) { el.textContent = target; return; }
    const t0 = performance.now();
    const tick = (t) => {
      const p = Math.min(1, (t - t0) / 1100);
      el.textContent = Math.round(target * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  };
  if ("IntersectionObserver" in window) {
    const cio = new IntersectionObserver((es) => es.forEach((en) => {
      if (en.isIntersecting) { runCounter(en.target); cio.unobserve(en.target); }
    }), { threshold: 0.5 });
    counters.forEach((el) => cio.observe(el));
  } else counters.forEach(runCounter);

  /* Typewriter */
  const words = ["Temporary document sharing", "Honest, ATS-readable resumes", "Codes that expire by themselves", "Built by a student, for students"];
  const tw = $("#typewriter");
  let wi = 0, ci = words[0].length, deleting = true;
  const typeStep = () => {
    if (!tw) return;
    if (!state.motion) { tw.textContent = words[0]; typeTimer = setTimeout(typeStep, 600); return; }
    const word = words[wi];
    ci += deleting ? -1 : 1;
    tw.textContent = word.slice(0, Math.max(0, ci));
    let wait = deleting ? 34 : 62;
    if (!deleting && ci >= word.length) { deleting = true; wait = 1700; }
    if (deleting && ci <= 0) { deleting = false; wi = (wi + 1) % words.length; wait = 320; }
    typeTimer = setTimeout(typeStep, wait);
  };
  typeTimer = setTimeout(typeStep, 1900);

  /* Parallax orbs + scroll progress + active nav */
  const orbs = $$("[data-parallax]");
  const bar = $("#scroll-progress");
  let ticking = false;
  const onScroll = () => {
    if (ticking) return; ticking = true;
    requestAnimationFrame(() => {
      ticking = false;
      const y = window.scrollY || 0;
      const max = document.documentElement.scrollHeight - window.innerHeight;
      if (bar) bar.style.transform = "scaleX(" + (max > 0 ? Math.min(1, y / max) : 0) + ")";
      if (state.motion) orbs.forEach((o) => {
        o.style.transform = "translate3d(0," + (y * Number(o.dataset.parallax || 0)).toFixed(1) + "px,0)";
      });
    });
  };
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();

  if ("IntersectionObserver" in window) {
    const navBtns = $$(".topnav [data-open-room]");
    const nio = new IntersectionObserver((es) => es.forEach((en) => {
      if (en.isIntersecting) navBtns.forEach((b) =>
        b.classList.toggle("active", "room-" + b.dataset.openRoom === en.target.id));
    }), { rootMargin: "-38% 0px -52% 0px" });
    ROOMS.forEach((r) => { const s = $("#room-" + r); if (s) nio.observe(s); });
  }

  /* Mouse-follow glow (fine pointers only) */
  const glow = $("#mouse-glow");
  if (glow && window.matchMedia && window.matchMedia("(pointer: fine)").matches) {
    window.addEventListener("pointermove", (e) => {
      if (!state.motion) { glow.style.opacity = "0"; return; }
      glow.style.opacity = "1";
      glow.style.transform = "translate(" + (e.clientX - 260) + "px," + (e.clientY - 260) + "px)";
    }, { passive: true });
  }
}

/* ---------- Sharing ---------- */
const BLOCKED_EXTS = new Set(("exe msi bat cmd com scr pif jar apk ipa dmg pkg deb rpm sh bash zsh ps1 vbs vbe js mjs cjs html htm xhtml php asp aspx jsp py rb pl dll so dylib sys drv ocx cpl hta lnk reg ws wsf wsh msc gadget ins isp jse vb vxd application xaml xbap").split(" "));
const ALLOWED_EXTS = new Set(("pdf doc docx odt rtf txt md csv tsv xls xlsx ods ppt pptx odp epub png jpg jpeg gif webp svg bmp tif tiff heic mp3 wav ogg m4a flac aac mp4 mov webm mkv avi json xml yaml yml zip").split(" "));
function fileExt(name) {
  const m = /\.([a-z0-9]+)$/i.exec(String(name || "").trim());
  return m ? m[1].toLowerCase() : "";
}
function validateFile(file) {
  if (!file) return "Choose a file first.";
  if (file.size > MAX_UPLOAD) return "This file is " + formatBytes(file.size) + ". The limit is 100 MB per file for everyone.";
  if (file.size === 0) return "This file is empty (0 bytes). Choose a file with content.";
  const ext = fileExt(file.name);
  if (!ext) return "This file has no extension, so its type cannot be checked. Rename it with its real extension (for example .pdf or .jpg) or choose another file.";
  if (BLOCKED_EXTS.has(ext)) {
    return "Blocked file type (." + ext + "). Executable, script, installer, and active-web files cannot be shared. Allowed: documents, images, audio, video, text, data, and ZIP.";
  }
  if (!ALLOWED_EXTS.has(ext)) {
    return "This file type (." + ext + ") is not in the allowed list. Allowed: common documents, images, audio, video, text, data files, and ZIP.";
  }
  return "";
}
function expirySecondsFromInputs() {
  const d = Number($("#exp-d").value) || 0, h = Number($("#exp-h").value) || 0;
  const m = Number($("#exp-m").value) || 0, s = Number($("#exp-s").value) || 0;
  return Math.floor(d * 86400 + h * 3600 + m * 60 + s);
}
function setExpiryInputs(total) {
  $("#exp-d").value = Math.floor(total / 86400);
  $("#exp-h").value = Math.floor((total % 86400) / 3600);
  $("#exp-m").value = Math.floor((total % 3600) / 60);
  $("#exp-s").value = total % 60;
  updateExpiryPreview();
}
function updateExpiryPreview() {
  const total = expirySecondsFromInputs();
  const el = $("#expiry-preview");
  $$("[data-expiry-preset]").forEach((b) => b.setAttribute("aria-pressed", Number(b.dataset.expiryPreset) === total ? "true" : "false"));
  if (total <= 0) { setText(el, "Expiry must be more than 0."); return; }
  if (total > MAX_EXPIRY) { setText(el, "Expiry is over the 3-day maximum. Reduce it to 3 days or less."); return; }
  const when = new Date(Date.now() + total * 1000);
  setText(el, "Expires in " + formatDuration(total) + " — at " + when.toLocaleString() + ". After that the code stops working.");
}
function shareKind() {
  const checked = $('input[name="share-kind"]:checked');
  return checked ? checked.value : "text";
}
function syncShareKind() {
  const kind = shareKind();
  $("#share-text-wrap").hidden = kind !== "text";
  $("#share-file-wrap").hidden = kind !== "file";
}
function showSenderResult(share) {
  const card = $("#sender-result");
  card.hidden = false;
  setText($("#sender-code"), formatCode(share && share.code));
  const bits = [];
  if (share && share.title) bits.push(share.title);
  if (share && share.expiresAt) bits.push("expires " + new Date(share.expiresAt).toLocaleString());
  setText($("#sender-meta"), bits.join(" · "));
  card.scrollIntoView({ behavior: state.motion ? "smooth" : "auto", block: "nearest" });
}

async function uploadFileParts(file, upload, onProgress) {
  const partSize = Number(upload.partSize) || file.size;
  const parts = (upload.parts || []).slice().sort((a, b) => a.partNumber - b.partNumber);
  if (!parts.length) throw new Error("The server did not return upload parts. Try again.");
  const done = [];
  let uploaded = 0;
  for (const part of parts) {
    const start = (part.partNumber - 1) * partSize;
    const slice = file.slice(start, Math.min(start + partSize, file.size));
    let res;
    try {
      res = await fetch(part.url, { method: "PUT", body: slice, credentials: "omit" });
    } catch (e) {
      throw new Error("Upload was blocked before part " + part.partNumber + " finished. This is usually a storage CORS setting — the ETag header must be exposed. Your share was not completed.");
    }
    if (!res.ok) throw new Error("Upload part " + part.partNumber + " failed (" + res.status + "). Your share was not completed.");
    const etag = res.headers.get("ETag") || res.headers.get("etag");
    if (!etag) {
      throw new Error("The storage did not return an ETag for part " + part.partNumber + ", so the upload cannot be completed safely. This is usually a CORS exposed-headers setting on storage.");
    }
    done.push({ partNumber: part.partNumber, etag: etag });
    uploaded += slice.size;
    onProgress(Math.min(100, Math.round((uploaded / file.size) * 100)));
  }
  return done;
}

async function handleUpload(e) {
  e.preventDefault();
  const status = $("#upload-status");
  setText(status, "");
  $("#sender-result").hidden = true;
  if (state.sharingClosed) { setText(status, "New uploads are closed at the safe limit. Existing downloads and My Uploads still work."); return; }
  if (!state.authenticated) { setText(status, "Sign in with Google first — login is needed to upload and manage shares."); startLogin(); return; }

  const kind = shareKind();
  const title = $("#share-title").value.trim();
  const expirySeconds = expirySecondsFromInputs();
  if (!title) { setText(status, "Add a title so the receiver recognises this share."); $("#share-title").focus(); return; }
  if (expirySeconds <= 0 || expirySeconds > MAX_EXPIRY) { setText(status, "Expiry must be more than 0 and at most 3 days."); return; }

  const payload = { kind: kind, title: title, expirySeconds: expirySeconds };
  let file = null;
  if (kind === "text") {
    payload.text = $("#share-text").value;
    if (!payload.text.trim()) { setText(status, "Write the text note first."); $("#share-text").focus(); return; }
  } else {
    file = $("#share-file").files[0];
    const problem = validateFile(file);
    if (problem) { setText(status, problem); return; }
    payload.fileName = file.name;
    payload.contentType = file.type || "application/octet-stream";
    payload.size = file.size;
  }

  const submit = $("#upload-submit");
  submit.disabled = true;
  let shareId = null;
  try {
    setText(status, kind === "file" ? "Preparing upload…" : "Creating your share code…");
    const init = await apiFetch("/api/shares/init", { method: "POST", body: payload });
    if (kind === "text") {
      showSenderResult(init.share || {});
      setText(status, "Done. Share the code above with the receiver.");
      return;
    }
    shareId = init.shareId || (init.share && init.share.id);
    if (!shareId || !init.upload) throw new Error("The server did not return an upload session. Try again.");
    const wrap = $("#upload-progress-wrap");
    wrap.hidden = false;
    const bar = $("#upload-progress"), barText = $("#upload-progress-text");
    bar.value = 0; setText(barText, "0%");
    setText(status, "Uploading directly to storage… keep this tab open.");
    const parts = await uploadFileParts(file, init.upload, (pct) => {
      bar.value = pct; setText(barText, pct + "%");
    });
    setText(status, "Finishing your share…");
    const completed = await apiFetch("/api/shares/" + encodeURIComponent(shareId) + "/complete", {
      method: "POST", body: { parts: parts }
    });
    showSenderResult(completed.share || {});
    setText(status, "Done. Share the code above with the receiver.");
  } catch (err) {
    if (shareId && kind === "file") {
      try { await apiFetch("/api/shares/" + encodeURIComponent(shareId) + "/abort", { method: "POST", body: {} }); } catch (e2) { /* best effort */ }
    }
    setText(status, err.message || "Upload failed. Try again.");
    if (err.status === 401) { state.authenticated = false; renderAuth(); }
  } finally {
    submit.disabled = state.sharingClosed;
    $("#upload-progress-wrap").hidden = true;
  }
}

function renderOpenShare(share) {
  const card = $("#open-result");
  card.hidden = false;
  setText($("#open-title"), share.title || "Shared item");
  state.openShareExpiresAt = share.expiresAt || null;
  updateOpenMeta(share);
  const textEl = $("#open-text"), copyBtn = $("#copy-shared-text"), dl = $("#open-download");
  if (share.kind === "text" || typeof share.text === "string") {
    textEl.hidden = false;
    textEl.textContent = share.text || "";
    copyBtn.hidden = false;
  } else { textEl.hidden = true; copyBtn.hidden = true; }
  if (share.downloadUrl) {
    dl.hidden = false;
    dl.href = share.downloadUrl;
    dl.setAttribute("download", share.fileName || "");
    dl.textContent = "Download " + (share.fileName || "file") + (share.size ? " (" + formatBytes(share.size) + ")" : "");
  } else dl.hidden = true;
  card.dataset.share = JSON.stringify({ kind: share.kind || "", fileName: share.fileName || "", size: share.size || 0 });
}
function updateOpenMeta(share) {
  const bits = [];
  if (share && share.fileName) bits.push(share.fileName);
  if (share && share.size) bits.push(formatBytes(share.size));
  if (state.openShareExpiresAt) {
    const left = Math.floor((new Date(state.openShareExpiresAt).getTime() - Date.now()) / 1000);
    bits.push(left > 0 ? "expires in " + formatDuration(left) + " (" + new Date(state.openShareExpiresAt).toLocaleString() + ")" : "expired");
  }
  setText($("#open-meta"), bits.join(" · "));
}
async function handleOpen(e) {
  if (e) e.preventDefault();
  const raw = $("#open-code").value;
  const status = $("#open-status");
  if (!isValidCode(raw)) { setText(status, "Enter the 8-character code as XXXX-XXXX (letters and numbers only)."); return; }
  const code = formatCode(raw);
  $("#open-code").value = code;
  setText(status, "Opening " + code + "…");
  $("#open-result").hidden = true;
  try {
    const data = await apiFetch("/api/shares/open/" + encodeURIComponent(code));
    renderOpenShare(data.share || {});
    setText(status, "Opened. No login was needed.");
  } catch (err) {
    setText(status, err.status === 404 ? "That code was not found. It may be wrong, deleted, or already expired." : (err.message || "Could not open that code."));
  }
}

async function loadMine() {
  const status = $("#mine-status"), list = $("#mine-list");
  if (!state.authenticated) { list.replaceChildren(); setText($("#mine-summary"), ""); setText(status, "Sign in with Google to see and refresh your uploads."); return; }
  setText(status, "Loading your uploads…");
  try {
    const data = await apiFetch("/api/shares/mine");
    const shares = data.shares || [];
    list.replaceChildren();
    const totalBytes = shares.reduce((sum, s) => sum + (Number(s.size) || 0), 0);
    setText($("#mine-summary"), shares.length + " of 5 active shares · " + formatBytes(totalBytes) + " of 300 MB active file storage");
    if (!shares.length) setText(status, "No active shares yet. Create one in Upload & Share.");
    else setText(status, "");
    shares.forEach((share) => list.appendChild(mineItem(share)));
  } catch (err) {
    setText(status, err.message || "Could not load your uploads.");
    if (err.status === 401) { state.authenticated = false; renderAuth(); }
  }
}
function mineItem(share) {
  const li = document.createElement("li");
  li.className = "mine-item";
  const h = document.createElement("h4"); h.textContent = share.title || "Untitled share";
  const meta = document.createElement("p");
  const code = document.createElement("span"); code.className = "code"; code.textContent = formatCode(share.code);
  meta.append(code, document.createTextNode(
    " · " + (share.kind || "") +
    (share.fileName ? " · " + share.fileName : "") +
    (share.size ? " · " + formatBytes(share.size) : "") +
    (share.expiresAt ? " · expires " + new Date(share.expiresAt).toLocaleString() : "")));
  li.append(h, meta);

  const titleLabel = document.createElement("label"); titleLabel.textContent = "Title";
  const titleInput = document.createElement("input"); titleInput.value = share.title || ""; titleInput.maxLength = 120;
  titleLabel.appendChild(titleInput); li.appendChild(titleLabel);

  let textArea = null;
  if (share.kind === "text" || typeof share.text === "string") {
    const textLabel = document.createElement("label"); textLabel.textContent = "Text note";
    textArea = document.createElement("textarea"); textArea.rows = 4; textArea.value = share.text || "";
    textLabel.appendChild(textArea); li.appendChild(textLabel);
  }
  const expLabel = document.createElement("label"); expLabel.textContent = "New expiry from now (hours, max 72)";
  const expInput = document.createElement("input");
  expInput.type = "number"; expInput.min = "0"; expInput.max = "72"; expInput.step = "0.5";
  expInput.placeholder = "Leave blank to keep current expiry";
  expLabel.appendChild(expInput); li.appendChild(expLabel);

  const row = document.createElement("div"); row.className = "row wrap";
  const save = document.createElement("button"); save.type = "button"; save.className = "btn btn-primary"; save.textContent = "Save changes";
  const del = document.createElement("button"); del.type = "button"; del.className = "btn btn-danger"; del.textContent = "Delete share";
  const note = document.createElement("p"); note.className = "status"; note.setAttribute("role", "status");
  save.addEventListener("click", async () => {
    const patch = { title: titleInput.value.trim() };
    if (textArea) patch.text = textArea.value;
    if (expInput.value !== "") {
      const secs = Math.round((Number(expInput.value) || 0) * 3600);
      if (secs <= 0 || secs > MAX_EXPIRY) { note.textContent = "New expiry must be more than 0 and at most 3 days (72 hours)."; return; }
      patch.expirySeconds = secs;
    }
    save.disabled = true; note.textContent = "Saving…";
    try {
      await apiFetch("/api/shares/" + encodeURIComponent(share.id), { method: "PATCH", body: patch });
      note.textContent = "Saved.";
      loadMine();
    } catch (err) { note.textContent = err.message || "Could not save."; }
    finally { save.disabled = false; }
  });
  del.addEventListener("click", async () => {
    if (!window.confirm("Delete this share now? The code " + formatCode(share.code) + " will stop working immediately.")) return;
    del.disabled = true; note.textContent = "Deleting…";
    try {
      await apiFetch("/api/shares/" + encodeURIComponent(share.id), { method: "DELETE" });
      loadMine();
    } catch (err) { note.textContent = err.message || "Could not delete."; del.disabled = false; }
  });
  row.append(save, del);
  li.append(row, note);
  return li;
}

async function handleReport(e) {
  e.preventDefault();
  const status = $("#report-status");
  const message = $("#report-message").value.trim();
  const rawCode = $("#report-code").value.trim();
  if (!message) { setText(status, "Write a short, clear message first."); $("#report-message").focus(); return; }
  if (rawCode && !isValidCode(rawCode)) { setText(status, "The share code must be 8 characters as XXXX-XXXX, or leave it blank."); return; }
  const payload = { type: $("#report-type").value, message: message };
  if (rawCode) payload.shareCode = formatCode(rawCode);
  const contact = $("#report-contact").value.trim();
  if (contact) payload.contact = contact;
  setText(status, "Sending…");
  try {
    await apiFetch("/api/reports", { method: "POST", body: payload });
    setText(status, "Sent. Thank you — it will be checked against the rules.");
    $("#report-form").reset();
  } catch (err) {
    setText(status, err.message || "Could not send. Try again in a little while.");
  }
}

/* ---------- Resume ---------- */
const TEMPLATES = [
  { id: "classic", name: "Classic ATS", desc: "Plain headings, single column, safest for online application portals.", stages: ["student", "fresher", "experienced"] },
  { id: "student", name: "Student Focus", desc: "Education and projects stand out first. Best while studying or for internships.", stages: ["student", "fresher"] },
  { id: "modern", name: "Modern Simple", desc: "Clean blue headings, still single column and ATS-readable. Good for freshers.", stages: ["fresher", "experienced"] },
  { id: "impact", name: "Experienced Impact", desc: "Strong headings for work history and measurable results.", stages: ["experienced"] }
];
const RESUME_FIELDS = ["r-name", "r-role", "r-email", "r-phone", "r-location", "r-links",
  "r-summary", "r-education", "r-skills", "r-projects", "r-experience", "r-achievements"];
function fieldValue(id) { const el = document.getElementById(id); return el ? el.value.trim() : ""; }
function renderTemplates() {
  const wrap = $("#template-list");
  wrap.replaceChildren();
  TEMPLATES.forEach((t) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "template-card";
    btn.setAttribute("aria-pressed", state.resumeTemplate === t.id ? "true" : "false");
    const h = document.createElement("h4"); h.textContent = t.name;
    const p = document.createElement("p"); p.textContent = t.desc;
    btn.append(h, p);
    if (t.stages.includes(state.resumeStage)) {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = "Recommended for " + state.resumeStage + "s";
      btn.appendChild(badge);
    }
    btn.addEventListener("click", () => { state.resumeTemplate = t.id; renderTemplates(); renderResumePreview(); });
    wrap.appendChild(btn);
  });
}
function resumeSections() {
  const contact = [fieldValue("r-email"), fieldValue("r-phone"), fieldValue("r-location"), fieldValue("r-links")]
    .filter(Boolean).join(" · ");
  const order = state.resumeStage === "experienced"
    ? [["Summary", "r-summary"], ["Experience", "r-experience"], ["Skills", "r-skills"], ["Projects", "r-projects"], ["Education", "r-education"], ["Achievements & Certifications", "r-achievements"]]
    : [["Summary", "r-summary"], ["Education", "r-education"], ["Skills", "r-skills"], ["Projects", "r-projects"], ["Experience", "r-experience"], ["Achievements & Certifications", "r-achievements"]];
  return { name: fieldValue("r-name"), role: fieldValue("r-role"), contact: contact, sections: order };
}
function renderResumePreview() {
  const preview = $("#resume-preview");
  if (!preview) return;
  preview.className = "resume-preview template-" + state.resumeTemplate;
  preview.replaceChildren();
  const data = resumeSections();
  if (!data.name && !data.contact && data.sections.every(([, id]) => !fieldValue(id)) && !state.resumePhotoDataUrl) {
    const p = document.createElement("p");
    p.textContent = "Your preview will appear here as you fill the details. Nothing is sent anywhere.";
    preview.appendChild(p);
    return;
  }
  if (state.resumePhotoDataUrl) {
    const img = document.createElement("img");
    img.className = "photo"; img.alt = ""; img.src = state.resumePhotoDataUrl;
    preview.appendChild(img);
  }
  const h = document.createElement("h3"); h.textContent = data.name || "Your Name"; preview.appendChild(h);
  if (data.role) { const p = document.createElement("p"); p.textContent = data.role; preview.appendChild(p); }
  if (data.contact) { const p = document.createElement("p"); p.className = "contact"; p.textContent = data.contact; preview.appendChild(p); }
  data.sections.forEach(([title, id]) => {
    const value = fieldValue(id);
    if (!value) return;
    const h4 = document.createElement("h4"); h4.textContent = title; preview.appendChild(h4);
    if (id === "r-summary") {
      const p = document.createElement("p"); p.textContent = value; preview.appendChild(p);
    } else if (id === "r-skills") {
      const p = document.createElement("p");
      p.textContent = value.split(/[,\n]/).map((s) => s.trim()).filter(Boolean).join(" · ");
      preview.appendChild(p);
    } else {
      const ul = document.createElement("ul");
      value.split("\n").map((s) => s.trim()).filter(Boolean).forEach((line) => {
        const li = document.createElement("li"); li.textContent = line.replace(/^[-•]\s*/, ""); ul.appendChild(li);
      });
      preview.appendChild(ul);
    }
  });
}
function resumeBrowserToken() {
  const KEY = "studentbuilder-resume-counter-token";
  try {
    let token = window.localStorage.getItem(KEY);
    if (!token) {
      token = (window.crypto && crypto.randomUUID) ? crypto.randomUUID()
        : "tok-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 14);
      window.localStorage.setItem(KEY, token);
    }
    return token;
  } catch (e) {
    return "tok-session-" + Math.random().toString(36).slice(2, 14);
  }
}
function localResumeChecks() {
  const issues = [];
  const add = (ok, msg, field) => issues.push({ ok: !!ok, msg: msg, field: field || null });
  const name = fieldValue("r-name"), email = fieldValue("r-email"), summary = fieldValue("r-summary");
  const skills = fieldValue("r-skills").split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
  add(name.length >= 3, name ? "Name is present." : "Add your full name.", "r-name");
  add(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email), email ? "Email format looks valid." : "Add a valid email you actually check.", "r-email");
  add(!!fieldValue("r-phone"), fieldValue("r-phone") ? "Phone is present." : "Consider adding a phone number — many recruiters call first.", "r-phone");
  add(summary.length >= 80, summary.length >= 80 ? "Summary has enough detail." : "Summary is short. Aim for 2–3 honest lines (about 80+ characters).", "r-summary");
  add(!!fieldValue("r-education"), fieldValue("r-education") ? "Education is present." : "Add your education — it matters most for students and freshers.", "r-education");
  add(skills.length >= 4, skills.length >= 4 ? skills.length + " skills listed." : "List at least 4 real skills you can explain in an interview.", "r-skills");
  const hasProof = !!(fieldValue("r-projects") || fieldValue("r-experience"));
  add(hasProof, hasProof ? "Projects/experience give proof of your skills." :
    "Add projects (honest alternative to experience) — never invent a job.", "r-projects");
  if (state.resumeStage === "experienced") {
    add(!!fieldValue("r-experience"), fieldValue("r-experience") ? "Work experience is present." :
      "You chose Experienced but Experience is blank. Fill it, or switch stage honestly.", "r-experience");
  }
  const allText = RESUME_FIELDS.map(fieldValue).join("\n");
  add(!/\b(lorem|example\.com|your name|your college|xxx+|todo)\b/i.test(allText),
    /lorem|example\.com|your name|your college|xxx+|todo/i.test(allText)
      ? "Placeholder/example text is still in the resume. Replace it with your real details." : "No placeholder text found.", null);
  add(!/ {2,}|\t/.test(allText), / {2,}|\t/.test(allText)
    ? "Extra spaces found — Auto-fix can clean whitespace safely." : "Spacing looks clean.", null);
  const longLines = allText.split("\n").filter((l) => l.length > 180);
  add(longLines.length === 0, longLines.length
    ? "Some lines are very long. Split them into short bullet lines." : "Line lengths are readable.", null);
  return issues;
}
function showCheckResults(issues) {
  const wrap = $("#check-results");
  wrap.replaceChildren();
  const passed = issues.filter((i) => i.ok).length;
  const h = document.createElement("h3");
  h.textContent = "Local check: " + passed + " of " + issues.length + " passed";
  const note = document.createElement("p");
  note.className = "hint";
  note.textContent = "This is a local heuristic in your browser, not AI. Fix the amber points, then check again — that is the edit loop.";
  const ul = document.createElement("ul");
  state.firstIssueField = null;
  issues.forEach((issue) => {
    const li = document.createElement("li");
    li.className = issue.ok ? "check-good" : "check-fix";
    li.textContent = (issue.ok ? "✓ " : "• ") + issue.msg;
    if (!issue.ok && issue.field && !state.firstIssueField) state.firstIssueField = issue.field;
    ul.appendChild(li);
  });
  wrap.append(h, note, ul);
}
async function runResumeCheck() {
  const counter = $("#check-counter");
  if (state.resumeChecksClosed) {
    setText(counter, "Resume checks are closed at the safe limit. You can still edit, preview, and download.");
    return;
  }
  setText(counter, "Checking your remaining checks (20 per day)…");
  try {
    const data = await apiFetch("/api/resume/check", { method: "POST", body: { browserToken: resumeBrowserToken() } });
    if (data.closed || data.allowed === false) {
      state.resumeChecksClosed = !!data.closed;
      setText(counter, (data.message || "No resume checks left today.") +
        " Remaining: " + (data.remaining != null ? data.remaining : 0) + " of " + (data.limit || 20) +
        ". Editing and downloading stay open.");
      updateCheckAvailability();
      return;
    }
    setText(counter, "Checks remaining today: " + data.remaining + " of " + (data.limit || 20) +
      ". The server only counted this check — the check itself ran locally in your browser.");
  } catch (e) {
    setText(counter, "Check counter unavailable — the server could not be reached, so no count is shown or guessed. Your local check below still ran in your browser.");
  }
  showCheckResults(localResumeChecks());
  renderResumePreview();
}
function autoFixResume() {
  RESUME_FIELDS.forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.value = el.value.split("\n").map((line) => line.replace(/[ \t]+/g, " ").trim()).join("\n").trim();
  });
  const email = $("#r-email"); email.value = email.value.toLowerCase();
  const name = $("#r-name");
  name.value = name.value.split(" ").map((w) =>
    (w && w === w.toLowerCase()) ? w.charAt(0).toUpperCase() + w.slice(1) : w).join(" ");
  const summary = $("#r-summary");
  summary.value = summary.value.replace(/(^\s*[a-z])|([.!?]\s+[a-z])/g, (m) => m.toUpperCase());
  renderResumePreview();
  setText($("#resume-status"), "Safe auto-fix done: whitespace trimmed and sentence/name capitalisation fixed. No content was invented or removed.");
}
function clearResume(reason) {
  RESUME_FIELDS.forEach((id) => { const el = document.getElementById(id); if (el) el.value = ""; });
  state.resumePhotoDataUrl = null;
  const photoInput = $("#r-photo"); if (photoInput) photoInput.value = "";
  $("#r-photo-preview").hidden = true;
  $("#r-photo-preview").removeAttribute("src");
  $("#r-photo-remove").hidden = true;
  $("#check-results").replaceChildren();
  state.firstIssueField = null;
  renderResumePreview();
  setText($("#resume-status"), reason || "All resume fields, photo, and preview cleared from this page.");
}
function resumeHtmlDocument() {
  const data = resumeSections();
  const sectionHtml = data.sections.map(([title, id]) => {
    const value = fieldValue(id);
    if (!value) return "";
    if (id === "r-summary") return "<h2>" + escapeHtml(title) + "</h2><p>" + escapeHtml(value) + "</p>";
    if (id === "r-skills") {
      return "<h2>" + escapeHtml(title) + "</h2><p>" +
        escapeHtml(value.split(/[,\n]/).map((s) => s.trim()).filter(Boolean).join(" · ")) + "</p>";
    }
    const items = value.split("\n").map((s) => s.trim()).filter(Boolean)
      .map((line) => "<li>" + escapeHtml(line.replace(/^[-•]\s*/, "")) + "</li>").join("");
    return "<h2>" + escapeHtml(title) + "</h2><ul>" + items + "</ul>";
  }).join("\n");
  const accent = { classic: "#222", modern: "#2456a6", student: "#0b6e4f", impact: "#151515" }[state.resumeTemplate] || "#222";
  return "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">" +
    "<title>" + escapeHtml(data.name || "Resume") + " — Resume</title>" +
    "<style>body{font-family:Arial,sans-serif;color:#151515;max-width:800px;margin:40px auto;padding:0 24px;line-height:1.5}" +
    "h1{margin:0}h2{text-transform:uppercase;letter-spacing:.06em;font-size:.9rem;color:" + accent +
    ";border-bottom:2px solid " + accent + ";padding-bottom:4px;margin:22px 0 8px}" +
    ".contact{color:#444}.photo{float:right;width:96px;height:96px;object-fit:cover;border-radius:8px}</style></head><body>" +
    (state.resumePhotoDataUrl ? "<img class=\"photo\" alt=\"\" src=\"" + state.resumePhotoDataUrl + "\">" : "") +
    "<h1>" + escapeHtml(data.name || "Your Name") + "</h1>" +
    (data.role ? "<p>" + escapeHtml(data.role) + "</p>" : "") +
    (data.contact ? "<p class=\"contact\">" + escapeHtml(data.contact) + "</p>" : "") +
    sectionHtml + "</body></html>";
}
function confirmClearBefore(actionLabel) {
  return window.confirm(actionLabel + " now?\n\nWarning: right after this, all resume fields, your photo, and the preview will be cleared from this page. Keep the downloaded/printed copy safe — it cannot be recovered here.");
}
function downloadResumeHtml() {
  if (!fieldValue("r-name")) { setText($("#resume-status"), "Add at least your name before downloading."); selectTab("resume", 1, false); $("#r-name").focus(); return; }
  if (!confirmClearBefore("Download the HTML resume")) return;
  const blob = new Blob([resumeHtmlDocument()], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = (fieldValue("r-name").replace(/[^\w-]+/g, "-").replace(/^-+|-+$/g, "") || "resume") + "-resume.html";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
  clearResume("Downloaded. All resume fields, photo, and preview have been cleared from this page.");
}
function printResume() {
  if (!fieldValue("r-name")) { setText($("#resume-status"), "Add at least your name before printing."); selectTab("resume", 1, false); $("#r-name").focus(); return; }
  if (!confirmClearBefore("Open Print / Save PDF")) return;
  renderResumePreview();
  const done = () => {
    window.removeEventListener("afterprint", done);
    clearResume("Print dialog closed. All resume fields, photo, and preview have been cleared from this page.");
  };
  window.addEventListener("afterprint", done);
  window.print();
}
function handlePhoto(file) {
  const status = $("#resume-status");
  if (!file) return;
  if (!/^image\//.test(file.type || "")) { setText(status, "Choose an image file for the photo."); return; }
  const reader = new FileReader();
  reader.onload = () => {
    const img = new Image();
    img.onload = () => {
      const max = 480;
      const scale = Math.min(1, max / Math.max(img.width, img.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      canvas.getContext("2d").drawImage(img, 0, 0, canvas.width, canvas.height);
      state.resumePhotoDataUrl = canvas.toDataURL("image/jpeg", 0.85);
      const preview = $("#r-photo-preview");
      preview.src = state.resumePhotoDataUrl;
      preview.hidden = false;
      $("#r-photo-remove").hidden = false;
      renderResumePreview();
      setText(status, "Photo added and compressed in your browser only. It was not sent anywhere.");
    };
    img.onerror = () => setText(status, "That image could not be read. Try a JPG or PNG.");
    img.src = String(reader.result || "");
  };
  reader.onerror = () => setText(status, "That photo could not be read.");
  reader.readAsDataURL(file);
}

/* ---------- Init ---------- */
function init() {
  const authReady = captureAuthFragment();
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  setMotion(!reduced, false);
  if (reduced) setText($("#motion-note"), "Reduced motion is on in your system, so motion starts off. You can turn it on with the Motion button.");
  initMotion();

  const menuToggle = $("#menu-toggle"), topnav = $("#topnav");
  const setMenu = (open) => {
    topnav.classList.toggle("open", open);
    menuToggle.setAttribute("aria-expanded", String(open));
    menuToggle.setAttribute("aria-label", open ? "Close menu" : "Open menu");
  };
  menuToggle.addEventListener("click", () => setMenu(!topnav.classList.contains("open")));
  topnav.addEventListener("click", (e) => { if (e.target.closest("button")) setMenu(false); });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && topnav.classList.contains("open")) { setMenu(false); menuToggle.focus(); }
  });
  document.addEventListener("click", (e) => {
    if (topnav.classList.contains("open") && !e.target.closest(".topbar")) setMenu(false);
  });
  window.addEventListener("resize", () => { if (window.innerWidth > 900) setMenu(false); });

  /* Close the menu first and let layout settle before scrolling, otherwise
     the collapsing menu (hundreds of px) makes smooth scroll overshoot. */
  const navigate = (fn) => {
    if (topnav.classList.contains("open")) {
      setMenu(false);
      requestAnimationFrame(() => requestAnimationFrame(fn));
    } else fn();
  };
  $$("[data-open-room]").forEach((btn) => btn.addEventListener("click", () => navigate(() => openRoomWithZoom(btn.dataset.openRoom, btn))));
  $$("[data-go-hall]").forEach((btn) => btn.addEventListener("click", () => navigate(() => showRoom(null))));
  $$("[data-login]").forEach((btn) => btn.addEventListener("click", startLogin));
  $("#login-btn").addEventListener("click", startLogin);
  $("#logout-btn").addEventListener("click", async () => {
    try { await apiFetch("/api/auth/logout", { method: "POST", body: {} }); } catch (e) { /* still clear locally */ }
    setSessionToken("");
    state.authenticated = false; state.csrfToken = null; state.displayName = null;
    setText($("#auth-status"), "Signed out. Opening codes and the resume builder still work without login.");
    renderAuth(); loadMine();
  });

  $$(".tabs [role='tab']").forEach((tab) => {
    tab.addEventListener("click", () => selectTab(tab.dataset.tabGroup, Number(tab.dataset.tabIndex), false));
    tab.addEventListener("keydown", (e) => {
      const group = tab.dataset.tabGroup;
      const tabs = $$('[data-tab-group="' + group + '"]');
      const i = Number(tab.dataset.tabIndex);
      let next = null;
      if (e.key === "ArrowRight") next = (i + 1) % tabs.length;
      if (e.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
      if (e.key === "Home") next = 0;
      if (e.key === "End") next = tabs.length - 1;
      if (next !== null) { e.preventDefault(); selectTab(group, next, true); }
    });
  });

  bindCodeInput($("#dash-code")); bindCodeInput($("#open-code")); bindCodeInput($("#report-code"));
  $("#dash-open").addEventListener("click", () => {
    const raw = $("#dash-code").value;
    showRoom("sharing", false);
    selectTab("sharing", 1, false);
    $("#open-code").value = raw;
    if (isValidCode(raw)) handleOpen(null);
    else setText($("#open-status"), "Enter the 8-character code as XXXX-XXXX.");
  });

  $$('input[name="share-kind"]').forEach((r) => r.addEventListener("change", syncShareKind));
  syncShareKind();
  $$("[data-expiry-preset]").forEach((b) => b.addEventListener("click", () => setExpiryInputs(Number(b.dataset.expiryPreset))));
  ["exp-d", "exp-h", "exp-m", "exp-s"].forEach((id) => document.getElementById(id).addEventListener("input", updateExpiryPreview));
  updateExpiryPreview();
  restoreUploadDraft();
  $("#share-file").addEventListener("change", () => {
    const file = $("#share-file").files[0];
    if (!file) { setText($("#share-file-info"), ""); return; }
    const problem = validateFile(file);
    setText($("#share-file-info"), problem || (file.name + " · " + formatBytes(file.size) + " · ready"));
    if (!$("#share-title").value.trim()) $("#share-title").value = file.name.replace(/\.[^.]+$/, "");
  });
  $("#upload-form").addEventListener("submit", handleUpload);
  $("#open-form").addEventListener("submit", handleOpen);
  $("#refresh-mine").addEventListener("click", loadMine);
  $("#report-form").addEventListener("submit", handleReport);
  $("#copy-code").addEventListener("click", async () => {
    const code = $("#sender-code").textContent;
    try { await navigator.clipboard.writeText(code); setText($("#upload-status"), "Code copied: " + code); }
    catch (e) { setText($("#upload-status"), "Copy this code manually: " + code); }
  });
  $("#goto-my-uploads").addEventListener("click", () => selectTab("sharing", 2, true));
  $("#copy-shared-text").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("#open-text").textContent); setText($("#open-status"), "Text copied."); }
    catch (e) { setText($("#open-status"), "Select the text and copy it manually."); }
  });

  $$('input[name="resume-stage"]').forEach((r) => r.addEventListener("change", () => {
    state.resumeStage = r.value;
    const recommended = TEMPLATES.find((t) => t.stages.includes(state.resumeStage));
    if (recommended && !TEMPLATES.find((t) => t.id === state.resumeTemplate).stages.includes(state.resumeStage)) {
      state.resumeTemplate = recommended.id;
    }
    renderTemplates(); renderResumePreview();
  }));
  $$("[data-resume-goto]").forEach((b) => b.addEventListener("click", () => selectTab("resume", Number(b.dataset.resumeGoto), true)));
  RESUME_FIELDS.forEach((id) => document.getElementById(id).addEventListener("input", renderResumePreview));
  $("#r-photo").addEventListener("change", (e) => handlePhoto(e.target.files[0]));
  $("#r-photo-remove").addEventListener("click", () => {
    state.resumePhotoDataUrl = null;
    $("#r-photo").value = "";
    $("#r-photo-preview").hidden = true;
    $("#r-photo-remove").hidden = true;
    renderResumePreview();
  });
  $("#run-check").addEventListener("click", runResumeCheck);
  $("#auto-fix").addEventListener("click", autoFixResume);
  $("#back-to-edit").addEventListener("click", () => {
    selectTab("resume", 1, false);
    const target = document.getElementById(state.firstIssueField || "r-name");
    if (target) target.focus();
    setText($("#resume-status"), "Back to editing. Fix the amber points, then run the check again.");
  });
  $("#download-html").addEventListener("click", downloadResumeHtml);
  $("#print-pdf").addEventListener("click", printResume);
  $("#clear-resume").addEventListener("click", () => {
    if (window.confirm("Clear all resume fields, photo, and preview now? This cannot be undone.")) clearResume();
  });

  renderTemplates();
  renderResumePreview();
  authReady.then(loadAuth);
  loadLimits();

  const hash = window.location.hash.replace("#", "");
  if (ROOMS.includes(hash)) showRoom(hash, false);

  setInterval(() => {
    updateExpiryPreview();
    if (state.openShareExpiresAt && !$("#open-result").hidden) {
      let saved = {};
      try { saved = JSON.parse($("#open-result").dataset.share || "{}"); } catch (e) { saved = {}; }
      updateOpenMeta(saved);
    }
  }, 1000);
  window.addEventListener("resize", startParticles);
}
document.addEventListener("DOMContentLoaded", init);
