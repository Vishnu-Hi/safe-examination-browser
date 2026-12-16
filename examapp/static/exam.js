// SecureExam candidate page: lockdown, monitoring and exam UI.
// Everything important (timer, scoring, answer validity) is enforced by the server;
// this script prevents casual cheating, detects the rest, and keeps answers safe offline.
import { startProctor } from "./proctor.js";

const CFG = JSON.parse(document.getElementById("exam-config").textContent);
const CSRF = document.querySelector('meta[name="csrf"]').content;
const INSTANCE = (crypto.randomUUID ? crypto.randomUUID() : String(Math.random()).slice(2)) ;
const PENDING_KEY = "sx_pending_answers";
const EVENTS_KEY = "sx_pending_events";
const $ = (id) => document.getElementById(id);

const state = {
  phase: "precheck", questions: [], answers: {}, current: 0, flagged: new Set(),
  endAt: 0, violations: 0, finished: false, online: navigator.onLine,
  lastInput: performance.now(), inactiveReported: false, proctor: null, screenStream: null,
  checks: {}, photos: {}, heartbeatTimer: null,
};

// network
async function api(name, body, { keepalive = false } = {}) {
  const res = await fetch(CFG.urls[name], {
    method: "POST", credentials: "same-origin", keepalive,
    headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
    body: JSON.stringify(body || {}),
  });
  let data = {};
  try { data = await res.json(); } catch (_) { /* non-JSON */ }
  if (data.submitted) { finish(); throw new Error("submitted"); }
  if (data.superseded) { lockSuperseded(data.error); throw new Error("superseded"); }
  if (data.relogin) { leave("/"); throw new Error("relogin"); }
  if (!res.ok) { const e = new Error(data.error || ("HTTP " + res.status)); e.status = res.status; throw e; }
  return data;
}

async function upload(kind, blob, reason = "") {
  if (!blob || state.finished) return;
  const fd = new FormData();
  fd.append("kind", kind); fd.append("reason", reason); fd.append("image", blob, kind + ".jpg");
  try {
    await fetch(CFG.urls.snapshot, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": CSRF }, body: fd });
  } catch (_) { /* evidence is best effort */ }
}

// incident reporting
const lastReported = {};
let eventQueue = JSON.parse(localStorage.getItem(EVENTS_KEY) || "[]");
let flushTimer = null;

function report(kind, detail = "", { snapshot = false, always = false } = {}) {
  if (state.finished) return;
  const t = Date.now();
  if (!always && lastReported[kind] && t - lastReported[kind] < 3000) return;   // de-duplicate bursts
  lastReported[kind] = t;
  eventQueue.push({ kind, detail: String(detail).slice(0, 280), t });
  localStorage.setItem(EVENTS_KEY, JSON.stringify(eventQueue.slice(-200)));
  if (snapshot) captureEvidence(kind);
  clearTimeout(flushTimer);
  flushTimer = setTimeout(flushEvents, 400);
}

// Report how long an ongoing incident lasted.
function incidentEnd(kind, ms) {
  if (state.finished || state.phase !== "exam" || !(ms >= 0)) return;
  eventQueue.push({ kind: "incident_ended", detail: kind + " " + (ms / 1000).toFixed(1), t: Date.now() });
  localStorage.setItem(EVENTS_KEY, JSON.stringify(eventQueue.slice(-200)));
  clearTimeout(flushTimer);
  flushTimer = setTimeout(flushEvents, 400);
}

let flushing = false;
async function flushEvents() {
  if (flushing || !eventQueue.length || state.phase !== "exam" || !state.online) return;
  flushing = true;
  const batch = eventQueue.slice(0, 25);
  try {
    const data = await api("events", { events: batch });
    eventQueue = eventQueue.slice(batch.length);
    localStorage.setItem(EVENTS_KEY, JSON.stringify(eventQueue));
    if (typeof data.violations === "number") setViolations(data.violations);
    if (data.notice) graceWarning(data.notice);
    if (eventQueue.length) flushTimer = setTimeout(flushEvents, 300);
  } catch (e) { /* stays queued, retried on next heartbeat */ }
  finally { flushing = false; }
}

function captureEvidence(reason) {
  if (state.phase !== "exam") return;
  if (state.proctor) state.proctor.snapshot(reason);
  if (state.screenStream) grabScreen().then((b) => upload("screen", b, reason));
}

function setViolations(n) {
  const before = state.violations;
  state.violations = n;
  if (n > before && state.phase === "exam" && !state.finished && CFG.maxViolations && n < CFG.maxViolations) {
    const left = CFG.maxViolations - n;
    overlay(`Warning ${n} of ${CFG.maxViolations}`,
      `A rule violation was recorded. ${left === 1 ? "One more violation" : left + " more violations"} and your exam will be submitted automatically. ` +
      "Stay on this page in fullscreen, keep your face visible, and do not use shortcuts.",
      "I understand, continue", () => enterFullscreen().then(hideOverlay));
  }
  const chip = $("viol-chip");
  chip.textContent = n + (n === 1 ? " warning" : " warnings") + (CFG.maxViolations ? " / " + CFG.maxViolations : "");
  chip.className = "status-chip" + (n === 0 ? "" : (CFG.maxViolations && n >= CFG.maxViolations - 2 ? " bad" : " warn"));
}

function graceWarning(n) {
  if (state.phase !== "exam" || state.finished) return;
  const last = n.n >= n.of;
  overlay(n.of === 1 ? "Your face is not visible" : `Your face is not visible (warning ${n.n} of ${n.of})`,
    "Keep your face clearly visible to the camera for the whole exam. " +
    (last ? "This warning is not counted, but from now on every time your face is not visible it counts as a violation."
          : `This is not counted yet. After ${n.of} warnings it counts as a violation.`),
    "I understand, continue", () => enterFullscreen().then(hideOverlay));
}

const ID_NAMES = { aadhaar: "Aadhaar card", pan: "PAN card", voter: "Voter ID card" };
const ID_LABELS = { aadhaar: "Aadhaar number (12 digits)", pan: "PAN (10 characters)", voter: "Voter ID / EPIC number" };
const ID_PLACEHOLDERS = { aadhaar: "1234 5678 9012", pan: "ABCPE1234F", voter: "ABC1234567" };
const idType = () => { const r = document.querySelector('input[name="id_type"]:checked'); return r ? r.value : ""; };
const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];
function verhoeffOk(d) { let c = 0; [...d].reverse().forEach((ch, i) => { c = VD[c][VP[i % 8][+ch]]; }); return c === 0; }
// Same checks as iddocs.py on the server.
function idNumberProblem(type, raw) {
  const n = String(raw || "").replace(/[\s-]/g, "").toUpperCase();
  if (!type) return "Choose Aadhaar card, PAN card or Voter ID card.";
  if (!n) return "Type the number printed on your " + ID_NAMES[type] + ".";
  if (type === "aadhaar") {
    if (!/^[2-9]\d{11}$/.test(n)) return "An Aadhaar number has 12 digits and does not start with 0 or 1.";
    if (!verhoeffOk(n)) return "This is not a valid Aadhaar number. Check the digits on your card.";
  } else if (type === "pan") {
    if (!/^[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]$/.test(n)) return "A PAN has 10 characters: 5 letters, 4 digits, 1 letter (like ABCPE1234F).";
  } else if (type === "voter") {
    if (!/^[A-Z]{3}\d{7}$/.test(n)) return "A Voter ID (EPIC) number has 3 letters followed by 7 digits (like ABC1234567).";
  }
  return "";
}
const OUTSIDE_TOOLS_NOTICE = "The use of unapproved outside tools, such as ChatGPT etc., during the interview will result in the disqualification of candidacy.";
const SUSTAIN_MS = 3000;   // ongoing problems become a warning only after more than 3 seconds
// from proctoring.CHEATING_RULES
const CHEATING_WARNINGS = CFG.cheatingRules || [];
const IMPORTANT_TEXT = "Each of the following counts as cheating and gives you a warning. Do not attempt any of them. " +
  (CFG.sustainNote ? CFG.sustainNote + " " : "") +
  "After " + (CFG.maxViolations || 3) + " warnings your paper is submitted automatically and sent to HR.";

let toastTimer;
function toast(msg, info = false) {
  const el = $("toast");
  el.textContent = msg; el.className = "toast" + (info ? " info" : "");
  clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

function overlay(title, text, btnText, onClick, items) {
  $("ov-title").textContent = title; $("ov-text").textContent = text;
  const list = $("ov-list");                       // optional bullet list (plain text only)
  list.textContent = "";
  (items || []).forEach((t) => { const li = document.createElement("li"); li.textContent = t; list.appendChild(li); });
  list.classList.toggle("hidden", !(items && items.length));
  $("overlay").classList.toggle("wide", !!(items && items.length));
  const b = $("ov-btn");
  b.textContent = btnText || ""; b.classList.toggle("hidden", !btnText);
  b.onclick = onClick || null;
  $("overlay").classList.remove("hidden");
}
const hideOverlay = () => $("overlay").classList.add("hidden");

// lockdown
const BLOCK_CTRL = { c: "copy_attempt", x: "cut_attempt", v: "paste_attempt", a: "select_all", p: "print_attempt",
  s: "save_attempt", u: "devtools_shortcut", o: "blocked_shortcut", n: "new_window_attempt", t: "new_window_attempt",
  w: "blocked_shortcut", f: "blocked_shortcut", g: "blocked_shortcut", h: "blocked_shortcut", j: "devtools_shortcut",
  d: "blocked_shortcut", r: "navigation_attempt", l: "navigation_attempt", k: "blocked_shortcut", e: "blocked_shortcut" };

function inEditable(t) { return t && (t.tagName === "TEXTAREA" || (t.tagName === "INPUT" && t.type === "text")); }

function installLockdown() {
  const examActive = () => state.phase === "exam" && !state.finished;

  document.addEventListener("keydown", (e) => {
    if (!examActive()) return;
    const k = (e.key || "").toLowerCase();
    let kind = null;
    if (k === "f12") kind = "devtools_shortcut";
    else if ((e.ctrlKey || e.metaKey) && e.shiftKey && ["i", "j", "c", "k", "m", "delete"].includes(k)) kind = "devtools_shortcut";
    else if ((e.ctrlKey || e.metaKey) && BLOCK_CTRL[k]) kind = BLOCK_CTRL[k];
    else if (k === "f5" || (e.altKey && (k === "arrowleft" || k === "arrowright"))) kind = "navigation_attempt";
    else if (/^f([1-46-9]|1[01])$/.test(k)) kind = "blocked_shortcut";
    else if (k === "meta" || k === "os") kind = "os_key";
    else if (k === "printscreen") kind = "printscreen";
    else if (e.altKey && k !== "alt") kind = "blocked_shortcut";
    else if ((e.ctrlKey || e.metaKey) && (k === "z" || k === "y") && inEditable(e.target)) return;   // undo/redo ok
    else if ((e.ctrlKey || e.metaKey) && k.length === 1 && !inEditable(e.target)) kind = "blocked_shortcut";
    if (kind) {
      e.preventDefault(); e.stopPropagation();
      report(kind, (e.ctrlKey ? "Ctrl+" : "") + (e.metaKey ? "Meta+" : "") + (e.altKey ? "Alt+" : "") + (e.shiftKey ? "Shift+" : "") + e.key,
        { snapshot: kind === "printscreen" || kind === "devtools_shortcut" });
      if (kind !== "os_key") toast("That action is blocked during the exam and has been recorded.");
    }
  }, true);
  document.addEventListener("keyup", (e) => {           // Print Screen fires only on keyup on Windows
    if (examActive() && (e.key || "").toLowerCase() === "printscreen") {
      report("printscreen", "PrintScreen", { snapshot: true });
      if (navigator.clipboard) navigator.clipboard.writeText("").catch(() => {});
      toast("Screenshots are not allowed and have been recorded.");
    }
  }, true);

  for (const [ev, kind] of [["copy", "copy_attempt"], ["cut", "cut_attempt"], ["paste", "paste_attempt"]]) {
    document.addEventListener(ev, (e) => {
      if (!examActive()) return;
      e.preventDefault(); report(kind); toast("Copy and paste are disabled during the exam.");
    }, true);
  }
  document.addEventListener("contextmenu", (e) => { e.preventDefault(); if (examActive()) report("context_menu"); }, true);
  document.addEventListener("selectstart", (e) => { if (examActive() && !inEditable(e.target)) e.preventDefault(); }, true);
  document.addEventListener("dragstart", (e) => { e.preventDefault(); if (examActive()) report("drag_drop"); }, true);
  document.addEventListener("drop", (e) => { e.preventDefault(); if (examActive()) report("drag_drop", "drop"); }, true);
  document.addEventListener("dragover", (e) => e.preventDefault(), true);
  window.addEventListener("beforeprint", () => { if (examActive()) report("print_attempt", "print dialog"); });

  // Tab switches: one warning per switch, nothing more until they're back on the page.
  let awayKind = "", awayAt = 0;
  const leave = (kind, detail) => {
    if (awayKind || !examActive()) return;
    awayKind = kind; awayAt = Date.now();
    report(kind, detail, { snapshot: true, always: true });
  };
  const back = () => {
    if (!awayKind || document.hidden || !document.hasFocus()) return;
    const ms = Date.now() - awayAt, kind = awayKind;
    awayKind = ""; awayAt = 0;
    if (!examActive()) return;
    incidentEnd(kind, ms);
    toast("Leaving the exam page was recorded as a warning (" + Math.round(ms / 1000) + " s away).");
  };
  document.addEventListener("visibilitychange", () => {
    if (!examActive() || state.unloading) return;
    if (document.hidden) leave("tab_hidden", "switched tab / minimised");
    else back();
  });
  window.addEventListener("blur", () => {
    if (!examActive()) return;
    setTimeout(() => {       // a quarter second, so a tab switch is reported as a tab switch
      if (!document.hidden && !document.hasFocus()) leave("window_blur", "focus moved to another window");
    }, 250);
  });
  window.addEventListener("focus", back);

  // Fullscreen
  let fsExitAt = 0, fsReported = false;
  document.addEventListener("fullscreenchange", () => {
    if (!examActive() || !CFG.requireFullscreen) return;
    if (document.fullscreenElement) {
      if (fsExitAt && fsReported) incidentEnd("fullscreen_exit", Date.now() - fsExitAt);
      fsExitAt = 0; fsReported = false;
    } else {
      const at = fsExitAt = Date.now(); fsReported = false;
      setTimeout(() => {
        if (fsExitAt === at && !document.fullscreenElement && examActive()) {
          fsReported = true; report("fullscreen_exit", "out of fullscreen for more than 3 s", { snapshot: true });
        }
      }, SUSTAIN_MS + 100);
      overlay("Return to fullscreen", "You left fullscreen. Go back within 3 seconds or it counts as a warning. The timer is still running.",
        "Return to fullscreen", () => enterFullscreen().then(hideOverlay));
    }
  });

  // Navigation: back button, reload, close, new windows
  history.pushState({ exam: 1 }, "", location.href);
  window.addEventListener("popstate", () => {
    if (examActive()) { history.pushState({ exam: 1 }, "", location.href); report("navigation_attempt", "back button"); }
  });
  window.addEventListener("beforeunload", onBeforeUnload);
  try { window.open = function () { report("new_window_attempt", "window.open"); return null; }; } catch (_) {}
  document.addEventListener("click", (e) => {
    const a = e.target.closest && e.target.closest("a");
    if (a && examActive()) { e.preventDefault(); report("navigation_attempt", "link"); }
  }, true);

  // Network
  window.addEventListener("offline", () => { state.online = false; netChip(); report("offline"); });
  window.addEventListener("online", () => { state.online = true; netChip(); report("online"); syncAll(); });

  // Activity (inactivity detection)
  for (const ev of ["mousemove", "keydown", "mousedown", "wheel", "touchstart"]) {
    document.addEventListener(ev, () => { state.lastInput = performance.now(); state.inactiveReported = false; }, { passive: true, capture: true });
  }

  // Displays
  if (window.screen && "onchange" in window.screen) {
    window.screen.addEventListener("change", () => {
      if (!examActive()) return;
      report("screen_changed", screenInfo());
      if (CFG.blockMultiMonitor && window.screen.isExtended) report("multi_monitor", screenInfo(), { snapshot: true });
    });
  }

  // Duplicate tabs of the same exam
  const bc = "BroadcastChannel" in window ? new BroadcastChannel("secureexam") : null;
  if (bc) {
    bc.onmessage = (m) => {
      if (m.data && m.data.type === "hello" && m.data.id !== INSTANCE && state.phase === "exam") {
        bc.postMessage({ type: "alive", id: INSTANCE });
        lockSuperseded("This exam was opened in another tab. This copy is now locked; continue in the new tab.");
      } else if (m.data && m.data.type === "alive" && m.data.id !== INSTANCE) {
        state.otherTabAlive = true;
      }
    };
    state.bc = bc;
  }
}

function onBeforeUnload(e) {
  if (state.phase !== "exam" || state.finished) return;
  state.unloading = true;                 // closing/reloading is reported once, not also as a tab switch
  setTimeout(() => { state.unloading = false; }, 3000);   // candidate pressed "Stay on page"
  try {
    fetch(CFG.urls.events, { method: "POST", keepalive: true, credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
      body: JSON.stringify({ events: [{ kind: "page_closing", detail: "unload", t: Date.now() }] }) });
  } catch (_) {}
  e.preventDefault(); e.returnValue = "";
}

function screenInfo() {
  const s = window.screen;
  return `${s.width}x${s.height}${s.isExtended ? " extended" : ""}`;
}

async function enterFullscreen() {
  if (!CFG.requireFullscreen || document.fullscreenElement) return;
  try { await document.documentElement.requestFullscreen({ navigationUI: "hide" }); } catch (_) { /* reported via heartbeat */ }
}

function netChip() {
  const c = $("net-chip");
  c.textContent = state.online ? "Online" : "Offline: answers saved on this computer";
  c.className = "status-chip" + (state.online ? "" : " bad");
}

function lockSuperseded(msg) {
  if (state.finished) return;
  state.finished = true; stopAll();
  window.removeEventListener("beforeunload", onBeforeUnload);
  overlay("Exam opened elsewhere", msg || "This exam is open in another tab or window.", "", null);
}

// screen sharing
async function requestScreenShare() {
  try {
    const stream = await navigator.mediaDevices.getDisplayMedia({ video: { displaySurface: "monitor", frameRate: 2 }, audio: false,
      monitorTypeSurfaces: "include", selfBrowserSurface: "include", surfaceSwitching: "exclude" });
    const track = stream.getVideoTracks()[0];
    const surface = track.getSettings().displaySurface;
    if (surface !== "monitor") {                 // only the whole screen is accepted, never a window or tab
      stream.getTracks().forEach((t) => t.stop());
      if (state.phase === "exam") report("screen_not_entire", surface || "unknown");
      return { ok: false, msg: "Only 'Entire screen' is accepted. Press Share screen again and pick the 'Entire screen' tab, not a window or a browser tab." };
    }
    track.addEventListener("ended", () => {
      state.screenStream = null;
      if (state.phase !== "exam") {               // stopped before starting: Start is locked again
        setCheck("screenshare", false, "Screen sharing stopped. Share your entire screen again.");
        return;
      }
      if (!state.finished) {
        const at = state.shareEndedAt = Date.now(); state.shareReported = false;
        setTimeout(() => {
          if (state.shareEndedAt === at && !state.screenStream && state.phase === "exam" && !state.finished) {
            state.shareReported = true; report("screen_share_ended", "not shared for more than 3 s", { snapshot: true });
          }
        }, SUSTAIN_MS + 100);
        overlay("Screen sharing stopped", "Screen sharing is required for this exam. Share your entire screen again within 3 seconds or it counts as a warning.", "Share entire screen again",
          async () => { const r = await requestScreenShare(); if (r.ok) hideOverlay(); else toast(r.msg); });
      }
    });
    const v = document.createElement("video");
    v.muted = true; v.playsInline = true; v.srcObject = stream; await v.play().catch(() => {});
    state.screenVideo = v; state.screenStream = stream;
    if (state.shareEndedAt && state.shareReported) incidentEnd("screen_share_ended", Date.now() - state.shareEndedAt);
    state.shareEndedAt = 0; state.shareReported = false;
    return { ok: true };
  } catch (e) {
    if (state.phase === "exam") report("screen_share_denied", e.name || "");
    return { ok: false, msg: "Screen sharing was refused. It is required for this exam." };
  }
}

async function grabScreen() {
  const v = state.screenVideo;
  if (!v || !v.videoWidth) return null;
  const scale = Math.min(1, 1280 / v.videoWidth);
  const c = document.createElement("canvas");
  c.width = Math.round(v.videoWidth * scale); c.height = Math.round(v.videoHeight * scale);
  c.getContext("2d").drawImage(v, 0, 0, c.width, c.height);
  for (const q of [0.6, 0.45, 0.3]) {
    const b = await new Promise((r) => c.toBlob(r, "image/jpeg", q));
    if (b && b.size < 590000) return b;
  }
  return null;
}

// pre-exam checks
function setCheck(name, ok, msg) {
  const li = document.querySelector(`[data-check="${name}"]`);
  if (!li) return;
  const s = li.querySelector(".state");
  s.textContent = ok === null ? "…" : ok ? "✓" : "✗";
  s.className = "state " + (ok === null ? "wait" : ok ? "ok" : "bad");
  state.checks[name] = ok;
  if (msg && ok === false) $("check-msg").textContent = msg;
  updateStartButton();
}

function updateStartButton() {
  const need = ["browser", "screens"];
  if (CFG.requireWebcam) need.push("camera", "face");
  if (CFG.requireMicrophone) need.push("mic");
  if (CFG.requireScreenShare) need.push("screenshare");
  const checksOk = need.every((n) => state.checks[n] === true);
  const photosOk = !CFG.requireWebcam || (state.photos.reference && state.photos.id_card && state.idCheck && idType()
    && !idNumberProblem(idType(), $("id-number").value));
  $("btn-start").disabled = !(checksOk && photosOk && $("consent").checked);
}

async function runChecks() {
  $("check-msg").textContent = "";
  const ua = navigator.userAgent;
  // Chrome or Edge on a computer: the only browsers where every anti-cheating check works
  // (second-monitor detection, whole-screen sharing, fullscreen lock).
  const okBrowser = !!(window.fetch && window.crypto && document.documentElement.requestFullscreen && navigator.mediaDevices
    && navigator.mediaDevices.getDisplayMedia && window.screen && "isExtended" in window.screen)
    && /Chrome\/|Edg\//.test(ua) && !/Mobi|Android|iPhone|iPad|OPR\//i.test(ua);
  setCheck("browser", okBrowser, "Use Google Chrome or Microsoft Edge on a laptop or desktop computer.");
  const extended = !!(window.screen && window.screen.isExtended);
  setCheck("screens", !(CFG.blockMultiMonitor && extended), "Disconnect extra monitors (or set them to 'Show only on 1'), then run checks again.");

  if (CFG.requireWebcam || CFG.requireMicrophone) {
    if (!state.proctor) {
      setCheck("camera", null); setCheck("face", null);
      state.proctor = await startProctor({
        video: CFG.requireWebcam, audio: CFG.requireMicrophone, vendor: CFG.vendor,
        videoEls: [$("precheck-video"), $("exam-video")],
        report: (k, d, o) => report(k, d, o),
        ended: (k, ms) => incidentEnd(k, ms),
        upload: (kind, blob, reason) => upload(kind, blob, reason),
        isExam: () => state.phase === "exam" && !state.finished,
        onStatus: (txt, bad) => { const s = $("cam-status"); s.textContent = txt; s.style.background = bad ? "rgba(180,35,24,.85)" : ""; },
      });
    }
    const p = state.proctor;
    if (CFG.requireWebcam) {
      setCheck("camera", p.cameraOk, p.cameraError || "Allow camera access in the browser's address bar, then run checks again.");
      if (p.virtualCamera) setCheck("camera", false, "Virtual camera software is not allowed. Select your real webcam.");
      if (p.cameraOk) {
        const n = await p.countFacesNow();
        setCheck("face", n === 1 || n === -1,
          n === 0 ? "We can't see your face. Sit in front of the camera with good light." : "Only you may be visible to the camera.");
      }
    }
    if (CFG.requireMicrophone) setCheck("mic", p.micOk, "Allow microphone access, then run checks again.");
  }
  if (CFG.requireScreenShare && state.checks.screenshare !== true) setCheck("screenshare", null);
}

function photoMsg(text, bad) { const m = $("photo-msg"); m.textContent = text; m.style.color = bad ? "#b42318" : ""; }

function snapPhoto(kind) {
  if (kind === "id_card" && !idType()) {
    photoMsg("First choose which ID document you are showing: Aadhaar card, PAN card or Voter ID card.", true);
    $("id-type-group").scrollIntoView({ block: "center" }); return;
  }
  const canvas = kind === "reference" ? $("ref-canvas") : $("id-canvas");
  const video = $("precheck-video");
  if (!video.videoWidth) {
    photoMsg("The camera is not ready yet. Allow camera access (see 1. System check), wait a moment and try again.", true);
    return;
  }
  const ctx = canvas.getContext("2d");
  ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
  // Refuse a black, covered or blank picture.
  const px = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
  let sum = 0, sq = 0, n = 0;
  for (let i = 0; i < px.length; i += 16) { const y = 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]; sum += y; sq += y * y; n++; }
  const mean = sum / n, sd = Math.sqrt(Math.max(0, sq / n - mean * mean));
  if (mean < 35 || sd < 12) {
    ctx.clearRect(0, 0, canvas.width, canvas.height); state.photos[kind] = null; updateStartButton();
    photoMsg("That photo is too dark or blank. Turn on a light, uncover the camera and try again.", true); return;
  }
  canvas.toBlob((b) => { state.photos[kind] = b; updateStartButton(); }, "image/jpeg", 0.85);
  $("btn-ref").textContent = "Retake face photo ✓";
  photoMsg("Face photo taken. Now choose your ID card and upload a photo of it.", false);
}

// ID card reading (runs in the browser)
// Tesseract runs locally; the photo must look like the chosen document.
let ocrWorker = null;
async function ocr(canvas) {
  if (!ocrWorker) {
    const T = await import(CFG.ocr + "tesseract.esm.min.js");
    const createWorker = T.createWorker || (T.default && T.default.createWorker);
    ocrWorker = await createWorker("eng", 1, {
      workerPath: CFG.ocr + "worker.min.js", corePath: CFG.ocr, langPath: CFG.ocr.replace(/\/$/, ""),
      workerBlobURL: false, gzip: true, cacheMethod: "none",
    });
  }
  const { data } = await ocrWorker.recognize(canvas);
  return data.text || "";
}

const ID_SIGNS = {
  aadhaar: [/AADHA+R/, /UNIQUE\s*IDENTIFICATION/, /\bUIDAI\b/, /GOVERNMENT\s*OF\s*INDIA/, /\bVID\b/, /\b[2-9]\d{3}\s\d{4}\s\d{4}\b/],
  pan: [/INCOME\s*TAX/, /PERMANENT\s*ACCOUNT/, /ACCOUNT\s*NUMBER/, /\b[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z]\b/],
  voter: [/ELECTION\s*COMMISSION/, /ELECTOR/, /\bEPIC\b/, /IDENTITY\s*CARD/, /\b[A-Z]{3}\d{7}\b/],
};
// Which document the text looks like: {type, score} for the best match ("" when nothing matches).
function detectIdType(text, typedNumber) {
  const t = text.toUpperCase().replace(/[|]/g, "I");
  const squashed = t.replace(/[^A-Z0-9]/g, "");
  const scores = {};
  for (const [k, signs] of Object.entries(ID_SIGNS)) scores[k] = signs.filter((re) => re.test(t)).length;
  const num = String(typedNumber || "").replace(/[\s-]/g, "").toUpperCase();
  if (num.length >= 8 && squashed.includes(num)) scores[idType()] += 2;      // the typed number is on the card
  const best = Object.entries(scores).sort((a, b) => b[1] - a[1])[0];
  return best[1] > 0 ? { type: best[0], score: best[1], scores } : { type: "", score: 0, scores };
}

function wrongIdPopup(chosen, found) {
  const name = ID_NAMES[chosen];
  const text = found
    ? `This picture looks like ${found === "aadhaar" ? "an" : "a"} ${ID_NAMES[found]}, but you chose ${name}. Please upload a photo of your ${name}, or choose ${ID_NAMES[found]} above if that is the card you want to use.`
    : `We could not recognise ${chosen === "aadhaar" ? "an" : "a"} ${name} in this picture. Only an Aadhaar card, PAN card or Voter ID card is accepted. Please upload a clear photo of your ${name}, with the whole card visible and the text readable.`;
  overlay("Upload your " + name, text, "Upload " + name + " photo", () => { hideOverlay(); pickIdFile(); });
  const later = document.createElement("button");
  later.type = "button"; later.className = "btn secondary"; later.textContent = "Close";
  later.addEventListener("click", () => { hideOverlay(); later.remove(); });
  $("ov-btn").after(later);
  $("ov-btn").addEventListener("click", () => later.remove(), { once: true });
}

function pickIdFile() {
  if (!idType()) {
    photoMsg("First choose which ID card you are uploading: Aadhaar card, PAN card or Voter ID card.", true);
    $("id-type-group").scrollIntoView({ block: "center" }); return;
  }
  $("id-file").value = ""; $("id-file").click();
}

async function loadIdFile() {
  const f = $("id-file").files[0];
  if (!f) return;
  const type = idType(), name = ID_NAMES[type];
  if (!/^image\/(jpeg|png|webp)$/.test(f.type)) { photoMsg("Upload a picture file (JPG or PNG) of your " + name + ".", true); return; }
  if (f.size > 15 * 1024 * 1024) { photoMsg("That file is too large. Use a picture under 15 MB.", true); return; }
  let img;
  try { img = await createImageBitmap(f); } catch (e) { photoMsg("That file could not be opened as a picture. Try another JPG or PNG.", true); return; }
  if (img.width < 400 || img.height < 250) {
    photoMsg("That picture is too small to read. Upload a clearer photo of your " + name + " (at least 400 × 250 pixels).", true); return;
  }
  // Shrink to at most 1400 px wide and re-save as JPEG (the server only keeps JPEG pictures).
  const scale = Math.min(1, 1400 / Math.max(img.width, img.height));
  const c = document.createElement("canvas");
  c.width = Math.round(img.width * scale); c.height = Math.round(img.height * scale);
  const ctx = c.getContext("2d"); ctx.fillStyle = "#fff"; ctx.fillRect(0, 0, c.width, c.height);
  ctx.drawImage(img, 0, 0, c.width, c.height);
  const px = ctx.getImageData(0, 0, c.width, c.height).data;
  let sum = 0, sq = 0, n = 0;
  for (let i = 0; i < px.length; i += 64) { const y = 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]; sum += y; sq += y * y; n++; }
  const sd = Math.sqrt(Math.max(0, sq / n - (sum / n) ** 2));
  if (sd < 12) { photoMsg("That picture looks blank. Upload a clear photo of your " + name + ".", true); return; }
  state.photos.id_card = null; state.idCheck = false; updateStartButton();
  $("btn-id").disabled = true; photoMsg("Checking that this is your " + name + "… (a few seconds)", false);
  let found;
  try {
    found = detectIdType(await ocr(c), $("id-number").value);
  } catch (e) {
    $("btn-id").disabled = false;
    photoMsg("Could not check the card picture on this computer. Refresh the page and try again.", true); return;
  }
  $("btn-id").disabled = false;
  if (found.type !== type) {
    photoMsg("Rejected: this is not a " + name + ". Upload a photo of your " + name + ".", true);
    $("btn-id").textContent = "Upload " + name + " photo";
    wrongIdPopup(type, found.type);
    return;
  }
  state.idCheck = true;
  let blob = null;
  for (const q of [0.85, 0.7, 0.55, 0.4]) {
    blob = await new Promise((r) => c.toBlob(r, "image/jpeg", q));
    if (blob && blob.size <= 590000) break;
  }
  if (!blob || blob.size > 590000) { photoMsg("That picture is too large. Try a smaller photo of your " + name + ".", true); return; }
  const prev = $("id-canvas"), pctx = prev.getContext("2d");
  pctx.fillStyle = "#111"; pctx.fillRect(0, 0, prev.width, prev.height);
  const s2 = Math.min(prev.width / c.width, prev.height / c.height);
  pctx.drawImage(c, (prev.width - c.width * s2) / 2, (prev.height - c.height * s2) / 2, c.width * s2, c.height * s2);
  state.photos.id_card = blob; updateStartButton();
  $("btn-id").textContent = "Change " + name + " photo ✓";
  photoMsg(name + " photo uploaded (" + f.name + ").", false);
}

async function startExam() {
  $("btn-start").disabled = true;
  await enterFullscreen();
  if (CFG.requireFullscreen && !document.fullscreenElement) {
    toast("Fullscreen is required. Allow it and press Start again."); $("btn-start").disabled = false; return;
  }
  try {
    const data = await fetch(CFG.urls.start, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": CSRF },
      body: JSON.stringify({ consent: true, instance: INSTANCE, client_time: Date.now(), checks: {
        screen: screenInfo(), camera: state.proctor ? state.proctor.cameraLabel : "", ua: navigator.userAgent.slice(0, 120),
        cores: navigator.hardwareConcurrency || 0, tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
        id_document: idType(), id_verified: !!state.idCheck, id_number: $("id-number").value.replace(/[\s-]/g, "").toUpperCase(),
        passed: Object.assign({}, state.checks, { fullscreen: !!document.fullscreenElement }) } }),
    }).then(async (r) => { const d = await r.json(); if (!r.ok && !d.already_started) throw new Error(d.error); return d; });
    if (data.already_started) { location.reload(); return; }
    beginExam(data);
    if (state.photos.reference) upload("reference", state.photos.reference, "start");
    if (state.photos.id_card) upload("id_card", state.photos.id_card, "id:" + idType());
  } catch (e) {
    toast(e.message || "Could not start. Check your connection and try again.");
    $("btn-start").disabled = false;
  }
}

// exam UI
function beginExam(data) {
  state.phase = "exam";
  state.questions = data.questions;
  state.answers = data.answers || {};
  // Merge answers saved offline that never reached the server.
  const pending = JSON.parse(localStorage.getItem(PENDING_KEY) || "{}");
  for (const [qid, v] of Object.entries(pending)) state.answers[qid] = v.response;
  state.endAt = performance.now() + data.remaining * 1000;   // monotonic clock: immune to clock changes
  setViolations(data.violations || 0);
  $("precheck").classList.add("hidden");
  $("exam").classList.remove("hidden"); renderPalette(); renderQuestion(0); netChip();
  if (state.proctor) state.proctor.examStarted();
  tick(); setInterval(tick, 500);
  heartbeat(); state.heartbeatTimer = setInterval(heartbeat, CFG.heartbeatSeconds * 1000);
  // screen capture for the live monitor
  const screenShot = () => { if (state.screenStream && state.phase === "exam") grabScreen().then((b) => upload("screen", b, "periodic")); };
  setTimeout(screenShot, 5000); setInterval(screenShot, 30000);
  syncAll();
  eventQueue.push({ kind: "page_loaded", detail: screenInfo(), t: Date.now() });
  flushEvents();
}

function isAnswered(qid) {
  const a = state.answers[String(qid)];
  return Array.isArray(a) ? a.length > 0 : typeof a === "string" && a.trim().length > 0;
}

function renderPalette() {
  // Build the buttons once; rebuilding during a click (text answer blur) swallows the click.
  const p = $("palette");
  if (p.children.length !== state.questions.length) {
    p.textContent = "";
    state.questions.forEach((q, i) => {
      const b = document.createElement("button");
      b.type = "button"; b.textContent = String(i + 1); if (q.section) b.title = q.section;
      if (q.section && (i === 0 || state.questions[i - 1].section !== q.section)) b.dataset.sectionStart = "1";
      b.addEventListener("click", () => renderQuestion(i));
      p.appendChild(b);
    });
  }
  state.questions.forEach((q, i) => {
    p.children[i].className = (isAnswered(q.id) ? "answered " : "") + (i === state.current ? "current " : "") +
      (state.flagged.has(q.id) ? "flagged" : "");
  });
}

function renderQuestion(i) {
  state.current = Math.max(0, Math.min(i, state.questions.length - 1));
  const q = state.questions[state.current];
  const panel = $("qpanel"); panel.textContent = "";
  if (!q) { panel.textContent = "No questions."; return; }
  const num = document.createElement("div"); num.className = "qnum";
  if (q.section) {
    const sec = document.createElement("div"); sec.className = "qsec"; sec.textContent = "Section: " + q.section;
    panel.append(sec);
  }
  num.textContent = `Question ${state.current + 1} of ${state.questions.length} · ${q.marks} mark${q.marks === 1 ? "" : "s"}` +
    (q.type === "multiple" ? " · choose all that apply" : "");
  const prompt = document.createElement("div"); prompt.className = "qprompt"; prompt.textContent = q.prompt;
  panel.append(num, prompt);
  const saved = state.answers[String(q.id)];
  if (q.type === "text") {
    const ta = document.createElement("textarea");
    ta.maxLength = 5000; ta.rows = 10; ta.spellcheck = false; ta.autocomplete = "off";
    ta.setAttribute("autocorrect", "off"); ta.setAttribute("autocapitalize", "off");
    ta.value = typeof saved === "string" ? saved : "";
    let lastLen = ta.value.length, timer;
    ta.addEventListener("input", (e) => {
      if (e.inputType && /insertFrom(Paste|Drop)/.test(e.inputType)) report("paste_attempt", "into answer");
      if (ta.value.length - lastLen > 40) report("text_injection", `+${ta.value.length - lastLen} chars at once`);   // automation / dictation tools
      lastLen = ta.value.length;
      clearTimeout(timer); timer = setTimeout(() => saveAnswer(q.id, ta.value), 700);
    });
    ta.addEventListener("blur", () => { clearTimeout(timer); saveAnswer(q.id, ta.value); });
    panel.appendChild(ta);
    const hint = document.createElement("div"); hint.className = "hint"; hint.textContent = "Saved automatically.";
    panel.appendChild(hint);
  } else {
    const chosen = new Set(Array.isArray(saved) ? saved : []);
    q.options.forEach((o) => {
      const label = document.createElement("label"); label.className = "choice" + (chosen.has(o.id) ? " selected" : "");
      const input = document.createElement("input");
      input.type = q.type === "single" ? "radio" : "checkbox"; input.name = "q" + q.id; input.checked = chosen.has(o.id);
      input.addEventListener("change", () => {
        let resp;
        if (q.type === "single") resp = [o.id];
        else {
          const cur = new Set(Array.isArray(state.answers[String(q.id)]) ? state.answers[String(q.id)] : []);
          input.checked ? cur.add(o.id) : cur.delete(o.id); resp = [...cur];
        }
        saveAnswer(q.id, resp); renderQuestion(state.current);
      });
      const span = document.createElement("span"); span.textContent = o.text;
      label.append(input, span); panel.appendChild(label);
    });
    if (q.type === "single" && chosen.size) {
      const clr = document.createElement("button"); clr.type = "button"; clr.className = "btn small secondary"; clr.textContent = "Clear answer";
      clr.addEventListener("click", () => { saveAnswer(q.id, []); renderQuestion(state.current); });
      panel.appendChild(clr);
    }
  }
  const nav = document.createElement("div"); nav.className = "qnav";
  const prev = document.createElement("button"); prev.type = "button"; prev.className = "btn secondary"; prev.textContent = "← Previous";
  prev.disabled = state.current === 0; prev.addEventListener("click", () => renderQuestion(state.current - 1));
  const flag = document.createElement("button"); flag.type = "button"; flag.className = "btn secondary";
  flag.textContent = state.flagged.has(q.id) ? "Unmark review" : "Mark for review";
  flag.addEventListener("click", () => { state.flagged.has(q.id) ? state.flagged.delete(q.id) : state.flagged.add(q.id); renderQuestion(state.current); });
  const next = document.createElement("button"); next.type = "button"; next.className = "btn"; next.textContent = "Next →";
  next.disabled = state.current === state.questions.length - 1; next.addEventListener("click", () => renderQuestion(state.current + 1));
  nav.append(prev, flag, next); panel.appendChild(nav);
  renderPalette();
}

// saving (offline-safe)
function saveAnswer(qid, response) {
  state.answers[String(qid)] = response;
  const pending = JSON.parse(localStorage.getItem(PENDING_KEY) || "{}");
  pending[String(qid)] = { response, t: Date.now() };
  localStorage.setItem(PENDING_KEY, JSON.stringify(pending));
  renderPalette();
  syncAll();
}

let syncing = false;
async function syncAll() {
  if (syncing || state.phase !== "exam" || state.finished) return;
  syncing = true;
  try {
    const pending = JSON.parse(localStorage.getItem(PENDING_KEY) || "{}");
    const keys = Object.keys(pending);
    if (keys.length) $("save-state").textContent = "Saving…";
    for (const qid of keys) {
      if (!state.online) break;
      const item = pending[qid];
      try {
        await api("answer", { question_id: Number(qid), response: item.response });
        const now = JSON.parse(localStorage.getItem(PENDING_KEY) || "{}");
        if (now[qid] && now[qid].t === item.t) { delete now[qid]; localStorage.setItem(PENDING_KEY, JSON.stringify(now)); }
      } catch (e) {
        if (e.status === 400 || e.status === 404) {               // rejected answer: drop it, don't retry forever
          const now = JSON.parse(localStorage.getItem(PENDING_KEY) || "{}"); delete now[qid];
          localStorage.setItem(PENDING_KEY, JSON.stringify(now)); toast(e.message);
        } else break;
      }
    }
    const left = Object.keys(JSON.parse(localStorage.getItem(PENDING_KEY) || "{}")).length;
    $("save-state").textContent = left ? `${left} answer(s) waiting for connection` : "All answers saved";
  } finally { syncing = false; }
  flushEvents();
}

// timer & heartbeat
function tick() {
  if (state.finished) return;
  const left = Math.max(0, Math.round((state.endAt - performance.now()) / 1000));
  const h = Math.floor(left / 3600), m = Math.floor((left % 3600) / 60), s = left % 60;
  const t = $("timer");
  t.textContent = (h ? h + ":" + String(m).padStart(2, "0") : m) + ":" + String(s).padStart(2, "0");
  t.classList.toggle("low", left <= 300);
  if (left === 300 && !state.warned5) { state.warned5 = true; toast("5 minutes left.", true); }
  if (left === 0 && !state.timeUp) {
    state.timeUp = true;
    overlay("Time is up", "Submitting your answers…", "", null);
    syncAll().finally(() => heartbeat());
    setTimeout(() => heartbeat(), 4000);
  }
  if (performance.now() - state.lastInput > 5 * 60 * 1000 && !state.inactiveReported) {
    state.inactiveReported = true; report("inactivity", "no mouse or keyboard for 5 minutes", { snapshot: true });
  }
}

async function heartbeat() {
  if (state.finished || state.phase !== "exam") return;
  const status = {
    visible: !document.hidden, focused: document.hasFocus(),
    fullscreen: CFG.requireFullscreen ? !!document.fullscreenElement : null,
    extended: !!(window.screen && window.screen.isExtended),
    camera: CFG.requireWebcam ? !!(state.proctor && state.proctor.cameraLive()) : null,
    screen: CFG.requireScreenShare ? !!state.screenStream : null,
    question: state.current + 1,
  };
  if (CFG.blockMultiMonitor && status.extended) report("multi_monitor", screenInfo(), { snapshot: true });
  try {
    const d = await api("heartbeat", { instance: INSTANCE, client_time: Date.now(), status });
    if (typeof d.remaining === "number") state.endAt = performance.now() + d.remaining * 1000;
    if (typeof d.violations === "number") setViolations(d.violations);
    if (!state.online) { state.online = true; netChip(); }
    syncAll();
  } catch (e) {
    if (e.message === "Failed to fetch" || e instanceof TypeError) { state.online = false; netChip(); }
  }
}

function stopAll() {
  clearInterval(state.heartbeatTimer);
  if (state.proctor) state.proctor.stop();
  if (state.screenStream) state.screenStream.getTracks().forEach((t) => t.stop());
}

function finish() {
  if (state.finished && state.leaving) return;
  state.finished = true; state.leaving = true; stopAll();
  localStorage.removeItem(PENDING_KEY); localStorage.removeItem(EVENTS_KEY);
  window.removeEventListener("beforeunload", onBeforeUnload);
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  location.replace(CFG.doneUrl);
}

function leave(url) {
  state.finished = true; stopAll();
  window.removeEventListener("beforeunload", onBeforeUnload);
  location.replace(url);
}

async function submitExam() {
  const unanswered = state.questions.filter((q) => !isAnswered(q.id)).length;
  overlay("Submit your exam?", unanswered ? `${unanswered} question(s) are not answered. You cannot change answers after submitting.`
    : "You cannot change answers after submitting.", "Yes, submit now", async () => {
    $("ov-btn").disabled = true;
    await syncAll();
    const left = Object.keys(JSON.parse(localStorage.getItem(PENDING_KEY) || "{}")).length;
    if (left) { $("ov-btn").disabled = false; $("ov-text").textContent = "Some answers are not saved yet (no connection). Wait until you are online, then try again."; return; }
    try { await api("submit", { confirm: true }); } catch (e) { if (e.message !== "submitted") { $("ov-btn").disabled = false; toast(e.message); } }
  });
  const cancel = document.createElement("button");
  cancel.type = "button"; cancel.className = "btn secondary"; cancel.textContent = "Keep working";
  cancel.addEventListener("click", () => { hideOverlay(); cancel.remove(); });
  $("ov-btn").after(cancel);
}

// boot
async function resume() {
  // Exam already started (reload, crash, power loss): re-enter securely.
  overlay("Continue your exam", "Your exam is in progress and the timer kept running. Your saved answers are kept.",
    "Continue in fullscreen", async () => {
      await enterFullscreen();
      if (CFG.requireScreenShare && !state.screenStream) {
        const r = await requestScreenShare(); if (!r.ok) { toast(r.msg); return; }
      }
      if ((CFG.requireWebcam || CFG.requireMicrophone) && !state.proctor) await runChecks();
      if (state.bc) { state.bc.postMessage({ type: "hello", id: INSTANCE }); await new Promise((r) => setTimeout(r, 300)); }
      try {
        const data = await api("state", { instance: INSTANCE, client_time: Date.now(), other_tab_alive: !!state.otherTabAlive });
        hideOverlay(); beginExam(data);
      } catch (e) { if (!["submitted", "superseded", "relogin"].includes(e.message)) toast(e.message); }
    });
}

installLockdown();
if (CFG.started) {
  resume();
} else {
  $("btn-recheck").addEventListener("click", runChecks);
  $("consent").addEventListener("change", updateStartButton);
  $("btn-ref").addEventListener("click", () => snapPhoto("reference"));
  $("btn-id").addEventListener("click", pickIdFile);
  $("id-file").addEventListener("change", loadIdFile);
  document.querySelectorAll('input[name="id_type"]').forEach((r) => r.addEventListener("change", () => {
    const v = idType();
    state.photos.id_card = null; state.idCheck = false;                // a new document type needs a new photo
    $("id-canvas").getContext("2d").clearRect(0, 0, 320, 240);
    $("btn-id").textContent = "Upload " + ID_NAMES[v] + " photo";
    $("id-number-row").classList.remove("hidden");
    $("id-number-label").textContent = ID_LABELS[v];
    $("id-number").placeholder = ID_PLACEHOLDERS[v];
    $("id-number").dispatchEvent(new Event("input"));
    photoMsg("", false);
    updateStartButton();
  }));
  $("id-number").addEventListener("input", () => {
    const el = $("id-number"), problem = idNumberProblem(idType(), el.value), msg = $("id-number-msg");
    el.classList.toggle("bad", !!problem && el.value.length > 0); el.classList.toggle("good", !problem);
    msg.textContent = problem && el.value.length > 0 ? problem
      : (problem ? "Only the last 4 characters are kept; HR never sees your full number." : "✓ Looks right. Only the last 4 characters are kept.");
    msg.style.color = problem && el.value.length > 0 ? "#b42318" : "";
    updateStartButton();
  });
  $("btn-start").addEventListener("click", startExam);
  $("btn-share").addEventListener("click", async () => {
    const r = await requestScreenShare(); setCheck("screenshare", r.ok, r.msg);
  });
  runChecks();
  overlay("Important", IMPORTANT_TEXT, "I understand", () => { hideOverlay(); },
    [OUTSIDE_TOOLS_NOTICE, ...CHEATING_WARNINGS]);
}
$("btn-submit").addEventListener("click", submitExam);
