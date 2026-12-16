// Webcam and microphone monitoring that runs entirely in the candidate's browser.
// Face detection: MediaPipe BlazeFace (served from this site, ~15 MB once, ~3-5 ms per frame).
// Only incidents and occasional snapshots are uploaded; no video or audio is streamed or stored.

const VIRTUAL_CAM = /virtual|obs|manycam|snap camera|xsplit|droidcam|epoccam|ndi|camtwist|vcam|iriun|splitcam|youcam|e2esoft|avatarify/i;
const ANALYSE_MS = 1000;        // 1 frame per second is plenty for presence detection
const SUSTAIN = 4;              // checks in a row (> 3 s) before something counts
const PERIODIC_SNAPSHOT_MS = 30000;

export async function startProctor(opts) {
  const p = {
    cameraOk: false, micOk: false, cameraError: "", cameraLabel: "", virtualCamera: false,
    stream: null, detector: null, timers: [], stopped: false,
  };
  const status = (t, bad) => opts.onStatus && opts.onStatus(t, bad);

  // devices
  try {
    p.stream = await navigator.mediaDevices.getUserMedia({
      video: opts.video ? { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 15, max: 30 } } : false,
      audio: opts.audio ? { echoCancellation: false, noiseSuppression: false, autoGainControl: false } : false,
    });
  } catch (e) {
    p.cameraError = e.name === "NotAllowedError" ? "Camera/microphone permission was blocked. Click the camera icon in the address bar, allow it, then run checks again."
      : e.name === "NotFoundError" ? "No webcam or microphone was found." : "The camera is in use by another program. Close it and try again.";
    if (opts.isExam()) opts.report(opts.video ? "camera_denied" : "mic_denied", e.name);
  }
  const vt = p.stream && p.stream.getVideoTracks()[0];
  const at = p.stream && p.stream.getAudioTracks()[0];
  if (vt) {
    p.cameraOk = true; p.cameraLabel = vt.label || "";
    p.virtualCamera = VIRTUAL_CAM.test(p.cameraLabel);
    vt.addEventListener("ended", () => { p.cameraOk = false; status("Camera stopped", true); if (opts.isExam()) opts.report("camera_ended", p.cameraLabel); });
    vt.addEventListener("mute", () => { if (opts.isExam()) opts.report("camera_ended", "track muted"); });
    opts.videoEls.forEach((v) => { v.srcObject = p.stream; v.play().catch(() => {}); });
  }
  if (at) {
    p.micOk = true;
    at.addEventListener("ended", () => { p.micOk = false; if (opts.isExam()) opts.report("mic_ended", at.label); });
  }
  const video = opts.videoEls[0];

  // Device changes: unplugged/added cameras or microphones, virtual camera installed mid-exam.
  if (navigator.mediaDevices && "ondevicechange" in navigator.mediaDevices) {
    navigator.mediaDevices.addEventListener("devicechange", async () => {
      if (!opts.isExam()) return;
      const list = await navigator.mediaDevices.enumerateDevices().catch(() => []);
      const names = list.filter((d) => d.kind !== "audiooutput").map((d) => d.label || d.kind).join(", ");
      opts.report("device_changed", names.slice(0, 250));
      if (list.some((d) => d.kind === "videoinput" && VIRTUAL_CAM.test(d.label))) opts.report("virtual_camera", names.slice(0, 250), { snapshot: true });
    });
  }

  // face detector
  if (vt) {
    try {
      const vision = await import(opts.vendor + "vision_bundle.mjs");
      const fileset = await vision.FilesetResolver.forVisionTasks(opts.vendor + "wasm");
      p.detector = await vision.FaceDetector.createFromOptions(fileset, {
        baseOptions: { modelAssetPath: opts.vendor + "blaze_face_short_range.tflite", delegate: "CPU" },
        runningMode: "VIDEO", minDetectionConfidence: 0.55,
      });
    } catch (e) {
      p.detector = null;
      console.warn("Face detector unavailable", e);
    }
  }

  const small = document.createElement("canvas"); small.width = 32; small.height = 24;
  const sctx = small.getContext("2d", { willReadFrequently: true });
  let lastTs = -1;
  function detect() {
    if (!p.detector || !video.videoWidth) return null;
    let ts = performance.now(); if (ts <= lastTs) ts = lastTs + 1; lastTs = ts;
    try { return p.detector.detectForVideo(video, ts).detections || []; } catch (_) { return null; }
  }
  p.countFacesNow = async () => {
    for (let i = 0; i < 20 && !video.videoWidth; i++) await new Promise((r) => setTimeout(r, 150));
    if (!p.detector) return -1;
    let best = 0;
    for (let i = 0; i < 3; i++) { const d = detect(); if (d) best = Math.max(best, d.length); await new Promise((r) => setTimeout(r, 200)); }
    console.info("[proctor] faces in camera:", best);
    return best;
  };
  p.cameraLive = () => !!(vt && vt.readyState === "live" && !vt.muted);

  // snapshots
  const snapCanvas = document.createElement("canvas"); snapCanvas.width = 480; snapCanvas.height = 360;
  let lastIncidentSnap = 0;
  p.snapshot = (reason) => {
    if (!vt || !video.videoWidth || p.stopped) return;
    const now = Date.now();
    if (reason !== "periodic" && now - lastIncidentSnap < 15000) return;   // at most one incident photo per 15 s
    if (reason !== "periodic") lastIncidentSnap = now;
    snapCanvas.getContext("2d").drawImage(video, 0, 0, snapCanvas.width, snapCanvas.height);
    snapCanvas.toBlob((b) => opts.upload("webcam", b, reason), "image/jpeg", 0.7);
  };

  // analysis loop (exam only)
  const run = { absent: 0, multi: 0, away: 0, dark: 0, awayDir: "" };
  // kind -> start time of conditions still going on
  const ongoing = {};
  const begin = (kind, secondsAgo) => { ongoing[kind] = Date.now() - secondsAgo * 1000; };
  const finish = (kind) => {
    if (ongoing[kind] && opts.ended) opts.ended(kind, Date.now() - ongoing[kind]);
    delete ongoing[kind];
  };
  function analyse() {
    if (!opts.isExam() || p.stopped || !vt) return;
    if (!p.cameraLive()) { status("Camera off", true); return; }
    // brightness / covered lens
    sctx.drawImage(video, 0, 0, 32, 24);
    const px = sctx.getImageData(0, 0, 32, 24).data;
    let sum = 0, sumSq = 0;
    for (let i = 0; i < px.length; i += 4) { const l = 0.299 * px[i] + 0.587 * px[i + 1] + 0.114 * px[i + 2]; sum += l; sumSq += l * l; }
    const n = px.length / 4, mean = sum / n, sd = Math.sqrt(Math.max(0, sumSq / n - mean * mean));
    run.dark = (mean < 28 || sd < 6) ? run.dark + 1 : 0;
    if (run.dark === SUSTAIN) { begin("camera_dark", SUSTAIN); opts.report("camera_dark", `brightness ${mean.toFixed(0)}, contrast ${sd.toFixed(0)}`, { snapshot: true }); }
    if (run.dark === 0) finish("camera_dark");

    const dets = detect();
    if (dets === null) { status(p.detector ? "Camera" : "Camera (basic)", false); return; }
    const faces = dets.length;
    run.absent = faces === 0 ? run.absent + 1 : 0;
    run.multi = faces > 1 ? run.multi + 1 : 0;
    if (run.absent === SUSTAIN) { begin("face_absent", SUSTAIN); opts.report("face_absent", "no face for more than 3 s", { snapshot: true }); }
    if (run.multi === SUSTAIN) { begin("multiple_faces", SUSTAIN); opts.report("multiple_faces", `${faces} faces for more than 3 s`, { snapshot: true }); }
    if (run.absent === 0) finish("face_absent");
    if (run.multi === 0) finish("multiple_faces");
    if (faces === 1) {
      const k = dets[0].keypoints || [];        // right eye, left eye, nose tip, mouth, right ear, left ear
      if (k.length >= 4) {
        const ex = (k[0].x + k[1].x) / 2, ey = (k[0].y + k[1].y) / 2;
        const eyeDist = Math.hypot(k[0].x - k[1].x, k[0].y - k[1].y) || 1e-6;
        const yaw = (k[2].x - ex) / eyeDist;                         // ~0 when facing the screen
        const pitch = (k[2].y - ey) / Math.max(1e-6, k[3].y - ey);   // ~0.5-0.65 facing; larger = down, smaller = up
        let dir = "";
        if (yaw > 0.45) dir = "left"; else if (yaw < -0.45) dir = "right";   // mirrored camera
        else if (pitch > 0.85) dir = "down"; else if (pitch < 0.3) dir = "up";
        run.away = dir ? run.away + 1 : 0; run.awayDir = dir || run.awayDir;
        if (run.away === SUSTAIN) { begin("looking_away", SUSTAIN); opts.report("looking_away", "looking " + run.awayDir + " for more than 3 s", { snapshot: true }); }
      }
    } else run.away = 0;
    if (run.away === 0) finish("looking_away");
    status(faces === 1 ? (run.away > 1 ? "Look at the screen" : "Monitoring") : faces === 0 ? "No face visible" : "More than one face", faces !== 1);
  }

  // voice activity detection (exam only)
  function startAudio() {
    if (!at) return;
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const src = ctx.createMediaStreamSource(new MediaStream([at]));
    const an = ctx.createAnalyser(); an.fftSize = 1024; src.connect(an);
    const bins = new Float32Array(an.frequencyBinCount);
    const hz = ctx.sampleRate / an.fftSize;
    const lo = Math.floor(300 / hz), hi = Math.ceil(3400 / hz);        // speech band
    const samples = []; let floor = null; const window10s = [];
    let talking = false, quiet = 0;                                     // one report per talking episode
    const t = setInterval(() => {
      if (!opts.isExam() || p.stopped) return;
      an.getFloatFrequencyData(bins);
      let e = 0; for (let i = lo; i <= hi; i++) e += Math.pow(10, bins[i] / 10);
      const db = 10 * Math.log10(e / (hi - lo + 1) + 1e-12);
      if (floor === null) { samples.push(db); if (samples.length >= 30) { samples.sort((a, b) => a - b); floor = samples[Math.floor(samples.length / 2)]; } return; }
      floor = Math.min(floor + 0.002, db < floor ? floor * 0.98 + db * 0.02 : floor);  // slowly adapting noise floor
      window10s.push(db > floor + 15 ? 1 : 0); if (window10s.length > 40) window10s.shift();   // last 4 s
      const active = window10s.reduce((a, b) => a + b, 0);
      if (talking) {                                                    // re-arm only after the room has been quiet ~10 s
        quiet = active < 20 ? quiet + 1 : 0;
        if (quiet >= 30) { talking = false; quiet = 0; window10s.length = 0; finish("sustained_speech"); }
      } else if (window10s.length === 40 && active >= 22) {           // talking (or a second voice) for more than 3 s
        begin("sustained_speech", 4);
        opts.report("sustained_speech", `voice heard for more than 3 s (${Math.round(active / 0.4)}% of the last 4 s)`, { snapshot: true });
        talking = true; quiet = 0;
      }
    }, 100);
    p.timers.push(t); p.audioCtx = ctx;
  }

  p.examStarted = () => {
    p.timers.push(setInterval(analyse, ANALYSE_MS));
    p.timers.push(setInterval(() => p.snapshot("periodic"), PERIODIC_SNAPSHOT_MS));
    setTimeout(() => p.snapshot("periodic"), 5000);
    startAudio();
    if (vt && !p.detector) opts.report("proctor_unavailable", "face detector could not load");
    if (p.virtualCamera) opts.report("virtual_camera", p.cameraLabel, { snapshot: true });
  };
  p.stop = () => {
    p.stopped = true; p.timers.forEach(clearInterval);
    if (p.stream) p.stream.getTracks().forEach((t) => t.stop());
    if (p.audioCtx) p.audioCtx.close().catch(() => {});
  };
  return p;
}
