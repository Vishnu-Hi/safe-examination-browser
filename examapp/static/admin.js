// HR dashboard helpers (no inline scripts: CSP allows only files from this site).
(function () {
  "use strict";
  document.addEventListener("submit", function (e) {
    var msg = e.target.getAttribute && e.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) e.preventDefault();
  }, true);

  function download(name, text, type) {
    var blob = new Blob(["﻿" + text], { type: type || "text/csv" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }
  var dl = document.getElementById("dl-codes");
  if (dl) dl.addEventListener("click", function () {
    download(dl.dataset.filename, "name,email,access_code,start_link\n" + document.getElementById("invite-text").value);
  });
  // Add-candidates form: one row per person, Name and Email in separate boxes.
  var rowsT = document.getElementById("people-rows"), addP = document.getElementById("add-person");
  if (rowsT && addP) {
    addP.addEventListener("click", function () {
      var rows = rowsT.querySelectorAll(".person-row"), r = rows[rows.length - 1].cloneNode(true);
      r.querySelectorAll("input:not(.keep)").forEach(function (i) { i.value = ""; });   // profile/company carry over
      rows[rows.length - 1].parentNode.appendChild(r);
      r.querySelector("input").focus();
    });
    rowsT.addEventListener("click", function (e) {
      var b = e.target.closest && e.target.closest(".row-del");
      if (!b) return;
      var rows = rowsT.querySelectorAll(".person-row"), tr = b.closest("tr");
      if (rows.length > 1) tr.remove();
      else tr.querySelectorAll("input").forEach(function (i) { i.value = ""; });
    });
  }
  var cp = document.getElementById("copy-codes");
  if (cp) cp.addEventListener("click", function () {
    navigator.clipboard.writeText(document.getElementById("invite-letter").value).then(function () {
      cp.textContent = "Copied ✓";
    });
  });

  document.querySelectorAll(".copy-one").forEach(function (b) {
    b.addEventListener("click", function () {
      navigator.clipboard.writeText(b.dataset.code).then(function () { b.textContent = "Copied ✓"; });
    });
  });

  // Candidate details pop-up: double-click (or Enter on) a row.
  var table = document.getElementById("cand-table"), modal = document.getElementById("cand-modal");
  if (table && modal) {
    var lastRow = null;
    var $ = function (id) { return document.getElementById(id); };
    var when = function (t) { return t ? new Date(t * 1000).toLocaleString() : "-"; };
    var closeModal = function () {
      modal.classList.remove("open");
      setTimeout(function () { modal.hidden = true; if (lastRow) lastRow.focus(); }, 230);
    };
    var showModal = function (d) {
      $("cm-name").textContent = d.name;
      $("cm-email").textContent = [d.email, d.profile, d.company, d.exam].filter(Boolean).join(" · ");
      var codeEl = $("cm-code"), copy = $("cm-copy"), note = $("cm-code-note");
      copy.textContent = "Copy code";
      if (d.code) {
        codeEl.textContent = d.code; copy.hidden = false; copy.dataset.code = d.code;
        note.textContent = (d.code_renewed
          ? "New code created: the old one could not be shown and no longer works. Send this one. "
          : "") + "Start link: " + d.start_link;
        if (d.code_renewed && lastRow) {
          var hint = lastRow.querySelector(".code-hint"); if (hint) hint.textContent = "ends in " + d.code_hint;
        }
      } else {
        codeEl.textContent = "…" + d.code_hint; copy.hidden = true;
        note.textContent = "Only HR administrators can see access codes.";
      }
      var em = $("cm-send"), emNote = $("cm-email-note");
      em.hidden = !(d.email_url && d.code && !d.started_at && !d.expired); em.disabled = false;
      em.dataset.url = d.email_url || ""; em.textContent = d.invite_sent_at ? "Resend email" : "Email code";
      emNote.textContent = d.invite_sent_at ? "Emailed " + when(d.invite_sent_at)
        : (d.invite_error ? "Last email failed: " + d.invite_error : "Not emailed yet.");
      if (d.expired) emNote.textContent = "The 48 hours to start have passed, so this code no longer works. Use New code to give a fresh 48 hours.";
      var rows = [["Status", d.expired ? "Expired (not started in time)" : d.status], ["Added", when(d.added_at)],
                  ["Must start by", d.started_at ? "-" : when(d.expires_at)],
                  ["Reminders sent", d.reminders_sent || 0],
                  ["Started", when(d.started_at)],
                  ["Finished", when(d.submitted_at)],
                  ["Score", d.score === null ? "-" : d.score + "%" + (d.result ? " (" + d.result + ")" : "")],
                  ["Violations", d.violations === null ? "-" : d.violations + " of " + d.max_violations],
                  ["Risk score", d.risk_score === null ? "-" : d.risk_score],
                  ["IP address", d.ip_address || "-"]];
      var grid = $("cm-grid"); grid.textContent = "";
      rows.forEach(function (r) {
        var dt = document.createElement("dt"), dd = document.createElement("dd");
        dt.textContent = r[0]; dd.textContent = r[1]; grid.appendChild(dt); grid.appendChild(dd);
      });
      var link = $("cm-attempt");
      link.hidden = !d.attempt_url; if (d.attempt_url) link.href = d.attempt_url;
      modal.hidden = false;
      requestAnimationFrame(function () { requestAnimationFrame(function () { modal.classList.add("open"); }); });
      modal.querySelector(".modal-close").focus();
    };
    var openRow = function (row) {
      lastRow = row;
      fetch(row.dataset.details, { method: "POST", credentials: "same-origin",
                                   headers: { "X-CSRF-Token": table.dataset.csrf } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(showModal)
        .catch(function () { alert("Could not load the details. Refresh the page and try again."); });
    };
    table.addEventListener("dblclick", function (e) {
      var row = e.target.closest(".cand-row");
      if (row && !e.target.closest("button, a, form")) { window.getSelection().removeAllRanges(); openRow(row); }
    });
    table.addEventListener("keydown", function (e) {
      var row = e.target.closest(".cand-row");
      if (row && e.key === "Enter" && e.target === row) openRow(row);
    });
    modal.addEventListener("click", function (e) {
      if (e.target === modal || e.target.closest(".modal-close")) closeModal();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !modal.hidden) closeModal();
    });
    $("cm-send").addEventListener("click", function () {
      var b = this, note = $("cm-email-note");
      b.disabled = true; b.textContent = "Sending…";
      fetch(b.dataset.url, { method: "POST", credentials: "same-origin",
                             headers: { "X-CSRF-Token": table.dataset.csrf, "X-Requested-With": "fetch" } })
        .then(function (r) { return r.json(); })
        .then(function (d) {
          b.disabled = false;
          if (d.sent) { b.textContent = "Sent ✓"; note.textContent = "Emailed just now."; }
          else { b.textContent = "Try again"; note.textContent = "Email failed: " + (d.error || "unknown error"); }
        })
        .catch(function () { b.disabled = false; b.textContent = "Try again"; note.textContent = "Email failed."; });
    });
    $("cm-copy").addEventListener("click", function () {
      var b = this;
      navigator.clipboard.writeText(b.dataset.code).then(function () { b.textContent = "Copied ✓"; });
    });
  }

  // Team member details pop-up: double-click (or Enter on) a member.
  var team = document.getElementById("team-table"), tmodal = document.getElementById("user-modal");
  if (team && tmodal) {
    var byId = function (id) { return document.getElementById(id); };
    var at = function (t) { return t ? new Date(t * 1000).toLocaleString() : "-"; };
    var lastMember = null;
    var closeUser = function () {
      tmodal.classList.remove("open");
      setTimeout(function () { tmodal.hidden = true; if (lastMember) lastMember.focus(); }, 230);
    };
    var showUser = function (d) {
      byId("um-name").textContent = d.username;
      byId("um-role").textContent = d.role === "admin" ? "Administrator" : "Reviewer";
      var box = byId("um-pw-box"), copy = byId("um-copy");
      copy.textContent = "Copy password";
      if (d.temp_password) {
        box.hidden = false; byId("um-pw").textContent = d.temp_password; copy.dataset.code = d.temp_password;
        byId("um-pw-note").textContent = "One-time password. They must change it as soon as they sign in. Sign-in page: " + d.login_url;
      } else {
        box.hidden = true;
      }
      byId("um-own").hidden = !!d.temp_password;
      var rows = [["Status", d.status], ["Password", d.temp_password ? "One-time password, not changed yet" : "Changed by the member"],
                  ["Two-factor", d.twofa ? "Set up" : "Not set up yet"], ["Added", at(d.created_at)],
                  ["Last sign-in", at(d.last_login_at)], ["Last IP address", d.last_login_ip || "-"],
                  ["Failed sign-ins", d.failed_logins]];
      var grid = byId("um-grid"); grid.textContent = "";
      rows.forEach(function (r) {
        var dt = document.createElement("dt"), dd = document.createElement("dd");
        dt.textContent = r[0]; dd.textContent = r[1]; grid.appendChild(dt); grid.appendChild(dd);
      });
      tmodal.hidden = false;
      requestAnimationFrame(function () { requestAnimationFrame(function () { tmodal.classList.add("open"); }); });
      tmodal.querySelector(".modal-close").focus();
    };
    var openMember = function (row) {
      lastMember = row;
      fetch(row.dataset.details, { method: "POST", credentials: "same-origin",
                                   headers: { "X-CSRF-Token": team.dataset.csrf } })
        .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
        .then(showUser)
        .catch(function () { alert("Could not load the details. Refresh the page and try again."); });
    };
    team.addEventListener("dblclick", function (e) {
      var row = e.target.closest(".member-row");
      if (row && !e.target.closest("button, a, form")) { window.getSelection().removeAllRanges(); openMember(row); }
    });
    team.addEventListener("keydown", function (e) {
      var row = e.target.closest(".member-row");
      if (row && e.key === "Enter" && e.target === row) openMember(row);
    });
    tmodal.addEventListener("click", function (e) {
      if (e.target === tmodal || e.target.closest(".modal-close")) closeUser();
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !tmodal.hidden) closeUser();
    });
    byId("um-copy").addEventListener("click", function () {
      var b = this;
      navigator.clipboard.writeText(b.dataset.code).then(function () { b.textContent = "Copied ✓"; });
    });
  }

  // Notices are pop-up toasts: they fade out by themselves (CSS) and can be closed with x.
  document.querySelectorAll(".toast-close").forEach(function (b) {
    b.addEventListener("click", function () {
      var t = b.closest(".toast"); t.classList.add("leaving");
      setTimeout(function () { t.remove(); }, 300);
    });
  });
  document.querySelectorAll(".toast").forEach(function (t) {
    t.addEventListener("animationend", function (e) { if (e.animationName === "toast-out") t.remove(); });
  });

  var qtype = document.getElementById("qtype");
  if (qtype) {
    var sync = function () {
      var text = qtype.value === "text";
      document.getElementById("opt-label").textContent = text
        ? "Accepted answers (optional, one per line)"
        : "Options: one per line, put * before each correct one";
      document.getElementById("opt-hint").classList.toggle("hidden", !text);
    };
    qtype.addEventListener("change", sync); sync();
  }

  var pr = document.getElementById("print-report");
  if (pr) pr.addEventListener("click", function () { window.print(); });

  var live = document.getElementById("live");
  if (live) {
    var mmss = function (s) { var m = Math.floor(s / 60), r = s % 60; return m + ":" + (r < 10 ? "0" : "") + r; };
    var ago = function (s) { return s < 60 ? s + " s ago" : Math.floor(s / 60) + " min ago"; };
    var lasted = function (s) { return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s"; };
    var el = function (tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
    var flag = function (box, ok, good, bad) { if (ok === undefined) return; box.appendChild(el("span", "pill " + (ok ? "ok" : "bad"), ok ? good : bad)); };
    var shot = function (title, src, secs) {
      var f = el("figure", "live-shot");
      if (src) { var a = el("a"); a.href = src; a.target = "_blank"; a.rel = "noopener"; var img = el("img"); img.src = src; img.alt = title; a.appendChild(img); f.appendChild(a); }
      else f.appendChild(el("div", "live-empty", "No " + title.toLowerCase() + " yet"));
      f.appendChild(el("figcaption", "small muted", title + (secs != null ? " · " + ago(secs) : "")));
      return f;
    };
    var refresh = function () {
      fetch(live.dataset.src, { credentials: "same-origin" }).then(function (r) {
        if (r.status === 401 || r.redirected) { location.reload(); return null; }
        return r.json();
      }).then(function (rows) {
        if (!rows) return;
        document.getElementById("live-updated").textContent = "Updated " + new Date().toLocaleTimeString();
        live.textContent = "";
        if (!rows.length) { live.appendChild(el("p", "muted", "Nobody is taking the exam right now.")); return; }
        rows.forEach(function (r) {
          var card = el("div", "card live-card " + r.band);
          var head = el("div", "live-head");
          var who = el("a", "live-name"); who.href = r.url; who.textContent = r.name; head.appendChild(who);
          var dot = el("span", "small"); var d = el("span", "dot " + (r.connected ? "on" : "off")); dot.appendChild(d);
          dot.appendChild(document.createTextNode(r.connected ? " live" : " lost contact " + ago(r.seen_ago))); head.appendChild(dot);
          card.appendChild(head);
          card.appendChild(el("div", "small muted", r.email));
          var shots = el("div", "live-shots"); shots.appendChild(shot("Webcam", r.webcam, r.webcam_ago)); shots.appendChild(shot("Screen", r.screen, r.screen_ago));
          card.appendChild(shots);
          var facts = el("div", "live-facts small");
          facts.appendChild(el("span", "", "⏱ " + mmss(r.remaining) + " left"));
          facts.appendChild(el("span", "", (r.question ? "On question " + r.question + " of " + r.total + " · " : "") + r.answered + "/" + r.total + " answered"));
          var w = el("span", "pill " + (r.violations === 0 ? "ok" : (r.max_violations && r.violations >= r.max_violations - 1 ? "bad" : "warn")),
            r.violations + (r.max_violations ? " of " + r.max_violations : "") + " warnings");
          facts.appendChild(w);
          var rk = el("span", "pill " + r.band, "risk " + r.risk); facts.appendChild(rk);
          card.appendChild(facts);
          var st = el("div", "live-flags small"), s = r.status || {};
          flag(st, s.visible === undefined ? undefined : (s.visible && s.focused !== false), "On exam page", "Away from exam page");
          flag(st, s.fullscreen === null ? undefined : s.fullscreen, "Fullscreen", "Not fullscreen");
          flag(st, s.camera === null ? undefined : s.camera, "Camera on", "Camera off");
          flag(st, s.screen === null ? undefined : s.screen, "Screen shared", "Screen not shared");
          card.appendChild(st);
          if (r.now.length) {
            var nowBox = el("div", "live-now small");
            r.now.forEach(function (n) { nowBox.appendChild(el("div", "", "⚠ Right now: " + n.label + " (for " + lasted(n.for) + ")")); });
            card.appendChild(nowBox);
          }
          var ul = el("ul", "live-recent small");
          if (!r.recent.length) ul.appendChild(el("li", "muted", "No cheating attempts so far."));
          r.recent.forEach(function (e) {
            ul.appendChild(el("li", "", e.label + " · " + ago(e.ago) + (e.lasted != null ? " · lasted " + lasted(e.lasted) : "") +
              (e.warning ? " · warning " + e.warning : "")));
          });
          card.appendChild(ul);
          live.appendChild(card);
        });
      }).catch(function () {});
    };
    refresh(); setInterval(refresh, 5000);
  }
})();
