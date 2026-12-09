/* USB Guardian dashboard client.
   No frameworks and no third-party code: charts are drawn on <canvas> with a
   tiny helper. All dynamic text is inserted with textContent, never innerHTML,
   so device metadata from firmware cannot inject markup. CSP has no
   'unsafe-inline', so everything lives in this file. */
(function () {
  "use strict";

  var csrf = (document.querySelector('meta[name="csrf-token"]') || {}).content || "";

  /* ---------------------------------------------------------------- utils */
  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

  function flash(message, ok) {
    var box = qs("#flash");
    if (!box) { return; }
    box.textContent = message;
    box.className = "flash " + (ok ? "ok" : "bad");
    box.hidden = false;
    window.clearTimeout(flash._timer);
    flash._timer = window.setTimeout(function () { box.hidden = true; }, 9000);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function describeError(payload, status) {
    if (payload && payload.error) {
      var err = payload.error;
      var text = err.message || ("request failed (" + status + ")");
      if (err.details && err.details.problems && err.details.problems.length) {
        text += " — " + err.details.problems.join("; ");
      }
      return text;
    }
    return "Request failed (" + status + ").";
  }

  function api(method, path, body) {
    var options = {
      method: method,
      credentials: "same-origin",
      headers: { "Accept": "application/json", "X-CSRF-Token": csrf }
    };
    if (body !== undefined && body !== null) {
      options.headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(body);
    }
    return fetch(path, options).then(function (response) {
      return response.json().catch(function () { return {}; }).then(function (payload) {
        if (!response.ok) {
          var failure = new Error(describeError(payload, response.status));
          failure.payload = payload;
          failure.status = response.status;
          throw failure;
        }
        return payload.data;
      });
    });
  }

  function setBusy(button, busy) {
    if (!button) { return; }
    if (busy) {
      button.dataset.label = button.textContent;
      button.textContent = "Working…";
      button.disabled = true;
    } else {
      if (button.dataset.label) { button.textContent = button.dataset.label; }
      button.disabled = false;
    }
  }

  function reportEnforcement(label, result) {
    if (!result || !result.enforcement) { return label + " done."; }
    var enf = result.enforcement;
    var text = (result.message || label + " done.");
    if (enf.backend === "none" && !enf.applied) {
      text += " Database only — the OS was not changed.";
    } else if (enf.backend === "simulated") {
      text += " Simulated device: no OS change.";
    } else if (enf.applied) {
      text += " Enforced by " + enf.backend + ".";
    } else if (enf.message) {
      text += " Not enforced: " + enf.message;
    }
    if (result.warnings && result.warnings.length) {
      text += " " + result.warnings[0];
    }
    return text;
  }

  /* ------------------------------------------------------------- charts */
  function palette() {
    var styles = getComputedStyle(document.documentElement);
    return {
      text: styles.getPropertyValue("--text").trim() || "#e6edf3",
      muted: styles.getPropertyValue("--muted").trim() || "#93a1b1",
      grid: styles.getPropertyValue("--line").trim() || "#2b3441",
      ok: styles.getPropertyValue("--ok").trim() || "#2ea043",
      warn: styles.getPropertyValue("--warn").trim() || "#d29922",
      bad: styles.getPropertyValue("--bad").trim() || "#f85149",
      critical: styles.getPropertyValue("--critical").trim() || "#ff7b72",
      accent: styles.getPropertyValue("--accent").trim() || "#4c9aff"
    };
  }

  function setupCanvas(canvas) {
    var ratio = window.devicePixelRatio || 1;
    var cssWidth = canvas.parentElement.clientWidth || 520;
    var cssHeight = 220;
    canvas.width = Math.floor(cssWidth * ratio);
    canvas.height = Math.floor(cssHeight * ratio);
    canvas.style.height = cssHeight + "px";
    var ctx = canvas.getContext("2d");
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    return { ctx: ctx, width: cssWidth, height: cssHeight };
  }

  function drawBars(canvas, labels, values, colors) {
    var env = setupCanvas(canvas);
    var ctx = env.ctx, w = env.width, h = env.height, p = palette();
    var pad = { left: 34, right: 12, top: 12, bottom: 26 };
    var plotW = w - pad.left - pad.right;
    var plotH = h - pad.top - pad.bottom;
    var max = Math.max.apply(null, values.concat([1]));
    ctx.clearRect(0, 0, w, h);
    ctx.font = "11px system-ui, sans-serif";
    ctx.strokeStyle = p.grid;
    ctx.fillStyle = p.muted;
    for (var g = 0; g <= 4; g++) {
      var y = pad.top + (plotH / 4) * g;
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke();
      var tick = Math.round(max - (max / 4) * g);
      ctx.fillText(String(tick), 6, y + 4);
    }
    var slot = plotW / values.length;
    values.forEach(function (value, i) {
      var barH = max ? (value / max) * plotH : 0;
      var x = pad.left + slot * i + slot * 0.2;
      var barW = slot * 0.6;
      ctx.fillStyle = colors[i % colors.length];
      ctx.fillRect(x, pad.top + plotH - barH, barW, barH);
      ctx.fillStyle = p.muted;
      ctx.textAlign = "center";
      ctx.fillText(labels[i], pad.left + slot * i + slot / 2, h - 8);
    });
    ctx.textAlign = "left";
  }

  function drawLine(canvas, labels, values) {
    var env = setupCanvas(canvas);
    var ctx = env.ctx, w = env.width, h = env.height, p = palette();
    var pad = { left: 34, right: 12, top: 12, bottom: 26 };
    var plotW = w - pad.left - pad.right;
    var plotH = h - pad.top - pad.bottom;
    var max = Math.max.apply(null, values.concat([1]));
    ctx.clearRect(0, 0, w, h);
    ctx.font = "11px system-ui, sans-serif";
    ctx.strokeStyle = p.grid;
    ctx.fillStyle = p.muted;
    for (var g = 0; g <= 4; g++) {
      var y = pad.top + (plotH / 4) * g;
      ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(w - pad.right, y); ctx.stroke();
      ctx.fillText(String(Math.round(max - (max / 4) * g)), 6, y + 4);
    }
    if (!values.length) { return; }
    var step = values.length > 1 ? plotW / (values.length - 1) : plotW;
    ctx.beginPath();
    values.forEach(function (value, i) {
      var x = pad.left + step * i;
      var y = pad.top + plotH - (max ? (value / max) * plotH : 0);
      if (i === 0) { ctx.moveTo(x, y); } else { ctx.lineTo(x, y); }
    });
    ctx.strokeStyle = p.accent;
    ctx.lineWidth = 2;
    ctx.stroke();
    ctx.lineTo(pad.left + step * (values.length - 1), pad.top + plotH);
    ctx.lineTo(pad.left, pad.top + plotH);
    ctx.closePath();
    ctx.globalAlpha = 0.15;
    ctx.fillStyle = p.accent;
    ctx.fill();
    ctx.globalAlpha = 1;
    ctx.fillStyle = p.muted;
    ctx.textAlign = "center";
    labels.forEach(function (label, i) {
      if (values.length > 7 && i % 2 !== 0) { return; }
      ctx.fillText(label, pad.left + step * i, h - 8);
    });
    ctx.textAlign = "left";
  }

  function renderCharts() {
    qsa("canvas[data-chart]").forEach(function (canvas) {
      var p = palette();
      try {
        if (canvas.dataset.chart === "risk") {
          var risk = JSON.parse(canvas.dataset.values || "{}");
          drawBars(canvas, ["Low", "Medium", "High", "Critical"],
            [risk.low || 0, risk.medium || 0, risk.high || 0, risk.critical || 0],
            [p.ok, p.warn, p.bad, p.critical]);
        } else if (canvas.dataset.chart === "activity") {
          var series = JSON.parse(canvas.dataset.series || "[]");
          drawLine(canvas, series.map(function (d) { return d.day.slice(5); }),
            series.map(function (d) { return d.count; }));
        }
      } catch (err) { /* a broken chart must never break the page */ }
    });
  }

  /* --------------------------------------------------- device actions */
  function authorizeDialog() {
    var raw = window.prompt("Authorize temporarily. Duration in minutes (1–1440):", "60");
    if (raw === null) { return null; }
    var minutes = parseInt(raw, 10);
    if (!minutes || minutes < 1 || minutes > 1440) {
      flash("Duration must be a whole number between 1 and 1440 minutes.", false);
      return null;
    }
    return minutes;
  }

  var actions = {
    trust: function (fp) {
      var label = window.prompt("Optional label for this device (shown in Trusted Devices):", "");
      if (label === null) { return null; }
      return api("POST", "/api/devices/" + fp + "/trust", { label: label })
        .then(function (r) { flash(reportEnforcement("Permanent trust granted", r), true); });
    },
    authorize: function (fp) {
      var minutes = authorizeDialog();
      if (minutes === null) { return null; }
      return api("POST", "/api/devices/" + fp + "/authorize", { minutes: minutes })
        .then(function (r) { flash(reportEnforcement("Temporary authorization granted", r), true); });
    },
    revoke: function (fp) {
      if (!window.confirm("Revoke trust for this device? It becomes untrusted and default-deny applies.")) { return null; }
      return api("POST", "/api/devices/" + fp + "/revoke", {})
        .then(function (r) { flash(reportEnforcement("Trust revoked", r), true); });
    },
    block: function (fp) {
      var reason = window.prompt("Add this device to the blocklist. Reason (optional):", "");
      if (reason === null) { return null; }
      return api("POST", "/api/devices/" + fp + "/block", { reason: reason })
        .then(function (r) { flash(reportEnforcement("Device blocked", r), true); });
    },
    unblock: function (fp) {
      if (!window.confirm("Remove this device from the blocklist? It becomes untrusted, not trusted.")) { return null; }
      return api("POST", "/api/devices/" + fp + "/unblock", {})
        .then(function (r) { flash(reportEnforcement("Removed from blocklist", r), true); });
    },
    scan: function (fp) {
      flash("Scan started. Large devices can take a while; results appear under Scans & Quarantine.", true);
      return api("POST", "/api/devices/" + fp + "/scan", {})
        .then(function (report) {
          var text = "Scan finished: " + report.status + " — " + report.files_scanned + " files, " +
            report.threats + " finding(s), " + report.quarantined.length + " quarantined.";
          if (report.error) { text += " Note: " + report.error; }
          flash(text, report.status !== "error");
          if (qs("#scan-result")) {
            var box = qs("#scan-result");
            box.hidden = false;
            box.textContent = JSON.stringify(report, null, 2);
          }
          if (report.status !== "running") {
            window.setTimeout(function () { window.location.reload(); }, 2500);
          }
        });
    }
  };

  function bindDeviceActions() {
    qsa("[data-action]").forEach(function (button) {
      button.addEventListener("click", function (event) {
        event.preventDefault();
        var name = button.dataset.action;
        var fn = actions[name];
        if (!fn) { return; }
        var before = button.textContent;
        setBusy(button, true);
        var result;
        try {
          result = fn(button.dataset.fp);
        } catch (err) {
          flash(err.message, false);
          setBusy(button, false);
          return;
        }
        if (!result) { setBusy(button, false); return; }
        result.then(function () {
          setBusy(button, false);
          window.setTimeout(function () { window.location.reload(); }, 1200);
        }).catch(function (err) {
          flash(err.message, false);
          setBusy(button, false);
          if (before) { button.textContent = before; }
        });
      });
    });
  }

  /* ------------------------------------------------------- alert actions */
  function bindAlertActions() {
    qsa("[data-alert-action]").forEach(function (button) {
      button.addEventListener("click", function () {
        var id = button.dataset.alertId;
        var action = button.dataset.alertAction;
        var body = {};
        if (action === "resolve") {
          var noteField = qs('[data-alert-note="' + id + '"]');
          body.note = noteField ? noteField.value : "";
        }
        setBusy(button, true);
        api("POST", "/api/alerts/" + id + "/" + action, body)
          .then(function () { window.location.reload(); })
          .catch(function (err) { flash(err.message, false); setBusy(button, false); });
      });
    });
  }

  /* ------------------------------------------------- quarantine actions */
  function bindQuarantineActions() {
    qsa("[data-quarantine]").forEach(function (button) {
      button.addEventListener("click", function () {
        var id = button.dataset.item;
        var mode = button.dataset.quarantine;
        if (mode === "delete") {
          if (!window.confirm("Permanently delete this quarantined file? This cannot be undone.")) { return; }
          setBusy(button, true);
          api("POST", "/api/quarantine/" + id + "/delete", { confirm: true })
            .then(function () { window.location.reload(); })
            .catch(function (err) { flash(err.message, false); setBusy(button, false); });
          return;
        }
        var destination = window.prompt(
          "Restore to an absolute path (leave empty to restore to the original location):", "");
        if (destination === null) { return; }
        setBusy(button, true);
        api("POST", "/api/quarantine/" + id + "/restore", destination ? { destination: destination } : {})
          .then(function () { window.location.reload(); })
          .catch(function (err) { flash(err.message, false); setBusy(button, false); });
      });
    });
  }

  /* ------------------------------------------------------ scan form */
  function bindScanForm() {
    var form = qs("#scan-form");
    if (!form) { return; }
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var select = form.querySelector("select[name=fingerprint]");
      if (!select || !select.value) { flash("Select a device first.", false); return; }
      var button = form.querySelector("button[type=submit]");
      setBusy(button, true);
      actions.scan(select.value).catch(function (err) {
        flash(err.message, false);
      }).then(function () { setBusy(button, false); });
    });
  }

  /* ------------------------------------------------------ policy form */
  function bindPolicyForm() {
    var form = qs("#policy-form");
    if (!form) { return; }
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var payload = {};
      qsa("input", form).forEach(function (input) {
        if (!input.name) { return; }
        payload[input.name] = input.type === "checkbox" ? input.checked : Number(input.value);
      });
      var status = qs("#policy-status");
      var button = form.querySelector("button[type=submit]");
      setBusy(button, true);
      api("PUT", "/api/policy", payload)
        .then(function (result) {
          var changed = Object.keys(result.changed || {}).length;
          if (status) { status.textContent = changed ? changed + " setting(s) changed." : "No changes."; }
          flash("Policy saved. Decisions are re-evaluated on the next device event.", true);
          window.setTimeout(function () { window.location.reload(); }, 1200);
        })
        .catch(function (err) {
          if (status) { status.textContent = err.message; }
          flash(err.message, false);
        })
        .then(function () { setBusy(button, false); });
    });
    var reset = qs("#policy-reset");
    if (reset) {
      reset.addEventListener("click", function () {
        if (!window.confirm("Reset every policy setting to the configuration defaults?")) { return; }
        api("DELETE", "/api/policy", {})
          .then(function () { window.location.reload(); })
          .catch(function (err) { flash(err.message, false); });
      });
    }
  }

  /* ---------------------------------------------------- password form */
  function bindPasswordForm() {
    var form = qs("#password-form");
    if (!form) { return; }
    form.addEventListener("submit", function (event) {
      event.preventDefault();
      var current = form.querySelector("input[name=current]").value;
      var next = form.querySelector("input[name=new]").value;
      var confirmValue = form.querySelector("input[name=confirm]").value;
      var status = qs("#password-status");
      if (next !== confirmValue) {
        if (status) { status.textContent = "The two new passwords do not match."; }
        return;
      }
      var button = form.querySelector("button[type=submit]");
      setBusy(button, true);
      api("POST", "/api/auth/password", { current: current, new: next })
        .then(function () {
          form.reset();
          if (status) { status.textContent = "Password updated."; }
          flash("Password updated.", true);
        })
        .catch(function (err) {
          if (status) { status.textContent = err.message; }
          flash(err.message, false);
        })
        .then(function () { setBusy(button, false); });
    });
  }

  /* ------------------------------------------------------- navigation */
  function bindNav() {
    var toggle = qs("#menu-btn");
    var sidebar = qs("#sidebar");
    if (!toggle || !sidebar) { return; }
    toggle.addEventListener("click", function () {
      var open = sidebar.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
    document.addEventListener("click", function (event) {
      if (!sidebar.contains(event.target) && event.target !== toggle && sidebar.classList.contains("open")) {
        sidebar.classList.remove("open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  /* ------------------------------------------------------------- boot */
  function boot() {
    if (csrf && !qs('meta[name="csrf-token"]').content) { csrf = ""; }
    bindNav();
    bindDeviceActions();
    bindAlertActions();
    bindQuarantineActions();
    bindScanForm();
    bindPolicyForm();
    bindPasswordForm();
    renderCharts();
    var resizeTimer;
    window.addEventListener("resize", function () {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(renderCharts, 150);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
