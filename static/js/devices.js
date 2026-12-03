/* USB device actions: authorize, temporary authorize, block, revoke, scan, and simulate */

window.USBDevices = (function () {
  let activeAuthFingerprint = null;

  function openAuthorizeModal(fingerprint, labelHint, hasCompleteIdentity) {
    activeAuthFingerprint = fingerprint;
    const fpEl = document.getElementById("auth-device-fp");
    const labelEl = document.getElementById("auth-device-label");
    const modeEl = document.getElementById("auth-device-mode");
    const warnEl = document.getElementById("auth-identity-warning");

    if (fpEl) fpEl.textContent = fingerprint.slice(0, 16) + "…";
    if (labelEl) labelEl.value = labelHint || "";
    if (modeEl) {
      const permOpt = modeEl.querySelector('option[value="permanent"]');
      if (permOpt) {
        permOpt.disabled = !hasCompleteIdentity;
      }
      modeEl.value = hasCompleteIdentity ? "permanent" : "temporary";
      toggleDurationField();
    }
    if (warnEl) {
      warnEl.style.display = hasCompleteIdentity ? "none" : "block";
    }
    const modal = document.getElementById("authorize-modal");
    if (modal) modal.classList.add("open");
  }

  function closeAuthorizeModal() {
    const modal = document.getElementById("authorize-modal");
    if (modal) modal.classList.remove("open");
    activeAuthFingerprint = null;
  }

  function toggleDurationField() {
    const modeEl = document.getElementById("auth-device-mode");
    const durGroup = document.getElementById("auth-duration-group");
    if (modeEl && durGroup) {
      durGroup.style.display = modeEl.value === "temporary" ? "block" : "none";
    }
  }

  async function submitAuthorize(event) {
    event.preventDefault();
    if (!activeAuthFingerprint) return;
    const mode = document.getElementById("auth-device-mode").value;
    const label = document.getElementById("auth-device-label").value;
    const rawDuration = document.getElementById("auth-device-duration").value;
    const parsedDuration = parseInt(rawDuration || "60", 10);
    const duration = Number.isFinite(parsedDuration) ? parsedDuration : 60;
    const notes = document.getElementById("auth-device-notes").value;

    try {
      const res = await USBGuardian.apiRequest(`/api/devices/${activeAuthFingerprint}/authorize`, {
        method: "POST",
        body: JSON.stringify({
          mode,
          label,
          duration_minutes: duration,
          notes,
        }),
      });
      closeAuthorizeModal();
      const scanStatus = res.scan && res.scan.scan ? ` | Scan: ${res.scan.scan.status}` : "";
      USBGuardian.showToast(
        `Device authorized (${mode})${scanStatus}.`,
        res.device.trust_state === "restricted" ? "error" : "success"
      );
      setTimeout(() => window.location.reload(), 550);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function blockDevice(fingerprint) {
    const reason = window.prompt(
      "Reason for blocking this USB device:",
      "Unauthorized removable storage blocked by security administrator"
    );
    if (reason === null) return;
    try {
      await USBGuardian.apiRequest(`/api/devices/${fingerprint}/block`, {
        method: "POST",
        body: JSON.stringify({ reason, severity: "high" }),
      });
      USBGuardian.showToast("USB device added to blocklist.", "success");
      setTimeout(() => window.location.reload(), 450);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function revokeDevice(fingerprint) {
    try {
      await USBGuardian.apiRequest(`/api/devices/${fingerprint}/revoke`, {
        method: "POST",
      });
      USBGuardian.showToast("Device reverted to Default-Deny unknown state.", "info");
      setTimeout(() => window.location.reload(), 450);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function refreshHardware() {
    try {
      const res = await USBGuardian.apiRequest("/api/devices/refresh", { method: "POST" });
      USBGuardian.showToast(
        `Hardware scan complete (${res.evaluated_hardware.length} active USB storage disk(s)).`,
        "success"
      );
      setTimeout(() => window.location.reload(), 450);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function simulateScenario(scenario) {
    try {
      const res = await USBGuardian.apiRequest("/api/devices/simulate", {
        method: "POST",
        body: JSON.stringify({ scenario }),
      });
      USBGuardian.showToast(
        `Simulated [${scenario}] -> Decision: ${res.decision.action} (${res.latency_ms} ms)`,
        res.decision.allow_storage_access ? "success" : "info"
      );
      setTimeout(() => window.location.reload(), 550);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function scanDevice(fingerprint, mountPoint) {
    let targetPath = mountPoint || "";
    if (!targetPath) {
      targetPath = window.prompt("Enter mounted directory path to scan:", "");
      if (!targetPath) return;
    }
    try {
      const res = await USBGuardian.apiRequest("/api/security/scan", {
        method: "POST",
        body: JSON.stringify({ fingerprint, target_path: targetPath }),
      });
      const st = res.scan.status;
      USBGuardian.showToast(
        `Scan completed: ${st.toUpperCase()} (${res.scan.files_scanned} files, ${res.quarantined.length} quarantined).`,
        st === "clean" ? "success" : "error"
      );
      setTimeout(() => window.location.reload(), 650);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  return {
    openAuthorizeModal,
    closeAuthorizeModal,
    toggleDurationField,
    submitAuthorize,
    blockDevice,
    revokeDevice,
    refreshHardware,
    simulateScenario,
    scanDevice,
  };
})();
