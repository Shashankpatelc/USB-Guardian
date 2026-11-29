/* Global dashboard client helpers, auth session handling, and toast notifications */

window.USBGuardian = (function () {
  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const el = document.createElement("div");
    el.className = `toast ${type}`;
    el.textContent = message;
    container.appendChild(el);
    setTimeout(() => {
      el.remove();
    }, 4200);
  }

  async function apiRequest(path, options = {}) {
    const headers = Object.assign({ "Content-Type": "application/json" }, options.headers || {});
    const response = await fetch(path, Object.assign({}, options, { headers }));
    let data = {};
    try {
      data = await response.json();
    } catch (_e) {
      data = {};
    }
    if (response.status === 401 && path !== "/api/auth/login") {
      openLoginModal();
      throw new Error(data.error || "Administrator sign-in required.");
    }
    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function openLoginModal() {
    const modal = document.getElementById("login-modal");
    if (modal) modal.classList.add("open");
  }

  function closeLoginModal() {
    const modal = document.getElementById("login-modal");
    if (modal) modal.classList.remove("open");
  }

  async function submitLogin(event) {
    event.preventDefault();
    const username = document.getElementById("admin-username").value;
    const password = document.getElementById("admin-password").value;
    try {
      await apiRequest("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      closeLoginModal();
      showToast("Administrator session authenticated.", "success");
      setTimeout(() => window.location.reload(), 350);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function logoutAdmin() {
    try {
      await apiRequest("/api/auth/logout", { method: "POST" });
      showToast("Signed out of administrator session.", "info");
      setTimeout(() => window.location.reload(), 350);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  async function runEmergencyRecovery() {
    try {
      const res = await apiRequest("/api/devices/recovery", { method: "POST" });
      showToast(res.message || "Input device recovery check completed.", "success");
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  return {
    apiRequest,
    showToast,
    openLoginModal,
    closeLoginModal,
    submitLogin,
    logoutAdmin,
    runEmergencyRecovery,
  };
})();
