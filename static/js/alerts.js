/* Security alerts, quarantine actions, policy updates, and report generation */

window.USBSecurity = (function () {
  async function acknowledgeAlert(alertId) {
    try {
      await USBGuardian.apiRequest(`/api/security/alerts/${alertId}/acknowledge`, {
        method: "POST",
      });
      USBGuardian.showToast(`Alert #${alertId} acknowledged.`, "success");
      setTimeout(() => window.location.reload(), 350);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function resolveAlert(alertId) {
    try {
      await USBGuardian.apiRequest(`/api/security/alerts/${alertId}/resolve`, {
        method: "POST",
      });
      USBGuardian.showToast(`Alert #${alertId} resolved.`, "success");
      setTimeout(() => window.location.reload(), 350);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function restoreQuarantine(recordId) {
    try {
      await USBGuardian.apiRequest(`/api/security/quarantine/${recordId}/restore`, {
        method: "POST",
        body: JSON.stringify({}),
      });
      USBGuardian.showToast(`Quarantine item #${recordId} restored.`, "info");
      setTimeout(() => window.location.reload(), 400);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function deleteQuarantine(recordId) {
    if (!window.confirm("Permanently delete this quarantined threat artifact?")) return;
    try {
      await USBGuardian.apiRequest(`/api/security/quarantine/${recordId}/delete`, {
        method: "POST",
      });
      USBGuardian.showToast(`Quarantined artifact #${recordId} deleted.`, "success");
      setTimeout(() => window.location.reload(), 400);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  async function savePolicy(key, inputId, valueType) {
    const el = document.getElementById(inputId);
    if (!el) return;
    const value = valueType === "bool" ? el.checked : el.value;
    try {
      await USBGuardian.apiRequest(`/api/policies/${key}`, {
        method: "PUT",
        body: JSON.stringify({ value }),
      });
      USBGuardian.showToast(`Updated policy '${key}'.`, "success");
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
      setTimeout(() => window.location.reload(), 500);
    }
  }

  async function generateReport(format) {
    try {
      const res = await USBGuardian.apiRequest("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({ format }),
      });
      USBGuardian.showToast(`Generated ${res.report.filename}`, "success");
      setTimeout(() => window.location.reload(), 450);
    } catch (err) {
      USBGuardian.showToast(err.message, "error");
    }
  }

  return {
    acknowledgeAlert,
    resolveAlert,
    restoreQuarantine,
    deleteQuarantine,
    savePolicy,
    generateReport,
  };
})();
