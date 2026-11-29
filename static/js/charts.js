/* Zero-dependency SVG charts for offline/air-gapped USB Guardian deployments */

window.USBCharts = (function () {
  function renderHorizontalBarChart(containerId, items) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const maxVal = Math.max(1, ...items.map((i) => i.value));
    const rowsHtml = items
      .map((item) => {
        const pct = Math.round((item.value / maxVal) * 100);
        return `
          <div style="margin-bottom: 12px;">
            <div style="display:flex; justify-content:space-between; font-size:12.5px; margin-bottom:4px;">
              <span style="color:#cbd5e1; font-weight:500;">${item.label}</span>
              <span style="color:#f1f5f9; font-family:monospace; font-weight:700;">${item.value}</span>
            </div>
            <div style="height:9px; background:#0f172a; border-radius:999px; overflow:hidden; border:1px solid #26354d;">
              <div style="width:${pct}%; height:100%; background:${item.color}; border-radius:999px; transition:width 0.35s ease;"></div>
            </div>
          </div>
        `;
      })
      .join("");

    container.innerHTML = rowsHtml;
  }

  function renderDonutSummary(containerId, segments) {
    const container = document.getElementById(containerId);
    if (!container) return;

    const total = segments.reduce((acc, s) => acc + s.value, 0);
    if (total === 0) {
      container.innerHTML = `<div class="empty-state">No device telemetry recorded yet.</div>`;
      return;
    }

    const radius = 52;
    const circumference = 2 * Math.PI * radius;
    let offset = 0;

    const circles = segments
      .filter((s) => s.value > 0)
      .map((seg) => {
        const dash = (seg.value / total) * circumference;
        const svgCircle = `<circle cx="70" cy="70" r="${radius}" fill="transparent" stroke="${seg.color}" stroke-width="18" stroke-dasharray="${dash} ${circumference - dash}" stroke-dashoffset="${-offset}" transform="rotate(-90 70 70)"/>`;
        offset += dash;
        return svgCircle;
      })
      .join("");

    const legend = segments
      .map(
        (s) => `
        <div style="display:flex; align-items:center; justify-content:space-between; gap:10px; font-size:12.5px; margin-bottom:6px;">
          <span style="display:inline-flex; align-items:center; gap:7px; color:#cbd5e1;">
            <span style="width:10px; height:10px; border-radius:50%; background:${s.color}; display:inline-block;"></span>
            ${s.label}
          </span>
          <strong style="font-family:monospace;">${s.value}</strong>
        </div>`
      )
      .join("");

    container.innerHTML = `
      <div style="display:flex; align-items:center; gap:22px; flex-wrap:wrap;">
        <svg width="140" height="140" viewBox="0 0 140 140">
          <circle cx="70" cy="70" r="${radius}" fill="transparent" stroke="#1e293b" stroke-width="18"/>
          ${circles}
          <text x="70" y="67" text-anchor="middle" fill="#f1f5f9" font-size="20" font-weight="700">${total}</text>
          <text x="70" y="84" text-anchor="middle" fill="#94a3b8" font-size="10">DEVICES</text>
        </svg>
        <div style="flex:1; min-width:160px;">${legend}</div>
      </div>
    `;
  }

  return {
    renderHorizontalBarChart,
    renderDonutSummary,
  };
})();
