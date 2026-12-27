/**
 * PhishGuard content script.
 * Shows a warning banner on pages detected as phishing.
 */

(function () {
  const BANNER_ID = 'phishguard-warning-banner';

  function removeBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();
  }

  function createBanner(result) {
    if (document.getElementById(BANNER_ID)) return;
    const banner = document.createElement('div');
    banner.id = BANNER_ID;
    banner.style.cssText = [
      'position:fixed','top:0','left:0','right:0','z-index:2147483647',
      'background:#8b1111','color:#fff','font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif',
      'padding:14px 18px','box-shadow:0 4px 18px rgba(0,0,0,.35)',
      'display:flex','align-items:flex-start','gap:14px','font-size:14px','line-height:1.4'
    ].join(';');

    const icon = document.createElement('div');
    icon.textContent = '⚠️';
    icon.style.cssText = 'font-size:24px;line-height:1;flex:0 0 auto;margin-top:2px;';

    const text = document.createElement('div');
    text.style.cssText = 'flex:1;min-width:0;';
    const pct = ((result.phishing_probability || 0) * 100).toFixed(1);
    const host = result.host || '';
    const reasons = (result.reasons || []).slice(0, 3);
    text.innerHTML = `
      <div style="font-weight:800;font-size:16px;margin-bottom:4px;">PhishGuard Warning: Possible Phishing Site</div>
      <div style="opacity:.95;">This page (<strong>${escapeHtml(host)}</strong>) was flagged as <strong>PHISHING</strong> with ${pct}% probability.</div>
      <div style="margin-top:6px;font-size:12px;opacity:.92;">Reasons: ${reasons.map(escapeHtml).join(' • ')}</div>
      <div style="margin-top:6px;font-size:12px;opacity:.8;">This is a local ML-based warning. Use your judgment and do not enter passwords or personal information.</div>
    `;

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;gap:8px;flex:0 0 auto;align-items:flex-start;';

    const backBtn = document.createElement('button');
    backBtn.textContent = 'Go back';
    backBtn.style.cssText = btnStyle('#ffffff', '#7a0f0f');
    backBtn.onclick = () => { window.history.length > 1 ? window.history.back() : window.location.href = 'about:blank'; };

    const closeBtn = document.createElement('button');
    closeBtn.textContent = 'I understand';
    closeBtn.style.cssText = btnStyle('transparent', '#fff', '1px solid rgba(255,255,255,.6)');
    closeBtn.onclick = () => removeBanner();

    actions.appendChild(backBtn);
    actions.appendChild(closeBtn);
    banner.appendChild(icon);
    banner.appendChild(text);
    banner.appendChild(actions);

    // Add body padding so banner doesn't cover page content
    const spacer = document.createElement('div');
    spacer.id = BANNER_ID + '-spacer';
    spacer.style.height = '90px';

    const mount = () => {
      if (!document.body) return false;
      document.body.prepend(spacer);
      document.body.prepend(banner);
      return true;
    };
    if (!mount()) {
      document.addEventListener('DOMContentLoaded', mount, { once: true });
    }
  }

  function btnStyle(bg, color, border) {
    return [
      `background:${bg}`, `color:${color}`, `border:${border || 'none'}`,
      'padding:8px 12px','border-radius:8px','font-size:12px','font-weight:700',
      'cursor:pointer','font-family:inherit'
    ].join(';');
  }

  function escapeHtml(s) {
    return String(s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  browser.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === 'PHISHGUARD_WARNING' && msg.result) {
      createBanner(msg.result);
    }
  });
})();
