/**
 * PhishGuard content script.
 * Shows a warning banner on pages detected as phishing.
 */

(function () {
  const BANNER_ID = 'phishguard-warning-banner';

  function removeBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();
    const spacer = document.getElementById(BANNER_ID + '-spacer');
    if (spacer) spacer.remove();
  }

  function btnStyle(bg, color, border) {
    return [
      `background:${bg}`, `color:${color}`, `border:${border || 'none'}`,
      'padding:8px 12px', 'border-radius:8px', 'font-size:12px', 'font-weight:700',
      'cursor:pointer', 'font-family:inherit'
    ].join(';');
  }

  function createBanner(result) {
    if (document.getElementById(BANNER_ID)) return;

    const banner = document.createElement('div');
    banner.id = BANNER_ID;
    banner.style.cssText = [
      'position:fixed', 'top:0', 'left:0', 'right:0', 'z-index:2147483647',
      'background:#8b1111', 'color:#fff', 'font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif',
      'padding:14px 18px', 'box-shadow:0 4px 18px rgba(0,0,0,.35)',
      'display:flex', 'align-items:flex-start', 'gap:14px', 'font-size:14px', 'line-height:1.4'
    ].join(';');

    const icon = document.createElement('div');
    icon.textContent = '⚠️';
    icon.style.cssText = 'font-size:24px;line-height:1;flex:0 0 auto;margin-top:2px;';

    const text = document.createElement('div');
    text.style.cssText = 'flex:1;min-width:0;';

    const title = document.createElement('div');
    title.style.cssText = 'font-weight:800;font-size:16px;margin-bottom:4px;';
    title.textContent = 'PhishGuard Warning: Possible Phishing Site';

    const pct = ((result.phishing_probability || 0) * 100).toFixed(1);
    const host = result.host || '';
    const reasons = (result.reasons || []).slice(0, 3);

    const line1 = document.createElement('div');
    line1.style.cssText = 'opacity:.95;';
    line1.appendChild(document.createTextNode('This page ('));
    const hostEl = document.createElement('strong');
    hostEl.textContent = host;
    line1.appendChild(hostEl);
    line1.appendChild(document.createTextNode(') was flagged as '));
    const labelEl = document.createElement('strong');
    labelEl.textContent = 'PHISHING';
    line1.appendChild(labelEl);
    line1.appendChild(document.createTextNode(` with ${pct}% probability.`));

    const line2 = document.createElement('div');
    line2.style.cssText = 'margin-top:6px;font-size:12px;opacity:.92;';
    line2.textContent = `Reasons: ${reasons.join(' • ')}`;

    const line3 = document.createElement('div');
    line3.style.cssText = 'margin-top:6px;font-size:12px;opacity:.8;';
    line3.textContent = 'This is a local ML-based warning. Use your judgment and do not enter passwords or personal information.';

    text.appendChild(title);
    text.appendChild(line1);
    text.appendChild(line2);
    text.appendChild(line3);

    const actions = document.createElement('div');
    actions.style.cssText = 'display:flex;gap:8px;flex:0 0 auto;align-items:flex-start;';

    const backBtn = document.createElement('button');
    backBtn.textContent = 'Go back';
    backBtn.style.cssText = btnStyle('#ffffff', '#7a0f0f');
    backBtn.addEventListener('click', () => {
      if (window.history.length > 1) window.history.back();
      else window.location.href = 'about:blank';
    });

    const closeBtn = document.createElement('button');
    closeBtn.textContent = 'I understand';
    closeBtn.style.cssText = btnStyle('transparent', '#fff', '1px solid rgba(255,255,255,.6)');
    closeBtn.addEventListener('click', () => removeBanner());

    actions.appendChild(backBtn);
    actions.appendChild(closeBtn);
    banner.appendChild(icon);
    banner.appendChild(text);
    banner.appendChild(actions);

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

  browser.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === 'PHISHGUARD_WARNING' && msg.result) {
      createBanner(msg.result);
    }
  });
})();
