/**
 * PhishGuard background script (MV3, Firefox-compatible).
 * - Loads the exported logistic-regression model (model.json)
 * - Extracts lexical URL features
 * - Scores URLs on navigation and on-demand
 * - Stores per-tab results for the popup
 */

const MODEL_URL = browser.runtime.getURL('model.json');
let MODEL = null;

const SUSPICIOUS_TOKENS = [
  "login","verify","update","secure","account","bank","signin","ebayisapi",
  "webscr","password","paypal","confirm","submit","click","free","bonus",
  "prize","win","urgent","suspend","limited","apple","microsoft","support",
  "billing","wallet","crypto","recover","unlock"
];
const BRANDS = ["paypal","apple","google","microsoft","amazon","facebook","instagram",
  "netflix","bank","chase","wellsfargo","office365","outlook"];

const KNOWN_SAFE_DOMAINS = new Set([
  "google.com","www.google.com","accounts.google.com","github.com","www.github.com",
  "microsoft.com","www.microsoft.com","login.microsoftonline.com","apple.com","www.apple.com",
  "amazon.com","www.amazon.com","paypal.com","www.paypal.com","facebook.com","www.facebook.com",
  "wikipedia.org","www.wikipedia.org","mozilla.org","www.mozilla.org"
]);

async function loadModel() {
  if (MODEL) return MODEL;
  const res = await fetch(MODEL_URL);
  MODEL = await res.json();
  console.log('[PhishGuard] model loaded', MODEL.metrics);
  return MODEL;
}

function shannonEntropy(s) {
  if (!s) return 0;
  const freq = {};
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  let ent = 0;
  for (const c in freq) {
    const p = freq[c] / s.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function hasIp(host) {
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) return 1;
  if (/^0x[0-9a-fA-F]+$/.test(host)) return 1;
  return 0;
}

function safeUrl(raw) {
  try { return new URL(raw); } catch { 
    try { return new URL('http://' + raw); } catch { return null; }
  }
}

function extractFeatures(rawUrl) {
  const u = safeUrl(rawUrl);
  if (!u) return null;
  const host = (u.hostname || '').toLowerCase();
  const path = u.pathname || '';
  const query = u.search ? u.search.slice(1) : '';
  const full = rawUrl;
  const parts = host.split('.').filter(Boolean);
  const subdomainCount = Math.max(0, parts.length - 2);
  const digits = (rawUrl.match(/\d/g) || []).length;
  const letters = (rawUrl.match(/[a-zA-Z]/g) || []).length;
  const specials = (rawUrl.match(/[^a-zA-Z0-9]/g) || []).length;
  const lower = full.toLowerCase();
  const suspiciousCount = SUSPICIOUS_TOKENS.filter(t => lower.includes(t)).length;
  const brandInHost = BRANDS.filter(b => host.includes(b)).length;
  const pathLower = (path + '?' + query).toLowerCase();
  const brandInPath = BRANDS.filter(b => pathLower.includes(b)).length;
  const brandMismatch = (brandInPath > 0 && brandInHost === 0) ? 1 : 0;
  let port = null;
  try { port = u.port ? parseInt(u.port, 10) : null; } catch { port = null; }
  const params = new URLSearchParams(query);

  return {
    url_length: rawUrl.length,
    host_length: host.length,
    path_length: path.length,
    query_length: query.length,
    num_dots: (rawUrl.match(/\./g) || []).length,
    num_hyphens: (rawUrl.match(/-/g) || []).length,
    num_underscores: (rawUrl.match(/_/g) || []).length,
    num_slashes: (rawUrl.match(/\//g) || []).length,
    num_at: (rawUrl.match(/@/g) || []).length,
    num_question: (rawUrl.match(/\?/g) || []).length,
    num_equal: (rawUrl.match(/=/g) || []).length,
    num_percent: (rawUrl.match(/%/g) || []).length,
    num_digits: digits,
    num_letters: letters,
    num_specials: specials,
    digit_ratio: digits / Math.max(1, rawUrl.length),
    letter_ratio: letters / Math.max(1, rawUrl.length),
    has_ip: hasIp(host),
    subdomain_count: subdomainCount,
    has_port: (port && port !== 80 && port !== 443) ? 1 : 0,
    suspicious_token_count: suspiciousCount,
    brand_mismatch: brandMismatch,
    has_double_slash_redirect: path.includes('//') ? 1 : 0,
    entropy_host: +shannonEntropy(host).toFixed(4),
    entropy_path: +shannonEntropy(path).toFixed(4),
    num_params: [...params.keys()].length,
    is_shortened: ["bit.ly","goo.gl","tinyurl.com","t.co","ow.ly","is.gd","buff.ly","adf.ly","bit.do","cutt.ly","rb.gy","shorturl.at"].includes(host) ? 1 : 0,
    tld_length: parts.length ? parts[parts.length - 1].length : 0,
    has_punycode: host.includes('xn--') ? 1 : 0,
    _host: host,
    _scheme: u.protocol.replace(':','')
  };
}

function sigmoid(z) {
  // clamp to avoid overflow
  if (z > 30) return 1;
  if (z < -30) return 0;
  return 1 / (1 + Math.exp(-z));
}

function explain(feats) {
  const reasons = [];
  if (feats.has_ip) reasons.push("URL uses an IP address instead of a domain name");
  if (feats._scheme && feats._scheme !== 'https' && feats._scheme !== 'moz-extension') reasons.push("No HTTPS");
  if (feats.url_length > 75) reasons.push("Unusually long URL");
  if (feats.suspicious_token_count >= 2) reasons.push(`Contains ${feats.suspicious_token_count} suspicious keywords (login/verify/account/etc.)`);
  if (feats.brand_mismatch) reasons.push("Brand name appears in path but not in the domain (possible impersonation)");
  if (feats.num_at > 0) reasons.push("Contains '@' which can hide the real destination");
  if (feats.subdomain_count >= 3) reasons.push("Many subdomains (often used to mimic real sites)");
  if (feats.is_shortened) reasons.push("Uses a URL shortener (destination hidden)");
  if (feats.has_punycode) reasons.push("Uses punycode (xn--) which can disguise look-alike domains");
  if (feats.has_double_slash_redirect) reasons.push("Contains '//' in path (possible redirect trick)");
  if (feats.entropy_host > 3.7) reasons.push("High-entropy hostname (looks random/generated)");
  if (feats.has_port) reasons.push("Uses a non-standard port");
  if (!reasons.length) reasons.push("No strong lexical red flags detected");
  return reasons;
}

async function scoreUrl(rawUrl) {
  const model = await loadModel();
  const feats = extractFeatures(rawUrl);
  if (!feats) return { url: rawUrl, label: 'UNKNOWN', phishing_probability: 0, reasons: ['Could not parse URL'] };

  let z = model.intercept;
  for (let i = 0; i < model.features.length; i++) {
    const name = model.features[i];
    const x = Number(feats[name] ?? 0);
    const mean = model.scaler_mean[i];
    const scale = model.scaler_scale[i] || 1;
    const coef = model.coef[i];
    z += ((x - mean) / scale) * coef;
  }
  const rawProb = sigmoid(z);
  const threshold = model.threshold ?? 0.65;
  const allowlisted = KNOWN_SAFE_DOMAINS.has(feats._host);
  const prob = allowlisted ? Math.min(rawProb, 0.49) : rawProb;
  const label = prob >= threshold ? 'PHISHING' : 'LEGITIMATE';
  const reasons = explain(feats);

  return {
    url: rawUrl,
    host: feats._host,
    label,
    phishing_probability: +prob.toFixed(4),
    raw_model_probability: +rawProb.toFixed(4),
    threshold,
    allowlisted,
    reasons,
    features: Object.fromEntries(model.features.map(n => [n, feats[n]])),
    scoredAt: new Date().toISOString()
  };
}

async function updateBadge(tabId, result) {
  if (!tabId || tabId < 0) return;
  try {
    if (result.label === 'PHISHING') {
      await browser.action.setBadgeText({ tabId, text: '!' });
      await browser.action.setBadgeBackgroundColor({ tabId, color: '#d93025' });
      await browser.action.setTitle({ tabId, title: `PhishGuard: PHISHING (${(result.phishing_probability*100).toFixed(1)}%)` });
    } else {
      await browser.action.setBadgeText({ tabId, text: 'OK' });
      await browser.action.setBadgeBackgroundColor({ tabId, color: '#188038' });
      await browser.action.setTitle({ tabId, title: `PhishGuard: Legitimate (${(result.phishing_probability*100).toFixed(1)}%)` });
    }
  } catch (e) {
    // tab may be gone
  }
}

const tabResults = new Map();

async function handleNavigation(details) {
  if (details.frameId !== 0) return; // main frame only
  const url = details.url || '';
  if (!url.startsWith('http://') && !url.startsWith('https://')) return;
  try {
    const result = await scoreUrl(url);
    tabResults.set(details.tabId, result);
    await browser.storage.session?.set?.({ ['tab_' + details.tabId]: result }).catch(() => {});
    await browser.storage.local.set({ ['tab_' + details.tabId]: result, lastResult: result });
    await updateBadge(details.tabId, result);

    if (result.label === 'PHISHING') {
      // Notify the user
      try {
        await browser.notifications.create('phish-' + details.tabId, {
          type: 'basic',
          iconUrl: browser.runtime.getURL('icons/icon-96.png'),
          title: 'PhishGuard Warning',
          message: `This page looks like phishing (${(result.phishing_probability*100).toFixed(1)}%): ${result.host}`
        });
      } catch (e) { /* notifications may be unavailable */ }

      // Send message to content script to show banner
      try {
        await browser.tabs.sendMessage(details.tabId, { type: 'PHISHGUARD_WARNING', result });
      } catch (e) { /* content script not ready yet */ }
    }
  } catch (e) {
    console.error('[PhishGuard] scoring error', e);
  }
}

browser.webNavigation.onCommitted.addListener(handleNavigation);

browser.runtime.onMessage.addListener((msg, sender) => {
  if (msg?.type === 'GET_TAB_RESULT') {
    const tabId = msg.tabId ?? sender?.tab?.id;
    const cached = tabResults.get(tabId);
    if (cached) return Promise.resolve(cached);
    return browser.storage.local.get('tab_' + tabId).then(v => v['tab_' + tabId] || null);
  }
  if (msg?.type === 'SCORE_URL') {
    return scoreUrl(msg.url);
  }
  if (msg?.type === 'GET_MODEL_INFO') {
    return loadModel().then(m => ({ metrics: m.metrics, features: m.features.length, threshold: m.threshold }));
  }
});

loadModel().catch(console.error);
