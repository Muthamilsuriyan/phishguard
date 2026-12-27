function $(id) { return document.getElementById(id); }

function setPill(label, kind) {
  const pill = $('status-pill');
  pill.textContent = label;
  pill.className = 'pill ' + (kind === 'danger' ? 'pill-danger' : kind === 'safe' ? 'pill-safe' : 'pill-neutral');
}

function pct(n) { return (n * 100).toFixed(1) + '%'; }

function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function setReasons(items) {
  const list = $('reasons');
  clearChildren(list);
  for (const text of items) {
    const li = document.createElement('li');
    li.textContent = text;
    list.appendChild(li);
  }
}

function renderResult(result) {
  if (!result) {
    $('current-url').textContent = 'No scannable page (browser internal page).';
    $('score-num').textContent = '--';
    $('threshold-num').textContent = '--';
    setReasons(['Open a normal website (http/https) to scan it.']);
    setPill('N/A', 'neutral');
    return;
  }
  $('current-url').textContent = result.url;
  $('score-num').textContent = pct(result.phishing_probability);
  $('threshold-num').textContent = pct(result.threshold);
  $('score-num').style.color = result.label === 'PHISHING' ? '#ff8f8f' : '#7ee2a8';

  const reasons = result.reasons && result.reasons.length ? result.reasons : ['No reasons available'];
  setReasons(reasons);

  const note = $('note');
  if (result.allowlisted && result.note) {
    note.textContent = `Note: ${result.note} (raw model: ${pct(result.raw_model_probability)})`;
    note.classList.remove('hidden');
  } else if (result.allowlisted) {
    note.textContent = `Note: Domain is in local known-safe allowlist (raw model: ${pct(result.raw_model_probability)}).`;
    note.classList.remove('hidden');
  } else {
    note.textContent = '';
    note.classList.add('hidden');
  }

  if (result.label === 'PHISHING') setPill('PHISHING', 'danger');
  else setPill('LEGITIMATE', 'safe');
}

async function getActiveTab() {
  const tabs = await browser.tabs.query({ active: true, currentWindow: true });
  return tabs[0];
}

async function loadCurrentTab() {
  try {
    const tab = await getActiveTab();
    if (!tab) { renderResult(null); return; }
    const url = tab.url || '';
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      renderResult(null);
      $('current-url').textContent = url || 'Browser page';
      return;
    }

    // Try cached result first
    let result = await browser.runtime.sendMessage({ type: 'GET_TAB_RESULT', tabId: tab.id });
    if (!result) {
      // Score on demand
      result = await browser.runtime.sendMessage({ type: 'SCORE_URL', url });
    }
    renderResult(result);
  } catch (e) {
    console.error(e);
    $('current-url').textContent = 'Error loading result.';
    setReasons([e && e.message ? e.message : String(e)]);
    setPill('ERROR', 'neutral');
  }
}

async function loadModelInfo() {
  try {
    const info = await browser.runtime.sendMessage({ type: 'GET_MODEL_INFO' });
    $('model-info').textContent = `Model: LR • ${info.features} features • AUC ${info.metrics.roc_auc}`;
  } catch (e) {
    $('model-info').textContent = 'Model: unavailable';
  }
}

function renderManualResult(result) {
  const box = $('manual-result');
  clearChildren(box);
  box.classList.remove('hidden', 'phishing', 'safe');
  box.classList.add(result.label === 'PHISHING' ? 'phishing' : 'safe');

  const title = document.createElement('strong');
  title.textContent = result.label;
  box.appendChild(title);

  const summary = document.createElement('span');
  summary.textContent = ` — ${pct(result.phishing_probability)} phishing probability`;
  box.appendChild(summary);

  const reasonsWrap = document.createElement('div');
  reasonsWrap.style.marginTop = '6px';
  reasonsWrap.style.color = '#c9d7e6';
  const reasons = (result.reasons || []).slice(0, 4);
  for (const r of reasons) {
    const line = document.createElement('div');
    line.textContent = `• ${r}`;
    reasonsWrap.appendChild(line);
  }
  box.appendChild(reasonsWrap);
}

async function manualCheck() {
  const url = $('manual-url').value.trim();
  const box = $('manual-result');
  if (!url) return;
  box.classList.remove('hidden', 'phishing', 'safe');
  clearChildren(box);
  box.textContent = 'Checking...';
  try {
    const result = await browser.runtime.sendMessage({ type: 'SCORE_URL', url });
    renderManualResult(result);
  } catch (e) {
    box.classList.remove('phishing', 'safe');
    box.textContent = 'Error: ' + (e && e.message ? e.message : String(e));
  }
}

$('check-btn').addEventListener('click', manualCheck);
$('manual-url').addEventListener('keydown', (e) => { if (e.key === 'Enter') manualCheck(); });

loadCurrentTab();
loadModelInfo();
