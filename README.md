# PhishGuard 🛡️

**PhishGuard** is a phishing URL detector that works in **two ways**:

1. **Browser Extension (Firefox)** — scans the URL you visit, shows a warning banner on suspicious pages, and gives a popup report.
2. **Terminal Tool (CLI)** — checks one or many URLs from the command line (useful for scripts, SOC triage, and quick checks).

It uses a **machine-learning model trained on a large labeled URL dataset (411k+ URLs)** and runs **locally/offline** for predictions (no URL is sent to a third-party API).

> Built by **Muthamil Suriyan** (`muthamilsuriya87@gmail.com`)  
> GitHub: https://github.com/Muthamilsuriyan/phishguard

---

## Table of Contents

- [What it does](#what-it-does)
- [Project structure](#project-structure)
- [How it works (end-to-end)](#how-it-works-end-to-end)
- [Dataset](#dataset)
- [Model & features](#model--features)
- [Quick start](#quick-start)
- [Terminal tool usage](#terminal-tool-usage)
- [Firefox extension: run locally (temporary)](#firefox-extension-run-locally-temporary)
- [Firefox extension: build/package](#firefox-extension-buildpackage)
- [How to deploy/publish universally in Firefox (AMO)](#how-to-deploypublish-universally-in-firefox-amo)
- [How to install the published extension (users)](#how-to-install-the-published-extension-users)
- [Q&A (interview-style, line-by-line for key files)](#qa-interview-style-line-by-line-for-key-files)
- [Limitations & security notes](#limitations--security-notes)
- [License](#license)

---

## What it does

- **Detects phishing URLs** based on lexical/structural patterns (length, suspicious keywords, IP host, punycode, subdomains, etc.).
- **Shows probability + reasons** (explainable output) instead of a black-box "bad/good" only.
- **Works offline** after the model is trained/exported.
- **Two interfaces**: CLI for automation and a Firefox extension for real-time browsing protection.

---

## Project structure

```text
phishguard/
├── cli/
│   └── phishguard              # Terminal tool (Python CLI)
├── data/                       # Downloaded datasets (gitignored)
├── extension/                  # Firefox browser extension (MV3)
│   ├── manifest.json
│   ├── model.json              # Exported model used by the extension
│   ├── background/background.js
│   ├── content/content.js
│   ├── popup/popup.html
│   ├── popup/popup.css
│   ├── popup/popup.js
│   └── icons/
├── model/
│   ├── model.joblib            # Python model (gitignored/regeneratable)
│   └── model.json              # Exported model (weights)
├── train/
│   └── train_model.py          # Download dataset + train + evaluate + export
├── requirements.txt
├── LICENSE
└── README.md
```

---

## How it works (end-to-end)

### 1) Training (offline, one-time / retrain anytime)
1. `train/train_model.py` downloads a large labeled URL dataset (CSV).
2. It extracts **lexical features** from each URL (no need to visit the website).
3. It trains a **Logistic Regression** classifier (with standardization).
4. It evaluates on a held-out test set and prints metrics.
5. It exports the model as:
   - `model/model.joblib` for Python/CLI
   - `model/model.json` for the browser extension (weights + scaler + feature order)

### 2) Terminal detection
- `cli/phishguard` loads `model/model.json` (or joblib) and scores the URL(s) you pass.
- It prints a label (`PHISHING` / `LEGITIMATE`), probability, and human-readable reasons.

### 3) Browser extension detection
- The background script loads `extension/model.json` once.
- When you navigate to a page, it scores the tab URL.
- It updates the toolbar badge (`OK` or `!`) and stores the result.
- If flagged as phishing, it:
  - shows a browser notification
  - injects a warning banner into the page (content script)
- The popup shows the current page verdict, probability, reasons, and a manual URL checker.

---

## Dataset

**Primary dataset (used for training):**  
`faizann24/Using-machine-learning-to-detect-malicious-URLs` — `data/data.csv` (raw GitHub URL)

- Rows (after cleaning/dedup): **411,244**
- Labels: `good` (legitimate) / `bad` (phishing/malicious)
- Class distribution: **344,800 legitimate**, **66,444 phishing**
- Source URL: https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv

> The dataset is downloaded automatically by the trainer and cached in `data/` (gitignored because it is large).

---

## Model & features

- **Model:** Logistic Regression (`scikit-learn`) with `StandardScaler`
- **Why Logistic Regression?** Fast, lightweight, interpretable, easy to export weights to JavaScript for the extension.
- **Decision threshold:** `0.65` (tunable)
- **Features (29 lexical features):** URL/host/path lengths, dot/hyphen counts, digit ratio, IP host, subdomain count, suspicious keyword count, brand-in-path mismatch, punycode (`xn--`), shortener detection, entropy, etc.

### Evaluation (held-out 20% test split)

From the included training run on 411,244 rows:

| Metric | Value |
|---|---:|
| Accuracy | 0.8611 |
| Precision (phishing) | 0.5782 |
| Recall (phishing) | 0.5178 |
| F1 (phishing) | 0.5463 |
| ROC-AUC | 0.8334 |
| Threshold | 0.65 |
| Test size | 82,249 |

> Note: This is a lexical model. It is good for fast, offline screening but should not be your only defense. See [Limitations](#limitations--security-notes).

---

## Quick start

### Prerequisites
- Python 3.10+ (tested with Python 3.14)
- Firefox (for the extension)

### 1) Clone
```bash
git clone https://github.com/Muthamilsuriyan/phishguard.git
cd phishguard
```

### 2) Create venv & install deps
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3) Train / (re)generate the model
```bash
python train/train_model.py
```
This will:
- download the dataset into `data/`
- train and evaluate the model
- write `model/model.json`, `model/model.joblib`, and `extension/model.json`

---

## Terminal tool usage

### Check a single URL
```bash
python cli/phishguard "http://paypal.com.secure-login.verify-account.ru/login"
```

### Check multiple URLs
```bash
python cli/phishguard https://google.com http://192.168.0.1/bank/login
```

### Read URLs from a file
```bash
python cli/phishguard -f urls.txt
```

### JSON output (for automation)
```bash
python cli/phishguard --json "https://example.com"
```

### Show extracted features
```bash
python cli/phishguard --features "https://bit.ly/abc"
```

### Exit code behavior
- Exit code `1` if any URL is classified as **PHISHING** (useful in scripts/CI).
- Exit code `0` if all are legitimate.
- Exit code `2` for usage errors.

### Example output
```text
[PHISHING] http://paypal.com.secure-login.verify-account.ru/login
  phishing_probability: 99.98%  (threshold 0.65)
  reasons:
   - No HTTPS
   - Contains 5 suspicious keywords (login/verify/account/etc.)
   - Many subdomains (often used to mimic real sites)
   - High-entropy hostname (looks random/generated)
```

---

## Firefox extension: run locally (temporary)

This is the fastest way to test during development.

1. Open Firefox and go to: `about:debugging#/runtime/this-firefox`
2. Click **"Load Temporary Add-on..."**
3. Select the file: `phishguard/extension/manifest.json`
4. The PhishGuard icon will appear in the toolbar.
5. Visit any website (or a known phishing-style URL pattern) and click the icon to see the verdict.

> Temporary add-ons are removed when Firefox closes (this is normal).

---

## Firefox extension: build/package

### Option A: Simple zip (works for manual upload)
From the repo root:
```bash
cd extension
zip -r ../phishguard-firefox.zip .
```
The zip must contain `manifest.json` at the root of the archive.

### Option B: Using `web-ext` (recommended by Mozilla)
```bash
npm install --global web-ext
cd extension
web-ext lint
web-ext build
```
The built `.zip`/`.xpi` will be created in `extension/web-ext-artifacts/`.

To run with auto-reload during development:
```bash
cd extension
web-ext run
```

---

## How to deploy/publish universally in Firefox (AMO)

"Universally in Firefox" means publishing on **Mozilla Add-ons (AMO)** so anyone can install it from the official store (and it can be signed for normal Firefox).

### Step-by-step (AMO publication)

1. **Prepare the extension**
   - Make sure `extension/manifest.json` has:
     - a unique `browser_specific_settings.gecko.id` (this project uses `phishguard@muthamilsuriyan.dev`)
     - a correct `version`
     - icons and required permissions
   - Ensure `extension/model.json` is included.

2. **Lint the package**
   ```bash
   cd extension
   web-ext lint
   ```
   Fix any errors/warnings that could block signing.

3. **Build the package**
   ```bash
   web-ext build
   ```
   This creates an unsigned zip in `web-ext-artifacts/`.

4. **Create an AMO developer account**
   - Go to: https://addons.mozilla.org/developers/
   - Sign in with a Firefox/Mozilla account.

5. **Submit the add-on**
   - Go to: https://addons.mozilla.org/developers/addon/submit/
   - Choose:
     - **"On this site"** (listed) to make it publicly discoverable on AMO, **or**
     - **"On your own"** (unlisted) if you only want Mozilla to sign it for distribution outside AMO.
   - Upload the built zip.

6. **Provide source code / build instructions (important for ML/model projects)**
   - AMO reviewers may ask how the extension was built and where `model.json` came from.
   - Provide this repository link and mention:
     - model is trained by `python train/train_model.py`
     - exported weights are stored in `extension/model.json`
     - no remote code is executed; prediction runs locally in the background script.

7. **Review & signing**
   - Mozilla reviews the submission. If approved, AMO signs it.
   - You’ll get a signed `.xpi`/listing page.

8. **Publish & update**
   - Bump `version` in `manifest.json` for each release.
   - Rebuild and upload the new version to AMO.

### Unlisted/self-distribution (signed but not listed on AMO)
- Choose **"On your own"** during submission.
- Mozilla signs the extension, and you can host the signed `.xpi` on your website/GitHub Releases for users to install.

### Enterprise / private deployment
- Firefox supports enterprise policies for force-installing extensions (via `policies.json` / Group Policy). 
- For enterprise use, use a signed build (AMO listed or unlisted) and follow Mozilla enterprise policy docs.

---

## How to install the published extension (users)

- **From AMO (listed):** open the add-on page and click **"Add to Firefox"**.
- **From a signed XPI (unlisted/self-hosted):** download the signed `.xpi` and open it in Firefox (or drag-drop into Firefox) and confirm installation.
- **Temporary (dev):** `about:debugging` → "Load Temporary Add-on..." → select `extension/manifest.json`.

---

## Q&A (interview-style, line-by-line for key files)

Below is an interview-style explanation for the important files. (Not every generated binary/icon line is narrated; the focus is on the code and config that matters.)

### `train/train_model.py` (model training & export)

- `#!/usr/bin/env python3` — **Q:** Why a shebang? **A:** Allows running the trainer directly as a script on Unix systems.
- `"""PhishGuard model trainer..."""` — **Q:** What is this module? **A:** A docstring describing purpose, inputs, outputs, and dataset source.
- `from __future__ import annotations` — **Q:** Why this? **A:** Enables postponed evaluation of type hints for compatibility/cleaner annotations.
- `import argparse, json, math, re, urllib.parse, urllib.request` — **Q:** Why these stdlib modules? **A:** CLI args, JSON export, entropy math, regex feature extraction, URL parsing, dataset download.
- `from pathlib import Path` — **Q:** Why `Path`? **A:** Safer, cross-platform path handling.
- `import joblib, numpy as np, pandas as pd` — **Q:** Why these libs? **A:** Model serialization, numeric ops, CSV loading/manipulation.
- `from sklearn...` imports — **Q:** Why scikit-learn? **A:** Provides a reliable ML pipeline (scaler + logistic regression) and evaluation metrics.
- `ROOT = Path(__file__).resolve().parents[1]` — **Q:** What does this do? **A:** Resolves project root based on this file’s location.
- `DATA_DIR = ROOT / "data"; MODEL_DIR = ROOT / "model"` — **Q:** Why fixed dirs? **A:** Keeps datasets/models organized and reproducible.
- `DATA_DIR.mkdir(...); MODEL_DIR.mkdir(...)` — **Q:** Why create dirs? **A:** Ensures training works on a fresh clone.
- `PRIMARY_URL = ...` — **Q:** Why hardcode dataset URL? **A:** Makes training reproducible and one-command.
- `PRIMARY_NAME = "malicious_phish_urls.csv"` — **Q:** Why a local name? **A:** Stable cache filename.
- `SUSPICIOUS_TOKENS = [...]` — **Q:** Why tokens? **A:** Phishing URLs often contain social-engineering words like "login/verify/account".
- `BRANDS = [...]` — **Q:** Why brand list? **A:** Helps detect brand impersonation patterns (e.g., brand name in path but not domain).
- `def download(url, dest):` — **Q:** What does this do? **A:** Downloads dataset with caching and a progress indicator.
- `if dest.exists() and dest.stat().st_size > 0: return dest` — **Q:** Why? **A:** Avoids re-downloading large files.
- `urllib.request.Request(... User-Agent ...)` — **Q:** Why set User-Agent? **A:** Some hosts block default/empty agents; this is a polite identifier.
- `with urllib.request.urlopen(...)` — **Q:** Why stream download? **A:** Handles large files without loading entire content into memory.
- `chunk = r.read(1024 * 1024)` — **Q:** Why 1MB chunks? **A:** Balanced memory and performance.
- `print(...%...)` — **Q:** Why progress? **A:** User feedback during large download.
- `tmp.replace(dest)` — **Q:** Why atomic-ish replace? **A:** Prevents leaving a half-written final file on failure.
- `def shannon_entropy(s):` — **Q:** Why entropy? **A:** Random-looking domains/paths are common in malicious URLs.
- `probs = [s.count(c)/len(s) for c in set(s)]` — **Q:** What’s happening? **A:** Computes character probability distribution.
- `return -sum(p * math.log2(p) for p in probs)` — **Q:** Which formula? **A:** Shannon entropy in bits.
- `def has_ip(host):` — **Q:** Why detect IP hosts? **A:** Phishing often uses raw IPs to avoid domain reputation.
- `re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host)` — **Q:** What does it catch? **A:** IPv4 addresses.
- `def safe_port(p):` — **Q:** Why wrap `p.port`? **A:** Malformed ports in real-world URLs can raise `ValueError`; we fail safe.
- `def extract_features(url):` — **Q:** Core function? **A:** Converts a raw URL string into numeric ML features.
- `url = str(url).strip()` — **Q:** Why? **A:** Normalizes input and handles non-string values.
- `if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url): url_for_parse = "http://" + url` — **Q:** Why add scheme? **A:** `urlparse` needs a scheme to parse host reliably; dataset rows often omit it.
- `p = urllib.parse.urlparse(url_for_parse)` — **Q:** What do we get? **A:** Structured URL components (host, path, query, scheme).
- `host = (p.hostname or "").lower()` — **Q:** Why lowercase? **A:** Domain names are case-insensitive; normalization reduces noise.
- `digits/letters/specials` counts — **Q:** Why? **A:** Phishing URLs often have unusual character composition.
- `parts = [x for x in host.split(".") if x]` — **Q:** Why split host? **A:** To estimate subdomain depth and TLD length.
- `subdomain_count = max(0, len(parts)-2)` — **Q:** Why minus 2? **A:** Rough heuristic: domain + TLD are the last two labels.
- `suspicious_count = sum(... token in full.lower())` — **Q:** What signal? **A:** Social-engineering lure words.
- `brand_mismatch = 1 if (brand_in_path > 0 and brand_in_host == 0) else 0` — **Q:** Why this matters? **A:** `evil.com/paypal/login` is a common impersonation pattern.
- feature dict (`url_length`, `num_dots`, `entropy_host`, `has_punycode`, etc.) — **Q:** Why lexical-only? **A:** Fast, offline, no need to fetch page content.
- `FEATURE_ORDER = list(extract_features("http://example.com").keys())` — **Q:** Why lock order? **A:** Model weights must align with the same feature order in CLI and extension.
- `def load_primary(limit=None):` — **Q:** What does it do? **A:** Loads/cleans dataset, maps labels to binary target.
- `df = df[df["label"].isin(["good","bad"])]` — **Q:** Why filter? **A:** Ensures only known labels are used.
- `df = df.drop_duplicates(subset=["url"])` — **Q:** Why dedupe? **A:** Prevents leakage and overweighting duplicates.
- `df["y"] = (df["label"] == "bad").astype(int)` — **Q:** What is `y`? **A:** Binary target (1 = phishing/bad).
- `def build_feature_matrix(urls):` — **Q:** Why separate function? **A:** Clean transformation from URLs to model input matrix.
- `def train(df):` — **Q:** What happens here? **A:** Split data, train pipeline, compute metrics.
- `train_test_split(... stratify=y)` — **Q:** Why stratify? **A:** Preserves class ratio in train/test splits.
- `Pipeline([("scaler", StandardScaler()), ("clf", LogisticRegression(...))])` — **Q:** Why a pipeline? **A:** Prevents leakage and guarantees same preprocessing at inference.
- `class_weight="balanced"` — **Q:** Why? **A:** Dataset is imbalanced (more legit than phishing).
- `prob = model.predict_proba(X_test)[:,1]` — **Q:** Why probabilities? **A:** Allows threshold tuning and risk scoring.
- `threshold = 0.65` — **Q:** Why not 0.5? **A:** Better precision/false-positive tradeoff for this dataset.
- `metrics = {...}` — **Q:** Why store metrics? **A:** Transparency and debugging; also exported with model.
- `print(classification_report(...))` — **Q:** Why? **A:** Quick human-readable evaluation summary.
- `def export_model(model, metrics):` — **Q:** Why export two formats? **A:** Joblib for Python; JSON weights for browser JS runtime.
- `payload = { scaler_mean, scaler_scale, coef, intercept ... }` — **Q:** Why these fields? **A:** They are enough to reproduce logistic regression inference in JS.
- `ext_model.write_text(...)` — **Q:** Why copy into extension? **A:** Extension can run offline with bundled model.
- `def main():` + argparse `--limit` — **Q:** Why limit? **A:** Fast dev runs without training on full dataset.
- `if __name__ == "__main__": main()` — **Q:** Standard Python entrypoint? **A:** Allows import without auto-running training.

### `cli/phishguard` (terminal tool)

- `#!/usr/bin/env python3` — **Q:** Why executable script? **A:** Can be run directly (`./cli/phishguard ...`).
- Docstring — **Q:** What is this file? **A:** CLI interface for the same detector.
- Imports (`json`, `math`, `re`, `argparse`, etc.) — **Q:** Why stdlib-heavy? **A:** Keeps CLI lightweight and portable.
- `try: import joblib` — **Q:** Why optional? **A:** CLI can work with JSON-only model (no sklearn runtime needed for inference).
- `ROOT/MODEL_JSON/MODEL_JOBLIB` — **Q:** How does CLI find model? **A:** Relative to script location.
- `SUSPICIOUS_TOKENS`, `BRANDS` — **Q:** Why duplicated from trainer? **A:** CLI must compute identical features for consistent scoring.
- `KNOWN_SAFE_DOMAINS` — **Q:** Why allowlist? **A:** Reduces obvious false positives on popular domains; used as UX guardrail.
- `shannon_entropy/has_ip/safe_port/extract_features` — **Q:** Same logic as trainer? **A:** Yes—feature parity is critical for ML inference correctness.
- `extract_features()` returns `(feats, host, scheme_present, scheme)` — **Q:** Why extra values? **A:** Needed for reasons and allowlist handling.
- `load_model()` — **Q:** What order? **A:** Prefers JSON (portable) then joblib fallback.
- `score_url()` — **Q:** What does it compute? **A:** Feature vector -> standardize -> linear score -> sigmoid probability -> label.
- `z = intercept + sum(((x-mean)/scale)*coef)` — **Q:** What is this? **A:** Logistic regression linear function.
- `prob = 1/(1+math.exp(-z))` — **Q:** What is this? **A:** Sigmoid converts score to probability.
- `allowlisted` cap logic — **Q:** Why cap score? **A:** Prevents scary false alarms on known-good domains while still showing raw score.
- `label = "PHISHING" if adjusted_prob >= threshold else "LEGITIMATE"` — **Q:** How is decision made? **A:** Thresholding probability.
- `explain()` — **Q:** Why explanations? **A:** Makes the tool useful and trustworthy; users see *why*.
- `color()` — **Q:** Why ANSI colors? **A:** Better terminal UX; disabled when not a TTY / `NO_COLOR`.
- `print_result()` — **Q:** What does it show? **A:** Label, probability, threshold, reasons, optional note/features.
- `main()` argparse — **Q:** What CLI features? **A:** URLs, file input, JSON output, verbose, custom threshold.
- stdin support — **Q:** Why? **A:** Enables piping (`cat urls.txt | phishguard`).
- exit code `1` when phishing found — **Q:** Why? **A:** Script-friendly automation (fail on detection).

### `extension/manifest.json` (Firefox extension config)

- `"manifest_version": 3` — **Q:** Why MV3? **A:** Modern WebExtension manifest format supported by Firefox.
- `"name"/"version"/"description"` — **Q:** What are these? **A:** Metadata shown in browser/add-on listings.
- `"action".default_popup` — **Q:** What happens on icon click? **A:** Opens the popup UI (`popup/popup.html`).
- `"background".scripts` — **Q:** Why background script? **A:** Central place to load model and score navigations.
- `"permissions": ["tabs","storage","webNavigation","notifications"]` — **Q:** Why each?
  - `tabs`: read active tab URL/result
  - `storage`: cache per-tab results
  - `webNavigation`: detect page navigations
  - `notifications`: warn the user on phishing detection
- `"host_permissions": ["<all_urls>"]` — **Q:** Why? **A:** Needed to monitor/score visited pages and inject content script.
- `"content_scripts"` — **Q:** Why content script? **A:** Displays in-page warning banner on flagged sites.
- `"web_accessible_resources"` includes `model.json` — **Q:** Why? **A:** Background script fetches bundled model via extension URL.
- `"browser_specific_settings.gecko.id"` — **Q:** Why required? **A:** Firefox/AMO uses a stable extension ID for updates/signing.
- `"strict_min_version": "109.0"` — **Q:** Why? **A:** Ensures MV3/background features are available on supported Firefox versions.

### `extension/background/background.js` (scoring engine in the extension)

- Top comment — **Q:** Role of this file? **A:** Background “brain”: loads model, scores URLs, stores results, notifies UI.
- `MODEL_URL = browser.runtime.getURL('model.json')` — **Q:** Why runtime URL? **A:** Accesses the model bundled inside the extension.
- `loadModel()` with caching (`if (MODEL) return MODEL`) — **Q:** Why cache? **A:** Avoids re-fetching/parsing model on every navigation.
- `SUSPICIOUS_TOKENS/BRANDS/KNOWN_SAFE_DOMAINS` — **Q:** Same as CLI? **A:** Yes, to keep feature extraction and UX consistent.
- `shannonEntropy()`, `hasIp()`, `safeUrl()` — **Q:** Purpose? **A:** JS equivalents of Python feature helpers.
- `extractFeatures(rawUrl)` — **Q:** What does it return? **A:** A numeric feature object plus `_host` and `_scheme` for scoring/explanations.
- `URL` / `URLSearchParams` usage — **Q:** Why browser APIs? **A:** Reliable URL parsing in extension environment.
- Feature calculations (`url_length`, `num_dots`, regex counts, etc.) — **Q:** Why mirror Python? **A:** Same feature definitions = same model behavior.
- `sigmoid(z)` with clamp — **Q:** Why clamp? **A:** Prevents floating-point overflow for extreme z values.
- `explain(feats)` — **Q:** Why duplicate explanations? **A:** Popup and banner need human-readable reasons locally.
- `scoreUrl(rawUrl)` — **Q:** Main function? **A:** Loads model, computes linear combination, applies sigmoid, threshold, allowlist cap, returns result object.
- `z += ((x - mean) / scale) * coef` loop — **Q:** What is happening? **A:** Standardization + dot product with logistic regression coefficients.
- `updateBadge()` — **Q:** Why badge? **A:** Immediate visual signal (`!` red for phishing, `OK` green for legit).
- `handleNavigation(details)` — **Q:** When called? **A:** On main-frame navigation commits.
- `if (details.frameId !== 0) return;` — **Q:** Why? **A:** Ignore iframes; score the actual page URL only.
- `browser.storage.local.set(...)` — **Q:** Why store result? **A:** Popup can display latest result even if opened later.
- `browser.notifications.create(...)` — **Q:** Why notify? **A:** Immediate warning when a page is flagged.
- `browser.tabs.sendMessage(... PHISHGUARD_WARNING ...)` — **Q:** Why message content script? **A:** Triggers in-page warning banner.
- `browser.runtime.onMessage.addListener(...)` — **Q:** What messages? **A:** Popup/content requests (`GET_TAB_RESULT`, `SCORE_URL`, `GET_MODEL_INFO`).
- `loadModel().catch(console.error)` — **Q:** Why on startup? **A:** Warm load for faster first scan.

### `extension/content/content.js` (in-page warning banner)

- IIFE `(function () { ... })();` — **Q:** Why? **A:** Avoids leaking variables into the page’s global scope.
- `BANNER_ID` constant — **Q:** Why? **A:** Prevents duplicate banners.
- `createBanner(result)` — **Q:** What does it do? **A:** Builds and injects a visible warning banner at top of page.
- Inline styles — **Q:** Why not rely on page CSS? **A:** Prevents the website’s styles from breaking/hiding the warning.
- Shows probability, host, and reasons — **Q:** Why show reasons? **A:** User trust and actionable context.
- "Go back" and "I understand" buttons — **Q:** Why two actions? **A:** Safe default (leave) + user override.
- `document.body.prepend(...)` / DOMContentLoaded fallback — **Q:** Why? **A:** Works even when script runs at `document_start`.
- `browser.runtime.onMessage` listener — **Q:** What triggers banner? **A:** Background script sends `PHISHGUARD_WARNING` when URL is flagged.

### `extension/popup/popup.html` (popup UI structure)

- Standard HTML5 boilerplate — **Q:** Why? **A:** Popup is a small web page rendered by Firefox.
- `<link rel="stylesheet" href="popup.css" />` — **Q:** Why separate CSS? **A:** Clean structure and maintainability.
- Header (`PhishGuard`, status pill) — **Q:** What does user see first? **A:** Brand + immediate verdict.
- "Current page" card — **Q:** What info? **A:** URL, phishing probability, threshold.
- "Why this verdict" list — **Q:** Why? **A:** Explainability.
- "Check any URL" input + button — **Q:** Why manual check? **A:** Lets user test links before visiting.
- Footer with model info + GitHub link — **Q:** Why? **A:** Transparency and project source.
- `<script src="popup.js"></script>` — **Q:** Why at end? **A:** Ensures DOM elements exist before script binds events.

### `extension/popup/popup.js` (popup logic)

- `$()` helper — **Q:** Why? **A:** Tiny DOM utility for readability.
- `setPill()` — **Q:** What does it do? **A:** Updates status badge color/text (`PHISHING`, `LEGITIMATE`, `N/A`).
- `pct()` — **Q:** Why? **A:** Formats probabilities as percentages.
- `renderResult(result)` — **Q:** Core UI renderer? **A:** Maps scan result object to DOM elements.
- `escapeHtml()` — **Q:** Why important? **A:** Prevents malicious URL/content from injecting HTML into popup.
- `getActiveTab()` + `loadCurrentTab()` — **Q:** How popup gets context? **A:** Queries active tab, asks background for cached/on-demand score.
- Fallback to `SCORE_URL` message — **Q:** Why? **A:** Handles cases where tab wasn’t scored yet.
- `loadModelInfo()` — **Q:** What does it show? **A:** Model type, feature count, AUC (build trust/transparency).
- `manualCheck()` — **Q:** What happens on button click? **A:** Sends URL to background scorer and renders result inline.
- Event listeners for click/Enter — **Q:** UX detail? **A:** Keyboard-friendly manual checking.
- `loadCurrentTab(); loadModelInfo();` — **Q:** Why immediate calls? **A:** Popup populates as soon as opened.

### `README.md` (this file)

- Documents **both modes** (CLI + extension), setup, training, usage, and AMO publishing steps.
- Includes interview-style Q&A so you can explain design decisions and code behavior confidently.
- Includes metrics, dataset source, and limitations for transparency.

---

## Limitations & security notes

- **Lexical-only detection:** The model looks at URL text/features, not page content, SSL certs, DNS, WHOIS, or hosting reputation.
- **False positives/negatives happen:** Some legitimate login URLs may look suspicious; some phishing URLs can look clean.
- **No guarantee of safety:** Use alongside browser security features, password managers, MFA, and common sense.
- **Allowlist is a UX guardrail:** The small known-safe domain cap reduces obvious false alarms but should not be treated as a security proof.
- **Dataset bias:** The model inherits biases from the training dataset (e.g., many dataset URLs lack explicit schemes).

### Good next improvements (if you extend this)
- Add domain reputation/WHOIS age features
- Add content-based features (HTML forms, favicon/domain mismatch)
- Add online learning / feedback loop
- Add Chrome support (MV3 service worker variant)
- Add model calibration and per-class threshold tuning

---

## License

MIT — see [LICENSE](./LICENSE).
