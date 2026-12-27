#!/usr/bin/env python3
"""
PhishGuard model trainer.

Downloads a large labeled URL dataset, extracts lexical features from URLs,
trains a classifier, evaluates it, and exports:
  - model/model.joblib        (Python/CLI)
  - model/model.json          (browser extension, lightweight)

Dataset (large, ~420k rows, URL+label):
  https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv
  Labels: good / bad
"""
from __future__ import annotations

import argparse
import json
import math
import re
import urllib.parse
import urllib.request
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "model"
DATA_DIR.mkdir(exist_ok=True)
MODEL_DIR.mkdir(exist_ok=True)

PRIMARY_URL = "https://raw.githubusercontent.com/faizann24/Using-machine-learning-to-detect-malicious-URLs/master/data/data.csv"
PRIMARY_NAME = "malicious_phish_urls.csv"

SUSPICIOUS_TOKENS = [
    "login", "verify", "update", "secure", "account", "bank", "signin", "ebayisapi",
    "webscr", "password", "paypal", "confirm", "submit", "click", "free", "bonus",
    "prize", "win", "urgent", "suspend", "limited", "apple", "microsoft", "support",
    "billing", "wallet", "crypto", "recover", "unlock",
]

BRANDS = ["paypal", "apple", "google", "microsoft", "amazon", "facebook", "instagram",
          "netflix", "bank", "chase", "wellsfargo", "office365", "outlook"]


def download(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        print(f"[data] using cached {dest} ({dest.stat().st_size} bytes)")
        return dest
    print(f"[data] downloading {url}")
    tmp = dest.with_suffix(dest.suffix + ".part")
    req = urllib.request.Request(url, headers={"User-Agent": "phishguard-trainer/1.0"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        total = r.headers.get("Content-Length")
        total = int(total) if total else None
        read = 0
        while True:
            chunk = r.read(1024 * 1024)
            if not chunk:
                break
            f.write(chunk)
            read += len(chunk)
            if total:
                print(f"\r[data] {read*100//total}% ({read}/{total})", end="", flush=True)
            else:
                print(f"\r[data] {read} bytes", end="", flush=True)
    print()
    tmp.replace(dest)
    print(f"[data] saved {dest}")
    return dest


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def has_ip(host: str) -> int:
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return 1
    if re.fullmatch(r"0x[0-9a-fA-F]+", host):
        return 1
    return 0


def safe_port(p):
    try:
        return p.port
    except Exception:
        return None


def extract_features(url: str) -> dict:
    url = str(url).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url_for_parse = "http://" + url
    else:
        url_for_parse = url
    try:
        p = urllib.parse.urlparse(url_for_parse)
    except Exception:
        p = urllib.parse.urlparse("http://invalid")
    try:
        host = (p.hostname or "").lower()
    except Exception:
        host = ""
    path = p.path or ""
    query = p.query or ""
    full = url_for_parse
    port = safe_port(p)

    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    specials = sum(not c.isalnum() for c in url)
    parts = [x for x in host.split(".") if x]
    subdomain_count = max(0, len(parts) - 2)
    suspicious_count = sum(1 for t in SUSPICIOUS_TOKENS if t in full.lower())
    brand_in_host = sum(1 for b in BRANDS if b in host)
    brand_in_path = sum(1 for b in BRANDS if b in (path + "?" + query).lower())
    brand_mismatch = 1 if (brand_in_path > 0 and brand_in_host == 0) else 0

    return {
        "url_length": len(url),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_underscores": url.count("_"),
        "num_slashes": url.count("/"),
        "num_at": url.count("@"),
        "num_question": url.count("?"),
        "num_equal": url.count("="),
        "num_percent": url.count("%"),
        "num_digits": digits,
        "num_letters": letters,
        "num_specials": specials,
        "digit_ratio": digits / max(1, len(url)),
        "letter_ratio": letters / max(1, len(url)),
        "has_ip": has_ip(host),
        "subdomain_count": subdomain_count,
        "has_port": 1 if port and port not in (80, 443) else 0,
        "suspicious_token_count": suspicious_count,
        "brand_mismatch": brand_mismatch,
        "has_double_slash_redirect": 1 if "//" in path else 0,
        "entropy_host": round(shannon_entropy(host), 4),
        "entropy_path": round(shannon_entropy(path), 4),
        "num_params": len(urllib.parse.parse_qs(query)),
        "is_shortened": 1 if host in {
            "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
            "adf.ly", "bit.do", "cutt.ly", "rb.gy", "shorturl.at"
        } else 0,
        "tld_length": len(parts[-1]) if parts else 0,
        "has_punycode": 1 if "xn--" in host else 0,
    }


FEATURE_ORDER = list(extract_features("http://example.com").keys())


def load_primary(limit: int | None = None) -> pd.DataFrame:
    path = download(PRIMARY_URL, DATA_DIR / PRIMARY_NAME)
    df = pd.read_csv(path)
    df.columns = [c.strip().lower() for c in df.columns]
    if "url" not in df.columns or "label" not in df.columns:
        raise SystemExit(f"Unexpected columns: {df.columns.tolist()}")
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = df["label"].astype(str).str.strip().str.lower()
    df = df[df["label"].isin(["good", "bad"])]
    df = df.drop_duplicates(subset=["url"])
    df = df.dropna(subset=["url", "label"])
    if limit:
        df = df.sample(n=min(limit, len(df)), random_state=42)
    df["y"] = (df["label"] == "bad").astype(int)
    print(f"[data] loaded {len(df)} rows (phish={df['y'].sum()}, legit={(df['y']==0).sum()})")
    return df


def build_feature_matrix(urls: pd.Series) -> pd.DataFrame:
    rows = [extract_features(u) for u in urls]
    return pd.DataFrame(rows, columns=FEATURE_ORDER)


def train(df: pd.DataFrame):
    print("[train] extracting features...")
    X = build_feature_matrix(df["url"])
    y = df["y"].values
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"[train] train={len(X_train)} test={len(X_test)} features={len(FEATURE_ORDER)}")

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", solver="lbfgs")),
    ])
    model.fit(X_train, y_train)
    prob = model.predict_proba(X_test)[:, 1]
    threshold = 0.65
    pred = (prob >= threshold).astype(int)

    metrics = {
        "threshold": threshold,
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "precision": round(float(precision_score(y_test, pred)), 4),
        "recall": round(float(recall_score(y_test, pred)), 4),
        "f1": round(float(f1_score(y_test, pred)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, prob)), 4),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "n_features": len(FEATURE_ORDER),
        "positive_class": "phishing (bad)",
        "negative_class": "legitimate (good)",
        "dataset": "faizann24/Using-machine-learning-to-detect-malicious-URLs (malicious_phish_urls.csv)",
        "dataset_rows_total": int(len(df)),
    }
    print("[eval] metrics:")
    print(json.dumps(metrics, indent=2))
    print("\n[eval] classification report:")
    print(classification_report(y_test, pred, target_names=["legitimate", "phishing"]))
    return model, metrics


def export_model(model: Pipeline, metrics: dict):
    joblib_path = MODEL_DIR / "model.joblib"
    joblib.dump({"model": model, "features": FEATURE_ORDER, "metrics": metrics}, joblib_path)
    print(f"[export] wrote {joblib_path}")

    scaler: StandardScaler = model.named_steps["scaler"]
    clf: LogisticRegression = model.named_steps["clf"]
    payload = {
        "type": "logistic_regression",
        "features": FEATURE_ORDER,
        "scaler_mean": [round(float(x), 8) for x in scaler.mean_],
        "scaler_scale": [round(float(x), 8) for x in scaler.scale_],
        "coef": [round(float(x), 8) for x in clf.coef_[0]],
        "intercept": round(float(clf.intercept_[0]), 8),
        "metrics": metrics,
        "threshold": float(metrics.get("threshold", 0.65)),
    }
    json_path = MODEL_DIR / "model.json"
    json_path.write_text(json.dumps(payload))
    print(f"[export] wrote {json_path} ({json_path.stat().st_size} bytes)")

    ext_model = ROOT / "extension" / "model.json"
    ext_model.write_text(json.dumps(payload))
    print(f"[export] wrote {ext_model}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=None, help="Limit rows for quick test")
    args = ap.parse_args()
    df = load_primary(limit=args.limit)
    model, metrics = train(df)
    export_model(model, metrics)
    print("[done] training complete")


if __name__ == "__main__":
    main()
