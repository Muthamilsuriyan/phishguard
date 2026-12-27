#!/usr/bin/env bash
# PhishGuard build/reproduction script for AMO reviewers
# OS: Linux (tested on Arch Linux) / macOS
# Requirements: Python 3.10+ , zip
set -euo pipefail

echo "==> Creating virtual environment"
python3 -m venv .venv
source .venv/bin/activate

echo "==> Installing Python dependencies"
python -m pip install --upgrade pip
pip install -r requirements.txt

echo "==> Downloading dataset and training/exporting model"
# This downloads the public dataset (cached in data/) and regenerates:
#   model/model.joblib
#   model/model.json
#   extension/model.json
python train/train_model.py

echo "==> Packaging Firefox extension (manifest at zip root)"
cd extension
zip -r ../phishguard-firefox.zip . -x "*.DS_Store" -x "*/.DS_Store"
cd ..

echo "==> Done"
echo "Built package: phishguard-firefox.zip"
echo "Model files regenerated: model/model.json, extension/model.json"
