#!/usr/bin/env bash
# MASS-Kalkan | Tek komutla demo (Linux/macOS):  ./run_demo.sh [--offline]
set -e
cd "$(dirname "$0")"
[ -d .venv ] || python3 -m venv .venv
source .venv/bin/activate
python -c "import streamlit, sklearn, plotly" 2>/dev/null || pip install -r requirements.txt
[ -f outputs/metrics.json ] || python run_pipeline.py
[ "$1" = "--offline" ] && export MASS_KALKAN_OFFLINE=1
exec streamlit run dashboard/app.py
