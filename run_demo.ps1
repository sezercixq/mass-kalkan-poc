# MASS-Kalkan | Tek komutla demo:  .\run_demo.ps1            (internet olmasa da çalışır)
#   .\run_demo.ps1 -Offline   -> harita altlığı denenmez, düz zemin kullanılır
param([switch]$Offline)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { python -m venv .venv }
& .\.venv\Scripts\Activate.ps1
python -c "import streamlit, sklearn, plotly" 2>$null
if ($LASTEXITCODE -ne 0) { pip install -r requirements.txt }
if (-not (Test-Path outputs\metrics.json)) { python run_pipeline.py }
if ($Offline) { $env:MASS_KALKAN_OFFLINE = "1" }
streamlit run dashboard/app.py
