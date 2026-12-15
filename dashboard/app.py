# -*- coding: utf-8 -*-
"""
MASS-Kalkan | dashboard/app.py  -  Kurumsal izleme paneli   [Onur Gülbeyoğlu & Ahmet Faruk Sezer]
Çalıştırma:  streamlit run dashboard/app.py        (depo kökünden; açık tema .streamlit/config.toml'dan gelir)

Sekmeler: Canlı İzleme & Risk Analizi · Saldırı Simülasyonu (Red Team) · Model & ROBUST Kıyaslama · Veri Seti Sözlüğü · Adli Bilişim Kayıtları
Kenar çubuğu yoktur: her kontrol, ait olduğu sekmenin içindedir.
Gerçek: Londra ev tüketimi, hava durumu, resmî tatil.  Sentetik: saldırılar, OSOS logu, trafo ölçümü.
"""
import base64
import json
import os
import re
import socket
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st
import streamlit.components.v1 as components
from plotly.subplots import make_subplots

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data_governance import london_loader as ldn  # noqa: E402
from data_governance import telemetry_generator as gen  # noqa: E402
from data_governance.quarantine_manager import sktt_policy_mask  # noqa: E402
from detection_engine import case_view, hybrid_detector as eng  # noqa: E402
from forensics import evidence_packager as vault, tamper_verifier as verifier  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

OUT = ROOT / "outputs"
W, D = gen.HIST_DAYS, gen.DAYS
NW = D - W                                             # analiz penceresi (15 gün)

SC = [   # (anahtar, tür, başlık, açıklama)
    ("SKTT_3000_EVASION", "Saldırı", "SKTT 3.000 kWh Limit Kaçırma", "%25-35 sistematik ölçekleme"),
    ("OSOS_PACKET_REPLAY", "Saldırı", "OSOS Paket Tekrarı (Replay)", "Eski düşük tüketim paketi + nonce hatası"),
    ("OPTICAL_PORT_TAMPER", "Saldırı", "Optik / RS-485 Port Müdahalesi", "Tüketim sıfırlama + port yetki hatası"),
    ("TARIFF_TIME_SHIFT", "Saldırı", "Tarife Saati Kaydırma", "Puant tüketimini geceye kaydırma + saat kayması"),
    ("BENIGN_VACATION", "Kontrol", "Meşru Tüketim Düşüşü (Noel Tatili)", "Gerçek tatil düşüşü; log temiz, alarm üretmemeli"),
    ("CYBER_ONLY", "Kontrol", "Yalnız Siber Olay (Tüketim Normal)", "Tüketim normal; yalnızca log uyarısı, fatura karantinası yok"),
]
SCN = {k: f"[{t}] {b}" for k, t, b, _ in SC}
CONTROL = {"BENIGN_VACATION", "CYBER_ONLY"}
GAP_THR = 0.03                                          # trafo enerji açığı: günlük > %3 (temiz trafoda %99'luk dilim ≈ %3)
EVENTS = ["Replay", "Nonce hatası", "Optik port yetki hatası", "Saat kayması > 120 sn", "Trafo enerji açığı"]
TR = {"SKTT_3000_EVASION": "SKTT limit kaçırma", "OSOS_PACKET_REPLAY": "Paket tekrarı (replay)",
      "OPTICAL_PORT_TAMPER": "Optik port müdahalesi", "TARIFF_TIME_SHIFT": "Tarife kaydırma",
      "BENIGN_VACATION": "Masum tatil", "CYBER_ONLY": "Yalnız siber olay", "NATURAL_DIP": "Doğal düşüş", "NORMAL": "Normal",
      "BILINMEYEN_FDIA": "Bilinmeyen FDIA", "": "—"}
DAY_TR = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"]
BLUE, NAVY, SLATE, RED, GRID = "#0052CC", "#0F172A", "#64748B", "#DC2626", "#E2E8F0"
HOL_BAND = "rgba(241, 245, 249, 0.8)"

# --------------------------------------------------------------------------- grafik teması (tek palet: mavi, lacivert, kırmızı vurgu)
_t = go.layout.Template(pio.templates["plotly_white"])
_t.layout.update(font=dict(family='"Segoe UI", "Inter", -apple-system, "Helvetica Neue", Arial, sans-serif', size=12.5, color="#0F172A"),
                 colorway=["#0052CC", "#0B2A5B", "#DC2626", "#38BDF8", "#F59E0B", "#10B981"],
                 paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                 hoverlabel=dict(bgcolor="#0F172A", font=dict(color="#FFFFFF", size=12.5), bordercolor="#0F172A"),
                 xaxis=dict(gridcolor="#E8EEF5", linecolor="#CBD5E1", zeroline=False, ticks="outside", tickcolor="#CBD5E1"),
                 yaxis=dict(gridcolor="#E8EEF5", linecolor="#CBD5E1", zeroline=False),
                 bargap=0.28, bargroupgap=0.06)
pio.templates["massk"] = _t
pio.templates.default = "massk"

st.set_page_config(page_title="MASS-Kalkan | Enerji Veri Bütünlüğü", layout="wide", initial_sidebar_state="collapsed")

st.markdown("""
<style>
#MainMenu, header, footer {visibility: hidden;}
.stAppDeployButton, [data-testid="stToolbar"], [data-testid="stDecoration"] {display: none;}
.block-container {padding-top: 1.6rem; max-width: 1480px;}
html, body, [class*="css"] {font-family: "Inter", "Segoe UI", "Helvetica Neue", Arial, sans-serif;}
h1, h2, h3, h4 {color: #0F172A; letter-spacing: -0.01em;}
.topbar {display:flex; justify-content:space-between; align-items:flex-end; border-bottom:1px solid #E2E8F0;
         padding-bottom:12px; margin-bottom:14px;}
.topbar .t {font-size:1.45rem; font-weight:650; color:#0F172A; line-height:1.25;}
.topbar .s {font-size:.86rem; color:#64748B; margin-top:3px;}
.topbar .st {font-size:.86rem; color:#334155; white-space:nowrap;}
.topbar .st b {color:#0F172A;}
.kpi {background:#FFFFFF; border:1px solid #E2E8F0; border-radius:6px; padding:12px 16px; height:100%;}
.kpi.alert {border-left:3px solid #DC2626;}
.kpi .lb {color:#64748B; font-size:.74rem; text-transform:uppercase; letter-spacing:.05em; font-weight:600;}
.kpi .vl {color:#0F172A; font-size:1.75rem; font-weight:650; line-height:1.25; font-variant-numeric:tabular-nums;}
.kpi .sb {color:#64748B; font-size:.8rem;}
[data-testid="stMetric"] {background:#FFFFFF; border:1px solid #E2E8F0; border-radius:6px; padding:12px 16px;}
[data-testid="stMetricLabel"] p {color:#64748B; font-size:.78rem; text-transform:uppercase; letter-spacing:.04em;}
[data-testid="stMetricValue"] {color:#0F172A;}
.infobar {background:#F8FAFC; border:1px solid #E2E8F0; border-radius:6px; padding:9px 14px; font-size:.9rem;
          color:#0F172A; margin:6px 0 10px 0;}
.feed {background:#FFFFFF; border:1px solid #E2E8F0; border-left:3px solid #DC2626; border-radius:6px;
       padding:7px 12px; margin-bottom:6px; font-size:.84rem; color:#0F172A;}
.feed.warn {border-left-color:#94A3B8;}
.feed .d {color:#64748B; float:right; font-variant-numeric:tabular-nums;}
.srcbox {background:#F8FAFC; border:1px solid #E2E8F0; border-radius:6px; padding:10px 12px; font-size:.8rem; color:#334155;}
.srcbox table {width:100%; border-collapse:collapse;}
.srcbox td {padding:3px 0; border-bottom:1px solid #E2E8F0; vertical-align:top;}
.srcbox tr:last-child td {border-bottom:none;}
.srcbox td:last-child {text-align:right; color:#0F172A; font-weight:600;}
button[data-testid="stBaseButton-primary"] {background:#0052CC; border:1px solid #0052CC; color:#FFFFFF; border-radius:6px;}
button[data-testid="stBaseButton-primary"]:hover {background:#0747A6; border-color:#0747A6; color:#FFFFFF;}
button[data-testid="stBaseButton-secondary"] {background:#FFFFFF; border:1px solid #CBD5E1; color:#0F172A; border-radius:6px;}
button[data-testid="stBaseButton-secondary"]:hover {border-color:#0052CC; color:#0052CC;}
[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"], [data-testid="collapsedControl"] {display:none;}
.mtitle {font-size:1.15rem; font-weight:650; color:#0F172A; line-height:1.3;}
.msub {font-size:.82rem; color:#64748B;}
.riskbox {text-align:right; white-space:nowrap;}
.riskbox .rs {font-size:2rem; font-weight:700; color:#0F172A; font-variant-numeric:tabular-nums; margin-right:8px;}
.chip {display:inline-block; padding:3px 10px; border-radius:4px; font-size:.78rem; font-weight:650; letter-spacing:.04em;}
.chip.alarm {background:#FEE2E2; color:#B91C1C;}
.chip.watch {background:#FEF3C7; color:#92400E;}
.chip.ok {background:#F1F5F9; color:#334155;}
.decision {background:#F8FAFC; border:1px solid #E2E8F0; border-left:3px solid #0052CC; border-radius:6px;
           padding:10px 14px; font-size:.92rem; color:#0F172A; margin-top:8px;}
.decision.alarm {border-left-color:#DC2626;}
.sctag {font-size:.7rem; font-weight:650; letter-spacing:.06em; text-transform:uppercase; color:#0052CC;}
.sctag.att {color:#DC2626;}
.sctitle {font-size:.98rem; font-weight:650; color:#0F172A; margin:2px 0;}
.scdesc {font-size:.82rem; color:#64748B; min-height:2.4em;}
.stTabs [data-baseweb="tab-list"] {gap:4px; border-bottom:1px solid #E2E8F0;}
.stTabs [data-baseweb="tab"] {height:42px; padding:0 14px; color:#475569;}
.stTabs [aria-selected="true"] {color:#0052CC;}

/* ---- görsel cila ---- */
.stApp {background:linear-gradient(180deg,#F1F5F9 0%,#FFFFFF 260px);}
.hero {background:linear-gradient(120deg,#0B1B3F 0%,#0A3D91 55%,#0052CC 100%); border-radius:12px; padding:22px 28px 20px 28px;
       color:#FFFFFF; box-shadow:0 8px 24px rgba(11,27,63,.22); margin-bottom:14px; position:relative; overflow:hidden;}
.hero:after {content:""; position:absolute; right:-60px; top:-80px; width:300px; height:300px; border-radius:50%;
             background:radial-gradient(circle,rgba(255,255,255,.14),rgba(255,255,255,0) 70%);}
.hero .row {display:flex; justify-content:space-between; align-items:flex-start; gap:16px; position:relative; z-index:1;}
.hero .brand {font-size:.74rem; letter-spacing:.14em; text-transform:uppercase; color:#93C5FD; font-weight:650;}
.hero .ht {font-size:1.75rem; font-weight:700; line-height:1.2; letter-spacing:-.01em; margin-top:4px;}
.hero .hs {font-size:.9rem; color:#CBD5E1; margin-top:6px; max-width:760px;}
.hero .pill {display:inline-flex; align-items:center; gap:7px; background:rgba(255,255,255,.12); border:1px solid rgba(255,255,255,.25);
             border-radius:999px; padding:5px 13px; font-size:.8rem; white-space:nowrap;}
.hero .dot {width:8px; height:8px; border-radius:50%; background:#34D399; box-shadow:0 0 0 0 rgba(52,211,153,.7); animation:pulse 2s infinite;}
@keyframes pulse {70% {box-shadow:0 0 0 8px rgba(52,211,153,0);} 100% {box-shadow:0 0 0 0 rgba(52,211,153,0);}}
.hstats {display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-top:18px; position:relative; z-index:1;}
.hstat {background:rgba(255,255,255,.09); border:1px solid rgba(255,255,255,.16); border-radius:10px; padding:10px 14px;}
.hstat .v {font-size:1.55rem; font-weight:700; font-variant-numeric:tabular-nums; line-height:1.2;}
.hstat .v small {font-size:.8rem; font-weight:500; color:#BFDBFE; margin-left:4px;}
.hstat .l {font-size:.72rem; color:#BFDBFE; text-transform:uppercase; letter-spacing:.06em; margin-top:2px;}
.kpi {margin-bottom:10px; box-shadow:0 1px 2px rgba(15,23,42,.05); transition:box-shadow .15s, transform .15s; border-top:3px solid #0052CC;}
.kpi.alert {border-top-color:#DC2626;}
.kpi:hover {box-shadow:0 6px 16px rgba(15,23,42,.10); transform:translateY(-1px);}
[data-testid="stMetric"], .feed, .decision, .infobar {box-shadow:0 1px 2px rgba(15,23,42,.04);}
[role="tablist"] {background:#FFFFFF; border:1px solid #E2E8F0; border-radius:10px; padding:4px; gap:2px;
                  box-shadow:0 1px 2px rgba(15,23,42,.04);}
[role="tab"] {border-radius:7px; height:38px; font-weight:550; padding:0 14px;}
[role="tab"][aria-selected="true"] {background:#EFF6FF; color:#0052CC;}
[role="tablist"] > div:not([role="tab"]) {display:none;}
[data-testid="stDataFrame"] {border-radius:8px; overflow:hidden;}
.stButton button {font-weight:600; transition:box-shadow .15s;}
.stButton button:hover {box-shadow:0 2px 8px rgba(0,82,204,.18);}
.foot {text-align:center; color:#94A3B8; font-size:.78rem; padding:22px 0 8px 0; border-top:1px solid #E2E8F0; margin-top:28px;}
/* ---- görsel cila 2: tipografi, hareket, kart ikonları ---- */
html, body, [class*="css"], .stApp {font-family:"Segoe UI","Inter",-apple-system,"Helvetica Neue",Arial,sans-serif; -webkit-font-smoothing:antialiased;}
.block-container {padding-top:1.2rem; padding-bottom:3rem;}
h5, [data-testid="stMarkdownContainer"] h5 {font-size:1.02rem !important; font-weight:700 !important; color:#0F172A; margin-top:.6rem;
    padding-left:10px; border-left:3px solid #0052CC; line-height:1.25;}
h4, [data-testid="stMarkdownContainer"] h4 {font-size:1.2rem !important; font-weight:700 !important;}
@keyframes fadeUp {from {opacity:0; transform:translateY(8px);} to {opacity:1; transform:none;}}
[role="tabpanel"] {animation:fadeUp .35s ease-out;}
.hero {animation:fadeUp .6s ease-out;}
.hero .ht {font-size:2rem; letter-spacing:-.02em;}
.hero:before {content:""; position:absolute; inset:0; opacity:.35;
    background-image:linear-gradient(rgba(255,255,255,.06) 1px, transparent 1px), linear-gradient(90deg, rgba(255,255,255,.06) 1px, transparent 1px);
    background-size:34px 34px; mask-image:linear-gradient(120deg, transparent 30%, #000 100%); -webkit-mask-image:linear-gradient(120deg, transparent 30%, #000 100%);}
.hstat {backdrop-filter:blur(4px); transition:transform .2s, background .2s;}
.hstat:hover {transform:translateY(-2px); background:rgba(255,255,255,.15);}
.hstat .v {font-size:1.7rem;}
.kpi {position:relative; border-radius:10px; padding:14px 18px;
      background:linear-gradient(180deg,#FFFFFF 0%,#FAFCFF 100%);}
.kpi .ic {position:absolute; right:14px; top:12px; width:34px; height:34px; border-radius:9px; background:#EFF6FF;
          display:flex; align-items:center; justify-content:center; font-size:1.05rem;}
.kpi.alert .ic {background:#FEF2F2;}
.kpi .vl {font-size:1.9rem; letter-spacing:-.02em;}
.kpi .lb {letter-spacing:.07em;}
.chip {border-radius:999px; padding:3px 12px;}
.sctag {display:inline-block; padding:2px 8px; border-radius:999px; background:#EFF6FF;}
.sctag.att {background:#FEF2F2;}
[data-testid="stExpander"] {border:1px solid #E2E8F0 !important; border-radius:10px !important; background:#FFFFFF; box-shadow:0 1px 2px rgba(15,23,42,.04);}
[data-testid="stExpander"] summary {font-weight:600; color:#0F172A;}
[data-testid="stVerticalBlockBorderWrapper"] {border-radius:10px;}
[data-testid="stAlert"] {border-radius:10px;}
button[data-testid="stBaseButton-primary"] {background:linear-gradient(135deg,#0052CC,#0A3D91); border:none; box-shadow:0 2px 6px rgba(0,82,204,.25); border-radius:8px;}
button[data-testid="stBaseButton-primary"]:hover {background:linear-gradient(135deg,#0A3D91,#0B2A5B); box-shadow:0 4px 12px rgba(0,82,204,.35);}
button[data-testid="stBaseButton-secondary"] {border-radius:8px;}
button[disabled], button[data-testid="stBaseButton-primary"][disabled] {background:#E2E8F0 !important; color:#64748B !important; box-shadow:none !important; border:1px solid #CBD5E1 !important; cursor:not-allowed;}
::selection {background:#BFDBFE;}
::-webkit-scrollbar {width:10px; height:10px;} ::-webkit-scrollbar-thumb {background:#CBD5E1; border-radius:8px;}
.stCaption, [data-testid="stCaptionContainer"] {color:#64748B;}
.hero .row {align-items:center;}
.hero .logo {flex:0 0 auto; margin-right:18px; filter:drop-shadow(0 4px 10px rgba(0,0,0,.35));}
.hero .slogan {font-size:1.02rem; font-weight:600; color:#7DD3FC; margin-top:6px; letter-spacing:.01em;}
.pcs {display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin:0 0 12px 0;}
.pc {background:#FFFFFF; border:1px solid #E2E8F0; border-radius:10px; padding:12px 16px; box-shadow:0 1px 2px rgba(15,23,42,.05); border-left:3px solid #0052CC;}
.pc:nth-child(1) {border-left-color:#DC2626;}
.pc .pt {font-size:.72rem; font-weight:700; letter-spacing:.12em; color:#64748B;}
.pc .pd {font-size:.88rem; color:#0F172A; margin-top:3px; line-height:1.45;}
.story {background:linear-gradient(120deg,#EFF6FF,#FFFFFF); border:1px solid #BFDBFE; border-left:4px solid #0052CC; border-radius:10px; padding:12px 18px; margin-bottom:8px;}
.story .sn {font-size:.72rem; font-weight:700; letter-spacing:.12em; color:#0052CC;}
.story .st1 {font-size:1.3rem; font-weight:700; color:#0F172A; margin-top:2px;}
.story .st2 {font-size:.98rem; color:#334155; margin-top:2px;}
@media (max-width:1100px) {.pcs {grid-template-columns:1fr;}}
.cmp {background:#FFFFFF; border:1px solid #E2E8F0; border-radius:10px; padding:10px 16px; box-shadow:0 1px 2px rgba(15,23,42,.05);}
.cmp .ct {font-size:.74rem; font-weight:700; letter-spacing:.08em; color:#64748B; text-transform:uppercase; margin-bottom:6px;}
.cmp .cr {display:flex; align-items:center; gap:12px; margin:5px 0;}
.cmp .cl {width:170px; font-size:.86rem; color:#334155;}
.cmp .trk {position:relative; flex:1; height:12px; background:#EEF2F7; border-radius:999px; overflow:visible;}
.cmp .fill {height:100%; border-radius:999px; transition:width .6s ease;}
.cmp .fill.b {background:#94A3B8;} .cmp .fill.h {background:linear-gradient(90deg,#0052CC,#0B2A5B);}
.cmp .thr {position:absolute; left:50%; top:-4px; width:2px; height:20px; background:#DC2626; border-radius:2px;}
.cmp b {width:62px; text-align:right; font-variant-numeric:tabular-nums;}
.cmp .cn {font-size:.78rem; color:#64748B; margin-top:4px;}
.logos {display:flex; align-items:center; gap:20px; background:#FFFFFF; border:1px solid #E2E8F0; border-radius:10px; padding:10px 18px; margin:0 0 10px 0;}
.logos .lt {font-size:.72rem; font-weight:700; letter-spacing:.1em; color:#64748B; text-transform:uppercase; white-space:nowrap;}
.logos .lrow {display:flex; align-items:center; gap:44px; flex:1; justify-content:center; flex-wrap:wrap;}
.logos .lg {height:56px; display:flex; align-items:center;}
.logos img {height:56px !important; width:auto !important; max-width:200px; object-fit:contain; display:block;}
@keyframes popIn {from {opacity:0; transform:translateY(14px) scale(.97);} to {opacity:1; transform:none;}}
[data-testid="stDialog"] [role="dialog"] {animation:popIn .3s cubic-bezier(.2,.8,.2,1); border-radius:14px; box-shadow:0 24px 60px rgba(15,23,42,.35);}
[data-testid="stDialog"] {backdrop-filter:blur(2px);}
@media (max-width:1100px) {.hstats {grid-template-columns:repeat(2,1fr);} .hero .ht {font-size:1.3rem;}}
</style>
""", unsafe_allow_html=True)


_ICONS = [("sayaç", "🔌"), ("karantina", "🛡️"), ("klasik", "📉"), ("yanlış", "🎯"), ("kayıp", "💰"), ("kaçan", "⚠️"), ("kritik", "🚨"),
          ("riskli", "🔥"), ("bölge", "📍"), ("iş emri", "🧰"), ("f1", "📊"), ("karar", "🧠"), ("gerçek", "🔎"), ("vektör", "🧭"),
          ("enerji", "⚡"), ("parasal", "💸"), ("yakalanan", "✅"), ("recall", "✅"), ("precision", "🎯"), ("toplam", "🧮")]


_DEC = re.compile(r"(?<![\d.])(\d+)\.(\d{1,2})(?!\d)")


def tr_dec(txt):
    """Ondalık ayracı Türkçe virgüle çevirir (3.0 -> 3,0); binlik noktalı sayılara (4.230) dokunmaz."""
    return _DEC.sub(r"\1,\2", str(txt))


def card(label, value, sub="", alert=False):
    low = label.lower()
    ic = next((e for k, e in _ICONS if k in low), "📊")
    return (f'<div class="kpi{" alert" if alert else ""}"><div class="ic">{ic}</div><div class="lb">{label}</div>'
            f'<div class="vl">{tr_dec(value)}</div><div class="sb">{tr_dec(sub)}</div></div>')


def show_html(h, height):
    """Eski/yeni Streamlit sürümleriyle uyumlu HTML gömme."""
    if hasattr(st, "iframe"):
        st.iframe(h, height=height)
    else:
        components.html(h, height=height, scrolling=True)


_AYLAR = ["Oca", "Şub", "Mar", "Nis", "May", "Haz", "Tem", "Ağu", "Eyl", "Eki", "Kas", "Ara"]


def tr_date_axis(fig, dates, every=7, **kw):
    """Tarih ekseninde Türkçe ay kısaltmaları (15 Ara gibi)."""
    d = pd.to_datetime(pd.Series(list(dates))).dt.normalize().drop_duplicates().reset_index(drop=True)
    sel = d.iloc[::every]
    fig.update_xaxes(tickmode="array", tickvals=list(sel), ticktext=[f"{x.day} {_AYLAR[x.month - 1]}" for x in sel], **kw)


def pshow(fig, height):
    title = fig.layout.title.text
    if title:
        st.markdown(f"**{title}**")
    fig.update_layout(template="massk", height=height, margin=dict(l=8, r=8, t=30, b=8), title=dict(text=""),
                      font=dict(family="Inter, Segoe UI, Arial, sans-serif", size=12, color=NAVY),
                      legend=dict(orientation="h", y=1.0, yanchor="bottom", x=0, bgcolor="rgba(0,0,0,0)"))
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})


def hol_bands(fig, days, hol, **kw):
    for d, h in zip(days, hol):
        if h:
            fig.add_vrect(x0=d - pd.Timedelta(hours=12), x1=d + pd.Timedelta(hours=12), fillcolor=HOL_BAND,
                          line_width=0, layer="below", **kw)


@st.cache_resource(ttl=120)
def map_style():
    """Harita altlığı: internet varsa OpenStreetMap, yoksa (veya MASS_KALKAN_OFFLINE=1) çevrimdışı düz altlık.
    Çevrimdışıyken trafo/hane noktaları ve kapsama daireleri yine çizilir; yalnızca sokak haritası görünmez."""
    if os.environ.get("MASS_KALKAN_OFFLINE", "").strip() not in ("", "0"):
        return "white-bg"
    try:
        socket.create_connection(("tile.openstreetmap.org", 443), timeout=1.5).close()
        return "open-street-map"
    except OSError:
        return "white-bg"


MAP_NOTE = ("Çevrimdışı mod: sokak haritası yüklenemedi, noktalar ve kapsama alanları düz zeminde gösteriliyor."
            " İnternet varken harita altlığı otomatik gelir.")


# --------------------------------------------------------------------------- kurum logoları (assets/logos; dosya yoksa şerit hiç görünmez)
LOGO_DIR = ROOT / "assets" / "logos"
LOGOS = [("ege", "Ege Üniversitesi"), ("aydem", "Aydem Perakendecilik"), ("gediz", "Gediz Perakendecilik"), ("egeteknopark", "Ege Teknopark")]
_MIME = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml", ".webp": "image/webp"}


@st.cache_resource
def logo_strip_html():
    items = []
    for stem, name in LOGOS:
        f = next((q for ext in _MIME for q in [LOGO_DIR / f"{stem}{ext}"] if q.exists()), None)
        if f:
            b64 = base64.b64encode(f.read_bytes()).decode()
            items.append(f'<div class="lg"><img src="data:{_MIME[f.suffix.lower()]};base64,{b64}" alt="{name}" title="{name}"></div>')
    if not items:
        return ""
    return ('<div class="logos"><div class="lrow">' + "".join(items) + '</div></div>')


# --------------------------------------------------------------------------- önbellek
@st.cache_resource
def get_model():
    return eng.get_or_train_model()


@st.cache_resource
def get_clean_features():
    return eng.extract_features(get_clean_world())


@st.cache_resource
def get_clean_world():
    return gen.make_london_world(seed=777)


@st.cache_resource
def get_live():
    """Canlı izleme: tüm 800 sayaç için model skorları + alarmın düştüğü gün (etiket kullanılmaz)."""
    models = get_model()
    w = sim.simulate_world(seed=777)
    X = eng.extract_features(w)
    p_h = models["hybrid"].predict_proba(X[eng.HYBRID_FEATURES])[:, 1]
    p_b = models["baseline"].predict_proba(X[eng.CONS_FEATURES])[:, 1]
    daily_r = w["reported"].sum(2)
    dow = pd.date_range(gen.START, periods=D).dayofweek.values
    exp = np.zeros_like(daily_r)
    for k in range(7):
        exp[:, dow == k] = daily_r[:, :W][:, dow[:W] == k].mean(1, keepdims=True)
    drop = (daily_r < 0.7 * exp) & (w["holiday"][None, :] == 0)
    net = w["net"]
    cyber = (net["replay"] + net["nonce"] + net["optical"] > 0) | (net["drift"] > 120)
    flag = (drop | cyber)[:, W:]
    ev = np.where(flag.any(1), flag.argmax(1), NW - 1)      # ilk anomali günü; yoksa pencere sonu
    m = w["meters"]
    df = pd.DataFrame({"i": np.arange(len(m)), "Sayaç": m.meter_id.values, "Trafo": m.dtr_id.values,
                       "p_mk": p_h, "p_bl": p_b, "ev": ev, "lab": w["labels"].label.values})
    df["vektor"] = [eng.infer_vector(X.iloc[i]) if p_h[i] >= .5 else "" for i in range(len(m))]
    idx = m.dtr_idx.values                              # trafo enerji açığı (gün bazında, oransal)
    dsum = w["dtr"].sum(2) / (1 + w["dtr_loss"][:, None])
    mem = np.stack([daily_r[idx == g].sum(0) for g in range(gen.N_DTR)])
    gap = (dsum - mem) / np.maximum(dsum, 1e-9)
    return dict(w=w, df=df, daily_r=daily_r, exp=exp, X=X, gap=gap, gapkwh=dsum - mem)


def explain(res, vec, is_att, daily_r, daily_t, exp, x, w):
    """Teknik bilgisi olmayanlar için sade anlatım (Markdown)."""
    key_r = res["key"]
    rep_s, tru_s, exp_s = daily_r[W:].sum(), daily_t[W:].sum(), exp[W:].sum()
    gap = tru_s - rep_s
    hol = ", ".join(str(w["days"][d].date()) for d in range(W, D) if w["holiday"][d]) or "yok"
    story = {
        "SKTT_3000_EVASION": (f"Bir saldırgan, evin yıllık tüketimi **3.000 kWh** sınırını aşmasın diye sayacın merkeze gönderdiği rakamı "
                              f"**%25-35 küçülttü**. Ev 15 günde gerçekte **{tru_s:.0f} kWh** harcadı ama merkeze **{rep_s:.0f} kWh** göründü "
                              f"(**{gap:.0f} kWh** eksik). Amaç, kanunun getireceği sınırın altında kalmak."),
        "OSOS_PACKET_REPLAY": (f"Saldırgan, sayacın **eski ve düşük tüketimli kayıtlarını tekrar tekrar** merkeze gönderdi (fotokopi gibi). "
                               f"Ev gerçekte **{tru_s:.0f} kWh** harcadı, merkeze **{rep_s:.0f} kWh** göründü."),
        "OPTICAL_PORT_TAMPER": (f"Saldırgan sayacın **optik/RS-485 portuna** yetkisiz bağlandı ve okumayı **sıfıra** çekti. Ev tüketmeye devam etti "
                                f"(**{tru_s:.0f} kWh**) ama merkeze neredeyse hiçbir şey (**{rep_s:.0f} kWh**) gitmedi."),
        "TARIFF_TIME_SHIFT": (f"Saldırgan sayacın **saatini kaydırdı**. Pahalı akşam saatlerindeki (17-22) tüketim, ucuz gece saatleri (00-06) gibi "
                              f"kaydedildi. **Toplam kWh neredeyse aynı** ({rep_s:.0f} ve {tru_s:.0f}) ama fatura düşer; bu yüzden toplamlara bakan "
                              f"basit kontroller bunu kaçırır."),
        "CYBER_ONLY": (f"Bu da **saldırı değil**. Sayacın günlüğüne tek seferlik bir **optik port yetki hatası** ve tek bir **nonce hatası** düştü, "
                       f"ama tüketim normal (**{rep_s:.0f} kWh**, beklenen **{exp_s:.0f} kWh**). Log uyarısı kaydedilir, fatura karantinaya alınmaz."),
        "BENIGN_VACATION": (f"Bu **saldırı değil**. Hane Noel tatiline gitmiş, gerçekten az elektrik harcamış (**{tru_s:.0f} kWh**, normalde "
                            f"**{exp_s:.0f} kWh**). Düşüş gerçek ve masum."),
    }[key_r]
    if is_att:
        verdict = (f"Sistem bunu **saldırı** olarak işaretledi (olasılık %{res['p_h']*100:.0f}) ve faturalandırmayı **durdurdu (karantina)**. "
                   f"Atfedilen yöntem: **{TR.get(vec, vec)}**.")
    elif key_r == "CYBER_ONLY":
        verdict = "Sistem bunu **saldırı saymadı**. Tek seferlik log olayları tüketim ve trafo ölçümüyle çelişmiyor; yalnızca uyarı olarak kalır, karantina yok."
    elif key_r == gen.BENIGN:
        verdict = "Sistem bunu **saldırı saymadı**. Çünkü ağ kayıtları temiz ve trafodaki enerji de aynı oranda düştü: düşüşün sebebi fiziksel, siber değil."
    else:
        verdict = "Sistem bu sayaçta bir saldırı bulamadı (yanlış negatif)."
    how = {
        "SKTT_3000_EVASION": "Sayacın raporu düştü, ama **trafo** (mahalleyi besleyen büyük cihaz) aynı enerjiyi vermeye devam etti. Trafodan çıkan ile sayaçların toplamı tutmayınca 'bir yerde enerji kayıp' denir. Kaybın hangi sayaçtan geldiği, trafonun **saat saat** ölçümü ile her evin saat saat profili karşılaştırılarak bulunur. Bu yöntem en zor olanıdır; her zaman yakalanmaz (ölçümde yaklaşık 5 saldırıdan 4'ü).",
        "OSOS_PACKET_REPLAY": "Ağ kayıtlarında aynı paketin tekrar geldiği (**replay**) ve tek kullanımlık doğrulama kodunun (**nonce**) hatalı olduğu görüldü.",
        "OPTICAL_PORT_TAMPER": "Ağ kaydında **optik porttan yetkisiz giriş denemesi** var ve gün boyu okumalar sıfır.",
        "TARIFF_TIME_SHIFT": "Sayacın saati sunucunun saatinden **2 dakikadan fazla** sapmış (saat kayması). Normal sayaçlarda bu sapma birkaç saniyedir.",
        "CYBER_ONLY": "Tüketim beklenen profille uyumlu ve trafo enerji dengesi tutuyor. Tek bir port/nonce hatası, tekrarlayan bir saldırı imzası değildir. (Birkaç gün süren saat kayması ise tarife kaydırma imzasına benzediği için alarm üretir.)",
        "BENIGN_VACATION": "Hava ve tatil bilgisi de yardım eder: tatil günlerinde tüketimin değişmesi beklenen bir şeydir.",
    }[key_r]
    return f"""
#### Sade anlatım

**1) Ne oldu?**
{story}

**2) Sistem ne karar verdi?**
{verdict}

**3) Nasıl anladı?**
{how}

**4) Grafiği nasıl okurum?**
- **Gri kesikli çizgi:** Bu evin normalde harcamasını beklediğimiz miktar.
- **Yeşil noktalı çizgi:** Evin **gerçekte** harcadığı.
- **Mavi çizgi:** Sayacın merkeze **bildirdiği**. Yeşil ile mavi ayrılıyorsa biri yalan söylüyor demektir.
- **Kırmızı noktalar:** Bildirilen ile gerçek arasındaki fark, yani yakalanan sahtecilik.
- **Açık gri bant:** Resmî tatil günü ({hol}).
- **İnce gri çizgi (sağ eksen):** O günkü Londra sıcaklığı. Soğukta herkes daha çok ısıtır, bu yüzden tüketim normal olarak artar; sistem bunu saldırı sanmasın diye hava durumuna bakar.

**5) 'Kanıt özeti' satırındaki terimler**
- **Tüketim düşüşü %{x.drop_ratio*100:.0f}:** Rapor, beklenenden yüzde kaç düşük (eksi işaret = beklenenden *yüksek*).
- **replay/nonce {int(x.replay_cnt)}/{int(x.nonce_cnt)}:** Tekrar oynatılan paket sayısı / hatalı tek kullanımlık kod sayısı. 0 olması normaldir.
- **Optik port ihlali {int(x.optical_fail_cnt)}:** Sayacın fiziksel portuna yetkisiz erişim denemesi.
- **Maks saat kayması {x.max_clock_drift:.0f} sn:** Sayaç saati ile sunucu saati farkı. 120 sn üstü şüphelidir.
- **Trafo enerji açığı z={x.dtr_gap_z:.1f}:** Trafodan çıkan enerji ile sayaç toplamı arasındaki fark, normal gürültünün kaç katı. Yaklaşık 3'ün üstü şüphelidir.

**6) Neden önemli?**
Sayaç kendi başına doğru söylemeyebilir. Sistem tek başına sayaca değil, **trafo + ağ kayıtları + hava/tatil** birlikte bakarak karar verir ve bu delili değiştirilemez bir zincire kaydeder.
"""


@st.dialog("Sade anlatım", width="large")
def show_explain(md):
    """Uzun anlatım sayfada yer kaplamasın diye açılır pencerede, sekmelere bölünmüş."""
    a, rest = md.split("\n**4)", 1)
    b, c = ("**4)" + rest).split("\n**5)", 1)
    c5, c6 = ("**5)" + c).split("\n**6)", 1)
    t1, t2, t3 = st.tabs(["Ne oldu?", "Grafiği okuma", "Terimler ve önemi"])
    with t1:
        st.markdown(a.replace("#### Sade anlatım", "").strip())
    with t2:
        st.markdown(b.strip())
    with t3:
        st.markdown(c5.strip())
        st.markdown("**6)" + c6)


def read_json(p):
    try:
        return json.loads(Path(p).read_text(encoding="utf-8"))
    except Exception:
        return None


def status_of(score, p_bl):
    if score >= 50:
        return "ALARM", "alarm"
    if score >= 20 or p_bl >= .5:
        return "İZLE", "watch"
    return "NORMAL", "ok"


with st.spinner("Model ve veri yükleniyor (ilk açılışta birkaç saniye sürebilir)..."):
    models, clean = get_model(), get_clean_world()
VAC, DIP = sim.natural_behavior_labels(clean)
S = st.session_state
S.setdefault("t", NW - 1); S.setdefault("playing", False); S.setdefault("speed", 1.0)
S.setdefault("ledger", []); S.setdefault("runs", 0); S.setdefault("scn", SC[0][0]); S.setdefault("sel", None)
S.setdefault("last_rows", ()); S.setdefault("dispatch", []); S.setdefault("geo_sel", None); S.setdefault("geo_last", ()); S.setdefault("house_sel", None); S.setdefault("house_last_tbl", ()); S.setdefault("house_last_map", ())

# --------------------------------------------------------------------------- başlık
_M = read_json(OUT / "metrics.json") or {}
_RM = read_json(OUT / "robust_metrics.json") or {}


def _pct(x):
    return f"%{x * 100:.1f}".replace(".", ",") if isinstance(x, (int, float)) else "—"


_bl, _mk = _M.get("baseline", {}), _M.get("mass_kalkan", {})
_stats = [(_pct(_bl.get("f1")) + " → " + _pct(_mk.get("f1")), "F1: yalnız tüketim → MASS-Kalkan"),
          (_pct(_mk.get("fpr")), "Yanlış alarm oranı (FPR)"),
          (_pct(_RM.get("model_B_arti_kural_fizik", {}).get("recall")), "Recall · ROBUST füzyon"),
          ("800<small>sayaç</small>", "Gerçek Londra hanesi · 80 trafo"),
          ("4<small>saldırı</small>", "FDIA vektörü · SHA-256 delil zinciri")]
_cells = "".join(f'<div class="hstat"><div class="v">{v}</div><div class="l">{l}</div></div>' for v, l in _stats)
_lg = logo_strip_html()
if _lg:
    st.markdown(_lg, unsafe_allow_html=True)
    st.markdown('<div style="color:#64748B;font-size:11px;text-align:center;margin:-4px 0 8px 0">'
                'Hedef Ekosistem ve Saha Uygulama Senaryosu · Resmî kurumsal ortaklık beyanı içermez.</div>', unsafe_allow_html=True)
st.markdown(f"""<div class="hero"><div class="row"><div class="logo"><svg viewBox="0 0 64 64" width="64" height="64" xmlns="http://www.w3.org/2000/svg" aria-label="MASS-Kalkan logo"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#60A5FA"/><stop offset="1" stop-color="#0052CC"/></linearGradient></defs><path d="M32 4 56 13v18c0 15-10 25-24 29C18 56 8 46 8 31V13z" fill="url(#lg)" stroke="#BFDBFE" stroke-width="2"/><path d="M35 14 21 35h9l-3 15 16-23h-10z" fill="#FFFFFF"/></svg></div><div style="flex:1">
<div class="brand">Mergen Ekibi · Ege Üniversitesi Siber Güvenlik MYO</div>
<div class="ht">MASS-Kalkan | Siber-Fiziksel Enerji Veri Bütünlüğü Platformu</div>
<div class="slogan">Sayaca değil, fiziğe güven.</div>
<div class="hs">Akıllı sayaç verisine sahte veri enjeksiyonunu (FDIA) tüketim, ağ logu ve trafo enerji dengesiyle birlikte yakalar; delili değiştirilemez zincire yazar.</div>
</div><div class="pill"><span class="dot"></span>Sistem hazır · Londra veri seti doğrulaması</div></div>
<div class="hstats">{_cells}</div></div>""", unsafe_allow_html=True)

# --------------------------------------------------------------------------- problem · çözüm · kanıt şeridi ve DEMO MODU
st.markdown("""<div class="pcs">
<div class="pc"><div class="pt">PROBLEM</div><div class="pd">Akıllı sayaç raporu sahtelenebilir: tüketim düşürülür, paketler tekrar oynatılır, limit (SKTT 3.000 kWh) aşılmaz görünür. Sayaca tek başına güvenmek yetmez.</div></div>
<div class="pc"><div class="pt">ÇÖZÜM</div><div class="pd">Üç bağımsız kaynağı birlikte okuruz: sayacın tüketimi, OSOS ağ logu ve trafo enerji dengesi. Karar delille birlikte SHA-256 zincirine yazılır.</div></div>
<div class="pc"><div class="pt">KANIT</div><div class="pd">800 gerçek Londra hanesinde F1 %71,9 → %97,4, yanlış alarm %0. Saldırılar ve loglar sentetiktir; zayıf noktalarımız açıkça belirtilmiştir.</div></div>
</div>""", unsafe_allow_html=True)

STORY_SEC = [60, 40, 60, 40, 40, 30]          # önerilen süre (sn); toplam ≈ 4,5 dk
STORY = [
    ("📡 Canlı İzleme & Risk Analizi", "Sorun ve ilk izlenim", "800 gerçek ev, 15 gün. **Başlat**'a basın: sistem alarmı gün gün veriyor, karantinaya alınan kayıp kartlarda birikiyor. Sayacı seçince mavi (bildirilen) ile yeşil (gerçek) çizgi ayrışıyor."),
    ("🗺️ Bölgesel Risk Haritası", "Alarmdan sahaya", "80 trafo risk skoruyla haritada. Kritik bir trafoyu seçin, **Saha ekibi sevk et**'e basın: alarm iş emrine dönüşüyor. (Konumlar simüle.)"),
    ("⚔️ Saldırı Simülasyonu (Red Team)", "Canlı saldırı anı", "**⚡ Canlı saldırı başlat**'a basın. Saldırı enjekte edilir, sistem yakalar, delil zincire mühürlenir. Sağdaki grafik kararın hangi kanıta dayandığını gösterir."),
    ("🧪 Model & ROBUST Kıyaslama", "Sayılarla kanıt", "Yalnız sayacın tüketim verisine (günlük toplam + saatlik dağılım) bakan model F1 %71,9, MASS-Kalkan %97,4. Sayılar DTR-gruplu 5 katlı çapraz doğrulamadan gelir."),
    ("🔐 Adli Bilişim Kayıtları", "Değiştirilemez delil", "**SHA-256 zincirini doğrula**, sonra **tahrifat testi** ile tek bir kWh değişikliğinin yakalandığını gösterin."),
    ("⚖️ Sınırlar & Dürüstlük", "Dürüst kapanış", "Neyin gerçek, neyin sentetik olduğunu ve zayıf noktamızı (SKTT, küçük ölçekleme) söyleyin. Sonraki adım: dağıtım şirketi verisiyle pilot."),
]
S0 = st.session_state
S0.setdefault("story", 0)
dm_c1, dm_c2 = st.columns([5, 1.3])
with dm_c2:
    DEMO = st.toggle("🎤 Demo modu", key="demo_mode", help="Büyük yazı ve adım adım sunum rehberi")
if DEMO:
    st.markdown("<style>.hstats,.hs,.pcs,.pill{display:none !important}.hero{padding:14px 24px}.hero .ht{font-size:1.55rem}"
                ".kpi .vl{font-size:2.3rem !important}.kpi .sb,.kpi .lb{font-size:.92rem !important}"
                "[data-testid='stMarkdownContainer'] p, [data-testid='stMarkdownContainer'] li{font-size:1.05rem}</style>", unsafe_allow_html=True)
    _i = min(max(S0.story, 0), len(STORY) - 1)
    _tab, _ttl, _txt = STORY[_i]
    with dm_c1:
        st.markdown(f'<div class="story"><div class="sn">SUNUM ADIMI {_i + 1} / {len(STORY)} · önerilen süre ~{STORY_SEC[_i]} sn · toplam ~{sum(STORY_SEC) / 60:.1f} dk</div>'
                    f'<div class="st1">{_ttl}</div><div class="st2">Şimdi <b>{_tab}</b> sekmesine geçin.</div></div>', unsafe_allow_html=True)
        st.markdown(_txt)
        b1, b2, _ = st.columns([1.2, 1.2, 3])
        if b1.button("◀ Geri", disabled=_i == 0, key="story_prev"):
            S0.story = _i - 1
            st.rerun()
        if b2.button("İleri ▶", disabled=_i == len(STORY) - 1, key="story_next", type="primary"):
            S0.story = _i + 1
            st.rerun()
        st.button("🛡️ 60 Saniyelik Kasa Demo (Sabit Senaryo)", key="vault_btn", width="stretch",
                  help="Önceden sabitlenmiş tek vaka: saldırı → tespit ve saha sevki → SHA-256 delil mühürü. Rastgelelik yok, her seferinde aynı sonuç.",
                  on_click=lambda: S0.update(vault_on=True, vault_n=S0.get("vault_n", 0) + 1))
vault_box = st.container()

tab_live, tab_geo, tab_lab, tab_model, tab_data, tab_for, tab_lim = st.tabs(
    ["📡  Canlı İzleme & Risk Analizi", "🗺️  Bölgesel Risk Haritası", "⚔️  Saldırı Simülasyonu (Red Team)", "🧪  Model & ROBUST Kıyaslama",
     "📚  Veri Seti Sözlüğü", "🔐  Adli Bilişim Kayıtları", "⚖️  Sınırlar & Dürüstlük"])


# =========================================================================== 1) CANLI İZLEME & RİSK ANALİZİ

# --------------------------------------------------------------------------- bölgesel risk (konumlar SİMÜLE)
REG = [("Bölge A", 51.555, -0.190), ("Bölge B", 51.545, -0.060), ("Bölge C", 51.505, -0.130), ("Bölge D", 51.480, 0.020),
       ("Bölge E", 51.455, -0.200), ("Bölge F", 51.510, -0.260), ("Bölge G", 51.425, -0.080), ("Bölge H", 51.535, 0.085)]
_prng = np.random.default_rng(5)
DTR_POS = [(REG[g // 10][1] + _prng.uniform(-.014, .014), REG[g // 10][2] + _prng.uniform(-.02, .02)) for g in range(gen.N_DTR)]
LEVELS = [(60, "Kritik", "Acil saha ekibi sevk et"), (40, "Yüksek", "24 saat içinde saha kontrolü"),
          (20, "İzle", "Uzaktan izlemeye devam"), (0, "Normal", "İşlem gerekmiyor")]
LEVEL_CLS = {"Kritik": "alarm", "Yüksek": "alarm", "İzle": "watch", "Normal": "ok"}


R_M = 110.0  # trafo kapsama yarıçapı (m), simüle


def house_pos(dtr_idx):
    """Her sayaç (hane) için, bağlı olduğu trafonun kapsama dairesi içinde SİMÜLE konum. Sabit tohum, her açılışta aynı."""
    r = np.random.default_rng(11)
    n = len(dtr_idx)
    ang, rad = r.uniform(0, 2 * np.pi, n), R_M * np.sqrt(r.uniform(0.08, 1, n))
    dlat = rad * np.sin(ang) / 111_320.0
    dlon = rad * np.cos(ang) / (111_320.0 * np.cos(np.radians(51.5)))
    return np.array([(DTR_POS[g][0] + a, DTR_POS[g][1] + b) for g, a, b in zip(dtr_idx, dlat, dlon)])


def circle_ll(lat, lon, rm=R_M, n=60):
    a = np.linspace(0, 2 * np.pi, n)
    return lat + rm * np.sin(a) / 111_320.0, lon + rm * np.cos(a) / (111_320.0 * np.cos(np.radians(51.5)))


def level_of(score):
    for th, nm, act in LEVELS:
        if score >= th:
            return nm, act
    return "Normal", LEVELS[-1][2]


def region_table(L, t):
    """Trafo (DTR) bazlı bölgesel risk skoru 0-100.
    %40 alarmlı sayaç oranı (3 ve üzeri tam puan) + %25 en riskli 3 sayacın ortalama skoru
    + %25 trafo enerji açığı (%8 ve üzeri tam puan) + %10 siber olay görülen sayaç (3 ve üzeri tam puan)."""
    w, ldf = L["w"], L["df"]
    idx = w["meters"].dtr_idx.values
    net = w["net"]
    cut = W + t
    if t >= 0:
        vis = ldf.ev.values <= t
        ev = ((net["replay"] + net["nonce"] + net["optical"])[:, W:cut + 1] > 0).any(1) | (net["drift"][:, W:cut + 1] > 120).any(1)
        gp = np.clip(L["gap"][:, W:cut + 1].mean(1), 0, None)
        gk = np.clip(L["gapkwh"][:, W:cut + 1], 0, None).sum(1)
    else:
        vis, ev, gp, gk = np.zeros(len(ldf), bool), np.zeros(len(ldf), bool), np.zeros(gen.N_DTR), np.zeros(gen.N_DTR)
    p = np.where(vis, ldf.p_mk.values, 0.0)
    rows = []
    for g in range(gen.N_DTR):
        mem = np.where(idx == g)[0]
        al = int((p[mem] >= .5).sum())
        top = float(np.sort(p[mem])[-3:].mean())
        cy = int(ev[mem].sum())
        sc = 100 * (0.40 * min(1, al / 3) + 0.25 * top + 0.25 * min(1, gp[g] / 0.08) + 0.10 * min(1, cy / 3))
        lv, act = level_of(sc)
        rows.append({"g": g, "DTR": f"DTR-{g + 1:03d}", "Bölge": REG[g // 10][0], "lat": DTR_POS[g][0], "lon": DTR_POS[g][1],
                     "Alarmlı sayaç": al, "Top3 risk": top, "Trafo açığı %": gp[g] * 100, "Açık kWh": gk[g], "Siber olay (sayaç)": cy,
                     "Skor": int(round(sc)), "Seviye": lv, "Eylem": act})
    return pd.DataFrame(rows)


def do_dispatch(r):
    if any(d["Hedef"] == r["DTR"] for d in S.dispatch):
        st.warning(f"{r['DTR']} için iş emri zaten açık.")
        return
    S.dispatch.append({"İş emri": f"IE-{len(S.dispatch) + 1:04d}", "Zaman": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
                       "Hedef": r["DTR"], "Bölge": r["Bölge"], "Konum (simüle)": f"{r['lat']:.5f}, {r['lon']:.5f}",
                       "Skor": int(r["Skor"]), "Öncelik": r["Seviye"],
                       "Gerekçe": f"{int(r['Alarmlı sayaç'])} alarmlı sayaç, trafo açığı %{r['Trafo açığı %']:.1f}, "
                                  f"{int(r['Siber olay (sayaç)'])} sayaçta siber olay",
                       "Durum": "Sevk edildi"})
    st.success(f"{r['DTR']} için saha ekibi sevk edildi (iş emri IE-{len(S.dispatch):04d}).")


def do_dispatch_house(mid, region, lat, lon, score, label, why):
    if any(d["Hedef"] == mid for d in S.dispatch):
        st.warning(f"{mid} için iş emri zaten açık.")
        return
    S.dispatch.append({"İş emri": f"IE-{len(S.dispatch) + 1:04d}", "Zaman": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
                       "Hedef": mid, "Bölge": region, "Konum (simüle)": f"{lat:.5f}, {lon:.5f}", "Skor": int(score),
                       "Öncelik": label, "Gerekçe": why, "Durum": "Sevk edildi"})
    st.success(f"{mid} haneye saha ekibi sevk edildi (iş emri IE-{len(S.dispatch):04d}).")


def _flatten_day_hours(a):
    return a.sum(axis=1)


@st.dialog("Hane / sayaç ayrıntısı", width="large")
def case_dialog(i, t, region=None, pos=None, dtr_score=None, key_sfx="x"):
    """Tek sayaç ya da hane için: ne olmuş, hangi kanıt var, önerilen eylem. Alarm tablosu ve harita aynı pencereyi kullanır.
    Metin ve sayılar detection_engine/case_view.py'den gelir (modele dokunmaz, yalnız anlatır)."""
    L = get_live()
    w, ldf, X = L["w"], L["df"], L["X"]
    r, m, x = ldf.iloc[i], w["meters"].iloc[i], X.iloc[i]
    days = pd.to_datetime(w["days"])
    cut = W + t
    f = case_view.case_facts(w, i, x, float(r.p_mk), float(r.p_bl), float(r.ev), r.lab, L["daily_r"], L["exp"], t)
    score = f["score"]
    lab, cls = status_of(score, r.p_bl if f["visible"] else 0.0)

    st.markdown(f'<div class="mtitle">{m.meter_id} · {m.subscriber_type} · {m.dtr_id}</div>'
                f'<div class="msub">tarife {m.tariff} · günlük ortalama {m.base_kwh_day:.1f} kWh'
                + (f' · konum (simüle): {pos[0]:.5f}, {pos[1]:.5f} · {region}' if pos is not None else '')
                + f'</div><div class="riskbox" style="text-align:left;margin:6px 0"><span class="rs">{score}</span>'
                f'<span class="chip {cls}">{lab}</span> <span class="msub">risk skoru (0-100)</span></div>', unsafe_allow_html=True)

    lo = W - 14
    dd = days[lo:cut + 1]
    rd, td = f["rd"], f["td"]
    fig = go.Figure()
    for d in range(lo, cut + 1):
        if w["holiday"][d]:
            fig.add_vrect(x0=days[d] - pd.Timedelta(hours=12), x1=days[d] + pd.Timedelta(hours=12), fillcolor=HOL_BAND, line_width=0, layer="below")
    fig.add_trace(go.Scatter(x=dd, y=f["exp_disp"][lo:cut + 1], name="Normalde beklenen (geçmiş ortalama, mevsim/hava düzeltmeli)", mode="lines",
                             line=dict(color="#64748B", width=2, dash="dash")))
    if f["is_att"]:
        fig.add_trace(go.Scatter(x=dd, y=td[lo:cut + 1], name="Gerçekte harcanan (simülasyondan)", mode="lines",
                                 line=dict(color="rgba(16,185,129,.35)", width=9)))
    fig.add_trace(go.Scatter(x=dd, y=rd[lo:cut + 1], name="Sayacın bildirdiği", mode="lines+markers",
                             line=dict(color=BLUE, width=2.4), marker=dict(size=5)))
    if f["start"] is not None and f["start"] <= cut:
        fig.add_vline(x=days[f["start"]], line=dict(color="#F59E0B", width=2, dash="dot"))
        fig.add_annotation(x=days[f["start"]], y=0.98, yref="paper", text="saldırı başladı (simülasyon)", showarrow=False, yanchor="top", xanchor="left",
                           font=dict(color="#B45309", size=11), bgcolor="rgba(254,243,199,.9)")
    if f["first_alarm"] is not None:
        d0 = f["first_alarm"]
        fig.add_vline(x=days[d0], line=dict(color=RED, width=2))
        fig.add_annotation(x=days[d0], y=0, yref="paper", text="ilk işaret", showarrow=False, yanchor="top",
                           font=dict(color=RED, size=11), bgcolor="rgba(254,226,226,.9)")
        fig.add_vrect(x0=days[d0] - pd.Timedelta(hours=12), x1=days[cut] + pd.Timedelta(hours=12), fillcolor="rgba(220,38,38,.06)", line_width=0, layer="below")
    fig.update_layout(title="Günlük tüketim (kWh/gün)", yaxis_title="kWh / gün", hovermode="x unified",
                      legend=dict(orientation="h", y=-0.22))
    tr_date_axis(fig, dd, every=3)
    pshow(fig, 340)
    if f["pre_ratio"] > 1.5 or f["pre_ratio"] < 0.6:
        st.caption(f"Not: kesikli çizgi modelin 75 günlük geçmiş referansıdır, gerçek değer değildir. Bu evin tüketimi, saldırıdan önceki iki haftada bile referansın "
                   f"**%{f['pre_ratio'] * 100:.0f}'i** düzeyinde (evin kendi gerçek dalgalanması); bu fark tek başına saldırı kanıtı sayılmaz.")
    if f["label"] == "TARIFF_TIME_SHIFT":
        st.caption("Bu saldırıda günlük toplam değişmez, bu yüzden bildirilen ve gerçek çizgi üst üste biner. Fark aşağıdaki saat dağılımı grafiğindedir.")
    elif f["is_att"]:
        st.caption("Gerçek tüketim çizgisi (kalın yeşil) bildirilenin altında/arkasında kalıyorsa aradaki fark saldırıyla gizlenen enerjidir.")

    if f["is_att"]:
        hrs = list(range(24))
        fig2 = go.Figure()
        fig2.add_vrect(x0=-0.5, x1=5.5, fillcolor="rgba(59,130,246,.08)", line_width=0, layer="below")
        fig2.add_vrect(x0=16.5, x1=21.5, fillcolor="rgba(245,158,11,.10)", line_width=0, layer="below")
        fig2.add_trace(go.Scatter(x=hrs, y=f["hist_prof"], name="Geçmiş ortalama (saldırı öncesi)", mode="lines", line=dict(color="#64748B", width=2, dash="dash")))
        fig2.add_trace(go.Scatter(x=hrs, y=f["post_tru"], name="Gerçekte harcanan", mode="lines", line=dict(color="rgba(16,185,129,.35)", width=9)))
        fig2.add_trace(go.Scatter(x=hrs, y=f["post_rep"], name="Sayacın bildirdiği", mode="lines+markers", line=dict(color=BLUE, width=2.4), marker=dict(size=5)))
        fig2.update_layout(title="Günün saatlerine göre tüketim (saldırı sonrası ortalama gün) · mavi bant: gece, sarı bant: akşam piki",
                           xaxis_title="saat", yaxis_title="kWh / saat", hovermode="x unified", legend=dict(orientation="h", y=-0.3))
        pshow(fig2, 280)

    cL, cR = st.columns([1.15, 1])
    with cL:
        st.markdown("##### Ne olmuş?")
        st.markdown(f["story"])
        if f["false_alarm"]:
            st.warning("Sistem bu sayaçta alarm verdi ama simülasyon etiketine göre saldırı yok: bu bir **yanlış alarm** örneği (PoC sınırlaması).")
        if f["missed"]:
            st.warning("Bu sayaçta simülasyonda saldırı var ama sistem alarm **vermedi**: bu bir **kaçırılan vaka** örneği (PoC sınırlaması, 'Sınırlar & Dürüstlük' sekmesinde anlatılır).")
        elif f["alarm"] and f["first_alarm"] is None:
            st.caption("Bu sayaçta günlük kural düzeyinde tek bir işaret günü yok; karar, pencere genelindeki tüketim ve trafo enerji dengesinin birlikte değerlendirilmesinden çıkar.")
        st.markdown("##### Hangi kanıtlar var?")
        for ln in f["evidence"]:
            st.markdown(f"- {ln}")
        st.markdown("##### Önerilen eylem")
        if f["missed"]:
            st.markdown('<div class="decision">Sistem alarm vermedi; ancak bu vaka simülasyonda saldırı olarak işaretli. Gerçek sistemde bu tür vakalar için periyodik saha örneklemesi önerilir.</div>', unsafe_allow_html=True)
        elif f["false_alarm"]:
            st.markdown('<div class="decision">Saha ekibi göndermeden önce uzaktan doğrula (ağ logu temiz, tüketim düşüşü doğal olabilir).</div>', unsafe_allow_html=True)
        elif score >= 50:
            st.markdown('<div class="decision alarm">Faturalandırmayı durdur, kaydı delil zincirine al ve saha ekibiyle sayacı yerinde kontrol et.</div>', unsafe_allow_html=True)
        elif score >= 20:
            st.markdown('<div class="decision">Uzaktan izlemeye devam et; skor yükselirse saha kontrolü planla.</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="decision">İşlem gerekmiyor.</div>', unsafe_allow_html=True)
    with cR:
        if f["is_att"] and f["gap"] > 1:
            st.markdown(card("Eksik raporlanan enerji", f"{f['gap']:.0f} kWh", "saldırı başından beri, simülasyondan bilinen"), unsafe_allow_html=True)
        elif f["is_att"]:
            st.markdown(card("Eksik raporlanan enerji", "≈ 0 kWh", "günlük toplam aynı; fark saat dağılımında"), unsafe_allow_html=True)
        st.markdown(card("Klasik model", f"%{r.p_bl * 100:.0f}", "ağaçların 'saldırı' oyu oranı · yalnız sayacın tüketimine (günlük toplam + saatlik dağılım) bakar"), unsafe_allow_html=True)
        st.markdown(card("MASS-Kalkan", f"%{r.p_mk * 100:.0f}", "ağaçların 'saldırı' oyu oranı · tüketim + ağ logu + trafo dengesi"), unsafe_allow_html=True)
        if f["label"] == "TARIFF_TIME_SHIFT":
            st.caption("Günlük toplam aynı olsa da klasik model de bu saldırıyı yakalar: yalnız toplama değil **saatlik dağılıma** (akşam/gece payı) bakar. "
                       "Çapraz doğrulamada klasik modelin tarife kaydırma recall'u %100'dür; bu vektörde ağ logu ve trafo dengesi ek fayda sağlamaz, "
                       "farkı SKTT ve paket tekrarında yaratır.")
        st.caption("Yüzde, 300 karar ağacının kaçının 'saldırı' dediğidir; kalibre edilmiş olasılık değildir. Bu canlı dünyada model, "
                   "kendi eğitim verisinde puanlandığı için uçlara (%0 / %100) yakın çıkar. Gerçek başarı yalnızca çapraz doğrulamayla ölçülür ('Model & ROBUST' sekmesi).")
    if pos is not None:
        st.write("")
        if st.button("Bu haneye saha ekibi sevk et", type="primary", width="stretch", key=f"dlg_disp_{key_sfx}_{i}", disabled=score < 20):
            do_dispatch_house(m.meter_id, region, pos[0], pos[1], score, lab, f"Hane düzeyi risk {score}, bağlı olduğu {m.dtr_id} skoru {dtr_score}")
    st.caption("Not: saldırı etiketi, başlangıç günü ve \"gerçekte harcanan\" çizgisi simülasyondan gelir. Gerçek sistemde bunlar bilinmez; sistem yalnızca "
               "bildirilen tüketim, ağ logu ve trafo enerji dengesine bakarak karar verir.")


VAULT_METER, VAULT_SEED, VAULT_KEY = 520, 2026, "OSOS_PACKET_REPLAY"      # sabit vaka: aynı sayaç, aynı tohum, her seferinde aynı sonuç


def vault_demo():
    """60 sn kasa demo: sabit vaka üzerinden saldırı enjeksiyonu → tespit + karantina + saha sevki → SHA-256 mühür ve zincir doğrulaması.
    Sayılar canlı kodla hesaplanır (model, öznitelik çıkarımı, vault.seal, verifier.verify_chain); metin sabittir."""
    i = VAULT_METER
    with st.container(border=True):
        h1, h2 = st.columns([5, 1])
        h1.markdown("#### 🛡️ 60 Saniyelik Kasa Demo · sabit senaryo")
        if h2.button("Kapat", key="vault_close"):
            S.vault_on = False
            st.rerun()
        st.caption(f"Sabit vaka: mesken sayaç, paket tekrarı (replay), tohum {VAULT_SEED}. Rastgele seçim yok; her çalıştırmada aynı sonuç çıkar. Veri simülasyondur.")
        slot = st.empty()
        with slot.status("Senaryo çalışıyor...", expanded=True) as stt:
            st.write("**1/3 Saldırı enjeksiyonu:** sayacın geçmiş düşük tüketimli paketleri tekrar gönderiliyor (bellekteki kopya)")
            w = gen.copy_world(clean)
            sim.inject_attack(w, i, VAULT_KEY, np.random.default_rng(VAULT_SEED))
            w["dtr"] = gen.build_dtr(w)
            time.sleep(0.6)
            st.write("**2/3 Tespit:** tüketim + OSOS ağ logu + trafo enerji dengesi çıkarılıyor, iki model karar veriyor")
            X = eng.extract_features(w)
            xi = X.iloc[[i]]
            p_h = float(models["hybrid"].predict_proba(xi[eng.HYBRID_FEATURES])[0, 1])
            p_b = float(models["baseline"].predict_proba(xi[eng.CONS_FEATURES])[0, 1])
            time.sleep(0.6)
            detected = p_h >= 0.5
            m = w["meters"].iloc[i]
            hp = house_pos(w["meters"].dtr_idx.values)[i]
            region = REG[int(m.dtr_idx) // 10][0]
            rep_k, tru_k = float(w["reported"][i][W:].sum()), float(w["true"][i][W:].sum())
            if detected:
                st.write("**3/3 Delil mühürü:** vaka SHA-256 zincirine yazılıyor, zincir baştan sona doğrulanıyor")
                pipe = verifier.load_ledger(OUT)
                prev = pipe[-1]["butunluk_imzasi_sha256"] if pipe else vault.GENESIS
                x = xi.iloc[0]
                vec = eng.infer_vector(x)
                body = vault.build_case_body(w, i, x, vec, p_h, f"KASA_{S.get('vault_n', 1):04d}", VAULT_KEY)
                rec = vault.seal(body, prev)
                ok, _, msg = verifier.verify_chain(pipe + [rec])
                time.sleep(0.6)
            stt.update(label="Senaryo tamamlandı", state="complete", expanded=False)
        c1, c2, c3 = st.columns(3)
        with c1:
            st.markdown("##### 1 · Saldırı")
            st.markdown(f"**{m.meter_id}** · {m.dtr_id} · {region}  \nPaket tekrarı: sayaç eski, düşük tüketimli kayıtları yeniden gönderdi.  \n"
                        f"Gerçek tüketim **{tru_k:.0f} kWh**, merkeze bildirilen **{rep_k:.0f} kWh** (**{max(tru_k - rep_k, 0):.0f} kWh** eksik).")
        with c2:
            st.markdown("##### 2 · Tespit ve sevk")
            st.markdown(card("MASS-Kalkan", f"%{p_h * 100:.0f}", "tüketim + ağ logu + trafo dengesi"), unsafe_allow_html=True)
            st.markdown(card("Klasik model", f"%{p_b * 100:.0f}", "yalnız sayaç tüketimi"), unsafe_allow_html=True)
            if detected:
                st.success(f"Alarm. {max(tru_k - rep_k, 0):.0f} kWh'lık kayıt faturalandırmadan karantinaya alındı.")
                if not any(d["Hedef"] == m.meter_id for d in S.dispatch):
                    S.dispatch.append({"İş emri": f"IE-{len(S.dispatch) + 1:04d}", "Zaman": pd.Timestamp.now().strftime("%Y-%m-%d %H:%M:%S"),
                                       "Hedef": m.meter_id, "Bölge": region, "Konum (simüle)": f"{hp[0]:.5f}, {hp[1]:.5f}", "Skor": int(round(p_h * 100)),
                                       "Öncelik": "ALARM", "Gerekçe": f"Kasa demo: paket tekrarı, trafo {m.dtr_id}", "Durum": "Sevk edildi"})
                st.info(f"Saha ekibi iş emri açıldı: {m.meter_id}, konum (simüle) {hp[0]:.4f}, {hp[1]:.4f}.")
            else:
                st.error("Bu sabit vakada alarm üretilmedi (PoC sınırlaması). Sabit vaka değişmemişse modeli yeniden eğitmiş olabilirsiniz.")
        with c3:
            st.markdown("##### 3 · Delil mühürü")
            if detected:
                st.markdown(card("Zincir durumu", "ZİNCİR BÜTÜN" if ok else "ZİNCİR BOZUK", msg, alert=not ok), unsafe_allow_html=True)
                st.markdown(card("Yeni kaydın SHA-256 özeti", rec["butunluk_imzasi_sha256"][:16] + "…", f"önceki: {rec['onceki_kayit_hash'][:10]}…"), unsafe_allow_html=True)
                if rec["vaka_no"] not in [r["vaka_no"] for r in S.ledger]:
                    S.ledger.append(vault.seal(body, S.ledger[-1]["butunluk_imzasi_sha256"] if S.ledger else vault.GENESIS))
            else:
                st.info("Alarm yok, delil paketi oluşturulmadı.")
        st.caption("Not: mühür, depodaki karantina zincirinin sonuna bellekte eklenir ve zincirin tamamı gerçek doğrulama koduyla denetlenir; dosyalara yazılmaz.")


with vault_box:
    if S.get("vault_on"):
        vault_demo()


def meter_detail(L, i, t):
    """Seçili sayaç: fiziksel katman (saatlik tüketim), siber katman (log olayları), log tablosu ve karar kutusu."""
    w, ldf, X, gap = L["w"], L["df"], L["X"], L["gap"]
    r = ldf.iloc[i]
    m = w["meters"].iloc[i]
    days = pd.to_datetime(w["days"])
    cut = W + t
    flagged = bool(r.ev <= t)
    score = int(round(r.p_mk * 100)) if flagged else 0
    label, cls = status_of(score, r.p_bl if flagged else 0.0)
    alarm = score >= 50

    h1, h2 = st.columns([3, 1.3])
    h1.markdown(f'<div class="mtitle">{m.meter_id} · {m.subscriber_type} · {m.dtr_id}</div>'
                f'<div class="msub">{m.serial_no} · tarife {m.tariff} · günlük ortalama {m.base_kwh_day:.1f} kWh</div>', unsafe_allow_html=True)
    h2.markdown(f'<div class="riskbox"><span class="rs">{score}</span><span class="chip {cls}">{label}</span>'
                f'<div class="msub">Risk skoru (0-100)</div></div>', unsafe_allow_html=True)

    # ---- fiziksel katman: saatlik beklenen / raporlanan / karantinadaki noktalar
    lo = W - 7
    hrs = pd.date_range(days[lo], periods=(D - lo) * 24, freq="h")
    rep, tru = w["reported"][i], w["true"][i]
    dow = days.dayofweek.values
    exp = np.zeros((D, 24))
    for k in range(7):
        exp[dow == k] = rep[:W][dow[:W] == k].mean(0)
    rep_plot = rep[lo:].reshape(-1).copy()
    rep_plot[(cut - lo + 1) * 24:] = np.nan
    bad = np.abs(rep - tru) > np.maximum(0.03 * tru, 0.01)
    bad[:W] = False
    bad[cut + 1:] = False
    bad_flat = bad[lo:].reshape(-1) if alarm else np.zeros((D - lo) * 24, bool)

    fig = make_subplots(rows=2, cols=1, shared_xaxes=True, row_heights=[0.7, 0.3], vertical_spacing=0.06)
    hol_bands(fig, days[lo:], w["holiday"][lo:], row="all", col="all")
    fig.add_trace(go.Scatter(x=hrs, y=exp[lo:].reshape(-1), name="Beklenen tüketim", mode="lines",
                             line=dict(color="#94A3B8", width=1.4, dash="dash")), row=1, col=1)
    fig.add_trace(go.Scatter(x=hrs, y=rep_plot, name="Raporlanan tüketim", mode="lines",
                             line=dict(color="#0B2A5B", width=1.8)), row=1, col=1)
    fig.add_trace(go.Scatter(x=hrs[bad_flat], y=rep[lo:].reshape(-1)[bad_flat], name="Karantinadaki manipüle nokta", mode="markers",
                             marker=dict(color=RED, size=6, symbol="circle", line=dict(color="#FFFFFF", width=0.6))), row=1, col=1)
    # ---- siber katman: olay zaman çizelgesi (aynı zaman ekseni)
    net = w["net"]
    ev = {k: [] for k in EVENTS}
    for d in range(W, cut + 1):
        noon = days[d] + pd.Timedelta(hours=12)
        if net["replay"][i, d] > 0: ev["Replay"].append((noon, f"replay_flag={int(net['replay'][i, d])}"))
        if net["nonce"][i, d] > 0: ev["Nonce hatası"].append((noon, f"nonce_error={int(net['nonce'][i, d])}"))
        if net["optical"][i, d] > 0: ev["Optik port yetki hatası"].append((noon, f"optical_port_auth_fail={int(net['optical'][i, d])}"))
        if net["drift"][i, d] > 120: ev["Saat kayması > 120 sn"].append((noon, f"clock_drift_sec={net['drift'][i, d]:.0f}"))
        if gap[m.dtr_idx, d] > GAP_THR: ev["Trafo enerji açığı"].append((noon, f"trafo enerji açığı=%{gap[m.dtr_idx, d]*100:.1f}"))
    for cat in EVENTS:
        pts = ev[cat]
        if pts:
            fig.add_trace(go.Scatter(x=[p[0] for p in pts], y=[cat] * len(pts), mode="markers", name=cat, showlegend=False,
                                     text=[p[1] for p in pts], hovertemplate="%{x|%Y-%m-%d}<br>%{text}<extra></extra>",
                                     marker=dict(color=NAVY if cat == "Trafo enerji açığı" else RED, size=9, symbol="diamond")),
                          row=2, col=1)
    fig.add_trace(go.Scatter(x=[hrs[0]] * len(EVENTS), y=EVENTS, mode="markers", marker=dict(color="rgba(0,0,0,0)", size=1),
                             showlegend=False, hoverinfo="skip"), row=2, col=1)      # boş olsa da bütün olay satırları görünür
    fig.update_yaxes(title_text="kWh / saat", row=1, col=1, gridcolor=GRID)
    fig.update_yaxes(categoryorder="array", categoryarray=EVENTS[::-1], row=2, col=1, gridcolor=GRID, tickfont=dict(size=10))
    fig.update_xaxes(gridcolor=GRID)
    if t >= 0:
        fig.add_shape(type="line", x0=days[cut] + pd.Timedelta(hours=23), x1=days[cut] + pd.Timedelta(hours=23), y0=0, y1=1,
                      yref="paper", line=dict(color=NAVY, width=1, dash="dot"))
    fig.update_layout(title="Fiziksel katman (saatlik tüketim) ve siber katman (log olayları), aynı zaman ekseni")
    pshow(fig, 520)

    # ---- log satırları
    rows = []
    for d in range(W, cut + 1):
        gp = gap[m.dtr_idx, d]
        if net["replay"][i, d] or net["nonce"][i, d] or net["optical"][i, d] or net["drift"][i, d] > 120 or gp > GAP_THR:
            rows.append({"Gün": str(days[d].date()), "replay_flag": int(net["replay"][i, d]), "nonce_error": int(net["nonce"][i, d]),
                         "optical_port_auth_fail": int(net["optical"][i, d]), "clock_drift_sec": round(float(net["drift"][i, d]), 0),
                         "trafo_enerji_acigi_%": round(float(gp * 100), 1)})
    st.markdown("**OSOS / port log satırları**")
    if rows:
        st.dataframe(pd.DataFrame(rows).tail(8), hide_index=True, width="stretch")
    else:
        st.caption("Bu sayaç için seçili günlere kadar log olayı yok: replay, nonce, optik port ve saat kayması temiz; trafo enerji dengesi tutuyor.")

    # ---- tek cümlelik karar
    x = X.iloc[i]
    dr = rep.sum(1)
    low = [(d) for d in range(W, cut + 1) if dr[d] < 0.7 * exp[d].sum() and not w["holiday"][d]]
    phys = bool(low) or sum(gap[m.dtr_idx, d] > GAP_THR for d in range(W, cut + 1)) >= 2 or float(x.hr_t) >= 4
    cyber = bool(ev["Replay"] or ev["Nonce hatası"] or ev["Optik port yetki hatası"] or ev["Saat kayması > 120 sn"])
    trafo_drop = not ev["Trafo enerji açığı"]
    if not flagged and t < 0:
        txt = "Akış başlatılmadı; karar için Başlat düğmesine basın."
    elif alarm and phys and cyber:
        txt = "Fiziksel kanıt + Siber kanıt birleşimi -> Karar: Alarm, kayıt karantinada."
    elif alarm and phys:
        txt = "Fiziksel kanıt (trafo enerji açığı / saatlik atıf), siber log temiz -> Karar: Alarm, kayıt karantinada."
    elif alarm and cyber:
        txt = "Siber kanıt (log imzası), fiziksel düşüş sınırda -> Karar: Alarm, kayıt karantinada."
    elif alarm:
        txt = "Model skoru eşiği aştı, tekil kanıt zayıf -> Karar: Alarm, kayıt karantinada (analist onayı önerilir)."
    elif phys and not cyber and trafo_drop:
        txt = "Fiziksel düşüş var ama siber log temiz ve trafo enerjisi de aynı oranda düştü -> Karar: Normal, alarm yok."
    elif cyber:
        txt = "Yalnız siber olay, tüketim ve trafo normal -> Karar: İzle, fatura karantinası yok."
    else:
        txt = "Fiziksel ve siber göstergeler olağan sınırlar içinde -> Karar: Normal."
    st.markdown(f'<div class="decision{" alarm" if alarm else ""}">{txt}</div>', unsafe_allow_html=True)
    if t >= 0:
        rrow = region_table(L, t).iloc[int(m.dtr_idx)]
        if st.button(f"Saha ekibi sevk et ({rrow['DTR']} · {rrow['Seviye']})", key=f"disp_live_{i}", disabled=not alarm):
            do_dispatch(rrow)


with tab_live:
    L = get_live()
    lw, ldf = L["w"], L["df"]
    fpr_rb = (read_json(OUT / "robust_metrics.json") or {}).get("model_B_arti_kural_fizik", {}).get("fpr")
    st.caption("Son 15 günlük gerçek Londra penceresi gün gün yeniden oynatılır. Not: bu gösterimde model aynı 800 sayaçla eğitilmiştir; "
               "resmî başarım ölçümü Model & ROBUST Kıyaslama sekmesindeki DTR-gruplu çapraz doğrulamadır.")
    c1, c2, c3, c4, c5 = st.columns([1, 1, 1, 2, 1.3])
    if c1.button("Duraklat" if S.playing else "Başlat", type="primary", width="stretch"):
        if not S.playing and S.t >= NW - 1:
            S.t = -1
        S.playing = not S.playing
        st.rerun()
    if c2.button("Sıfırla", width="stretch"):
        S.t, S.playing, S.last_rows = -1, False, ()
        st.rerun()
    if c3.button("Sona Git", width="stretch"):
        S.t, S.playing = NW - 1, False
        st.rerun()
    with c4:
        S.speed = st.select_slider("Oynatma hızı (saniye/gün)", options=[0.5, 1.0, 1.5, 2.0, 3.0], value=S.speed)
    with c5:
        S.price = st.number_input("Birim fiyat varsayımı (TL/kWh)", min_value=0.5, max_value=20.0, value=float(S.get("price", 3.0)),
                                  step=0.5)

    @st.fragment(run_every=(S.speed if S.playing else None))
    def live_panel():
        finished = False
        if S.playing:
            S.t = min(S.t + 1, NW - 1)
            finished = S.t >= NW - 1
        t = S.t
        days_all = pd.to_datetime(lw["days"])
        sel = ldf[ldf.ev <= t] if t >= 0 else ldf.iloc[0:0]
        mk, bl = sel[sel.p_mk >= .5], sel[sel.p_bl >= .5]
        fp_mk = int((~mk.lab.isin(gen.ATTACKS)).sum())
        if t >= 0:
            d = days_all[W + t]
            hol = "evet" if lw["holiday"][W + t] else "hayır"
            st.markdown(f'<div class="infobar">Tarih: <b>{d.date()}</b> ({DAY_TR[d.dayofweek]}) &nbsp;|&nbsp; Sıcaklık: '
                        f'<b>{lw["temp_min"][W + t]:.1f}-{lw["temp_max"][W + t]:.1f} °C</b> &nbsp;|&nbsp; Resmî tatil: <b>{hol}</b> '
                        f'&nbsp;|&nbsp; Gün {t + 1}/{NW}</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="infobar">Akış başlatılmadı. Başlat düğmesine basın.</div>', unsafe_allow_html=True)
        k = st.columns(4)
        k[0].markdown(card("İzlenen Sayaç", "800", "gerçek Londra evi · 80 trafo"), unsafe_allow_html=True)
        k[1].markdown(card("MASS-Kalkan Karantina", f"{len(mk)}", "karantinaya alınan sayaç", alert=len(mk) > 0), unsafe_allow_html=True)
        k[2].markdown(card("Klasik Model Alarmı", f"{len(bl)}", "yalnız sayaç tüketimine (toplam + saatlik dağılım) bakar"), unsafe_allow_html=True)
        k[3].markdown(card("Yanlış Alarm Oranı", f"%{(fpr_rb or 0.0014) * 100:.1f}",
                           f"ROBUST çapraz doğrulama · canlıda {fp_mk} (eğitim içi)"), unsafe_allow_html=True)
        st.write("")

        # ---- önlenen kayıp (simülasyondan; gerçek sistemde etiket yoktur)
        cutd = W + t
        def gap_kwh(ix):
            if t < 0 or len(ix) == 0:
                return 0.0
            return float(lw["true"][ix, W:cutd + 1].sum() - lw["reported"][ix, W:cutd + 1].sum())
        rec_kwh = max(gap_kwh(mk.i.values.astype(int)), 0.0)
        miss_ix = ldf[ldf.lab.isin(gen.ATTACKS) & (ldf.p_mk < .5)].i.values.astype(int)
        miss_kwh = max(gap_kwh(miss_ix), 0.0)
        tr_ = lambda v: f"{v:,.0f}".replace(",", ".")
        price = float(S.get("price", 3.0))
        q = st.columns(3)
        q[0].markdown(card("Telafi edilen kayıp", f"{tr_(rec_kwh)} kWh", "karantinaya alınan sayaçlarda raporlanan ile gerçek tüketim farkı"),
                      unsafe_allow_html=True)
        q[1].markdown(card("Telafi edilen kayıp (TL)", f"{tr_(rec_kwh * price)} TL", f"{price:.1f} TL/kWh varsayımıyla; simülasyon verisi"),
                      unsafe_allow_html=True)
        q[2].markdown(card("Kaçan kayıp", f"{tr_(miss_kwh)} kWh", f"{tr_(miss_kwh * price)} TL · yakalanamayan saldırılar", alert=miss_kwh > 0),
                      unsafe_allow_html=True)
        st.caption("Kayıp, saldırı enjeksiyonundan bilinen gerçek tüketimle hesaplanır (gerçek sistemde bu etiket yoktur). "
                   "Tarife kaydırmada toplam kWh değişmediği için bu kart onun parasal etkisini içermez.")
        with st.expander("Ölçek ve etki hesaplayıcı: bu sonuç gerçek bir şebekede ne kadar değer üretir?"):
            n_q, n_d = int(len(mk)), t + 1
            if n_q == 0 or n_d <= 0 or rec_kwh <= 0:
                st.caption("Hesap için önce oynatmayı başlatın; ilk karantinadan sonra kişi başı kayıp ölçülür.")
            else:
                per_day = rec_kwh / n_q / n_d                        # karantinaya alınan sayaç başına günlük kayıp (simülasyondan)
                recall_ = (_M.get("mass_kalkan", {}) or {}).get("recall", 0.95)
                e1, e2, e3 = st.columns(3)
                n_m = e1.number_input("Toplam sayaç sayısı", 10_000, 100_000_000, 1_000_000, step=100_000,
                                      help="Dağıtım şirketinin sayaç sayısı. Aydem/Gediz ölçeği için kendi rakamınızı girin.")
                prev = e2.slider("Sahtecilik yaygınlığı (%)", 0.1, 5.0, 1.0, 0.1,
                                 help="Sayaçların yüzde kaçı saldırıya uğramış? PoC'de %10 kurduk; gerçek oranı bilmiyoruz, varsayımdır.")
                eff = e3.slider("Sahada doğrulanan alarm oranı (%)", 10, 100, 60, 5,
                                help="Alarmların kaçı saha ekibince doğrulanıp faturaya yansıtılır.")
                kwh_y = n_m * prev / 100 * recall_ * (eff / 100) * per_day * 365
                m1, m2, m3 = st.columns(3)
                m1.markdown(card("Yakalanan sahte sayaç", tr_(n_m * prev / 100 * recall_), f"recall %{recall_*100:.0f} ile"), unsafe_allow_html=True)
                m2.markdown(card("Yıllık geri kazanılan enerji", f"{tr_(kwh_y)} kWh", f"sayaç başı {per_day:.1f} kWh/gün (simülasyondan)"),
                            unsafe_allow_html=True)
                m3.markdown(card("Yıllık parasal etki", f"{tr_(kwh_y * price)} TL", f"{price:.1f} TL/kWh"), unsafe_allow_html=True)
                st.caption("Bu bir ölçekleme tahminidir, ölçüm değildir: sayaç başı kayıp simülasyondaki saldırılardan, yaygınlık ve doğrulama oranı sizin girdiğiniz "
                           "varsayımlardan gelir. Gerçek sonuç, ağdaki gerçek saldırı oranına ve saha doğrulama kapasitesine bağlıdır.")
        st.write("")

        left, right = st.columns([2.2, 1])
        with right:                                    # önce sağ: tıklanan sayaç sol sütunu belirler
            st.markdown("**Sayaçlar · En Yüksek Risk Skoru**")
            vis = sel.assign(score=(sel.p_mk * 100).round().astype(int)).sort_values(["score", "p_bl"], ascending=False).head(12)
            if len(vis) == 0:
                st.caption("Henüz alarm yok.")
            else:
                tbl = pd.DataFrame({
                    "Sayaç": vis.Sayaç.values,
                    "Tüketim": [list(map(float, L["daily_r"][int(i), W:W + max(t, 0) + 1])) for i in vis.i],
                    "Risk": [f"{s}  {status_of(s, b)[0]}" for s, b in zip(vis.score, vis.p_bl)],
                })
                evt = st.dataframe(tbl, hide_index=True, width="stretch", height=455, key="rank_tbl",
                                   on_select="rerun", selection_mode="single-row",
                                   column_config={"Tüketim": st.column_config.LineChartColumn("Tüketim (günlük)", width="small"),
                                                  "Risk": st.column_config.TextColumn("Risk", width="small")})
                rows_sel = tuple(evt.selection.rows) if evt and evt.selection else ()
                if rows_sel and rows_sel != S.last_rows and rows_sel[0] < len(vis):
                    S.sel = int(vis.iloc[rows_sel[0]].i)
                S.last_rows = rows_sel
                st.caption("Listeden bir satıra tıklayın; sol taraftaki grafik ve loglar o sayaca geçer.")
        with left:
            i_sel = S.sel if S.sel is not None else (int(vis.iloc[0].i) if len(vis) else int(ldf.p_mk.idxmax()))
            meter_detail(L, i_sel, t)
        with st.expander("🎯 Örnek vaka galerisi: her saldırı türünden bir ev (sunum için hızlı yol)"):
            st.caption("Bir düğmeye basın: o evin grafiği, açıklaması ve kanıtı açılır. Sonda sistemin hata yaptığı iki örnek de var; dürüstlük için bilerek eklendi.")
            _ex = []
            for _lab, _nm in [("TARIFF_TIME_SHIFT", "Tarife kaydırma"), ("OPTICAL_PORT_TAMPER", "Optik port"), ("OSOS_PACKET_REPLAY", "Paket tekrarı"), ("SKTT_3000_EVASION", "SKTT limit")]:
                _c = ldf[(ldf.lab == _lab) & (ldf.p_mk >= .5) & (ldf.ev <= t)]
                if len(_c):
                    _ex.append((_nm, int(_c.sort_values("p_mk", ascending=False).iloc[0].i)))
            _c = ldf[(ldf.lab == "SKTT_3000_EVASION") & (ldf.p_mk < .5)]
            if len(_c):
                _ex.append(("Kaçırılan vaka", int(_c.sort_values("p_mk").iloc[-1].i)))
            _c = ldf[(ldf.lab == "NORMAL") & (ldf.p_mk >= .5)]
            if len(_c):
                _ex.append(("Yanlış alarm", int(_c.sort_values("p_mk").iloc[-1].i)))
            _gc = st.columns(max(len(_ex), 1))
            for _k, (_nm, _ii) in enumerate(_ex):
                if _gc[_k].button(_nm, key=f"gal_{_k}", width="stretch"):
                    case_dialog(_ii, t, key_sfx="gal")
        if len(mk):
            with st.expander(f"Tüm MASS-Kalkan alarmları ({len(mk)})"):
                tab = pd.DataFrame({"_i": mk.i.values.astype(int), "Gün": [str(days_all[W + int(e)].date()) for e in mk.ev], "Sayaç": mk.Sayaç.values,
                                    "Trafo": mk.Trafo.values, "Vektör": [TR.get(v, v) for v in mk.vektor],
                                    "Olasılık %": (mk.p_mk * 100).round(1).values,
                                    "Laboratuvar doğrulaması": ["saldırı" if a else "yanlış alarm" for a in mk.lab.isin(gen.ATTACKS)]})
                f1_, f2_, f3_ = st.columns([2, 1.4, 1.4])
                vsel = f1_.multiselect("Vektör", sorted(tab["Vektör"].unique()), key="alarm_f_vec", placeholder="Tümü")
                pmin = f2_.slider("En düşük olasılık (%)", 50, 100, 50, key="alarm_f_p")
                tq = f3_.text_input("Trafo ara (ör. DTR-012)", key="alarm_f_dtr")
                ft = tab[(tab["Olasılık %"] >= pmin)]
                if vsel:
                    ft = ft[ft["Vektör"].isin(vsel)]
                if tq.strip():
                    ft = ft[ft["Trafo"].str.contains(tq.strip(), case=False, regex=False)]
                st.caption(f"{len(ft)} / {len(tab)} alarm gösteriliyor")
                if ft.empty:
                    st.info("Bu filtreyle eşleşen alarm yok. Filtreleri gevşetin.")
                else:
                    st.caption("Bir satırın solundaki kutuyu işaretleyin: o sayacın grafiği ve açıklaması bir pencerede açılır.")
                    ev_a = st.dataframe(ft, hide_index=True, width="stretch", height=300, on_select="rerun", selection_mode="single-row",
                                        column_config={"_i": None}, key=f"alarm_tbl_{S.get('alarm_tbl_n', 0)}")
                    ra = tuple(ev_a.selection.rows) if ev_a and ev_a.selection else ()
                    if ra:
                        S.alarm_tbl_n = S.get("alarm_tbl_n", 0) + 1        # seçimi sıfırla: aynı satıra tekrar tıklanınca yine açılsın
                        case_dialog(int(ft.iloc[ra[0]]["_i"]), t, key_sfx="alarm")
        if finished:
            S.playing = False
            st.rerun()

    live_panel()



# =========================================================================== 1b) BÖLGESEL RİSK HARİTASI
with tab_geo:
    L = get_live()
    t = S.t
    rt = region_table(L, t)
    st.caption("Londra verisinde hane veya trafo konumu yoktur; trafo ve hane konumları simüledir (8 bölge, her biri 10 trafo, her trafoda 10 hane; merkezî Londra çevresinde). "
               "Risk skorları ise gerçek tüketim verisi ve enjekte edilen saldırılardan hesaplanır. Model aynı sayaçlarla eğitildiği için skorlar eğitim içidir.")
    k = st.columns(4)
    nk, ny = int((rt.Seviye == "Kritik").sum()), int((rt.Seviye == "Yüksek").sum())
    reg_s = rt.groupby("Bölge").Skor.mean().sort_values(ascending=False)
    k[0].markdown(card("Kritik trafo", f"{nk}", "skor 60 ve üzeri", alert=nk > 0), unsafe_allow_html=True)
    k[1].markdown(card("Yüksek riskli trafo", f"{ny}", "skor 40-59"), unsafe_allow_html=True)
    k[2].markdown(card("En riskli bölge", reg_s.index[0] if reg_s.iloc[0] > 0 else "—", f"ortalama skor {reg_s.iloc[0]:.0f}"), unsafe_allow_html=True)
    k[3].markdown(card("Açık iş emri", f"{len(S.dispatch)}", "sevk edilen saha ekibi"), unsafe_allow_html=True)
    st.write("")

    w_, ldf_ = L["w"], L["df"]
    hp = house_pos(w_["meters"].dtr_idx.values)
    vis_ = (ldf_.ev.values <= t) if t >= 0 else np.zeros(len(ldf_), bool)
    risk_ = np.array([int(round(ldf_.p_mk.values[j] * 100)) if vis_[j] else 0 for j in range(len(ldf_))])
    done = set(d["Hedef"] for d in S.dispatch)
    sent = rt[rt.DTR.isin(done)]

    def sel_pts(key):
        try:
            return tuple(sorted((int(q.get("curve_number", 0)), int(q.get("point_index", 0))) for q in S[key]["selection"]["points"]))
        except Exception:
            return ()

    pts = sel_pts("geo_map")
    if pts and pts != S.geo_last and pts[0][0] == (1 if len(sent) else 0):
        S.geo_sel = pts[0][1]
    S.geo_last = pts

    mc, dc = st.columns([2, 1.15])
    with dc:
        order = rt.sort_values("Skor", ascending=False)
        opts = order.DTR.tolist()
        default = rt.DTR[S.geo_sel] if S.geo_sel is not None else opts[0]
        pick = st.selectbox("Trafo seçin (skora göre sıralı)", opts, index=opts.index(default),
                            format_func=lambda d: f"{d} · skor {int(rt.Skor[int(d[4:]) - 1])} · {rt.Bölge[int(d[4:]) - 1]}")
        g = int(pick[4:]) - 1
        r = rt.iloc[g]
        mem = np.where(w_["meters"].dtr_idx.values == g)[0]
        c1_, c2_ = st.columns([2, 1.2])
        c1_.markdown(f'<div class="mtitle">{r.DTR} · {r["Bölge"]}</div><div class="msub">{len(mem)} hane, kapsama yarıçapı ~{R_M:.0f} m (simüle)</div>',
                     unsafe_allow_html=True)
        c2_.markdown(f'<div class="riskbox"><span class="rs">{r.Skor}</span><span class="chip {LEVEL_CLS[r.Seviye]}">{r.Seviye.upper()}</span></div>',
                     unsafe_allow_html=True)
        st.dataframe(pd.DataFrame([
            ("Alarmlı sayaç oranı (%40)", f"{r['Alarmlı sayaç']} / 10", f"{40 * min(1, r['Alarmlı sayaç'] / 3):.0f}"),
            ("En riskli 3 sayaç ortalaması (%25)", f"%{r['Top3 risk'] * 100:.0f}", f"{25 * r['Top3 risk']:.0f}"),
            ("Trafo enerji açığı (%25)", f"%{r['Trafo açığı %']:.1f} · {r['Açık kWh']:.0f} kWh", f"{25 * min(1, r['Trafo açığı %'] / 8):.0f}"),
            ("Siber olay görülen sayaç (%10)", f"{r['Siber olay (sayaç)']}", f"{10 * min(1, r['Siber olay (sayaç)'] / 3):.0f}"),
        ], columns=["Bileşen", "Değer", "Puan"]), hide_index=True, width="stretch")
        st.markdown(f'<div class="decision{" alarm" if r.Skor >= 40 else ""}">Önerilen eylem: {r.Eylem}.</div>', unsafe_allow_html=True)
        st.write("")
        if st.button(f"Saha ekibi sevk et ({r.DTR})", type="primary", width="stretch", key="disp_geo", disabled=r.Skor < 20):
            do_dispatch(r)

        st.markdown("**Haneler** (satıra ya da yakın plan haritadaki noktaya tıklayın)")
        mem_sorted = sorted(mem, key=lambda j: -risk_[j])
        mt_ = pd.DataFrame({"Sayaç": [ldf_.Sayaç.values[j] for j in mem_sorted], "Risk": [int(risk_[j]) for j in mem_sorted]})
        mt_["Durum"] = [status_of(v, 0.0)[0] for v in mt_.Risk]
        ev_t = st.dataframe(mt_, hide_index=True, width="stretch", height=250, on_select="rerun", selection_mode="single-row", key="house_tbl")
        rows_ = tuple(ev_t.selection.rows) if ev_t and ev_t.selection else ()
        if rows_ and rows_ != S.house_last_tbl:
            S.house_sel = int(mem_sorted[rows_[0]])
        S.house_last_tbl = rows_
        ptc = sel_pts(f"geo_map_c_{S.get('geo_c_n', 0)}")
        _open_house = None
        if ptc and ptc != S.house_last_map and ptc[0][0] == 1 and ptc[0][1] < len(mem):
            S.house_sel = int(mem[ptc[0][1]])
            _open_house = S.house_sel
            S.geo_c_n = S.get("geo_c_n", 0) + 1                  # harita seçimini sıfırla: aynı haneye tekrar tıklanınca yine açılsın
            ptc = ()
        S.house_last_map = ptc
        if S.house_sel is not None and S.house_sel not in mem:
            S.house_sel = None
        hs = S.house_sel
        if hs is not None:
            mrow = w_["meters"].iloc[hs]
            lab_, cls_ = status_of(int(risk_[hs]), 0.0)
            st.markdown(f'<div class="mtitle">{mrow.meter_id} · {mrow.subscriber_type}</div>'
                        f'<div class="msub">Konum (simüle): {hp[hs][0]:.5f}, {hp[hs][1]:.5f} · trafoya bağlı hane</div>'
                        f'<div class="riskbox"><span class="rs">{int(risk_[hs])}</span><span class="chip {cls_}">{lab_}</span></div>',
                        unsafe_allow_html=True)
            if st.button("🔍 Hane ayrıntı penceresini aç", width="stretch", key="open_house_dlg"):
                _open_house = hs
            if st.button(f"Bu haneye saha ekibi sevk et ({mrow.meter_id})", width="stretch", key="disp_house", disabled=risk_[hs] < 20):
                do_dispatch_house(mrow.meter_id, r["Bölge"], hp[hs][0], hp[hs][1], risk_[hs], lab_,
                                  f"Hane düzeyi risk {int(risk_[hs])}, bağlı olduğu {r.DTR} skoru {r.Skor}")

        if _open_house is not None:
            case_dialog(int(_open_house), t, region=r["Bölge"], pos=hp[_open_house], dtr_score=r.Skor, key_sfx="geo")

    with mc:
        view = st.radio("Görünüm", ["Tüm şehir (80 trafo)", "Seçili trafo yakın plan (10 hane)"], horizontal=True, label_visibility="collapsed")
        if view.startswith("Tüm"):
            st.markdown("**Trafo bazlı risk haritası** (nokta büyüklüğü ve renk = skor; koyu halka = saha ekibi sevk edildi)")
            fig = go.Figure()
            if len(sent):
                fig.add_trace(go.Scattermap(lat=sent.lat, lon=sent.lon, mode="markers", hoverinfo="skip", showlegend=False,
                                            marker=dict(size=(14 + sent.Skor / 4 + 9).tolist(), color=NAVY)))
            hov = [f"{r_.DTR} · {r_['Bölge']}<br>Skor {r_.Skor} ({r_.Seviye})<br>Alarmlı sayaç {r_['Alarmlı sayaç']} · trafo açığı %{r_['Trafo açığı %']:.1f}"
                   for _, r_ in rt.iterrows()]
            fig.add_trace(go.Scattermap(lat=rt.lat, lon=rt.lon, mode="markers", showlegend=False, text=hov, hoverinfo="text",
                                        marker=dict(size=(12 + rt.Skor / 4).tolist(), color=rt.Skor.tolist(), cmin=0, cmax=100,
                                                    colorscale=[[0, "#BFDBFE"], [0.2, "#93C5FD"], [0.4, "#FBBF24"], [0.6, "#F97316"], [1, "#DC2626"]],
                                                    colorbar=dict(title="Skor", thickness=10, len=0.6))))
            fig.update_layout(map=dict(style=map_style(), center=dict(lat=51.50, lon=-0.09), zoom=9.6),
                              height=520, margin=dict(l=0, r=0, t=0, b=0), template="massk")
            st.plotly_chart(fig, width="stretch", on_select="rerun", selection_mode="points", key="geo_map", config={"displayModeBar": False})
            st.caption("Haritadaki bir noktaya tıklayın ya da sağdan trafo seçin; yakın plan görünümünde trafonun 10 hanesi görünür. "
                       "Sokak altlığı internet gerektirir; internet yoksa otomatik düz zemine geçer." if map_style() == "open-street-map" else MAP_NOTE)
        else:
            st.markdown(f"**{r.DTR} kapsama alanı** (daire ≈ {R_M:.0f} m; nokta = hane, renk = risk; **konumlar simüledir**)")
            clat, clon = circle_ll(DTR_POS[g][0], DTR_POS[g][1])
            fig = go.Figure()
            fig.add_trace(go.Scattermap(lat=list(clat), lon=list(clon), mode="lines", fill="toself", hoverinfo="skip", showlegend=False,
                                        line=dict(color=NAVY, width=2), fillcolor="rgba(37,99,235,0.10)"))
            cols_ = ["#DC2626" if risk_[j] >= 50 else "#F59E0B" if risk_[j] >= 20 else "#2563EB" for j in mem]
            hov = [f"{ldf_.Sayaç.values[j]} · {w_['meters'].subscriber_type.values[j]}<br>Risk {risk_[j]} ({status_of(int(risk_[j]), 0.0)[0]})"
                   f"<br>Konum (simüle) {hp[j][0]:.5f}, {hp[j][1]:.5f}" for j in mem]
            fig.add_trace(go.Scattermap(lat=[hp[j][0] for j in mem], lon=[hp[j][1] for j in mem], mode="markers", showlegend=False,
                                        text=hov, hoverinfo="text", marker=dict(size=[16 if risk_[j] >= 50 else 12 for j in mem], color=cols_)))
            fig.add_trace(go.Scattermap(lat=[DTR_POS[g][0]], lon=[DTR_POS[g][1]], mode="markers+text", showlegend=False, hoverinfo="text",
                                        text=[r.DTR], textposition="top center", hovertext=f"{r.DTR} trafo merkezi (simüle)",
                                        marker=dict(size=18, color=NAVY)))
            if S.house_sel is not None:
                j = S.house_sel
                fig.add_trace(go.Scattermap(lat=[hp[j][0]], lon=[hp[j][1]], mode="markers", hoverinfo="skip", showlegend=False,
                                            marker=dict(size=26, color="rgba(15,23,42,0.35)")))
            fig.update_layout(map=dict(style=map_style(), center=dict(lat=DTR_POS[g][0], lon=DTR_POS[g][1]), zoom=16.6),
                              height=520, margin=dict(l=0, r=0, t=0, b=0), template="massk")
            st.plotly_chart(fig, width="stretch", on_select="rerun", selection_mode="points", key=f"geo_map_c_{S.get('geo_c_n', 0)}", config={"displayModeBar": False})
            st.caption("Kırmızı = alarm, turuncu = izle, mavi = normal. Gerçek şirkette hane koordinatları abone kayıt sisteminden gelir "
                       "ve aynı ekran eve nokta atışı sevk sağlar.")

    st.markdown("##### Bölge özeti")
    ag = rt.groupby("Bölge").agg(**{"Ortalama skor": ("Skor", "mean"), "Kritik trafo": ("Seviye", lambda s_: int((s_ == "Kritik").sum())),
                                    "Yüksek trafo": ("Seviye", lambda s_: int((s_ == "Yüksek").sum())),
                                    "Alarmlı sayaç": ("Alarmlı sayaç", "sum"), "Trafo açığı (kWh)": ("Açık kWh", "sum")}).reset_index()
    ag = ag.sort_values("Ortalama skor", ascending=False)
    b1, b2 = st.columns([1, 1.4])
    with b1:
        fig = go.Figure(go.Bar(y=ag["Bölge"], x=ag["Ortalama skor"], orientation="h", marker_color=BLUE,
                               text=[f"{v:.0f}" for v in ag["Ortalama skor"]], textposition="outside"))
        fig.update_layout(title="Bölge ortalama risk skoru", xaxis=dict(range=[0, 100], gridcolor=GRID), yaxis=dict(autorange="reversed"))
        pshow(fig, 330)
    with b2:
        st.dataframe(ag.round(0), hide_index=True, width="stretch")
        with st.expander("Bölgesel risk skoru nasıl hesaplanıyor?"):
            st.markdown("""Skor 0-100 arasıdır ve her trafo (DTR) için, o trafoya bağlı 10 sayaçtan hesaplanır:

- **%40 alarmlı sayaç oranı.** Trafoda MASS-Kalkan alarmı veren sayaç sayısı; 3 ve üzeri tam puan.
- **%25 en riskli 3 sayacın ortalama skoru.** Tek bir sayaç çok riskliyse bile trafo görünür kalsın diye.
- **%25 trafo enerji açığı.** Trafodan çıkan enerji ile sayaçların toplamı arasındaki fark; %8 ve üzeri tam puan.
- **%10 siber olay.** Replay, nonce, optik port ya da 120 sn üstü saat kayması görülen sayaç sayısı; 3 ve üzeri tam puan.

Seviyeler: 60 ve üzeri Kritik, 40-59 Yüksek, 20-39 İzle, 20 altı Normal. Ağırlıklar ekibin mühendislik tercihidir, ölçülerek belirlenmedi.
Trafo ve hane konumları simüledir; gerçek bir dağıtım şirketinde trafo ve abone koordinatları kendi kayıtlarından (CBS, abone sistemi) gelir.""")

    st.markdown("##### Sevk edilen iş emirleri")
    if S.dispatch:
        dfd = pd.DataFrame(S.dispatch)
        st.dataframe(dfd, hide_index=True, width="stretch")
        st.download_button("İş emirlerini CSV indir", dfd.to_csv(index=False).encode("utf-8-sig"), "is_emirleri.csv", "text/csv")
    else:
        st.caption("Henüz sevk yok. Bir trafo seçip Saha ekibi sevk et düğmesine basın.")


# =========================================================================== 2) SALDIRI SİMÜLASYONU (RED TEAM)
def pick_scn(k):
    S.scn = k


with tab_lab:
    st.caption("Bir senaryo kartı seçin, hedef sayacı belirleyin ve uygulayın. Saldırı bellekteki kopyaya enjekte edilir, gerçek sistemle bağlantı yoktur. "
               "Kontrol senaryoları sistemin masum durumlarda alarm üretmediğini gösterir.")
    _ATT = [k for k, t, _, _ in SC if t == "Saldırı"]

    def live_attack():
        S.live_n = S.get("live_n", 0) + 1
        S.scn = _ATT[(S.live_n - 1) % len(_ATT)]          # her tıkta sıradaki saldırı türü
        S.live_go = True

    st.button("⚡ Canlı saldırı başlat (tek tık)", type="primary", width="stretch", key="live_btn", on_click=live_attack,
              help="Sırayla 4 saldırı türünden birini rastgele bir sayaca enjekte eder; sistem analiz eder, saldırı tespit edilirse delil zincire mühürlenir.")
    live_box = st.container()                 # canlı saldırı adımları, düğmenin hemen altında görünür
    res_box = st.container()                  # sonuç, senaryo kartlarının üstünde: tek tıkta ekranda kalır
    cols = st.columns(3)
    for n, (k_, tur, baslik, acik) in enumerate(SC):
        with cols[n % 3]:
            with st.container(border=True):
                st.markdown(f'<div class="sctag {"att" if tur == "Saldırı" else ""}">{tur}</div><div class="sctitle">{baslik}</div>'
                            f'<div class="scdesc">{acik}</div>', unsafe_allow_html=True)
                st.button("Seçili" if S.scn == k_ else "Seç", key=f"sc_{k_}", type="primary" if S.scn == k_ else "secondary",
                          on_click=pick_scn, args=(k_,), width="stretch")
    key = S.scn
    m0 = clean["meters"]
    if key == gen.BENIGN:
        pool_all = np.where(VAC)[0]
    else:
        pool_all = np.where(~(VAC | DIP))[0]
        if key == "SKTT_3000_EVASION":
            pool_all = pool_all[sktt_policy_mask(m0.base_kwh_day.values[pool_all])]
    opts = ["Otomatik (rastgele)"] + [f"{m0.meter_id.iloc[j]} · {m0.dtr_id.iloc[j]}" for j in pool_all]
    tc1, tc2 = st.columns([2, 1.4])
    with tc1:
        pick = st.selectbox("Hedef Sayaç Seçimi", opts, key=f"tgt_{key}")
    with tc2:
        st.write("")
        go_btn = st.button("Senaryoyu Uygula ve Analiz Et", type="primary", width="stretch")
    st.markdown(f"Seçili senaryo: **{SCN[key]}** · sonuç yukarıda, canlı saldırı düğmesinin altında")

    _auto = S.get("result") is None
    _live = bool(S.get("live_go"))
    S.live_go = False
    go_btn = go_btn or _live
    if _live:
        with live_box, st.status("Canlı saldırı simülasyonu çalışıyor", expanded=True) as _stt:
            for _m in [f"1/4 Saldırı enjekte ediliyor: {SCN[key]} (bellekteki kopya, gerçek sisteme dokunulmaz)",
                       "2/4 Tüketim, OSOS ağ logu ve trafo enerji dengesi çıkarılıyor",
                       "3/4 Klasik model ve MASS-Kalkan karar veriyor",
                       "4/4 Tespit edilirse delil SHA-256 zincirine mühürlenir"]:
                st.write(_m)
                time.sleep(0.45)
            _stt.update(label="Analiz tamamlandı, sonuç hemen aşağıda", state="complete", expanded=False)
    if go_btn or _auto:   # ilk açılışta ilk senaryo otomatik çalışır; sekme boş görünmesin
        S.runs += 1
        if _auto and not go_btn:
            S.expl_run = S.runs                              # otomatik çalışmada açılır pencere çıkmasın
        rng = np.random.default_rng(S.runs)
        w = gen.copy_world(clean)
        i = int(rng.choice(pool_all)) if pick == opts[0] else int(pool_all[opts.index(pick) - 1])
        if key == "CYBER_ONLY":
            w["net"]["optical"][i, W + 5] = 1                # tek seferlik port yetki hatası
            w["net"]["nonce"][i, W + 9] = 1                  # tek seferlik nonce hatası; tüketim değişmez
        elif key != gen.BENIGN:
            sim.inject_attack(w, i, key, rng)
            w["dtr"] = gen.build_dtr(w)
        X = eng.extract_features(w)
        xi = X.iloc[[i]]
        S.result = dict(key=key, i=i, w=w, xi=xi.iloc[0],
                        p_h=float(models["hybrid"].predict_proba(xi[eng.HYBRID_FEATURES])[0, 1]),
                        p_b=float(models["baseline"].predict_proba(xi[eng.CONS_FEATURES])[0, 1]))
    res_box.__enter__()
    res = S.get("result")
    rc, ex = st.columns([3, 2])
    with rc:
        if not res:
            st.info("Bir senaryo seçip Senaryoyu Uygula ve Analiz Et düğmesine basın.")
        else:
            w, i, key_r = res["w"], res["i"], res["key"]
            is_att = res["p_h"] >= 0.5
            vec = eng.infer_vector(res["xi"]) if is_att else ""
            m = w["meters"].iloc[i]
            st.markdown(f"#### Sayaç {m.meter_id} · {m.subscriber_type} · {m.dtr_id}")
            _r1, _r2 = st.columns(2), st.columns(2)
            k = [*_r1, *_r2]
            k[0].markdown(card("MASS-Kalkan kararı", "SALDIRI" if is_att else "TEMİZ", f"olasılık %{res['p_h']*100:.1f}", alert=is_att),
                          unsafe_allow_html=True)
            k[1].markdown(card("Klasik model kararı", "SALDIRI" if res["p_b"] >= .5 else "TEMİZ", f"olasılık %{res['p_b']*100:.1f}",
                               alert=res["p_b"] >= .5), unsafe_allow_html=True)
            k[2].markdown(card("Gerçek durum", "Masum" if key_r in CONTROL else "Saldırı", TR.get(key_r, key_r)), unsafe_allow_html=True)
            k[3].markdown(card("Tespit edilen vektör", TR.get(vec, "—") if is_att else "—", "model ve log kanıtından atıf"), unsafe_allow_html=True)
            st.write("")
            def _cmp(lbl, p_, cls):
                return (f'<div class="cr"><span class="cl">{lbl}</span><div class="trk"><div class="fill {cls}" style="width:{p_ * 100:.1f}%"></div>'
                        f'<div class="thr" title="Karar eşiği %50"></div></div><b>{tr_dec(f"%{p_ * 100:.1f}")}</b></div>')
            _pv = (_M.get("per_vector_recall", {}) or {}).get(key_r)
            _note = (f"Bu saldırı türünde çapraz doğrulama recall'u: klasik %{_pv['baseline'] * 100:.0f} → MASS-Kalkan %{_pv['mass_kalkan'] * 100:.0f}."
                     if isinstance(_pv, dict) else "Dikey çizgi karar eşiğidir (%50). Bu bir tek sayaç örneğidir, başarım ölçümü değildir.")
            st.markdown('<div class="cmp"><div class="ct">Yan yana: aynı sayaç, iki model</div>'
                        + _cmp("Klasik (yalnız sayaç tüketimi)", res["p_b"], "b") + _cmp("MASS-Kalkan", res["p_h"], "h")
                        + f'<div class="cn">{_note}</div></div>', unsafe_allow_html=True)
            st.write("")
            if key_r == "CYBER_ONLY":
                if not is_att:
                    st.success("Tek seferlik log olayları kaydedildi ama tüketim normal: fatura karantinası yok, yalnızca uyarı.")
                else:
                    st.error("Bu örnekte yalnız-siber olay alarm üretti (yanlış alarm, PoC sınırlaması).")
            elif key_r == gen.BENIGN:
                if not is_att and res["p_b"] >= .5:
                    st.success("Klasik model tatili saldırı sandı (yanlış alarm); MASS-Kalkan ağ logu ve trafo enerji dengesiyle doğru ayırdı.")
                elif not is_att:
                    st.success("Gerçek tüketim kalıcı düştü (abone evde değil) ama loglar temiz ve trafo ölçümü de düştü: fiziksel gerçek, saldırı değil.")
                else:
                    st.error("Bu örnekte yanlış alarm üretildi (PoC sınırlaması).")

            daily_r, daily_t = w["reported"][i].sum(1), w["true"][i].sum(1)
            dow = pd.date_range(gen.START, periods=D).dayofweek.values
            exp = np.array([daily_r[:W][dow[:W] == dow[d]].mean() for d in range(D)])
            lo = D - 30
            days = pd.date_range(gen.START, periods=D)[lo:]
            manip = np.abs(daily_r - daily_t) / np.maximum(daily_t, 1e-9) > 0.02
            manip[:lo] = False
            fig = make_subplots(specs=[[{"secondary_y": True}]])
            hol_bands(fig, days, w["holiday"][lo:])
            fig.add_trace(go.Scatter(x=days, y=exp[lo:], name="Beklenen profil", line=dict(color=SLATE, width=1.5, dash="dash")))
            fig.add_trace(go.Scatter(x=days, y=daily_t[lo:], name="Gerçek fiziksel tüketim", line=dict(color="#16A34A", width=1.8, dash="dot")))
            fig.add_trace(go.Scatter(x=days, y=daily_r[lo:], name="OSOS'a raporlanan", line=dict(color=BLUE, width=2.6)))
            if key_r == gen.BENIGN:
                low = (np.abs(daily_r - exp) / exp > 0.3) & (np.arange(D) >= W)
                fig.add_trace(go.Scatter(x=days[low[lo:]], y=daily_r[lo:][low[lo:]], mode="markers", name="Düşüş (masum)",
                                         marker=dict(color="#D97706", size=8, symbol="circle")))
            elif key_r != "CYBER_ONLY":
                fig.add_trace(go.Scatter(x=days[manip[lo:]], y=daily_r[lo:][manip[lo:]], mode="markers", name="Tespit edilen manipülasyon",
                                         marker=dict(color=RED, size=9, symbol="circle", line=dict(color="#FFFFFF", width=1))))
            fig.add_trace(go.Scatter(x=days, y=w["temp"][lo:], name="Sıcaklık (°C, sağ eksen)",
                                     line=dict(color="#CBD5E1", width=1.2)), secondary_y=True)
            fig.update_yaxes(title_text="kWh / gün", secondary_y=False, gridcolor=GRID)
            fig.update_yaxes(title_text="°C", secondary_y=True, showgrid=False)
            fig.update_xaxes(gridcolor=GRID)
            fig.update_layout(title="Günlük tüketim: beklenen, gerçek fiziksel ve raporlanan")
            pshow(fig, 390)
            first = np.where(manip[W:])[0]
            sel_d = st.select_slider("İncelenecek gün (analiz penceresi)", options=list(range(W, D)),
                                     value=W + (int(first[0]) if len(first) else 0),
                                     format_func=lambda d: str(w["days"][d].date()), key="gunsec")
            tatil = "evet" if w["holiday"][sel_d] else "hayır"
            st.markdown(f'<div class="infobar">Tarih: <b>{w["days"][sel_d].date()}</b> ({DAY_TR[w["days"][sel_d].dayofweek]}) &nbsp;|&nbsp; Sıcaklık: '
                        f'<b>{w["temp_min"][sel_d]:.1f}-{w["temp_max"][sel_d]:.1f} °C</b> &nbsp;|&nbsp; Resmî tatil: <b>{tatil}</b> &nbsp;|&nbsp; '
                        f'Beklenen {exp[sel_d]:.1f} kWh · Raporlanan {daily_r[sel_d]:.1f} kWh · Gerçek fiziksel {daily_t[sel_d]:.1f} kWh</div>',
                        unsafe_allow_html=True)
            x = res["xi"]
            st.caption(f"Kanıt özeti: tüketim düşüşü %{x.drop_ratio*100:.0f} | replay/nonce {int(x.replay_cnt)}/{int(x.nonce_cnt)} | "
                       f"optik port ihlali {int(x.optical_fail_cnt)} | maks saat kayması {x.max_clock_drift:.0f} sn | "
                       f"trafo enerji açığı z={x.dtr_gap_z:.1f}")
            if is_att:
                prev = S.ledger[-1]["butunluk_imzasi_sha256"] if S.ledger else vault.GENESIS
                if S.get("last_run_sealed") != S.runs:
                    body = vault.build_case_body(w, i, res["xi"], vec, res["p_h"], f"DEMO_{len(S.ledger) + 1:04d}", key_r)
                    S.ledger.append(vault.seal(body, prev))
                    S.last_run_sealed = S.runs
                st.success("Delil mühürlendi ve zincire eklendi. Adli Bilişim Kayıtları sekmesinde görüntüleyebilirsiniz.")
            else:
                st.info("Saldırı tespit edilmedi: karantina ve delil paketi oluşturulmadı.")
    with ex:
        if res:
            md_ = explain(res, vec, is_att, daily_r, daily_t, exp, res["xi"], res["w"])
            st.markdown("#### Kısaca")
            st.markdown(md_.split("\n**3)")[0].split("**2)", 1)[1].replace("Sistem ne karar verdi?**", "").strip())
            if st.button("Ayrıntılı anlatımı aç", width="stretch", key="open_expl"):
                show_explain(md_)
            elif S.get("expl_run") != S.runs:
                S.expl_run = S.runs
                show_explain(md_)
        else:
            st.markdown("#### Sade anlatım\nBir senaryo çalıştırınca burada, sonucun ne anlama geldiği günlük dille anlatılır.")

    res_box.__exit__(None, None, None)
    st.markdown("##### Senaryo Göstergeleri ve Karar Referans Tablosu")
    ref = pd.DataFrame([
        ("SKTT 3.000 kWh limit kaçırma", "Sayaç raporu %25-35 düşük; trafo çıkışı düşmez (enerji açığı)", "Log temiz kalabilir (sessiz saldırı)",
         "Düşüş kalıcı ve her gün tekrar eder; trafo ile sayaç toplamı tutmaz", "Alarm"),
        ("OSOS paket tekrarı (replay)", "Tüketim, eski düşük profilin kopyası", "replay_flag ve nonce_error",
         "Aynı paket tekrar gelir; normalde sıfırdır", "Alarm"),
        ("Optik / RS-485 port müdahalesi", "Okuma sıfıra çekilir, trafo enerji vermeye devam eder", "optical_port_auth_fail",
         "Normalde yetkisiz port erişimi yoktur", "Alarm"),
        ("Tarife saati kaydırma", "Toplam kWh aynı; puant tüketimi geceye kayar", "clock_drift_sec > 120",
         "Normal saat sapması birkaç saniyedir", "Alarm"),
        ("Meşru tüketim düşüşü (Noel tatili)", "Tüketim düşer; trafo da aynı oranda düşer; resmî tatil", "Log temiz",
         "Düşüşün sebebi fiziksel, siber değil", "Normal"),
        ("Yalnız siber olay (tüketim normal)", "Tüketim ve trafo dengesi normal", "Tek seferlik optik port / nonce uyarısı",
         "Log ile fiziksel veri çelişmez; fatura etkilenmez", "Yalnız uyarı"),
    ], columns=["Senaryo", "Fiziksel Gösterge", "Siber/Log Göstergesi", "Olağan Durumdan Farkı", "Karar"])
    st.dataframe(ref, hide_index=True, width="stretch",
                 column_config={"Karar": st.column_config.TextColumn("Karar", width="medium")})

    # ---- duyarlılık: en az ne kadarını yakalıyoruz?
    st.markdown("##### En az ne kadarını yakalıyoruz? (Duyarlılık analizi)")
    curve = S.get("curve") or read_json(OUT / "sensitivity_curve.json")
    if st.button("Eğriyi bu makinede yeniden hesapla", key="recalc"):
        from red_team import sensitivity as sens
        bar = st.progress(0.0, text="Hesaplanıyor")
        curve = sens.compute(models=models, clean=clean, progress=lambda v: bar.progress(v, text="Hesaplanıyor"))
        bar.empty()
        S.curve = curve
    if not curve:
        st.info("outputs/sensitivity_curve.json yok. Yukarıdaki düğmeyle hesaplayın ya da `python -m red_team.sensitivity` çalıştırın.")
    else:
        lv = curve["seviyeler"]
        xs = [r["olcekleme"] * 100 for r in lv]
        fig = go.Figure()
        fig.add_vrect(x0=25, x1=35, fillcolor="rgba(0,82,204,0.07)", line_width=0, layer="below",
                      annotation_text="modelin eğitimde gördüğü aralık", annotation_position="top left")
        fig.add_trace(go.Scatter(x=xs, y=[r["klasik"] * 100 for r in lv], name="Sadece Tüketim", mode="lines+markers",
                                 line=dict(color="#94A3B8", width=2.2)))
        fig.add_trace(go.Scatter(x=xs, y=[r["hibrit"] * 100 for r in lv], name="MASS-Kalkan Hibrit", mode="lines+markers",
                                 line=dict(color=BLUE, width=2.8)))
        fig.update_layout(title="Raporlanan tüketim ne kadar düşürülürse yakalanıyor? (yakalama oranı %)",
                          xaxis=dict(title="Aşağı ölçekleme (%)", gridcolor=GRID, dtick=5),
                          yaxis=dict(title="Yakalama oranı (%)", range=[0, 105], gridcolor=GRID))
        pshow(fig, 360)
        r15 = next((r for r in lv if abs(r["olcekleme"] - 0.15) < 1e-9), None)
        r25 = next((r for r in lv if abs(r["olcekleme"] - 0.25) < 1e-9), None)
        if r15 and r25:
            st.markdown(f"**Okuma:** %25 ve üzeri düşürmeyi MASS-Kalkan %{r25['hibrit']*100:.0f} oranında yakalıyor. "
                        f"%15 düşürmede oran %{r15['hibrit']*100:.0f}'e, %10 ve altında neredeyse sıfıra iniyor. "
                        "Yani küçük ve sabırlı hırsızlık (düşük oranlı ölçekleme) sistemin kör noktasıdır.")
        st.caption(f"Her seviyede {lv[0]['n']} sayaç saldırıya uğratıldı (her trafodan bir sayaç, 2 tekrar). Temiz sayaçlarda yanlış alarm "
                   f"%{max(r['hibrit_fpr'] for r in lv)*100:.1f}. Dürüst not: model eğitimde yalnızca %25-35 ölçeklemeyi gördü; test edilen sayaçlar "
                   "eğitimde normal örnek olarak bulunduğu için sonuç temkinli olabilir.")


    # ---- vaka başına açıklanabilirlik: "Neden alarm verdi?"
    with ex:
        if res:
            FEAT_TR = {"drop_ratio": "Tüketim düşüş oranı", "z_score": "Tüketim z-skoru", "peak_share_delta": "Puant payı değişimi",
                       "night_share_delta": "Gece payı değişimi", "zero_hour_frac": "Sıfır tüketim saati oranı", "sktt_crossing": "SKTT limit geçişi",
                       "replay_cnt": "Replay sayısı", "nonce_cnt": "Nonce hatası", "optical_fail_cnt": "Optik port ihlali",
                       "max_clock_drift": "Maks. saat kayması", "drift_days_gt120": "Saat kayması >120 sn gün sayısı",
                       "cyber_alarm_count": "Siber alarm sayısı", "dtr_gap_excess_ratio": "Trafo enerji açığı oranı",
                       "dtr_gap_z": "Trafo açığı z-skoru", "gap_explained": "Açığın bu sayaçla açıklanan kısmı",
                       "drop_share_of_dtr": "Düşüşün trafo açığındaki payı", "in_best_subset": "Açığı açıklayan alt kümede",
                       "unexplained_gap_z": "Açıklanamayan açık z-skoru", "ols_beta": "Günlük trafo atfı (beta)", "ols_t": "Günlük trafo atfı (t)",
                       "hr_beta": "Saatlik trafo atfı (beta)", "hr_t": "Saatlik trafo atfı (t)",
                       "temp_consumption_corr": "Sıcaklık-tüketim korelasyonu", "temp_corr_delta": "Korelasyon değişimi",
                       "temp_adj_drop": "Hava-normalize düşüş", "cold_day_uplift_delta": "Soğuk gün yük artışı farkı",
                       "holiday_dev": "Tatil günü sapması", "peer_norm_drop": "Filo-normalize düşüş"}
            _Xc = get_clean_features()
            _x = res["xi"][eng.HYBRID_FEATURES].astype(float)
            _mu, _sd = _Xc[eng.HYBRID_FEATURES].mean(), _Xc[eng.HYBRID_FEATURES].std().replace(0, 1) + 1e-9
            _z = ((_x - _mu) / _sd).clip(-6, 6)
            _imp = pd.Series(models["hybrid"].feature_importances_, index=eng.HYBRID_FEATURES)
            _contrib = (_imp * _z.abs()).sort_values(ascending=False).head(6)
            _tot = float((_imp * _z.abs()).sum()) or 1.0
            st.markdown("##### Neden bu karar? En çok ağırlık veren kanıtlar")
            fig = go.Figure(go.Bar(y=[FEAT_TR.get(f, f) for f in _contrib.index], x=(_contrib / _tot * 100).round(1), orientation="h",
                                   marker_color=RED if is_att else BLUE, text=[f"%{v:.0f}" for v in (_contrib / _tot * 100)],
                                   textposition="outside",
                                   customdata=[[float(_x[f]), float(_mu[f])] for f in _contrib.index],
                                   hovertemplate="%{y}<br>Bu sayaç: %{customdata[0]:.2f} · normal sayaç ortalaması: %{customdata[1]:.2f}<extra></extra>"))
            fig.update_layout(title="Karara katkı payı (%)", xaxis=dict(gridcolor=GRID, range=[0, max(100, float(_contrib.max() / _tot * 100) + 15)]),
                              yaxis=dict(autorange="reversed"))
            pshow(fig, 300)
            st.caption("Katkı = özelliğin modeldeki önemi x bu sayacın normal (temiz) sayaçlardan sapması. Üzerine gelince bu sayacın değerini ve normal ortalamayı görürsünüz. "
                       "Bu, tam bir SHAP açıklaması değil, hızlı ve şeffaf bir yaklaşıktır.")


# =========================================================================== 3) MODEL & ROBUST KIYASLAMA
with tab_model:
    M = read_json(OUT / "metrics.json")
    RM = read_json(OUT / "robust_metrics.json")
    AR = read_json(OUT / "ai_security_report.json")
    if not M:
        st.warning("outputs/metrics.json yok. Önce `python run_pipeline.py` çalıştırın.")
    else:
        A, B = M["baseline"], M["mass_kalkan"]
        R = RM["model_B_arti_kural_fizik"] if RM else None
        sk_r = RM["SKTT_recall"]["model_B_arti_kural_fizik"] if RM else None
        st.caption(f"{M['dataset']['meters']} gerçek sayaç · {M['dataset']['attacks']} saldırı · DTR-gruplu 5 katlı çapraz doğrulama · "
                   "aynı Random Forest, yalnızca girdiler farklı.")
        k = st.columns(3)
        k[0].markdown(card("Sadece Tüketim", f"F1 %{A['f1']*100:.1f}",
                           f"Precision %{A['precision']*100:.1f} · Recall %{A['recall']*100:.1f} · FPR %{A['fpr']*100:.1f}"), unsafe_allow_html=True)
        k[1].markdown(card("MASS-Kalkan Hibrit", f"F1 %{B['f1']*100:.1f}",
                           f"Precision %{B['precision']*100:.1f} · Recall %{B['recall']*100:.1f} · FPR %{B['fpr']*100:.1f}"), unsafe_allow_html=True)
        if R:
            k[2].markdown(card("MASS-Kalkan + ROBUST Fizik Koruması", f"F1 %{R['f1']*100:.1f}",
                               f"SKTT Recall %{sk_r*100:.0f} · FPR %{R['fpr']*100:.1f} · Recall %{R['recall']*100:.1f}"), unsafe_allow_html=True)
        else:
            k[2].markdown(card("MASS-Kalkan + ROBUST", "—", "outputs/robust_metrics.json yok"), unsafe_allow_html=True)
        st.write("")
        rows = [("Sadece Tüketim", A, "#94A3B8"), ("MASS-Kalkan Hibrit", B, BLUE)]
        if R:
            rows.append(("MASS-Kalkan + ROBUST", R, "#0B2A5B"))
        cl, cr = st.columns(2)
        with cl:
            fig = go.Figure()
            for n, r, col in rows:
                fig.add_trace(go.Bar(name=n, x=["Precision", "Recall", "F1"], y=[r["precision"] * 100, r["recall"] * 100, r["f1"] * 100],
                                     marker_color=col, text=[f"{r[q]*100:.1f}" for q in ("precision", "recall", "f1")], textposition="outside"))
            fig.update_layout(barmode="group", title="Precision, Recall, F1 (%)", yaxis=dict(range=[0, 112], gridcolor=GRID))
            pshow(fig, 360)
        with cr:
            fig = go.Figure()
            vecs = list(M["per_vector_recall"])
            for nm, mdl, col in (("Sadece Tüketim", "baseline", "#94A3B8"), ("MASS-Kalkan Hibrit", "mass_kalkan", BLUE)):
                fig.add_trace(go.Bar(name=nm, y=[TR[v] for v in vecs], x=[M["per_vector_recall"][v][mdl] * 100 for v in vecs],
                                     orientation="h", marker_color=col,
                                     text=[f"{M['per_vector_recall'][v][mdl]*100:.0f}" for v in vecs], textposition="outside"))
            if sk_r is not None:
                fig.add_trace(go.Bar(name="MASS-Kalkan + ROBUST", y=[TR["SKTT_3000_EVASION"]], x=[sk_r * 100], orientation="h",
                                     marker_color="#0B2A5B", text=[f"{sk_r*100:.0f}"], textposition="outside"))
            fig.update_layout(barmode="group", title="Saldırı vektörü bazında yakalama (recall %)",
                              xaxis=dict(range=[0, 112], gridcolor=GRID), yaxis=dict(autorange="reversed"))
            pshow(fig, 360)
            st.caption("ROBUST için vektör kırılımı yalnızca SKTT'de ölçülmüştür.")
        tbl = pd.DataFrame([{"Model": n, "Precision %": r["precision"] * 100, "Recall %": r["recall"] * 100, "F1 %": r["f1"] * 100,
                             "FPR %": r["fpr"] * 100, "TP": r["tp"], "FP": r["fp"], "FN": r["fn"], "TN": r["tn"]} for n, r, _ in rows])
        st.dataframe(tbl.round(1), hide_index=True, width="stretch")

        if AR:
            st.markdown("##### Uyarlanabilir saldırgan özeti")
            ua = AR["uyarlanabilir_saldirgan"]
            adv = []
            for ad, kk in (("Standart eğitim", "standart_egitim"), ("Saldırgan örnekli eğitim", "saldirgan_ornekli_egitim")):
                v = ua[kk]
                adv.append({"Eğitim": ad, "Model recall %": v["toplam_recall_model"] * 100,
                            "Model + kural + fizik recall %": v["toplam_recall_model_plus_kural_fizik"] * 100,
                            "Model FPR %": v["fpr_model"] * 100, "Füzyon FPR %": v["fpr_model_plus_kural_fizik"] * 100,
                            "Trafo düzeyi alarm": f"{v['trafo_duzeyi']['bunlardan_aciklanamayan_kayip_alarmi_veren']}/"
                                                  f"{v['trafo_duzeyi']['kacirilan_saldirgan_iceren_trafo']}",
                            "Temiz trafoda yanlış alarm": f"{v['trafo_duzeyi']['bunlardan_yanlis_alarm']}/"
                                                          f"{v['trafo_duzeyi']['saldirgan_icermeyen_trafo']}"})
            st.dataframe(pd.DataFrame(adv).round(1), hide_index=True, width="stretch")
            o1, o2 = st.columns(2)
            with o1:
                st.markdown("**Bir saldırıyı eğitimden dışarıda bırakma (recall %)**")
                lo_ = AR["bir_saldiriyi_disarida_birakma"]
                st.dataframe(pd.DataFrame([{"Dışarıda bırakılan": TR[v], "Model": lo_[v]["recall_model"] * 100,
                                            "Model + kural + fizik": lo_[v]["recall_model_plus_kural_fizik"] * 100} for v in lo_]).round(0),
                             hide_index=True, width="stretch")
            with o2:
                oz = AR["ozet"]
                st.markdown(f"**Beş tohum ortalaması:** F1 %{oz['F1_B_ort']*100:.1f} → %{oz['F1_B_arti_fizik_ort']*100:.1f}, "
                            f"SKTT recall %{oz['SKTT_recall_B_ort']*100:.0f} → %{oz['SKTT_recall_B_arti_fizik_ort']*100:.0f}.")
                st.caption("Kural + fizik koruması, modelin kaçırdığı vakaları ek bir katmanla yakalar; küçük bir yanlış alarm bedeliyle gelir.")
        if (OUT / "kanit_grafigi.png").exists():
            st.image(str(OUT / "kanit_grafigi.png"), caption="outputs/kanit_grafigi.png · pipeline tarafından üretilen kanıt grafiği")
        if (OUT / "kanit_grafigi_robust.png").exists():
            st.image(str(OUT / "kanit_grafigi_robust.png"), caption="outputs/kanit_grafigi_robust.png · klasik, hibrit ve ROBUST karşılaştırması ve saldırı türüne göre recall "
                     "(python -m detection_engine.make_charts ile metrics.json'dan yeniden üretilir)")
        sk = M["per_vector_recall"]["SKTT_3000_EVASION"]
        st.warning(f"Dürüst not: SKTT limit kaçırma en zor vektördür (klasik %{sk['baseline']*100:.0f} → MASS-Kalkan %{sk['mass_kalkan']*100:.0f}). "
                   "Bu kazanç, trafo çıkışının saatlik ve düşük gürültüyle ölçüldüğü varsayımına bağlıdır; ölçüm çok gürültülü olursa recall belirgin düşer. "
                   "Uyarlanabilir saldırgan, eşikleri bilirse tespit oranını düşürebilir; sentetik log imzaları ve İngiltere verisi diğer sınırlamalardır.")


# =========================================================================== 4) VERİ SETİ SÖZLÜĞÜ
with tab_data:
    @st.cache_data
    def load_sample():
        return pd.read_csv(ldn.SAMPLE_PATH, parse_dates=["day"])

    S_df = load_sample()
    k = st.columns(4)
    k[0].markdown(card("Gerçek ev (sayaç)", f"{S_df.meter_id.nunique()}", "Londra hanehalkı"), unsafe_allow_html=True)
    k[1].markdown(card("Gün", f"{S_df.day.nunique()}", f"{S_df.day.min().date()} → {S_df.day.max().date()}"), unsafe_allow_html=True)
    k[2].markdown(card("Resmî tatil günü", f"{int(S_df.drop_duplicates('day').bank_holiday.sum())}", "25 Ara · 26 Ara · 1 Oca"), unsafe_allow_html=True)
    k[3].markdown(card("Satır", f"{len(S_df):,}".replace(",", "."), "1 satır = 1 ev × 1 gün"), unsafe_allow_html=True)
    st.markdown("##### Veri Kaynağı Özeti")
    st.dataframe(pd.DataFrame([("Ev tüketimi", "Gerçek (Londra)"), ("Hava durumu", "Gerçek"), ("Resmî tatil", "Gerçek (UK)"),
                               ("Saldırılar", "Sentetik"), ("OSOS ağ logu", "Sentetik"), ("Trafo ölçümü", "Sentetik")],
                              columns=["Veri", "Kaynak"]), hide_index=True, width="stretch")
    st.markdown("##### Sütun sözlüğü")
    dic = pd.DataFrame([
        ("Ev", "Gerçek", "meter_id", "Londra'daki gerçek evin sayaç kodu"),
        ("Ev", "Gerçek", "h00 … h23", "Evin o gün saat saat harcadığı elektrik (kWh); h18 = 18:00-19:00"),
        ("Ev", "Gerçek", "tariff", "Std = tek tarife · ToU = saate göre değişen tarife"),
        ("Hava durumu", "Gerçek", "temp_min / temp_max", "O gün Londra'nın en düşük / en yüksek sıcaklığı (°C)"),
        ("Tatil", "Gerçek", "bank_holiday", "1 = resmî tatil, 0 = normal gün"),
        ("Takvim", "Gerçek", "day", "Gün (2013-10-08 … 2014-01-05)"),
        ("Trafo", "Varsayım", "dtr_id", "Londra verisinde yok; 800 evi 10'arlı gruplara biz atadık"),
    ], columns=["Grup", "Kaynak", "Sütun", "Anlamı"])
    st.dataframe(dic, hide_index=True, width="stretch")
    ids = S_df.meter_id.unique().tolist()
    pick_m = st.selectbox("Bir ev seçin ve gerçek verisini inceleyin", ids, index=0)
    e = S_df[S_df.meter_id == pick_m].sort_values("day").reset_index(drop=True)
    hrs = [f"h{h:02d}" for h in range(24)]
    e["Günlük"] = e[hrs].sum(axis=1)
    e["Ort"] = (e.temp_min + e.temp_max) / 2
    prof = e[hrs].mean(axis=0).values                              # tipik bir günün saatlik profili
    BLK = [("Gece", 0, 6, "#E0E7FF"), ("Sabah", 6, 12, "#FEF9C3"), ("Öğleden sonra", 12, 18, "#DCFCE7"), ("Akşam piki", 18, 24, "#FFEDD5")]
    share = {n_: prof[a_:b_].sum() / prof.sum() * 100 for n_, a_, b_, _ in BLK}
    ph = int(np.argmax(prof))
    med = float(e["Günlük"].median())
    mad = float((e["Günlük"] - med).abs().median()) * 1.4826 or 0.1
    lo_b, hi_b = max(med - 2.5 * mad, 0), med + 2.5 * mad
    e["sapma"] = (e["Günlük"] - med) / med * 100
    odd = e[((e["Günlük"] < lo_b) | (e["Günlük"] > hi_b)) & (e.bank_holiday == 0)]
    st.markdown("##### Bu ev günün hangi saatinde elektrik kullanıyor?")
    st.markdown(f"**{pick_m}** evi günde ortalama **{e['Günlük'].mean():.1f} kWh** tüketiyor. En yoğun saati **{ph:02d}:00-{ph + 1:02d}:00**; "
                f"tüketimin **%{share['Akşam piki']:.0f}**'i akşam (18-24), **%{share['Gece']:.0f}**'i gece (00-06) saatlerinde. "
                f"{len(e)} günün **{len(odd)}** tanesi bu evin normalinden belirgin sapıyor"
                + ("; bunlar aşağıda kırmızı işaretli." if len(odd) else "; bu ev oldukça düzenli."))
    show_t = st.checkbox("Londra sıcaklığını da göster", value=False, key="show_temp")
    hc, tc = st.columns([2, 3])
    with hc:
        fig = go.Figure()
        for n_, a_, b_, col_ in BLK:
            fig.add_vrect(x0=a_ - 0.5, x1=b_ - 0.5, fillcolor=col_, opacity=.55, line_width=0, layer="below",
                          annotation_text=n_, annotation_position="top left", annotation_font=dict(size=11, color="#475569"))
        fig.add_trace(go.Scatter(x=list(range(24)), y=prof, mode="lines+markers", name="Ortalama tüketim", line=dict(color=BLUE, width=3, shape="spline"),
                                 marker=dict(size=6),
                                 hovertemplate="%{x:02d}:00-%{x:02d}:59<br>ortalama %{y:.2f} kWh<extra></extra>".replace(":02d", "")))
        fig.update_xaxes(tickmode="array", tickvals=list(range(0, 24, 3)), ticktext=[f"{h:02d}:00" for h in range(0, 24, 3)], title_text="Günün saati")
        fig.update_yaxes(title_text="kWh / saat", gridcolor=GRID, rangemode="tozero")
        fig.update_layout(title="Tipik bir gün: saat saat ortalama tüketim", showlegend=False)
        pshow(fig, 340)
    with tc:
        fig = make_subplots(specs=[[{"secondary_y": True}]])
        hol_bands(fig, e.day, e.bank_holiday)
        fig.add_trace(go.Scatter(x=list(e.day) + list(e.day[::-1]), y=[hi_b] * len(e) + [lo_b] * len(e), fill="toself", fillcolor="rgba(16,185,129,.10)",
                                 line=dict(width=0), hoverinfo="skip", name="Bu evin normal aralığı"), secondary_y=False)
        fig.add_trace(go.Scatter(x=e.day, y=[med] * len(e), mode="lines", name="Bu evin tipik günü", line=dict(color="#94A3B8", width=1.6, dash="dash")))
        fig.add_trace(go.Scatter(x=e.day, y=e["Günlük"], mode="lines", name="Günlük tüketim", line=dict(color=BLUE, width=2.4, shape="spline", smoothing=.4),
                                 hovertemplate="%{x|%d %b %Y}<br>%{y:.1f} kWh<extra></extra>"))
        if len(odd):
            fig.add_trace(go.Scatter(x=odd.day, y=odd["Günlük"], mode="markers", name="Normalden sapan gün", marker=dict(color=RED, size=9, line=dict(color="#fff", width=1)),
                                     customdata=odd["sapma"], hovertemplate="%{x|%d %b %Y}<br>%{y:.1f} kWh (normalden %{customdata:+.0f}%)<extra></extra>"))
        if show_t:
            fig.add_trace(go.Scatter(x=e.day, y=e["Ort"], name="Londra sıcaklığı (°C)", line=dict(color="#38BDF8", width=1.4)), secondary_y=True)
            fig.update_yaxes(title_text="°C", secondary_y=True, showgrid=False)
        fig.update_yaxes(title_text="kWh / gün", secondary_y=False, gridcolor=GRID, rangemode="tozero")
        fig.update_layout(title="Günlük tüketim, bu evin normal aralığı ve sapan günler (gri bant = resmî tatil)")
        tr_date_axis(fig, e.day, every=14)
        pshow(fig, 340)
    if len(odd):
        st.caption("Sapan günler: " + ", ".join(f"{d_.strftime('%d.%m.%Y')} ({v_:+.0f}%)" for d_, v_ in zip(odd.day.head(6), odd["sapma"].head(6)))
                   + (" ..." if len(odd) > 6 else "") + ". Tatil günleri sapma sayılmadı. Bu veri gerçek Londra verisidir ve saldırı içermez.")
    else:
        st.caption("Bu veri gerçek Londra verisidir ve saldırı içermez. Hava ve tatil bütün Londra için aynıdır; değişen evin kendi tüketimidir.")
    with st.expander("Ayrıntı: saat × gün ısı haritası (koyu = o saatte çok tüketim)"):
        fig = go.Figure(go.Heatmap(z=e[hrs].values.T, x=e.day, y=list(range(24)), colorscale="Blues",
                                   colorbar=dict(title="kWh/saat", thickness=12),
                                   hovertemplate="%{x|%d %b %Y} saat %{y}:00<br>%{z:.3f} kWh<extra></extra>"))
        fig.update_yaxes(title_text="Günün saati", autorange="reversed", tickmode="array", tickvals=list(range(0, 24, 3)),
                         ticktext=[f"{h:02d}:00" for h in range(0, 24, 3)])
        fig.update_layout(title=f"Ev {pick_m}: her gün ve her saat için tüketim")
        tr_date_axis(fig, e.day, every=14)
        pshow(fig, 340)
    with st.expander("Ham tablo (ilk 8 satır)"):
        st.dataframe(S_df.head(8), hide_index=True, width="stretch")
    st.info("Sentetik katman: 80 evde 4 saldırı enjeksiyonu, OSOS ağ logu (replay, nonce, optik port, saat kayması) ve trafo ölçümü "
            "ekibimizin eklemesidir; Londra verisinde bunlar yoktur.")


# =========================================================================== 5) ADLİ BİLİŞİM KAYITLARI
with tab_for:
    st.caption("Her vaka bir öncekinin SHA-256 özetine bağlanır: H(n) = SHA256(kayıt(n) + H(n-1)). Bir bayt değişirse zincir bozulur.")
    pipe = verifier.load_ledger(OUT)
    sets = {f"Karantinadaki pipeline vakaları ({len(pipe)})": pipe, "Bu oturumda simülasyonda üretilenler": S.ledger}
    name = st.radio("Zincir", list(sets), horizontal=True)
    recs = sets[name]
    if not recs:
        st.info("Bu zincirde kayıt yok. " + ("Saldırı Simülasyonu sekmesinde bir saldırı enjekte edin." if name.startswith("Bu oturum")
                                              else "Önce `python run_pipeline.py` çalıştırın."))
    else:
        ok, bad, msg = verifier.verify_chain(recs)
        k = st.columns(3)
        k[0].markdown(card("Kayıt sayısı", f"{len(recs)}", "karantinaya alınan vaka"), unsafe_allow_html=True)
        k[1].markdown(card("Zincir durumu", "Bütün" if ok else "Bozuk", msg, alert=not ok), unsafe_allow_html=True)
        k[2].markdown(card("Zincir başı hash", recs[0]["butunluk_imzasi_sha256"][:12] + "…", "ilk kaydın SHA-256 özeti"), unsafe_allow_html=True)
        st.write("")
        b1, b2, _ = st.columns([1.3, 1.4, 2.5])
        if b1.button("SHA-256 zincirini doğrula", type="primary", width="stretch"):
            (st.success if ok else st.error)(msg)
        if b2.button("+50 kWh Tahrifat Testi", width="stretch"):
            r = verifier.tamper_test(recs)
            (st.error if (r and "YAKALANDI" in r) else st.warning)(r or "Test için en az 3 kayıt gerekir.")
        tab = pd.DataFrame([{"Vaka": r["vaka_no"], "Sayaç": r["sayac_seri_no"], "Trafo": r["trafo_dtr"],
                             "Vektör": TR.get(r["saldiri_vektoru"], r["saldiri_vektoru"]),
                             "Olasılık %": round(r["model_saldiri_olasiligi"] * 100, 1),
                             "Önceki hash": r["onceki_kayit_hash"][:10] + "…", "Hash": r["butunluk_imzasi_sha256"][:10] + "…"}
                            for r in recs])
        st.dataframe(tab, hide_index=True, width="stretch", height=240)
        vk = st.selectbox("Vaka seçin (delil kartı)", [r["vaka_no"] for r in recs],
                          index=len(recs) - 1 if name.startswith("Bu oturum") else 0)
        rec = next(r for r in recs if r["vaka_no"] == vk)
        lc2, rc2 = st.columns([3, 2])
        with lc2:
            show_html(vault.render_html(rec), 820)
        with rc2:
            with st.expander("Ham JSON delil paketi", expanded=True):
                st.code(json.dumps(rec, indent=2, ensure_ascii=False), language="json")
    if S.ledger and st.button("Oturum zincirinin son kaydını tahrif et (+25 kWh, test)"):
        S.ledger[-1]["fiziksel_kanit"]["enjekte_edilen_raporlanan_kwh"] += 25
        st.warning("Son kayıt değiştirildi. Bu sekmede oturum zincirini seçip doğrulayın.")
# =========================================================================== 6) SINIRLAR & DÜRÜSTLÜK
with tab_lim:
    st.caption("Bu bir proof-of-concept'tir. Neyin gerçek, neyin tasarlanmış olduğunu ve sonuçların nerede zayıfladığını açıkça gösteriyoruz.")
    st.info("**Gerçek ve simüle ayrımı:** Tüketim, sıcaklık ve tatil verileri gerçek açık kaynak Londra veri setinden; saldırı senaryoları, OSOS logları, "
            "trafo ölçümleri ve harita konumları ise PoC simülasyon katmanından gelir. Canlı sekmedeki %100 değerleri karar ağacı oyu oranıdır; "
            f"resmî model başarımımız 5 katlı trafo-gruplu çapraz doğrulamadan gelen {_pct(_mk.get('f1'))} F1 (ROBUST {_pct(_RM.get("model_B_arti_kural_fizik", {}).get("f1"))}) ve "
            f"{_pct(_mk.get('fpr'))} yanlış alarm oranıdır (ROBUST: {_pct(_RM.get("model_B_arti_kural_fizik", {}).get("fpr"))}).")
    _sk = (_M.get("per_vector_recall", {}) or {}).get("SKTT_3000_EVASION", {})
    _sk_mk = _sk.get("mass_kalkan") if isinstance(_sk, dict) else None
    g1, g2 = st.columns(2)
    with g1:
        st.markdown("##### Gerçek olanlar")
        st.markdown("""- **800 hanenin saatlik tüketimi** (Smart Meters in London, açık veri)
- **Günlük hava durumu** (DarkSky) ve **İngiltere resmî tatilleri**
- Hanelerin kendi doğal tatil ve tüketim düşüşleri (enjekte edilmedi, veride vardı)""")
    with g2:
        st.markdown("##### Bizim tasarladığımız (sentetik) katman")
        st.markdown("""- **4 saldırı vektörü** (SKTT kaçırma, replay, optik port, tarife kaydırma), 80 sayaca bellekte enjekte edilir
- **OSOS/MASS haberleşme logları** ve **trafo (DTR) çıkış ölçümü**; 800 sayaç 80 sanal trafoya biz atadık
- **Harita konumları** simüledir; Londra verisinde koordinat yoktur""")
    st.markdown("##### Sonuçlar nerede zayıf?")
    st.markdown(f"""1. **SKTT limit kaçırma en zor vektör:** ağ izi bırakmaz. MASS-Kalkan recall'u {'%' + format(_sk_mk * 100, '.0f') if isinstance(_sk_mk, (int, float)) else '~%80'}; bu kazanç trafoda **saatlik ölçüm** bulunmasına ve ölçüm gürültüsünün sınırlı olmasına bağlıdır. Çok gürültülü ölçümde recall baseline düzeyine (%50) yaklaşır.
2. **Küçük ve sabırlı hırsızlık kör noktadır:** %15 ve altı ölçeklemede yakalama hızla düşer (Saldırı Simülasyonu sekmesindeki duyarlılık eğrisi).
3. **Replay, optik port ve tarife vektörlerinin yüksek recall'u**, sentetik log imzasının ayırt edici olmasına dayanır; gerçek OSOS trafiğinde aynı ayrım garanti değildir.
4. **Tasarım yanlılığı riski:** saldırıları ve tespiti aynı ekip tasarladı. Eşikleri bilen saldırgan senaryosunda model recall'u %11'e kadar düşer; güvenilir seviye sayaç değil **trafo düzeyinde denetimdir** (ROBUST bölümü).
5. **Londra ≠ Türkiye:** tarife, iklim ve tüketim kültürü farklıdır. Gerçek şebekede henüz doğrulanmadı.
6. **Panelde canlı izleme eğitim içidir:** başarım rakamları yalnızca DTR-gruplu 5 katlı çapraz doğrulamadan gelir (Model & ROBUST sekmesi).""")
    st.markdown("##### Sonraki adım")
    st.info("Dağıtım şirketinden küçük bir trafo grubunun (gerçek sayaç + trafo saatlik ölçümü + OSOS logu) anonim verisiyle pilot doğrulama. "
            "Bu, tasarım yanlılığını ve ölçüm kalitesi varsayımını doğrudan test eder.")



st.markdown('<div class="foot">MASS-Kalkan PoC · Gerçek: Londra ev tüketimi, hava, resmî tatil · Sentetik: saldırılar, OSOS logu, trafo ölçümü, konumlar · Yenilikçi Fikirler Kampı 2026</div>', unsafe_allow_html=True)
