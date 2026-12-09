# -*- coding: utf-8 -*-
"""
MASS-Kalkan | dashboard/app.py  -  Tek sayfalık canlı demo   [Onur Gülbeyoğlu & Ahmet Faruk Sezer]
Çalıştırma:  streamlit run dashboard/app.py
Sol menüden senaryo seç -> "Saldırıyı Enjekte Et ve Analiz Et".
Saldırı, bellekteki SENTETİK bir sayaca uygulanır; gerçek sistemle bağlantı yoktur.
"""
import json
import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data_governance import telemetry_generator as gen  # noqa: E402
from data_governance.quarantine_manager import sktt_policy_mask  # noqa: E402
from detection_engine import hybrid_detector as eng  # noqa: E402
from forensics import evidence_packager as vault, tamper_verifier as verifier  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

SCENARIOS = {
    "SKTT_3000_EVASION": "1) SKTT 3.000 kWh limit kaçırma (%25-35 aşağı ölçekleme)",
    "OSOS_PACKET_REPLAY": "2) OSOS paket tekrarı (replay)",
    "OPTICAL_PORT_TAMPER": "3) Optik/RS-485 port müdahalesi (sıfırlama)",
    "TARIFF_TIME_SHIFT": "4) Tarife saati kaydırma (puant -> gece)",
    "BENIGN_VACATION": "5) MASUM: gerçek veride Noel tatiline çıkan abone (saldırı DEĞİL)",
}

st.set_page_config(page_title="MASS-Kalkan Canlı Demo", layout="wide")
st.title("🛡️ MASS-Kalkan · Siber-Fiziksel FDIA Tespit Demosu")
st.caption("Mergen Takımı · Ege Üniversitesi Siber Güvenlik MYO · Gerçek Londra akıllı sayaç tüketimi + gerçek hava/tatil · saldırı ve OSOS logu sentetik katman")


@st.cache_resource
def get_model():
    return eng.get_or_train_model()


@st.cache_resource
def get_clean_world():
    return gen.make_london_world(seed=777)    # aynı 800 gerçek sayaç; farklı log/DTR gürültüsü (saldırı yerleşimi canlı)


models, clean = get_model(), get_clean_world()
VAC, DIP = sim.natural_behavior_labels(clean)       # gerçek tatil / doğal düşüş sayaçları
if "ledger" not in st.session_state:
    st.session_state.ledger, st.session_state.runs = [], 0

with st.sidebar:
    st.header("Red Team Senaryosu")
    key = st.radio("Saldırı seç", list(SCENARIOS), format_func=SCENARIOS.get)
    go = st.button("⚡ Saldırıyı Enjekte Et ve Analiz Et", type="primary", use_container_width=True)
    st.divider()
    if st.button("Zinciri doğrula", use_container_width=True):
        ok, _, msg = verifier.verify_chain(st.session_state.ledger)
        (st.success if ok else st.error)(msg)
    if st.button("Son delili tahrif et (test)", use_container_width=True) and st.session_state.ledger:
        st.session_state.ledger[-1]["fiziksel_kanit"]["enjekte_edilen_raporlanan_kwh"] += 25
        st.warning("Son kayıtta +25 kWh değişiklik yapıldı. 'Zinciri doğrula' ile deneyin.")

if go:
    st.session_state.runs += 1
    rng = np.random.default_rng(st.session_state.runs)
    m = clean["meters"]
    w = gen.copy_world(clean)
    if key == gen.BENIGN:
        i = int(rng.choice(np.where(VAC)[0]))          # GERÇEK veride tatile çıkmış abone; enjeksiyon YOK
    else:
        pool = np.where(~(VAC | DIP))[0]
        if key == "SKTT_3000_EVASION":
            pool = pool[sktt_policy_mask(m.base_kwh_day.values[pool])]
        i = int(rng.choice(pool))
        sim.inject_attack(w, i, key, rng)
        w["dtr"] = gen.build_dtr(w)
    X = eng.extract_features(w)
    xi = X.iloc[[i]]
    p_h = float(models["hybrid"].predict_proba(xi[eng.HYBRID_FEATURES])[0, 1])
    p_b = float(models["baseline"].predict_proba(xi[eng.CONS_FEATURES])[0, 1])
    st.session_state.result = dict(key=key, i=i, w=w, xi=xi.iloc[0], p_h=p_h, p_b=p_b)

res = st.session_state.get("result")
if not res:
    st.info("Soldan bir senaryo seçip **Saldırıyı Enjekte Et ve Analiz Et** düğmesine basın.")
    st.stop()

w, i, key = res["w"], res["i"], res["key"]
W, D = gen.HIST_DAYS, gen.DAYS
is_att = res["p_h"] >= 0.5
vec = eng.infer_vector(res["xi"]) if is_att else ""
m = w["meters"].iloc[i]

left, right = st.columns([3, 2])
with left:
    st.subheader(f"Sayaç {m.serial_no} · {m.subscriber_type} · {m.dtr_id}")
    c1, c2, c3 = st.columns(3)
    c1.metric("MASS-Kalkan kararı", "🚨 SALDIRI" if is_att else "✅ SALDIRI DEĞİL",
              f"olasılık %{res['p_h']*100:.1f}", delta_color="off")
    c2.metric("Sadece-tüketim (klasik) kararı", "🚨 SALDIRI" if res["p_b"] >= .5 else "✅ TEMİZ",
              f"olasılık %{res['p_b']*100:.1f}", delta_color="off")
    c3.metric("Gerçek senaryo", key if key != gen.BENIGN else "MASUM TATİL")
    if key == gen.BENIGN:
        if not is_att and res["p_b"] >= .5:
            st.success("Klasik model tatili saldırı sandı (False Positive); MASS-Kalkan ağ logu ve trafo enerji dengesiyle doğru ayırdı.")
        elif not is_att:
            st.success("Gerçek tüketim kalıcı düştü (abone evde değil) ama loglar temiz ve trafo ölçümü de düştü → fiziksel gerçek, siber saldırı değil.")
        else:
            st.error("Bu örnekte yanlış alarm üretildi (gerçek bir PoC sınırlaması).")

    # tüketim grafiği (son 30 gün, günlük)
    daily_r = w["reported"][i].sum(1); daily_t = w["true"][i].sum(1)
    dow = pd.date_range(gen.START, periods=D).dayofweek.values
    exp = np.array([daily_r[:W][dow[:W] == dow[d]].mean() for d in range(D)])
    lo = D - 30
    days = pd.date_range(gen.START, periods=D)[lo:]
    fig, ax = plt.subplots(figsize=(9, 4.2), dpi=110)
    ax.plot(days, exp[lo:], "--", color="#7B8794", label="Beklenen profil")
    ax.plot(days, daily_t[lo:], ":", color="#2F9E44", label="Gerçek fiziksel tüketim")
    ax.plot(days, daily_r[lo:], color="#0B6E99", lw=2.2, label="OSOS'a raporlanan")
    manip = np.abs(daily_r - daily_t) / np.maximum(daily_t, 1e-9) > 0.02
    manip[:lo] = False
    if key == gen.BENIGN:
        low = (np.abs(daily_r - exp) / exp > 0.3) & (np.arange(D) >= W)
        ax.scatter(days[low[lo:]], daily_r[lo:][low[lo:]], color="#F59F00", s=35, zorder=5, label="Düşüş (masum)")
    else:
        ax.scatter(days[manip[lo:]], daily_r[lo:][manip[lo:]], color="#C62828", s=45, zorder=5,
                   label="Yakalanan manipülasyon")
    ax.axvline(w["days"][W], color="#CBD2D9", lw=1)
    for k in np.where(w["holiday"][lo:] == 1)[0]:                 # resmî tatil günleri
        ax.axvspan(days[k] - pd.Timedelta(hours=12), days[k] + pd.Timedelta(hours=12), color="#FFE8A3", alpha=.7, zorder=0)
    ax.set_ylabel("kWh / gün"); ax.legend(frameon=False, fontsize=8, loc="upper left")
    ax2 = ax.twinx()
    ax2.plot(days, w["temp"][lo:], color="#D6336C", lw=1, alpha=.55)
    ax2.set_ylabel("Ort. sıcaklık (°C)", color="#D6336C", fontsize=8)
    ax2.spines[["top"]].set_visible(False)
    ax.spines[["top", "right"]].set_visible(False)
    st.pyplot(fig); plt.close(fig)

    # seçilen günün sıcaklık / tatil bilgisi
    first = np.where(manip[W:])[0]
    sel = st.select_slider("İncelenecek gün (analiz penceresi)", options=list(range(W, D)),
                           value=W + (int(first[0]) if len(first) else 0),
                           format_func=lambda d: str(w["days"][d].date()), key="gunsec")
    tatil = "EVET (resmî tatil)" if w["holiday"][sel] else "hayır"
    st.info(f"📅 {w['days'][sel].date()} ({w['days'][sel].day_name()}) · 🌡️ {w['temp_min'][sel]:.1f}–{w['temp_max'][sel]:.1f} °C · "
            f"🏦 Resmî tatil: {tatil} · Beklenen {exp[sel]:.1f} kWh · OSOS'a raporlanan {daily_r[sel]:.1f} kWh · "
            f"gerçek fiziksel {daily_t[sel]:.1f} kWh")
    x = res["xi"]
    st.caption(f"Kanıt özeti → tüketim düşüşü %{x.drop_ratio*100:.0f} | replay/nonce {int(x.replay_cnt)}/{int(x.nonce_cnt)} | "
               f"optik port ihlali {int(x.optical_fail_cnt)} | maks saat kayması {x.max_clock_drift:.0f} sn | "
               f"trafo enerji açığı z={x.dtr_gap_z:.1f}")

with right:
    st.subheader("🔐 Adli Bilişim Delil Kartı")
    if is_att:
        prev = st.session_state.ledger[-1]["butunluk_imzasi_sha256"] if st.session_state.ledger else vault.GENESIS
        no = f"DEMO_{len(st.session_state.ledger) + 1:04d}"
        feats = res["xi"]
        body = vault.build_case_body(w, i, feats, vec, res["p_h"], no, key)
        if st.session_state.get("last_run_sealed") != st.session_state.runs:
            st.session_state.ledger.append(vault.seal(body, prev))
            st.session_state.last_run_sealed = st.session_state.runs
        rec = st.session_state.ledger[-1]
        components.html(vault.render_html(rec), height=900, scrolling=True)
        with st.expander("Ham JSON delil paketi"):
            st.code(json.dumps(rec, indent=2, ensure_ascii=False), language="json")
    else:
        st.info("Saldırı tespit edilmedi → karantina ve delil paketi yok.")
