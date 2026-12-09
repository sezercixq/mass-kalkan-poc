# -*- coding: utf-8 -*-
"""
MASS-Kalkan | dashboard/app.py  -  Kurumsal izleme paneli   [Onur Gülbeyoğlu & Ahmet Faruk Sezer]
Çalıştırma:  streamlit run dashboard/app.py        (depo kökünden; açık tema .streamlit/config.toml'dan gelir)

Sekmeler: Canlı İzleme · Saldırı Simülasyonu · Model Kıyaslama · Veri Seti Sözlüğü · Adli Bilişim Kayıtları
Gerçek: Londra ev tüketimi, hava durumu, resmî tatil.  Sentetik: saldırılar, OSOS logu, trafo ölçümü.
"""
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components
from plotly.subplots import make_subplots

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from data_governance import london_loader as ldn  # noqa: E402
from data_governance import telemetry_generator as gen  # noqa: E402
from data_governance.quarantine_manager import sktt_policy_mask  # noqa: E402
from detection_engine import hybrid_detector as eng  # noqa: E402
from forensics import evidence_packager as vault, tamper_verifier as verifier  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

OUT = ROOT / "outputs"
W, D = gen.HIST_DAYS, gen.DAYS
NW = D - W                                             # analiz penceresi (15 gün)

SCENARIOS = {
    "SKTT_3000_EVASION": "SKTT 3.000 kWh limit kaçırma (%25-35 aşağı ölçekleme)",
    "OSOS_PACKET_REPLAY": "OSOS paket tekrarı (replay)",
    "OPTICAL_PORT_TAMPER": "Optik/RS-485 port müdahalesi (sıfırlama)",
    "TARIFF_TIME_SHIFT": "Tarife saati kaydırma (puant → gece)",
    "BENIGN_VACATION": "Masum: gerçek veride Noel tatiline çıkan abone (saldırı değil)",
}
TR = {"SKTT_3000_EVASION": "SKTT limit kaçırma", "OSOS_PACKET_REPLAY": "Paket tekrarı (replay)",
      "OPTICAL_PORT_TAMPER": "Optik port müdahalesi", "TARIFF_TIME_SHIFT": "Tarife kaydırma",
      "BENIGN_VACATION": "Masum tatil", "NATURAL_DIP": "Doğal düşüş", "NORMAL": "Normal",
      "BILINMEYEN_FDIA": "Bilinmeyen FDIA", "": "—"}
DAY_TR = ["Pazartesi", "Salı", "Çarşamba", "Perşembe", "Cuma", "Cumartesi", "Pazar"]
BLUE, NAVY, SLATE, RED, GRID = "#0052CC", "#0F172A", "#64748B", "#DC2626", "#E2E8F0"
HOL_BAND = "rgba(241, 245, 249, 0.8)"

st.set_page_config(page_title="MASS-Kalkan | Enerji Veri Bütünlüğü", layout="wide", initial_sidebar_state="expanded")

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
[data-testid="stSidebar"] {background:#F8FAFC; border-right:1px solid #E2E8F0;}
.stTabs [data-baseweb="tab-list"] {gap:4px; border-bottom:1px solid #E2E8F0;}
.stTabs [data-baseweb="tab"] {height:42px; padding:0 14px; color:#475569;}
.stTabs [aria-selected="true"] {color:#0052CC;}
</style>
""", unsafe_allow_html=True)


def card(label, value, sub="", alert=False):
    return (f'<div class="kpi{" alert" if alert else ""}"><div class="lb">{label}</div>'
            f'<div class="vl">{value}</div><div class="sb">{sub}</div></div>')


def show_html(h, height):
    """Eski/yeni Streamlit sürümleriyle uyumlu HTML gömme."""
    if hasattr(st, "iframe"):
        st.iframe(h, height=height)
    else:
        components.html(h, height=height, scrolling=True)


def pshow(fig, height):
    title = fig.layout.title.text
    if title:
        st.markdown(f"**{title}**")
    fig.update_layout(template="plotly_white", height=height, margin=dict(l=8, r=8, t=30, b=8), title=None,
                      font=dict(family="Inter, Segoe UI, Arial, sans-serif", size=12, color=NAVY),
                      legend=dict(orientation="h", y=1.0, yanchor="bottom", x=0, bgcolor="rgba(0,0,0,0)"))
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False})


def hol_bands(fig, days, hol, **kw):
    for d, h in zip(days, hol):
        if h:
            fig.add_vrect(x0=d - pd.Timedelta(hours=12), x1=d + pd.Timedelta(hours=12), fillcolor=HOL_BAND,
                          line_width=0, layer="below", **kw)


# --------------------------------------------------------------------------- önbellek
@st.cache_resource
def get_model():
    return eng.get_or_train_model()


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
    df = pd.DataFrame({"i": np.arange(len(m)), "Sayaç": m.serial_no.values, "Trafo": m.dtr_id.values,
                       "p_mk": p_h, "p_bl": p_b, "ev": ev, "lab": w["labels"].label.values})
    df["vektor"] = [eng.infer_vector(X.iloc[i]) if p_h[i] >= .5 else "" for i in range(len(m))]
    return dict(w=w, df=df, daily_r=daily_r, exp=exp)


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
        "BENIGN_VACATION": (f"Bu **saldırı değil**. Hane Noel tatiline gitmiş, gerçekten az elektrik harcamış (**{tru_s:.0f} kWh**, normalde "
                            f"**{exp_s:.0f} kWh**). Düşüş gerçek ve masum."),
    }[key_r]
    if is_att:
        verdict = (f"Sistem bunu **saldırı** olarak işaretledi (olasılık %{res['p_h']*100:.0f}) ve faturalandırmayı **durdurdu (karantina)**. "
                   f"Atfedilen yöntem: **{TR.get(vec, vec)}**.")
    elif key_r == gen.BENIGN:
        verdict = "Sistem bunu **saldırı saymadı**. Çünkü ağ kayıtları temiz ve trafodaki enerji de aynı oranda düştü: düşüşün sebebi fiziksel, siber değil."
    else:
        verdict = "Sistem bu sayaçta bir saldırı bulamadı (yanlış negatif)."
    how = {
        "SKTT_3000_EVASION": "Sayacın raporu düştü, ama **trafo** (mahalleyi besleyen büyük cihaz) aynı enerjiyi vermeye devam etti. Trafodan çıkan ile sayaçların toplamı tutmayınca 'bir yerde enerji kayıp' denir. Kaybın hangi sayaçtan geldiği, trafonun **saat saat** ölçümü ile her evin saat saat profili karşılaştırılarak bulunur. Bu yöntem en zor olanıdır; her zaman yakalanmaz (ölçümde yaklaşık 5 saldırıdan 4'ü).",
        "OSOS_PACKET_REPLAY": "Ağ kayıtlarında aynı paketin tekrar geldiği (**replay**) ve tek kullanımlık doğrulama kodunun (**nonce**) hatalı olduğu görüldü.",
        "OPTICAL_PORT_TAMPER": "Ağ kaydında **optik porttan yetkisiz giriş denemesi** var ve gün boyu okumalar sıfır.",
        "TARIFF_TIME_SHIFT": "Sayacın saati sunucunun saatinden **2 dakikadan fazla** sapmış (saat kayması). Normal sayaçlarda bu sapma birkaç saniyedir.",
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


models, clean = get_model(), get_clean_world()
VAC, DIP = sim.natural_behavior_labels(clean)
S = st.session_state
S.setdefault("t", -1); S.setdefault("playing", False); S.setdefault("speed", 1.0)
S.setdefault("ledger", []); S.setdefault("runs", 0)

# --------------------------------------------------------------------------- kenar çubuğu (yalnızca kontroller)
with st.sidebar:
    st.markdown("#### Kontroller")
    key = st.radio("Senaryo", list(SCENARIOS), format_func=SCENARIOS.get)
    S.speed = st.select_slider("Oynatma hızı (saniye/gün)", options=[0.5, 1.0, 1.5, 2.0, 3.0], value=S.speed)
    if st.button("Adli zinciri doğrula", width="stretch"):
        pipe_recs = verifier.load_ledger(OUT)
        for nm, recs_ in (("Pipeline zinciri", pipe_recs), ("Oturum zinciri", S.ledger)):
            if recs_:
                ok_, _, msg_ = verifier.verify_chain(recs_)
                (st.success if ok_ else st.error)(f"{nm}: {msg_}")
            else:
                st.info(f"{nm}: kayıt yok")
    st.markdown("#### Veri Kaynağı Özeti")
    st.markdown("""<div class="srcbox"><table>
<tr><td>Ev tüketimi</td><td>Gerçek (Londra)</td></tr>
<tr><td>Hava durumu</td><td>Gerçek</td></tr>
<tr><td>Resmî tatil</td><td>Gerçek (UK)</td></tr>
<tr><td>Saldırılar</td><td>Sentetik</td></tr>
<tr><td>OSOS ağ logu</td><td>Sentetik</td></tr>
<tr><td>Trafo ölçümü</td><td>Sentetik</td></tr>
</table></div>""", unsafe_allow_html=True)

# --------------------------------------------------------------------------- başlık
durum = "Akış Çalışıyor" if S.playing else "Hazır"
st.markdown(f"""<div class="topbar"><div><div class="t">MASS-Kalkan | Siber-Fiziksel Enerji Veri Bütünlüğü Platformu</div>
<div class="s">Mergen Ekibi · Ege Üniversitesi Siber Güvenlik MYO · Londra Akıllı Sayaç Veri Seti Doğrulaması</div></div>
<div class="st">Durum: <b>{durum}</b></div></div>""", unsafe_allow_html=True)

tab_live, tab_lab, tab_model, tab_data, tab_for = st.tabs(
    ["Canlı İzleme", "Saldırı Simülasyonu", "Model Kıyaslama", "Veri Seti Sözlüğü", "Adli Bilişim Kayıtları"])


# =========================================================================== 1) CANLI İZLEME
with tab_live:
    L = get_live()
    lw, ldf = L["w"], L["df"]
    days_all = pd.to_datetime(lw["days"])
    st.caption("Son 15 günlük gerçek Londra penceresi gün gün yeniden oynatılır. Model skorları sayaç başına hesaplanır; "
               "alarm, sayacın ilk anomali verdiği günde akışa düşer. Not: bu gösterimde model aynı 800 sayaçla eğitilmiştir; "
               "resmî başarım ölçümü, Model Kıyaslama sekmesindeki DTR-gruplu çapraz doğrulamadır.")
    c1, c2, c3, _ = st.columns([1, 1, 1, 4])
    if c1.button("Duraklat" if S.playing else "Başlat", type="primary", width="stretch"):
        if not S.playing and S.t >= NW - 1:
            S.t = -1
        S.playing = not S.playing
        st.rerun()
    if c2.button("Sıfırla", width="stretch"):
        S.t, S.playing = -1, False
        st.rerun()
    if c3.button("Sona Git", width="stretch"):
        S.t, S.playing = NW - 1, False
        st.rerun()

    @st.fragment(run_every=(S.speed if S.playing else None))
    def live_panel():
        finished = False
        if S.playing:
            S.t = min(S.t + 1, NW - 1)
            finished = S.t >= NW - 1
        t = S.t
        cut = W + t
        sel = ldf[ldf.ev <= t] if t >= 0 else ldf.iloc[0:0]
        mk = sel[sel.p_mk >= .5]
        bl = sel[sel.p_bl >= .5]
        fp_mk, fp_bl = int((~mk.lab.isin(gen.ATTACKS)).sum()), int((~bl.lab.isin(gen.ATTACKS)).sum())
        if t >= 0:
            d = days_all[cut]
            hol = "evet" if lw["holiday"][cut] else "hayır"
            st.markdown(f'<div class="infobar">Tarih: <b>{d.date()}</b> ({DAY_TR[d.dayofweek]}) &nbsp;|&nbsp; Sıcaklık: '
                        f'<b>{lw["temp_min"][cut]:.1f}–{lw["temp_max"][cut]:.1f} °C</b> &nbsp;|&nbsp; Resmî tatil: <b>{hol}</b> '
                        f'&nbsp;|&nbsp; Gün {t + 1}/{NW}</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="infobar">Akış başlatılmadı. Başlat düğmesine basın.</div>', unsafe_allow_html=True)
        k = st.columns(5)
        k[0].markdown(card("İzlenen sayaç", "800", "gerçek Londra evi · 80 trafo"), unsafe_allow_html=True)
        k[1].markdown(card("MASS-Kalkan alarmı", f"{len(mk)}", "karantinaya alınan sayaç", alert=len(mk) > 0), unsafe_allow_html=True)
        k[2].markdown(card("Klasik model alarmı", f"{len(bl)}", "yalnızca tüketime bakar"), unsafe_allow_html=True)
        k[3].markdown(card("Yanlış alarm · MASS-Kalkan", f"{fp_mk}", "masum sayaç suçlandı", alert=fp_mk > 0), unsafe_allow_html=True)
        k[4].markdown(card("Yanlış alarm · klasik", f"{fp_bl}", "tatil / doğal düşüş", alert=fp_bl > 0), unsafe_allow_html=True)
        st.write("")

        g, f = st.columns([3, 2])
        with g:
            lo = D - 30
            fleet_r, fleet_e = L["daily_r"].sum(0), L["exp"].sum(0)
            dd = days_all[lo:]
            rep_plot = np.where(np.arange(lo, D) <= cut, fleet_r[lo:], np.nan)
            fig = make_subplots(rows=2, cols=1, shared_xaxes=True, row_heights=[0.72, 0.28], vertical_spacing=0.06)
            hol_bands(fig, dd, lw["holiday"][lo:])
            fig.add_trace(go.Scatter(x=dd, y=fleet_e[lo:], name="Beklenen", mode="lines",
                                     line=dict(color=SLATE, width=1.5, dash="dash")), row=1, col=1)
            fig.add_trace(go.Scatter(x=dd, y=rep_plot, name="Raporlanan", mode="lines",
                                     line=dict(color=BLUE, width=2.6)), row=1, col=1)
            tcol = ["#94A3B8" if h else "#BFDBFE" for h in lw["holiday"][lo:]]
            fig.add_trace(go.Bar(x=dd, y=lw["temp"][lo:], name="Sıcaklık (°C)", marker_color=tcol, showlegend=False,
                                 hovertemplate="%{x|%Y-%m-%d}<br>%{y:.1f} °C<extra></extra>"), row=2, col=1)
            if t >= 0:
                fig.add_shape(type="line", x0=days_all[cut], x1=days_all[cut], y0=0, y1=1, yref="paper",
                              line=dict(color=NAVY, width=1, dash="dot"))
            fig.update_yaxes(title_text="kWh / gün (tüm sayaçlar)", row=1, col=1, gridcolor=GRID)
            fig.update_yaxes(title_text="°C", row=2, col=1, gridcolor=GRID)
            fig.update_xaxes(gridcolor=GRID)
            fig.update_layout(title="Filo tüketimi: beklenen ve raporlanan · alt panel: günlük ortalama sıcaklık (koyu çubuk = resmî tatil)")
            pshow(fig, 470)
        with f:
            st.markdown("**Alarm akışı**")
            alarms = sel[(sel.p_mk >= .5) | (sel.p_bl >= .5)]
            if len(alarms) == 0:
                st.caption("Henüz alarm yok.")
            for _, r in alarms.sort_values("ev", ascending=False).head(9).iterrows():
                dstr = str(days_all[W + int(r.ev)].date())
                if r.p_mk >= .5:
                    cls, msg = "feed", f'<b>ALARM</b> · {r.Sayaç} · {r.Trafo} · {TR.get(r.vektor, r.vektor)} · olasılık %{r.p_mk*100:.0f}'
                else:
                    cls, msg = "feed warn", (f'<b>Uyarı</b> · {r.Sayaç} · yalnızca klasik model alarmı; MASS-Kalkan reddetti '
                                             f'({TR.get(r.lab, r.lab)})')
                st.markdown(f'<div class="{cls}"><span class="d">{dstr}</span>{msg}</div>', unsafe_allow_html=True)
            if len(mk):
                with st.expander(f"Tüm MASS-Kalkan alarmları ({len(mk)})"):
                    tab = pd.DataFrame({"Gün": [str(days_all[W + int(e)].date()) for e in mk.ev], "Sayaç": mk.Sayaç.values,
                                        "Trafo": mk.Trafo.values, "Vektör": [TR.get(v, v) for v in mk.vektor],
                                        "Olasılık %": (mk.p_mk * 100).round(1).values,
                                        "Laboratuvar doğrulaması": ["saldırı" if a else "yanlış alarm" for a in mk.lab.isin(gen.ATTACKS)]})
                    st.dataframe(tab, hide_index=True, width="stretch")
        if finished:
            S.playing = False
            st.rerun()

    live_panel()


# =========================================================================== 2) SALDIRI SİMÜLASYONU
with tab_lab:
    st.caption("Soldaki panelden bir senaryo seçin; tek bir gerçek Londra sayacına enjekte edilir. İki modelin kararı, grafik ve adli delil "
               "burada görünür. Saldırı bellekteki kopyaya uygulanır, gerçek sistemle bağlantı yoktur.")
    st.markdown(f"Seçili senaryo: **{SCENARIOS[key]}**")
    go_btn = st.button("Enjekte et ve analiz et", type="primary")
    if go_btn:
        S.runs += 1
        rng = np.random.default_rng(S.runs)
        m = clean["meters"]
        w = gen.copy_world(clean)
        if key == gen.BENIGN:
            i = int(rng.choice(np.where(VAC)[0]))
        else:
            pool = np.where(~(VAC | DIP))[0]
            if key == "SKTT_3000_EVASION":
                pool = pool[sktt_policy_mask(m.base_kwh_day.values[pool])]
            i = int(rng.choice(pool))
            sim.inject_attack(w, i, key, rng)
            w["dtr"] = gen.build_dtr(w)
        X = eng.extract_features(w)
        xi = X.iloc[[i]]
        S.result = dict(key=key, i=i, w=w, xi=xi.iloc[0],
                        p_h=float(models["hybrid"].predict_proba(xi[eng.HYBRID_FEATURES])[0, 1]),
                        p_b=float(models["baseline"].predict_proba(xi[eng.CONS_FEATURES])[0, 1]))
    res = S.get("result")
    rc, ex = st.columns([3, 2])
    with rc:
        if not res:
            st.info("Senaryoyu seçip Enjekte et ve analiz et düğmesine basın.")
        else:
            w, i, key_r = res["w"], res["i"], res["key"]
            is_att = res["p_h"] >= 0.5
            vec = eng.infer_vector(res["xi"]) if is_att else ""
            m = w["meters"].iloc[i]
            st.markdown(f"#### Sayaç {m.serial_no} · {m.subscriber_type} · {m.dtr_id}")
            _r1, _r2 = st.columns(2), st.columns(2)
            k = [*_r1, *_r2]
            k[0].markdown(card("MASS-Kalkan kararı", "SALDIRI" if is_att else "TEMİZ", f"olasılık %{res['p_h']*100:.1f}", alert=is_att),
                          unsafe_allow_html=True)
            k[1].markdown(card("Klasik model kararı", "SALDIRI" if res["p_b"] >= .5 else "TEMİZ", f"olasılık %{res['p_b']*100:.1f}",
                               alert=res["p_b"] >= .5), unsafe_allow_html=True)
            k[2].markdown(card("Gerçek senaryo", "Masum" if key_r == gen.BENIGN else "Saldırı", TR.get(key_r, key_r)), unsafe_allow_html=True)
            k[3].markdown(card("Tespit edilen vektör", TR.get(vec, "—") if is_att else "—", "model ve log kanıtından atıf"), unsafe_allow_html=True)
            st.write("")
            if key_r == gen.BENIGN:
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
            else:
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
            sel = st.select_slider("İncelenecek gün (analiz penceresi)", options=list(range(W, D)),
                                   value=W + (int(first[0]) if len(first) else 0),
                                   format_func=lambda d: str(w["days"][d].date()), key="gunsec")
            tatil = "evet" if w["holiday"][sel] else "hayır"
            st.markdown(f'<div class="infobar">Tarih: <b>{w["days"][sel].date()}</b> ({DAY_TR[w["days"][sel].dayofweek]}) &nbsp;|&nbsp; Sıcaklık: '
                        f'<b>{w["temp_min"][sel]:.1f}–{w["temp_max"][sel]:.1f} °C</b> &nbsp;|&nbsp; Resmî tatil: <b>{tatil}</b> &nbsp;|&nbsp; '
                        f'Beklenen {exp[sel]:.1f} kWh · Raporlanan {daily_r[sel]:.1f} kWh · Gerçek fiziksel {daily_t[sel]:.1f} kWh</div>',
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
            st.markdown(explain(res, vec, is_att, daily_r, daily_t, exp, res["xi"], res["w"]))
        else:
            st.markdown("#### Sade anlatım\nBir senaryo çalıştırınca burada, sonucun ne anlama geldiği günlük dille anlatılır.")


# =========================================================================== 3) MODEL KIYASLAMA
with tab_model:
    mp = OUT / "metrics.json"
    if not mp.exists():
        st.warning("outputs/metrics.json yok. Önce `python run_pipeline.py` çalıştırın.")
    else:
        M = json.loads(mp.read_text(encoding="utf-8"))
        A, B, AB = M["baseline"], M["mass_kalkan"], M["ablation_mass_kalkan_without_weather_holiday"]
        st.caption(f"{M['dataset']['meters']} gerçek sayaç · {M['dataset']['attacks']} saldırı · DTR-gruplu 5 katlı çapraz doğrulama · "
                   "aynı Random Forest, yalnızca girdiler farklı.")
        a, b, c, d_ = st.columns(4)
        a.metric("F1", f"%{B['f1']*100:.1f}", f"{(B['f1']-A['f1'])*100:+.1f} puan (klasik modele göre)")
        b.metric("Precision", f"%{B['precision']*100:.1f}", f"{(B['precision']-A['precision'])*100:+.1f} puan")
        c.metric("Recall", f"%{B['recall']*100:.1f}", f"{(B['recall']-A['recall'])*100:+.1f} puan")
        d_.metric("Yanlış alarm oranı", f"%{B['fpr']*100:.1f}", f"{(B['fpr']-A['fpr'])*100:+.1f} puan", delta_color="inverse")
        st.write("")
        rows = [("Model A · sadece tüketim", A, "#94A3B8"), ("Model B · hava/tatil yok (ablasyon)", AB, "#BFDBFE"),
                ("Model B · MASS-Kalkan", B, BLUE)]
        cl, cr = st.columns(2)
        with cl:
            fig = go.Figure()
            for n, r, col in rows:
                fig.add_trace(go.Bar(name=n, x=["Precision", "Recall", "F1"], y=[r["precision"] * 100, r["recall"] * 100, r["f1"] * 100],
                                     marker_color=col, text=[f"{r[k]*100:.1f}" for k in ("precision", "recall", "f1")],
                                     textposition="outside"))
            fig.update_layout(barmode="group", title="Precision · Recall · F1 (%)", yaxis=dict(range=[0, 112], gridcolor=GRID))
            pshow(fig, 360)
        with cr:
            fig = go.Figure()
            vecs = list(M["per_vector_recall"])
            for nm, mdl, col in (("Model A (klasik)", "baseline", "#94A3B8"), ("Model B (MASS-Kalkan)", "mass_kalkan", BLUE)):
                fig.add_trace(go.Bar(name=nm, y=[TR[v] for v in vecs], x=[M["per_vector_recall"][v][mdl] * 100 for v in vecs],
                                     orientation="h", marker_color=col,
                                     text=[f"{M['per_vector_recall'][v][mdl]*100:.0f}" for v in vecs], textposition="outside"))
            fig.update_layout(barmode="group", title="Saldırı vektörü bazında yakalama (recall %)",
                              xaxis=dict(range=[0, 112], gridcolor=GRID), yaxis=dict(autorange="reversed"))
            pshow(fig, 360)
        tbl = pd.DataFrame([{"Model": n, "Precision %": r["precision"] * 100, "Recall %": r["recall"] * 100, "F1 %": r["f1"] * 100,
                             "FPR %": r["fpr"] * 100, "TP": r["tp"], "FP": r["fp"], "FN": r["fn"], "TN": r["tn"]} for n, r, _ in rows])
        st.dataframe(tbl.round(1), hide_index=True, width="stretch")
        if (OUT / "kanit_grafigi.png").exists():
            st.image(str(OUT / "kanit_grafigi.png"), caption="outputs/kanit_grafigi.png · pipeline tarafından üretilen kanıt grafiği")
        sk = M["per_vector_recall"]["SKTT_3000_EVASION"]
        st.warning(f"Dürüst not: SKTT limit kaçırma en zor vektördür (klasik %{sk['baseline']*100:.0f} → MASS-Kalkan %{sk['mass_kalkan']*100:.0f}). "
                   "Bu kazanç, trafo çıkışının saatlik ve düşük gürültüyle ölçüldüğü varsayımına bağlıdır; ölçüm çok gürültülü olursa recall belirgin düşer. "
                   "Sentetik log imzaları ve İngiltere verisi diğer sınırlamalardır.")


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
    st.markdown("##### Sütun sözlüğü")
    dic = pd.DataFrame([
        ("Ev", "Gerçek", "meter_id", "Londra'daki gerçek evin sayaç kodu"),
        ("Ev", "Gerçek", "h00 … h23", "Evin o gün saat saat harcadığı elektrik (kWh); h18 = 18:00–19:00"),
        ("Ev", "Gerçek", "tariff", "Std = tek tarife · ToU = saate göre değişen tarife"),
        ("Hava durumu", "Gerçek", "temp_min / temp_max", "O gün Londra'nın en düşük / en yüksek sıcaklığı (°C)"),
        ("Tatil", "Gerçek", "bank_holiday", "1 = resmî tatil, 0 = normal gün"),
        ("Takvim", "Gerçek", "day", "Gün (2013-10-08 … 2014-01-05)"),
        ("Trafo", "Varsayım", "dtr_id", "Londra verisinde yok; 800 evi 10'arlı gruplara biz atadık"),
    ], columns=["Grup", "Kaynak", "Sütun", "Anlamı"])
    st.dataframe(dic, hide_index=True, width="stretch")
    ids = S_df.meter_id.unique().tolist()
    pick = st.selectbox("Bir ev seçin ve gerçek verisini inceleyin", ids, index=0)
    e = S_df[S_df.meter_id == pick].sort_values("day").reset_index(drop=True)
    hrs = [f"h{h:02d}" for h in range(24)]
    hc, tc = st.columns([3, 2])
    with hc:
        fig = go.Figure(go.Heatmap(z=e[hrs].values.T, x=e.day, y=list(range(24)), colorscale="Blues",
                                   colorbar=dict(title="kWh", thickness=12),
                                   hovertemplate="%{x|%Y-%m-%d} saat %{y}:00<br>%{z:.3f} kWh<extra></extra>"))
        fig.update_yaxes(title_text="Saat (0–23)", autorange="reversed")
        fig.update_layout(title=f"Ev {pick}: saat saat elektrik tüketimi")
        pshow(fig, 340)
    with tc:
        e["Günlük"] = e[hrs].sum(axis=1)
        e["Ort"] = (e.temp_min + e.temp_max) / 2
        fig = make_subplots(specs=[[{"secondary_y": True}]])
        hol_bands(fig, e.day, e.bank_holiday)
        fig.add_trace(go.Bar(x=e.day, y=e["Günlük"], name="Bu evin tüketimi (kWh/gün)", marker_color=BLUE, opacity=.85,
                             hovertemplate="%{x|%Y-%m-%d}<br>%{y:.2f} kWh<extra></extra>"))
        fig.add_trace(go.Scatter(x=e.day, y=e["Ort"], name="Londra sıcaklığı (°C, sağ eksen)",
                                 line=dict(color=SLATE, width=1.6)), secondary_y=True)
        fig.update_yaxes(title_text="kWh / gün", secondary_y=False, gridcolor=GRID)
        fig.update_yaxes(title_text="°C", secondary_y=True, showgrid=False)
        fig.update_layout(title="Evin günlük tüketimi ve Londra sıcaklığı (açık gri bant = tatil)")
        pshow(fig, 340)
        st.caption("Hava ve tatil bütün Londra için aynıdır, evler arasında değişmez. Değişen, evin kendi tüketimidir.")
    with st.expander("Ham tablo (ilk 8 satır)"):
        st.dataframe(S_df.head(8), hide_index=True, width="stretch")
    st.info("Sentetik katman: 80 evde 4 saldırı enjeksiyonu, OSOS ağ logu (replay, nonce, optik port, saat kayması) ve trafo ölçümü "
            "ekibimizin eklemesidir; Londra verisinde bunlar yoktur.")


# =========================================================================== 5) ADLİ BİLİŞİM KAYITLARI
with tab_for:
    st.caption("Her vaka bir öncekinin SHA-256 özetine bağlanır: H(n) = SHA256(kayıt(n) + H(n-1)). Bir bayt değişirse zincir bozulur.")
    pipe = verifier.load_ledger(OUT)
    sets = {"Pipeline vakaları (run_pipeline.py)": pipe, "Bu oturumda simülasyonda üretilenler": S.ledger}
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
        b1, b2, _ = st.columns([1, 1.4, 3])
        if b1.button("Zinciri doğrula", width="stretch"):
            (st.success if ok else st.error)(msg)
        if b2.button("Tahrifat testi (+50 kWh)", width="stretch"):
            r = verifier.tamper_test(recs)
            (st.error if (r and "YAKALANDI" in r) else st.warning)(r or "Test için en az 3 kayıt gerekir.")
        tab = pd.DataFrame([{"Vaka": r["vaka_no"], "Sayaç": r["sayac_seri_no"], "Trafo": r["trafo_dtr"],
                             "Vektör": TR.get(r["saldiri_vektoru"], r["saldiri_vektoru"]),
                             "Olasılık %": round(r["model_saldiri_olasiligi"] * 100, 1),
                             "Önceki hash": r["onceki_kayit_hash"][:10] + "…", "Hash": r["butunluk_imzasi_sha256"][:10] + "…"}
                            for r in recs])
        st.dataframe(tab, hide_index=True, width="stretch", height=240)
        vk = st.selectbox("Vaka raporunu görüntüle", [r["vaka_no"] for r in recs],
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
        st.warning("Son kayıt değiştirildi. Soldaki panelden veya bu sekmeden oturum zincirini doğrulayın.")
