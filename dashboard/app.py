# -*- coding: utf-8 -*-
"""
MASS-Kalkan | dashboard/app.py  -  Sekmeli canlı izleme paneli   [Onur Gülbeyoğlu & Ahmet Faruk Sezer]
Çalıştırma:  streamlit run dashboard/app.py        (depo kökünden; koyu tema .streamlit/config.toml'dan gelir)

Sekmeler: Canlı İzleme · Saldırı Laboratuvarı · Model Karşılaştırma · Veri Seti · Adli Bilişim
Gerçek: Londra ev tüketimi, hava durumu, resmî tatil.  Sentetik: saldırılar, OSOS logu, trafo ölçümü.
"""
import json
import sys
from pathlib import Path

import altair as alt
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st
import streamlit.components.v1 as components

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
    "BENIGN_VACATION": "MASUM: gerçek veride Noel tatiline çıkan abone (saldırı DEĞİL)",
}
TR = {"SKTT_3000_EVASION": "SKTT limit kaçırma", "OSOS_PACKET_REPLAY": "Paket tekrarı (replay)",
      "OPTICAL_PORT_TAMPER": "Optik port müdahalesi", "TARIFF_TIME_SHIFT": "Tarife kaydırma",
      "BENIGN_VACATION": "Masum tatil", "NATURAL_DIP": "Doğal düşüş", "NORMAL": "Normal",
      "BILINMEYEN_FDIA": "Bilinmeyen FDIA", "": "—"}
CYAN, AMBER, RED, GREEN, GRAY, PINK = "#22D3EE", "#F59F00", "#F43F5E", "#34D399", "#8A99B3", "#F472B6"

st.set_page_config(page_title="MASS-Kalkan · Canlı İzleme", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="collapsed")

st.markdown(f"""
<style>
.block-container {{ padding-top: 1.2rem; max-width: 1500px; }}
.hero {{ background: linear-gradient(120deg,#0B1B33 0%,#10294A 55%,#0E3B4F 100%); border:1px solid #1E3A5F;
        border-radius:16px; padding:18px 26px; margin-bottom:10px; display:flex; justify-content:space-between; align-items:center; }}
.hero h1 {{ margin:0; font-size:1.7rem; letter-spacing:.3px; padding:0; }}
.hero p {{ margin:2px 0 0 0; color:#9FB3CF; font-size:.88rem; }}
.live {{ display:inline-flex; align-items:center; gap:8px; background:#3B0F1A; color:#FF9FB2; border:1px solid #7A1F33;
        padding:6px 14px; border-radius:999px; font-weight:700; font-size:.8rem; white-space:nowrap; }}
.live i {{ width:9px; height:9px; border-radius:50%; background:{RED}; display:inline-block; animation:pulse 1.2s infinite; }}
.idle {{ background:#12233B; color:#9FB3CF; border-color:#27456B; }} .idle i {{ background:{GRAY}; animation:none; }}
@keyframes pulse {{ 0%{{box-shadow:0 0 0 0 rgba(244,63,94,.7)}} 70%{{box-shadow:0 0 0 10px rgba(244,63,94,0)}} 100%{{box-shadow:0 0 0 0 rgba(244,63,94,0)}} }}
.card {{ background:#0F1B30; border:1px solid #1D3354; border-radius:14px; padding:14px 18px; height:100%; }}
.card .lb {{ color:#8FA3C2; font-size:.74rem; text-transform:uppercase; letter-spacing:.8px; }}
.card .vl {{ font-size:1.9rem; font-weight:800; line-height:1.15; }}
.card .sb {{ color:#8FA3C2; font-size:.78rem; }}
.cyan {{ color:{CYAN}; }} .red {{ color:{RED}; }} .green {{ color:{GREEN}; }} .amber {{ color:{AMBER}; }} .gray {{ color:{GRAY}; }}
.feed {{ background:#0F1B30; border:1px solid #1D3354; border-left:4px solid {RED}; border-radius:10px; padding:8px 14px; margin-bottom:7px; font-size:.85rem; }}
.feed.warn {{ border-left-color:{AMBER}; }}
.feed b {{ color:#E6EDF3; }} .feed span.d {{ color:#8FA3C2; float:right; }}
.pill {{ display:inline-block; padding:2px 10px; border-radius:999px; font-size:.74rem; font-weight:700; margin-right:6px; }}
.p-ev {{ background:#10331F; color:{GREEN}; }} .p-hv {{ background:#3A2A06; color:{AMBER}; }}
.p-th {{ background:#3A1A2B; color:{PINK}; }} .p-sy {{ background:#2A1F44; color:#B79CFF; }}
.day-banner {{ background:#0F1B30; border:1px solid #1D3354; border-radius:12px; padding:10px 18px; font-size:1rem; margin:6px 0 10px 0; }}
</style>
""", unsafe_allow_html=True)


def card(label, value, sub="", tone="cyan"):
    return (f'<div class="card"><div class="lb">{label}</div><div class="vl {tone}">{value}</div>'
            f'<div class="sb">{sub}</div></div>')


def show_html(h, height):
    """Eski/yeni Streamlit sürümleriyle uyumlu HTML gömme."""
    if hasattr(st, "iframe"):
        st.iframe(h, height=height)
    else:
        components.html(h, height=height, scrolling=True)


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
#### 🧒 Sade anlatım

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
- **Sarı bant:** Resmî tatil günü ({hol}).
- **Pembe çizgi:** O günkü Londra sıcaklığı. Soğukta herkes daha çok ısıtır, bu yüzden tüketim normal olarak artar; sistem bunu saldırı sanmasın diye hava durumuna bakar.

**5) 'Kanıt özeti' satırındaki terimler**
- **Tüketim düşüşü %{x.drop_ratio*100:.0f}:** Rapor, beklenenden yüzde kaç düşük (eksi işaret = beklenenden *yüksek*).
- **replay/nonce {int(x.replay_cnt)}/{int(x.nonce_cnt)}:** Tekrar oynatılan paket sayısı / hatalı tek kullanımlık kod sayısı. 0 olması normaldir.
- **Optik port ihlali {int(x.optical_fail_cnt)}:** Sayacın fiziksel portuna yetkisiz erişim denemesi.
- **Maks saat kayması {x.max_clock_drift:.0f} sn:** Sayaç saati ile sunucu saati farkı. 120 sn üstü şüphelidir.
- **Trafo enerji açığı z={x.dtr_gap_z:.1f}:** Trafodan çıkan enerji ile sayaç toplamı arasındaki fark, normal gürültünün kaç katı. Yaklaşık 3'ün üstü şüphelidir.

**6) Neden önemli?**
Sayaç kendi başına doğru söylemeyebilir. Sistem tek başına sayaca değil, **trafo + ağ kayıtları + hava/tatil** birlikte bakarak karar verir ve bu delili değiştirilemez bir zincire kaydeder.
"""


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


models, clean = get_model(), get_clean_world()
VAC, DIP = sim.natural_behavior_labels(clean)
S = st.session_state
S.setdefault("t", -1); S.setdefault("playing", False); S.setdefault("speed", 1.0)
S.setdefault("ledger", []); S.setdefault("runs", 0)

# --------------------------------------------------------------------------- başlık + kenar çubuğu
badge = '<span class="live"><i></i>CANLI İZLEME</span>' if S.playing else '<span class="live idle"><i></i>BEKLEMEDE</span>'
st.markdown(f"""<div class="hero"><div><h1>🛡️ MASS-Kalkan · Siber-Fiziksel FDIA Tespit Merkezi</h1>
<p>Mergen Takımı · Ege Üniversitesi Siber Güvenlik MYO · Ulusal Akıllı Sayaç Sistemi için yapay zekâ tabanlı anomali ve sahte veri enjeksiyonu tespiti</p></div>{badge}</div>""",
            unsafe_allow_html=True)
with st.sidebar:
    st.markdown("### 🛡️ MASS-Kalkan")
    st.caption("Gerçek veri: Smart Meters in London (800 ev, 90 gün) + gerçek hava durumu + gerçek resmî tatil.")
    st.caption("Sentetik katman: saldırılar, OSOS ağ logu, trafo ölçümü.")
    st.markdown('<span class="pill p-ev">🏠 ev</span><span class="pill p-hv">🌡️ hava</span>'
                '<span class="pill p-th">🎉 tatil</span><span class="pill p-sy">🧪 sentetik</span>', unsafe_allow_html=True)

tab_live, tab_lab, tab_model, tab_data, tab_for = st.tabs(
    ["📡 Canlı İzleme", "🎯 Saldırı Laboratuvarı", "📊 Model Karşılaştırma", "🗂️ Veri Seti", "🔐 Adli Bilişim"])


# =========================================================================== 1) CANLI İZLEME
with tab_live:
    L = get_live()
    lw, ldf = L["w"], L["df"]
    days_all = pd.to_datetime(lw["days"])
    st.caption("Son 15 günlük gerçek Londra penceresi gün gün yeniden oynatılır. Model skorları sayaç başına hesaplanır; "
               "alarm, sayacın ilk anomali verdiği günde akışa düşer. Not: bu canlı gösterimde model aynı 800 sayaçla eğitilmiştir; "
               "resmî başarım ölçümü, 📊 Model Karşılaştırma sekmesindeki DTR-gruplu çapraz doğrulamadır.")
    c1, c2, c3, c4, _ = st.columns([1, 1, 1, 1.6, 2])
    if c1.button("⏸ Duraklat" if S.playing else "▶ Başlat", type="primary", width="stretch"):
        if not S.playing and S.t >= NW - 1:
            S.t = -1
        S.playing = not S.playing
        st.rerun()
    if c2.button("↺ Sıfırla", width="stretch"):
        S.t, S.playing = -1, False
        st.rerun()
    if c3.button("⏭ Sona git", width="stretch"):
        S.t, S.playing = NW - 1, False
        st.rerun()
    S.speed = c4.select_slider("Hız (saniye/gün)", options=[0.5, 1.0, 1.5, 2.0, 3.0], value=S.speed)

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
            hol = "🎉 Resmî tatil" if lw["holiday"][cut] else "normal gün"
            st.markdown(f'<div class="day-banner">📅 <b>{d.date()}</b> ({d.day_name()}) · 🌡️ '
                        f'<b>{lw["temp_min"][cut]:.1f}–{lw["temp_max"][cut]:.1f} °C</b> · {hol} · '
                        f'gün {t + 1}/{NW}</div>', unsafe_allow_html=True)
        else:
            st.markdown('<div class="day-banner">▶ Akışı başlatmak için <b>Başlat</b>\'a basın.</div>', unsafe_allow_html=True)
        k = st.columns(5)
        k[0].markdown(card("İzlenen sayaç", "800", "gerçek Londra evi · 80 trafo"), unsafe_allow_html=True)
        k[1].markdown(card("MASS-Kalkan alarmı", f"{len(mk)}", "karantinaya alınan sayaç", "red"), unsafe_allow_html=True)
        k[2].markdown(card("Klasik model alarmı", f"{len(bl)}", "yalnızca tüketime bakar", "amber"), unsafe_allow_html=True)
        k[3].markdown(card("Yanlış alarm · MASS-Kalkan", f"{fp_mk}", "masum sayaç suçlandı", "green" if fp_mk == 0 else "amber"),
                      unsafe_allow_html=True)
        k[4].markdown(card("Yanlış alarm · klasik", f"{fp_bl}", "tatil/doğal düşüş", "red" if fp_bl else "green"),
                      unsafe_allow_html=True)

        g, f = st.columns([3, 2])
        with g:
            lo = D - 30
            fleet_r, fleet_e = L["daily_r"].sum(0), L["exp"].sum(0)
            df = pd.DataFrame({"Gün": days_all[lo:], "Beklenen": fleet_e[lo:], "Raporlanan": fleet_r[lo:],
                               "Sıcaklık": lw["temp"][lo:], "Tatil": lw["holiday"][lo:]})
            df.loc[np.arange(lo, D) > cut, "Raporlanan"] = np.nan
            df["Gün2"] = df["Gün"] + pd.Timedelta(days=1)
            dom = [df["Gün"].min(), df["Gün2"].max()]
            long = df.melt(["Gün"], ["Beklenen", "Raporlanan"], "Seri", "kWh")
            lines = alt.Chart(long).mark_line(strokeWidth=2.5).encode(
                x=alt.X("Gün:T", title=None, scale=alt.Scale(domain=dom)),
                y=alt.Y("kWh:Q", title="Tüm sayaçlar · kWh/gün", scale=alt.Scale(zero=False)),
                color=alt.Color("Seri:N", scale=alt.Scale(domain=["Beklenen", "Raporlanan"], range=[GRAY, CYAN]),
                                legend=alt.Legend(orient="top", title=None)),
                strokeDash=alt.StrokeDash("Seri:N", scale=alt.Scale(domain=["Beklenen", "Raporlanan"], range=[[5, 4], [1, 0]]),
                                          legend=None))
            hol_l = alt.Chart(df[df.Tatil == 1]).mark_rect(color=AMBER, opacity=.22).encode(x="Gün:T", x2="Gün2:T")
            now = alt.Chart(pd.DataFrame({"Gün": [days_all[cut] if t >= 0 else days_all[W]]})).mark_rule(
                color=RED, strokeDash=[3, 3]).encode(x="Gün:T")
            st.altair_chart((hol_l + lines + now).properties(
                height=250, title="Filo tüketimi: beklenen ve raporlanan (sarı bant = resmî tatil)"), width="stretch")
            tb = alt.Chart(df).mark_bar(size=14).encode(
                x=alt.X("Gün:T", title=None, scale=alt.Scale(domain=dom)), y=alt.Y("Sıcaklık:Q", title="°C"),
                color=alt.condition(alt.datum.Tatil == 1, alt.value(AMBER), alt.value("#3B82F6")),
                tooltip=["Gün:T", alt.Tooltip("Sıcaklık:Q", format=".1f")])
            st.altair_chart(tb.properties(height=110, title="Hava durumu: günlük ortalama sıcaklık (turuncu = tatil günü)"),
                            width="stretch")
        with f:
            st.markdown("**🚨 Alarm akışı**")
            alarms = sel[(sel.p_mk >= .5) | (sel.p_bl >= .5)]
            if len(alarms) == 0:
                st.caption("Henüz alarm yok.")
            for _, r in alarms.sort_values("ev", ascending=False).head(9).iterrows():
                dstr = str(days_all[W + int(r.ev)].date())
                if r.p_mk >= .5:
                    cls, msg = "feed", f'🚨 <b>{r.Sayaç}</b> · {r.Trafo} · {TR.get(r.vektor, r.vektor)} · olasılık %{r.p_mk*100:.0f}'
                else:
                    cls, msg = "feed warn", (f'⚠️ <b>{r.Sayaç}</b> · yalnızca klasik model alarmı → MASS-Kalkan reddetti '
                                             f'({TR.get(r.lab, r.lab)})')
                st.markdown(f'<div class="{cls}"><span class="d">{dstr}</span>{msg}</div>', unsafe_allow_html=True)
            if len(mk):
                with st.expander(f"Tüm MASS-Kalkan alarmları ({len(mk)})"):
                    tab = pd.DataFrame({"Gün": [str(days_all[W + int(e)].date()) for e in mk.ev], "Sayaç": mk.Sayaç.values,
                                        "Trafo": mk.Trafo.values, "Vektör": [TR.get(v, v) for v in mk.vektor],
                                        "Olasılık %": (mk.p_mk * 100).round(1).values,
                                        "Lab": ["✅ saldırı" if a else "❌ yanlış alarm" for a in mk.lab.isin(gen.ATTACKS)]})
                    st.dataframe(tab, hide_index=True, width="stretch")
        if finished:
            S.playing = False
            st.rerun()

    live_panel()


# =========================================================================== 2) SALDIRI LABORATUVARI
with tab_lab:
    st.caption("Tek bir gerçek Londra sayacına seçilen saldırıyı enjekte edin; iki modelin kararını ve adli delil kartını canlı görün. "
               "Saldırı bellekteki kopyaya uygulanır, gerçek sistemle bağlantı yoktur.")
    lc, rc, ex = st.columns([1.05, 3, 2])
    with lc:
        key = st.radio("Senaryo", list(SCENARIOS), format_func=SCENARIOS.get)
        go = st.button("⚡ Enjekte et ve analiz et", type="primary", width="stretch")
    if go:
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
    with rc:
        if not res:
            st.info("Soldan bir senaryo seçip **Enjekte et ve analiz et** düğmesine basın.")
        else:
            w, i, key_r = res["w"], res["i"], res["key"]
            is_att = res["p_h"] >= 0.5
            vec = eng.infer_vector(res["xi"]) if is_att else ""
            m = w["meters"].iloc[i]
            st.markdown(f"#### Sayaç `{m.serial_no}` · {m.subscriber_type} · {m.dtr_id}")
            _r1, _r2 = st.columns(2), st.columns(2)
            k = [*_r1, *_r2]
            k[0].markdown(card("MASS-Kalkan kararı", "🚨 SALDIRI" if is_att else "✅ TEMİZ", f"olasılık %{res['p_h']*100:.1f}",
                               "red" if is_att else "green"), unsafe_allow_html=True)
            k[1].markdown(card("Klasik model kararı", "🚨 SALDIRI" if res["p_b"] >= .5 else "✅ TEMİZ",
                               f"olasılık %{res['p_b']*100:.1f}", "red" if res["p_b"] >= .5 else "green"), unsafe_allow_html=True)
            k[2].markdown(card("Gerçek senaryo", "MASUM" if key_r == gen.BENIGN else "SALDIRI", TR.get(key_r, key_r), "amber"),
                          unsafe_allow_html=True)
            k[3].markdown(card("Tespit edilen vektör", TR.get(vec, "—") if is_att else "—", "model + log kanıtından atıf", "cyan"),
                          unsafe_allow_html=True)
            if key_r == gen.BENIGN:
                if not is_att and res["p_b"] >= .5:
                    st.success("Klasik model tatili saldırı sandı (yanlış alarm); MASS-Kalkan ağ logu ve trafo enerji dengesiyle doğru ayırdı.")
                elif not is_att:
                    st.success("Gerçek tüketim kalıcı düştü (abone evde değil) ama loglar temiz ve trafo ölçümü de düştü → fiziksel gerçek, saldırı değil.")
                else:
                    st.error("Bu örnekte yanlış alarm üretildi (PoC sınırlaması).")

            daily_r, daily_t = w["reported"][i].sum(1), w["true"][i].sum(1)
            dow = pd.date_range(gen.START, periods=D).dayofweek.values
            exp = np.array([daily_r[:W][dow[:W] == dow[d]].mean() for d in range(D)])
            lo = D - 30
            days = pd.date_range(gen.START, periods=D)[lo:]
            BG, FG = "#0F1B30", "#C9D4E5"
            fig, ax = plt.subplots(figsize=(9.5, 4.0), dpi=110)
            fig.patch.set_facecolor(BG); ax.set_facecolor(BG)
            ax.plot(days, exp[lo:], "--", color=GRAY, label="Beklenen profil")
            ax.plot(days, daily_t[lo:], ":", color=GREEN, lw=2, label="Gerçek fiziksel tüketim")
            ax.plot(days, daily_r[lo:], color=CYAN, lw=2.4, label="OSOS'a raporlanan")
            manip = np.abs(daily_r - daily_t) / np.maximum(daily_t, 1e-9) > 0.02
            manip[:lo] = False
            if key_r == gen.BENIGN:
                low = (np.abs(daily_r - exp) / exp > 0.3) & (np.arange(D) >= W)
                ax.scatter(days[low[lo:]], daily_r[lo:][low[lo:]], color=AMBER, s=35, zorder=5, label="Düşüş (masum)")
            else:
                ax.scatter(days[manip[lo:]], daily_r[lo:][manip[lo:]], color=RED, s=45, zorder=5, label="Yakalanan manipülasyon")
            ax.axvline(w["days"][W], color="#3B4C6B", lw=1)
            for kk in np.where(w["holiday"][lo:] == 1)[0]:
                ax.axvspan(days[kk] - pd.Timedelta(hours=12), days[kk] + pd.Timedelta(hours=12), color=AMBER, alpha=.2, zorder=0)
            ax.set_ylabel("kWh / gün", color=FG)
            ax.legend(frameon=False, fontsize=8, loc="upper left", labelcolor=FG)
            ax2 = ax.twinx()
            ax2.plot(days, w["temp"][lo:], color=PINK, lw=1.1, alpha=.7)
            ax2.set_ylabel("Ort. sıcaklık (°C)", color=PINK, fontsize=8)
            for a in (ax, ax2):
                a.tick_params(colors=FG, labelsize=8)
                a.spines[["top"]].set_visible(False)
                for s in ("left", "bottom", "right"):
                    a.spines[s].set_color("#2A3B5C")
            st.pyplot(fig); plt.close(fig)
            first = np.where(manip[W:])[0]
            sel = st.select_slider("İncelenecek gün (analiz penceresi)", options=list(range(W, D)),
                                   value=W + (int(first[0]) if len(first) else 0),
                                   format_func=lambda d: str(w["days"][d].date()), key="gunsec")
            tatil = "EVET (resmî tatil)" if w["holiday"][sel] else "hayır"
            st.markdown(f'<div class="day-banner">📅 <b>{w["days"][sel].date()}</b> ({w["days"][sel].day_name()}) · 🌡️ '
                        f'<b>{w["temp_min"][sel]:.1f}–{w["temp_max"][sel]:.1f} °C</b> · 🏦 Resmî tatil: <b>{tatil}</b> · '
                        f'beklenen {exp[sel]:.1f} kWh · OSOS\'a raporlanan {daily_r[sel]:.1f} kWh · gerçek fiziksel {daily_t[sel]:.1f} kWh</div>',
                        unsafe_allow_html=True)
            x = res["xi"]
            st.caption(f"Kanıt özeti → tüketim düşüşü %{x.drop_ratio*100:.0f} | replay/nonce {int(x.replay_cnt)}/{int(x.nonce_cnt)} | "
                       f"optik port ihlali {int(x.optical_fail_cnt)} | maks saat kayması {x.max_clock_drift:.0f} sn | "
                       f"trafo enerji açığı z={x.dtr_gap_z:.1f}")
            if is_att:
                prev = S.ledger[-1]["butunluk_imzasi_sha256"] if S.ledger else vault.GENESIS
                if S.get("last_run_sealed") != S.runs:
                    body = vault.build_case_body(w, i, res["xi"], vec, res["p_h"], f"DEMO_{len(S.ledger) + 1:04d}", key_r)
                    S.ledger.append(vault.seal(body, prev))
                    S.last_run_sealed = S.runs
                st.success("Delil kartı mühürlendi ve zincire eklendi → **🔐 Adli Bilişim** sekmesinde görüntüleyin.")
            else:
                st.info("Saldırı tespit edilmedi → karantina ve delil paketi yok.")
    with ex:
        if res:
            st.markdown(explain(res, vec, is_att, daily_r, daily_t, exp, res["xi"], res["w"]))
        else:
            st.markdown("#### 🧒 Sade anlatım\nSolda bir senaryo seçip **Enjekte et** düğmesine basınca burada, sonucun ne anlama geldiği günlük dille anlatılır.")


# =========================================================================== 3) MODEL KARŞILAŞTIRMA
with tab_model:
    mp = OUT / "metrics.json"
    if not mp.exists():
        st.warning("outputs/metrics.json yok → önce `python run_pipeline.py` çalıştırın.")
    else:
        M = json.loads(mp.read_text(encoding="utf-8"))
        A, B, AB = M["baseline"], M["mass_kalkan"], M["ablation_mass_kalkan_without_weather_holiday"]
        st.caption(f"{M['dataset']['meters']} gerçek sayaç · {M['dataset']['attacks']} saldırı · DTR-gruplu 5 katlı çapraz doğrulama · "
                   "aynı Random Forest, yalnızca girdiler farklı.")
        a, b, c, d_ = st.columns(4)
        a.metric("F1", f"%{B['f1']*100:.1f}", f"{(B['f1']-A['f1'])*100:+.1f} puan vs klasik")
        b.metric("Precision", f"%{B['precision']*100:.1f}", f"{(B['precision']-A['precision'])*100:+.1f} puan")
        c.metric("Recall", f"%{B['recall']*100:.1f}", f"{(B['recall']-A['recall'])*100:+.1f} puan")
        d_.metric("Yanlış alarm oranı", f"%{B['fpr']*100:.1f}", f"{(B['fpr']-A['fpr'])*100:+.1f} puan", delta_color="inverse")
        rows = [("Model A · sadece tüketim", A), ("Model B · hava/tatil yok (ablasyon)", AB), ("Model B · MASS-Kalkan", B)]
        long = pd.DataFrame([{"Model": n, "Metrik": mt, "Değer": r[k] * 100}
                             for n, r in rows for mt, k in (("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"))])
        order = [n for n, _ in rows]
        cl, cr = st.columns(2)
        with cl:
            st.altair_chart(alt.Chart(long).mark_bar().encode(
                x=alt.X("Metrik:N", title=None, sort=["Precision", "Recall", "F1"]), xOffset="Model:N",
                y=alt.Y("Değer:Q", title="%", scale=alt.Scale(domain=[0, 100])),
                color=alt.Color("Model:N", sort=order, scale=alt.Scale(domain=order, range=[GRAY, AMBER, CYAN]),
                                legend=alt.Legend(orient="bottom", title=None)),
                tooltip=["Model", "Metrik", alt.Tooltip("Değer:Q", format=".1f")]).properties(height=320, title="Precision · Recall · F1"),
                width="stretch")
        with cr:
            pv = pd.DataFrame([{"Vektör": TR[v], "Model": "Model A (klasik)" if mdl == "baseline" else "Model B (MASS-Kalkan)",
                                "Recall": r[mdl] * 100}
                               for v, r in M["per_vector_recall"].items() for mdl in ("baseline", "mass_kalkan")])
            st.altair_chart(alt.Chart(pv).mark_bar().encode(
                y=alt.Y("Vektör:N", title=None), yOffset="Model:N", x=alt.X("Recall:Q", title="Recall %", scale=alt.Scale(domain=[0, 100])),
                color=alt.Color("Model:N", scale=alt.Scale(domain=["Model A (klasik)", "Model B (MASS-Kalkan)"], range=[GRAY, CYAN]),
                                legend=alt.Legend(orient="bottom", title=None)),
                tooltip=["Vektör", "Model", alt.Tooltip("Recall:Q", format=".0f")]).properties(height=320, title="Saldırı vektörü bazında yakalama"),
                width="stretch")
        tbl = pd.DataFrame([{"Model": n, "Precision %": r["precision"] * 100, "Recall %": r["recall"] * 100, "F1 %": r["f1"] * 100,
                             "FPR %": r["fpr"] * 100, "TP": r["tp"], "FP": r["fp"], "FN": r["fn"], "TN": r["tn"]} for n, r in rows])
        st.dataframe(tbl.round(1), hide_index=True, width="stretch")
        if (OUT / "kanit_grafigi.png").exists():
            st.image(str(OUT / "kanit_grafigi.png"), caption="outputs/kanit_grafigi.png · pipeline tarafından üretilen kanıt grafiği")
        sk = M["per_vector_recall"]["SKTT_3000_EVASION"]
        st.warning(f"Dürüst not: SKTT limit kaçırma en zor vektördür (klasik %{sk['baseline']*100:.0f} → MASS-Kalkan %{sk['mass_kalkan']*100:.0f}). "
                   "Bu kazanç, trafo çıkışının saatlik ve düşük gürültüyle ölçüldüğü varsayımına bağlıdır; ölçüm çok gürültülü olursa recall belirgin düşer. "
                   "Sentetik log imzaları ve İngiltere verisi diğer sınırlamalardır.")


# =========================================================================== 4) VERİ SETİ
with tab_data:
    @st.cache_data
    def load_sample():
        return pd.read_csv(ldn.SAMPLE_PATH, parse_dates=["day"])

    S_df = load_sample()
    st.markdown('<span class="pill p-ev">🏠 EV (gerçek)</span><span class="pill p-hv">🌡️ HAVA (gerçek)</span>'
                '<span class="pill p-th">🎉 TATİL (gerçek)</span><span class="pill p-sy">🧪 SENTETİK (bizim eklediğimiz)</span>',
                unsafe_allow_html=True)
    k = st.columns(4)
    k[0].markdown(card("Gerçek ev (sayaç)", f"{S_df.meter_id.nunique()}", "Londra hanehalkı", "green"), unsafe_allow_html=True)
    k[1].markdown(card("Gün", f"{S_df.day.nunique()}", f"{S_df.day.min().date()} → {S_df.day.max().date()}", "cyan"), unsafe_allow_html=True)
    k[2].markdown(card("Resmî tatil günü", f"{int(S_df.drop_duplicates('day').bank_holiday.sum())}", "25 Ara · 26 Ara · 1 Oca", "amber"),
                  unsafe_allow_html=True)
    k[3].markdown(card("Satır", f"{len(S_df):,}".replace(",", "."), "1 satır = 1 ev × 1 gün", "gray"), unsafe_allow_html=True)
    st.markdown("##### Hangi sütun neyi anlatıyor?")
    dic = pd.DataFrame([
        ("🏠 Ev", "meter_id", "Londra'daki gerçek evin sayaç kodu"),
        ("🏠 Ev", "h00 … h23", "Evin o gün saat saat harcadığı elektrik (kWh); h18 = 18:00–19:00"),
        ("🏠 Ev", "tariff", "Std = tek tarife · ToU = saate göre değişen tarife"),
        ("🌡️ Hava", "temp_min / temp_max", "O gün Londra'nın en düşük / en yüksek sıcaklığı (°C)"),
        ("🎉 Tatil", "bank_holiday", "1 = resmî tatil, 0 = normal gün"),
        ("📅 Takvim", "day", "Gün (2013-10-08 … 2014-01-05)"),
        ("🧪 Varsayım", "dtr_id", "Trafo: Londra verisinde yok; 800 evi 10'arlı gruplara biz atadık"),
    ], columns=["Grup", "Sütun", "Anlamı"])
    st.dataframe(dic, hide_index=True, width="stretch")
    ids = S_df.meter_id.unique().tolist()
    pick = st.selectbox("Bir ev seçin ve gerçek verisini inceleyin", ids, index=0)
    e = S_df[S_df.meter_id == pick].sort_values("day")
    hrs = [f"h{h:02d}" for h in range(24)]
    heat = e.melt(["day"], hrs, "Saat", "kWh")
    heat["Saat"] = heat["Saat"].str[1:].astype(int)
    hc, tc = st.columns([3, 2])
    with hc:
        st.altair_chart(alt.Chart(heat).mark_rect().encode(
            x=alt.X("day:T", title=None), y=alt.Y("Saat:O", title="Saat (0–23)", sort="descending"),
            color=alt.Color("kWh:Q", scale=alt.Scale(scheme="turbo"), legend=alt.Legend(orient="bottom")),
            tooltip=[alt.Tooltip("day:T", title="Gün"), "Saat", alt.Tooltip("kWh:Q", format=".3f")]).properties(
            height=300, title=f"🏠 Ev {pick}: saat saat elektrik tüketimi"), width="stretch")
    with tc:
        e = e.assign(Ortalama=(e.temp_min + e.temp_max) / 2, Gün2=e.day + pd.Timedelta(days=1),
                     Günlük=e[hrs].sum(axis=1))
        dom = [e.day.min(), e.day.max() + pd.Timedelta(days=1)]
        bars = alt.Chart(e).mark_bar(color=GREEN, opacity=.85, size=5).encode(
            x=alt.X("day:T", title=None, scale=alt.Scale(domain=dom)),
            y=alt.Y("Günlük:Q", title="🏠 Bu evin tüketimi (kWh/gün)", axis=alt.Axis(titleColor=GREEN)),
            tooltip=[alt.Tooltip("day:T", title="Gün"), alt.Tooltip("Günlük:Q", title="kWh", format=".2f"),
                     alt.Tooltip("Ortalama:Q", title="Ort. °C", format=".1f")])
        tl = alt.Chart(e).mark_line(color=PINK, strokeWidth=2).encode(
            x=alt.X("day:T", title=None, scale=alt.Scale(domain=dom)),
            y=alt.Y("Ortalama:Q", title="🌡️ Londra sıcaklığı (°C)", axis=alt.Axis(titleColor=PINK, orient="right")))
        hol = alt.Chart(e[e.bank_holiday == 1]).mark_rect(color=AMBER, opacity=.3).encode(
            x=alt.X("day:T", scale=alt.Scale(domain=dom)), x2="Gün2:T")
        st.altair_chart(alt.layer(hol, bars, tl).resolve_scale(y="independent").properties(
            height=300, title="🏠 Evin günlük tüketimi (yeşil) + 🌡️ hava (pembe) + 🎉 tatil (sarı)"), width="stretch")
        st.caption("Hava ve tatil bütün Londra için aynıdır, evler arasında değişmez. Değişen, evin kendi tüketimidir (yeşil çubuklar).")
    with st.expander("Ham tablo (ilk 8 satır)"):
        st.dataframe(S_df.head(8), hide_index=True, width="stretch")
    st.info("**Sentetik katman:** 80 evde 4 saldırı enjeksiyonu, OSOS ağ logu (replay, nonce, optik port, saat kayması) ve trafo ölçümü bizim "
            "eklememizdir; Londra verisinde bunlar yoktur.")


# =========================================================================== 5) ADLİ BİLİŞİM
with tab_for:
    st.caption("Her vaka bir öncekinin SHA-256 özetine bağlanır: H(n) = SHA256(kayıt(n) + H(n-1)). Bir bayt değişirse zincir bozulur.")
    pipe = verifier.load_ledger(OUT)
    sets = {"Pipeline vakaları (run_pipeline.py)": pipe, "Bu oturumda laboratuvarda üretilenler": S.ledger}
    name = st.radio("Zincir", list(sets), horizontal=True)
    recs = sets[name]
    if not recs:
        st.info("Bu zincirde kayıt yok. " + ("Saldırı Laboratuvarı'nda bir saldırı enjekte edin." if name.startswith("Bu oturum")
                                              else "Önce `python run_pipeline.py` çalıştırın."))
    else:
        ok, bad, msg = verifier.verify_chain(recs)
        k = st.columns(3)
        k[0].markdown(card("Kayıt sayısı", f"{len(recs)}", "karantinaya alınan vaka", "cyan"), unsafe_allow_html=True)
        k[1].markdown(card("Zincir durumu", "BÜTÜN" if ok else "BOZUK", msg, "green" if ok else "red"), unsafe_allow_html=True)
        k[2].markdown(card("Zincir başı hash", recs[0]["butunluk_imzasi_sha256"][:12] + "…", "ilk kaydın SHA-256 özeti", "gray"),
                      unsafe_allow_html=True)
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
        st.warning("Son kayıt değiştirildi → 'Bu oturumda laboratuvarda üretilenler' zincirini doğrulayın.")
