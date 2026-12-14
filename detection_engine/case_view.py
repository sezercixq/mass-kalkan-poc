# -*- coding: utf-8 -*-
"""
MASS-Kalkan | detection_engine/case_view.py
Tek sayaç için GÖSTERİM katmanı: grafik verisi, "ne olmuş?" metni ve kanıt listesi.
Model çıktılarına dokunmaz; yalnızca verilen dünya (w), model skorları ve özellikleri okuyup anlatır.
Streamlit'ten bağımsızdır, bu yüzden tests/smoke_test.py her sayaç için tutarlılığı kontrol edebilir.
"""
import numpy as np
import pandas as pd

from data_governance import telemetry_generator as gen

W, D = gen.HIST_DAYS, gen.DAYS
PEAK, NIGHT = list(range(17, 22)), list(range(0, 6))
VEC_TR = {"SKTT_3000_EVASION": "SKTT limit kaçırma", "OSOS_PACKET_REPLAY": "paket tekrarı (replay)",
          "OPTICAL_PORT_TAMPER": "optik port müdahalesi", "TARIFF_TIME_SHIFT": "tarife saati kaydırma"}


def fleet_factor(daily_r, exp):
    """Bütün sayaçların aynı günde 'geçmiş ortalamaya göre' ortak sapması (hava, mevsim, tatil). Medyan: 80 saldırgan sonucu bozmaz.
    Beklenen çizgiyi bu etkiyle düzeltmek, aralık sonu kış artışının 'sahte sapma' gibi görünmesini önler."""
    ratio = daily_r / np.maximum(exp, 0.1)
    return np.median(ratio, axis=0)


def _first_alarm_day(w, i, daily_r, exp, ff, cut):
    """Sistemin kural düzeyinde ilk işaret gördüğü gün (düşüş ya da siber olay); yoksa None."""
    net = w["net"]
    for d in range(W, cut + 1):
        low = daily_r[i, d] < 0.7 * exp[i, d] * ff[d] and not w["holiday"][d]
        cyber = (net["replay"][i, d] + net["nonce"][i, d] + net["optical"][i, d] > 0) or net["drift"][i, d] > 120
        if low or cyber:
            return d
    return None


def case_facts(w, i, x, p_mk, p_bl, ev, label, daily_r, exp, t):
    """Bir sayacın t. güne kadarki durumunu anlatmak için gereken her şey. `x`: özellik satırı (Series)."""
    cut = W + t
    rep, tru = w["reported"][i], w["true"][i]
    rd, td = rep.sum(1), tru.sum(1)
    ff = fleet_factor(daily_r, exp)
    exp_disp = exp[i] * ff
    is_att = label in gen.ATTACKS
    visible = bool(ev <= t)
    score = int(round(p_mk * 100)) if visible else 0
    alarm = visible and p_mk >= 0.5
    start = None
    if is_att:
        s = w["labels"].attack_start_day.iloc[i]
        start = int(s) if pd.notna(s) else W
    a0 = max(start if start is not None else W, W)
    a1 = max(cut, a0)
    rep_s, tru_s = float(rd[a0:a1 + 1].sum()), float(td[a0:a1 + 1].sum())
    ratio = rep_s / tru_s if tru_s > 0 else 1.0
    hist_prof = rep[:W].mean(0)
    post_rep = rep[a0:a1 + 1].mean(0)
    post_tru = tru[a0:a1 + 1].mean(0)
    sh = lambda p, hrs: float(p[hrs].sum() / max(p.sum(), 1e-9))
    facts = dict(i=i, label=label, is_att=is_att, alarm=alarm, visible=visible, score=score, start=start,
                 first_alarm=_first_alarm_day(w, i, daily_r, exp, ff, cut) if alarm else None,
                 missed=is_att and not alarm, false_alarm=alarm and not is_att,
                 rep_s=rep_s, tru_s=tru_s, ratio=ratio, gap=max(tru_s - rep_s, 0.0),
                 rd=rd, td=td, exp_disp=exp_disp, ff=ff, hist_prof=hist_prof, post_rep=post_rep, post_tru=post_tru,
                 peak_rep=sh(post_rep, PEAK), peak_tru=sh(post_tru, PEAK), night_rep=sh(post_rep, NIGHT), night_tru=sh(post_tru, NIGHT),
                 peak_hist=sh(hist_prof, PEAK), night_hist=sh(hist_prof, NIGHT),
                 zero_share=float((rep[a0:a1 + 1] <= 1e-9).mean()), n_days=int(a1 - a0 + 1),
                 replay_days=int((w["net"]["replay"][i, a0:a1 + 1] > 0).sum()),
                 pre_ratio=float(rd[max(a0 - 14, 0):a0].sum() / max(exp_disp[max(a0 - 14, 0):a0].sum(), 1e-9)),
                 vs_exp=float(rd[W:cut + 1].sum() / max(exp_disp[W:cut + 1].sum(), 1e-9)))
    facts["dip_days"] = int(sum(1 for d in range(W, cut + 1) if rd[d] < 0.8 * exp_disp[d] and not w["holiday"][d]))
    facts["story"] = story(facts)
    facts["evidence"] = evidence(facts, x)
    return facts


def story(f):
    lab, n = f["label"], f["n_days"]
    g = f
    if f["false_alarm"]:
        return (f"Sistem bu sayaçta alarm verdi, ama ağ logunda bir sorun yok ve simülasyona göre saldırı da yok. Alarmın nedeni, pencerede tüketimin "
                f"**{f['dip_days']} gün** boyunca beklentinin %20'den fazla altına inmesi ve/veya aynı trafodaki enerji dengesinin bozulması (evin kendi doğal dalgalanması). "
                f"Tüketim toplamı beklentinin **%{f['vs_exp'] * 100:.0f}'i** düzeyinde. Bu, sistemin **yanlış alarm** verdiği bir örnektir.")
    if lab == "SKTT_3000_EVASION":
        return (f"Sayacın merkeze bildirdiği tüketim, gerçekte harcananın **%{g['ratio'] * 100:.0f}'i** (yani **%{(1 - g['ratio']) * 100:.0f} eksik**). "
                f"Saldırı başlangıcından bu yana ({n} gün) ev gerçekte **{g['tru_s']:.0f} kWh** harcadı, merkeze **{g['rep_s']:.0f} kWh** göründü "
                f"(**{g['gap']:.0f} kWh** eksik). Olası amaç: yıllık 3.000 kWh (SKTT) sınırının altında kalmak. Bu saldırı ağ izi bırakmaz; "
                "tüketim ve trafo enerji dengesinden anlaşılır.")
    if lab == "OSOS_PACKET_REPLAY":
        return (f"Son **{g['replay_days']} günün** verisi, evin geçmişteki **en düşük tüketimli günlerinin kopyası** gibi: paket tekrarı (replay) ve hatalı tek kullanımlık kod (nonce) işaretleri var. "
                f"Bu dönemde gerçek tüketim **{g['tru_s']:.0f} kWh**, merkeze bildirilen **{g['rep_s']:.0f} kWh** (**{g['gap']:.0f} kWh** eksik).")
    if lab == "OPTICAL_PORT_TAMPER":
        return (f"Sayacın **optik/RS-485 portuna yetkisiz erişim** denemesi kaydedilmiş ve bildirilen tüketim **sıfıra yakın** (saatlerin %{g['zero_share'] * 100:.0f}'i sıfır). "
                f"Ev kullanmaya devam etti: gerçek **{g['tru_s']:.0f} kWh**, bildirilen **{g['rep_s']:.0f} kWh**.")
    if lab == "TARIFF_TIME_SHIFT":
        return (f"Sayacın **saati kaydırılmış**: pahalı akşam saatlerindeki (17-22) tüketim, ucuz gece saatleri (00-06) gibi kaydedilmiş. "
                f"Akşam payı gerçekte **%{g['peak_tru'] * 100:.0f}** iken bildirilende **%{g['peak_rep'] * 100:.0f}**; gece payı gerçekte **%{g['night_tru'] * 100:.0f}**, bildirilende **%{g['night_rep'] * 100:.0f}**. "
                f"**Günlük toplam neredeyse aynı** ({g['rep_s']:.0f} ve {g['tru_s']:.0f} kWh), bu yüzden günlük toplam grafiğinde fark görünmez; "
                "farkı **saat dağılımı** grafiğinde görürsünüz.")
    if lab == "BENIGN_VACATION":
        return (f"Tüketim, bildirilen ve gerçek aynı olmak üzere geçmiş ortalamanın çok altına düşmüş: ev büyük olasılıkla **tatilde / boş**. Ağ logu temiz, bu bir saldırı değil "
                f"(Londra verisinde gerçekten var olan bir düşüş).")
    if lab == "NATURAL_DIP":
        return "Tüketim, evin **kendi doğal dalgalanması** nedeniyle geçmişten düşük; ağ logu temiz. Saldırı değil (gerçek Londra verisi)."
    return (f"Bu sayaçta belirgin bir sorun görünmüyor: tüketim, filo etkisiyle düzeltilmiş beklentinin **%{f['vs_exp'] * 100:.0f}'i** düzeyinde "
            "ve ağ logu temiz.")


def evidence(f, x):
    out = []
    g = lambda k: float(x.get(k, 0) or 0)
    if g("replay_cnt") > 0: out.append(f"Paket tekrarı (replay) görülen gün: **{int(g('replay_cnt'))}**")
    if g("nonce_cnt") > 0: out.append(f"Hatalı tek kullanımlık kod (nonce): **{int(g('nonce_cnt'))}** kez")
    if g("optical_fail_cnt") > 0: out.append(f"Optik port yetki hatası: **{int(g('optical_fail_cnt'))}** kez")
    if g("max_clock_drift") > 120: out.append(f"Saat kayması: en fazla **{g('max_clock_drift'):.0f} sn** (120 sn üstü şüpheli)")
    if g("drop_ratio") > 0.15: out.append(f"Tüketim, geçmiş ortalamanın **%{g('drop_ratio') * 100:.0f} altında**")
    if f["night_rep"] - f["night_hist"] > 0.12 and f["peak_hist"] - f["peak_rep"] > 0.12:
        out.append(f"Saat dağılımı bozulmuş: akşam (17-22) payı **%{f['peak_hist'] * 100:.0f} → %{f['peak_rep'] * 100:.0f}**, gece (00-06) payı **%{f['night_hist'] * 100:.0f} → %{f['night_rep'] * 100:.0f}**")
    if g("dtr_gap_z") > 3: out.append(f"Bağlı olduğu trafoda enerji açığı normalin **{g('dtr_gap_z'):.1f} katı** (3 üstü şüpheli; trafodaki başka sayaçlardan da kaynaklanabilir)")
    if not out and f["alarm"]:
        return ["Kural düzeyinde tek bir kanıt yok; skor, tüketim düşüşü ve trafo dengesi gibi özelliklerin birleşiminden geliyor."]
    return out or ["Belirgin bir kanıt yok; skor düşük."]


def consistency_problems(f, x):
    """Gösterimin kendi içinde tutarlı olup olmadığını denetler. Boş liste = tutarlı."""
    p, lab = [], f["label"]
    if lab == "SKTT_3000_EVASION" and not (0.60 <= f["ratio"] <= 0.80): p.append("SKTT: bildirilen/gerçek oranı %25-35 eksik aralığında değil")
    if lab == "TARIFF_TIME_SHIFT":
        if abs(f["ratio"] - 1) > 0.03: p.append("Tarife: günlük toplam değişmemeliydi")
        if not f["night_rep"] > f["night_tru"] + 0.1: p.append("Tarife: gece payı artmamış")
    if lab == "OPTICAL_PORT_TAMPER" and f["zero_share"] < 0.4: p.append("Optik: bildirilen sıfır payı düşük")
    if lab == "OSOS_PACKET_REPLAY" and f["replay_days"] < 1: p.append("Replay: replay işaretli gün yok")
    if lab not in gen.ATTACKS and f["gap"] > 0.05 * max(f["tru_s"], 1) and lab != "NORMAL": p.append("Saldırı olmayan vakada bildirilen≠gerçek")
    if f["alarm"] and f["first_alarm"] is None and lab in ("OPTICAL_PORT_TAMPER", "OSOS_PACKET_REPLAY", "TARIFF_TIME_SHIFT"):
        p.append("Log tabanlı saldırıda ilk alarm günü bulunamadı")
    return p
