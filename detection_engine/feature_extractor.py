# -*- coding: utf-8 -*-
"""
MASS-Kalkan | detection_engine/feature_extractor.py   [Erol Ergün]
Tüketim + OSOS ağ logu + trafo (DTR) enerji dengesi (OLS beta, alt küme atfı, z-skor) özellikleri.
(Önceki 2_engine_benchmark.py içindeki mantık AYNEN taşınmıştır.)
"""
import itertools

import numpy as np
import pandas as pd

from data_governance import telemetry_generator as gen

CONS_FEATURES = ["drop_ratio", "z_score", "peak_share_delta",
                 "night_share_delta", "zero_hour_frac", "sktt_crossing"]
NET_FEATURES = ["replay_cnt", "nonce_cnt", "optical_fail_cnt",
                "max_clock_drift", "drift_days_gt120", "cyber_alarm_count"]
BALANCE_FEATURES = ["dtr_gap_excess_ratio", "dtr_gap_z", "gap_explained", "drop_share_of_dtr",
                    "in_best_subset", "unexplained_gap_z", "ols_beta", "ols_t", "hr_beta", "hr_t"]
WEATHER_FEATURES = ["temp_consumption_corr", "temp_corr_delta", "temp_adj_drop",
                    "cold_day_uplift_delta", "holiday_dev", "peer_norm_drop"]
HYBRID_NO_WEATHER_FEATURES = CONS_FEATURES + NET_FEATURES + BALANCE_FEATURES      # ablasyon
HYBRID_FEATURES = HYBRID_NO_WEATHER_FEATURES + WEATHER_FEATURES


# --------------------------------------------------------- özellik mühendisliği
def extract_features(world):
    """Her sayaç için 15 günlük analiz penceresi özellikleri (vektörel)."""
    rep, dtr, net = world["reported"], world["dtr"], world["net"]
    idx = world["meters"].dtr_idx.values
    W, D, WD = gen.HIST_DAYS, gen.DAYS, gen.WIN_DAYS
    N = rep.shape[0]
    daily = rep.sum(axis=2)                                   # (N,D)
    hist, win = daily[:, :W], daily[:, W:]
    h_mean, h_std = hist.mean(1), hist.std(1) + 1e-6
    w_mean = win.mean(1)

    f = pd.DataFrame(index=range(N))
    f["drop_ratio"] = 1 - w_mean / h_mean
    f["z_score"] = (w_mean - h_mean) / h_std

    def share(a, sl):
        return a[:, :, sl].sum(2) / (a.sum(2) + 1e-9)
    f["peak_share_delta"] = share(rep[:, W:], gen.PEAK_H).mean(1) - share(rep[:, :W], gen.PEAK_H).mean(1)
    f["night_share_delta"] = share(rep[:, W:], gen.NIGHT_H).mean(1) - share(rep[:, :W], gen.NIGHT_H).mean(1)
    # SKTT motivasyonu: geçmiş yıllıklandırılmış tüketim > 3.000 kWh iken son 7 günlük
    # raporlanan tüketimin yıllıklandırılmışı < 3.000 kWh'e düşmesi (yalnızca mesken).
    mesken = (world["meters"].subscriber_type.values == "Mesken")
    late = daily[:, -7:].mean(1)
    f["sktt_crossing"] = (mesken & (h_mean * 365 > 3000) & (late * 365 < 3000)).astype(int)
    f["zero_hour_frac"] = (rep[:, W:, :] == 0).reshape(N, -1).mean(1)

    # --- OSOS / port ağ logu özellikleri (yalnızca analiz penceresi)
    f["replay_cnt"] = net["replay"][:, W:].sum(1)
    f["nonce_cnt"] = net["nonce"][:, W:].sum(1)
    f["optical_fail_cnt"] = net["optical"][:, W:].sum(1)
    f["max_clock_drift"] = net["drift"][:, W:].max(1)
    f["drift_days_gt120"] = (net["drift"][:, W:] > 120).sum(1)

    # Bağımsız siber kanıt göstergelerinin sayısı (replay+nonce | optik port ihlali+sıfırlama | saat kayması)
    f["cyber_alarm_count"] = (((f.replay_cnt >= 2) & (f.nonce_cnt >= 2)).astype(int)
                              + ((f.optical_fail_cnt >= 1) & (f.zero_hour_frac > 0.1)).astype(int)
                              + (f.drift_days_gt120 >= 3).astype(int))

    # --- Enerji dengesi (trafo çıkış ölçümü vs sayaç toplamı) – siber-fiziksel korelasyon
    d_hist = dtr[:, :W].sum(axis=(1, 2)); d_win = dtr[:, W:].sum(axis=(1, 2))
    r_hist = np.bincount(idx, weights=hist.sum(1), minlength=gen.N_DTR)
    r_win = np.bincount(idx, weights=win.sum(1), minlength=gen.N_DTR)
    gap_excess = (d_win - r_win) / d_win - (d_hist - r_hist) / d_hist
    gap_kwh = gap_excess * d_win
    drop_kwh = h_mean * WD - win.sum(1)
    # Trafo boşluğunun kendi geçmiş gürültüsüne göre normalize edilmiş z-skoru:
    # büyük trafoda küçük sapma, küçük trafoda büyük sapma aynı ölçekte okunur.
    dd = dtr.sum(axis=2)
    rd = np.zeros_like(dd)
    np.add.at(rd, idx, daily)
    gr = (dd - rd) / dd
    gap_z = (gr[:, W:].mean(1) - gr[:, :W].mean(1)) / (gr[:, :W].std(1) / np.sqrt(WD) + 1e-6)
    f["dtr_gap_z"] = gap_z[idx]
    f["dtr_gap_excess_ratio"] = gap_excess[idx]
    ratio = np.clip(gap_kwh[idx] / np.maximum(drop_kwh, 1.0), -0.5, 2.0)
    f["gap_explained"] = np.where(drop_kwh > 1.0, ratio, 0.0)
    f["drop_share_of_dtr"] = drop_kwh / d_win[idx]

    # --- Enerji dengesi atfı: trafo açığını (G) hangi sayaç alt kümesinin düşüşü
    # en iyi açıklıyor? (Occam cezalı alt küme eşleştirmesi). Doğal tüketim düşüşü
    # yaşayan masum komşular G'yi açıklamadığı için dışarıda kalır.
    sigma_kwh = (gr[:, :W].std(1) / np.sqrt(WD) + 1e-9) * d_win
    in_best = np.zeros(N); unexpl = np.zeros(N)
    for g in range(gen.N_DTR):
        mem = np.where(idx == g)[0]
        cand = [m for m in mem[np.argsort(-drop_kwh[mem])][:6] if drop_kwh[m] > 1.0]
        G, sg = gap_kwh[g], sigma_kwh[g]
        best = (abs(G), ())
        for r in range(1, len(cand) + 1):
            for comb in itertools.combinations(cand, r):
                res = abs(G - drop_kwh[list(comb)].sum()) + 0.75 * sg * r
                if res < best[0]:
                    best = (res, comb)
        in_best[list(best[1])] = 1
        unexpl[mem] = best[0] / sg
    # --- Trafo bazlı OLS atfı: günlük enerji açığı (kWh) ~ sayaçların günlük düşüşleri.
    # Gerçekten kısılan sayaç için katsayı ~1; doğal düşüş yaşayan masum sayaç için ~0
    # (çünkü trafo ölçümü de o düşüşle birlikte azalır). 90 günlük seri kullanılır.
    gap_series = dd - rd                                      # (D,DAYS) kWh
    drop_series = h_mean[:, None] - daily                     # (N,DAYS) kWh
    beta = np.zeros(N); tst = np.zeros(N)
    for g in range(gen.N_DTR):
        mem = np.where(idx == g)[0]
        A = np.column_stack([np.ones(D), drop_series[mem].T])
        coef, *_ = np.linalg.lstsq(A, gap_series[g], rcond=None)
        resid = gap_series[g] - A @ coef
        cov = np.linalg.pinv(A.T @ A) * (resid @ resid / max(D - A.shape[1], 1))
        se = np.sqrt(np.clip(np.diag(cov)[1:], 1e-12, None))
        beta[mem] = np.clip(coef[1:], -2, 3)
        tst[mem] = np.clip(coef[1:] / se, -10, 15)
    f["ols_beta"] = beta
    f["ols_t"] = tst
    # --- Saatlik trafo atfı: trafo çıkışı saatlik ölçülür (SCADA/AMI). Kayıp oranı geçmişten kestirilir,
    # y(h) = DTR(h)/(1+kayıp) - toplam raporlanan(h)  ~  sum_i beta_i * raporlanan_i(h).
    # Saldırgan sayaçta beta ~ (1/k - 1) = 0.33-0.54 (SKTT ölçekleme), masumda ~0. Her sayacın saatlik profili
    # farklı olduğundan 15 gün x 24 saat = 360 gözlem, günlük 15 gözleme göre atfı çok daha güçlü yapar.
    loss_hat = dtr[:, :W].sum(axis=(1, 2)) / np.maximum(r_hist, 1e-9)
    hb = np.zeros(N); ht = np.zeros(N)
    for g in range(gen.N_DTR):
        mem = np.where(idx == g)[0]
        y = (dtr[g, W:] / loss_hat[g] - rep[mem, W:].sum(0)).reshape(-1)
        A = rep[mem, W:].reshape(len(mem), -1).T
        coef, *_ = np.linalg.lstsq(A, y, rcond=None)
        resid = y - A @ coef
        cov = np.linalg.pinv(A.T @ A) * (resid @ resid / max(len(y) - A.shape[1], 1))
        se = np.sqrt(np.clip(np.diag(cov), 1e-12, None))
        hb[mem] = np.clip(coef, -2, 3)
        ht[mem] = np.clip(coef / se, -10, 30)
    f["hr_beta"] = hb
    f["hr_t"] = ht
    f["in_best_subset"] = in_best
    f["unexplained_gap_z"] = np.clip(unexpl[:], 0, 50)
    # --- Hava durumu + resmî tatil korelasyonlu özellikler (gerçek Londra sıcaklığı / UK bank holiday)
    temp, hol = world.get("temp"), world.get("holiday")
    for c in WEATHER_FEATURES:
        f[c] = 0.0
    if temp is not None:
        th, tw = np.asarray(temp[:W], float), np.asarray(temp[W:], float)

        def rowcorr(Y, t):
            Yc = Y - Y.mean(1, keepdims=True); tc = t - t.mean()
            den = np.sqrt((Yc ** 2).sum(1) * (tc ** 2).sum())
            return np.where(den > 1e-9, (Yc @ tc) / np.maximum(den, 1e-9), 0.0)
        c_win, c_hist = rowcorr(win, tw), rowcorr(hist, th)
        f["temp_consumption_corr"] = c_win                    # pencerede sıcaklık-tüketim korelasyonu
        f["temp_corr_delta"] = c_win - c_hist                 # geçmişe göre korelasyon kopması
        # hava-normalize beklenti: geçmişten tüketim ~ a + b*sıcaklık (sayaç bazlı)
        A = np.column_stack([np.ones(W), th])
        coef = np.linalg.lstsq(A, hist.T, rcond=None)[0]      # (2,N)
        pred = coef[0][:, None] + coef[1][:, None] * tw[None, :]
        f["temp_adj_drop"] = 1 - win.sum(1) / np.maximum(pred.sum(1), 1e-6)
        # soğuk gün yük artışı: geçmiş sıcaklık medyanının altındaki günlerde tüketim artışı
        med = np.median(th)
        up = lambda D, cold: (D[:, cold].mean(1) / np.maximum(D[:, ~cold].mean(1), 1e-6) - 1) \
            if cold.any() and (~cold).any() else np.zeros(D.shape[0])
        f["cold_day_uplift_delta"] = up(win, tw < med) - up(hist, th < med)
        # resmî tatil tüketim sapması (filo medyanına göre normalize)
        hw = np.asarray(hol[W:], int) == 1
        if hw.any() and (~hw).any():
            hd = win[:, hw].mean(1) / np.maximum(win[:, ~hw].mean(1), 1e-6) - 1
            f["holiday_dev"] = hd - np.median(hd)
        # eş-grup (peer) normalize düşüş: mevsim/tatil etkisi tüm filoda ortak
        ratio = w_mean / h_mean
        f["peer_norm_drop"] = 1 - ratio / np.median(ratio)
    return f
