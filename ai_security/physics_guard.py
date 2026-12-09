# -*- coding: utf-8 -*-
"""
MASS-Kalkan | ai_security/physics_guard.py
Modelden BAĞIMSIZ fizik koruması: trafo (DTR) enerji dengesi.

Fikir: saldırgan sayacın RAPORUNU değiştirebilir, trafodan geçen ENERJİYİ değiştiremez.
Her trafo için "raporlanmayan enerji" U_d = DTR_d / r_hist - Σ raporlanan_d hesaplanır
(r_hist = geçmiş dönemde DTR / Σ rapor oranının medyanı; teknik kayıp + ölçüm sapmasını içerir).
Analiz penceresinde U'nun ortalaması, trafonun kendi geçmiş gürültüsüne göre z-skoruna çevrilir.

Koruma iki aşamalıdır:
  1) DTR alarmı: pencerede açıklanamayan enerji açığı (z > GAP_Z).
  2) Kalan açık: model/kural motorunun işaretlediği sayaçların tahmini eksik enerjisi düşüldükten
     sonra trafoda hâlâ anlamlı açık kalıyorsa (z > RESID_Z) "açıklanamayan kayıp" alarmı.
     Bu, model kandırılsa bile saha ekibini doğru trafoya yönlendirir.

Sayaç düzeyinde kesin atıf YAPMAZ (gerçek veride 15 günde güvenilir değil); bunun yerine trafo
içindeki sayaçları "ziyaret önceliği" için sıralar (NNLS ile orantılı eksik-rapor uyumu).
"""
import numpy as np
import pandas as pd
from scipy.optimize import nnls

from data_governance import telemetry_generator as gen

GAP_Z = 5.0      # trafo açığı alarm eşiği (geçmiş gürültüye göre z)
RESID_Z = 5.0    # model işaretlemelerinden sonra kalan açık için eşik


def _robust_sd(x, axis=1):
    med = np.median(x, axis=axis, keepdims=True)
    return 1.4826 * np.median(np.abs(x - med), axis=axis) + 1e-6


def unreported_energy(world):
    """(G,D) raporlanmayan enerji serisi U, geçmiş gürültü sigma ve pencere z-skoru."""
    rep, dtr = world["reported"], world["dtr"]
    idx = world["meters"].dtr_idx.values
    W, WD = gen.HIST_DAYS, gen.WIN_DAYS
    daily = rep.sum(axis=2)
    dd = dtr.sum(axis=2)
    rd = np.zeros_like(dd)
    np.add.at(rd, idx, daily)
    r_hist = np.median(dd[:, :W] / np.maximum(rd[:, :W], 1e-9), axis=1)
    U = dd / r_hist[:, None] - rd
    sig = _robust_sd(U[:, :W])
    gap_z = U[:, W:].mean(1) / (sig / np.sqrt(WD))
    return U, sig, gap_z, daily


def _expected_window(daily, flagged):
    """Her sayacın pencere için beklenen günlük tüketimi: kendi geçmişi (haftanın aynı günü) x
    filo mevsim çarpanı (işaretlenmemiş sayaçların o günkü rapor / beklenti oranının medyanı).
    Böylece Noel/soğuk hava gibi herkesi etkileyen artışlar eksik-enerji tahminini bozmaz."""
    W, D = gen.HIST_DAYS, gen.DAYS
    dow = pd.date_range(gen.START, periods=D).dayofweek.values
    base = np.stack([daily[:, :W][:, dow[:W] == dow[d]].mean(1) for d in range(W, D)], axis=1)  # (N,WD)
    clean = ~np.asarray(flagged, bool)
    ratio = daily[clean, W:] / np.maximum(base[clean], 1e-6)
    season = np.median(ratio, axis=0)                                                      # (WD,)
    return base * season[None, :]


def _meter_deficit(daily, i, expected):
    """Sayacın penceredeki tahmini eksik raporu (kWh/gün, >=0)."""
    return np.clip(expected[i] - daily[i, gen.HIST_DAYS:], 0, None)


def dtr_guard(world, flagged=None):
    """Trafo düzeyinde fizik koruması.
    flagged: model/kural motorunun saldırı dediği sayaçlar (bool, N). Dönüş: DTR tablosu."""
    U, sig, gap_z, daily = unreported_energy(world)
    idx = world["meters"].dtr_idx.values
    W, WD = gen.HIST_DAYS, gen.WIN_DAYS
    N, G = daily.shape[0], U.shape[0]
    flagged = np.zeros(N, bool) if flagged is None else np.asarray(flagged, bool)
    expected = _expected_window(daily, flagged)
    rows = []
    for g in range(G):
        mem = np.where(idx == g)[0]
        gap_kwh = float(U[g, W:].sum())
        fl = [i for i in mem if flagged[i]]
        explained = float(sum(_meter_deficit(daily, i, expected).sum() for i in fl))
        resid = gap_kwh - explained
        # belirsizlik: trafo ölçüm gürültüsü + işaretli sayaçların beklenti hatası (kendi günlük oynaklığı)
        var = sig[g] ** 2 * WD + sum(WD * daily[i, :W].std() ** 2 for i in fl)
        resid_z = resid / np.sqrt(var)
        rows.append({"dtr_idx": g, "gap_kwh": round(gap_kwh, 2), "gap_z": round(float(gap_z[g]), 2),
                     "explained_by_flagged_kwh": round(explained, 2), "residual_kwh": round(resid, 2),
                     "residual_z": round(float(resid_z), 2),
                     "dtr_alarm": bool(gap_z[g] > GAP_Z),
                     "unexplained_loss_alarm": bool(gap_z[g] > GAP_Z and resid_z > RESID_Z)})
    return pd.DataFrame(rows)


def visit_priority(world, flagged=None):
    """Alarm veren trafolarda, işaretlenmemiş sayaçları orantılı eksik-rapor uyumuna göre sıralar.
    Dönüş: N uzunluğunda öncelik skoru (yüksek = önce ziyaret et). Karar değil, sıralama."""
    U, sig, gap_z, daily = unreported_energy(world)
    idx = world["meters"].dtr_idx.values
    W = gen.HIST_DAYS
    N = daily.shape[0]
    flagged = np.zeros(N, bool) if flagged is None else np.asarray(flagged, bool)
    expected = _expected_window(daily, flagged)
    score = np.zeros(N)
    for g in range(U.shape[0]):
        if gap_z[g] <= GAP_Z:
            continue
        mem = np.where(idx == g)[0]
        u = U[g, W:]
        # İşaretlenmemiş sayaç için eksik-rapor modeli: normalde orantılı kısma (rapor x a);
        # raporu beklentisinin %10'unun altına inmiş (neredeyse sıfır) sayaçta ise "beklenti - rapor".
        # Doğal düşüş ve tatil sıfıra inmediği için masum haneler ikinci modele girmez.
        cols, owner = [], []
        for i in mem:
            near_zero = daily[i, W:].sum() < 0.10 * expected[i].sum()
            if flagged[i]:
                cols.append(_meter_deficit(daily, i, expected)); owner.append(-1)
            elif near_zero:
                cols.append(_meter_deficit(daily, i, expected)); owner.append(i)
            else:
                cols.append(daily[i, W:]); owner.append(i)
        X = np.column_stack(cols)
        owner = np.array(owner)
        b, _ = nnls(X, u)
        rss = ((u - X @ b) ** 2).sum()
        for i in mem:
            ks = np.where(owner == i)[0]
            if flagged[i] or not (b[ks] > 0).any():
                continue
            Xk = np.delete(X, ks, axis=1)
            bk, _ = nnls(Xk, u)
            score[i] = np.sqrt(max(((u - Xk @ bk) ** 2).sum() - rss, 0.0)) / sig[g]
    return score
