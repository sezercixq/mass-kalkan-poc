# -*- coding: utf-8 -*-
"""
MASS-Kalkan | red_team/fdia_attack_simulator.py   [Ahmet Faruk Sezer]
GERÇEK Londra tüketim serileri üzerine 4 siber saldırı vektörü (FDIA) enjeksiyonu ve gerçek veri
içindeki tatil / doğal tüketim düşüşlerinin etiketlenmesi.

Saldırılar yalnızca bellekteki "raporlanan" diziye uygulanır; gerçek (fiziksel) tüketim ve trafo
ölçümü değişmez. Gerçek bir sisteme dokunulmaz.
"""
import numpy as np

from data_governance.quarantine_manager import sktt_policy_mask
from data_governance.telemetry_generator import (
    ATTACKS, BENIGN, DAYS, DTR_NOISE_SD, HIST_DAYS, HOURLY_NOISE_SD, N_PER_ATTACK, NATURAL_DIP,
    NIGHT_H, PEAK_H, SEED, make_london_world)


# ------------------------------------------------------- saldırı enjeksiyonu
def inject_attack(world, i, vector, rng):
    """i numaralı gerçek sayaca `vector` saldırısını enjekte eder (yalnızca raporlanan veri)."""
    W = HIST_DAYS
    rep, true, net = world["reported"], world["true"], world["net"]

    if vector == "SKTT_3000_EVASION":
        # SKTT 3.000 kWh limitinin altında kalmak için raporlanan tüketimi sistematik %25-%35
        # aşağı ölçekle (analiz penceresinin ilk gününden itibaren).
        s = W
        rep[i, s:, :] = true[i, s:, :] * rng.uniform(0.65, 0.75)

    elif vector == "OSOS_PACKET_REPLAY":
        s = W + int(rng.integers(1, 8))
        lows = np.argsort(true[i, :W].sum(axis=1))[:7]       # en düşük 7 geçmiş gün
        for k, d in enumerate(range(s, DAYS)):
            rep[i, d, :] = true[i, lows[k % len(lows)], :]    # eski paketi tekrar yayınla
            net["replay"][i, d] = 1
            net["nonce"][i, d] = 1

    elif vector == "OPTICAL_PORT_TAMPER":
        s = W + int(rng.integers(0, 9))
        rep[i, s:, :] = 0.0                                   # tüketimi sıfırla
        net["optical"][i, s] = 1
        if rng.random() < 0.5 and s + 1 < DAYS:
            net["optical"][i, s + 1] = 1

    elif vector == "TARIFF_TIME_SHIFT":
        s = W + int(rng.integers(0, 4))
        for d in range(s, DAYS):
            moved = rep[i, d, PEAK_H].sum() * 0.85            # pik (17-22) tüketimin %85'i
            rep[i, d, PEAK_H] *= 0.15
            rep[i, d, NIGHT_H] += moved / 6.0                 # gece ucuz tarifeye kaydır
            net["drift"][i, d] = rng.uniform(130, 400)        # saat kayması > 120 sn
    else:
        raise ValueError(vector)

    world["labels"].loc[i, ["label", "attack_start_day"]] = [vector, s]
    return s


# ------------------------------------------------- gerçek veride masum anomali etiketleme
def natural_behavior_labels(world):
    """Gerçek (fiziksel) tüketimden, modelden bağımsız kuralla masum davranış etiketleri.
    BENIGN_VACATION: son 7 günlük tüketim, geçmiş ortalamanın %40'ından az (>%60 kalıcı düşüş).
    NATURAL_DIP    : tatil olmayan, pencere ortalaması geçmişin %75'inin altında (doğal dalgalanma)."""
    daily = world["true"].sum(axis=2)
    h = daily[:, :HIST_DAYS].mean(1)
    last7 = daily[:, -7:].mean(1) / h
    winr = daily[:, HIST_DAYS:].mean(1) / h
    vac = last7 < 0.40
    dip = (~vac) & (winr < 0.75)
    return vac, dip


def simulate_world(seed=SEED, dtr_noise_sd=DTR_NOISE_SD, sample_path=None, hourly_noise_sd=HOURLY_NOISE_SD):
    """Tam veri seti: gerçek Londra dünyası + gerçek masum anomali etiketleri + 4x20 saldırı."""
    w = make_london_world(seed, dtr_noise_sd, sample_path, hourly_noise_sd)
    rng = np.random.default_rng(seed + 1)
    m = w["meters"]
    vac, dip = natural_behavior_labels(w)
    w["labels"].loc[vac, "label"] = BENIGN
    w["labels"].loc[dip, "label"] = NATURAL_DIP
    eligible = np.where(~(vac | dip))[0]                      # saldırgan "aktif hane"leri hedefler
    used = set()

    def pick(pool, n):
        pool = [p for p in rng.permutation(pool) if p not in used][:n]
        used.update(pool)
        return pool

    # SKTT hedefleri: yıllık tüketimi 3.000 kWh eşiğine yakın aboneler (quarantine_manager politika filtresi)
    band = eligible[sktt_policy_mask(m.base_kwh_day.values[eligible])]
    plan = {"SKTT_3000_EVASION": pick(band, N_PER_ATTACK)}
    for v in ATTACKS[1:]:
        plan[v] = pick(eligible, N_PER_ATTACK)
    for v, idxs in plan.items():
        for i in idxs:
            inject_attack(w, int(i), v, rng)
    return w
