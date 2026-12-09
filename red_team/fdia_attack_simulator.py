# -*- coding: utf-8 -*-
"""
MASS-Kalkan | red_team/fdia_attack_simulator.py   [Ahmet Faruk Sezer]
4 Red Team FDIA vektörü + 1 masum anomali (tatil) enjeksiyonu ve tam veri seti simülasyonu.
Saldırılar gerçek sistemlere değil, bellekteki SENTETİK dizilere uygulanır.
(Önceki 1_fdia_red_team.py içindeki mantık AYNEN taşınmıştır.)
"""
import numpy as np

from data_governance.quarantine_manager import sktt_policy_mask
from data_governance.telemetry_generator import (
    ATTACKS, BENIGN, DAYS, DTR_NOISE_SD, HIST_DAYS, NIGHT_H, N_BENIGN, N_METERS,
    N_PER_ATTACK, PEAK_H, SEED, build_dtr, make_clean_world)

# ------------------------------------------------------- saldırı enjeksiyonu
def inject_attack(world, i, vector, rng):
    """i numaralı sayaca `vector` saldırısını / masum anomalisini enjekte eder."""
    W = HIST_DAYS
    rep, true, net = world["reported"], world["true"], world["net"]

    if vector == "SKTT_3000_EVASION":
        # 1 Ocak 2027: mesken SKTT limiti 3.000 kWh -> faturayı düşük tutmak için
        # raporlanan tüketimi sistematik %30 aşağı ölçekle.
        s = W                                                 # 1 Ocak 2027'de başlar
        rep[i, s:, :] = true[i, s:, :] * 0.70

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
            moved = rep[i, d, PEAK_H].sum() * 0.85            # puantın %85'i
            rep[i, d, PEAK_H] *= 0.15
            rep[i, d, NIGHT_H] += moved / 6.0                 # gece tarifesine kaydır
            net["drift"][i, d] = rng.uniform(130, 400)        # saat kayması > 120 sn

    elif vector == BENIGN:
        # Gerçek fiziksel tüketim düşer (tatil) -> trafo ölçümü de düşer. Log temiz.
        s = W + int(rng.integers(0, 8))
        f = rng.uniform(0.17, 0.23)                           # ~%80 düşüş
        true[i, s:, :] *= f
        rep[i, s:, :] = true[i, s:, :]
    else:
        raise ValueError(vector)

    world["labels"].loc[i, ["label", "attack_start_day"]] = [vector, s]
    return s


def simulate_world(seed=SEED, dtr_noise_sd=DTR_NOISE_SD):
    """Tam veri seti: saldırısız dünya + 4x8 saldırı + 16 masum tatil."""
    w = make_clean_world(seed, dtr_noise_sd)
    rng = np.random.default_rng(seed + 1)
    m = w["meters"]
    mesken = np.where(m.subscriber_type.values == "Mesken")[0]
    # SKTT hedefleri: politika filtresi (data_governance.quarantine_manager)
    high = mesken[sktt_policy_mask(m.base_kwh_day.values[mesken])]
    used = set()

    def pick(pool, n):
        pool = [p for p in rng.permutation(pool) if p not in used][:n]
        used.update(pool)
        return pool

    plan = {"SKTT_3000_EVASION": pick(high, N_PER_ATTACK)}
    rest = np.arange(N_METERS)
    for v in ATTACKS[1:]:
        plan[v] = pick(rest, N_PER_ATTACK)
    plan[BENIGN] = pick(mesken, N_BENIGN)
    for v, idxs in plan.items():
        for i in idxs:
            inject_attack(w, int(i), v, rng)
    # Gerçekçilik: normal abonelerin %15'inde doğal tüketim düşüşü (misafir ayrıldı,
    # hava ısındı, işyeri vardiya azalttı...). Loglar temiz, etiket NORMAL kalır.
    others = [k for k in rng.permutation(N_METERS) if k not in used]
    for i in others[: int(0.15 * len(others))]:
        s = HIST_DAYS + int(rng.integers(0, 10))
        f = rng.uniform(0.60, 0.90)
        w["true"][i, s:, :] *= f
        w["reported"][i, s:, :] = w["true"][i, s:, :]
    w["dtr"] = build_dtr(w)                                   # tatil gerçek tüketimi değiştirdi
    return w
