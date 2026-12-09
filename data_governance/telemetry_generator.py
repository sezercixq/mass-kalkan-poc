# -*- coding: utf-8 -*-
"""
MASS-Kalkan | data_governance/telemetry_generator.py   [Onur Gülbeyoğlu]
Temiz (saldırısız) sentetik MASS sayaç telemetrisi, OSOS günlük oturum logu ve
trafo (DTR) çıkış ölçümü; veri setinin CSV'ye yazılması/okunması.
(Önceki 1_fdia_red_team.py içindeki mantık AYNEN taşınmıştır.)
NOT: Tüm veri SENTETİKTİR.
"""
from pathlib import Path

import numpy as np
import pandas as pd

# ----------------------------------------------------------------- sabitler
SEED = 2026
DTR_NOISE_SD = 0.010          # trafo çıkış ölçümü günlük bağıl gürültü (varsayım; README'de duyarlılık analizi)
START = pd.Timestamp("2026-10-18 00:00")      # simülasyon başlangıcı
DAYS = 90
WIN_DAYS = 15                                  # analiz penceresi: 2027-01-01 ..
HIST_DAYS = DAYS - WIN_DAYS                    # geçmiş (referans) dönemi
N_DTR = 80
M_PER_DTR = 10
N_METERS = N_DTR * M_PER_DTR
PEAK_H = slice(17, 22)                         # puant 17:00-22:00
NIGHT_H = slice(0, 6)                          # gece (ucuz) 00:00-06:00

assert START + pd.Timedelta(days=HIST_DAYS) == pd.Timestamp("2027-01-01"), \
    "Analiz penceresi 1 Ocak 2027'de (SKTT 3.000 kWh) başlamalı"

ATTACKS = ["SKTT_3000_EVASION", "OSOS_PACKET_REPLAY",
           "OPTICAL_PORT_TAMPER", "TARIFF_TIME_SHIFT"]
BENIGN = "BENIGN_VACATION"
N_PER_ATTACK = 20
N_BENIGN = 32

_h = np.arange(24)
def _norm(x):
    return x / x.sum()
PROFILES = {
    "Mesken":    _norm(0.35 + 0.6 * np.exp(-0.5 * ((_h - 8) / 1.5) ** 2)
                       + 1.6 * np.exp(-0.5 * ((_h - 19.5) / 2.2) ** 2)),
    "Ticarethane": _norm(0.15 + 1.4 * np.exp(-0.5 * ((_h - 13) / 3.5) ** 2)),
    "Sanayi":    _norm(0.7 + 0.5 * np.exp(-0.5 * ((_h - 12) / 5) ** 2)),
}
WEEKEND_FACTOR = {"Mesken": 1.08, "Ticarethane": 0.75, "Sanayi": 0.80}


# ------------------------------------------------------------ dünya üretimi
def make_clean_world(seed=SEED, dtr_noise_sd=DTR_NOISE_SD):
    """Saldırısız sentetik dünya: sayaçlar, gerçek tüketim, ağ logu, DTR."""
    rng = np.random.default_rng(seed)
    N = N_METERS

    n_tic, n_san = round(0.133 * N), round(0.092 * N)
    types = np.array(["Mesken"] * (N - n_tic - n_san) + ["Ticarethane"] * n_tic + ["Sanayi"] * n_san)
    rng.shuffle(types)
    base = np.where(types == "Mesken", rng.lognormal(np.log(9.5), 0.35, N),
           np.where(types == "Ticarethane", rng.lognormal(np.log(35), 0.40, N),
                    rng.lognormal(np.log(120), 0.40, N)))
    base = np.clip(base, 3, None)

    dtr_idx = rng.permutation(N) % N_DTR            # her trafoda 10 sayaç
    meters = pd.DataFrame({
        "meter_id": [f"M{i:04d}" for i in range(N)],
        "serial_no": [f"MASS-27-{rng.integers(10**7, 10**8)}" for _ in range(N)],
        "subscriber_type": types,
        "dtr_id": [f"DTR-{d:03d}" for d in dtr_idx],
        "dtr_idx": dtr_idx,
        "base_kwh_day": np.round(base, 3),
    })

    dates = pd.date_range(START, periods=DAYS, freq="D")
    dow = dates.dayofweek.values
    wk = np.zeros((N, DAYS))
    for t, f in WEEKEND_FACTOR.items():
        m = types == t
        wk[m] = np.where(dow >= 5, f, 1.0)[None, :]

    # gün bazlı AR(1) dalgalanma
    eps = rng.normal(0, 0.09, (N, DAYS))
    dayf = np.zeros((N, DAYS))
    for d in range(DAYS):
        dayf[:, d] = (0.5 * dayf[:, d - 1] if d else 0) + eps[:, d]
    dayf = np.exp(dayf)
    prof = np.stack([PROFILES[t] for t in types])                 # (N,24)
    hnoise = rng.lognormal(0, 0.12, (N, DAYS, 24))
    true = base[:, None, None] * (dayf * wk)[:, :, None] * prof[:, None, :] * hnoise

    # OSOS günlük oturum logu (benign gürültü dahil)
    drift = np.abs(rng.normal(0, 6, (N, DAYS)))
    spike = rng.random((N, DAYS)) < 0.002
    drift = np.where(spike, rng.uniform(30, 90, (N, DAYS)), drift)
    net = {
        "replay": (rng.random((N, DAYS)) < 0.0005).astype(int),
        "nonce": (rng.random((N, DAYS)) < 0.0008).astype(int),
        "optical": (rng.random((N, DAYS)) < 0.0004).astype(int),
        "drift": drift,
    }

    world = {
        "meters": meters, "true": true, "reported": true.copy(), "net": net,
        "dtr_loss": rng.uniform(0.03, 0.05, N_DTR),          # teknik kayıp
        "dtr_noise": rng.normal(0, dtr_noise_sd, (N_DTR, DAYS)),     # günlük ölçüm gürültüsü
        "labels": pd.DataFrame({"meter_id": meters.meter_id, "label": "NORMAL",
                                "attack_start_day": -1}),
        "seed": seed,
    }
    world["dtr"] = build_dtr(world)
    return world


def build_dtr(world):
    """Trafo (DTR) çıkış sayacı: gerçek fiziksel tüketimin toplamı + kayıp + gürültü.
    Saldırgan sayaç raporunu değiştirse de trafo ölçümü değişmez."""
    true, idx = world["true"], world["meters"].dtr_idx.values
    out = np.zeros((N_DTR, DAYS, 24))
    for g in range(N_DTR):
        s = true[idx == g].sum(axis=0)
        out[g] = s * (1 + world["dtr_loss"][g]) * (1 + world["dtr_noise"][g])[:, None]
    return out


def copy_world(w):
    return {**w, "true": w["true"].copy(), "reported": w["reported"].copy(),
            "net": {k: v.copy() for k, v in w["net"].items()},
            "labels": w["labels"].copy(), "dtr": w["dtr"].copy()}


# ----------------------------------------------------------- dışa/içe aktarım
def _ts_hourly():
    return pd.date_range(START, periods=DAYS * 24, freq="h")


def write_dataset(w, outdir):
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    N, H = N_METERS, DAYS * 24
    ts = _ts_hourly()
    df = pd.DataFrame({
        "meter_id": np.repeat(w["meters"].meter_id.values, H),
        "timestamp": np.tile(ts.strftime("%Y-%m-%d %H:%M"), N),
        "reported_kwh": w["reported"].reshape(N, H).ravel(),
        "true_kwh": w["true"].reshape(N, H).ravel(),
    })
    df.to_csv(out / "meter_hourly.csv.gz", index=False, float_format="%.4f")
    d = pd.DataFrame({
        "dtr_id": np.repeat([f"DTR-{g:03d}" for g in range(N_DTR)], H),
        "timestamp": np.tile(ts.strftime("%Y-%m-%d %H:%M"), N_DTR),
        "dtr_kwh": w["dtr"].reshape(N_DTR, H).ravel(),
    })
    d.to_csv(out / "dtr_hourly.csv.gz", index=False, float_format="%.4f")

    days = pd.date_range(START, periods=DAYS, freq="D") + pd.Timedelta(hours=3)
    log = pd.DataFrame({
        "timestamp": np.tile(days.strftime("%Y-%m-%d %H:%M:%S"), N),
        "meter_id": np.repeat(w["meters"].meter_id.values, DAYS),
        "replay_flag": w["net"]["replay"].ravel(),
        "nonce_error": w["net"]["nonce"].ravel(),
        "optical_port_auth_fail": w["net"]["optical"].ravel(),
        "clock_drift_sec": np.round(w["net"]["drift"].ravel(), 1),
    })
    log.to_csv(out / "osos_network_log.csv", index=False)
    w["meters"].drop(columns=["dtr_idx"]).to_csv(out / "meters.csv", index=False)
    w["labels"].to_csv(out / "ground_truth_labels.csv", index=False)


def load_world(datadir):
    """CSV'lerden aynı sözlük yapısını geri kurar (meter-major sıralama)."""
    p = Path(datadir)
    N, H = N_METERS, DAYS * 24
    meters = pd.read_csv(p / "meters.csv")
    meters["dtr_idx"] = meters.dtr_id.str[4:].astype(int)
    mh = pd.read_csv(p / "meter_hourly.csv.gz", usecols=["reported_kwh", "true_kwh"])
    dh = pd.read_csv(p / "dtr_hourly.csv.gz", usecols=["dtr_kwh"])
    lg = pd.read_csv(p / "osos_network_log.csv")
    f = lambda c: lg[c].values.reshape(N, DAYS)
    return {
        "meters": meters,
        "reported": mh.reported_kwh.values.reshape(N, DAYS, 24),
        "true": mh.true_kwh.values.reshape(N, DAYS, 24),
        "dtr": dh.dtr_kwh.values.reshape(N_DTR, DAYS, 24),
        "net": {"replay": f("replay_flag"), "nonce": f("nonce_error"),
                "optical": f("optical_port_auth_fail"), "drift": f("clock_drift_sec")},
        "labels": pd.read_csv(p / "ground_truth_labels.csv"),
    }
