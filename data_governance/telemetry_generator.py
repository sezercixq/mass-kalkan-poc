# -*- coding: utf-8 -*-
"""
MASS-Kalkan | data_governance/telemetry_generator.py   [Onur Gülbeyoğlu]
Gerçek Londra akıllı sayaç tüketiminden (london_loader) "temiz dünya" kurar:
  - 800 GERÇEK sayaç (saatlik profil), gerçek günlük sıcaklık ve resmî tatil takvimi
  - 80 SANAL trafo (DTR-001 .. DTR-080, her trafoda 10 sayaç) ve trafo çıkış ölçümü
  - OSOS/MASS ağ logu (replay_flag, nonce_error, optical_port_auth_fail, clock_drift_sec)
    -> benign gürültü dahil; SENTETİK katmandır
Ayrıca veri setinin CSV'ye yazılması/okunması.

NOT: Gerçek olan yalnızca tüketim + hava + tatil takvimidir. DTR ölçümü (gerçek sayaç toplamı +
teknik kayıp + ölçüm gürültüsü) ve OSOS logları sentetik katmandır.
"""
from pathlib import Path

import numpy as np
import pandas as pd

from data_governance import london_loader as ldn

# ----------------------------------------------------------------- sabitler
SEED = 2026
DTR_NOISE_SD = 0.010          # trafo çıkış ölçümü günlük bağıl gürültü (varsayım)
HOURLY_NOISE_SD = 0.02        # trafo çıkış ölçümü saatlik bağımsız bağıl gürültü (varsayım)
DAYS = ldn.DAYS
WIN_DAYS = ldn.WIN_DAYS                        # analiz penceresi: son 15 gün (2013-12-22 .. 2014-01-05)
HIST_DAYS = DAYS - WIN_DAYS                    # geçmiş (referans) dönemi
START = pd.Timestamp(ldn.END_DAY) - pd.Timedelta(days=DAYS - 1)   # 2013-10-08
N_DTR = ldn.N_DTR
M_PER_DTR = 10
N_METERS = N_DTR * M_PER_DTR
PEAK_H = slice(17, 22)                         # puant 17:00-22:00
NIGHT_H = slice(0, 6)                          # gece (ucuz) 00:00-06:00

ATTACKS = ["SKTT_3000_EVASION", "OSOS_PACKET_REPLAY",
           "OPTICAL_PORT_TAMPER", "TARIFF_TIME_SHIFT"]
BENIGN = "BENIGN_VACATION"                     # gerçek veride tatil (son 7 gün tüketim < %40)
NATURAL_DIP = "NATURAL_DIP"                    # gerçek veride doğal düşüş (pencere ortalaması < %75)
N_PER_ATTACK = 20


# ------------------------------------------------------------ dünya kurulumu
def make_london_world(seed=SEED, dtr_noise_sd=DTR_NOISE_SD, sample_path=None, hourly_noise_sd=HOURLY_NOISE_SD):
    """Saldırısız dünya: gerçek Londra tüketimi + sanal DTR + OSOS logu (benign gürültülü)."""
    s = ldn.load_sample(sample_path or ldn.SAMPLE_PATH)
    rng = np.random.default_rng(seed)
    true = s["hourly"]
    N = true.shape[0]
    assert N == N_METERS and true.shape[1] == DAYS, (true.shape, N_METERS, DAYS)
    base = true[:, :HIST_DAYS, :].sum(axis=2).mean(1)
    dtr_ids = s["dtr_ids"]
    meters = pd.DataFrame({
        "meter_id": s["meter_ids"],
        "serial_no": [f"MASS-27-{rng.integers(10**7, 10**8)}" for _ in range(N)],
        "subscriber_type": "Mesken",                          # Londra hanehalkı -> mesken abone
        "dtr_id": dtr_ids,
        "dtr_idx": [int(d[4:]) - 1 for d in dtr_ids],
        "base_kwh_day": np.round(base, 3),
        "tariff": s["tariff"],
    })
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
        "meters": meters, "true": true.copy(), "reported": true.copy(), "net": net,
        "dtr_loss": rng.uniform(0.03, 0.05, N_DTR),          # teknik kayıp
        "dtr_noise": rng.normal(0, dtr_noise_sd, (N_DTR, DAYS)),     # günlük ölçüm gürültüsü
        "labels": pd.DataFrame({"meter_id": meters.meter_id, "label": "NORMAL",
                                "attack_start_day": -1}),
        "days": s["days"], "temp_min": s["tmin"], "temp_max": s["tmax"],
        "temp": (s["tmin"] + s["tmax"]) / 2.0, "holiday": s["holiday"],
        "seed": seed,
    }
    world["dtr_hnoise"] = np.random.default_rng(seed + 99).normal(0, hourly_noise_sd, (N_DTR, DAYS, 24))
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
        if "dtr_hnoise" in world:
            out[g] *= 1 + world["dtr_hnoise"][g]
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
        "dtr_id": np.repeat([f"DTR-{g+1:03d}" for g in range(N_DTR)], H),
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
    w["meters"].to_csv(out / "meters.csv", index=False)
    w["labels"].to_csv(out / "ground_truth_labels.csv", index=False)
    pd.DataFrame({"day": pd.date_range(START, periods=DAYS, freq="D").strftime("%Y-%m-%d"),
                  "temp_min": w["temp_min"], "temp_max": w["temp_max"],
                  "bank_holiday": w["holiday"]}).to_csv(out / "calendar_weather.csv", index=False)


def load_world(datadir):
    """CSV'lerden aynı sözlük yapısını geri kurar (meter-major sıralama)."""
    p = Path(datadir)
    N, H = N_METERS, DAYS * 24
    meters = pd.read_csv(p / "meters.csv")
    mh = pd.read_csv(p / "meter_hourly.csv.gz", usecols=["reported_kwh", "true_kwh"])
    dh = pd.read_csv(p / "dtr_hourly.csv.gz", usecols=["dtr_kwh"])
    lg = pd.read_csv(p / "osos_network_log.csv")
    cal = pd.read_csv(p / "calendar_weather.csv")
    f = lambda c: lg[c].values.reshape(N, DAYS)
    return {
        "meters": meters,
        "reported": mh.reported_kwh.values.reshape(N, DAYS, 24),
        "true": mh.true_kwh.values.reshape(N, DAYS, 24),
        "dtr": dh.dtr_kwh.values.reshape(N_DTR, DAYS, 24),
        "net": {"replay": f("replay_flag"), "nonce": f("nonce_error"),
                "optical": f("optical_port_auth_fail"), "drift": f("clock_drift_sec")},
        "labels": pd.read_csv(p / "ground_truth_labels.csv"),
        "days": pd.DatetimeIndex(pd.to_datetime(cal.day)),
        "temp_min": cal.temp_min.values, "temp_max": cal.temp_max.values,
        "temp": (cal.temp_min.values + cal.temp_max.values) / 2.0,
        "holiday": cal.bank_holiday.values.astype(int),
    }
