# -*- coding: utf-8 -*-
"""
MASS-Kalkan | data_governance/london_loader.py   [Onur Gülbeyoğlu]
Gerçek açık veri seti "Smart Meters in London" (UK Power Networks / Low Carbon London) ham
dosyalarından 800 sayaçlık, 90 günlük, saatlik çözünürlüklü işlenmiş örnek üretir:

  daily_dataset.csv            -> kesintisiz (90 gün x 48 yarım saat) sayaç seçimi, yıllıklandırılmış tüketim
  halfhourly_dataset/          -> seçilen sayaçların saatlik (24) profili (yarım saatlikler toplanır)
  weather_daily_darksky.csv    -> günlük sıcaklık (min/max)
  uk_bank_holidays.csv         -> resmî tatil bayrağı
  informations_households.csv  -> tarife (Std/ToU), ACORN grubu, blok dosyası

Çıktı: data/london_real_sample.csv.gz  (hafif; ham veri olmadan da tüm hat çalışır)
       data/london_sample_meta.json    (seçim istatistikleri ve çapraz kontroller)

Not: Gerçek olan YALNIZCA tüketim, sıcaklık ve tatil takvimidir. Sanal trafo (DTR) gruplaması,
OSOS ağ logları ve saldırılar bu projede eklenen sentetik katmandır.

Çalıştırma: python -m data_governance.london_loader --raw C:\\london_raw
"""
import argparse
import json
import os
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
RAW_DEFAULT = Path(os.environ.get("LONDON_RAW", r"C:\london_raw"))
SAMPLE_PATH = ROOT / "data" / "london_real_sample.csv.gz"
META_PATH = ROOT / "data" / "london_sample_meta.json"

N_METERS, N_DTR, DAYS = 800, 80, 90
WIN_DAYS = 15
END_DAY = "2014-01-05"          # analiz penceresi 2013-12-22 .. 2014-01-05 (Noel, Boxing Day, Yılbaşı içerir)
BAND = (3000.0, 3000.0 / 0.70)  # SKTT hedef bandı (yıllık kWh)
BAND_SHARE = 0.40               # 3.000 kWh eşiğine yakın profillerin seçimdeki payı
SEED = 2026
HOUR_COLS = [f"h{h:02d}" for h in range(24)]


def _find(raw, *names):
    """Ham klasörde (iç içe klasör yapısına dayanıklı) dosya/klasör bulur."""
    for n in names:
        p = raw / n
        if p.exists():
            return p
    for n in names:
        hits = list(raw.rglob(n))
        if hits:
            return hits[0]
    raise FileNotFoundError(f"{names} bulunamadı: {raw}")


def _block_dir(raw):
    p = _find(raw, "halfhourly_dataset")
    inner = p / "halfhourly_dataset"
    return inner if inner.is_dir() else p


# ------------------------------------------------------------------ yarım saatlik -> saatlik
def _read_block(args):
    """Tek blok dosyasından seçilen sayaçların saatlik profillerini çıkarır."""
    path, ids, start, days = args
    idx = {m: i for i, m in enumerate(ids)}
    out = np.zeros((len(ids), days, 24))
    cnt = np.zeros((len(ids), days, 24), dtype=np.int16)
    df = pd.read_csv(path, usecols=[0, 1, 2], dtype=str)
    df.columns = ["id", "tstp", "e"]
    df = df[df["id"].isin(idx)]
    t = pd.to_datetime(df["tstp"].str[:19]) - pd.Timedelta(minutes=30)   # slot [t, t+30dk) -> başlangıç saati
    e = pd.to_numeric(df["e"].str.strip(), errors="coerce")
    d = (t.dt.normalize() - start).dt.days.values
    h = t.dt.hour.values
    ok = (d >= 0) & (d < days) & e.notna().values
    mi = df["id"].map(idx).values
    np.add.at(out, (mi[ok], d[ok], h[ok]), e.values[ok])
    np.add.at(cnt, (mi[ok], d[ok], h[ok]), 1)
    return list(ids), out, cnt


# ------------------------------------------------------------------ ana üretim
def build_sample(raw_dir=RAW_DEFAULT, out_path=SAMPLE_PATH, n_meters=N_METERS, n_dtr=N_DTR, days=DAYS,
                 end_day=END_DAY, seed=SEED, workers=4, verbose=True):
    t0 = time.time()
    raw = Path(raw_dir)
    log = (lambda *a: print("      [london_loader]", *a, flush=True)) if verbose else (lambda *a: None)
    end = pd.Timestamp(end_day)
    start = end - pd.Timedelta(days=days - 1)
    rng = np.random.default_rng(seed)

    # 1) günlük veri: kesintisiz (days x 48 yarım saat) sayaçlar
    daily = pd.read_csv(_find(raw, "daily_dataset.csv"), usecols=["LCLid", "day", "energy_sum", "energy_count"],
                        dtype={"LCLid": "category"})
    daily["day"] = pd.to_datetime(daily["day"])
    daily = daily[(daily.day >= start) & (daily.day <= end)]
    g = daily.groupby("LCLid", observed=True)
    complete = g.apply(lambda x: len(x) == days and bool((x.energy_count == 48).all()), include_groups=False)
    complete_ids = complete.index[complete.values]
    hist_end = start + pd.Timedelta(days=days - WIN_DAYS)
    hist = daily[(daily.LCLid.isin(complete_ids)) & (daily.day < hist_end)]
    annual = hist.groupby("LCLid", observed=True).energy_sum.mean() * 365
    annual = annual.loc[complete_ids]
    log(f"{start.date()} .. {end.date()} penceresinde kesintisiz sayaç: {len(complete_ids)}")

    # 2) tarife/ACORN/blok bilgisi; I/O'yu sınırlamak için blok alt kümesi (tohumlu)
    info = pd.read_csv(_find(raw, "informations_households.csv")).drop_duplicates("LCLid").set_index("LCLid")
    info = info.loc[info.index.intersection(complete_ids)]
    blocks = sorted(info["file"].unique(), key=lambda b: int(str(b).split("_")[-1]))
    order = list(rng.permutation(blocks))
    band_n = int(round(BAND_SHARE * n_meters))
    pool = None
    for k in range(10, len(order) + 1, 5):
        sub = info[info["file"].isin(order[:k])]
        a = annual.loc[sub.index]
        inband = ((a > BAND[0]) & (a < BAND[1])).sum()
        if len(sub) >= int(1.6 * n_meters) and inband >= int(1.3 * band_n):
            pool, used_blocks = sub, order[:k]
            break
    if pool is None:
        pool, used_blocks = info, order
    a = annual.loc[pool.index]
    band_ids = a.index[(a > BAND[0]) & (a < BAND[1])]
    other_ids = a.index.difference(band_ids)
    reserve = 40                                           # eksik yarım saatlik veri ihtimaline karşı yedek
    pick_band = list(rng.permutation(band_ids)[: band_n + reserve // 2])
    pick_other = list(rng.permutation(other_ids)[: (n_meters - band_n) + reserve // 2])
    cand = pick_band + pick_other
    log(f"{len(used_blocks)} blok / {len(pool)} uygun sayaç; aday: {len(pick_band)} SKTT-bandı + {len(pick_other)} diğer")

    # 3) halfhourly -> saatlik (blok bazlı, paralel)
    bdir = _block_dir(raw)
    by_block = {}
    for m in cand:
        by_block.setdefault(info.loc[m, "file"], []).append(m)
    jobs = [(bdir / f"{b}.csv", ids, start, days) for b, ids in by_block.items()]
    log(f"{len(jobs)} yarım saatlik blok okunuyor ({workers} işlem)...")
    res = []
    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            res = list(ex.map(_read_block, jobs))
    else:
        res = [_read_block(j) for j in jobs]
    hourly, slots = {}, {}
    for ids, arr, cnt in res:
        for i, m in enumerate(ids):
            hourly[m], slots[m] = arr[i], cnt[i]
    good = [m for m in cand if m in hourly and (slots[m] == 2).all()]            # her saat = 2 yarım saat
    dropped = len(cand) - len(good)

    def take(lst, n):
        return [m for m in lst if m in set(good)][:n]
    sel_band = take(pick_band, band_n)
    sel_other = take(pick_other, n_meters - len(sel_band))
    sel = sel_band + sel_other
    if len(sel) < n_meters:
        raise RuntimeError(f"Yeterli tam veri yok: {len(sel)}/{n_meters}")
    sel = list(rng.permutation(sel))
    log(f"{len(sel)} sayaç seçildi (yedekten çıkarılan eksik veri: {dropped}); bant: {len(sel_band)}")

    # 4) çapraz kontrol: saatlik toplam vs daily_dataset energy_sum
    dd = daily[daily.LCLid.isin(sel)].pivot(index="LCLid", columns="day", values="energy_sum").loc[sel]
    H = np.stack([hourly[m] for m in sel])                                        # (N,days,24)
    hs = H.sum(axis=2)
    rel = np.abs(hs - dd.values) / np.maximum(dd.values, 1e-3)
    corr = float(np.corrcoef(hs.ravel(), dd.values.ravel())[0, 1])

    # 5) hava durumu + resmî tatil
    wx = pd.read_csv(_find(raw, "weather_daily_darksky.csv"), usecols=["time", "temperatureMin", "temperatureMax"])
    wx["day"] = pd.to_datetime(wx["time"].str[:10])
    wx = wx.drop_duplicates("day").set_index("day")
    rng_days = pd.date_range(start, end, freq="D")
    wx = wx[["temperatureMin", "temperatureMax"]].astype(float).reindex(rng_days)
    n_wx_missing = int(wx.temperatureMax.isna().sum())
    wx = wx.interpolate(limit_direction="both")
    hol = pd.read_csv(_find(raw, "uk_bank_holidays.csv"))
    hol_days = set(pd.to_datetime(hol.iloc[:, 0]).dt.normalize())
    is_hol = np.array([d in hol_days for d in rng_days], dtype=int)

    # 6) sanal trafo (DTR-001 .. DTR-0NN, her trafoda n_meters/n_dtr gerçek sayaç)
    per = n_meters // n_dtr
    dtr = [f"DTR-{(i // per) + 1:03d}" for i in range(n_meters)]
    rows = {
        "meter_id": np.repeat(sel, days), "dtr_id": np.repeat(dtr, days),
        "day": np.tile(rng_days.strftime("%Y-%m-%d"), n_meters),
        "temp_min": np.tile(wx.temperatureMin.values, n_meters).round(2),
        "temp_max": np.tile(wx.temperatureMax.values, n_meters).round(2),
        "bank_holiday": np.tile(is_hol, n_meters),
    }
    df = pd.DataFrame(rows)
    hh = pd.DataFrame(H.reshape(-1, 24).round(4), columns=HOUR_COLS)
    df = pd.concat([df, hh], axis=1)
    df["tariff"] = np.repeat(info.loc[sel, "stdorToU"].values, days)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_path, index=False, compression="gzip")

    a_sel = annual.loc[sel]
    meta = {
        "kaynak": "Smart Meters in London (UK Power Networks / Low Carbon London)",
        "pencere": [str(start.date()), str(end.date())], "gun": days, "sayac": len(sel), "trafo": n_dtr,
        "analiz_penceresi": [str((start + pd.Timedelta(days=days - WIN_DAYS)).date()), str(end.date())],
        "resmi_tatil_gunleri": [str(d.date()) for d, f in zip(rng_days, is_hol) if f],
        "kesintisiz_sayac_havuzu": int(len(complete_ids)), "kullanilan_blok": len(used_blocks),
        "sktt_bandi_yillik_kwh": [round(BAND[0]), round(BAND[1])],
        "sktt_bandinda_sayac": int(((a_sel > BAND[0]) & (a_sel < BAND[1])).sum()),
        "yillik_tuketim_kwh_medyan": round(float(a_sel.median()), 1),
        "tarife": df.drop_duplicates("meter_id").tariff.value_counts().to_dict(),
        "capraz_kontrol_saatlik_vs_gunluk": {"korelasyon": round(corr, 5),
                                             "medyan_bagil_hata": round(float(np.median(rel)), 5),
                                             "ortalama_bagil_hata": round(float(rel.mean()), 5)},
        "hava_eksik_gun_interpolasyon": n_wx_missing,
        "sure_sn": round(time.time() - t0, 1),
    }
    META_PATH.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
    log(f"örnek yazıldı: {out_path} ({out_path.stat().st_size/1e6:.1f} MB) | saatlik↔günlük korelasyon {corr:.4f} | {time.time()-t0:.0f} sn")
    return df


def load_sample(path=SAMPLE_PATH):
    """İşlenmiş örneği okur. Dönüş: sözlük (meter_ids, dtr_ids, days, hourly[N,D,24], tmin, tmax, holiday, tariff)."""
    df = pd.read_csv(path)
    n_days = df.day.nunique()
    meters = df.drop_duplicates("meter_id", keep="first")
    N = len(meters)
    first = df.iloc[:n_days]
    return {
        "meter_ids": meters.meter_id.tolist(), "dtr_ids": meters.dtr_id.tolist(),
        "tariff": meters.tariff.tolist(),
        "days": pd.DatetimeIndex(pd.to_datetime(first.day)),
        "hourly": df[HOUR_COLS].values.reshape(N, n_days, 24).astype(float),
        "tmin": first.temp_min.values.astype(float), "tmax": first.temp_max.values.astype(float),
        "holiday": first.bank_holiday.values.astype(int),
    }


def ensure_sample(raw_dir=None, path=SAMPLE_PATH, rebuild=False, **kw):
    """Örnek varsa kullanır; yoksa (veya rebuild) ham Londra verisinden üretir."""
    if Path(path).exists() and not rebuild:
        return Path(path)
    build_sample(raw_dir or RAW_DEFAULT, path, **kw)
    return Path(path)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default=str(RAW_DEFAULT))
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    build_sample(a.raw, workers=a.workers)
