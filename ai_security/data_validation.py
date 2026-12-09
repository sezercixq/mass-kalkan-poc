# -*- coding: utf-8 -*-
"""
MASS-Kalkan | ai_security/data_validation.py
Modelin önüne gelen verinin şema ve fiziksel tutarlılık kontrolü.

Model kendisine verilen CSV'ye körü körüne güvenmemeli: bozuk, eksik ya da fiziksel olarak
imkânsız veri hem yanlış alarm üretir hem de modelin "normal" referansını zehirleyebilir.
KRİTİK sorun varsa hat durur; UYARI'lar raporlanır.
"""
import numpy as np

from data_governance import telemetry_generator as gen

MAX_KWH_PER_HOUR = 25.0          # mesken için saatlik üst sınır (fiziksel olarak makul tavan)
LOSS_RATIO_RANGE = (0.98, 1.20)  # geçmişte DTR / Σ rapor oranı (teknik kayıp + ölçüm sapması)


def validate_world(world):
    """Dönüş: [(seviye, mesaj)]; seviye 'KRITIK' veya 'UYARI'."""
    issues = []
    rep, dtr = world["reported"], world["dtr"]
    meters = world["meters"]
    N, D = rep.shape[0], rep.shape[1]

    if rep.shape != (gen.N_METERS, gen.DAYS, 24):
        issues.append(("KRITIK", f"raporlanan veri boyutu beklenmedik: {rep.shape}"))
    if dtr.shape != (gen.N_DTR, gen.DAYS, 24):
        issues.append(("KRITIK", f"trafo verisi boyutu beklenmedik: {dtr.shape}"))
    for name, arr in [("raporlanan", rep), ("trafo", dtr)]:
        bad = ~np.isfinite(arr)
        if bad.any():
            issues.append(("KRITIK", f"{name} veride {int(bad.sum())} adet NaN/sonsuz değer"))
        neg = arr < 0
        if neg.any():
            issues.append(("KRITIK", f"{name} veride {int(neg.sum())} adet negatif kWh"))
    if meters.meter_id.duplicated().any():
        issues.append(("KRITIK", "yinelenen sayaç kimliği"))
    for k in ("replay", "nonce", "optical"):
        v = np.asarray(world["net"][k])
        if not np.isin(v, [0, 1]).all():
            issues.append(("KRITIK", f"OSOS logu '{k}' alanı 0/1 dışı değer içeriyor"))
    if (np.asarray(world["net"]["drift"]) < 0).any():
        issues.append(("UYARI", "negatif saat kayması değeri"))

    spikes = rep > MAX_KWH_PER_HOUR
    if spikes.any():
        issues.append(("UYARI", f"{int(np.unique(np.where(spikes)[0]).size)} sayaçta saatlik "
                                f"{MAX_KWH_PER_HOUR} kWh üstü okuma (ölçüm/enjeksiyon hatası olabilir)"))
    if N == gen.N_METERS and D == gen.DAYS and not issues:
        idx = meters.dtr_idx.values
        W = gen.HIST_DAYS
        rd = np.zeros((gen.N_DTR, W))
        np.add.at(rd, idx, rep[:, :W].sum(axis=2))
        ratio = np.median(dtr[:, :W].sum(axis=2) / np.maximum(rd, 1e-9), axis=1)
        out = (ratio < LOSS_RATIO_RANGE[0]) | (ratio > LOSS_RATIO_RANGE[1])
        if out.any():
            issues.append(("UYARI", f"{int(out.sum())} trafoda geçmiş dönem kayıp oranı makul aralık dışında "
                                    f"({LOSS_RATIO_RANGE}); trafo ölçümü ya da referans dönem şüpheli"))
        flat = (rep[:, :W].sum(axis=2).std(axis=1) == 0)
        if flat.any():
            issues.append(("UYARI", f"{int(flat.sum())} sayaçta referans dönemde hiç değişmeyen tüketim"))
    return issues


def assert_valid(world, printer=print):
    issues = validate_world(world)
    for lvl, msg in issues:
        printer(f"      [{lvl}] {msg}")
    crit = [m for lvl, m in issues if lvl == "KRITIK"]
    if crit:
        raise ValueError("Veri doğrulaması başarısız: " + "; ".join(crit))
    return issues
