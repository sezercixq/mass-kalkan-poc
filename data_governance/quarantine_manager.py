# -*- coding: utf-8 -*-
"""
MASS-Kalkan | data_governance/quarantine_manager.py   [Onur Gülbeyoğlu]
Karantina politikası: tespit edilen sayaçlar için "FATURALANDIRMA ENGELLENDİ" kaydı
ve SKTT (3.000 kWh) politika filtresi.
"""
from pathlib import Path

import pandas as pd

QUARANTINE = "FATURALANDIRMA ENGELLENDİ"


def sktt_policy_mask(base_kwh_day):
    """SKTT hedef filtresi: yıllık tüketimi limitin (3.000 kWh) hemen üstünde olan, %30
    ölçekleyince limitin altına inebilen aboneler (3.000 < yıllık < 3.000/0.7 ≈ 4.286 kWh)."""
    bk = base_kwh_day * 365
    return (bk > 3000) & (bk < 3000 / 0.70)


def quarantine_entry(rec, sha):
    return {"vaka_no": rec["vaka_no"], "sayac_seri_no": rec["sayac_seri_no"],
            "abone_turu": rec["abone_turu"], "saldiri_vektoru": rec["saldiri_vektoru"],
            "karantina_durumu": QUARANTINE, "sha256": sha}


def write_quarantine_list(entries, outdir):
    pd.DataFrame(entries).to_csv(Path(outdir) / "karantina_listesi.csv", index=False, encoding="utf-8-sig")
