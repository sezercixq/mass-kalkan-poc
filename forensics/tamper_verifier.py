# -*- coding: utf-8 -*-
"""
MASS-Kalkan | forensics/tamper_verifier.py   [Ahmet Faruk Sezer]
Hash zincirinin doğrulanması ve tahrifat (+50 kWh) testi.

Çalıştırma: python -m forensics.tamper_verifier        (mevcut zinciri doğrula)
"""
import copy
import json
import sys
from pathlib import Path

from forensics.evidence_packager import GENESIS, canonical, sha256_hex

OUTDIR = Path(__file__).resolve().parents[1] / "outputs"


def verify_chain(records):
    """(ok, bozuk_indeks, mesaj). Her kaydın imzasını ve zincir bağını doğrular."""
    prev = GENESIS
    for i, r in enumerate(records):
        core = {k: v for k, v in r.items() if k != "butunluk_imzasi_sha256"}
        if r.get("onceki_kayit_hash") != prev:
            return False, i, f"{r.get('vaka_no')}: zincir bağı kopuk (önceki hash uyuşmuyor)"
        if sha256_hex(canonical(core)) != r.get("butunluk_imzasi_sha256"):
            return False, i, f"{r.get('vaka_no')}: içerik değiştirilmiş (SHA-256 uyuşmuyor)"
        prev = r["butunluk_imzasi_sha256"]
    return True, -1, f"{len(records)} kayıt doğrulandı, zincir bütün"


def load_ledger(outdir=OUTDIR):
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(Path(outdir).glob("adli_delil_VAKA_*.json"))]


def tamper_test(records):
    """Ortadaki bir kayda +50 kWh yazıp (bellekte) zincirin bunu yakaladığını gösterir."""
    if len(records) < 3:
        return None
    tampered = copy.deepcopy(records)
    k = len(records) // 2
    tampered[k]["fiziksel_kanit"]["enjekte_edilen_raporlanan_kwh"] += 50.0
    ok, bad, msg = verify_chain(tampered)
    return (f"Tahrifat testi (VAKA_{k+1:04d} içinde +50 kWh değişikliği) → "
            f"{'KAÇIRILDI!' if ok else 'YAKALANDI'}: {msg}")


def main():
    ok, _, msg = verify_chain(load_ledger())
    print(("[OK] " if ok else "[İHLAL] ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
