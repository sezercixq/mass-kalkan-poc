#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
MASS-Kalkan | run_pipeline.py   [Onur Gülbeyoğlu]
Tek komutla tüm hat:  python run_pipeline.py
 1) temiz telemetri + OSOS logu + DTR üret
 2) 4 FDIA + 1 masum anomali enjekte et, veri setini data/ altına yaz
 3) OSOS ağ logunu kural motoruyla analiz et
 4) AI benchmark (baseline vs hibrit) + outputs/kanit_grafigi.png
 5) adli bilişim delil kasası: karantina, SHA-256 zinciri, doğrulama, tahrifat testi
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from data_governance import telemetry_generator as telem  # noqa: E402
from detection_engine import hybrid_detector as det  # noqa: E402
from forensics import evidence_packager as pack, tamper_verifier as verifier  # noqa: E402
from network_security import osos_log_analyzer as osos  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

DATA, OUT = ROOT / "data", ROOT / "outputs"


def main():
    t0 = time.time()
    OUT.mkdir(exist_ok=True)

    print("[1/5] Temiz MASS telemetrisi, OSOS logu ve DTR ölçümü üretiliyor...")
    print("[2/5] Red Team: 4 FDIA vektörü + masum tatil anomalisi enjekte ediliyor...")
    world = sim.simulate_world(telem.SEED)            # temiz dünya + enjeksiyon (tek RNG akışı)
    telem.write_dataset(world, DATA)
    print(f"      Sayaç: {telem.N_METERS} | Trafo: {telem.N_DTR} | {telem.DAYS} gün | veri -> {DATA}")
    print("      " + world["labels"].label.value_counts().to_string().replace("\n", "\n      "))

    print("[3/5] OSOS ağ logu kural motoru (network_security)...")
    world = telem.load_world(DATA)                    # CSV'den okunan veri, sonraki tüm adımların girdisi
    hits = osos.analyze(world)
    summ = osos.summarize(hits, world["labels"])
    osos.write_report(summ, OUT)
    for v, rate in summ["kural_isabet_orani"].items():
        print(f"      {v:22s} kural isabeti: %{rate*100:5.1f}")
    m = summ["masum_ve_normal_yanlis_isabet"]
    print(f"      Temiz/masum {m['sayac']} sayaçtan kural alarmı veren: {m['en_az_bir_alarm']} "
          f"(masum tatil: {m['masum_tatil_alarm']})")

    print("[4/5] AI benchmark: Baseline vs MASS-Kalkan hibrit...")
    det.main()
    feats = pd.read_csv(OUT / "features.csv")
    agree = int(((feats.cyber_alarm_count.values > 0) == (hits.n_alarm.values > 0)).sum())
    print(f"      Kural motoru ↔ özellik çıkarımı tutarlılığı: {agree}/{len(feats)} sayaç")

    print("[5/5] Adli bilişim delil kasası...")
    X = feats
    d = pd.read_csv(OUT / "detections.csv").fillna("")
    records, head = pack.package_cases(world, X, d, OUT)
    ok, _, msg = verifier.verify_chain(verifier.load_ledger(OUT))
    print(f"      {len(records)} vaka karantinaya alındı ({pack.QUARANTINE})")
    print(f"      Zincir doğrulama: {'OK' if ok else 'İHLAL'} – {msg}")
    print(f"      Zincir başı hash: {head}")
    t = verifier.tamper_test(records)
    if t:
        print("      " + t)
    print(f"\nTamamlandı ({time.time()-t0:.0f} sn). Çıktılar: {OUT}")
    print("Canlı demo: streamlit run dashboard/app.py")


if __name__ == "__main__":
    main()
