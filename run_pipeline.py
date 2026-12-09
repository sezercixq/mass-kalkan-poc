#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
MASS-Kalkan | run_pipeline.py   [Onur Gülbeyoğlu]
Tek komutla tüm hat:  python run_pipeline.py [--raw C:\\london_raw] [--rebuild-sample]
 1) gerçek Londra verisi (+hava durumu, resmî tatil) -> 800 sayaç, 80 sanal trafo, OSOS logu
 2) Red Team: 4 FDIA vektörü enjeksiyonu + gerçek tatil/doğal düşüş etiketleri
 3) OSOS ağ logunu kural motoruyla analiz et
 4) AI benchmark (baseline vs hibrit; DTR-gruplu 5-katlı CV) + outputs/kanit_grafigi.png
 5) adli bilişim delil kasası: karantina, SHA-256 zinciri, doğrulama, tahrifat testi

data/london_real_sample.csv.gz varsa ham veri gerekmez; yoksa (veya --rebuild-sample ile)
ham "Smart Meters in London" klasöründen (varsayılan C:\\london_raw) üretilir.
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402

from data_governance import london_loader as ldn  # noqa: E402
from data_governance import telemetry_generator as telem  # noqa: E402
from detection_engine import hybrid_detector as det  # noqa: E402
from forensics import evidence_packager as pack, tamper_verifier as verifier  # noqa: E402
from network_security import osos_log_analyzer as osos  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

DATA, OUT = ROOT / "data", ROOT / "outputs"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default=str(ldn.RAW_DEFAULT), help="Ham Londra veri klasörü (varsayılan C:\\london_raw)")
    ap.add_argument("--rebuild-sample", action="store_true", help="Örneği ham veriden yeniden üret")
    a = ap.parse_args()
    t0 = time.time()
    OUT.mkdir(exist_ok=True)

    print("[1/5] Gerçek Londra tüketimi + hava durumu + resmî tatil + sanal trafo (DTR) + OSOS logu...")
    ldn.ensure_sample(a.raw, rebuild=a.rebuild_sample)
    meta = json.loads((DATA / "london_sample_meta.json").read_text(encoding="utf-8"))
    print(f"      Kaynak: {meta['kaynak']}")
    print(f"      {meta['sayac']} gerçek sayaç | {meta['trafo']} sanal DTR | {meta['pencere'][0]} .. {meta['pencere'][1]} "
          f"| analiz penceresi {meta['analiz_penceresi'][0]} .. {meta['analiz_penceresi'][1]}")
    print(f"      Resmî tatil günleri: {', '.join(meta['resmi_tatil_gunleri'])} | "
          f"SKTT bandında (3.000-4.286 kWh/yıl) sayaç: {meta['sktt_bandinda_sayac']} | "
          f"yıllık tüketim medyanı: {meta['yillik_tuketim_kwh_medyan']} kWh")

    print("[2/5] Red Team: 4 FDIA vektörü enjekte ediliyor; gerçek tatil/doğal düşüşler etiketleniyor...")
    world = sim.simulate_world(telem.SEED)
    telem.write_dataset(world, DATA)
    print("      " + world["labels"].label.value_counts().to_string().replace("\n", "\n      "))

    print("[3/5] OSOS ağ logu kural motoru (network_security)...")
    world = telem.load_world(DATA)                    # CSV'den okunan veri, sonraki tüm adımların girdisi
    hits = osos.analyze(world)
    summ = osos.summarize(hits, world["labels"])
    osos.write_report(summ, OUT)
    for v, rate in summ["kural_isabet_orani"].items():
        print(f"      {v:22s} kural isabeti: %{rate*100:5.1f}")
    m = summ["masum_ve_normal_yanlis_isabet"]
    print(f"      Saldırı olmayan {m['sayac']} sayaçtan kural alarmı veren: {m['en_az_bir_alarm']} "
          f"(gerçek tatil: {m['masum_tatil_alarm']}, doğal düşüş: {m['dogal_dusus_alarm']})")

    print("[4/5] AI benchmark: Model A (sadece tüketim) vs Model B (MASS-Kalkan)...")
    det.main()
    feats = pd.read_csv(OUT / "features.csv")
    agree = int(((feats.cyber_alarm_count.values > 0) == (hits.n_alarm.values > 0)).sum())
    print(f"      Kural motoru ↔ özellik çıkarımı tutarlılığı: {agree}/{len(feats)} sayaç")

    print("[5/5] Adli bilişim delil kasası...")
    d = pd.read_csv(OUT / "detections.csv").fillna("")
    records, head = pack.package_cases(world, feats, d, OUT)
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
