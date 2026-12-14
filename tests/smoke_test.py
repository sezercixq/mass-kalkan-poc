# -*- coding: utf-8 -*-
"""
MASS-Kalkan | tests/smoke_test.py
Sunumdan önce hızlı güvenlik kontrolü:  python tests/smoke_test.py
 1) Panel hatasız açılıyor mu (Streamlit AppTest, tarayıcı gerekmez)
 2) outputs/metrics.json ile README'deki ana rakamlar tutarlı mı
 3) Delil zinciri doğrulanıyor mu
 4) Hane ayrıntı penceresi: her sayaçta metin/rakam/grafik verisi tutarlı mı (800 sayaç)
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def check(ok, msg):
    print(("  OK   " if ok else "  HATA ") + msg)
    return ok


def main():
    from streamlit.testing.v1 import AppTest
    res = []
    print("[1/4] Panel açılışı")
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=180).run()
    res.append(check(not at.exception, "panel istisnasız açıldı" if not at.exception else f"istisna: {[e.value for e in at.exception][:1]}"))
    res.append(check(len(at.tabs) >= 7, f"{len(at.tabs)} sekme görünüyor"))

    print("[2/4] Metrikler ve README tutarlılığı")
    m = json.loads((ROOT / "outputs" / "metrics.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    f1 = f"%{m['mass_kalkan']['f1'] * 100:.1f}".replace(".", ",")
    res.append(check(f1 in readme, f"README'de MASS-Kalkan F1 {f1} geçiyor"))
    res.append(check(m["mass_kalkan"]["fpr"] <= m["baseline"]["fpr"], "MASS-Kalkan yanlış alarm oranı baseline'dan yüksek değil"))

    print("[3/4] Delil zinciri")
    from forensics import tamper_verifier as v
    ok, _, msg = v.verify_chain(v.load_ledger(ROOT / "outputs"))
    res.append(check(ok, f"zincir: {msg}"))

    print("[4/4] Hane ayrıntısı tutarlılığı (800 sayaç)")
    import numpy as np
    from data_governance import telemetry_generator as gen
    from detection_engine import case_view as cv, hybrid_detector as eng
    from red_team import fdia_attack_simulator as sim
    w = sim.simulate_world(seed=777)
    X = eng.extract_features(w)
    dr = w["reported"].sum(2)
    dow = np.array(__import__("pandas").date_range(gen.START, periods=gen.DAYS).dayofweek)
    W = gen.HIST_DAYS
    exp = np.zeros_like(dr)
    for k in range(7):
        exp[:, dow == k] = dr[:, :W][:, dow[:W] == k].mean(1, keepdims=True)
    labs = w["labels"].label.values
    bad = []
    for i in range(len(labs)):
        f = cv.case_facts(w, i, X.iloc[i], 1.0 if labs[i] in gen.ATTACKS else 0.0, 0.0, 0, labs[i], dr, exp, 14)
        bad += [(w["meters"].meter_id.iloc[i], q) for q in cv.consistency_problems(f, X.iloc[i])]
    res.append(check(not bad, "800 sayacın hepsinde grafik, metin ve kanıt birbiriyle tutarlı" if not bad else f"tutarsız: {bad[:3]}"))

    print("\nSONUÇ:", "HAZIR" if all(res) else "SORUN VAR")
    return 0 if all(res) else 1


if __name__ == "__main__":
    sys.exit(main())
