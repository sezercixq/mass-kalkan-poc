# -*- coding: utf-8 -*-
"""
MASS-Kalkan | tests/smoke_test.py
Sunumdan önce hızlı güvenlik kontrolü:  python tests/smoke_test.py
 1) Panel hatasız açılıyor mu (Streamlit AppTest, tarayıcı gerekmez)
 2) outputs/metrics.json ile README'deki ana rakamlar tutarlı mı
 3) Delil zinciri doğrulanıyor mu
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
    print("[1/3] Panel açılışı")
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=180).run()
    res.append(check(not at.exception, "panel istisnasız açıldı" if not at.exception else f"istisna: {[e.value for e in at.exception][:1]}"))
    res.append(check(len(at.tabs) >= 7, f"{len(at.tabs)} sekme görünüyor"))

    print("[2/3] Metrikler ve README tutarlılığı")
    m = json.loads((ROOT / "outputs" / "metrics.json").read_text(encoding="utf-8"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    f1 = f"%{m['mass_kalkan']['f1'] * 100:.1f}".replace(".", ",")
    res.append(check(f1 in readme, f"README'de MASS-Kalkan F1 {f1} geçiyor"))
    res.append(check(m["mass_kalkan"]["fpr"] <= m["baseline"]["fpr"], "MASS-Kalkan yanlış alarm oranı baseline'dan yüksek değil"))

    print("[3/3] Delil zinciri")
    from forensics import tamper_verifier as v
    ok, _, msg = v.verify_chain(v.load_ledger(ROOT / "outputs"))
    res.append(check(ok, f"zincir: {msg}"))

    print("\nSONUÇ:", "HAZIR" if all(res) else "SORUN VAR")
    return 0 if all(res) else 1


if __name__ == "__main__":
    sys.exit(main())
