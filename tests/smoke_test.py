# -*- coding: utf-8 -*-
"""
MASS-Kalkan | tests/smoke_test.py
Final öncesi otomatik kalite kapısı (model eğitmez):  python tests/smoke_test.py
 1) Panel hatasız açılıyor mu (Streamlit AppTest, tarayıcı gerekmez)
 2) Kurumsal arayüz kuralları: emoji yok, yan menü yok, açık tema
 3) outputs/*.json ana rakamları README, DEMO ve SUNUM ile tutarlı mı
 4) Yapay zeka güvenliği: girdi hash'leri, model imzası, DTR koruma çıktısı
 5) Delil zinciri doğrulanıyor ve tahrifat yakalanıyor mu
 6) Hane ayrıntı penceresi: her sayaçta metin/rakam/grafik verisi tutarlı mı (800 sayaç)
"""
import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

EMOJI = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF\ufe0f]")


def check(ok, msg):
    print(("  OK   " if ok else "  HATA ") + msg)
    return ok


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def pct(x):
    return f"%{x * 100:.1f}".replace(".", ",")


def main():
    from streamlit.testing.v1 import AppTest
    res = []
    print("[1/6] Panel açılışı")
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=180).run()
    res.append(check(not at.exception, "panel istisnasız açıldı" if not at.exception else f"istisna: {[e.value for e in at.exception][:1]}"))
    res.append(check(len(at.tabs) >= 7, f"{len(at.tabs)} sekme görünüyor"))

    print("[2/6] Kurumsal arayüz kuralları")
    for rel in ("dashboard/app.py", "DEMO.md"):
        lines = [n for n, line in enumerate(read(rel).splitlines(), 1) if EMOJI.search(line)]
        res.append(check(not lines, f"{rel}: emoji yok" if not lines else f"{rel}: emoji bulunan satırlar {lines[:5]}"))
    res.append(check("st.sidebar" not in read("dashboard/app.py"), "dashboard/app.py içinde st.sidebar geçmiyor"))
    theme = tomllib.loads(read(".streamlit/config.toml")).get("theme", {})
    res.append(check(theme.get("base") == "light", ".streamlit/config.toml: base = light"))

    print("[3/6] Metrik ve doküman tutarlılığı")
    m = json.loads(read("outputs/metrics.json"))
    r = json.loads(read("outputs/robust_metrics.json"))
    figures = {"baseline F1": pct(m["baseline"]["f1"]),
               "MASS-Kalkan F1": pct(m["mass_kalkan"]["f1"]),
               "ROBUST F1": pct(r["model_B_arti_kural_fizik"]["f1"])}
    for rel in ("README.md", "DEMO.md", "docs/SUNUM.md"):
        text = read(rel)
        missing = [f"{k} {v}" for k, v in figures.items() if v not in text]
        res.append(check(not missing, f"{rel}: {', '.join(figures.values())} geçiyor" if not missing else f"{rel}: eksik {missing}"))
    res.append(check(m["mass_kalkan"]["fpr"] <= m["baseline"]["fpr"], "MASS-Kalkan yanlış alarm oranı baseline'dan yüksek değil"))

    print("[4/6] Yapay zeka güvenliği")
    from ai_security import integrity
    inputs = integrity.verify_trusted_inputs()
    bad_inputs = [(rel, msg) for rel, ok, msg in inputs if not ok]
    # boş liste = güvenilir hash dosyası yok; bu da hata sayılır
    res.append(check(bool(inputs) and not bad_inputs,
                     f"{len(inputs)} güvenilir girdi doğrulandı" if inputs and not bad_inputs else f"girdi doğrulaması başarısız: {bad_inputs or 'kayıtlı hash yok'}"))
    ok, msg = integrity.verify(ROOT / "outputs" / "model_hibrit.joblib")
    res.append(check(ok, f"model imzası: {msg}"))
    guard = ROOT / "outputs" / "dtr_guard.csv"
    rows = len(guard.read_text(encoding="utf-8").strip().splitlines()) - 1 if guard.exists() else 0
    res.append(check(rows > 0, f"outputs/dtr_guard.csv: {max(rows, 0)} veri satırı"))

    print("[5/6] Delil zinciri ve tahrifat testi")
    from forensics import tamper_verifier as v
    ledger = v.load_ledger(ROOT / "outputs")
    ok, _, msg = v.verify_chain(ledger)
    res.append(check(bool(ledger) and ok, f"zincir: {msg}"))
    tamper = v.tamper_test(ledger) or "Tahrifat testi çalışmadı: en az 3 delil kaydı gerekli"
    res.append(check("YAKALANDI" in tamper, tamper))

    print("[6/6] Hane ayrıntısı tutarlılığı (800 sayaç)")
    import numpy as np
    import pandas as pd
    from data_governance import telemetry_generator as gen
    from detection_engine import case_view as cv, hybrid_detector as eng
    from red_team import fdia_attack_simulator as sim
    w = sim.simulate_world(seed=777)
    X = eng.extract_features(w)
    dr = w["reported"].sum(2)
    dow = np.array(pd.date_range(gen.START, periods=gen.DAYS).day_of_week)
    W = gen.HIST_DAYS
    exp = np.zeros_like(dr)
    for k in range(7):
        exp[:, dow == k] = dr[:, :W][:, dow[:W] == k].mean(1, keepdims=True)
    labs = w["labels"].label.values
    bad = []
    for i in range(len(labs)):
        f = cv.case_facts(w, i, X.iloc[i], 1.0 if labs[i] in gen.ATTACKS else 0.0, 0.0, 0, labs[i], dr, exp, 14)
        bad += [(w["meters"].meter_id.iloc[i], q) for q in cv.consistency_problems(f, X.iloc[i])]
    res.append(check(len(labs) == 800 and not bad,
                     "800 sayacın hepsinde grafik, metin ve kanıt birbiriyle tutarlı" if len(labs) == 800 and not bad else f"{len(labs)} sayaç, tutarsız: {bad[:3]}"))

    print("\nSONUÇ:", "HAZIR" if all(res) else "SORUN VAR")
    return 0 if all(res) else 1


if __name__ == "__main__":
    sys.exit(main())
