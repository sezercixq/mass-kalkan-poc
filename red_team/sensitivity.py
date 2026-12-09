# -*- coding: utf-8 -*-
"""
MASS-Kalkan | red_team/sensitivity.py  -  "En az ne kadarını yakalıyoruz?" duyarlılık eğrisi
Gerçek Londra evlerinin raporu, analiz penceresi boyunca %5 ... %40 aşağı ölçeklenir (SKTT tarzı).
Her seviyede, her trafodan bir sayaç (80 sayaç x 2 tekrar) saldırıya uğratılır; yakalama oranı ölçülür.

Dürüst not: model yalnızca %25-35 ölçeklemeyi saldırı olarak görmüştür; ayrıca burada test edilen sayaçlar
eğitimde NORMAL örnek olarak bulunduğundan sonuç, görülmemiş sayaçlara göre temkinli (düşük) kalabilir.
Çalıştırma:  python -m red_team.sensitivity     ->  outputs/sensitivity_curve.json
"""
import json
from pathlib import Path

import numpy as np

from data_governance import telemetry_generator as gen
from detection_engine import hybrid_detector as eng
from red_team import fdia_attack_simulator as sim

OUT = Path(__file__).resolve().parents[1] / "outputs"
LEVELS = [0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40]


def compute(models=None, clean=None, levels=LEVELS, reps=2, seed=2026, progress=None):
    models = models or eng.get_or_train_model()
    clean = clean or gen.make_london_world(seed=777)
    W = gen.HIST_DAYS
    vac, dip = sim.natural_behavior_labels(clean)
    m = clean["meters"]
    ok = ~(vac | dip)
    rng = np.random.default_rng(seed)
    picks = []
    for _ in range(reps):
        p = [int(rng.choice(np.where((m.dtr_idx.values == g) & ok)[0])) for g in range(gen.N_DTR)]
        picks.append(p)
    rows = []
    for n, s in enumerate(levels):
        hit_h = hit_b = tot = 0
        fp = fn_tot = 0
        for p in picks:
            w = gen.copy_world(clean)
            for i in p:
                w["reported"][i, W:, :] = w["true"][i, W:, :] * (1 - s)
            X = eng.extract_features(w)
            ph = models["hybrid"].predict_proba(X[eng.HYBRID_FEATURES])[:, 1]
            pb = models["baseline"].predict_proba(X[eng.CONS_FEATURES])[:, 1]
            hit_h += int((ph[p] >= .5).sum())
            hit_b += int((pb[p] >= .5).sum())
            tot += len(p)
            rest = np.setdiff1d(np.where(ok)[0], p)
            fp += int((ph[rest] >= .5).sum()); fn_tot += len(rest)
        rows.append({"olcekleme": s, "hibrit": hit_h / tot, "klasik": hit_b / tot, "n": tot, "hibrit_fpr": fp / fn_tot})
        if progress:
            progress((n + 1) / len(levels))
    return {"aciklama": "Raporun analiz penceresi boyunca %s kadar aşağı ölçeklenmesi; yakalama oranı (olasılık>=0.5)",
            "seviyeler": rows}


if __name__ == "__main__":
    res = compute()
    (OUT / "sensitivity_curve.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    for r in res["seviyeler"]:
        print(f"%{r['olcekleme']*100:>3.0f}  hibrit {r['hibrit']*100:5.1f}  klasik {r['klasik']*100:5.1f}  (n={r['n']}, hibrit FPR {r['hibrit_fpr']*100:.1f}%)")
