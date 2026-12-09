# -*- coding: utf-8 -*-
"""
MASS-Kalkan | detection_engine/hybrid_detector.py   [Erol Ergün]
Baseline (yalnızca tüketim) vs MASS-Kalkan hibrit RandomForest; DTR-gruplu 5-katlı çapraz
doğrulama, metrikler ve outputs/kanit_grafigi.png.
(Önceki 2_engine_benchmark.py içindeki mantık AYNEN taşınmıştır.)

Çalıştırma: python -m detection_engine.hybrid_detector [--robustness]
"""
import itertools  # noqa: F401
import json
from pathlib import Path

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupKFold

from data_governance import telemetry_generator as gen
from detection_engine.feature_extractor import (  # noqa: F401  (yeniden dışa aktarım)
    BALANCE_FEATURES, CONS_FEATURES, HYBRID_FEATURES, HYBRID_NO_WEATHER_FEATURES, NET_FEATURES,
    WEATHER_FEATURES, extract_features)
from red_team import fdia_attack_simulator as sim

HERE = Path(__file__).resolve().parents[1]      # depo kökü (data/ ve outputs/ burada)


def infer_vector(r):
    """Tespit edilen vakada, kanıt izlerinden saldırı vektörünü atfeder."""
    if r["optical_fail_cnt"] >= 1 and r["zero_hour_frac"] > 0.2:
        return "OPTICAL_PORT_TAMPER"
    if r["replay_cnt"] >= 2 and r["nonce_cnt"] >= 2:
        return "OSOS_PACKET_REPLAY"
    if r["drift_days_gt120"] >= 3:
        return "TARIFF_TIME_SHIFT"
    if (r["in_best_subset"] == 1 and r["drop_ratio"] > 0.10) or (r["hr_t"] >= 4 and 0.15 <= r["hr_beta"] <= 1.2):
        return "SKTT_3000_EVASION"
    return "BILINMEYEN_FDIA"


def make_model():
    return RandomForestClassifier(n_estimators=300, min_samples_leaf=2, max_features=0.5,
                                  class_weight="balanced_subsample",
                                  random_state=gen.SEED, n_jobs=-1)


# ------------------------------------------------------------------- değerlendirme
def metrics(y, p):
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"precision": precision_score(y, p, zero_division=0),
            "recall": recall_score(y, p, zero_division=0),
            "f1": f1_score(y, p, zero_division=0),
            "fpr": fp / (fp + tn), "tp": int(tp), "fp": int(fp),
            "fn": int(fn), "tn": int(tn)}


def oof_predict(X, y, groups, n_splits=5):
    proba = np.zeros(len(y))
    for tr, te in GroupKFold(n_splits=n_splits).split(X, y, groups):
        m = make_model().fit(X.iloc[tr], y[tr])
        proba[te] = m.predict_proba(X.iloc[te])[:, 1]
    return proba


def plot_chart(res, path, cnt):
    base, hyb = res["baseline"], res["mass_kalkan"]
    labels = ["Precision", "Recall", "F1-Score", "False Positive Rate\n(düşük = iyi)"]
    keys = ["precision", "recall", "f1", "fpr"]
    b = [base[k] * 100 for k in keys]; h = [hyb[k] * 100 for k in keys]
    x = np.arange(4); w = 0.36
    plt.rcParams["font.family"] = "DejaVu Sans"
    fig, ax = plt.subplots(figsize=(12, 6.6), dpi=200, facecolor="white")
    ax.set_facecolor("white")
    c1, c2 = "#9AA5B1", "#0B6E99"
    b1 = ax.bar(x - w / 2, b, w, color=c1, label="Sadece Tüketim Analizi (Klasik)")
    b2 = ax.bar(x + w / 2, h, w, color=c2, label="MASS-Kalkan (Tüketim + Hava/Tatil + OSOS Ağ Logu Korelasyonu)")
    for bars in (b1, b2):
        for r in bars:
            ax.text(r.get_x() + r.get_width() / 2, r.get_height() + 1.2,
                    f"%{r.get_height():.1f}", ha="center", va="bottom",
                    fontsize=13, fontweight="bold", color="#1F2933")
    ax.set_xticks(x); ax.set_xticklabels(labels, fontsize=13)
    ax.set_ylim(0, 118); ax.set_yticks(range(0, 101, 20))
    ax.set_yticklabels([f"%{v}" for v in range(0, 101, 20)], fontsize=11)
    ax.yaxis.grid(True, color="#E4E7EB"); ax.set_axisbelow(True)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.legend(loc="upper center", ncol=2, frameon=False, fontsize=12, bbox_to_anchor=(0.5, 1.0))
    fig.suptitle("Smart Meters in London (800 Gerçek Sayaç + Hava Durumu & Tatil) + OSOS Korelasyonu",
                 fontsize=16, fontweight="bold", x=0.5, y=0.985)
    ax.set_title(f"FDIA tespiti  |  {cnt['attacks']} saldırı + {cnt['benign_vacation']} gerçek tatil + "
                 f"{cnt['natural_dip']} doğal düşüş + {cnt['normal']} normal  |  5-katlı DTR-gruplu çapraz doğrulama\n"
                 "Gerçek: tüketim, sıcaklık, resmî tatil  ·  Sentetik katman: saldırılar, OSOS logu, sanal trafo ölçümü",
                 fontsize=10.5, color="#52606D", pad=22)
    fig.tight_layout(rect=(0, 0, 1, 0.96))
    fig.savefig(path, facecolor="white")
    plt.close(fig)


def get_or_train_model(datadir=None, outdir=None):
    """Demo için: kayıtlı modeli yükler, yoksa veri üretip eğitir."""
    datadir = Path(datadir or HERE / "data"); outdir = Path(outdir or HERE / "outputs")
    mp = outdir / "model_hibrit.joblib"
    if mp.exists():
        from ai_security import integrity                    # ROBUST: imzası doğrulanmayan model yüklenmez
        ok, msg = integrity.verify(mp)
        if ok:
            try:
                return integrity.safe_joblib_load(mp)
            except Exception as exc:    # başka bir ortamda (sklearn/Python sürümü) üretilmiş model: yeniden eğit
                print(f"[uyarı] kayıtlı model okunamadı ({type(exc).__name__}); yeniden eğitiliyor.")
        else:
            print(f"[GÜVENLİK] Model yüklenmedi: {msg}. Model veriden yeniden eğitiliyor.")
    if not (datadir / "meters.csv").exists():
        gen.write_dataset(sim.simulate_world(), datadir)
    return train_and_save(gen.load_world(datadir), mp)


def train_and_save(world, path):
    X = extract_features(world)
    y = world["labels"].label.isin(gen.ATTACKS).astype(int).values
    bundle = {"hybrid": make_model().fit(X[HYBRID_FEATURES], y),
              "baseline": make_model().fit(X[CONS_FEATURES], y)}
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)
    from ai_security import integrity                        # ROBUST: model dosyasını imzala
    integrity.sign(path)
    return bundle


def main():
    datadir, outdir = HERE / "data", HERE / "outputs"
    outdir.mkdir(exist_ok=True)
    if not (datadir / "meters.csv").exists():
        print("Veri bulunamadı, Londra örneğinden üretiliyor...")
        gen.write_dataset(sim.simulate_world(), datadir)
    world = gen.load_world(datadir)
    lab = world["labels"]
    X = extract_features(world)
    y = lab.label.isin(gen.ATTACKS).astype(int).values
    groups = world["meters"].dtr_idx.values

    p_base = oof_predict(X[CONS_FEATURES], y, groups)
    p_hyb = oof_predict(X[HYBRID_FEATURES], y, groups)
    p_abl = oof_predict(X[HYBRID_NO_WEATHER_FEATURES], y, groups)       # ablasyon: hava/tatil özellikleri olmadan
    pred_b, pred_h = (p_base >= 0.5).astype(int), (p_hyb >= 0.5).astype(int)
    pred_a = (p_abl >= 0.5).astype(int)

    cnt = {"attacks": int(y.sum()), "benign_vacation": int((lab.label == gen.BENIGN).sum()),
           "natural_dip": int((lab.label == gen.NATURAL_DIP).sum()), "normal": int((lab.label == "NORMAL").sum())}
    res = {"baseline": metrics(y, pred_b), "mass_kalkan": metrics(y, pred_h),
           "ablation_mass_kalkan_without_weather_holiday": metrics(y, pred_a)}
    res["dataset"] = {"meters": len(y), **cnt, "cv": "GroupKFold(5) by DTR",
                      "tuketim": "GERÇEK (Smart Meters in London)", "hava_tatil": "GERÇEK (DarkSky, UK bank holidays)",
                      "saldiri_osos_dtr_olcumu": "SENTETİK katman"}
    res["per_vector_recall"] = {
        v: {"baseline": float(pred_b[lab.label == v].mean()),
            "mass_kalkan": float(pred_h[lab.label == v].mean())}
        for v in gen.ATTACKS}
    ben, dip = lab.label == gen.BENIGN, lab.label == gen.NATURAL_DIP
    res["benign_vacation_false_alarms"] = {"baseline": int(pred_b[ben].sum()),
                                           "mass_kalkan": int(pred_h[ben].sum()), "of": cnt["benign_vacation"]}
    res["natural_dip_false_alarms"] = {"baseline": int(pred_b[dip].sum()),
                                       "mass_kalkan": int(pred_h[dip].sum()), "of": cnt["natural_dip"]}
    (outdir / "metrics.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    det = pd.DataFrame({"meter_id": lab.meter_id, "gercek_etiket": lab.label, "y_true": y,
                        "p_baseline": p_base.round(4), "p_hybrid": p_hyb.round(4),
                        "pred_baseline": pred_b, "pred_hybrid": pred_h})
    det["tahmin_vektor"] = [infer_vector(X.iloc[i]) if pred_h[i] else "" for i in range(len(y))]
    det.to_csv(outdir / "detections.csv", index=False)
    X.insert(0, "meter_id", lab.meter_id.values)
    X.to_csv(outdir / "features.csv", index=False, float_format="%.5f")
    plot_chart(res, outdir / "kanit_grafigi.png", cnt)
    train_and_save(world, outdir / "model_hibrit.joblib")

    pr = lambda m: (f"P=%{m['precision']*100:5.1f}  R=%{m['recall']*100:5.1f}  "
                    f"F1=%{m['f1']*100:5.1f}  FPR=%{m['fpr']*100:4.1f}  "
                    f"(TP={m['tp']} FP={m['fp']} FN={m['fn']} TN={m['tn']})")
    print("Benchmark tamamlandı")
    print("  Baseline (sadece tüketim):", pr(res["baseline"]))
    print("  MASS-Kalkan (hibrit)     :", pr(res["mass_kalkan"]))
    print("  (ablasyon: hava/tatil yok):", pr(res["ablation_mass_kalkan_without_weather_holiday"]))
    print("  Vektör bazlı recall      :")
    for v, d in res["per_vector_recall"].items():
        print(f"    {v:22s} baseline %{d['baseline']*100:5.1f} | MASS-Kalkan %{d['mass_kalkan']*100:5.1f}")
    b = res["benign_vacation_false_alarms"]
    print(f"  Gerçek tatil yanlış alarm: baseline {b['baseline']}/{b['of']} | MASS-Kalkan {b['mass_kalkan']}/{b['of']}")
    d = res["natural_dip_false_alarms"]
    print(f"  Doğal düşüş yanlış alarm : baseline {d['baseline']}/{d['of']} | MASS-Kalkan {d['mass_kalkan']}/{d['of']}")
    print(f"  Grafik: {outdir / 'kanit_grafigi.png'}")


def robustness():
    """Farklı rastgele tohumlar ve trafo ölçüm gürültüsü için tekrar eden deney (isteğe bağlı)."""
    rows = []
    plan = [(0.010, 0.02, [2026, 11, 12, 13, 14]), (0.005, 0.02, [2026, 11]), (0.020, 0.02, [2026, 11]),
            (0.010, 0.0, [2026, 11]), (0.010, 0.05, [2026, 11]), (0.010, 0.10, [2026, 11])]
    for nz, hz, seeds in plan:
        for sd in seeds:
            w = sim.simulate_world(sd, nz, hourly_noise_sd=hz)
            X = extract_features(w)
            y = w["labels"].label.isin(gen.ATTACKS).astype(int).values
            g = w["meters"].dtr_idx.values
            ph = oof_predict(X[HYBRID_FEATURES], y, g)
            mh = metrics(y, (ph >= 0.5).astype(int))
            mb = metrics(y, (oof_predict(X[CONS_FEATURES], y, g) >= 0.5).astype(int))
            sk = (w["labels"].label.values == "SKTT_3000_EVASION")
            rows.append({"dtr_noise_sd": nz, "dtr_hourly_noise_sd": hz, "seed": sd, "sktt_recall": float((ph[sk] >= 0.5).mean()), "hybrid_f1": mh["f1"], "hybrid_fpr": mh["fpr"],
                         "baseline_f1": mb["f1"], "baseline_fpr": mb["fpr"]})
            print(rows[-1], flush=True)
    df = pd.DataFrame(rows)
    print(df.groupby(["dtr_noise_sd", "dtr_hourly_noise_sd"])[["hybrid_f1", "hybrid_fpr", "sktt_recall", "baseline_f1", "baseline_fpr"]].agg(["mean", "std"]).round(3))
    (HERE / "outputs").mkdir(exist_ok=True)
    df.to_csv(HERE / "outputs" / "robustness.csv", index=False)


if __name__ == "__main__":
    import sys
    robustness() if "--robustness" in sys.argv else main()
