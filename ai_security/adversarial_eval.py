# -*- coding: utf-8 -*-
"""
MASS-Kalkan | ai_security/adversarial_eval.py
Yapay zekâ katmanının DAYANIKLILIK (robustness) değerlendirmesi. Dört deney:

 1) Fizik koruması (çoklu tohum): Model B tek başına vs Model B + trafo enerji dengesi koruması.
 2) Uyarlanabilir saldırgan: eşikleri bilen saldırgan varyantları (yumuşak SKTT, kademeli SKTT,
    sıfır yerine %3 raporlama, log izi bırakmayan optik port, eşik altı saat kayması, bayraksız
    replay, aynı trafoda iş birliği). Eğitim standart saldırılarla, test bu varyantlarla.
 3) Saldırgan örnekleriyle eğitim (adversarial training): eğitime FARKLI bir dünyadaki
    uyarlanabilir varyantlar eklenir; test dünyası ve trafoları eğitimde hiç görülmez.
 4) Bir saldırı türünü dışarıda bırakma (leave-one-attack-out): model 3 vektörle eğitilir,
    4. vektörü hiç görmeden yakalayabiliyor mu?

Sızıntıya karşı: tüm deneylerde bölme TRAFO (DTR) bazlıdır; test trafosundaki hiçbir hane
(hiçbir dünyada) eğitimde yer almaz.

Çalıştırma: python -m ai_security.adversarial_eval            (~3-5 dk)
Çıktı     : outputs/ai_security_report.json
"""
import json
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupKFold

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ai_security import physics_guard as pg  # noqa: E402
from data_governance import telemetry_generator as gen  # noqa: E402
from detection_engine import hybrid_detector as det  # noqa: E402
from detection_engine.feature_extractor import HYBRID_FEATURES, extract_features  # noqa: E402
from network_security import osos_log_analyzer as osos  # noqa: E402
from red_team import fdia_attack_simulator as sim  # noqa: E402

OUT = ROOT / "outputs"
W, D = gen.HIST_DAYS, gen.DAYS


# ------------------------------------------------------------ uyarlanabilir saldırgan varyantları
def _sktt_soft(w, i, rng):
    w["reported"][i, W:] = w["true"][i, W:] * rng.uniform(0.82, 0.88)


def _sktt_ramp(w, i, rng):
    # referans dönemi zehirleyen kademeli kısma: pencereden 45 gün önce %0 -> pencere başında %30
    for d in range(W - 45, D):
        w["reported"][i, d] = w["true"][i, d] * (1 - 0.30 * min(1.0, (d - (W - 45)) / 45))


def _optical_low(w, i, rng):
    s = W + int(rng.integers(0, 9))
    w["reported"][i, s:] = w["true"][i, s:] * 0.03
    w["net"]["optical"][i, s] = 1


def _optical_nolog(w, i, rng):
    s = W + int(rng.integers(0, 9))
    w["reported"][i, s:] = 0.0                      # çalıntı yetkiyle: port hatası logu yok


def _tariff_lowdrift(w, i, rng):
    s = W + int(rng.integers(0, 4))
    for d in range(s, D):
        moved = w["reported"][i, d, gen.PEAK_H].sum() * 0.85
        w["reported"][i, d, gen.PEAK_H] *= 0.15
        w["reported"][i, d, gen.NIGHT_H] += moved / 6.0
        w["net"]["drift"][i, d] = rng.uniform(90, 115)   # eşiğin (120 sn) hemen altı


def _replay_noflag(w, i, rng):
    s = W + int(rng.integers(1, 8))
    lows = np.argsort(w["true"][i, :W].sum(axis=1))[:7]
    for k, d in enumerate(range(s, D)):
        w["reported"][i, d] = w["true"][i, lows[k % 7]]  # geçerli sayaçla: bayrak yok


ADAPTIVE = {"ADV_SKTT_SOFT": _sktt_soft, "ADV_SKTT_RAMP": _sktt_ramp, "ADV_OPTICAL_LOW": _optical_low,
            "ADV_OPTICAL_NOLOG": _optical_nolog, "ADV_TARIFF_LOWDRIFT": _tariff_lowdrift,
            "ADV_REPLAY_NOFLAG": _replay_noflag}
COLLUSION = "ADV_COLLUSION_4x15"
ADV_LABELS = list(ADAPTIVE) + [COLLUSION]
PER_VARIANT, COLLUSION_DTRS, COLLUSION_K = 10, 5, 4


def adaptive_world(seed):
    """Gerçek Londra dünyası + gerçek masum etiketler + uyarlanabilir saldırgan varyantları.
    Tekil varyantlarda her trafoda en çok 1 saldırgan; iş birliğinde trafo başına 4 saldırgan."""
    w = gen.make_london_world(seed)
    rng = np.random.default_rng(seed + 7)
    vac, dip = sim.natural_behavior_labels(w)
    w["labels"].loc[vac, "label"] = gen.BENIGN
    w["labels"].loc[dip, "label"] = gen.NATURAL_DIP
    idx = w["meters"].dtr_idx.values
    eligible = ~(vac | dip)
    dtrs = list(rng.permutation(gen.N_DTR))
    for _ in range(COLLUSION_DTRS):                           # iş birliği: yeterli aktif hanesi olan trafolar
        for k, g in enumerate(dtrs):
            mem = np.where((idx == g) & eligible)[0]
            if len(mem) >= COLLUSION_K:
                for i in rng.choice(mem, COLLUSION_K, replace=False):
                    _sktt_soft(w, int(i), rng)
                    w["labels"].loc[int(i), ["label", "attack_start_day"]] = [COLLUSION, W]
                dtrs.pop(k)
                break
    for name, fn in ADAPTIVE.items():
        n = 0
        while n < PER_VARIANT and dtrs:
            g = dtrs.pop(0)
            mem = np.where((idx == g) & eligible)[0]
            if len(mem) == 0:
                continue
            i = int(rng.choice(mem))
            fn(w, i, rng)
            w["labels"].loc[i, ["label", "attack_start_day"]] = [name, W]
            n += 1
    return w


# ------------------------------------------------------------ yardımcılar
def _y(labels):
    return (~labels.isin(["NORMAL", gen.BENIGN, gen.NATURAL_DIP])).astype(int).values


def fuse(world, model_flags):
    """Derinlemesine savunma füzyonu: model OR kural motoru (bağımsız log imzası) OR fizik koruması.
    Dönüş: (nihai karar, katman bazında bayraklar)."""
    rules = osos.analyze(world).n_alarm.values > 0
    first = np.asarray(model_flags, bool) | rules
    final, t = _guard_flags(world, first)
    return final, {"model": np.asarray(model_flags, bool), "kural": rules, "fizik": final & ~first}, t


def _guard_flags(world, flagged):
    """Fizik koruması: 'açıklanamayan kayıp' alarmı veren her trafoda, işaretlenmemiş sayaçlar
    arasında ziyaret önceliği en yüksek olanı saha denetimine ekler."""
    t = pg.dtr_guard(world, flagged)
    pr = pg.visit_priority(world, flagged)
    idx = world["meters"].dtr_idx.values
    extra = np.zeros(len(flagged), bool)
    for g in t.dtr_idx[t.unexplained_loss_alarm]:
        cand = [j for j in np.where(idx == g)[0] if not flagged[j]]
        if cand:
            extra[max(cand, key=lambda j: pr[j])] = True
    return np.asarray(flagged, bool) | extra, t


def _m(y, p):
    m = det.metrics(y, np.asarray(p).astype(int))
    return {k: (round(float(v), 4) if isinstance(v, float) else int(v)) for k, v in m.items()}


def _cross_world(train_sets, test, n_splits=5):
    """DTR bazlı bölme: test trafolarının haneleri hiçbir eğitim dünyasında yer almaz."""
    Xt, yt, gt = test
    proba = np.zeros(len(yt))
    for tr_g, te_g in GroupKFold(n_splits).split(Xt, yt, gt):
        test_dtrs = set(gt[te_g])
        Xs, ys = [], []
        for X, y, g in train_sets:
            keep = ~np.isin(g, list(test_dtrs))
            Xs.append(X[keep]); ys.append(y[keep])
        model = det.make_model().fit(pd.concat(Xs), np.concatenate(ys))
        proba[te_g] = model.predict_proba(Xt.iloc[te_g])[:, 1]
    return proba


# ------------------------------------------------------------ deneyler
def exp_physics_guard(seeds=(2026, 11, 12, 13, 14)):
    rows = []
    for sd in seeds:
        w = sim.simulate_world(sd)
        X = extract_features(w)[HYBRID_FEATURES]
        y, g = _y(w["labels"].label), w["meters"].dtr_idx.values
        p = det.oof_predict(X, y, g) >= 0.5
        final, _, _ = fuse(w, p)
        lab = w["labels"].label.values
        rows.append({"seed": sd, "B": _m(y, p), "B_plus_kural_fizik": _m(y, final),
                     "sktt_recall_B": float(p[lab == "SKTT_3000_EVASION"].mean()),
                     "sktt_recall_B_plus_kural_fizik": float(final[lab == "SKTT_3000_EVASION"].mean())})
        print(f"  tohum {sd}: F1 {rows[-1]['B']['f1']:.3f} -> {rows[-1]['B_plus_kural_fizik']['f1']:.3f} | "
              f"FPR {rows[-1]['B']['fpr']:.4f} -> {rows[-1]['B_plus_kural_fizik']['fpr']:.4f} | "
              f"SKTT {rows[-1]['sktt_recall_B']:.2f} -> {rows[-1]['sktt_recall_B_plus_kural_fizik']:.2f}", flush=True)
    return rows


def _pack(world):
    X = extract_features(world)[HYBRID_FEATURES]
    return X, _y(world["labels"].label), world["meters"].dtr_idx.values


def exp_adaptive(train_seed=2026, aug_seed=31, test_seed=777):
    std = _pack(sim.simulate_world(train_seed))
    aug_w = adaptive_world(aug_seed)
    aug = _pack(aug_w)
    test_w = adaptive_world(test_seed)
    test = _pack(test_w)
    lab = test_w["labels"].label.values
    clean = ~np.isin(lab, ADV_LABELS)
    out = {}
    for name, train_sets in [("standart_egitim", [std]), ("saldirgan_ornekli_egitim", [std, aug])]:
        p = _cross_world(train_sets, test) >= 0.5
        final, layers, t = fuse(test_w, p)
        idx = test_w["meters"].dtr_idx.values
        atk_dtr = np.zeros(gen.N_DTR, bool)
        atk_dtr[np.unique(idx[~clean])] = True
        missed_dtr = np.zeros(gen.N_DTR, bool)
        missed_dtr[np.unique(idx[(~clean) & ~(layers["model"] | layers["kural"])])] = True
        alarm = t.unexplained_loss_alarm.values
        out[name] = {
            "recall_model": {v: float(p[lab == v].mean()) for v in ADV_LABELS},
            "recall_model_plus_kural_fizik": {v: float(final[lab == v].mean()) for v in ADV_LABELS},
            "toplam_recall_model": float(p[~clean].mean()),
            "toplam_recall_model_plus_kural_fizik": float(final[~clean].mean()),
            "fpr_model": float(p[clean].mean()), "fpr_model_plus_kural_fizik": float(final[clean].mean()),
            "trafo_duzeyi": {"kacirilan_saldirgan_iceren_trafo": int(missed_dtr.sum()),
                             "bunlardan_aciklanamayan_kayip_alarmi_veren": int((alarm & missed_dtr).sum()),
                             "saldirgan_icermeyen_trafo": int((~atk_dtr).sum()),
                             "bunlardan_yanlis_alarm": int((alarm & ~atk_dtr).sum())},
        }
        print(f"  {name}: uyarlanabilir saldırgan recall model %{out[name]['toplam_recall_model']*100:.1f} | "
              f"model+kural+fizik %{out[name]['toplam_recall_model_plus_kural_fizik']*100:.1f} | "
              f"FPR %{out[name]['fpr_model']*100:.2f} -> %{out[name]['fpr_model_plus_kural_fizik']*100:.2f}", flush=True)
        td = out[name]["trafo_duzeyi"]
        print(f"     trafo düzeyi: kaçırılan saldırganlı {td['kacirilan_saldirgan_iceren_trafo']} trafonun "
              f"{td['bunlardan_aciklanamayan_kayip_alarmi_veren']}'i alarm verdi; saldırgansız "
              f"{td['saldirgan_icermeyen_trafo']} trafoda yanlış alarm: {td['bunlardan_yanlis_alarm']}", flush=True)
    # saldırgan örnekli eğitim standart saldırılarda geriletiyor mu? (standart dünya OOF, eğitime aug eklenerek)
    Xs, ys, gs = std
    proba = np.zeros(len(ys))
    for tr, te in GroupKFold(5).split(Xs, ys, gs):
        te_d = set(gs[te])
        keep = ~np.isin(aug[2], list(te_d))
        model = det.make_model().fit(pd.concat([Xs.iloc[tr], aug[0][keep]]),
                                     np.concatenate([ys[tr], aug[1][keep]]))
        proba[te] = model.predict_proba(Xs.iloc[te])[:, 1]
    out["saldirgan_ornekli_egitim_standart_dunyada"] = _m(ys, proba >= 0.5)
    print(f"  saldırgan örnekli eğitim, standart dünyada: F1 {out['saldirgan_ornekli_egitim_standart_dunyada']['f1']:.3f} "
          f"FPR {out['saldirgan_ornekli_egitim_standart_dunyada']['fpr']:.4f}", flush=True)
    return out


def exp_leave_one_attack_out(seed=2026):
    w = sim.simulate_world(seed)
    X, y, g = _pack(w)
    lab = w["labels"].label.values
    res = {}
    for v in gen.ATTACKS:
        proba = np.zeros(len(y))
        for tr, te in GroupKFold(5).split(X, y, g):
            tr = tr[lab[tr] != v]                              # v vektörü eğitimde HİÇ yok
            proba[te] = det.make_model().fit(X.iloc[tr], y[tr]).predict_proba(X.iloc[te])[:, 1]
        p = proba >= 0.5
        final, _, _ = fuse(w, p)
        res[v] = {"recall_model": float(p[lab == v].mean()), "recall_model_plus_kural_fizik": float(final[lab == v].mean())}
        print(f"  {v:22s} hiç görülmeden: model %{res[v]['recall_model']*100:.0f} | model+kural+fizik %{res[v]['recall_model_plus_kural_fizik']*100:.0f}", flush=True)
    return res


def main():
    t0 = time.time()
    OUT.mkdir(exist_ok=True)
    print("[ROBUST 1/3] Fizik koruması, 5 tohum (Model B vs B + trafo enerji dengesi)...")
    guard = exp_physics_guard()
    print("[ROBUST 2/3] Uyarlanabilir saldırgan ve saldırgan örnekli eğitim...")
    adv = exp_adaptive()
    print("[ROBUST 3/3] Bir saldırı türünü dışarıda bırakma (leave-one-attack-out)...")
    loao = exp_leave_one_attack_out()
    f1b = [r["B"]["f1"] for r in guard]; f1g = [r["B_plus_kural_fizik"]["f1"] for r in guard]
    report = {
        "aciklama": "MASS-Kalkan yapay zekâ dayanıklılık raporu (ai_security/adversarial_eval.py)",
        "fizik_korumasi_esikleri": {"GAP_Z": pg.GAP_Z, "RESID_Z": pg.RESID_Z},
        "fizik_korumasi_coklu_tohum": guard,
        "ozet": {"F1_B_ort": round(float(np.mean(f1b)), 4), "F1_B_arti_fizik_ort": round(float(np.mean(f1g)), 4),
                 "SKTT_recall_B_ort": round(float(np.mean([r["sktt_recall_B"] for r in guard])), 4),
                 "SKTT_recall_B_arti_fizik_ort": round(float(np.mean([r["sktt_recall_B_plus_kural_fizik"] for r in guard])), 4),
                 "FPR_B_ort": round(float(np.mean([r["B"]["fpr"] for r in guard])), 4),
                 "FPR_B_arti_fizik_ort": round(float(np.mean([r["B_plus_kural_fizik"]["fpr"] for r in guard])), 4)},
        "uyarlanabilir_saldirgan": adv,
        "bir_saldiriyi_disarida_birakma": loao,
        "sure_sn": round(time.time() - t0, 1),
    }
    (OUT / "ai_security_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Rapor: {OUT / 'ai_security_report.json'} ({report['sure_sn']:.0f} sn)")
    return report


if __name__ == "__main__":
    main()
