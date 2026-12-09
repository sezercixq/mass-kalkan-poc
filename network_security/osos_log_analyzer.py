# -*- coding: utf-8 -*-
"""
MASS-Kalkan | network_security/osos_log_analyzer.py   [Ümmühan Çapa]
OSOS ağ logu kural motoru: replay/nonce, optik port yetkisiz erişim ve saat kayması
kurallarını protocol_rules.json eşikleriyle değerlendirir.

Bu modül makine öğrenmesinden BAĞIMSIZ, açıklanabilir bir kural katmanıdır.
Özellik çıkarımıyla (cyber_alarm_count) tutarlılığı run_pipeline.py'de çapraz kontrol edilir.
"""
import json
from pathlib import Path

import numpy as np
import pandas as pd

from data_governance import telemetry_generator as gen

RULES_PATH = Path(__file__).resolve().parent / "protocol_rules.json"


def load_rules(path=RULES_PATH):
    return json.loads(Path(path).read_text(encoding="utf-8"))["kurallar"]


def analyze(world, rules=None):
    """Her sayaç için analiz penceresinde kural isabetleri (DataFrame)."""
    rules = rules or load_rules()
    W = gen.HIST_DAYS
    net, rep = world["net"], world["reported"]
    N = rep.shape[0]
    zero_frac = (rep[:, W:, :] == 0).reshape(N, -1).mean(1)
    r1, r2, r3 = rules["REPLAY_NONCE"], rules["OPTICAL_PORT_AUTH"], rules["CLOCK_DRIFT"]
    df = pd.DataFrame({"meter_id": world["meters"].meter_id.values})
    df["hit_replay_nonce"] = ((net["replay"][:, W:].sum(1) >= r1["min_replay_gun"])
                              & (net["nonce"][:, W:].sum(1) >= r1["min_nonce_gun"])).astype(int)
    df["hit_optical_port"] = ((net["optical"][:, W:].sum(1) >= r2["min_auth_fail"])
                              & (zero_frac > r2["min_sifir_saat_orani"])).astype(int)
    df["hit_clock_drift"] = ((net["drift"][:, W:] > r3["esik_sn"]).sum(1) >= r3["min_gun"]).astype(int)
    df["n_alarm"] = df[["hit_replay_nonce", "hit_optical_port", "hit_clock_drift"]].sum(1)
    return df


def summarize(df, labels):
    """Kural isabetlerini laboratuvar etiketleriyle karşılaştırır (vektör bazlı)."""
    lab = labels.label.values
    hit = {"OSOS_PACKET_REPLAY": "hit_replay_nonce", "OPTICAL_PORT_TAMPER": "hit_optical_port",
           "TARIFF_TIME_SHIFT": "hit_clock_drift"}
    out = {"kural_isabet_orani": {}, "masum_ve_normal_yanlis_isabet": {}}
    for v, col in hit.items():
        out["kural_isabet_orani"][v] = float(df[col][lab == v].mean())
    clean = ~pd.Series(lab).isin(gen.ATTACKS).values
    out["masum_ve_normal_yanlis_isabet"] = {
        "sayac": int(clean.sum()), "en_az_bir_alarm": int((df.n_alarm[clean] > 0).sum()),
        "masum_tatil_alarm": int((df.n_alarm[lab == gen.BENIGN] > 0).sum()),
        "dogal_dusus_alarm": int((df.n_alarm[lab == gen.NATURAL_DIP] > 0).sum())}
    out["sktt_vektoru_not"] = "SKTT_3000_EVASION ağ izi bırakmaz; yalnızca tüketim + trafo enerji dengesiyle yakalanır."
    return out


def write_report(summary, outdir):
    p = Path(outdir) / "ag_log_analizi.json"
    p.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return p
