"""outputs/metrics.json ve robust_metrics.json'dan sunum grafiklerini yeniden üretir (ham Londra verisi gerekmez).
Kullanım: python -m detection_engine.make_charts"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from detection_engine.hybrid_detector import plot_chart

OUT = Path(__file__).resolve().parents[1] / "outputs"
VEC = [("SKTT_3000_EVASION", "SKTT 3.000 kWh\nlimit kaçırma"), ("OSOS_PACKET_REPLAY", "OSOS paket\ntekrarı"),
       ("OPTICAL_PORT_TAMPER", "Optik / RS-485\nport müdahalesi"), ("TARIFF_TIME_SHIFT", "Tarife saati\nkaydırma")]


def robust_chart(m, r, path):
    A, B, R = m["baseline"], m["mass_kalkan"], r["model_B_arti_kural_fizik"]
    plt.rcParams["font.family"] = "DejaVu Sans"
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(15, 6.4), dpi=200, facecolor="white", gridspec_kw={"width_ratios": [1.15, 1]})
    cols = ["#9AA5B1", "#0B6E99", "#0F172A"]
    names = ["Sadece Tüketim", "MASS-Kalkan Hibrit", "ROBUST (model + kural + fizik)"]
    keys, lab = ["precision", "recall", "f1", "fpr"], ["Precision", "Recall", "F1", "Yanlış alarm\n(FPR, düşük = iyi)"]
    x, w = np.arange(4), 0.27
    for j, (mm, c, n) in enumerate(zip((A, B, R), cols, names)):
        v = [mm[k] * 100 for k in keys]
        bars = a1.bar(x + (j - 1) * w, v, w, color=c, label=n)
        for b_ in bars:
            a1.text(b_.get_x() + b_.get_width() / 2, b_.get_height() + 1.5, f"{b_.get_height():.1f}", ha="center", fontsize=9, fontweight="bold", rotation=90 if False else 0)
    a1.set_xticks(x); a1.set_xticklabels(lab, fontsize=11); a1.set_ylim(0, 135)
    a1.set_title("Genel başarı (5 katlı DTR-gruplu çapraz doğrulama)", fontsize=12, color="#52606D")
    a1.legend(loc="upper center", ncol=3, frameon=False, fontsize=9.5, bbox_to_anchor=(0.5, 1.0), columnspacing=1.2, handlelength=1.2)
    pv = m["per_vector_recall"]
    x2, w2 = np.arange(len(VEC)), 0.36
    for j, (k, c, n) in enumerate((("baseline", cols[0], names[0]), ("mass_kalkan", cols[1], names[1]))):
        v = [pv[v_][k] * 100 for v_, _ in VEC]
        bars = a2.bar(x2 + (j - .5) * w2, v, w2, color=c, label=n)
        for b_ in bars:
            a2.text(b_.get_x() + b_.get_width() / 2, b_.get_height() + 1, f"%{b_.get_height():.0f}", ha="center", fontsize=10, fontweight="bold")
    a2.set_xticks(x2); a2.set_xticklabels([n for _, n in VEC], fontsize=10); a2.set_ylim(0, 118)
    a2.set_title("Saldırı türüne göre yakalama oranı (recall)", fontsize=12, color="#52606D")
    for ax in (a1, a2):
        ax.set_yticks(range(0, 101, 20)); ax.set_yticklabels([f"%{v}" for v in range(0, 101, 20)])
        ax.yaxis.grid(True, color="#E4E7EB"); ax.set_axisbelow(True)
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
    s = r["SKTT_recall"]
    fig.suptitle("MASS-Kalkan: sadece tüketim analizi ile hibrit ve ROBUST katmanı", fontsize=16, fontweight="bold", y=0.99)
    fig.text(0.5, 0.012, f"SKTT recall: hibrit %{s['model_B']*100:.0f} → ROBUST %{s['model_B_arti_kural_fizik']*100:.0f}. "
             "Gerçek: tüketim, sıcaklık, resmî tatil. Sentetik: saldırılar, OSOS logu, trafo ölçümü. Skorlar PoC verisinde çapraz doğrulamayla.",
             ha="center", fontsize=9.5, color="#52606D")
    fig.tight_layout(rect=(0, 0.04, 1, 0.95))
    fig.savefig(path, facecolor="white"); plt.close(fig)


if __name__ == "__main__":
    m = json.loads((OUT / "metrics.json").read_text(encoding="utf-8"))
    r = json.loads((OUT / "robust_metrics.json").read_text(encoding="utf-8"))
    plot_chart(m, OUT / "kanit_grafigi.png", m["dataset"])
    robust_chart(m, r, OUT / "kanit_grafigi_robust.png")
    print("yazıldı:", OUT / "kanit_grafigi.png", OUT / "kanit_grafigi_robust.png")
