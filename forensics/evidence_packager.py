# -*- coding: utf-8 -*-
"""
MASS-Kalkan | forensics/evidence_packager.py   [Ahmet Faruk Sezer]
Karantinaya alınan vakalar için SHA-256 hash zincirli (Chain of Custody) adli bilişim delil
paketleri (JSON) ve jüri okunur HTML raporları.

Zincir:  H_n = SHA256( kanonik_JSON( kayıt_n  +  onceki_kayit_hash = H_(n-1) ) )
(Önceki 3_forensic_vault.py içindeki mantık AYNEN taşınmıştır.)
"""
import copy
import hashlib
import html
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from data_governance import telemetry_generator as gen
from data_governance.quarantine_manager import QUARANTINE, quarantine_entry, write_quarantine_list

GENESIS = "0" * 64
VEC_TR = {
    "SKTT_3000_EVASION": "SKTT 3.000 kWh limit kaçırma (sistematik %30 aşağı ölçekleme)",
    "OSOS_PACKET_REPLAY": "OSOS paket tekrarı (replay) – eski düşük tüketim paketi",
    "OPTICAL_PORT_TAMPER": "Yetkisiz optik/RS-485 port müdahalesi – tüketim sıfırlama",
    "TARIFF_TIME_SHIFT": "Tarife saati kaydırma – puant tüketimin gece tarifesine taşınması",
    "BILINMEYEN_FDIA": "Sınıflandırılamayan sahte veri enjeksiyonu şüphesi",
    "FIZIKSEL_ENERJI_ACIGI": "Trafo enerji dengesinde açıklanamayan kayıp; model işaretlemedi, fizik koruması yönlendirdi",
}


# ------------------------------------------------------------------ hash zinciri
def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def seal(body, prev_hash):
    """Kayda önceki hash'i bağlar ve SHA-256 bütünlük imzasını hesaplar."""
    rec = copy.deepcopy(body)
    rec["onceki_kayit_hash"] = prev_hash
    rec["butunluk_imzasi_sha256"] = sha256_hex(canonical(rec))
    return rec



# ------------------------------------------------------------------ delil üretimi
def build_case_body(world, i, feat, pred_vector, proba, case_no, ground_truth=None, provenance=None):
    """i. sayaç için adli delil gövdesini (henüz mühürlenmemiş) üretir."""
    W, D, WD = gen.HIST_DAYS, gen.DAYS, gen.WIN_DAYS
    m = world["meters"].iloc[i]
    rep, net = world["reported"][i], world["net"]
    daily = rep.sum(axis=1)
    dates = pd.date_range(gen.START, periods=D, freq="D")
    dow = dates.dayofweek.values
    # beklenen tüketim: aynı haftanın gününün geçmiş ortalaması (OSOS "profil" beklentisi)
    exp_daily = np.array([daily[:W][dow[:W] == dow[d]].mean() for d in range(W, D)])
    win = daily[W:]
    dd = world["dtr"][int(m.dtr_idx)].sum(axis=1)
    mem = np.where(world["meters"].dtr_idx.values == m.dtr_idx)[0]
    rd = world["reported"][mem].sum(axis=2).sum(axis=0)
    gap_hist = ((dd[:W] - rd[:W]) / dd[:W]).mean()
    gap_win = ((dd[W:] - rd[W:]) / dd[W:]).mean()
    gap_kwh = float((gap_win - gap_hist) * dd[W:].sum())

    # ilk anomali günü (tüketim sapması > %15 veya log bayrağı/saat kayması)
    dev = np.abs(win - exp_daily) / exp_daily
    flag_day = (dev > 0.15) | (net["replay"][i, W:] > 0) | (net["nonce"][i, W:] > 0) \
        | (net["optical"][i, W:] > 0) | (net["drift"][i, W:] > 120)
    first = int(np.argmax(flag_day)) if flag_day.any() else WD - 1
    det_time = (dates[W + first] + pd.Timedelta(hours=23, minutes=59)).strftime("%Y-%m-%dT%H:%M:00+03:00")

    # ağ log özeti ve örnek satırlar
    rows = []
    for d in range(W, D):
        if net["replay"][i, d] or net["nonce"][i, d] or net["optical"][i, d] or net["drift"][i, d] > 120:
            ts = (dates[d] + pd.Timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S")
            rows.append(f"{ts} | {m.meter_id} | replay_flag={int(net['replay'][i, d])} "
                        f"nonce_error={int(net['nonce'][i, d])} "
                        f"optical_port_auth_fail={int(net['optical'][i, d])} "
                        f"clock_drift_sec={float(net['drift'][i, d]):.0f}")
    cyber = {
        "replay_flag_sayisi": int(net["replay"][i, W:].sum()),
        "nonce_error_sayisi": int(net["nonce"][i, W:].sum()),
        "optical_port_auth_fail_sayisi": int(net["optical"][i, W:].sum()),
        "maks_saat_kaymasi_sn": round(float(net["drift"][i, W:].max()), 1),
        "ornek_log_satirlari": rows[:6],
        "toplam_ilgili_log_satiri": len(rows),
    }
    body = {
        "vaka_no": case_no,
        "sayac_seri_no": m.serial_no, "sayac_id": m.meter_id,
        "abone_turu": m.subscriber_type, "trafo_dtr": m.dtr_id,
        "tespit_zamani": det_time,
        "kayit_zamani_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "saldiri_vektoru": pred_vector,
        "saldiri_vektoru_aciklama": VEC_TR.get(pred_vector, ""),
        "model_saldiri_olasiligi": round(float(proba), 4),
        "fiziksel_kanit": {
            "analiz_penceresi": f"{dates[W].date()} .. {dates[-1].date()}",
            "beklenen_kwh": round(float(exp_daily.sum()), 2),
            "enjekte_edilen_raporlanan_kwh": round(float(win.sum()), 2),
            "fark_kwh": round(float(exp_daily.sum() - win.sum()), 2),
            "trafo_enerji_acigi_kwh": round(gap_kwh, 2),
            "gunluk_beklenen_kwh": [round(float(v), 2) for v in exp_daily],
            "gunluk_raporlanan_kwh": [round(float(v), 2) for v in win],
            "gunler": [str(d.date()) for d in dates[W:]],
        },
        "siber_kanit": cyber,
        "karantina_durumu": QUARANTINE,
    }
    if world.get("temp") is not None:                         # gerçek hava durumu + resmî tatil bağlamı
        hol = np.asarray(world["holiday"][W:])
        body["hava_tatil"] = {
            "ortalama_sicaklik_c": round(float(np.mean(world["temp"][W:])), 1),
            "min_sicaklik_c": round(float(np.min(world["temp_min"][W:])), 1),
            "resmi_tatil_gunleri": [str(dates[W + k].date()) for k in np.where(hol == 1)[0]],
            "gunluk_ort_sicaklik_c": [round(float(v), 1) for v in world["temp"][W:]],
        }
    if provenance is not None:                                # ROBUST: kararın yeniden üretilebilirliği
        body["yeniden_uretilebilirlik"] = {
            **provenance,
            "ozellik_vektoru": {k: round(float(v), 5) for k, v in feat.items()
                                if isinstance(v, (int, float, np.integer, np.floating))},
        }
    if ground_truth is not None:
        body["poc_dogrulama"] = {"laboratuvar_gercek_etiketi": ground_truth,
                                 "dogru_tespit": ground_truth in gen.ATTACKS}
    return body


# ------------------------------------------------------------------ HTML rapor
def render_html(rec):
    e = html.escape
    f, c = rec["fiziksel_kanit"], rec["siber_kanit"]
    # satır içi SVG grafik (beklenen vs raporlanan)
    exp, rep = f["gunluk_beklenen_kwh"], f["gunluk_raporlanan_kwh"]
    Wd, Hd, pad = 640, 200, 34
    ymax = max(max(exp), max(rep)) * 1.12 or 1
    X = lambda k: pad + k * (Wd - 2 * pad) / (len(exp) - 1)
    Y = lambda v: Hd - pad - v / ymax * (Hd - 2 * pad)
    pl = lambda a: " ".join(f"{X(k):.1f},{Y(v):.1f}" for k, v in enumerate(a))
    dots = "".join(f'<circle cx="{X(k):.1f}" cy="{Y(v):.1f}" r="3.2" fill="#C62828"/>'
                   for k, (v, ex) in enumerate(zip(rep, exp)) if abs(v - ex) / max(ex, 1e-9) > 0.15)
    svg = (f'<svg viewBox="0 0 {Wd} {Hd}" width="100%" role="img" aria-label="Beklenen ve raporlanan günlük kWh">'
           f'<line x1="{pad}" y1="{Hd-pad}" x2="{Wd-pad}" y2="{Hd-pad}" stroke="#CBD2D9"/>'
           f'<polyline points="{pl(exp)}" fill="none" stroke="#7B8794" stroke-width="2" stroke-dasharray="6 4"/>'
           f'<polyline points="{pl(rep)}" fill="none" stroke="#0B6E99" stroke-width="2.5"/>{dots}'
           f'<text x="{pad}" y="16" font-size="12" fill="#52606D">kWh/gün (kırmızı nokta: &gt;%15 sapma)</text>'
           f'<text x="{pad}" y="{Hd-8}" font-size="11" fill="#7B8794">{e(f["gunler"][0])}</text>'
           f'<text x="{Wd-pad-62}" y="{Hd-8}" font-size="11" fill="#7B8794">{e(f["gunler"][-1])}</text></svg>')
    logs = "<br>".join(e(x) for x in c["ornek_log_satirlari"]) or "Bu pencerede şüpheli ağ olayı yok (log temiz)."
    wx = rec.get("hava_tatil")
    wx_html = ""
    if wx:
        tatil = ", ".join(wx["resmi_tatil_gunleri"]) or "yok"
        wx_html = (f'<section><h2>3b. Hava Durumu ve Resmî Tatil Bağlamı (gerçek veri)</h2><table>'
                   f'<tr><td>Pencere ort. / min. sıcaklık</td><td>{wx["ortalama_sicaklik_c"]} °C / {wx["min_sicaklik_c"]} °C</td></tr>'
                   f'<tr><td>Penceredeki resmî tatil günleri</td><td>{e(tatil)}</td></tr></table></section>')
    poc = rec.get("poc_dogrulama")
    poc_html = ""
    if poc:
        ok = poc["dogru_tespit"]
        poc_html = (f'<div class="poc {"ok" if ok else "fp"}">PoC doğrulama: laboratuvar gerçek etiketi = '
                    f'<b>{e(poc["laboratuvar_gercek_etiketi"])}</b> → '
                    f'{"DOĞRU TESPİT" if ok else "YANLIŞ ALARM (False Positive)"}</div>')
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<title>Adli Bilişim Raporu – {e(rec['vaka_no'])}</title>
<style>
 body{{font-family:Segoe UI,Arial,sans-serif;background:#F0F4F8;margin:0;padding:28px;color:#1F2933}}
 .page{{max-width:860px;margin:auto;background:#fff;border-radius:10px;box-shadow:0 2px 14px rgba(0,0,0,.08);overflow:hidden}}
 header{{background:#102A43;color:#fff;padding:22px 30px}} header h1{{margin:0;font-size:21px}}
 header p{{margin:4px 0 0;color:#9FB3C8;font-size:13px}}
 .stamp{{background:#C62828;color:#fff;display:inline-block;padding:6px 14px;font-weight:700;border-radius:4px;letter-spacing:.5px;margin:18px 30px 0}}
 section{{padding:14px 30px}} h2{{font-size:15px;color:#0B6E99;border-bottom:2px solid #E4E7EB;padding-bottom:6px;margin:10px 0}}
 table{{width:100%;border-collapse:collapse;font-size:14px}} td{{padding:7px 8px;border-bottom:1px solid #F0F4F8;vertical-align:top}}
 td:first-child{{color:#52606D;width:36%}} code{{font-family:Consolas,monospace;font-size:12.5px;word-break:break-all}}
 .logs{{background:#1F2933;color:#D9E2EC;font-family:Consolas,monospace;font-size:12px;padding:12px;border-radius:6px;line-height:1.7}}
 .hash{{background:#F0F4F8;border-left:4px solid #0B6E99;padding:10px 14px;margin:6px 0;border-radius:4px}}
 .poc{{margin:12px 30px;padding:9px 14px;border-radius:5px;font-size:13px}} .ok{{background:#E3F9E5;color:#0E5814}} .fp{{background:#FFF3C4;color:#8D2B0B}}
 footer{{padding:14px 30px;font-size:11.5px;color:#7B8794;background:#F8FAFC}}
</style></head><body><div class="page">
<header><h1>Siber-Fiziksel Adli Bilişim Raporu · {e(rec['vaka_no'])}</h1>
<p>MASS-Kalkan · Saha Denetim ve Siber Güvenlik Müfettişliği · Sentetik PoC verisi</p></header>
<div class="stamp">{e(rec['karantina_durumu'])}</div>
<section><h2>1. Kimlik</h2><table>
<tr><td>Sayaç Seri No</td><td><code>{e(rec['sayac_seri_no'])}</code> ({e(rec['sayac_id'])})</td></tr>
<tr><td>Abone Türü</td><td>{e(rec['abone_turu'])}</td></tr>
<tr><td>Bağlı Trafo (DTR)</td><td>{e(rec['trafo_dtr'])}</td></tr>
<tr><td>Tespit Zamanı</td><td>{e(rec['tespit_zamani'])}</td></tr>
<tr><td>Saldırı Vektörü</td><td><b>{e(rec['saldiri_vektoru'])}</b><br>{e(rec['saldiri_vektoru_aciklama'])}</td></tr>
<tr><td>Model Saldırı Olasılığı</td><td>%{rec['model_saldiri_olasiligi']*100:.1f}</td></tr></table></section>
<section><h2>2. Fiziksel Kanıt (kWh)</h2><table>
<tr><td>Analiz Penceresi</td><td>{e(f['analiz_penceresi'])}</td></tr>
<tr><td>Beklenen Tüketim</td><td><b>{f['beklenen_kwh']:,.1f} kWh</b></td></tr>
<tr><td>Enjekte Edilen (Raporlanan)</td><td><b>{f['enjekte_edilen_raporlanan_kwh']:,.1f} kWh</b></td></tr>
<tr><td>Fark</td><td>{f['fark_kwh']:,.1f} kWh</td></tr>
<tr><td>Trafo Enerji Açığı (DTR − Σ sayaç)</td><td>{f['trafo_enerji_acigi_kwh']:,.1f} kWh</td></tr></table>{svg}</section>
<section><h2>3. Siber Kanıt (OSOS / Port Log Özeti)</h2><table>
<tr><td>replay_flag / nonce_error</td><td>{c['replay_flag_sayisi']} / {c['nonce_error_sayisi']}</td></tr>
<tr><td>optical_port_auth_fail</td><td>{c['optical_port_auth_fail_sayisi']}</td></tr>
<tr><td>Maks. clock_drift_sec</td><td>{c['maks_saat_kaymasi_sn']}</td></tr></table>
<div class="logs">{logs}</div></section>
{wx_html}
<section><h2>4. Bütünlük Zinciri (Chain of Custody)</h2>
<div class="hash">Önceki Kayıt Hash'i<br><code>{e(rec['onceki_kayit_hash'])}</code></div>
<div class="hash">Mevcut SHA-256 Bütünlük İmzası<br><code>{e(rec['butunluk_imzasi_sha256'])}</code></div></section>
{poc_html}
<footer>Kayıt zamanı (UTC): {e(rec['kayit_zamani_utc'])}. Bu rapor sentetik veri üzerinde bir araştırma prototipidir;
gerçek abone verisi içermez. İmza = SHA-256(kanonik JSON + önceki hash).</footer></div></body></html>"""


# ------------------------------------------------------------------ toplu paketleme
def package_cases(world, X, det, outdir, provenance=None):
    """Hibrit modelin pozitif saydığı her sayaç için delil paketi üretir; zinciri kurar.
    Dönüş: (kayıtlar, zincir_başı_hash)"""
    outdir = Path(outdir)
    for old in list(outdir.glob("adli_delil_VAKA_*")) + list(outdir.glob("adli_rapor_VAKA_*")):
        old.unlink()
    prev, records, quarantine = GENESIS, [], []
    for n, i in enumerate(det.index[det.pred_hybrid == 1], start=1):
        case_no = f"VAKA_{n:04d}"
        prov = None
        if provenance is not None:
            prov = {**provenance, "karar_katmani": str(det.karar_katmani[i]) if "karar_katmani" in det else "model"}
        body = build_case_body(world, int(i), X.iloc[i], det.tahmin_vektor[i], det.p_hybrid[i],
                               case_no, det.gercek_etiket[i], provenance=prov)
        rec = seal(body, prev)
        prev = rec["butunluk_imzasi_sha256"]
        records.append(rec)
        (outdir / f"adli_delil_{case_no}.json").write_text(
            json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        (outdir / f"adli_rapor_{case_no}.html").write_text(render_html(rec), encoding="utf-8")
        quarantine.append(quarantine_entry(rec, prev))
    write_quarantine_list(quarantine, outdir)
    (outdir / "adli_defter.json").write_text(json.dumps(
        {"genesis": GENESIS, "kayit_sayisi": len(records), "zincir_basi_hash": prev,
         "kayitlar": [r["butunluk_imzasi_sha256"] for r in records]}, indent=2), encoding="utf-8")
    return records, prev
