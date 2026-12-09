# -*- coding: utf-8 -*-
"""
MASS-Kalkan | ai_security/integrity.py
Model ve veri tedarik zinciri bütünlüğü.

- joblib/pickle dosyaları YÜKLENİRKEN KOD ÇALIŞTIRABİLİR: değiştirilmiş bir model dosyası,
  dashboard açıldığı anda saldırganın kodunu çalıştırır. Bu yüzden model dosyası kaydedilirken
  SHA-256 (ve anahtar tanımlıysa HMAC-SHA256) imzası yazılır; yüklemeden önce doğrulanır.
- Anahtar: MASS_KALKAN_MODEL_KEY ortam değişkeni. Tanımlı değilse yalnızca SHA-256 kullanılır
  (yanlışlıkla bozulmayı yakalar; kasıtlı değişikliğe karşı HMAC anahtarı gerekir).
- Girdi veri seti (data/london_real_sample.csv.gz) için repoda güvenilir hash tutulur
  (ai_security/trusted_hashes.json); hat çalışmadan önce karşılaştırılır.
"""
import hashlib
import hmac
import json
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRUSTED = Path(__file__).resolve().parent / "trusted_hashes.json"
KEY_ENV = "MASS_KALKAN_MODEL_KEY"


class IntegrityError(RuntimeError):
    pass


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def _hmac_file(path, key):
    h = hmac.new(key.encode("utf-8"), digestmod=hashlib.sha256)
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _sig_path(path):
    return Path(str(path) + ".sig.json")


def sign(path):
    """Dosyanın yanına <dosya>.sig.json yazar (sha256, boyut, zaman, varsa hmac)."""
    path = Path(path)
    sig = {"dosya": path.name, "sha256": sha256_file(path), "boyut": path.stat().st_size,
           "imza_zamani_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    key = os.environ.get(KEY_ENV)
    if key:
        sig["hmac_sha256"] = _hmac_file(path, key)
    _sig_path(path).write_text(json.dumps(sig, indent=2), encoding="utf-8")
    return sig


def verify(path):
    """(ok, mesaj). İmza dosyası yoksa ya da hash/HMAC uyuşmazsa ok=False."""
    path = Path(path)
    sp = _sig_path(path)
    if not path.exists():
        return False, f"{path.name} bulunamadı"
    if not sp.exists():
        return False, f"{path.name} için imza dosyası yok ({sp.name})"
    sig = json.loads(sp.read_text(encoding="utf-8"))
    if sha256_file(path) != sig.get("sha256"):
        return False, f"{path.name}: SHA-256 uyuşmuyor (dosya değiştirilmiş)"
    key = os.environ.get(KEY_ENV)
    if key:
        if "hmac_sha256" not in sig:
            return False, f"{path.name}: anahtar tanımlı ama imzada HMAC yok"
        if not hmac.compare_digest(_hmac_file(path, key), sig["hmac_sha256"]):
            return False, f"{path.name}: HMAC uyuşmuyor (yetkisiz değişiklik)"
    return True, f"{path.name} doğrulandı" + (" (HMAC)" if key else " (SHA-256)")


def safe_joblib_load(path):
    """İmzası doğrulanmadan model dosyasını YÜKLEMEZ."""
    ok, msg = verify(path)
    if not ok:
        raise IntegrityError(msg)
    import joblib
    return joblib.load(path)


def verify_trusted_inputs(root=ROOT):
    """Repoda kayıtlı güvenilir hash'lerle girdi dosyalarını karşılaştırır. Dönüş: [(dosya, ok, mesaj)]."""
    if not TRUSTED.exists():
        return []
    trusted = json.loads(TRUSTED.read_text(encoding="utf-8"))
    out = []
    for rel, expected in trusted.get("dosyalar", {}).items():
        p = Path(root) / rel
        if not p.exists():
            out.append((rel, False, "dosya yok"))
            continue
        actual = sha256_file(p)
        out.append((rel, actual == expected, "eşleşti" if actual == expected else f"FARKLI ({actual[:12]}…)"))
    return out


def record_trusted_inputs(paths, root=ROOT):
    """Güvenilir hash dosyasını (yeniden) üretir: veri bilerek güncellendiğinde çalıştırılır."""
    data = {"aciklama": "Girdi veri setlerinin güvenilir SHA-256 değerleri. Veri bilerek değiştirildiğinde "
                        "`python -m ai_security.integrity --record` ile güncelleyin ve commit edin.",
            "dosyalar": {str(Path(p).as_posix()): sha256_file(Path(root) / p) for p in paths}}
    TRUSTED.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return data


if __name__ == "__main__":
    import sys
    if "--record" in sys.argv:
        print(json.dumps(record_trusted_inputs(["data/london_real_sample.csv.gz"]), indent=2, ensure_ascii=False))
    else:
        for rel, ok, msg in verify_trusted_inputs():
            print(("[OK] " if ok else "[UYARI] ") + f"{rel}: {msg}")
