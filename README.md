# MASS-Kalkan PoC

**Milli Akıllı Sayaç Sistemi (MASS) için Yapay Zekâ Tabanlı Siber-Fiziksel Anomali, Sahte Veri Enjeksiyonu (FDIA) ve Enerji Veri Bütünlüğü Platformu**
Mergen Takımı · Ege Üniversitesi Siber Güvenlik MYO · Aydem & Gediz Perakende / Ege Teknopark "Yenilikçi Fikirler Kampı 2026"

> **Kapsam ve etik:** Tüm veri **sentetiktir**. Saldırılar gerçek sayaçlara/ağlara değil, bellekteki sayısal dizilere uygulanır. Amaç *savunma*: tespit başarımını ölçmek ve delil zinciri üretmek.

![Kanıt grafiği](outputs/kanit_grafigi.png)

## Ekip ve GitHub sorumlulukları
| Üye | Rol | Sorumlu olduğu dosyalar |
|---|---|---|
| **Onur Gülbeyoğlu** | Yazılım Mimarisi & Veri Yönetişimi | `run_pipeline.py`, `data_governance/telemetry_generator.py`, `data_governance/quarantine_manager.py`, `dashboard/app.py` |
| **Erol Ergün** | Veri Analizi & Yapay Zekâ | `detection_engine/feature_extractor.py`, `detection_engine/hybrid_detector.py` |
| **Ümmühan Çapa** | Ağ Güvenliği & Protokol Analizi | `network_security/osos_log_analyzer.py`, `network_security/protocol_rules.json` |
| **Ahmet Faruk Sezer** | Sızma Testi & Adli Bilişim | `red_team/fdia_attack_simulator.py`, `forensics/evidence_packager.py`, `forensics/tamper_verifier.py` |

`dashboard/app.py` ortak sahiplidir (Onur & Ahmet Faruk). Herkes yalnızca kendi klasöründe commit atarsa birleştirme çakışması olmaz; modüller arası bağımlılık yönü aşağıdaki şemadadır.

## Mimari
```mermaid
flowchart LR
    subgraph DG[data_governance]
        TG[telemetry_generator<br/>temiz sayaç + OSOS log + DTR]
        QM[quarantine_manager<br/>karantina + SKTT politika filtresi]
    end
    subgraph RT[red_team]
        SIM[fdia_attack_simulator<br/>4 FDIA + masum tatil]
    end
    subgraph NS[network_security]
        OSOS[osos_log_analyzer<br/>replay / nonce / optik port / saat kayması]
        RULES[(protocol_rules.json)]
    end
    subgraph DE[detection_engine]
        FE[feature_extractor<br/>tüketim + ağ + DTR enerji dengesi]
        HD[hybrid_detector<br/>Baseline vs Hibrit RF, grafik]
    end
    subgraph FO[forensics]
        EP[evidence_packager<br/>SHA-256 zinciri + HTML rapor]
        TV[tamper_verifier<br/>doğrulama + tahrifat testi]
    end
    TG --> SIM
    QM --> SIM
    SIM -->|data/*.csv| OSOS
    RULES --> OSOS
    SIM -->|data/*.csv| FE --> HD
    OSOS -. çapraz kontrol .-> FE
    HD -->|detections.csv| EP --> TV
    QM --> EP
    HD --> APP[dashboard/app.py<br/>Streamlit canlı demo]
    EP --> APP
    SIM --> APP
```

## Kurulum ve çalıştırma (Windows 11 / PowerShell)
```powershell
cd C:\mass-kalkan-poc
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python run_pipeline.py              # tüm hat, tek komut (~30 sn)
streamlit run dashboard/app.py      # canlı demo
python -m forensics.tamper_verifier # mevcut delil zincirini doğrula
python -m detection_engine.hybrid_detector --robustness   # çoklu tohum duyarlılık (~3 dk)
```
`run_pipeline.py` adımları: (1) temiz telemetri → (2) FDIA enjeksiyonu → (3) OSOS ağ kural motoru → (4) AI benchmark + `outputs/kanit_grafigi.png` → (5) adli delil kasası + zincir doğrulama + tahrifat testi.

## Deneysel sonuçlar
800 sayaç (80 saldırı + 32 masum tatil + 688 normal), trafo (DTR) bazlı 5-katlı gruplu çapraz doğrulama, `seed=2026`.

| Model | Precision | Recall | F1 | False Positive Rate |
|---|---|---|---|---|
| Sadece tüketim (klasik) | %77,5 | %68,8 | %72,8 | %2,2 |
| **MASS-Kalkan (hibrit)** | **%92,6** | **%93,8** | **%93,2** | **%0,8** |

| Vektör | Recall (klasik → MASS-Kalkan) |
|---|---|
| SKTT_3000_EVASION | %50 → %75 |
| OSOS_PACKET_REPLAY | %25 → %100 |
| OPTICAL_PORT_TAMPER | %100 → %100 |
| TARIFF_TIME_SHIFT | %100 → %100 |
| BENIGN_VACATION yanlış alarm | 0/32 → 0/32 |

Çoklu tohum (5 tohum): MASS-Kalkan F1 %91,8 – %95,7 (ort. %93,5), FPR %0,6 – %0,8 (`outputs/robustness.csv`).

## Dürüst sınırlamalar
1. Veri sentetiktir; IEEE/açık veri seti (CER, SGCC vb.) üzerinde sonuç henüz yoktur.
2. Saldırılar ve özellikler aynı ekipçe tasarlandı (tasarım yanlılığı riski); gerçek veri bunu sınar.
3. SKTT kaçırma en zor vektördür (ağ izi yok; yalnızca trafo enerji dengesi). Canlı demoda bu senaryo bazı rastgele sayaçlarda kaçırılabilir.
4. Normal abonelerin %15'inde loglar temiz doğal tüketim düşüşü vardır; klasik modelin yanlış alarmları esas olarak bunlardandır. Klasik model bu veride masum tatili yanlış alarma çevirmedi (0/32); "klasik model tatili saldırı sanıyor" iddiası yapılmamalıdır.
5. `protocol_rules.json` eşikleri bu sentetik veriye göre kalibredir, bir standardın değeri değildir. Paket gecikmesi (latency) üretilmediği için saat kayması kullanılır.

## Depo içeriği
`outputs/kanit_grafigi.png`, `metrics.json`, `ag_log_analizi.json`, `robustness.csv` ve 2 örnek adli HTML rapor depoda görünür; tam veri ve diğer vaka dosyaları `.gitignore` ile dışarıda tutulur ve `python run_pipeline.py` ile yeniden üretilir.
