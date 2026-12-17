# MASS-Kalkan PoC · Gerçek Londra Akıllı Sayaç Verisiyle

**Milli Akıllı Sayaç Sistemi (MASS) için Yapay Zekâ Tabanlı Siber-Fiziksel Anomali, Sahte Veri Enjeksiyonu (FDIA) ve Enerji Veri Bütünlüğü Platformu**
Mergen Takımı · Ege Üniversitesi Siber Güvenlik MYO · Aydem & Gediz Perakende / Ege Teknopark "Yenilikçi Fikirler Kampı 2026"

> **Neyin gerçek, neyin sentetik olduğu:**
> **GERÇEK:** 800 hanenin saatlik tüketimi ("Smart Meters in London"), günlük hava durumu (DarkSky), İngiltere resmî tatilleri, hanelerin kendi doğal tatil/tüketim düşüşleri.
> **SENTETİK (bu projede eklenen katman):** 4 FDIA saldırısı, OSOS/MASS haberleşme logları, sanal trafo (DTR) gruplaması ve trafo çıkış ölçümü. Hiçbir gerçek sisteme dokunulmaz; saldırılar bellekteki "raporlanan" diziye uygulanır.

![Kanıt grafiği](outputs/kanit_grafigi.png)

## Canlı panel (7 sekme)
`streamlit run dashboard/app.py` veya tek komut: `.\run_demo.ps1` / `./run_demo.sh` (internet yoksa `-Offline` / `--offline`).

| Sekme | Ne gösterir |
|---|---|
| Canlı İzleme & Risk Analizi | 15 günlük gerçek Londra penceresini gün gün oynatır; karantina, telafi edilen kayıp ve **ölçek/etki hesaplayıcı** |
| Bölgesel Risk Haritası | 80 trafonun risk skoru, hane düzeyi yakın plan, saha ekibi sevki (konumlar simüle) |
| Saldırı Simülasyonu (Red Team) | 4 saldırı + 2 kontrol senaryosu; karar, sade anlatım ve **"Neden bu karar?"** kanıt grafiği |
| Model & ROBUST Kıyaslama | Precision/Recall/F1, vektör bazında yakalama, fizik koruması |
| Veri Seti Sözlüğü | Hangi sütun gerçek, hangisi sentetik |
| Adli Bilişim Kayıtları | SHA-256 delil zinciri, doğrulama, tahrifat testi |
| Sınırlar & Dürüstlük | Neyin gerçek/sentetik olduğu ve sonuçların zayıf noktaları |

3 dakikalık pitch metni, iş modeli ve 11 jüri sorusu için bkz. [docs/SUNUM.md](docs/SUNUM.md).

### Ekran görüntüleri
Hepsi `streamlit run dashboard/app.py` ile alınmış güncel paneldir (konumlar, saldırılar ve loglar simülasyondur; internet yokken harita düz zemine geçer).

| | |
|---|---|
| ![Canlı izleme](docs/ekran_goruntuleri/01_canli_izleme.png) | ![Bölgesel harita](docs/ekran_goruntuleri/02_bolgesel_harita.png) |
| **1 · Canlı izleme:** kurum logoları, ana metrikler (çapraz doğrulama), 15 günlük gerçek Londra penceresi, karantina ve telafi edilen kayıp | **2 · Bölgesel risk haritası:** 80 trafonun risk skoru, bileşen tablosu ve tek tıkla saha ekibi sevki (konumlar simüle) |
| ![Saldırı simülasyonu](docs/ekran_goruntuleri/03_saldiri_simulasyonu.png) | ![Model kıyaslama](docs/ekran_goruntuleri/04_model_kiyaslama.png) |
| **3 · Saldırı simülasyonu (Red Team):** aynı sayaçta klasik model ve MASS-Kalkan yan yana, "Neden bu karar?" kanıt grafiği | **4 · Model ve ROBUST kıyaslama:** precision/recall/F1, vektör bazında yakalama (DTR-gruplu 5 katlı çapraz doğrulama) |
| ![Veri seti sözlüğü](docs/ekran_goruntuleri/05_veri_seti.png) | ![Adli bilişim](docs/ekran_goruntuleri/06_adli_bilisim.png) |
| **5 · Veri seti sözlüğü:** hangi sütun gerçek, hangisi sentetik; evin tüketimi günlük dilde | **6 · Adli bilişim:** SHA-256 delil zinciri, doğrulama ve tahrifat testi |
| ![Sınırlar ve dürüstlük](docs/ekran_goruntuleri/07_sinirlar.png) | ![Demo modu](docs/ekran_goruntuleri/08_demo_modu.png) |
| **7 · Sınırlar ve dürüstlük:** gerçek/simüle ayrımı, %100 değerlerinin anlamı, zayıf noktalar | **Demo modu:** büyük yazı, adım adım sunum rehberi ve önerilen süreler |

**Hane / sayaç ayrıntı penceresi** (alarm listesinden, haritadan veya örnek vaka galerisinden açılır): ne olmuş, hangi kanıt var, gerçekte ne kadar enerji gizlenmiş. Sistemin hata yaptığı vakalar da bilerek gösterilir.

| | |
|---|---|
| ![Örnek vaka galerisi](docs/ekran_goruntuleri/09_vaka_galerisi.png) | ![Alarm listesi](docs/ekran_goruntuleri/10_alarm_listesi.png) |
| **Örnek vaka galerisi:** her saldırı türünden bir ev, ayrıca kaçırılan vaka ve yanlış alarm örneği | **Alarm listesi:** vektör, olasılık ve trafoya göre filtre; satırı işaretleyince ayrıntı penceresi açılır |
| ![Tarife kaydırma vakası](docs/ekran_goruntuleri/11_vaka_tarife_kaydirma.png) | ![Kaçırılan vaka](docs/ekran_goruntuleri/12_vaka_kacirilan.png) |
| **Tarife kaydırma:** günlük toplam aynı, fark 24 saatlik dağılımda (akşam payı azalır, gece payı artar) | **Kaçırılan vaka (SKTT):** sistem alarm vermedi; PoC sınırlaması açıkça belirtilir |

Sunum akışı: [DEMO.md](DEMO.md). Sunumdan önce hızlı kontrol: `python tests/smoke_test.py` (panel hatasız açılıyor mu, rakamlar README ile tutarlı mı, delil zinciri bütün mü).

## Mentör eleştirisine cevap
> *"Prototip ve deneysel kanıt yokluğu: IEEE/açık kaynak akıllı sayaç veri setleri üzerinde dahi FDIA tespit başarımı (precision/recall) gösterilmemiştir."*

Bu depo, açık kaynak **Smart Meters in London** verisi üzerinde, DTR-gruplu 5 katlı çapraz doğrulamayla Precision/Recall/F1/FPR ölçer ve tek komutla yeniden üretir.

## Veri seti ve metodoloji
| Girdi (`C:\london_raw`) | Kullanım |
|---|---|
| `daily_dataset.csv` | 2013-10-08 → 2014-01-05 (90 gün) boyunca **her gün 48/48 yarım saat ölçümü olan 3.353 sayaç** havuzu; yıllıklandırılmış tüketimle SKTT bandı (3.000–4.286 kWh/yıl) |
| `halfhourly_dataset/` | Seçilen 800 sayacın **saatlik (24) profili** (yarım saatlikler toplanır); saatlik↔günlük toplam korelasyonu 0,9997 |
| `weather_daily_darksky.csv` | Günlük min/max sıcaklık |
| `uk_bank_holidays.csv` | Resmî tatil bayrağı (pencerede 25 Ara, 26 Ara, 1 Oca) |
| `informations_households.csv` | Tarife (Std/ToU) ve blok bilgisi |

- **Seçim:** 800 sayacın 320'si (%40) yıllık tüketimi 3.000 kWh eşiğine yakın (SKTT bandı) olacak şekilde, kalanı rastgele (tohum 2026). Tarife: 627 Std, 173 ToU. Yıllık tüketim medyanı 3.461 kWh.
- **Sanal trafo:** 800 sayaç → 80 DTR (DTR-001..080, her birinde 10 sayaç). DTR çıkış ölçümü = gerçek sayaç toplamı × (1 + %3–5 teknik kayıp) × (1 + %1 günlük ölçüm gürültüsü) × (1 + %2 saatlik bağımsız ölçüm gürültüsü); bu bir **varsayımdır** ve sonuçlar bu ölçüm kalitesine duyarlıdır (aşağıda).
- **Analiz penceresi:** son 15 gün (2013-12-22 → 2014-01-05, Noel/Boxing Day/Yılbaşı dahil); öncesi 75 gün referans. Takvim gerçek 2013-14 tarihleridir; "2027 SKTT limiti" politika senaryosu bu veriye uygulanmış varsayımdır.
- **Gerçek masum davranış etiketleri (modelden bağımsız kural, fiziksel tüketimden):** `BENIGN_VACATION` = son 7 gün tüketimi geçmiş ortalamanın %40'ından az (28 sayaç); `NATURAL_DIP` = tatil olmayan, pencere ortalaması %75'in altında (52 sayaç). Bunlar enjekte edilmedi, gerçek veride vardı; saldırgan yalnızca bu iki grup dışındaki "aktif hane"leri hedefler.
- **Saldırılar (her biri 20 sayaç):** `SKTT_3000_EVASION` (raporu %25–35 aşağı ölçekle), `OSOS_PACKET_REPLAY` (`replay_flag=1`, `nonce_error=1`), `OPTICAL_PORT_TAMPER` (`optical_port_auth_fail=1`, tüketim sıfır), `TARIFF_TIME_SHIFT` (17–22 pik tüketimin %85'i gece 00–06'ya, `clock_drift_sec>120`).
- **İşlenmiş örnek:** `data/london_real_sample.csv.gz` (3,4 MB). Ham veri olmadan da hat çalışır; ham veriden yeniden üretmek için `python run_pipeline.py --rebuild-sample --raw C:\london_raw`.

## Veri sözlüğü: hangi sütun ev, hangisi hava, hangisi bizim eklediğimiz?
`data/london_real_sample.csv.gz` içindeki **her satır = 1 ev (sayaç) × 1 gün**. Toplam 800 ev × 90 gün = 72.000 satır.

| Sütun | Ne anlama geliyor? | Kaynak |
|---|---|---|
| `meter_id` | Londra'daki gerçek evin sayaç kodu (ör. MAC003470) | GERÇEK · **ev** |
| `h00` … `h23` | Evin o gün saat saat harcadığı elektrik (kWh). `h18` = akşam 18:00–19:00 | GERÇEK · **ev** |
| `tariff` | Std = tek tarife, ToU = gün içi saate göre değişen fiyat | GERÇEK · **ev** |
| `day` | Takvim günü (2013-10-08 … 2014-01-05) | GERÇEK |
| `temp_min`, `temp_max` | O gün Londra'da gecenin en düşük / günün en yüksek sıcaklığı (°C) | GERÇEK · **hava durumu** |
| `bank_holiday` | 1 = o gün İngiltere resmî tatili (25 Ara, 26 Ara, 1 Oca), 0 = normal gün | GERÇEK · **tatil** |
| `dtr_id` | Evin bağlı olduğu trafo (DTR-001…080). Londra verisinde trafo bilgisi yoktur; 800 evi 10'arlı gruplara **biz atadık** | VARSAYIM |

Kısaca: ev = `meter_id` + `h00…h23` + `tariff`; hava durumu = `temp_min` + `temp_max`; tatil = `bank_holiday`. Hat çalışırken üretilen ara dosyalar (`data/` altındaki diğer CSV'ler, git'e girmez) şunlardır:
- `meter_hourly.csv.gz`: `reported_kwh` = sayacın **bildirdiği** değer (saldırıya uğramış olabilir), `true_kwh` = **gerçekte** harcanan (Londra'daki orijinal değer).
- `dtr_hourly.csv.gz`: trafonun ölçtüğü toplam enerji (sanal; 800 evin gerçek toplamı + %3–5 kayıp + %1 günlük + %2 saatlik gürültü).
- `osos_network_log.csv`: sayaç haberleşme logu (`replay_flag`, `nonce_error`, `optical_port_auth_fail`, `clock_drift_sec`). Londra verisinde böyle bir log yoktur, **sentetiktir**.
- `ground_truth_labels.csv`: hangi evin saldırgan olduğu (değerlendirme anahtarı; modele girmez).

**Gerçek olan:** ev tüketimi, hava, tatil. **Bizim eklediğimiz (sentetik):** 80 ev üzerindeki 4 saldırı, OSOS logları ve trafo ölçümü. Saldırıları gerçek veriye enjekte etmeden tespit başarımı ölçülemez; bu yüzden bu katman projenin gereğidir ve açıkça etiketlenir.

## Modeller
- **Model A (Baseline):** yalnızca sayacın kendi tüketim özellikleri (düşüş oranı, z-skor, pik/gece payı değişimi, sıfır saat oranı, SKTT limit geçişi).
- **Model B (MASS-Kalkan):** A + OSOS ağ logu (replay/nonce/optik port/saat kayması) + trafo enerji dengesi (DTR açığı z-skoru, günlük OLS atfı, alt küme atfı, **saatlik OLS atfı `hr_beta`/`hr_t`**) + **hava/tatil özellikleri**: `temp_consumption_corr` (sıcaklık–tüketim korelasyonu), `temp_corr_delta`, `temp_adj_drop` (hava-normalize düşüş), `cold_day_uplift_delta` (soğuk gün yük artışı), `holiday_dev` (resmî tatil tüketim sapması), `peer_norm_drop` (filo-normalize düşüş).
- İkisi de aynı RandomForest (300 ağaç, `min_samples_leaf=2`, `max_features=0.5`, `class_weight=balanced_subsample`); fark yalnızca özellik kümesidir. Değerlendirme: aynı trafodaki sayaçlar hiç hem eğitimde hem testte olmayacak şekilde **GroupKFold(5), grup = DTR**.

## Deneysel sonuçlar (`outputs/metrics.json`)
800 gerçek sayaç: 80 saldırı + 28 gerçek tatil + 52 doğal düşüş + 640 normal.

| Model | Precision | Recall | F1 | False Positive Rate |
|---|---|---|---|---|
| A · Sadece sayaç tüketimi: günlük toplam + saatlik dağılım (baseline) | %74,3 | %68,8 | %71,4 | %2,6 |
| B · MASS-Kalkan (tüketim + hava/tatil + OSOS + DTR) | **%100,0** | **%96,2** | **%98,1** | **%0,0** |
| (ablasyon) B, hava/tatil özellikleri olmadan | %100,0 | %96,2 | %98,1 | %0,0 |

| Vektör / grup | Recall (A → B) |
|---|---|
| OSOS_PACKET_REPLAY | %30 → %100 |
| OPTICAL_PORT_TAMPER | %95 → %100 |
| TARIFF_TIME_SHIFT | %100 → %100 |
| SKTT_3000_EVASION | %50 → **%85** |
| Gerçek tatil → yanlış alarm | 5/28 → 0/28 |
| Doğal düşüş → yanlış alarm | 8/52 → 0/52 |

> Aşağıdaki dayanıklılık ve duyarlılık rakamları önceki sürüm ölçümüdür (9 Aralık 2026, `outputs/robustness.csv`); yukarıdaki güncel tabloyla birebir karşılaştırılmamalıdır.

**Dayanıklılık** (`python -m detection_engine.hybrid_detector --robustness`, `outputs/robustness.csv`). Varsayılan ölçüm kalitesinde 5 tohum: Model B F1 ort. %96,3 ± 2,3 (en düşük %92,2), SKTT recall ort. %75 (%55–%90), FPR ≈ %0,1; Model A F1 ort. %69,9, FPR %2,0.

**Trafo ölçüm kalitesine duyarlılık** (2 tohum ortalaması):

| Trafo saatlik gürültü | B · F1 | B · SKTT recall |
|---|---|---|
| %0 | %97,4 | %80 |
| %2 (varsayılan; 5 tohum) | %96,3 | %75 |
| %5 | %97,1 | %80 |
| %10 | %93,7 | %55 |

Saatlik atfın SKTT'deki kazancı, trafo ölçümünün kalitesine bağlıdır. Ölçüm çok gürültülü ise (%10 saatlik, ayrıca ölçülmeyen yük) SKTT recall'u %40–55 düzeyine, yani baseline'ın (%50) yakınına iner.

## Yapay zekâ güvenliği ve dayanıklılık (ROBUST · `ai_security/`)
Model tek başına bir karar noktası olmamalı: saldırgan eşikleri öğrenip altında kalabilir, model dosyası ya da girdi verisi değiştirilebilir. `ai_security/` bu riskleri ölçer ve azaltır.

| Bileşen | Dosya | Ne yapar |
|---|---|---|
| Fizik koruması | `physics_guard.py` | Trafo enerji dengesi; modelden bağımsız. Model ve kural motorunun işaretlediği sayaçların eksik enerjisi düşüldükten sonra trafoda açıklanamayan kayıp kalırsa alarm verir ve o trafodaki sayaçları ziyaret önceliğine göre sıralar |
| Füzyon | `adversarial_eval.fuse` | Nihai karar = model **VEYA** OSOS kural motoru **VEYA** fizik koruması (derinlemesine savunma). Her vakada karar katmanı delile yazılır |
| Dayanıklılık deneyleri | `adversarial_eval.py` | Çoklu tohum, eşikleri bilen (uyarlanabilir) saldırgan, saldırgan örnekli eğitim, bir saldırı türünü dışarıda bırakma (leave-one-attack-out) |
| Model bütünlüğü | `integrity.py` | joblib/pickle yüklenirken kod çalıştırabilir: model kaydedilirken SHA-256 (+ `MASS_KALKAN_MODEL_KEY` tanımlıysa HMAC) imzası yazılır, imzası tutmayan model **yüklenmez**, veriden yeniden eğitilir |
| Girdi veri bütünlüğü | `integrity.py`, `trusted_hashes.json` | `data/london_real_sample.csv.gz` repodaki güvenilir SHA-256 ile karşılaştırılır |
| Veri doğrulama | `data_validation.py` | Şema, NaN/negatif kWh, 0/1 log alanları, fiziksel olarak imkânsız okumalar, trafo kayıp oranı; KRİTİK sorunda hat durur |
| Yeniden üretilebilir delil | `forensics/evidence_packager.py` | Her delil paketine model SHA-256, veri SHA-256, özellik vektörü ve karar katmanı eklenir |

**Sonuçlar** (`outputs/robust_metrics.json`, `outputs/ai_security_report.json`; tohum 2026 satırları güncel ölçümdür; 5 tohum, leave-one-attack-out ve saldırgan senaryosu rakamları `ai_security_report.json` dosyasındaki önceki sürüm ölçümüdür, 9 Aralık 2026):

| | Model B | B + kural + fizik koruması |
|---|---|---|
| F1 (tohum 2026) | %98,1 | **%98,8** |
| SKTT recall (tohum 2026) | %85 | **%95** |
| FPR (tohum 2026) | %0,0 | %0,1 |
| F1, 5 tohum ortalaması (aralık) | %96,3 (92,2–98,1) | **%97,0 (94,3–98,8)** |
| SKTT recall, 5 tohum ortalaması | %75 | **%85** |
| FPR, 5 tohum ortalaması | %0,1 | %0,3 |

- **Hiç görülmemiş saldırı (leave-one-attack-out):** model, eğitimde görmediği tarife kaydırmayı %0 yakalıyor; kural motoru füzyonuyla %100. Görülmemiş SKTT: model %0, fizik korumasıyla %50. Replay ve optik port görülmese bile %100 (log imzası ayırt edici olduğu için; bu sentetik imzanın sonucudur).
- **Eşikleri bilen saldırgan** (%15 kısma, kademeli kısma, sıfır yerine %3, log izi olmayan optik port, eşik altı saat kayması, bayraksız replay, aynı trafoda 4 sayaç iş birliği): model %11,2, füzyon %25,0 yakalıyor. **Trafo düzeyinde** saldırganın kaçtığı 56 trafonun 40'ı (%71) açıklanamayan kayıp alarmı verdi; saldırgan içermeyen 15 trafoda yanlış alarm **0**. Sayaç düzeyinde ise füzyonun FPR'si %0 → %4,0'a çıkıyor; bu yüzden uyarlanabilir saldırgana karşı güvenilir seviye trafo düzeyidir.
- **Saldırgan örnekli eğitim bir ödünleşim:** uyarlanabilir saldırgan recall'u %11,2 → %81,2 (füzyonla %82,5), ama standart veride F1 %97,4 → %92,3 ve FPR %0,6'ya çıkıyor. Bu yüzden varsayılan olarak açık değil; fizik koruması daha ucuz bir savunma.
- Saatlik trafo atfı Model B'ye girdikten sonra fizik korumasının ek katkısı küçüldü (F1 +0,7 puan, SKTT +10 puan). Eski günlük atıf sürümünde bu katkı çok daha büyüktü (F1 %89,9 → %93,1, SKTT %35 → %70).

**Sınırlamalar:** fizik korumasının eşikleri (`GAP_Z = RESID_Z = 5`) bu veride seçildi (çoklu tohumla kontrol edildi). Trafo ölçümü sentetik olduğu için korumanın gücü, ölçüm gürültüsü varsayımına (%1 günlük + %2 saatlik) bağlıdır. Çok sayıda saldırganın olduğu trafolarda sayaç düzeyindeki tahmin yanlış sayaca gidebilir (uyarlanabilir senaryoda sayaç düzeyi FPR %4,0); bu durumda doğru kullanım trafo düzeyinde denetimdir. Model imzası (SHA-256, isteğe bağlı HMAC) makine ve sürüm bağımlı bir `.joblib` dosyasını korur; başka makinede model yeniden eğitilir.

```powershell
python run_pipeline.py                        # [4b] adımı füzyonu ve fizik korumasını çalıştırır
python -m ai_security.adversarial_eval        # dayanıklılık raporu (~1 dk)
python -m ai_security.integrity               # girdi veri bütünlüğü kontrolü
$env:MASS_KALKAN_MODEL_KEY = "gizli-anahtar"  # (isteğe bağlı) HMAC imzalı model
```

## Dürüst sınırlamalar
1. **SKTT en zor vektör ve trafo ölçümüne bağımlı** (fizik koruması füzyonuyla %85 → %95, ROBUST bölümü): ağ izi yok; gerçek hanelerin günlük dalgalanması (medyan CV ≈ %25) tüketim tarafından ayrımı zorlaştırır. İlk sürümde günlük atıf yalnızca %35 recall verdi (baseline %50). Trafo çıkışının **saatlik** ölçüldüğü varsayımıyla saatlik regresyon atfı (360 gözlem/trafo) eklenince güncel ölçümde %85'e çıktı (önceki sürümün tohumlar arası aralığı %55–%90). Bu kazanç, trafoda saatlik ölçüm bulunması, ölçülmeyen yükün düşük olması ve gürültünün sınırlı olmasına bağlıdır (yukarıdaki duyarlılık tablosu). Gerçek şebekede doğrulanmadı.
2. Replay/optik/tarife vektörlerinin yüksek recall'u, **sentetik log imzasının** ayırt edici olmasına dayanır; gerçek OSOS trafiğinde aynı ayrım garanti değildir.
3. Gerçek olan tüketim ve hava/tatildir; DTR ölçümü, loglar ve saldırılar tasarlanmış katmandır ve aynı ekip tarafından tasarlanmıştır (tasarım yanlılığı riski).
4. Londra hanehalkı ≠ Türkiye aboneleri; tarife, iklim ve tüketim kültürü farklıdır. Resmî tatil olarak İngiltere takvimi kullanıldı.
5. **Hava/tatil özelliklerinin ölçülebilir katkısı kalmadı:** saatlik trafo atfı eklenince ablasyonda F1 hava/tatil özellikleri olmadan da varken de %98,1'dir, fark yoktur. Hava/tatil bilgisi bu PoC'de başarım artışı değil, açıklanabilirlik ve masum tatil/doğal düşüş etiketlemesi için kullanılıyor. Hava/tatil özelliklerinin SKTT atfı yokken (günlük sürüm) F1'i %86,8 → %89,9 yükselttiği önceki ölçüm de tutarlı bir bulgudur.
6. Dashboard aynı 800 gerçek sayacı kullanır (saldırı yerleşimi ve log/DTR gürültüsü farklıdır); başarım rakamları yalnızca çapraz doğrulamadan gelir.

## Ekip ve GitHub sorumlulukları
| Üye | Rol | Dosyalar |
|---|---|---|
| **Onur Gülbeyoğlu** | Yazılım Mimarisi & Veri Yönetişimi | `run_pipeline.py`, `data_governance/london_loader.py`, `data_governance/telemetry_generator.py`, `data_governance/quarantine_manager.py`, `dashboard/app.py` |
| **Erol Ergün** | Veri Analizi & Yapay Zekâ | `detection_engine/feature_extractor.py`, `detection_engine/hybrid_detector.py` |
| **Ümmühan Çapa** | Ağ Güvenliği & Protokol Analizi | `network_security/osos_log_analyzer.py`, `network_security/protocol_rules.json` |
| **Ahmet Faruk Sezer** | Sızma Testi & Adli Bilişim | `red_team/fdia_attack_simulator.py`, `forensics/evidence_packager.py`, `forensics/tamper_verifier.py` |
| *Ortak* | Yapay Zekâ Güvenliği (ROBUST) | `ai_security/` |

## Mimari
```mermaid
flowchart LR
    RAW[(C:\london_raw<br/>daily · halfhourly<br/>weather · bank holidays)] --> LL
    subgraph DG[data_governance]
        LL[london_loader<br/>800 gerçek sayaç, saatlik profil]
        TG[telemetry_generator<br/>80 sanal DTR + OSOS log + hava/tatil]
        QM[quarantine_manager<br/>karantina + SKTT politika filtresi]
    end
    subgraph RT[red_team]
        SIM[fdia_attack_simulator<br/>4 FDIA + gerçek tatil/düşüş etiketi]
    end
    subgraph NS[network_security]
        OSOS[osos_log_analyzer]
        RULES[(protocol_rules.json)]
    end
    subgraph DE[detection_engine]
        FE[feature_extractor<br/>tüketim + ağ + DTR + hava/tatil]
        HD[hybrid_detector<br/>A vs B, DTR-gruplu 5-katlı CV]
    end
    subgraph FO[forensics]
        EP[evidence_packager<br/>SHA-256 zinciri + HTML]
        TV[tamper_verifier]
    end
    LL --> TG --> SIM
    QM --> SIM
    SIM -->|data/*.csv.gz| OSOS
    RULES --> OSOS
    SIM -->|data/*.csv.gz| FE --> HD
    OSOS -. çapraz kontrol .-> FE
    HD -->|detections.csv| EP --> TV
    QM --> EP
    HD --> APP[dashboard/app.py]
    EP --> APP
    SIM --> APP
```

## Kurulum ve çalıştırma (Windows 11 / PowerShell)
```powershell
cd C:\mass-kalkan-poc
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python run_pipeline.py                          # tüm hat (~40 sn), hazır örnekten
python run_pipeline.py --rebuild-sample --raw C:\london_raw   # ham Londra verisinden yeniden (~1-3 dk)
streamlit run dashboard/app.py                  # canlı demo
```
**Tek komutla demo:** `.\run_demo.ps1` (Windows) veya `./run_demo.sh` (Linux/macOS); sanal ortamı, bağımlılıkları ve çıktıları gerekirse kendisi hazırlar. İnternet yoksa `-Offline` / `--offline`: harita altlığı düz zemine geçer, her şey yerelde çalışır. Sunum akışı: [DEMO.md](DEMO.md).
```powershell
python -m forensics.tamper_verifier             # delil zincirini doğrula
python -m detection_engine.hybrid_detector --robustness   # çoklu tohum (~6 dk)
```
`run_pipeline.py`: (1) gerçek Londra + hava + tatil → (2) FDIA enjeksiyonu + gerçek masum etiketleri → (3) OSOS kural motoru → (4) benchmark + `outputs/kanit_grafigi.png` → (5) karantina, SHA-256 zinciri, doğrulama ve +50 kWh tahrifat testi.

## Adli bilişim
Her vaka için `H_n = SHA256(kanonik_JSON(kayıt_n + H_(n-1)))`; bir bayt değişirse o kayıt ve sonrakiler doğrulanamaz. Raporlar gerçek hava ve tatil bağlamını da içerir; yanlış alarmlar "YANLIŞ ALARM" diye işaretlenir. Repoda yalnızca iki örnek rapor (`outputs/adli_rapor_VAKA_0001.html`, `_0002.html`) tutulur; kalanlar `run_pipeline.py` ile üretilir.

## Veri kaynağı
Smart Meters in London: UK Power Networks / Low Carbon London projesi (açık veri). Hava: DarkSky. Eğitim ve savunma araştırması amaçlıdır.

## Duyarlılık analizi: en az ne kadarını yakalıyoruz?

`python -m red_team.sensitivity` (çıktı: `outputs/sensitivity_curve.json`, dashboard'da Saldırı Simülasyonu sekmesi).
Gerçek Londra evlerinin raporu analiz penceresi boyunca %5-%40 aşağı ölçeklenir (her trafodan bir sayaç, 2 tekrar, seviye başına 160 sayaç).

| Ölçekleme | %5 | %10 | %15 | %20 | %25 | %30 | %35 | %40 |
|---|---|---|---|---|---|---|---|---|
| Sadece tüketim | 3 | 4 | 13 | 18 | 33 | 40 | 44 | 46 |
| MASS-Kalkan hibrit | 1 | 6 | 21 | 43 | 80 | 91 | 94 | 96 |

Dürüst sınır: %15 ve altındaki küçük ve sabırlı ölçekleme kör noktadır. Model eğitimde yalnızca %25-35 aralığını gördü; test edilen sayaçlar eğitimde normal örnek olduğu için sonuç temkinlidir.

## Bölgesel risk haritası ve saha sevki

Dashboard'da "Bölgesel Risk Haritası" sekmesi, 80 trafoyu 0-100 bölgesel risk skoruyla haritada gösterir ve yüksek riskli trafoya "Saha ekibi sevk et" ile iş emri açar (CSV indirilebilir).
Skor: %40 alarmlı sayaç oranı, %25 en riskli 3 sayacın ortalaması, %25 trafo enerji açığı, %10 siber olay görülen sayaç. Ağırlıklar mühendislik tercihidir, ölçülmedi.

Dürüst not: Londra verisinde hane veya trafo konumu yoktur; haritadaki yerleşim simüledir (8 bölge x 10 trafo). Gerçek dağıtım şirketinde koordinatlar kendi kayıtlarından gelir.


**Hane düzeyi yakın plan (simüle).** Her trafonun ~110 m kapsama alanı çizilir ve bağlı 10 hane bu dairenin içine yerleştirilir (sabit tohumla, her açılışta aynı). Hane noktaları risk skoruna göre renklenir, hane seçilip doğrudan o haneye saha ekibi sevk edilebilir; iş emrine konum yazılır. Londra verisinde hane veya trafo koordinatı yoktur, tüm konumlar simüledir. Gerçek bir dağıtım şirketinde bu koordinatlar CBS ve abone kayıt sisteminden gelir, aynı ekran eve nokta atışı sevk sağlar.
