# Final demo akışı (≈ 3 dakika)

**Kısayol:** panelin sağ üstündeki **Demo modu** düğmesi büyük yazı ve adım adım rehber açar (6 adım, İleri/Geri). Saldırı Simülasyonu (Red Team) sekmesinde **Canlı saldırı başlat (tek tık)** düğmesi saldırı enjekte eder, sistem yakalar, delil zincire mühürlenir. Slayt iskeleti ve 11 jüri sorusu: [docs/SUNUM.md](docs/SUNUM.md).

**Hazırlık (sunumdan önce):** `python tests/smoke_test.py` (30 sn; "HAZIR" yazmalı). `.\run_demo.ps1` (internet yoksa `.\run_demo.ps1 -Offline`). Tarayıcıda tam ekran açın (F11), sekme başına bir kez tıklayıp ısıtın.
Sunum bilgisayarında internet güvenilir değilse **mutlaka çevrimdışı deneyin**: tüm veri ve model yerelde, yalnızca harita altlığı internet ister (yoksa otomatik düz zemine geçer).

| # | Sekme | Ne yapın | Tek cümlelik mesaj |
|---|---|---|---|
| 1 | Canlı İzleme | **Başlat**'a basın, hızı 2-3 yapın | "800 gerçek Londra evi, 15 gün; sistem alarmı günü gününe veriyor." |
| 2 | Canlı İzleme | En üstteki sayacı seçin, grafiği gösterin | "Mavi bildirilen, yeşil gerçek tüketim; kırmızı noktalar yakalanan sahtecilik." |
| 3 | Saldırı Simülasyonu | Sekme hazır SKTT sonucuyla açılır; kartlardan başka senaryo seçip *Senaryoyu Uygula ve Analiz Et*; sonra **Meşru Tatil** kontrolü | "Saldırıyı yakalıyor, masum tatilde alarm vermiyor." |
| 4 | Bölgesel Risk Haritası | Kritik trafoyu seçin → *Saha ekibi sevk et* | "Alarm doğrudan iş emrine dönüşüyor." |
| 5 | Model & ROBUST | Tabloyu gösterin | "Yalnız sayaç tüketimi (toplam + saatlik dağılım) F1 %71,4 → MASS-Kalkan %98,1 (ROBUST füzyon %98,8); yanlış alarm %0,0 (ROBUST %0,1)." |
| 6 | Adli Bilişim | *SHA-256 zincirini doğrula*, sonra *+50 kWh Tahrifat Testi* düğmesiyle ihlali yakalatın (oturum zinciri için: *Oturum zincirinin son kaydını tahrif et (+25 kWh, test)*) | "Delil SHA-256 zinciriyle değiştirilemez." |
| 7 | Sınırlar & Dürüstlük | Kısaca gösterin | "Neyin gerçek, neyin tasarlanmış olduğunu ve zayıf noktamızı biliyoruz; sonraki adım pilot veri." |

**Dürüst söyleyin (jüri sorarsa):** saldırılar, OSOS logu ve trafo ölçümü sentetiktir; tüketim, hava ve tatil gerçektir. SKTT en zor vektördür (recall %85, ROBUST %95). Konumlar simüledir.

**Sorun olursa:** sayfayı yenileyin (F5); hâlâ olmazsa `python run_pipeline.py` ve ardından yeniden başlatın. Yedek: `outputs/kanit_grafigi.png` ve `outputs/adli_rapor_VAKA_0001.html`.

**Ek:** Canlı İzleme sekmesindeki *Ölçek ve etki hesaplayıcı* "kaç TL kazandırır?" sorusu için; sonuç ölçüm değil, varsayımlara dayalı tahmindir. Red Team sekmesindeki *Neden bu karar?* grafiği açıklanabilirlik sorusuna cevaptır.

**Görsel referans:** panelin her sekmesinin ve ayrıntı pencerelerinin güncel ekran görüntüleri README'deki "Ekran görüntüleri" bölümünde (`docs/ekran_goruntuleri/`).
