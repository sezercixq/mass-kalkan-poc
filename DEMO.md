# Final demo akışı (≈ 3 dakika)

**Kısayol:** panelin sağ üstündeki **🎤 Demo modu** düğmesi büyük yazı ve adım adım rehber açar (6 adım, İleri/Geri). Red Team sekmesinde **⚡ Canlı saldırı başlat** tek tıkla saldırı enjekte eder, sistem yakalar, delil zincire mühürlenir. Slayt iskeleti ve 10 jüri sorusu: [docs/SUNUM.md](docs/SUNUM.md).

**Hazırlık (sunumdan önce):** `python tests/smoke_test.py` (30 sn; "HAZIR" yazmalı). `.\run_demo.ps1` (internet yoksa `.\run_demo.ps1 -Offline`). Tarayıcıda tam ekran açın (F11), sekme başına bir kez tıklayıp ısıtın.
Sunum bilgisayarında internet güvenilir değilse **mutlaka çevrimdışı deneyin**: tüm veri ve model yerelde, yalnızca harita altlığı internet ister (yoksa otomatik düz zemine geçer).

| # | Sekme | Ne yapın | Tek cümlelik mesaj |
|---|---|---|---|
| 1 | Canlı İzleme | **Başlat**'a basın, hızı 2-3 yapın | "800 gerçek Londra evi, 15 gün; sistem alarmı günü gününe veriyor." |
| 2 | Canlı İzleme | En üstteki sayacı seçin, grafiği gösterin | "Mavi bildirilen, yeşil gerçek tüketim; kırmızı noktalar yakalanan sahtecilik." |
| 3 | Saldırı Simülasyonu | Sekme hazır SKTT sonucuyla açılır; kartlardan başka senaryo seçip *Senaryoyu Uygula*; sonra **Meşru Tatil** kontrolü | "Saldırıyı yakalıyor, masum tatilde alarm vermiyor." |
| 4 | Bölgesel Risk Haritası | Kritik trafoyu seçin → *Saha ekibi sevk et* | "Alarm doğrudan iş emrine dönüşüyor." |
| 5 | Model & ROBUST | Tabloyu gösterin | "Yalnız sayaç tüketimi (toplam + saatlik dağılım) F1 %71 → MASS-Kalkan %97; yanlış alarm %0." |
| 6 | Adli Bilişim | oturum zincirini doğrulayın, sonra *tahrif et (test)* düğmesiyle ihlali yakalatın | "Delil SHA-256 zinciriyle değiştirilemez." |
| 7 | Sınırlar & Dürüstlük | Kısaca gösterin | "Neyin gerçek, neyin tasarlanmış olduğunu ve zayıf noktamızı biliyoruz; sonraki adım pilot veri." |

**Dürüst söyleyin (jüri sorarsa):** saldırılar, OSOS logu ve trafo ölçümü sentetiktir; tüketim, hava ve tatil gerçektir. SKTT en zor vektördür (recall %80). Konumlar simüledir.

**Sorun olursa:** sayfayı yenileyin (F5); hâlâ olmazsa `python run_pipeline.py` ve ardından yeniden başlatın. Yedek: `outputs/kanit_grafigi.png` ve `outputs/adli_rapor_VAKA_0001.html`.

**Ek:** Canlı İzleme sekmesindeki *Ölçek ve etki hesaplayıcı* "kaç TL kazandırır?" sorusu için; sonuç ölçüm değil, varsayımlara dayalı tahmindir. Red Team sekmesindeki *Neden bu karar?* grafiği açıklanabilirlik sorusuna cevaptır.


## Sahne için garanti akış
Demo modunu açın, **"60 Saniyelik Kasa Demo (Sabit Senaryo)"** düğmesine basın. Rastgelelik yoktur; aynı sayaç ve tohumla her seferinde aynı sonuç çıkar (paket tekrarı → alarm + saha iş emri → SHA-256 mühür, "ZİNCİR BÜTÜN").
