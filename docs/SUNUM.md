# MASS-Kalkan | Sunum iskeleti ve jüri soruları

**Marka:** MASS-Kalkan · *Sayaca değil, fiziğe güven.* · Mergen Ekibi, Ege Üniversitesi Siber Güvenlik MYO
**Süre (21 Aralık 2026 final):** tam 5 dakika; süre dolunca mikrofon kapanır. Aşağıdaki pitch metni 5 dakikanın tamamını kullanır, ayrı canlı demo süresi yoktur: panel (Demo modu) 2:21-2:59 bölümünde sessizce ekranda döner ya da soru-cevapta gösterilir. Her slaytın altındaki cümle konuşma notudur.

## Slayt iskeleti (7 slayt — 5 dakikalık konuşmayla birebir senkron)

| # | Süre | Başlık | İçerik | Konuşma notu |
|---|---|---|---|---|
| 1 | 0:00–0:35 | Kapak ve Sorun | Logo, ad, slogan, ekip; tüketim düşürme, paket tekrarı (replay), optik port, tarife kaydırma, SKTT 3.000 kWh limit kaçırma | "Sayaca değil, fiziğe güven. Sayaç yalan söyleyebilir; bu kayıp dürüst abonenin faturasını etkiler." |
| 2 | 0:37–1:19 | Çözüm ve Mimari | Üç bağımsız kaynak (tüketim + OSOS ağ logu + trafo enerji dengesi), kural + fizik koruması, harita ve saha iş emri | "Saldırgan sayacı değiştirebilir ama trafodan geçen enerjiyi değiştiremez." |
| 3 | 1:19–2:21 | Kanıt ve Dürüst Sınırlar | 800 gerçek Londra sayacı (DTR-gruplu 5 katlı CV): Klasik F1 %71,4 → MASS-Kalkan %98,1 (SKTT %85) → ROBUST %98,8 (SKTT %95, FPR %0,0–%0,1). Gerçek vs. simüle ayrımı; %15 altı kör nokta | "Neyin gerçek, neyin simüle olduğunu ve zayıf noktamızı açıkça biliyoruz." |
| 4 | 2:21–2:59 | Trafo Fiziği ve Kısıtlar | `r_hist` medyan kayıp katsayısı; çatı GES ters yönlü netleşme, reaktif enerji ve ticari/tarımsal/kayıp abone farklılıkları (panel arka planda döner) | "Trafo dengesi basit toplama değil; fiziksel kısıtları biliyor, pilot denklemine dahil ediyoruz." |
| 5 | 2:59–3:44 | Adli Bilişim (WORM) ve Rol Ayrımı | SHA-256 zinciri, canlıda WORM + TÜBİTAK/RFC 3161 TSA + yetki ayrılığı; Dağıtım (DSO) vs. Perakende ayrımı; otomatik fatura iptali yok, 48 saat karantina SLA hedefi | "Delil tek elde değiştirilemez; masum abonenin faturasına otomatik dokunulmaz." |
| 6 | 3:44–4:25 | Risk Planlaması | Veri/hata kontrolü (`data_validation` + 3 katman + shadow-mode), KVKK/regülasyon (anonim `meter_id`, on-prem), erişim kısıtı (açık veri + stres testi), dönüşüme direnç (human-in-the-loop) | "Sahadaki tüm engeller için somut önlemimiz var; son söz her zaman insanda." |
| 7 | 4:25–5:00 | İş Modeli, A/B Senaryosu ve Pilot | 1 TL/sayaç/yıl sabit lisans (kâr ortaklığı yok); Senaryo A (%0,3 · 13,5M TL) vs. Senaryo B (%0,8 · 38,9M TL) örnek etki tablosu; shadow-mode pilot çağrısı | "Anonim veriyle shadow-mode pilotta birlikte ölçelim. Çünkü sayaç yalan söyleyebilir, ama trafo söylemez." |

## Demo akışı (Demo modu açıkken panel adım adım yönlendirir)
Ayrıntı: [DEMO.md](../DEMO.md). Özet: Canlı İzleme → Bölgesel Harita → **Canlı saldırı** → Model kıyaslama → Delil zinciri + tahrifat testi → Sınırlar.

## 5 dakikalık final pitch metni

**[0:00-0:35] Giriş ve sorun**

Sayaca değil, fiziğe güven. Biz Mergen Ekibi, Ege Üniversitesi Siber Güvenlik MYO. Akıllı sayaç tüketimini merkeze kendisi bildirir. Peki bu bildirim yanlışsa? Tüketim düşürülebilir, eski paketler tekrar gönderilebilir, optik porttan müdahale edilebilir, tarife saati kaydırılabilir ya da yıllık 3.000 kWh SKTT sınırının altında kalmak için rakam küçültülebilir. MASS-Kalkan, bu sahte veriyi yakalayan siber-fiziksel veri bütünlüğü platformudur. Kayıp ve kaçak, dağıtım gelirini, şebeke planlamasını ve sonunda dürüst abonenin faturasını etkiler.

**[0:37-1:19] Çözüm**

Fikrimiz basit: tek kaynağa güvenmiyoruz. Üç veriye birlikte bakıyoruz: sayaç tüketimi, OSOS ağ logu ve trafo enerji dengesi. Mahalleye giren enerji ile sayaçların bildirdiği toplam tutuyor mu? Saldırgan sayacı değiştirebilir, ama trafodan geçen enerjiyi değiştiremez. Üstüne kural motoru ve fizik koruması ekliyoruz; karar tek modele bağlı kalmıyor. Türkiye'nin trafo bazlı dağıtım yapısı buna doğal zemin sunar. Şüpheli hane haritada görünür, saha ekibine iş emri açılır.

**[1:19-2:21] Kanıt**

800 gerçek Londra sayacıyla, trafo gruplarına ayrılmış 5 katlı çapraz doğrulama yaptık. Yalnızca tüketime bakan klasik modelin F1 skoru yüzde 71,4. MASS-Kalkan hibrit modelde yüzde 98,1; SKTT saldırısını yakalama oranı yüzde 85. Kural ve fizik katmanını eklediğimiz ROBUST füzyonda F1 yüzde 98,8, SKTT yakalama yüzde 95, yanlış alarm yüzde 0,0 ile 0,1 arasında. Tatilde olan bir evi saldırgan sanmamak da önemli: testimizde klasik model tatil ve doğal düşüşlerde yanlış alarm verdi, hibrit model bu evlerde hiç alarm vermedi.

Neyin gerçek olduğunu açıkça söylüyoruz. Tüketim, hava durumu ve resmî tatil verisi gerçek. Saldırıları, OSOS loglarını, trafo ölçümünü ve harita konumlarını biz simüle ettik. Bu sonuçlar Türkiye'de otomatik olarak geçerli değil; bunu pilotta ölçmemiz gerekiyor. Yüzde 15 ve altındaki küçük düşürmeler de hâlâ kör noktamız.

**[2:21-2:59] Trafo fiziği**

Trafo dengesi basit bir toplama işlemi değil. Hatlarda teknik kayıp olur; bunu her trafonun geçmişinden hesapladığımız medyan kayıp katsayısıyla, yani r_hist ile hesaba katıyoruz. Sahada üç zorluk daha var: çatı güneş panelleri şebekeye ters yönlü enerji verir, reaktif enerji dengeyi etkiler, aynı trafo altındaki ticari, tarımsal ve kayıp aboneler yük profilini değiştirir. Bugünkü prototip bunları modellemiyor. Pilotta çift yönlü sayaç netleşmesini, reaktif ölçümü ve abone grubu ayrımını dengeye ekleyeceğiz. Fizik koruması modelden bağımsız çalışıyor; model kandırılsa bile saha ekibini doğru trafoya yönlendirmeyi amaçlıyor.

**[2:59-3:44] Delil ve saha**

Her vaka, bir önceki kayda SHA-256 özetiyle bağlanır; tek bir kilovatsaat değişse zincir bozulur. Canlı sistem tasarımımız buna üç şey ekliyor: kayıtların silinip değiştirilemediği WORM log sunucusu, TÜBİTAK ya da RFC 3161 uyumlu zaman damgası ve yetki ayrılığı. Yani sistemi yöneten kişi delili tek başına değiştiremeyecek.

Rolleri de ayırıyoruz. Trafo, sayaç ve saha denetimi dağıtım şirketinindir; faturalama ve müşteri ilişkisi perakende şirketinin. Masum abone için otomatik fatura iptali yok. Canlıda şüpheli kayıt karantinaya alınacak ve hedefimiz 48 saat içinde insan incelemesiyle sonuçlandırmak.

**[3:44-4:25] Riskler**

Dört risk için plan yaptık. Birincisi veri ve model hatası: veri doğrulama kontrolü ve üç katmanlı füzyon bugün çalışıyor; canlıda önce shadow-mode, yani karar vermeden sessizce izleme yapacağız. İkincisi regülasyon ve KVKK: sayaçlar anonim kimlikle işlenir, sistem kurumun kendi sunucusunda, on-prem çalışacak şekilde tasarlandı. Üçüncüsü veri erişimi kısıtı: açık kaynak araçlar, açık veri ve stres testleriyle ilerliyoruz. Stres testinde yakalama ciddi biçimde düşebiliyor; bunu saklamıyoruz. Dördüncüsü sahadaki dönüşüme direnç: ekibin yerine karar vermiyoruz. Denetim listesini önceliklendiriyoruz, son söz insanda.

**[4:25-5:00] İş modeli ve kapanış**

Kâr ortaklığı istemiyoruz. Sayaç başına yıllık 1 TL sabit lisans öneriyoruz: bir milyon sayaçta yılda 1 milyon TL. Kurum verisi henüz olmadığı için iki örnek varsayım kurduk: temkinli A senaryosunda yüzde 0,3 yakalamayla 13,5 milyon TL, orta B senaryosunda yüzde 0,8 yakalamayla 38,9 milyon TL brüt etki öngörüyoruz; bunlar ölçüm değil varsayımdır, gerçek rakamı pilot gösterecek. Sizden istediğimiz şu: bir bölgede, anonim sayaç, trafo ve OSOS verisiyle shadow-mode bir pilot. Böylece başarıyı kendi verinizde, faturaya ve aboneye dokunmadan birlikte ölçeriz. Çünkü sayaç yalan söyleyebilir, ama trafo söylemez. Teşekkürler.

> Hedef tempo dakikada yaklaşık 130 kelime. Kronometreyle prova edin; taşarsa önce 2:21-2:59 bölümünü kısaltın, kapanışı kesmeyin. Rakamlar `outputs/metrics.json` ve `outputs/robust_metrics.json` ile aynıdır (yanlış alarm: Model B %0,0, ROBUST %0,1).

## İş modeli (B2B SaaS, kâr ortaklığı yok, sayaç başına sabit yıllık lisans)

| Ölçek | Lisans | Yıllık gelir |
|---|---|---|
| Pilot (1 milyon sayaç) | 1,00 TL / sayaç / yıl | **1 milyon TL / yıl** |
| Tüm taban (4 milyon sayaç) | 1,00 TL / sayaç / yıl | **4 milyon TL / yıl** |
| Ulusal ölçek (21 dağıtım bölgesi + çoklu altyapı) | Hacim kademeli yıllık lisans + yönetilen siber güvenlik analitiği (SOC-as-a-Service) | Pilot sonrası belirlenir |

**Not (önemli):** 21,7 milyon TL gibi toplam etki ya da 27-135 TL/sayaç gibi geri kazanım hesapları **gerçekleşmiş ölçüm değil, varsayımlara dayalı örnek etki senaryosudur** (panelde "Ölçek ve etki hesaplayıcı"). Fiyatlandırma ekibin kararıdır; sahada ölçülmüş müşteri geliri yoktur.

### A/B senaryo tablosu (örnek, 1 milyon sayaç)

Aydem'den veri gelmedi. **Aşağıdaki tüm sayılar ekibin örnek varsayımıdır**; ölçüm, müşteri taahhüdü ya da garanti değildir.

| Kalem (yıllık) | Senaryo A: Temkinli / Pilot | Senaryo B: Orta / Hedef |
|---|---|---|
| Sahada doğrulanan kaçak sayaç oranı | %0,3 (3.000 sayaç) | %0,8 (8.000 sayaç) |
| Geri kazanılan enerji (sayaç başı 1.500 kWh) | 4,5 milyon kWh | 12 milyon kWh |
| Geri kazanım (3 TL/kWh) | 13,5 milyon TL | 36 milyon TL |
| GÖP dengesizlik maliyeti düşüşü (0,20 TL/kWh) | hesaba katılmadı | 2,4 milyon TL |
| Çağrı/itiraz tasarrufu (10.000 itirazın %20'si, 250 TL/itiraz) | hesaba katılmadı | 0,5 milyon TL |
| **Toplam brüt etki** | **13,5 milyon TL** | **38,9 milyon TL** |
| Lisans (1 TL/sayaç/yıl) | 1 milyon TL | 1 milyon TL |
| **Tahmini ROI: (etki − lisans) / lisans** | **12,5 kat (%1.250)** | **37,9 kat (%3.790)** |

- ROI yalnız lisans bedeline göredir; saha ekibi, entegrasyon, donanım ve işletme maliyetleri dahil değildir, gerçek ROI daha düşük olur.
- Aynı enerji ve fiyat varsayımıyla lisans, yılda yaklaşık 223 doğrulanmış kaçak sayaçta (%0,022) kendini öder.
- Geri kazanımın tamamen tahsil edildiği varsayılmıştır. Kayıp-kaçak etkisi dağıtım tarafında, GÖP dengesizliği ise tedarik/perakende tarafında doğar; iki kalem aynı kurumun kasasına girmeyebilir.

## Demo akışı
Ayrıntı: [DEMO.md](../DEMO.md). Önerilen kısa yol: Demo modunu açın → Canlı İzleme → Örnek vaka galerisi → Canlı saldırı.

## 11 jüri sorusu: hızlı cevap kartı

1. **Veri gerçek mi, sentetik katman nedir?** Tüketim, hava durumu ve resmî tatiller gerçektir (Smart Meters in London, DarkSky, UK tatilleri). Saldırılar, OSOS logları, trafo ölçümleri ve harita konumları bizim eklediğimiz simülasyon katmanıdır; saldırı enjekte etmeden başarım ölçülemez, bu yüzden panelde açıkça etiketli.
2. **Panelde %100 görüyoruz, başarım %100 mü?** Hayır. Canlı sekmedeki yüzde, 300 karar ağacının "saldırı" oyu oranıdır ve model o sayaçlarda eğitim içi puanlandığı için uçlara yakın çıkar. Resmî başarım 5 katlı trafo-gruplu çapraz doğrulamadan gelir: F1 %98,1 (ROBUST %98,8).
3. **Gerçek şebekede de %98,1 çıkar mı?** Bunu iddia etmiyoruz: Londra aboneleri Türkiye aboneleri değildir ve saldırıları biz tasarladık. Rakam kontrollü bir deneyin sonucudur; gerçek doğrulama için pilot veri istiyoruz.
4. **Hem saldırıyı hem tespiti siz yazdınız, yanlılık yok mu?** Var, sınırlamalarda belirttik. Azaltmak için eşiği bilen saldırgan ve hiç görülmemiş saldırı deneyleri yaptık (recall %11'e kadar düşüyor, fizik koruması kaçan trafoların %71'inde alarm veriyor); bağımsız doğrulama için dış veri gerekir.
5. **En zayıf noktanız?** SKTT limit kaçırma: ağ izi bırakmaz, recall %85 (ROBUST %95) ve trafoda saatlik ölçüme bağlı. %15 ve altı sabırlı ölçekleme de kör noktadır.
6. **Sadece tüketime bakan model neden yetmiyor?** Klasik model sayaç tüketiminin toplamına ve saatlik dağılımına bakar (F1 %71,4); tatil ve doğal düşüşleri saldırıdan ayıramaz (8/52 doğal düşüşte yanlış alarm, MASS-Kalkan 0/52). Ağ logu ve trafo enerji dengesi bu ayrımı ve SKTT ile paket tekrarındaki farkı (%50 → %85, %30 → %100) sağlar.
7. **Tarife kaydırmada günlük toplam aynı, klasik model nasıl yakalıyor?** Klasik model akşam ve gece payı değişimini görür, bu yüzden bu vektörde çapraz doğrulama recall'u zaten %100'dür. Replay/optik/tarife için %100'ün sentetik log imzasının ayırt edici olmasından da etkilendiğini, gerçek OSOS trafiğinde garanti olmadığını açıkça söylüyoruz.
8. **Yanlış alarm faturalandırmayı nasıl etkiler?** Yalnız yüksek skorlu vakalar karantinaya alınır ve saha ekibi göndermeden önce uzaktan doğrulama önerilir; masum tatil ve doğal düşüşlerde çapraz doğrulamada yanlış alarm %0,0 (ROBUST %0,1). Gerçek şebekede bu oranı pilotla ölçmeden garanti etmiyoruz.
9. **Aydem ve Gediz ile ilişkiniz nedir?** Yarışmanın sponsor ve iş ortaklarıdır; projeyle resmî bir kurumsal ortaklık, onay ya da veri paylaşımı beyanımız yoktur (panelde bu not yazılıdır). Pilot için görüşme talep etmek istiyoruz.
10. **SKTT 3.000 kWh sınırı Türkiye'de nasıl işliyor, siz neyi modellediniz?** PoC'de yıllık 3.000 kWh eşiğini bir politika parametresi olarak modelledik ve eşiğin hemen altında kalmaya çalışan küçültmeyi test ettik. Güncel mevzuat değerini ve uygulamasını pilotta kurumla doğrulamak gerekir; bunu kesin hukuki bilgi olarak sunmuyoruz.
11. **Delil değiştirilemezliği, model güvenliği ve ölçek?** Her vaka önceki kaydın SHA-256 özetine bağlanır, bir bayt değişirse zincir bozulur (teknik bütünlük kanıtıdır, tek başına hukuki delil değildir); model dosyası imzalıdır. PoC 800 sayaç ve 15 günde çalışır (tüm hat ~40 sn); milyon sayaç ve gerçek zamanlı akış henüz test edilmedi, mimari paralelleştirmeye uygundur ama bu ölçülmüş sonuç değil beklentidir.

## Konuşmacı için üç altın kural
- Rakamı söylerken kaynağını da söyleyin ("çapraz doğrulama", "simüle saldırı").
- Zayıf noktayı jüri bulmadan siz söyleyin; panelde ayrı bir sekmesi var.
- Canlı demoda bir şey takılırsa F5; olmazsa `outputs/kanit_grafigi.png` ve örnek adli rapor yedek.
