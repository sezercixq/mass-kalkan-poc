# MASS-Kalkan | Sunum iskeleti ve jüri soruları

**Marka:** MASS-Kalkan · *Sayaca değil, fiziğe güven.* · Mergen Ekibi, Ege Üniversitesi Siber Güvenlik MYO
**Süre varsayımı (21 Aralık 2026 final):** 3 dakikalık net pitch + kısa canlı demo (Demo modu → "60 Saniyelik Kasa Demo"). Slaytları süreye göre kısaltın; her slaytın altındaki cümle konuşma notudur.

## Slayt iskeleti (7 slayt)

| # | Başlık | İçerik | Konuşma notu |
|---|---|---|---|
| 1 | Kapak | Logo, ad, slogan, ekip | "MASS-Kalkan: sayaca değil, fiziğe güven." |
| 2 | Problem | Akıllı sayaç raporu sahtelenebilir: tüketim düşürme, paket tekrarı (replay), optik port, tarife kaydırma, SKTT 3.000 kWh limit kaçırma | "Sayaç kendi başına doğru söylemeyebilir; hata değil, kasıtlı manipülasyon da var." |
| 3 | Çözüm | Üç bağımsız kaynak: sayaç tüketimi + OSOS ağ logu + trafo enerji dengesi. Karar delille birlikte SHA-256 zincirine yazılır | "Saldırgan sayacı yalanlayabilir ama trafodaki enerjiyi yalanlayamaz." |
| 4 | Mimari | README'deki akış şeması (veri, red team, ağ güvenliği, tespit motoru, adli bilişim, panel) | "Her katman bağımsız; model tek karar noktası değil, fizik koruması ve kural motoruyla birleşiyor." |
| 5 | **Canlı demo** | Panelde Demo modu: canlı izleme, canlı saldırı, delil zinciri | "Şimdi gerçek veriyle çalışan paneli gösteriyoruz." |
| 6 | Sonuçlar ve dürüst sınırlar | Sadece tüketim F1 %71,9, MASS-Kalkan F1 %97,4, yanlış alarm %0,0 (ROBUST füzyonda F1 %98,1, yanlış alarm %0,1; 800 gerçek sayaç, DTR-gruplu 5 katlı çapraz doğrulama). SKTT recall %80; %15 altı ölçekleme kör nokta; saldırılar, loglar, trafo ölçümü sentetik | "Neyin gerçek, neyin tasarlanmış olduğunu ve zayıf noktamızı biliyoruz." |
| 7 | Sonraki adım | Dağıtım şirketi verisiyle pilot: gerçek sayaç + trafo saatlik ölçümü + OSOS logu (anonim) | "Bir sonraki adım, tasarım yanlılığını gerçek veriyle test etmek." |

## Demo akışı (Demo modu açıkken panel adım adım yönlendirir)
Ayrıntı: [DEMO.md](../DEMO.md). Özet: Canlı İzleme → Bölgesel Harita → **Canlı saldırı** → Model kıyaslama → Delil zinciri + tahrifat testi → Sınırlar.

## 3 dakikalık sahne pitch metni (~400 kelime, kesintisiz okunabilir)

**Giriş.** Sayaca değil, fiziğe güven. Biz Mergen Ekibi, Ege Üniversitesi Siber Güvenlik MYO. Geliştirdiğimiz MASS-Kalkan, akıllı sayaç verisine sahte veri enjeksiyonunu yakalayan bir siber-fiziksel veri bütünlüğü platformu.

**Sorun.** Akıllı sayaç, merkeze kendi tüketimini bildirir. Ama bu rapor sahtelenebilir: tüketim düşürülür, eski paketler tekrar oynatılır, optik porttan okuma sıfırlanır, tarife saati kaydırılır, ya da yıllık 3.000 kWh SKTT sınırının altında kalmak için rakam küçültülür. Sayaç yalan söyleyebilir; fakat o sayacı besleyen trafodaki enerji yalan söylemez. Türkiye'de dağıtım yapısı trafo bazlı olduğu için bu fizik kontrolü doğal olarak mümkün.

**Çözüm ve kanıt.** MASS-Kalkan üç bağımsız kaynağı birlikte okur: sayacın tüketimi, OSOS ağ logu ve trafo enerji dengesi. Bu, TRL 3-4 seviyesinde, uçtan uca çalışan bir proof-of-concept: veri, saldırı simülasyonu, tespit, harita, saha sevki ve adli delil aynı panelde. Tüketim, hava durumu ve resmî tatil verisi gerçek: 800 gerçek Londra hanesi. Saldırıları, OSOS loglarını ve trafo ölçümünü biz simüle ettik ve bunu açıkça söylüyoruz. Trafo gruplarına göre ayrılmış 5 katlı çapraz doğrulamada, yalnızca sayaç tüketimine bakan klasik modelin F1 skoru yüzde 71,9; MASS-Kalkan hibrit modelde yüzde 97,4; kural ve fizik katmanıyla ROBUST füzyonda yüzde 98,1. Yanlış alarm oranı yüzde 0,0 ile 0,1 arasında. Tatilde olan evi saldırgan sanmıyoruz.

**Saha.** Alarm bir ekranda kalmaz: CBS haritasında trafo kapsama alanı ve hane bazında konum görünür, tek tıkla saha ekibine iş emri açılır. Her vaka SHA-256 zincirine mühürlenir; tek bir kilovatsaat değişse zincir bozulur. Bir haneye tıkladığınızda ne olduğu, hangi kanıtın olduğu ve gerçekte ne kadar enerjinin gizlendiği, teknik bilgisi olmayan biri için bile okunabilir bir pencerede açılır. Şimdi bunu tek bir sabit vaka üzerinden, canlı gösteriyoruz.

**Dürüst sınır.** Zayıf noktamız SKTT limit kaçırma: ağ izi bırakmaz, recall'ı yüzde 80. Londra verisiyle elde ettiğimiz rakamlar Türkiye'de otomatik geçerli değil; bunu bir dağıtım şirketi verisiyle pilotta ölçmek istiyoruz.

**Gelir modeli.** Kâr ortaklığı yok; sayaç başına sabit yıllık lisans: bir milyon sayaçlık pilotta sayaç başına yıllık 1 TL, yani yılda 1 milyon TL; dört milyon sayaçta yılda 4 milyon TL. Ulusal ölçekte 21 dağıtım bölgesi için hacim kademeli lisans ve yönetilen siber güvenlik analitiği.

**Kapanış.** Sayaca değil, fiziğe güven. Dağıtım şirketlerine bir güvenlik katmanı değil, kayıp ve kaçak mücadelesinde kanıtlanabilir bir karar desteği sunuyoruz. Teşekkürler.

> Okuma süresi yaklaşık 3 dakika. Rakamlar `outputs/metrics.json` ve `outputs/robust_metrics.json` ile aynıdır (panelin hero şeridi bu dosyalardan okur).

## İş modeli (B2B SaaS, kâr ortaklığı yok, sayaç başına sabit yıllık lisans)

| Ölçek | Lisans | Yıllık gelir |
|---|---|---|
| Pilot (1 milyon sayaç) | 1,00 TL / sayaç / yıl | **1 milyon TL / yıl** |
| Tüm taban (4 milyon sayaç) | 1,00 TL / sayaç / yıl | **4 milyon TL / yıl** |
| Ulusal ölçek (21 dağıtım bölgesi + çoklu altyapı) | Hacim kademeli yıllık lisans + yönetilen siber güvenlik analitiği (SOC-as-a-Service) | Pilot sonrası belirlenir |

**Not (önemli):** 21,7 milyon TL gibi toplam etki ya da 27-135 TL/sayaç gibi geri kazanım hesapları **gerçekleşmiş ölçüm değil, varsayımlara dayalı örnek etki senaryosudur** (panelde "Ölçek ve etki hesaplayıcı"). Fiyatlandırma ekibin kararıdır; sahada ölçülmüş müşteri geliri yoktur.

## Demo akışı
Ayrıntı: [DEMO.md](../DEMO.md). Önerilen kısa yol: Demo modunu açın → **"60 Saniyelik Kasa Demo (Sabit Senaryo)"**: her seferinde aynı vaka (paket tekrarı, tohum 2026) ile saldırı → alarm, karantina ve saha iş emri → SHA-256 mühür ve "ZİNCİR BÜTÜN" doğrulaması. Zaman kalırsa Canlı İzleme → Örnek vaka galerisi → Canlı saldırı.

## 11 jüri sorusu: hızlı cevap kartı

1. **Veri gerçek mi, sentetik katman nedir?** Tüketim, hava durumu ve resmî tatiller gerçektir (Smart Meters in London, DarkSky, UK tatilleri). Saldırılar, OSOS logları, trafo ölçümleri ve harita konumları bizim eklediğimiz simülasyon katmanıdır; saldırı enjekte etmeden başarım ölçülemez, bu yüzden panelde açıkça etiketli.
2. **Panelde %100 görüyoruz, başarım %100 mü?** Hayır. Canlı sekmedeki yüzde, 300 karar ağacının "saldırı" oyu oranıdır ve model o sayaçlarda eğitim içi puanlandığı için uçlara yakın çıkar. Resmî başarım 5 katlı trafo-gruplu çapraz doğrulamadan gelir: F1 %97,4 (ROBUST %98,1).
3. **Gerçek şebekede de %97,4 çıkar mı?** Bunu iddia etmiyoruz: Londra aboneleri Türkiye aboneleri değildir ve saldırıları biz tasarladık. Rakam kontrollü bir deneyin sonucudur; gerçek doğrulama için pilot veri istiyoruz.
4. **Hem saldırıyı hem tespiti siz yazdınız, yanlılık yok mu?** Var, sınırlamalarda belirttik. Azaltmak için eşiği bilen saldırgan ve hiç görülmemiş saldırı deneyleri yaptık (recall %11'e kadar düşüyor, fizik koruması kaçan trafoların %71'inde alarm veriyor); bağımsız doğrulama için dış veri gerekir.
5. **En zayıf noktanız?** SKTT limit kaçırma: ağ izi bırakmaz, recall %80 ve trafoda saatlik ölçüme bağlı. %15 ve altı sabırlı ölçekleme de kör noktadır.
6. **Sadece tüketime bakan model neden yetmiyor?** Klasik model sayaç tüketiminin toplamına ve saatlik dağılımına bakar (F1 %71,9); tatil ve doğal düşüşleri saldırıdan ayıramaz (8/52 doğal düşüşte yanlış alarm, MASS-Kalkan 0/52). Ağ logu ve trafo enerji dengesi bu ayrımı ve SKTT ile paket tekrarındaki farkı (%50 → %80, %30 → %100) sağlar.
7. **Tarife kaydırmada günlük toplam aynı, klasik model nasıl yakalıyor?** Klasik model akşam ve gece payı değişimini görür, bu yüzden bu vektörde çapraz doğrulama recall'u zaten %100'dür. Replay/optik/tarife için %100'ün sentetik log imzasının ayırt edici olmasından da etkilendiğini, gerçek OSOS trafiğinde garanti olmadığını açıkça söylüyoruz.
8. **Yanlış alarm faturalandırmayı nasıl etkiler?** Yalnız yüksek skorlu vakalar karantinaya alınır ve saha ekibi göndermeden önce uzaktan doğrulama önerilir; masum tatil ve doğal düşüşlerde çapraz doğrulamada yanlış alarm %0,0 (ROBUST %0,1). Gerçek şebekede bu oranı pilotla ölçmeden garanti etmiyoruz.
9. **Aydem ve Gediz ile ilişkiniz nedir?** Yarışmanın sponsor ve iş ortaklarıdır; projeyle resmî bir kurumsal ortaklık, onay ya da veri paylaşımı beyanımız yoktur (panelde bu not yazılıdır). Pilot için görüşme talep etmek istiyoruz.
10. **SKTT 3.000 kWh sınırı Türkiye'de nasıl işliyor, siz neyi modellediniz?** PoC'de yıllık 3.000 kWh eşiğini bir politika parametresi olarak modelledik ve eşiğin hemen altında kalmaya çalışan küçültmeyi test ettik. Güncel mevzuat değerini ve uygulamasını pilotta kurumla doğrulamak gerekir; bunu kesin hukuki bilgi olarak sunmuyoruz.
11. **Delil değiştirilemezliği, model güvenliği ve ölçek?** Her vaka önceki kaydın SHA-256 özetine bağlanır, bir bayt değişirse zincir bozulur (teknik bütünlük kanıtıdır, tek başına hukuki delil değildir); model dosyası imzalıdır. PoC 800 sayaç ve 15 günde çalışır (tüm hat ~40 sn); milyon sayaç ve gerçek zamanlı akış henüz test edilmedi, mimari paralelleştirmeye uygundur ama bu ölçülmüş sonuç değil beklentidir.

## Konuşmacı için üç altın kural
- Rakamı söylerken kaynağını da söyleyin ("çapraz doğrulama", "simüle saldırı").
- Zayıf noktayı jüri bulmadan siz söyleyin; panelde ayrı bir sekmesi var.
- Canlı demoda bir şey takılırsa F5; olmazsa `outputs/kanit_grafigi.png` ve örnek adli rapor yedek.
