# MASS-Kalkan | Sunum iskeleti ve jüri soruları

**Marka:** MASS-Kalkan · *Sayaca değil, fiziğe güven.* · Mergen Ekibi, Ege Üniversitesi Siber Güvenlik MYO
**Süre varsayımı:** kısa sunum (~5 dk) + canlı demo (~3 dk). Slaytları süreye göre kısaltın; her slaytın altındaki cümle konuşma notudur.

## Slayt iskeleti (7 slayt)

| # | Başlık | İçerik | Konuşma notu |
|---|---|---|---|
| 1 | Kapak | Logo, ad, slogan, ekip | "MASS-Kalkan: sayaca değil, fiziğe güven." |
| 2 | Problem | Akıllı sayaç raporu sahtelenebilir: tüketim düşürme, paket tekrarı (replay), optik port, tarife kaydırma, SKTT 3.000 kWh limit kaçırma | "Sayaç kendi başına doğru söylemeyebilir; hata değil, kasıtlı manipülasyon da var." |
| 3 | Çözüm | Üç bağımsız kaynak: sayaç tüketimi + OSOS ağ logu + trafo enerji dengesi. Karar delille birlikte SHA-256 zincirine yazılır | "Saldırgan sayacı yalanlayabilir ama trafodaki enerjiyi yalanlayamaz." |
| 4 | Mimari | README'deki akış şeması (veri, red team, ağ güvenliği, tespit motoru, adli bilişim, panel) | "Her katman bağımsız; model tek karar noktası değil, fizik koruması ve kural motoruyla birleşiyor." |
| 5 | **Canlı demo** | Panelde Demo modu: canlı izleme, canlı saldırı, delil zinciri | "Şimdi gerçek veriyle çalışan paneli gösteriyoruz." |
| 6 | Sonuçlar ve dürüst sınırlar | Sadece tüketim F1 %71,9, MASS-Kalkan F1 %97,4, yanlış alarm %0 (800 gerçek sayaç, DTR-gruplu 5 katlı çapraz doğrulama). SKTT recall %80; %15 altı ölçekleme kör nokta; saldırılar, loglar, trafo ölçümü sentetik | "Neyin gerçek, neyin tasarlanmış olduğunu ve zayıf noktamızı biliyoruz." |
| 7 | Sonraki adım | Dağıtım şirketi verisiyle pilot: gerçek sayaç + trafo saatlik ölçümü + OSOS logu (anonim) | "Bir sonraki adım, tasarım yanlılığını gerçek veriyle test etmek." |

## Demo akışı (Demo modu açıkken panel adım adım yönlendirir)
Ayrıntı: [DEMO.md](../DEMO.md). Özet: Canlı İzleme → Bölgesel Harita → **Canlı saldırı** → Model kıyaslama → Delil zinciri + tahrifat testi → Sınırlar.

## Jüri soruları (10) ve dürüst cevaplar

1. **Veri gerçek mi?** Tüketim, hava durumu ve resmî tatiller gerçektir (Smart Meters in London, DarkSky, UK tatilleri). Saldırılar, OSOS logları ve trafo ölçümü bizim eklediğimiz sentetik katmandır. Saldırıyı enjekte etmeden tespit başarımı ölçülemez, bu yüzden bu katman gereklidir ve panelde açıkça etiketlidir.
2. **%97,4 F1 gerçek şebekede de çıkar mı?** Hayır, bunu iddia etmiyoruz. Londra hanehalkı Türkiye aboneleri değildir ve saldırıları kendimiz tasarladık. Rakam, kontrollü bir deneyin sonucudur. Gerçek doğrulama için pilot veri istiyoruz.
3. **Tasarım yanlılığı yok mu, hem saldırıyı hem tespiti siz yazdınız?** Var, bunu sınırlamalarda belirttik. Azaltmak için eşikleri bilen (uyarlanabilir) saldırgan senaryosu ve "hiç görülmemiş saldırı" deneyi yaptık; orada model recall'u %11'e kadar düşüyor, trafo düzeyindeki fizik koruması ise saldırganın kaçtığı trafoların %71'inde alarm veriyor. Bağımsız doğrulama için dış veri gerekir.
4. **En zayıf noktanız nedir?** SKTT limit kaçırma: ağ izi bırakmaz. Recall %80, ve bu trafoda saatlik ölçüm bulunmasına bağlı. Ölçüm çok gürültülüyse baseline düzeyine (%50) yaklaşır. %15 ve altı küçük, sabırlı ölçekleme de kör noktadır.
5. **Sadece sayacın tüketim verisine bakan basit bir model neden yetmiyor?** Baseline F1 %71,9 ve yanlış alarm oranı daha yüksek; gerçek tatil ve doğal tüketim düşüşlerini saldırıdan ayıramıyor (baseline: 8/52 doğal düşüşte yanlış alarm, MASS-Kalkan: 0/52). Ağ logu ve trafo enerji dengesi bu ayrımı sağlıyor.
6. **Replay/optik/tarife için %100 recall şüpheli görünüyor.** Haklısınız: bu, sentetik log imzasının ayırt edici olmasından kaynaklanıyor. Gerçek OSOS trafiğinde aynı ayrım garanti değil; bunu sınırlamalarda yazdık.
7. **Model saldırıya uğrarsa ne olur (yapay zekâ güvenliği)?** Model dosyası SHA-256 (isteğe bağlı HMAC) ile imzalanır, imzası tutmayan model yüklenmez. Girdi verisi güvenilir hash ile doğrulanır, veri doğrulama katmanı imkânsız okumaları yakalar. Model tek karar noktası değil: kural motoru ve fizik koruması ile birleşir (derinlemesine savunma).
8. **Delil değiştirilemezliği nasıl sağlanıyor?** Her vaka bir öncekinin SHA-256 özetine bağlanır (zincir). Bir bayt değişirse o kayıt ve sonrakiler doğrulanamaz; panelde tahrifat testiyle gösteriyoruz. Not: bu zincir tek başına hukuki delil değildir, teknik bütünlük kanıtıdır.
9. **Bir dağıtım şirketine ne kazandırır, rakam var mı?** Panelde "Ölçek ve etki hesaplayıcı" var, ama bu ölçüm değil varsayımlara dayalı tahmindir (sayaç sayısı, sahtecilik yaygınlığı ve doğrulama oranı girdileri sizin). Gerçek değer, ağdaki gerçek sahtecilik oranına bağlıdır; bunu pilotla ölçmek istiyoruz.
10. **Ölçeklenir mi, gerçek zamanlı çalışır mı?** PoC 800 sayaç ve 15 günlük pencerede çalışıyor; tüm hat yaklaşık 40 saniyede koşuyor. Milyonlarca sayaç ve gerçek zamanlı akış için henüz test etmedik; özellik çıkarımı sayaç başına bağımsız ve trafo bazlı olduğu için paralelleştirmeye uygun, ama bu bir mimari beklentidir, ölçülmüş bir sonuç değildir.

## Konuşmacı için üç altın kural
- Rakamı söylerken kaynağını da söyleyin ("çapraz doğrulama", "sentetik saldırı").
- Zayıf noktayı jüri bulmadan siz söyleyin; panelde ayrı bir sekmesi var.
- Canlı demoda bir şey takılırsa F5, olmazsa `outputs/kanit_grafigi.png` ve örnek adli rapor yedek.

11. **Tarife kaydırmada günlük toplam aynı, klasik model nasıl yakalıyor?** Klasik model (Model A) yalnız toplama değil saatlik dağılıma da bakar (akşam ve gece payı değişimi); bu yüzden tarife kaydırmada çapraz doğrulama recall'u %100'dür. Klasik modelde olmayanlar ağ logu, trafo enerji dengesi ve hava/tatil özellikleridir; fark SKTT (%50 → %80) ve paket tekrarında (%30 → %100) ortaya çıkar.
