# MASS-Kalkan PoC — Proje Anayasası ve Ajan Kuralları

Bu depo, **Mergen Ekibi (Ege Üniversitesi Siber Güvenlik MYO)** tarafından **21 Aralık 2026** finali için geliştirilen **MASS-Kalkan** (Akıllı Sayaç Siber-Fiziksel Veri Bütünlüğü Platformu) projesidir. Hem Baş Orkestratör (Antigravity) hem de Claude Code CLI (`claude -p`) aşağıdaki kurallara kesin olarak uymalıdır.

## 1. Değişmez Metrik Referansları
Tüm dokümantasyon (`README.md`, `DEMO.md`, `docs/SUNUM.md`), panel ve testler `outputs/metrics.json` ve `outputs/robust_metrics.json` kaynaklarıyla tutarlı olmalıdır:
- **Klasik (Sadece Tüketim — Baseline):** F1 **%71,4** (Precision %74,3, Recall %68,8, FPR %2,6)
- **MASS-Kalkan (Hibrit Model B):** F1 **%98,1** (Precision %100,0, Recall %96,2, FPR %0,0)
- **ROBUST Füzyon (Model B + OSOS Kural + Fizik Koruması):** F1 **%98,8** (Precision %98,8, Recall %98,8, SKTT Recall %95, FPR **%0,1**)
- Değerlendirme yöntemi: **800 gerçek sayaç**, **DTR-gruplu 5 katlı çapraz doğrulama (`GroupKFold(5)`)**.

## 2. Arayüz ve Tasarım Kuralları (`dashboard/app.py`)
- **Beyaz kurumsal tema:** `.streamlit/config.toml` (`base = "light"`, `#FFFFFF` zemin, `#0052CC` ana vurgu, `#0F172A` metin) korunur.
- **Sıfır emoji:** Panelde (`dashboard/app.py`), butonlarda, sekme başlıklarında, metrik kartlarında ve demo akışında **hiçbir emoji kullanılmaz**. Kurumsal tipografi, sade metin veya gerekirse temiz SVG/CSS rozetleri kullanılır.
- **`st.sidebar` yok:** Yan menü (`st.sidebar`) kesinlikle kullanılmaz ve gizli kalır; tüm gezinme üst sekmeler ve sayfa içi kontrollerle yapılır.

## 3. Veri Dürüstlüğü ve Şeffaflık
Her ekranda ve raporda gerçek ile sentetik ayrımı açıkça korunur:
- **GERÇEK VERİ:** 800 Londra hanesinin saatlik tüketimi (*Smart Meters in London*), günlük sıcaklık (*DarkSky*), İngiltere resmî tatilleri (*UK Bank Holidays*), doğal tatil ve tüketim düşüşleri.
- **SİMÜLE / SENTETİK KATMAN:** 4 FDIA saldırısı (`SKTT_3000_EVASION`, `OSOS_PACKET_REPLAY`, `OPTICAL_PORT_TAMPER`, `TARIFF_TIME_SHIFT`), OSOS ağ logları, sanal trafo (DTR) gruplaması/ölçümü ve CBS harita koordinatları.
- Zayıf noktalar (SKTT recall %85 / ROBUST %95, %15 altı ölçekleme kör noktası, Londra ≠ Türkiye) gizlenmez.

## 4. Geliştirme, Doğrulama ve İş Akışı
- Python ortamı: `.\.venv\Scripts\python.exe` (Windows PowerShell).
- Kod değişikliklerinden sonra mutlaka doğrulama çalıştırılır:
  ```powershell
  .\.venv\Scripts\python.exe tests\smoke_test.py
  ```
- Pandas 4+ uyumluluğu: `.dayofweek` yerine `.day_of_week` kullanılır; uyarı (warning) bırakılmaz.
- Büyük kapsamlı kod/refactoring işleri `claude -p` ile yapılır; `git diff`, `smoke_test.py`, tarayıcı UI doğrulaması ve Git yönetimi Baş Orkestratör tarafından onaylanır.
- Repo dışı veya ham veri dizinine (`C:\london_raw`) yazma yapılmaz; yalnızca proje içi dosyalarda çalışılır.
