[Русский](../README.md) | [English](../README.md#english) | [中文](README.zh.md) | **Türkçe** | [Español](README.es.md) | [Deutsch](README.de.md)

<p align="center">
  <img src="../assets/readme/hero.svg" width="100%" alt="macOS DNS/VPN tanılama: tek çalıştırmada ağ kesiti alır ve alan adına erişimin hangi katmanda (DNS, tünel, TLS…) bozulduğunu gösterir">
</p>

<p align="center">
  <a href="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml"><img src="https://github.com/f0nwa/macos-dns-vpn-diagnostic/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="../LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <a href="#gereksinimler"><img src="https://img.shields.io/badge/platform-macOS-black.svg" alt="Platform: macOS"></a>
  <a href="../macos-dns-test.sh"><img src="https://img.shields.io/badge/shell-bash_3.2+-4EAA25.svg?logo=gnubash&logoColor=white" alt="Shell: Bash 3.2+"></a>
  <a href="../.github/workflows/ci.yml"><img src="https://img.shields.io/badge/linted-shellcheck-yellow.svg" alt="Linted with ShellCheck"></a>
</p>

**`macos-dns-test.sh`**, macOS üzerinde DNS, VPN/proxy ve ağ filtreleme sorunlarını tanılamak için geliştirilmiş bir betiktir. Tam bir ağ anlık görüntüsü (snapshot) alır, hedef alan adını her çözümleme (resolution) yolu üzerinden ve uçtan uca bir istekle kontrol eder; ardından en olası nedeni ve erişimin hangi katmanda koptuğunu bildirir. Sonuç olarak doğrudan destek ekibine gönderebileceğiniz bir metin raporu oluşturur.

- [Hızlı başlangıç](#hızlı-başlangıç)
- [Ne elde edersiniz](#ne-elde-edersiniz)
- [Nasıl çalışır](#nasıl-çalışır)
- [Klasör erişimi ve gizlilik](#klasör-erişimi-ve-gizlilik)
- [Gereksinimler](#gereksinimler)
- [Bayraklar](#bayraklar)
- [Katkıda bulunma](#katkıda-bulunma)
- [Lisans](#lisans)

## Hızlı başlangıç

```bash
DNS_DIAG_LANG=tr bash <(curl -fsSL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh")
```

(`DNS_DIAG_LANG=tr` isteğe bağlıdır: Türkçe macOS sistemlerde dil otomatik olarak seçilir.)

<details>
<summary>Önce indirip inceleyin, sonra çalıştırın</summary>

```bash
curl -fL "https://raw.githubusercontent.com/f0nwa/macos-dns-vpn-diagnostic/main/macos-dns-test.sh" -o /tmp/macos-dns-test.sh
DNS_DIAG_LANG=tr bash /tmp/macos-dns-test.sh
```

Yerel bir klondan: `./macos-dns-test.sh`.

</details>

Çalıştırdığınızda neler olur:

1. Betik kontrol edilecek alan adını sorar — Latin veya Kiril harfleriyle, `name.zone` biçiminde.
2. Yönetici parolasına neden ihtiyaç duyulduğunu açıklar (yazarken karakterler görünmez, bu normaldir) ve parolanızı ister: bazı kontroller `sudo` gerektirir.
3. Kiril (IDN) alan adları için `python3` gerekir. Kurulu değilse betik `Homebrew + python3` kurmayı veya punycode biçimini elle girmenizi önerir.
4. `7/12` adımında macOS bazı `~/Library` klasörlerine erişimi engelleyebilir. Bu durumda betik bu klasörleri listeler ve erişim izni vermeyi önerir — ayrıntılar için [Klasör erişimi ve gizlilik](#klasör-erişimi-ve-gizlilik) bölümüne bakın.
5. İşlem sonunda «Kontrol sonucu» bloğunu (karar, olası sorunlar, notlar) ve rapor yolunu gösterir; ardından rapor dosyasını seçili halde Finder'da açar — dosyayı doğrudan bir mesajlaşma uygulamasına veya e-postaya sürükleyebilirsiniz.
6. Terminal için «Tam Disk Erişimi» bu çalıştırma sırasında verildiyse, betik sonunda bu izni tekrar kapatmanızı hatırlatır.

Arayüz ve rapor dili macOS sistem diline göre seçilir (`ru|en|zh|tr|es|de`). Belirli bir dili zorlamak için çalıştırma komutunun başına `DNS_DIAG_LANG=tr` (veya `ru`, `en`, `zh`, `es`, `de`) ekleyin.

> [!WARNING]
> **Raporu göndermeden önce mutlaka gözden geçirin:** rapor yerel ve harici IP adresleri, ana bilgisayar adları, dosya yolları ve sistem günlüklerinden parçalar içerir. Veri toplamaya başlamadan önce betik toplanacak verilerin listesini gösterir ve rapor oluşturmak için onay ister (`--yes` ile otomatik onaylanır).

## Ne elde edersiniz

Geçerli klasörde `<user>_<host>_dns_diag_<YYYYMMDD_HHMMSS>.txt` raporu oluşturulur. Okumaya özet bölümlerinden başlamanız önerilir (aşağıdaki değerler örnektir):

```text
>> E2E_RESULT
url=https://example.com
resolve_phase=ok
connect_phase=ok
tls_phase=fail
http_phase=not_run
verdict=FAIL

>> PRIMARY_CLASSIFICATION
PRIMARY_CLASSIFICATION=tls_certificate_or_trust_issue
MOST_LIKELY_LAYER=tls
HUMAN_STATUS=TEST PARTIALLY PASSED: host is reachable, but TLS certificate failed trust verification

>> EXEC_SUMMARY
1. [HIGH/70] TLS certificate untrusted (layer=tls)
   evidence: connect ok, tls handshake fail
   next: check the certificate of the intercepting proxy/filter
```

Ardından `DNS_ONLY_RESULT` (her çözümleyici için sonuç), `EVIDENCE_MATRIX` (kanıt, güven düzeyi ve sonraki kontrol adımıyla birlikte tüm hipotezler), «DNS sorunlarının olası nedenleri» ve «Bilginize (sorun değil)» bölümleri gelir — şüpheli görünen ama aslında sorun olmayan durumlar burada yer alır (örneğin VPN üzerinden split-DNS kullanırken yerel DNS'in NXDOMAIN döndürmesi). Herhangi bir kontrol tamamlanamazsa raporun sonunda nedenini açıklayan **«RAPOR EKSİK»** (**REPORT INCOMPLETE**) bloğu bulunur.

## Nasıl çalışır

<p align="center">
  <img src="../assets/readme/how-it-works.svg" width="100%" alt="Dört aşama: sistem anlık görüntüsü (1–10. adımlar), DNS sunucuları ve rotalar (11. adım), VPN yolları, harici çözümleyiciler ve uçtan uca istek (12. adım), karar ve rapor">
</p>

**Sistem anlık görüntüsü (1–10. adımlar).** DNS ve proxy ayarları (`scutil`, `networksetup`), tüm anchor'larıyla birlikte PF güvenlik duvarı, ağ uzantıları (NetworkExtension) ve VPN/proxy süreçleri, launchd servisleri, yerel port dinleyicileri, kısa bir DNS trafik yakalaması ve `mDNSResponder`/NetworkExtension günlükleri toplanır.

**DNS sunucuları ve rotalar (11. adım).** Alan adı bulunan her DNS sunucusu (`scutil`, `networksetup`, `/etc/resolv.conf`) ve sistem çözümleyicisi üzerinden sorgulanır. Varsayılan rota, yönlendirme tablosu ve `utun` arayüzleri kaydedilir.

**VPN yolları, harici çözümleyiciler ve e2e (12. adım).** Alan adı, `/etc/resolver` ve `/etc/hosts` dikkate alınarak VPN (`utun`) dahil her arayüzün scoped çözümleyicileri üzerinden kontrol edilir. Ardından bağımsız Cloudflare ve Google çözümleyicileri (UDP-53, TCP-53, DoH) sorgulanır ve yanıtları sistem yanıtlarıyla karşılaştırılır. Böylece DNS'in yerel olarak bozuk ya da manipüle edilmiş mi olduğu, alan adının dışarıdan mı engellendiği veya yalnızca 53 numaralı portun mu filtrelendiği ortaya çıkar. Son olarak `curl` tüm zinciri test eder: resolve → connect → TLS → HTTP.

**Karar.** Toplanan bulgular katman bazında güven derecesine (HIGH/MED/LOW) sahip hipotezlere dönüştürülür: çözümleyici, tünel, rota, PF politikaları, trafik yakalayıcı, TLS, dış ağ.

Betiğin standart kontrollerin ötesinde tespit edebildikleri:

- **PF yönlendirme atlatmaları (routing bypass).** Yönlendirme tablosunu atlayarak trafiği başka yere yönlendiren, iç içe `com.apple/*` dahil tüm anchor'lardaki `route-to`, `rdr`, `divert-to` kuralları.
- **DPI atlatma araçları.** Servisler, süreçler, kurulum yolları ve PF anchor'ları üzerinden ZapretMac (Flowseal), zapret (`tpws`/`dvtws`), SpoofDPI, ByeDPI (`ciadpi`) tespiti. Betik aktif çalışan bir aracı yalnızca kurulu olandan ayırt eder ve nasıl durdurulacağını gösterir. Tipik belirti: DNS düzgün çalışır ancak VPN arkasındaki kaynaklara yapılan bağlantılar zaman aşımına kadar bekler; çünkü trafik tüneli atlayarak Wi-Fi/Ethernet üzerinden gider.
- **Split-DNS.** Alan adı yalnızca VPN üzerinden çözülüyorsa diğer DNS sunucularının yanıt verememesi sorun olarak işaretlenmez.
- **Tünel çakışması (tunnel overlay).** İki istemci aynı anda çalıştığında — örneğin Happ (xray) `127.0.0.1:10809` üzerinde sistem proxy'si ayarlarken kurumsal bir VPN (NGate, AnyConnect…) iç ağ rotalarıyla bir `utun` arayüzü açtığında — `ping`/`host` yönlendirme tablosunu izlediği için çalışır, ancak tarayıcılar isteği sistem proxy'sine gönderir ve trafik VPN dışına çıkar. Betik proxy'nin ve her `utun` arayüzünün sahibini belirler, tarayıcı isteğini sistem proxy'si üzerinden tekrarlar (`PROXY_E2E_RESULT`), doğrudan yolla karşılaştırır ve hangi alan adının istisnalara veya `direct` kuralına eklenmesi gerektiğini önerir. Ayrıca alan adını bir tünelin DNS'i çözerken trafiğin başka bir tünele veya VPN dışına gittiği rota çakışmalarını da yakalar. DNS çakışmalarında (iki VPN varken «fazladan» olanın DNS'inin çözümleyici sırasında öne geçmesi — örneğin Pritunl/OpenVPN'in NGate split-DNS üzerine 8.8.8.8 dağıtması) alan adına fiilen hangi çözümleyicinin hizmet verdiğini ve hangi tünele ait olduğunu saptar. `TUNNEL_ARBITRATION` bölümünde ve konsoldaki «Tüneller ve proxy'ler» bloğunda her istemciye bir rol atanır: **bırak** (alan adı bu istemci üzerinden çözülüp yönlendiriliyor), **çakışıyor** (DNS'i, rotayı veya tarayıcı trafiğini kesiyor) veya **etkilemiyor**. Çakışan istemci için doğrudan o istemcide sorunu nasıl düzeltebileceğinize dair öneri sunar.

## Klasör erişimi ve gizlilik

**Neler okunur.** Betik kapsamlı sistem bilgisi toplar: ağ ayarları, servisler, süreçler, güvenlik duvarı kuralları ve sistem günlükleri. `7/12` adımında `~/Library` içinde VPN/proxy uygulamalarının yapılandırmalarını **yalnızca klasör adlarına göre** arar — dosya içerikleri okunmaz; Apple sistem klasörleri (`com.apple.*`) ve kişisel veri klasörleri (Kişiler, Takvimler, Mail vb.) atlanır.

**macOS bir klasöre erişimi engellerse.** Bazı `~/Library` klasörleri (örneğin `Application Support/FileProvider`, `Caches/CloudKit`) herhangi bir izin penceresi göstermeden kapatılır ve yalnızca «Tam Disk Erişimi» (Full Disk Access) ile açılabilir. Bu durumda betik:

1. erişilemeyen klasörleri listeler ve erişim izni vermek isteyip istemediğinizi sorar;
2. «Sistem Ayarları → Gizlilik ve Güvenlik → Tam Disk Erişimi» bölümünü açar;
3. `Terminal` uygulamasını etkinleştirmenizi (listede yoksa: «+» → Uygulamalar → İzlenceler → Terminal) ve Enter'a basmanızı ister;
4. aramayı tekrarlar;
5. işlem sonunda Terminal için «Tam Disk Erişimi» iznini geri kapatmanızı hatırlatır: bu izin yalnızca betik çalışırken gereklidir (Sistem Ayarları → Gizlilik ve Güvenlik → Tam Disk Erişimi).

> [!TIP]
> macOS Terminal'i kapatmayı önerirse **«Daha Sonra»** seçeneğini seçin — aksi halde tanılama yarıda kesilir. Erişim hemen devreye girmezse betik Terminal'i yeniden başlatıp tanılamayı tekrar çalıştırmanızı ister.

Erişim izni vermek zorunlu değildir: tanılama devam eder ve `7/12` adımı konsolda ve raporda eksik olarak işaretlenir (`APP_CONFIG_SCAN_ACCESS` ve «RAPOR EKSİK» bloğu). Terminal'e daha önce verilmiş izinleri sıfırlamak için: `tccutil reset All com.apple.Terminal`.

**Harici istekler.** Varsayılan olarak betik bağımsız çözümleme kontrolü için herkese açık Cloudflare (`1.1.1.1`, `cloudflare-dns.com`) ve Google (`8.8.8.8`, `dns.google`) DNS/HTTPS servislerine; ayrıca harici IP adresini belirlemek için (doğrudan ve sistem proxy'si üzerinden) Rus (`yandex.ru`, `2ip.ru`, `ip.beget.ru`, `ip.mail.ru`) ve küresel (`1.1.1.1`, `api.ipify.org`, `ifconfig.me`, `icanhazip.com`) servislere bağlanır. `--no-external-dns` bayrağı ile devre dışı bırakılabilir.

## Gereksinimler

| Bileşen | | Açıklama |
| --- | --- | --- |
| macOS | zorunlu | macOS Tahoe 26 üzerinde test edildi |
| `bash` | zorunlu | sistemle gelen `/bin/bash` 3.2 yeterlidir |
| `sudo` | zorunlu | bazı kontroller yönetici yetkisi gerektirir |
| `dig` | önerilen | yoksa `nslookup` kullanılır |
| `python3` | isteğe bağlı | Kiril (IDN) alan adları için |
| `brew` | isteğe bağlı | betik onayınızla kendisi kurabilir |

## Bayraklar

Bayrak verilmeden çalıştırıldığında betik etkileşimli çalışır. Otomasyon için:

```bash
./macos-dns-test.sh --domain=example.com --yes --output=/tmp/report.txt
```

| Bayrak | Amaç |
| --- | --- |
| `--domain=<host>` | alan adını sorma |
| `--yes` | tüm sorulara «evet» yanıtı ver (Homebrew/python3 kurulumu dahil) ve klasör erişimi sorularını atla |
| `--output=<path>` | `./<user>_<host>_dns_diag_<ts>.txt` yerine özel rapor dosya yolu |
| `--no-external-dns` | harici DNS/DoH (Cloudflare, Google) ve harici IP tespit servislerine bağlanma |
| `--no-open` | işlem bitince raporu Finder'da açma |
| `--verify-integrity` | çalıştırmadan önce betiğin sha256 özetini `checksums.txt` ile karşılaştır (yalnızca yerel klondan, aşağıya bakın) |

Ortam değişkenleri: `DNS_DIAG_LANG=ru|en|zh|tr|es|de` arayüz dilini zorlar; `NO_COLOR=1` renkleri kapatır; otomatik algılama çalışmazsa `DNS_DIAG_BG=dark` veya `DNS_DIAG_BG=light` ile terminal arka planı belirtilebilir (koyu arka planda ipuçları parlak beyaz gösterilir). Etkileşimli terminal olmadığında ve CI ortamında betik klasör erişimi istemez ve Finder'ı açmaz. Çıktı terminale yönlendirilmediğinde renkler ve animasyonlar otomatik olarak kapatılır.

## Katkıda bulunma

<details>
<summary>Testler, linting, CI, git hook'ları ve bütünlük doğrulaması</summary>

### Testler ve linting

Testler Rusça arayüzle çalışır (`tests/lib/extract.bash` içinde `DNS_DIAG_LANG=ru` tanımlıdır); dil desteğini `i18n.bats` doğrular. [bats-core](https://github.com/bats-core/bats-core) testleri `tests/` dizinindedir. Fonksiyonları doğrudan `macos-dns-test.sh` içinden alırlar (`tests/lib/extract.bash`), bu sayede her zaman güncel kodu test ederler.

```bash
brew install bats-core shellcheck bash
shellcheck -S warning macos-dns-test.sh scripts/*.sh
bats tests/*.bats
```

> [!NOTE]
> Sistemle gelen `/bin/bash` 3.2 altında bats, adında Kiril harfi bulunan testleri bulamaz (`bats: unknown test name`); bu nedenle bats'ın Homebrew ile kurulan bash altında çalıştırılması gerekir. Buna karşın `cli_flags.bats` içindeki tam betik çalıştırması kullanıcı ortamıyla aynı olacak şekilde yine `/bin/bash` ile yürütülür.

| Dosya | Neyi test eder |
| --- | --- |
| `cli_flags.bats` | bayraklar ve betiğin tam etkileşimsiz çalıştırılması |
| `hypotheses.bats` | hipotez motoru ve güven düzeyleri |
| `split_dns.bats` | VPN üzerinden split-DNS varken yerel DNS'ten dönen NXDOMAIN |
| `external_consistency.bats` | harici ve sistem çözümleyicilerinin yanıt karşılaştırması |
| `device_ips.bats` | rapor toplama onayı, yerel IPv4/IPv6 + APIPA ayrıştırma, harici IP'ler (Rus ve küresel havuzlar, proxy) |
| `dpi_bypass.bats` | anchor'lardaki PF yönlendirmeleri ve DPI atlatma imzaları |
| `app_config_scan.bats` | 7. adımda yapılandırma araması, erişilemeyen klasörler ve erişim istemi |
| `regex_regression.bats` | `scutil --dns` çıktısının ayrıştırılması |
| `report_capture.bats` | `tcpdump` aracının zaman aşımından sonra rapora paket yazmaması |
| `spinner.bats` | spinner'ın takılmaması ve bash 3.2 uyarıları basmaması |
| `reveal_report.bats` | raporun Finder'da açılması ve açılmaması gereken durumlar |
| `detail_color.bats` | terminal arka planına göre ipucu rengi seçimi |
| `i18n.bats` | dil seçimi, yardım çıktısı ve çevrilmemiş metin kontrolü |

Kullanıcıya gösterilen her metin `tx` çeviri mekanizmasından geçer; çevrilmemiş bir dize kaldığında `i18n.bats` başarısız olur.

CI (`.github/workflows/ci.yml`), her push ve PR'da `macos-latest` üzerinde ShellCheck ve tüm testleri çalıştırır.

### Git hook'ları ve bütünlük doğrulaması

```bash
./scripts/install-git-hooks.sh
```

`.githooks/pre-commit` hook'u, `macos-dns-test.sh` commit edilirken `# Last Modified:` ve `SCRIPT_VERSION` içindeki tarihi günceller ve `checksums.txt` dosyasını yeniden hesaplar.

`--verify-integrity` betiğin özetini (hash) alıp `checksums.txt` ile karşılaştırır — bu, yerel klonu kazara bozulmalara karşı korur. Bu bayrak yalnızca betiğin yanında `scripts/integrity-lib.sh` bulunduğunda çalışır; yani `curl` ile doğrudan çalıştırmada kullanılamaz. İndirme sırasında kurcalamaya karşı koruma için `integrity-lib.sh`, `minisign` imzasını (`VERIFY_MODE=strict` + `DNS_DIAG_MINISIGN_PUBKEY`) destekler, ancak depoda henüz imza anahtarları tanımlanmamıştır.

</details>

## Lisans

MIT — bkz. [`LICENSE`](../LICENSE).
