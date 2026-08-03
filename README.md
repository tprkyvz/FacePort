# portscanner

Nmap-benzeri bir port tarayıcı + web dashboard. Kendi VM'lerin ve CTF
ortamların için, tek binary olarak çalışır.

## Durum

**Faz 1:** TCP connect scan + banner/servis tahmini, web dashboard, SQLite
tarama geçmişi. Root/setcap gerekmiyor.

**Faz 2:** TCP SYN (stealth) scan eklendi (`gopacket`/`pcap` tabanlı raw
paket gönderimi + ARP/route çözümleme). Root olmadan çalışabilmesi için
binary'ye `setcap` uygulanması gerekiyor (aşağıya bak).

**Faz 3 (bu sürüm):** UDP scan eklendi. SYN scan ile aynı raw
capture altyapısını (pcap handle, route/ARP çözümleme) kullanır; UDP probe
gönderip aynı anda gelebilecek UDP cevabını veya ICMP port-unreachable
(type 3, code 3) mesajını yakalar. `dst port unreachable` içine gömülü
orijinal UDP başlığı ayrıştırılarak hangi portun kapalı olduğu bulunur.
Bazı sessiz kalan yaygın servisler için (DNS/53, NTP/123) protokole uygun
minimal tetikleyici payload gönderilir; diğer portlara boş datagram
gönderilir (nmap'in varsayılan davranışına benzer).

Sıradaki faz: cila (Faz 4 — tarama profilleri, export, opsiyonel OS
fingerprinting).

## Çalıştırma

### TCP connect scan (root gerekmez)

```sh
make build
./portscanner
```

### TCP SYN / UDP scan (raw capture yetkisi gerekir)

SYN ve UDP scan raw socket ile paket gönderip yakaladığı için CAP_NET_RAW /
CAP_NET_ADMIN gerektirir. Tüm sunucuyu sudo ile çalıştırmak yerine sadece
binary'ye bu yetkileri vermek önerilir:

```sh
make setcap   # go build + sudo setcap cap_net_raw,cap_net_admin+eip ./portscanner
./portscanner # artık sudo'suz SYN ve UDP scan çalışır
```

**Not:** `go build` her çalıştığında yeni bir binary (yeni inode) oluşur ve
setcap yetkisi kaybolur — her derlemeden sonra `make setcap`'i tekrar
çalıştırmak gerekir. Dashboard'daki "TCP SYN" ve "UDP" seçenekleri
`/api/healthz` üzerinden gerçek zamanlı olarak bu yetkinin olup olmadığını
kontrol eder; yetki yoksa seçenekler devre dışı görünür.

Varsayılan olarak `http://127.0.0.1:8080` adresinde dinler, tarama
geçmişini `~/.portscanner/scans.db` dosyasında tutar.

Flags:

- `-addr` — dinlenecek adres (varsayılan `127.0.0.1:8080`)
- `-db` — SQLite veritabanı yolu

## Bilinen sınırlamalar

- **SYN/UDP scan `127.0.0.1`'e karşı çalışmaz.** Linux'ta loopback'e ham
  Ethernet çerçeveli paket enjeksiyonu güvenilir değil — libpcap'in
  loopback yakalamalarında gösterdiği Ethernet başlığı yalnızca görüntüleme
  amaçlı sentetik bir başlık, gönderim tarafında kernel bunu aynı şekilde
  işlemiyor, paketler sessizce düşüyor. Gerçek bir arayüz üzerinden
  (Docker köprüsü, sanal/fiziksel NIC — yani asıl kullanım senaryosu olan
  VM/CTF hedefleri) sorunsuz çalışır; SYN scan bu `docker0` üzerinden
  gerçek bir container'a karşı test edilip `nmap -sT` ile birebir
  doğrulandı, UDP scan ise aynı şekilde bir echo/DNS/sessiz-port
  test seti kurularak `open` / `closed` / `open|filtered` durumlarının
  hepsi ayrı ayrı doğrulandı. Localde hızlı test etmek istersen loopback
  yerine bir Docker container'ı veya başka bir makineyi hedefle.
- **UDP scan hızı bilerek düşük tutuluyor (varsayılan ~150 pps).** Linux
  çekirdeği ICMP port-unreachable üretimini `icmp_ratelimit` ile sınırlar;
  bu limit aşılırsa kapalı portlar için ICMP hiç gelmez ve yanlışlıkla
  `open|filtered` görünür. Gerekirse `rate_pps` ile ayarlanabilir ama
  `MaxUDPRatePPS` (1000) üstüne çıkılamaz.

## Port spec formatı

- Tekli: `22`
- Liste: `22,80,443`
- Aralık: `1-1000`
- Karışık: `22,80,1000-2000`
- Preset: `top100` (yaygın ~100 port) veya `all` (1-65535)

## Test

```sh
go test ./...
```
