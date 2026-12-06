# Worker DoH VPN Android v0.1.1 — eksperimental

Klien Android khusus untuk backend **Worker DoH VPN UI v0.1.1** (`custom-dns-stream-v1`). Bukan klien APK Rail DoH IP-packet lama dan bukan VLESS/Trojan/WebSocket.

## Status uji perangkat

APK v0.1.1 sudah dicoba pengguna pada HP: sebagian trafik TCP dan DNS berjalan, tetapi banyak situs gagal. Diagnosis kegagalan TCP masih terlalu umum. Belum ada perbaikan yang diklaim untuk masalah tersebut, dan uji video belum dikonfirmasi. Ini rilis eksperimental dengan keterbatasan Worker-only, bukan VPN serbaguna yang sudah selesai.

## Pakai di HP

1. Install APK release `Worker-DoH-VPN-v0.1.1-universal.apk`.
2. URL awal sudah diisi `https://durable-object-starter.storage-sg1.workers.dev`. URL ini dapat diganti; aplikasi menambahkan `/vpn/dns-query` secara otomatis.
3. Buka UI Worker di browser, login admin dan salin **token VPN**. Masukkan ke aplikasi. Jangan masukkan password admin `ADMIN_KEY` sebagai token VPN.
4. Tekan Sambungkan dan setujui izin VPN Android. Izinkan notifikasi jika diminta.
5. Mulai dengan halaman HTTPS Google. Uji beberapa aplikasi dan satu unduhan kecil. Jangan menyimpulkan video/game/speedtest akan bekerja dari halaman yang berhasil terbuka.
6. Tekan Putuskan. Pastikan indikator VPN Android hilang dan koneksi normal kembali.
7. Jika gagal, tekan **Salin Diagnosis** dan kirim teksnya. Diagnosis berisi hitungan trafik/tahap kegagalan tanpa token.

## Lingkup

- Android 8.0+ / API 26+, target API 35.
- Satu APK untuk **ARM64-v8a + ARM32/armeabi-v7a**. Tidak memuat binary x86/x86_64.
- Menangkap rute IPv4 dan IPv6 seluruh HP melalui VpnService, tanpa pengecualian aplikasi.
- **Hanya TCP IPv4 dan DNS** yang diteruskan oleh desain ini.
- IPv6 dan UDP umum tidak diteruskan, bukan dialihkan langsung ke internet. ICMP tidak didukung.
- Permintaan DNS AAAA biasa dijawab lokal tanpa data agar aplikasi lebih memilih IPv4. Ini bukan negative answer DNSSEC yang otoritatif. DoH/DoT aplikasi, SVCB/HTTPS dan petunjuk IPv6 lain tidak ditulis ulang.
- UDP/53 diterjemahkan ke DNS dalam HTTPS; TCP/53 juga ditangani sebagai pertukaran DNS. QUIC/UDP game tidak didukung. Sebagian aplikasi akan fallback ke TCP, sebagian tidak.
- Cloudflare melarang sebagian tujuan TCP termasuk rentang IP Cloudflare. Situs, video atau speedtest tertentu tetap dapat gagal.
- Bukan DNSTT, bukan bypass kuota DNS, bukan jaminan anonimitas. Kuota dan biaya Worker/Durable Objects tetap berlaku.
- Pergantian jaringan memerlukan sambung ulang. Tidak menyediakan always-on, auto-reconnect, atau kill switch persisten.
- Status "VPN aktif" berarti TUN/native core lokal berjalan setelah probe server, bukan bukti semua aplikasi terhubung.

## Keamanan dan penyimpanan

- **Tidak ada token VPN atau password admin bawaan di APK/source aplikasi.** Token diisi pengguna.
- URL dan token disimpan terenkripsi AES-GCM memakai kunci Android Keystore, persisten setelah aplikasi dibuka ulang. Tombol Lihat/Sembunyikan dan Hapus tersedia.
- Backup dan transfer data aplikasi dinonaktifkan. Isi formulir tidak disimpan lewat instance state dan layar memakai FLAG_SECURE.
- Transport Worker memakai HTTPS dengan verifikasi sertifikat sistem. Tidak ada opsi Allow insecure.
- Koneksi ke Worker dibuka melalui objek Android `Network` dari jaringan dasar, untuk menghindari loop ke VPN sendiri. Pengujian ini belum memvalidasi mekanisme tersebut pada HP fisik.
- Token SOCKS lokal acak dibuat per koneksi VPN. File konfigurasi native dibuat pada penyimpanan privat dan dihapus saat cleanup.
- Putuskan menutup TUN terlebih dahulu dan membatalkan koneksi bridge sebelum penghentian native selesai. Perilaku lifecycle/izin Android tetap perlu diuji pada HP nyata.
- Source ZIP tidak menyertakan private signing key. Private signer tersimpan terpisah untuk update aplikasi selanjutnya.

## Arsitektur

Aplikasi HP → TUN VpnService → native `hev-socks5-tunnel` → SOCKS lokal berpassword → Java WorkerClient → HTTPS POST `/vpn/dns-query` → Cloudflare Worker + sesi TCP Durable Object → tujuan TCP.

Wire protocol: DNS question `vpn.worker.invalid. IN TXT`, EDNS option 65001; frame versi 1 dengan offset TX/RX dan session ID 32 lowercase hex pada `X-Worker-Session`. Upload maksimum 16 KiB per request, downlink maksimum 32 KiB per poll. HTTP retry mempertahankan ID/sequence/ack; server menduplikasi balik byte downlink yang belum diakui, dan menghindari upload ganda. Satu sesi mempunyai batas offset uint32 dan batas umur/idle server. Sesi aktif tidak pulih saat Durable Object direstart/evict/deploy.

## Validasi yang dilakukan

- Backend: 25 tes otomatis pada project server sebelumnya, termasuk wire, auth, upload retry, ACK, half-close dan buffer.
- Server publik pengguna: authenticated probe, TCP HTTP Google 204, serta HTTPS Google 200 dengan verifikasi sertifikat endpoint aktif.
- Java yang dipakai APK: validasi profil dan offset unsigned, DNS A/AAAA, SOCKS TCP, transfer echo 512 KiB, half-close, UDP DNS, penolakan IPv6 dan pembuangan UDP umum.
- Fixture sengaja menghilangkan satu respons upload dan satu respons poll; transfer tetap utuh tanpa duplikasi.
- Java bridge yang sama diuji ke server publik: DNS, SOCKS TCP dan inner HTTPS Google menghasilkan HTTP 200, sertifikat diverifikasi.
- Pengujian Java host memakai stub Network/VpnService untuk kompilasi. **Bukan uji fisik Android, JNI, TUN, Keystore, antarmuka, atau lifecycle layanan oleh lingkungan build.** Uji pengguna sesudah APK dibagikan menunjukkan trafik sebagian berhasil, bukan validasi menyeluruh.

Hasil build/signature/lint akhir dicatat di `VALIDATION.md` setelah verifikasi artifact.

## Build source

Gunakan JDK 17, Android SDK platform 35 dan build-tools 35.0.0, serta koneksi internet untuk dependensi Gradle. Isi `local.properties` dengan lokasi SDK sendiri; file spesifik lingkungan build tidak disertakan dalam source ZIP.

```sh
printf 'sdk.dir=/path/to/android-sdk\n' > local.properties
chmod +x gradlew
./gradlew --no-daemon --max-workers=1 :app:assembleRelease :app:lintRelease
```

Output build source adalah APK **unsigned**. Tanda tangani dengan private keystore milikmu sendiri. APK yang ditandatangani kunci berbeda tidak dapat menggantikan APK release yang dibagikan di sesi ini; gunakan applicationId berbeda atau uninstall versi lama jika memilih signer sendiri.

## Tes Java lokal

Gunakan Node.js 22+ dan JDK 17:

```sh
node tests/run.mjs
```

Fixture HTTP/echo otomatis dibuat pada port loopback sementara dan dihentikan setelah tes. Folder `tests/server` berisi salinan modul protokol server untuk fixture; tidak dipakai di APK.

Tes live opsional:

```sh
node tests/run.mjs live
```

Tes live membutuhkan environment `WORKER_BASE` dan `VPN_TOKEN` yang diisi sendiri melalui mekanisme aman. Jangan menaruh token dalam URL, source atau log. Tes hanya melakukan probe, DNS dan request HTTPS Google; tidak mengubah pengaturan admin server.

## Komponen pihak ketiga

Native `hev-socks5-tunnel` memakai revisi `0bdd8569092169ee86d34f0cd341e1180327c3ca`, dibangun untuk dua ARM ABI, dengan SHA-256 pada `NATIVE-SHA256SUMS.txt`. Helper JNI tetap memakai package `hev.htproxy` agar cocok dengan library. Lisensi/provenance disertakan di `licenses/` dan assets APK. Core, wrapper VpnService dan penyimpanan Keystore diadaptasi terpisah dari project WS lama; project lama tidak diubah.
