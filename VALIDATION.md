# Validasi Worker DoH VPN Android v0.1.1

## Artifact final

- APK: `Worker-DoH-VPN-v0.1.1-universal.apk`
- Package: `id.worker.dohvpn`
- versionCode 2, versionName `0.1.1-experimental`.
- minSdk 26, targetSdk/compileSdk 35.
- ABI: ARM64-v8a dan armeabi-v7a, satu APK. Tidak ada x86.
- Ukuran: 337296 byte.
- SHA-256 APK: `72e4f4b08227d44e325ffe3bcc80c8ceaa9b838758ba69bee80d67d77a96ef37`.
- Signature APK v2 dan v3: terverifikasi apksigner; v1 tidak dibutuhkan untuk minSdk 26.
- Signer certificate SHA-256: `9218dab867acf192317ff1e1226e39a6f18e2ec5fd2a35074a7ee6b963454e08`.
- zipalign check berhasil; native ARM64 ELF LOAD alignment 0x4000 (16 KiB).
- Pemindaian setiap entry APK terhadap nilai credential server/admin bawaan: tidak ditemukan. Token diisi pengguna.

## Build dan lint

`./gradlew --no-daemon --max-workers=1 :app:assembleRelease :app:lintRelease` berhasil.
Lint: **0 errors, 5 warnings**, seluruh warning tersisa terkait string hardcoded/lokalisasi (`SetTextI18n`). Tidak disembunyikan dengan baseline atau mematikan lint errors.
JDK17, AGP8.7.3, Gradle8.9, Android build-tools35.0.0.

## Pengujian protokol dan Java bridge

- Backend: 25 tes otomatis lolos pada server UI v0.1.1.
- Java profile: hanya HTTPS endpoint yang sesuai, menolak userinfo/query/fragment/path lain; wire offset uint32; DNS A/AAAA policy.
- Integrasi Java SOCKS + HTTP WorkerClient ke fixture server Node: transfer echo512KiB utuh, stream half-close, UDP DNS, IPv6 ditolak, UDP umum dibuang.
- Fixture menghilangkan respons WRITE dan POLL satu kali masing-masing: pengiriman ulang tidak menduplikasi/menghilangkan byte.
- Server publik `https://durable-object-starter.storage-sg1.workers.dev`: probe auth, TCP Google HTTP204 dan inner HTTPS Google HTTP200 dengan sertifikat endpoint diverifikasi.
- Java WorkerClient/SocksBridge yang sama dengan kode APK ke server publik: DNS, SOCKS dan HTTPS Google HTTP200, 13215byte respons pada pengujian ini.
- Tes live tidak mengubah konfigurasi admin server dan tidak mencetak kredensial.

## Laporan perangkat sesudah dibagikan

Pengguna berhasil menjalankan APK pada HP dan melaporkan sebagian trafik TCP/DNS berjalan, tetapi banyak situs gagal. Diagnosis SOCKS/TCP v0.1.1 masih menggabungkan beberapa penyebab kegagalan dalam pesan umum. Belum ada uji agent pada perangkat fisik dan belum ada perbaikan yang diklaim dari laporan ini.

## Yang belum dibuktikan

Laporan pengguna memberikan bukti operasi sebagian pada perangkat, tetapi belum memvalidasi semua alur izin UI, native JNI, Network.openConnection, Keystore, lifecycle disconnect atau trafik seluruh HP. Stub Android pada tes host tidak menguji perilaku OS Android. Tidak ada emulator/device terhubung. Keberhasilan server/Java bukan bukti semua situs/video/game akan bekerja.
