# BUZZER V3 — Server starter

Versi ini adalah fondasi aplikasi server, bukan website yang sudah online. Jalankan pada VPS/hosting Node.js dengan HTTPS.

## Fitur fondasi
- Registrasi/login server-side; kata sandi di-hash dengan bcrypt.
- ID pengguna otomatis dan role admin ditentukan di server berdasarkan `ADMIN_EMAIL`.
- Database SQLite untuk akun, saldo, deposit, tugas, klaim, withdraw, ledger, pengaturan, dan chat.
- Upload bukti deposit dan bukti job disimpan di folder privat; hanya admin dapat membuka bukti melalui endpoint admin.
- Admin dapat menyetujui/menolak deposit, bukti job, dan withdraw.
- Pengaturan rekening deposit melalui admin panel.
- Live chat menggunakan Socket.IO.
- Bayaran tugas minimum Rp200; anggaran tugas ditahan saat dibuat.

## Persyaratan
- Node.js 20 atau lebih baru
- HTTPS wajib untuk produksi
- Backup terjadwal untuk `data/` dan `private_uploads/`

## Menjalankan lokal
1. Ekstrak ZIP.
2. Salin `.env.example` menjadi `.env`.
3. Isi `SESSION_SECRET` dengan string acak panjang (minimal 32 karakter).
4. Pastikan `ADMIN_EMAIL=jessicastore89@gmail.com`.
5. Jalankan `npm install`.
6. Jalankan `npm start`.
7. Buka `http://localhost:3000`.

Untuk menjadikan email admin sebagai admin, akun harus didaftarkan dengan email tersebut. Role admin disimpan di database, bukan ditentukan oleh browser.

## Pengaturan awal
Rekening awal disetel sebagai SeaBank `901631690540`. Nama pemilik dikosongkan dan perlu diisi melalui Admin > Pengaturan pembayaran. Admin dapat mengganti nomor rekening, DANA, OVO, GoPay, dan instruksi/QR.

## Hal yang wajib diselesaikan sebelum menerima uang sungguhan
- Deploy ke VPS/hosting Node.js, domain, HTTPS, firewall, dan backup.
- Ganti SQLite dengan PostgreSQL bila skala/operasional menuntutnya.
- Tambahkan verifikasi email, reset kata sandi, CSRF protection, audit log admin, dan monitoring.
- Tambahkan pemeriksaan antivirus/validasi isi file upload dan kebijakan retensi bukti.
- Minta peninjauan keamanan independen sebelum transaksi uang sungguhan.
- Pastikan kebijakan platform, ketentuan pembayaran, privasi, pajak, dan aturan hukum yang berlaku dipenuhi.

## Batasan implementasi V3 starter
- Belum ada integrasi transfer otomatis/payment gateway; deposit dan withdraw tetap manual.
- Withdraw BUZZER ke saldo dashboard utama berdasarkan ID belum ditambahkan pada UI/API starter ini.
- Dana tugas yang ditahan saat task dibuat belum memiliki alur pelepasan/refund sisa slot saat tugas dibatalkan atau ditutup. Tambahkan alur penutupan tugas sebelum digunakan secara komersial.
- Socket.IO chat aktif, namun antarmuka chat masih versi dasar.
- Foto profil dapat diunggah dan disimpan; UI dasar belum menampilkan avatar.
- Admin review bukti job mengkredit imbalan kepada pekerja saat ACC. Pengelolaan saldo escrow perlu audit dan mekanisme refund/rekonsiliasi sebelum live.

**Jangan gunakan untuk menerima pembayaran sungguhan sebelum semua item produksi di atas diselesaikan.**
