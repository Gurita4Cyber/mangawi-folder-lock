# 🔐 Mang Awi Folder Lock

Aplikasi Windows 11 untuk mengunci folder rahasia dengan password — **by Mang Awi AI**.

Dua mode perlindungan:

## 🔒 Mode Kunci (Enkripsi)

Folder dienkripsi beneran pakai **AES-256-GCM** (kunci dari password lewat PBKDF2-HMAC-SHA256, 600.000 iterasi) menjadi satu file `.mawlock`. Tanpa password yang benar, isinya tidak bisa dibuka atau diintip siapa pun.

- **Kunci:** pilih/seret folder → buat password → jadi file `<NamaFolder>.mawlock`. Folder asli bisa dihapus (ke Recycle Bin) setelah enkripsi berhasil, dengan konfirmasi.
- **Buka:** pilih file `.mawlock` → masukkan password → folder kembali utuh seperti semula.

## 🙈 Mode Sembunyi

Folder dibuat **hilang dari Explorer** (atribut Hidden+System + trik CLSID Control Panel — kalau ada yang menemukan dan mengkliknya, yang terbuka malah Control Panel).

- **Sembunyikan:** pilih folder → buat password khusus folder itu → folder hilang.
- **Trik membukanya:** buka aplikasi ini, tekan **Ctrl+Shift+H**, masuk menu **Folder Tersembunyi**, masukkan password → folder muncul lagi.
- Nama asli folder disimpan terenkripsi dengan password folder itu sendiri, jadi catatan aplikasi tidak membocorkan nama maupun password.

> ⚠️ Mode sembunyi itu biar tidak terlihat mata, **bukan enkripsi**. Orang yang paham teknis masih bisa menemukannya. Untuk data paling rahasia, pakai Mode Kunci.

## ⚠️ Peringatan Penting

- **Lupa password = data hilang permanen.** Tidak ada jalan belakang, tidak ada master key. Itu tanda enkripsinya beneran.
- Backup file `.mawlock` di tempat aman.
- Coba dulu pakai folder percobaan sebelum mengunci folder penting.
- Aplikasi belum ditandatangani digital (code signing), jadi Windows SmartScreen mungkin menampilkan "Windows protected your PC" → klik **More info** → **Run anyway**.

## Cara Build

Butuh .NET SDK 8.

```powershell
dotnet publish src/MangAwiFolderLock -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

Hasilnya satu file `MangAwiFolderLock.exe` yang bisa langsung jalan di Windows 11 tanpa install .NET.

Test logika inti (enkripsi/dekripsi, hash password):

```powershell
dotnet run --project src/CoreTest
```

## Teknologi

- C# / .NET 8 WinForms
- AES-256-GCM chunked, PBKDF2-HMAC-SHA256 (600.000 iterasi), salt & nonce acak per file

---

Dibuat dengan ❤️ oleh **Mang Awi AI** — https://awicodes.com/
