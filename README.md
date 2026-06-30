# 🛡️ SecAudit - Ethical Security Audit Tool

<p align="center">
  <strong>Tool pengujian keamanan etis berbasis Python untuk Termux & Linux</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8+-blue?logo=python" alt="Python">
  <img src="https://img.shields.io/badge/Platform-Termux%20%7C%20Linux-green" alt="Platform">
  <img src="https://img.shields.io/badge/License-MIT-yellow" alt="License">
  <img src="https://img.shields.io/badge/Purpose-Ethical%20Testing-red" alt="Purpose">
</p>

---

> [!CAUTION]
> **DISCLAIMER PENTING**
>
> Tool ini **HANYA** untuk pengujian keamanan yang **SAH dan ETIS**. Penggunaan pada sistem **tanpa izin tertulis** dari pemilik adalah **ILEGAL** dan dapat dikenakan sanksi hukum. Pengguna bertanggung jawab penuh atas segala penggunaan tool ini.

---

## 📋 Daftar Isi

- [Fitur](#-fitur)
- [Struktur Proyek](#-struktur-proyek)
- [Instalasi](#-instalasi)
- [Cara Pakai](#-cara-pakai)
- [Modul Scanner](#-modul-scanner)
- [Hasil Scan & Laporan](#-hasil-scan--laporan)
- [Konfigurasi](#%EF%B8%8F-konfigurasi)
- [FAQ](#-faq)
- [Disclaimer Lengkap](#-disclaimer-lengkap)

---

## ✨ Fitur

| Modul | Deskripsi |
|-------|-----------|
| 🔍 **SQL Injection Checker** | Mendeteksi kerentanan SQLi melalui analisis error response |
| 🛡️ **XSS Checker** | Mendeteksi Reflected XSS dari payload yang ter-reflect tanpa encoding |
| 📋 **Header Security Checker** | Memeriksa keberadaan & konfigurasi header keamanan HTTP |
| 📂 **Directory Checker** | Menemukan direktori & file sensitif yang terekspos |
| 🔌 **Port Scanner** | Memeriksa port TCP terbuka dengan penilaian risiko |
| 🚀 **Full Scan** | Menjalankan semua modul sekaligus pada satu target |

**Fitur tambahan:**
- ✅ Menu interaktif dengan antarmuka berwarna
- ✅ Logging otomatis ke file
- ✅ Laporan hasil scan dalam format teks
- ✅ Konfirmasi target sebelum scan
- ✅ Penanganan error yang komprehensif
- ✅ Multi-threading untuk scanning cepat
- ✅ Wordlist yang bisa dikustomisasi
- ✅ Tidak ada fitur eksploitasi/destruktif

---

## 📁 Struktur Proyek

```
SecAudit/
├── main.py                 # Entry point & menu interaktif
├── config.py               # Konfigurasi, konstanta, warna
├── logger.py               # Sistem logging & pembuatan laporan
├── requirements.txt        # Dependensi Python
├── install.sh              # Script instalasi untuk Termux
├── README.md               # Dokumentasi (file ini)
│
├── modules/                # Modul-modul scanner
│   ├── __init__.py
│   ├── sql_injection.py    # SQL Injection Checker
│   ├── xss_checker.py      # XSS Checker
│   ├── header_security.py  # Header Security Checker
│   ├── directory_checker.py# Directory/Path Checker
│   └── port_checker.py     # TCP Port Scanner
│
├── wordlists/              # Daftar payload & path
│   ├── sql_payloads.txt    # Payload SQL Injection
│   ├── xss_payloads.txt    # Payload XSS
│   └── directories.txt     # Daftar direktori/file
│
├── reports/                # Output laporan scan (auto-generated)
└── logs/                   # File log (auto-generated)
```

---

## 🚀 Instalasi

### Termux (Android)

```bash
# 1. Clone atau salin proyek
git clone https://github.com/riskimuhamad3829-blip/SecAudit.git
cd SecAudit

# 2. Jalankan installer otomatis
chmod +x install.sh
./install.sh
```

### Linux / WSL

```bash
# 1. Clone atau salin proyek
git clone https://github.com/username/SecAudit.git
cd SecAudit

# 2. Install dependensi
pip install -r requirements.txt

# 3. Buat direktori output
mkdir -p reports logs
```

### Instalasi Manual (Termux)

```bash
# Update paket Termux
pkg update && pkg upgrade

# Install Python
pkg install python

# Install dependensi
pip install requests colorama urllib3

# Buat direktori
mkdir -p reports logs
```

### Verifikasi Instalasi

```bash
python3 main.py
```

---

## 🎮 Cara Pakai

### Memulai SecAudit

```bash
cd SecAudit
python3 main.py
```

### Alur Penggunaan

1. **Jalankan** `python3 main.py`
2. **Setujui disclaimer** — ketik `y` untuk melanjutkan
3. **Pilih modul** dari menu (1-6)
4. **Masukkan target** (URL atau hostname)
5. **Konfirmasi** bahwa Anda memiliki izin
6. **Lihat hasil** di terminal dan di folder `reports/`

### Contoh Penggunaan

#### SQL Injection Checker
```
Pilih opsi: 1
URL Target: https://testphp.vulnweb.com/listproducts.php?cat=1
```

#### XSS Checker
```
Pilih opsi: 2
URL Target: https://testphp.vulnweb.com/search.php?test=query
```

#### Header Security Checker
```
Pilih opsi: 3
URL Target: https://example.com
```

#### Directory Checker
```
Pilih opsi: 4
URL Target: https://example.com
```

#### Port Scanner
```
Pilih opsi: 5
Target: example.com
Port: common          # Port umum
Port: 80,443,8080     # Port tertentu
Port: 1-1024          # Range port
```

#### Full Scan
```
Pilih opsi: 6
URL Target: https://testphp.vulnweb.com/listproducts.php?cat=1
```

---

## 🔧 Modul Scanner

### 1. SQL Injection Checker (`modules/sql_injection.py`)

**Cara kerja:**
- Mengirim payload SQL ke parameter GET pada URL
- Menganalisis respons untuk mendeteksi pesan error database (MySQL, PostgreSQL, MSSQL, SQLite, Oracle)
- Membandingkan ukuran respons untuk mendeteksi perubahan perilaku
- **Tidak** melakukan ekstraksi data atau manipulasi database

**Output:** Status `RENTAN`, `PERLU REVIEW`, atau aman

### 2. XSS Checker (`modules/xss_checker.py`)

**Cara kerja:**
- Mengirim payload XSS umum ke parameter GET
- Memeriksa apakah payload ter-reflect (muncul) di respons tanpa encoding
- Mendeteksi encoding parsial yang mungkin masih rentan
- **Tidak** melakukan eksekusi script atau pencurian data

**Output:** Status `RENTAN`, `PERLU REVIEW`, atau aman

### 3. Header Security Checker (`modules/header_security.py`)

**Cara kerja:**
- Mengirim satu request GET ke target
- Memeriksa keberadaan 10 header keamanan HTTP standar
- Menganalisis konfigurasi header (misal: HSTS max-age, CSP unsafe-inline)
- Memberikan skor keamanan (0-100%)

**Header yang diperiksa:**
| Header | Fungsi |
|--------|--------|
| `Strict-Transport-Security` | Memaksa HTTPS |
| `Content-Security-Policy` | Mencegah XSS/injeksi |
| `X-Content-Type-Options` | Mencegah MIME sniffing |
| `X-Frame-Options` | Mencegah clickjacking |
| `X-XSS-Protection` | Filter XSS browser |
| `Referrer-Policy` | Kontrol info referrer |
| `Permissions-Policy` | Kontrol fitur browser |
| `Cross-Origin-*-Policy` | Isolasi lintas origin |

### 4. Directory Checker (`modules/directory_checker.py`)

**Cara kerja:**
- Mengirim request ke path dari wordlist (65+ path umum)
- Menggunakan multi-threading untuk scanning cepat
- Mengklasifikasikan temuan berdasarkan severity (TINGGI/SEDANG/RENDAH/INFO)
- **Tidak** mengakses atau mengunduh konten file yang ditemukan

**Path yang dicek:** admin panel, file konfigurasi, backup, .env, .git, dll.

### 5. Port Scanner (`modules/port_checker.py`)

**Cara kerja:**
- Melakukan koneksi TCP socket ke port target
- Mendukung port tunggal, list, range, atau port umum
- Mengidentifikasi layanan berdasarkan nomor port
- Memberikan penilaian risiko untuk port sensitif
- **Tidak** mengirim data atau berinteraksi dengan layanan

---

## 📊 Hasil Scan & Laporan

### Output Terminal

Hasil ditampilkan di terminal dengan kode warna:
- 🟢 `✔` — Aman / Terkonfigurasi
- 🟡 `⚠` — Peringatan / Perlu Review
- 🔴 `✘` — Rentan / Tidak Ada
- 🔵 `ℹ` — Informasi

### File Laporan

Laporan otomatis disimpan di folder `reports/` dengan format:

```
reports/
├── sql_injection_example.com_20260630_120000.txt
├── header_security_example.com_20260630_120001.txt
└── port_scanner_example.com_20260630_120002.txt
```

Contoh isi laporan:

```
============================================================
  SecAudit - Laporan Hasil Scan
============================================================
  Modul    : header_security
  Target   : https://example.com
  Waktu    : 2026-06-30 12:00:01
============================================================

  [1] Header 'Content-Security-Policy' tidak ditemukan
      Status  : TIDAK ADA
      Detail  : Deskripsi: Mencegah XSS dan injeksi konten
      Saran   : Tambahkan CSP yang membatasi sumber konten

------------------------------------------------------------
  Total temuan: 1
  Laporan dibuat oleh SecAudit v1.0
------------------------------------------------------------
```

### File Log

Log aktivitas disimpan di `logs/secaudit_YYYYMMDD.log`:

```
2026-06-30 12:00:00 | INFO     | main               | SecAudit dimulai
2026-06-30 12:00:05 | INFO     | header_security     | Response 200 dari https://example.com
2026-06-30 12:00:05 | WARNING  | header_security     | Header CSP tidak ditemukan
```

---

## ⚙️ Konfigurasi

Pengaturan default dapat diubah di [`config.py`](config.py):

| Parameter | Default | Deskripsi |
|-----------|---------|-----------|
| `DEFAULT_TIMEOUT` | 10 detik | Timeout HTTP request |
| `DEFAULT_THREADS` | 5 | Jumlah thread paralel |
| `MAX_RETRIES` | 2 | Retry saat request gagal |
| `COMMON_PORTS` | 23 port | Daftar port umum untuk scan |
| `SECURITY_HEADERS` | 10 header | Header keamanan yang diperiksa |

### Kustomisasi Wordlist

Tambahkan payload atau path sendiri ke file di folder `wordlists/`:

```bash
# Tambah path baru ke directory checker
echo "api/v3" >> wordlists/directories.txt

# Tambah payload SQL
echo "' AND 1=CONVERT(int, @@version)--" >> wordlists/sql_payloads.txt
```

---

## ❓ FAQ

**Q: Apakah tool ini aman digunakan?**
A: Ya, selama digunakan pada sistem yang Anda miliki izinnya. Tool ini hanya melakukan pemeriksaan pasif dan tidak mengeksploitasi kerentanan.

**Q: Apakah bisa digunakan di luar Termux?**
A: Ya, SecAudit bisa dijalankan di Linux, macOS, atau WSL selama Python 3.8+ dan dependensi terpasang.

**Q: Apakah tool ini bisa merusak target?**
A: Tidak. Tool ini hanya mengirim request HTTP standar dan koneksi TCP untuk memeriksa status. Tidak ada payload destruktif.

**Q: Bagaimana cara menambah wordlist sendiri?**
A: Edit file di folder `wordlists/` (satu entry per baris).

**Q: Port scanner tidak mendeteksi port yang seharusnya terbuka?**
A: Port mungkin difilter oleh firewall. Coba tingkatkan timeout di `config.py`.

---

## ⚖️ Disclaimer Lengkap

### Ketentuan Penggunaan

1. **Izin Wajib**: Anda **WAJIB** memiliki izin tertulis dari pemilik sistem sebelum melakukan pengujian keamanan apa pun.

2. **Tanggung Jawab**: Pengguna bertanggung jawab penuh atas segala konsekuensi dari penggunaan tool ini. Pengembang **TIDAK** bertanggung jawab atas penyalahgunaan.

3. **Hukum yang Berlaku**: Penggunaan tool ini harus mematuhi semua hukum dan regulasi yang berlaku di yurisdiksi Anda, termasuk namun tidak terbatas pada:
   - UU ITE (Indonesia)
   - Computer Fraud and Abuse Act (AS)
   - Computer Misuse Act (UK)
   - Regulasi keamanan siber lokal lainnya

4. **Tujuan Edukasi**: Tool ini dibuat untuk tujuan edukasi dan pengujian keamanan yang etis pada lingkungan lab atau sistem yang sah.

5. **Tidak Ada Garansi**: Tool ini disediakan "apa adanya" tanpa garansi apa pun, baik tersurat maupun tersirat.

### Target yang Direkomendasikan untuk Latihan

Gunakan platform lab yang sah untuk berlatih:

- [OWASP WebGoat](https://owasp.org/www-project-webgoat/)
- [DVWA (Damn Vulnerable Web App)](https://dvwa.co.uk/)
- [HackTheBox](https://www.hackthebox.com/)
- [TryHackMe](https://tryhackme.com/)
- [Acunetix Test Site](http://testphp.vulnweb.com/)

---

## 📄 Lisensi

MIT License — Lihat file [LICENSE](LICENSE) untuk detail.

---

<p align="center">
  <em>Made with ❤️ for ethical security testing</em><br>
  <strong>Stay ethical. Stay safe. 🛡️</strong>
</p>
