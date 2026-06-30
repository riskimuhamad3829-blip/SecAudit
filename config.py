"""
config.py - Konfigurasi pusat untuk SecAudit
=============================================
Berisi konstanta warna terminal, banner, pengaturan default,
dan konfigurasi global yang digunakan di seluruh modul.
"""

import os

# ──────────────────────────────────────────────
# Warna Terminal (ANSI Escape Codes)
# ──────────────────────────────────────────────
class Colors:
    """Kode warna ANSI untuk output terminal yang informatif."""
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

    # Alias semantik
    SUCCESS = GREEN
    WARNING = YELLOW
    ERROR   = RED
    INFO    = CYAN
    HEADER  = MAGENTA


# ──────────────────────────────────────────────
# Banner Aplikasi
# ──────────────────────────────────────────────
BANNER = f"""{Colors.CYAN}{Colors.BOLD}
  ╔══════════════════════════════════════════════════╗
  ║                                                  ║
  ║   ███████╗███████╗ ██████╗                       ║
  ║   ██╔════╝██╔════╝██╔════╝                       ║
  ║   ███████╗█████╗  ██║      █████╗██╗   ██╗      ║
  ║   ╚════██║██╔══╝  ██║      ╚════╝██║   ██║      ║
  ║   ███████║███████╗╚██████╗       ╚██████╔╝      ║
  ║   ╚══════╝╚══════╝ ╚═════╝        ╚═════╝       ║
  ║                                                  ║
  ║   {Colors.WHITE}Security Audit Tool v1.0{Colors.CYAN}                      ║
  ║   {Colors.DIM}{Colors.WHITE}Ethical Security Testing for Termux{Colors.CYAN}{Colors.BOLD}            ║
  ║                                                  ║
  ╚══════════════════════════════════════════════════╝
{Colors.RESET}"""

DISCLAIMER = f"""{Colors.YELLOW}{Colors.BOLD}
  ⚠  DISCLAIMER - PERINGATAN PENTING ⚠
  ════════════════════════════════════════
  Tool ini HANYA untuk pengujian keamanan yang SAH dan ETIS.
  Penggunaan tool ini pada sistem TANPA IZIN tertulis dari
  pemilik sistem adalah ILEGAL dan melanggar hukum.

  Pengguna bertanggung jawab penuh atas segala penggunaan
  tool ini. Pengembang tidak bertanggung jawab atas
  penyalahgunaan tool ini.

  Dengan melanjutkan, Anda menyetujui bahwa Anda memiliki
  izin yang sah untuk menguji target yang ditentukan.
{Colors.RESET}"""

# ──────────────────────────────────────────────
# Pengaturan Default
# ──────────────────────────────────────────────

# Direktori proyek
BASE_DIR     = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR  = os.path.join(BASE_DIR, "reports")
LOGS_DIR     = os.path.join(BASE_DIR, "logs")
WORDLIST_DIR = os.path.join(BASE_DIR, "wordlists")

# Pengaturan jaringan
DEFAULT_TIMEOUT  = 10        # Timeout HTTP request dalam detik
DEFAULT_THREADS  = 5         # Jumlah thread untuk scanning paralel
MAX_RETRIES      = 2         # Jumlah retry saat request gagal
USER_AGENT       = (
    "Mozilla/5.0 (Linux; Android 12; Termux) "
    "SecAudit/1.0 (Ethical Security Scanner)"
)

# Pengaturan port scanner
COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443, 8888
]

# Header keamanan yang diperiksa
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "X-XSS-Protection",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

# Deskripsi dan rekomendasi header keamanan
HEADER_DESCRIPTIONS = {
    "Strict-Transport-Security": {
        "desc": "Memaksa koneksi HTTPS",
        "recommendation": "Tambahkan: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "Content-Security-Policy": {
        "desc": "Mencegah XSS dan injeksi konten",
        "recommendation": "Tambahkan CSP yang membatasi sumber konten yang diizinkan"
    },
    "X-Content-Type-Options": {
        "desc": "Mencegah MIME-type sniffing",
        "recommendation": "Tambahkan: X-Content-Type-Options: nosniff"
    },
    "X-Frame-Options": {
        "desc": "Mencegah clickjacking",
        "recommendation": "Tambahkan: X-Frame-Options: DENY atau SAMEORIGIN"
    },
    "X-XSS-Protection": {
        "desc": "Filter XSS bawaan browser (legacy)",
        "recommendation": "Tambahkan: X-XSS-Protection: 1; mode=block"
    },
    "Referrer-Policy": {
        "desc": "Mengontrol informasi referrer",
        "recommendation": "Tambahkan: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "desc": "Mengontrol fitur browser (kamera, mikrofon, dll)",
        "recommendation": "Tambahkan Permissions-Policy untuk membatasi fitur yang tidak digunakan"
    },
    "Cross-Origin-Opener-Policy": {
        "desc": "Isolasi proses lintas origin",
        "recommendation": "Tambahkan: Cross-Origin-Opener-Policy: same-origin"
    },
    "Cross-Origin-Resource-Policy": {
        "desc": "Mencegah pembacaan resource lintas origin",
        "recommendation": "Tambahkan: Cross-Origin-Resource-Policy: same-origin"
    },
    "Cross-Origin-Embedder-Policy": {
        "desc": "Memerlukan CORP/CORS untuk resource lintas origin",
        "recommendation": "Tambahkan: Cross-Origin-Embedder-Policy: require-corp"
    },
}
