#!/usr/bin/env python3
"""
main.py - SecAudit: Ethical Security Audit Tool
=================================================
Entry point utama dengan menu interaktif untuk menjalankan
berbagai modul pemeriksaan keamanan.

Penggunaan:
    python main.py

Persyaratan:
    - Python 3.8+
    - Paket dari requirements.txt

DISCLAIMER:
    Tool ini HANYA untuk pengujian keamanan yang ETIS dan SAH.
    Penggunaan pada sistem tanpa izin adalah ILEGAL.
"""

import sys
import os
import signal
import requests
from urllib.parse import urlparse

# Tambahkan direktori proyek ke sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Colors, BANNER, DISCLAIMER, REPORTS_DIR
from logger import setup_logger, print_section

# Import modul scanner
from modules import sql_injection, xss_checker, header_security
from modules import directory_checker, port_checker

# Logger
log = setup_logger("secaudit.main")

# Disable warning SSL (untuk testing di lab)
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ──────────────────────────────────────────────
# Utilitas
# ──────────────────────────────────────────────

def clear_screen():
    """Membersihkan layar terminal."""
    os.system("clear" if os.name != "nt" else "cls")


def validate_url(url: str) -> str:
    """
    Validasi dan normalisasi URL.

    Args:
        url: URL yang dimasukkan pengguna

    Returns:
        URL yang sudah dinormalisasi

    Raises:
        ValueError: Jika URL tidak valid
    """
    url = url.strip()

    # Tambahkan scheme jika tidak ada
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)
    if not parsed.netloc:
        raise ValueError("URL tidak valid. Pastikan format URL benar.")

    return url


def get_user_input(prompt: str, allow_empty: bool = False) -> str:
    """
    Meminta input dari pengguna dengan validasi.

    Args:
        prompt: Pesan prompt
        allow_empty: Apakah input kosong diperbolehkan

    Returns:
        Input pengguna yang sudah di-strip
    """
    while True:
        try:
            user_input = input(f"  {Colors.CYAN}│{Colors.RESET} {prompt}").strip()
            if user_input or allow_empty:
                return user_input
            print(f"  {Colors.YELLOW}│ Input tidak boleh kosong.{Colors.RESET}")
        except (EOFError, KeyboardInterrupt):
            print(f"\n  {Colors.YELLOW}│ Operasi dibatalkan.{Colors.RESET}")
            return ""


def confirm_target(target: str) -> bool:
    """
    Meminta konfirmasi pengguna sebelum melakukan scan.

    Args:
        target: Target yang akan di-scan

    Returns:
        True jika pengguna mengkonfirmasi
    """
    print(f"\n  {Colors.YELLOW}⚠  Anda akan melakukan scan pada:{Colors.RESET}")
    print(f"  {Colors.BOLD}   {target}{Colors.RESET}")
    print(f"  {Colors.YELLOW}   Pastikan Anda memiliki IZIN untuk menguji target ini.{Colors.RESET}")

    confirmation = get_user_input("Lanjutkan? (y/n): ")
    return confirmation.lower() in ("y", "ya", "yes")


def show_menu():
    """Menampilkan menu utama."""
    print(f"""
  {Colors.BOLD}{Colors.WHITE}╭──────────────────────────────────────────╮
  │           MENU UTAMA SecAudit            │
  ╰──────────────────────────────────────────╯{Colors.RESET}

  {Colors.CYAN}[1]{Colors.RESET} 🔍  SQL Injection Checker
  {Colors.CYAN}[2]{Colors.RESET} 🛡️   XSS (Cross-Site Scripting) Checker
  {Colors.CYAN}[3]{Colors.RESET} 📋  HTTP Security Header Checker
  {Colors.CYAN}[4]{Colors.RESET} 📂  Directory / Path Checker
  {Colors.CYAN}[5]{Colors.RESET} 🔌  Port Scanner
  {Colors.CYAN}[6]{Colors.RESET} 🚀  Full Scan (Semua Modul)

  {Colors.DIM}[0]{Colors.RESET} ❌  Keluar
""")


# ──────────────────────────────────────────────
# Handler untuk setiap opsi menu
# ──────────────────────────────────────────────

def handle_sql_injection():
    """Menjalankan modul SQL Injection Checker."""
    print_section("SQL Injection Checker")
    print(f"  {Colors.DIM}Masukkan URL dengan parameter GET.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: https://example.com/page?id=1&name=test{Colors.RESET}\n")

    url = get_user_input("URL Target: ")
    if not url:
        return

    try:
        url = validate_url(url)
    except ValueError as e:
        print(f"\n  {Colors.RED}✘ {e}{Colors.RESET}")
        return

    if not confirm_target(url):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan SQL Injection Checker pada {url}")
    sql_injection.run(url)


def handle_xss_checker():
    """Menjalankan modul XSS Checker."""
    print_section("XSS Checker")
    print(f"  {Colors.DIM}Masukkan URL dengan parameter GET.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: https://example.com/search?q=test{Colors.RESET}\n")

    url = get_user_input("URL Target: ")
    if not url:
        return

    try:
        url = validate_url(url)
    except ValueError as e:
        print(f"\n  {Colors.RED}✘ {e}{Colors.RESET}")
        return

    if not confirm_target(url):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan XSS Checker pada {url}")
    xss_checker.run(url)


def handle_header_security():
    """Menjalankan modul Header Security Checker."""
    print_section("HTTP Security Header Checker")
    print(f"  {Colors.DIM}Masukkan URL target.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: https://example.com{Colors.RESET}\n")

    url = get_user_input("URL Target: ")
    if not url:
        return

    try:
        url = validate_url(url)
    except ValueError as e:
        print(f"\n  {Colors.RED}✘ {e}{Colors.RESET}")
        return

    if not confirm_target(url):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan Header Security Checker pada {url}")
    header_security.run(url)


def handle_directory_checker():
    """Menjalankan modul Directory Checker."""
    print_section("Directory / Path Checker")
    print(f"  {Colors.DIM}Masukkan URL dasar target.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: https://example.com{Colors.RESET}\n")

    url = get_user_input("URL Target: ")
    if not url:
        return

    try:
        url = validate_url(url)
    except ValueError as e:
        print(f"\n  {Colors.RED}✘ {e}{Colors.RESET}")
        return

    if not confirm_target(url):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan Directory Checker pada {url}")
    directory_checker.run(url)


def handle_port_checker():
    """Menjalankan modul Port Scanner."""
    print_section("Port Scanner")
    print(f"  {Colors.DIM}Masukkan hostname atau IP address.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: example.com atau 192.168.1.1{Colors.RESET}\n")

    target = get_user_input("Target: ")
    if not target:
        return

    print(f"\n  {Colors.DIM}Pilih port yang akan diperiksa:{Colors.RESET}")
    print(f"  {Colors.DIM}  - 'common'    : Port umum (default){Colors.RESET}")
    print(f"  {Colors.DIM}  - '80,443'    : Port tertentu{Colors.RESET}")
    print(f"  {Colors.DIM}  - '1-1024'    : Range port{Colors.RESET}\n")

    port_input = get_user_input("Port [common]: ", allow_empty=True)
    if not port_input:
        port_input = "common"

    if not confirm_target(target):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan Port Scanner pada {target} (ports: {port_input})")
    port_checker.run(target, port_input)


def handle_full_scan():
    """Menjalankan semua modul scan pada satu target."""
    print_section("Full Scan - Semua Modul")
    print(f"  {Colors.DIM}Masukkan URL target untuk full scan.{Colors.RESET}")
    print(f"  {Colors.DIM}Contoh: https://example.com/page?id=1{Colors.RESET}\n")

    url = get_user_input("URL Target: ")
    if not url:
        return

    try:
        url = validate_url(url)
    except ValueError as e:
        print(f"\n  {Colors.RED}✘ {e}{Colors.RESET}")
        return

    if not confirm_target(url):
        print(f"  {Colors.YELLOW}Scan dibatalkan.{Colors.RESET}")
        return

    log.info(f"Menjalankan Full Scan pada {url}")

    print(f"\n  {Colors.BOLD}{Colors.CYAN}═══ MEMULAI FULL SCAN ═══{Colors.RESET}\n")

    # 1. Header Security (selalu bisa dijalankan)
    print(f"\n  {Colors.BOLD}[1/5] Header Security Check{Colors.RESET}")
    header_security.run(url)

    # 2. Directory Check
    print(f"\n  {Colors.BOLD}[2/5] Directory Check{Colors.RESET}")
    directory_checker.run(url)

    # 3. Port Scan
    print(f"\n  {Colors.BOLD}[3/5] Port Scan{Colors.RESET}")
    port_checker.run(url, "common")

    # 4. SQL Injection (memerlukan parameter)
    parsed = urlparse(url)
    if parsed.query:
        print(f"\n  {Colors.BOLD}[4/5] SQL Injection Check{Colors.RESET}")
        sql_injection.run(url)

        print(f"\n  {Colors.BOLD}[5/5] XSS Check{Colors.RESET}")
        xss_checker.run(url)
    else:
        print(f"\n  {Colors.YELLOW}[4/5] SQL Injection Check - DILEWATI (tidak ada parameter GET){Colors.RESET}")
        print(f"  {Colors.YELLOW}[5/5] XSS Check - DILEWATI (tidak ada parameter GET){Colors.RESET}")

    print(f"\n  {Colors.BOLD}{Colors.GREEN}═══ FULL SCAN SELESAI ═══{Colors.RESET}")
    print(f"  {Colors.DIM}Laporan tersimpan di: {REPORTS_DIR}/{Colors.RESET}\n")


# ──────────────────────────────────────────────
# Main Loop
# ──────────────────────────────────────────────

def handle_exit(signum=None, frame=None):
    """Handler untuk exit yang bersih."""
    print(f"\n\n  {Colors.CYAN}Terima kasih telah menggunakan SecAudit! 👋{Colors.RESET}")
    print(f"  {Colors.DIM}Stay ethical, stay safe.{Colors.RESET}\n")
    sys.exit(0)


def main():
    """Fungsi utama — menjalankan menu interaktif."""
    # Tangani Ctrl+C dengan bersih
    signal.signal(signal.SIGINT, handle_exit)

    # Tampilkan banner dan disclaimer
    clear_screen()
    print(BANNER)
    print(DISCLAIMER)

    # Minta persetujuan
    agree = get_user_input("Apakah Anda setuju dengan disclaimer di atas? (y/n): ")
    if agree.lower() not in ("y", "ya", "yes"):
        print(f"\n  {Colors.RED}Anda harus menyetujui disclaimer untuk melanjutkan.{Colors.RESET}")
        sys.exit(1)

    log.info("SecAudit dimulai — disclaimer disetujui")

    # Menu mapping
    menu_handlers = {
        "1": handle_sql_injection,
        "2": handle_xss_checker,
        "3": handle_header_security,
        "4": handle_directory_checker,
        "5": handle_port_checker,
        "6": handle_full_scan,
        "0": handle_exit,
    }

    while True:
        show_menu()
        choice = get_user_input("Pilih opsi [0-6]: ")

        if choice in menu_handlers:
            log.info(f"Pengguna memilih opsi: {choice}")
            menu_handlers[choice]()

            if choice != "0":
                input(f"\n  {Colors.DIM}Tekan Enter untuk kembali ke menu...{Colors.RESET}")
                clear_screen()
                print(BANNER)
        else:
            print(f"  {Colors.RED}✘ Opsi tidak valid. Pilih 0-6.{Colors.RESET}")


if __name__ == "__main__":
    main()
