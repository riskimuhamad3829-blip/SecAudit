"""
modules/header_security.py - HTTP Security Header Checker
============================================================
Memeriksa keberadaan dan konfigurasi header keamanan HTTP
pada target URL. Memberikan rekomendasi untuk header yang
hilang atau salah dikonfigurasi.

Modul ini bersifat pasif — hanya membaca header respons HTTP.
"""

import os
import sys
import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import (
    Colors, DEFAULT_TIMEOUT, USER_AGENT,
    SECURITY_HEADERS, HEADER_DESCRIPTIONS
)
from logger import (
    setup_logger, save_report, print_section,
    print_result, print_table
)

log = setup_logger("secaudit.header_security")


def _analyze_header(name: str, value: str | None) -> dict:
    """
    Menganalisis satu header keamanan.

    Args:
        name: Nama header
        value: Nilai header (None jika tidak ada)

    Returns:
        Dict berisi hasil analisis
    """
    info = HEADER_DESCRIPTIONS.get(name, {})
    desc = info.get("desc", "Header keamanan")
    recommendation = info.get("recommendation", "Tambahkan header ini")

    if value is None:
        return {
            "title": f"Header '{name}' tidak ditemukan",
            "status": "TIDAK ADA",
            "detail": f"Deskripsi: {desc}",
            "recommendation": recommendation,
        }

    # Analisis nilai header untuk konfigurasi yang lemah
    warnings = []

    if name == "Strict-Transport-Security":
        if "max-age=0" in value.lower():
            warnings.append("max-age=0 menonaktifkan HSTS")
        elif "max-age" in value.lower():
            try:
                max_age = int(value.lower().split("max-age=")[1].split(";")[0].strip())
                if max_age < 31536000:
                    warnings.append(f"max-age terlalu pendek ({max_age}s), disarankan minimal 31536000")
            except (ValueError, IndexError):
                pass
        if "includesubdomains" not in value.lower():
            warnings.append("Disarankan menambahkan includeSubDomains")

    elif name == "X-Frame-Options":
        valid_values = ["deny", "sameorigin"]
        if value.lower().strip() not in valid_values:
            warnings.append(f"Nilai tidak standar: '{value}'. Gunakan DENY atau SAMEORIGIN")

    elif name == "X-Content-Type-Options":
        if value.lower().strip() != "nosniff":
            warnings.append(f"Nilai harus 'nosniff', ditemukan: '{value}'")

    elif name == "Content-Security-Policy":
        if "unsafe-inline" in value.lower():
            warnings.append("Mengandung 'unsafe-inline' — mengurangi perlindungan XSS")
        if "unsafe-eval" in value.lower():
            warnings.append("Mengandung 'unsafe-eval' — mengurangi perlindungan XSS")
        if "*" in value:
            warnings.append("Mengandung wildcard '*' — terlalu permisif")

    elif name == "Referrer-Policy":
        weak_policies = ["unsafe-url", "no-referrer-when-downgrade"]
        if value.lower().strip() in weak_policies:
            warnings.append(f"Policy '{value}' terlalu permisif")

    if warnings:
        return {
            "title": f"Header '{name}' perlu perbaikan",
            "status": "LEMAH",
            "detail": f"Nilai: {value}\n      Masalah: {'; '.join(warnings)}",
            "recommendation": recommendation,
        }

    return {
        "title": f"Header '{name}' terkonfigurasi",
        "status": "OK",
        "detail": f"Nilai: {value}",
        "recommendation": None,
    }


def run(target_url: str) -> list[dict]:
    """
    Menjalankan pemeriksaan header keamanan HTTP.

    Args:
        target_url: URL target untuk diperiksa

    Returns:
        List dict berisi temuan
    """
    print_section("HTTP Security Header Checker")
    print(f"  {Colors.DIM}Target: {target_url}{Colors.RESET}\n")

    results = []
    headers = {"User-Agent": USER_AGENT}

    try:
        resp = requests.get(
            target_url, headers=headers,
            timeout=DEFAULT_TIMEOUT, verify=False,
            allow_redirects=True
        )
        log.info(f"Response {resp.status_code} dari {target_url}")
    except requests.RequestException as e:
        print_result("danger", f"Gagal menghubungi target: {e}")
        log.error(f"Request gagal: {e}")
        return results

    # Tampilkan info respons dasar
    print(f"  {Colors.INFO}Status Code : {resp.status_code}{Colors.RESET}")
    print(f"  {Colors.INFO}Server      : {resp.headers.get('Server', 'Tidak terdeteksi')}{Colors.RESET}")
    print(f"  {Colors.INFO}Powered-By  : {resp.headers.get('X-Powered-By', 'Tidak terdeteksi')}{Colors.RESET}")
    print()

    # Periksa apakah Server atau X-Powered-By mengekspos info
    server_header = resp.headers.get("Server")
    if server_header and any(v in server_header.lower() for v in ["apache/", "nginx/", "iis/"]):
        finding = {
            "title": "Header 'Server' mengekspos versi software",
            "status": "INFO",
            "detail": f"Nilai: {server_header}",
            "recommendation": "Sembunyikan versi server untuk mengurangi informasi yang tersedia bagi penyerang.",
        }
        results.append(finding)
        print_result("warning", f"Server mengekspos versi: {server_header}")

    powered_by = resp.headers.get("X-Powered-By")
    if powered_by:
        finding = {
            "title": "Header 'X-Powered-By' mengekspos teknologi",
            "status": "INFO",
            "detail": f"Nilai: {powered_by}",
            "recommendation": "Hapus header X-Powered-By untuk mengurangi fingerprinting.",
        }
        results.append(finding)
        print_result("warning", f"X-Powered-By mengekspos: {powered_by}")

    # Periksa setiap header keamanan
    table_rows = []
    ok_count = 0
    missing_count = 0
    weak_count = 0

    for header_name in SECURITY_HEADERS:
        header_value = resp.headers.get(header_name)
        analysis = _analyze_header(header_name, header_value)

        if analysis["status"] == "OK":
            icon = f"{Colors.GREEN}✔ ADA{Colors.RESET}"
            ok_count += 1
        elif analysis["status"] == "LEMAH":
            icon = f"{Colors.YELLOW}⚠ LEMAH{Colors.RESET}"
            results.append(analysis)
            weak_count += 1
        else:
            icon = f"{Colors.RED}✘ TIDAK ADA{Colors.RESET}"
            results.append(analysis)
            missing_count += 1

        table_rows.append([header_name, icon])

    # Tampilkan tabel hasil
    print_section("Hasil Pemeriksaan Header")
    print_table(["Header", "Status"], table_rows)

    # Skor keamanan
    total = len(SECURITY_HEADERS)
    score = int((ok_count / total) * 100) if total > 0 else 0

    print(f"\n  {Colors.BOLD}Skor Header Keamanan: ", end="")
    if score >= 80:
        print(f"{Colors.GREEN}{score}%{Colors.RESET}")
    elif score >= 50:
        print(f"{Colors.YELLOW}{score}%{Colors.RESET}")
    else:
        print(f"{Colors.RED}{score}%{Colors.RESET}")

    print(f"  {Colors.GREEN}✔ Terkonfigurasi : {ok_count}{Colors.RESET}")
    print(f"  {Colors.YELLOW}⚠ Lemah          : {weak_count}{Colors.RESET}")
    print(f"  {Colors.RED}✘ Tidak Ada      : {missing_count}{Colors.RESET}")

    # Simpan laporan
    if results:
        report_path = save_report("header_security", target_url, results)
        print(f"\n  {Colors.INFO}📄 Laporan disimpan: {report_path}{Colors.RESET}")

    return results
