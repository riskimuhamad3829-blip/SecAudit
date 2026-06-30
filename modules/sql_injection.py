"""
modules/sql_injection.py - SQL Injection Checker
==================================================
Memeriksa kerentanan SQL Injection pada parameter URL.
Metode: Mengirim payload uji ke parameter GET dan menganalisis
respons untuk mendeteksi pesan error SQL yang terekspos.

PENTING: Modul ini TIDAK melakukan eksploitasi.
Hanya mendeteksi indikasi kerentanan berdasarkan pola error.
"""

import os
import sys
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

# Tambahkan parent directory ke path agar bisa import config
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Colors, DEFAULT_TIMEOUT, USER_AGENT, WORDLIST_DIR
from logger import (
    setup_logger, save_report, print_section,
    print_result, print_table
)

# Logger untuk modul ini
log = setup_logger("secaudit.sql_injection")

# ──────────────────────────────────────────────
# Pola error SQL yang menandakan kerentanan
# ──────────────────────────────────────────────
SQL_ERROR_PATTERNS = [
    # MySQL
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "mysql_fetch",
    "mysql_num_rows",
    "mysql_query",
    # PostgreSQL
    "pg_query",
    "pg_exec",
    "postgresql",
    "valid postgresql result",
    # MSSQL
    "microsoft sql server",
    "mssql_query",
    "odbc sql server driver",
    "unclosed quotation mark after the character string",
    # SQLite
    "sqlite3.operationalerror",
    "sqlite_error",
    "unrecognized token",
    # Oracle
    "ora-01756",
    "ora-00933",
    "oracle error",
    "quoted string not properly terminated",
    # Umum
    "sql syntax",
    "sql error",
    "syntax error",
    "database error",
    "db error",
    "warning: odbc",
]


def _load_payloads() -> list[str]:
    """Memuat payload SQL dari file wordlist."""
    payload_file = os.path.join(WORDLIST_DIR, "sql_payloads.txt")
    try:
        with open(payload_file, "r", encoding="utf-8") as f:
            payloads = [line.strip() for line in f if line.strip()]
        log.info(f"Dimuat {len(payloads)} payload SQL dari {payload_file}")
        return payloads
    except FileNotFoundError:
        log.warning(f"File payload tidak ditemukan: {payload_file}")
        # Fallback payload minimal
        return ["' OR '1'='1", '" OR "1"="1', "' OR 1=1 --"]


def _check_sql_errors(response_text: str) -> list[str]:
    """
    Memeriksa apakah respons mengandung pola error SQL.

    Args:
        response_text: Teks respons HTTP

    Returns:
        List pola error yang ditemukan
    """
    found = []
    lower_text = response_text.lower()
    for pattern in SQL_ERROR_PATTERNS:
        if pattern in lower_text:
            found.append(pattern)
    return found


def run(target_url: str) -> list[dict]:
    """
    Menjalankan pemeriksaan SQL Injection pada URL target.

    Args:
        target_url: URL dengan parameter GET untuk diuji
                    (contoh: https://example.com/page?id=1)

    Returns:
        List dict berisi temuan kerentanan
    """
    print_section("SQL Injection Checker")
    print(f"  {Colors.DIM}Target: {target_url}{Colors.RESET}")

    results = []
    headers = {"User-Agent": USER_AGENT}

    # Parse URL dan ekstrak parameter
    parsed = urlparse(target_url)
    params = parse_qs(parsed.query, keep_blank_values=True)

    if not params:
        print_result("warning", "URL tidak memiliki parameter GET untuk diuji.")
        print(f"  {Colors.DIM}Contoh URL yang valid: https://example.com/page?id=1{Colors.RESET}")
        log.warning(f"Tidak ada parameter GET pada URL: {target_url}")
        return results

    print(f"  {Colors.INFO}Parameter ditemukan: {', '.join(params.keys())}{Colors.RESET}")
    print(f"  {Colors.DIM}Memuat payload...{Colors.RESET}")

    payloads = _load_payloads()

    # Ambil respons baseline (tanpa payload)
    try:
        baseline_resp = requests.get(
            target_url, headers=headers, timeout=DEFAULT_TIMEOUT, verify=False
        )
        baseline_length = len(baseline_resp.text)
        log.info(f"Baseline response: {baseline_resp.status_code}, {baseline_length} bytes")
    except requests.RequestException as e:
        print_result("danger", f"Gagal menghubungi target: {e}")
        log.error(f"Request gagal ke {target_url}: {e}")
        return results

    total_tests = len(params) * len(payloads)
    tested = 0
    table_rows = []

    print(f"\n  {Colors.INFO}Menjalankan {total_tests} tes...{Colors.RESET}\n")

    # Uji setiap parameter dengan setiap payload
    for param_name, original_values in params.items():
        original_value = original_values[0] if original_values else ""

        for payload in payloads:
            tested += 1

            # Buat URL dengan payload yang diinjeksi
            test_params = params.copy()
            test_params[param_name] = [original_value + payload]

            # Rekonstruksi URL
            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                resp = requests.get(
                    test_url, headers=headers,
                    timeout=DEFAULT_TIMEOUT, verify=False,
                    allow_redirects=False
                )

                # Periksa pola error SQL di respons
                errors_found = _check_sql_errors(resp.text)

                # Periksa perbedaan signifikan pada panjang respons
                length_diff = abs(len(resp.text) - baseline_length)
                significant_change = length_diff > (baseline_length * 0.3)

                if errors_found:
                    status_label = f"{Colors.RED}RENTAN{Colors.RESET}"
                    finding = {
                        "title": f"Potensi SQL Injection pada parameter '{param_name}'",
                        "status": "RENTAN",
                        "detail": (
                            f"Payload: {payload}\n"
                            f"      Pola error terdeteksi: {', '.join(errors_found)}"
                        ),
                        "recommendation": (
                            "Gunakan parameterized queries / prepared statements. "
                            "Validasi dan sanitasi input pengguna."
                        ),
                    }
                    results.append(finding)
                    table_rows.append([param_name, payload[:30], status_label])
                    print_result("danger",
                        f"Parameter '{param_name}' - Error SQL terdeteksi: {errors_found[0]}")
                    log.warning(
                        f"SQLi terdeteksi: param={param_name}, "
                        f"payload={payload}, errors={errors_found}"
                    )
                elif significant_change:
                    status_label = f"{Colors.YELLOW}PERLU REVIEW{Colors.RESET}"
                    finding = {
                        "title": f"Perubahan signifikan pada parameter '{param_name}'",
                        "status": "PERLU REVIEW",
                        "detail": (
                            f"Payload: {payload}\n"
                            f"      Perbedaan ukuran respons: {length_diff} bytes"
                        ),
                        "recommendation": (
                            "Investigasi lebih lanjut secara manual. "
                            "Pastikan input divalidasi dengan benar."
                        ),
                    }
                    results.append(finding)
                    table_rows.append([param_name, payload[:30], status_label])

            except requests.Timeout:
                log.debug(f"Timeout pada payload: {payload[:30]}...")
            except requests.RequestException as e:
                log.debug(f"Request error: {e}")

            # Progress indicator setiap 10 tes
            if tested % 10 == 0:
                pct = int((tested / total_tests) * 100)
                print(f"\r  {Colors.DIM}Progress: {tested}/{total_tests} ({pct}%){Colors.RESET}", end="")

    print(f"\r  {Colors.DIM}Progress: {total_tests}/{total_tests} (100%){Colors.RESET}")

    # Tampilkan ringkasan
    print_section("Ringkasan SQL Injection")

    if table_rows:
        print_table(["Parameter", "Payload", "Status"], table_rows)
    else:
        print_result("ok", "Tidak ada indikasi SQL Injection yang terdeteksi.")

    # Simpan laporan
    if results:
        report_path = save_report("sql_injection", target_url, results)
        print(f"\n  {Colors.INFO}📄 Laporan disimpan: {report_path}{Colors.RESET}")

    print(f"\n  {Colors.DIM}Total tes: {total_tests} | Temuan: {len(results)}{Colors.RESET}")
    return results
