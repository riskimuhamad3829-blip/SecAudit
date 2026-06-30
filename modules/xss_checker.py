"""
modules/xss_checker.py - Cross-Site Scripting (XSS) Checker
=============================================================
Memeriksa kerentanan Reflected XSS pada parameter URL.
Metode: Mengirim payload XSS umum dan memeriksa apakah payload
tersebut ter-reflect (muncul kembali) di respons tanpa encoding.

PENTING: Modul ini TIDAK melakukan eksploitasi.
Hanya mendeteksi apakah input ter-reflect tanpa sanitasi.
"""

import os
import sys
import requests
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Colors, DEFAULT_TIMEOUT, USER_AGENT, WORDLIST_DIR
from logger import (
    setup_logger, save_report, print_section,
    print_result, print_table
)

log = setup_logger("secaudit.xss_checker")


def _load_payloads() -> list[str]:
    """Memuat payload XSS dari file wordlist."""
    payload_file = os.path.join(WORDLIST_DIR, "xss_payloads.txt")
    try:
        with open(payload_file, "r", encoding="utf-8") as f:
            payloads = [line.strip() for line in f if line.strip()]
        log.info(f"Dimuat {len(payloads)} payload XSS dari {payload_file}")
        return payloads
    except FileNotFoundError:
        log.warning(f"File payload tidak ditemukan: {payload_file}")
        return [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "'\"><script>alert('XSS')</script>",
        ]


def run(target_url: str) -> list[dict]:
    """
    Menjalankan pemeriksaan Reflected XSS pada URL target.

    Args:
        target_url: URL dengan parameter GET untuk diuji

    Returns:
        List dict berisi temuan kerentanan
    """
    print_section("XSS (Cross-Site Scripting) Checker")
    print(f"  {Colors.DIM}Target: {target_url}{Colors.RESET}")

    results = []
    headers = {"User-Agent": USER_AGENT}

    # Parse URL dan ekstrak parameter
    parsed = urlparse(target_url)
    params = parse_qs(parsed.query, keep_blank_values=True)

    if not params:
        print_result("warning", "URL tidak memiliki parameter GET untuk diuji.")
        print(f"  {Colors.DIM}Contoh: https://example.com/search?q=test{Colors.RESET}")
        log.warning(f"Tidak ada parameter GET pada URL: {target_url}")
        return results

    print(f"  {Colors.INFO}Parameter ditemukan: {', '.join(params.keys())}{Colors.RESET}")

    payloads = _load_payloads()
    total_tests = len(params) * len(payloads)
    tested = 0
    table_rows = []

    print(f"\n  {Colors.INFO}Menjalankan {total_tests} tes...{Colors.RESET}\n")

    for param_name, original_values in params.items():
        original_value = original_values[0] if original_values else ""

        for payload in payloads:
            tested += 1

            # Buat URL dengan payload XSS
            test_params = params.copy()
            test_params[param_name] = [payload]

            new_query = urlencode(test_params, doseq=True)
            test_url = urlunparse(parsed._replace(query=new_query))

            try:
                resp = requests.get(
                    test_url, headers=headers,
                    timeout=DEFAULT_TIMEOUT, verify=False,
                    allow_redirects=True
                )

                # Periksa apakah payload ter-reflect di respons
                # (tanpa encoding — indikasi XSS)
                if payload in resp.text:
                    status_label = f"{Colors.RED}RENTAN{Colors.RESET}"
                    finding = {
                        "title": f"Reflected XSS pada parameter '{param_name}'",
                        "status": "RENTAN",
                        "detail": (
                            f"Payload ter-reflect tanpa encoding:\n"
                            f"      Payload: {payload}"
                        ),
                        "recommendation": (
                            "Terapkan output encoding (HTML entity encoding). "
                            "Gunakan Content-Security-Policy header. "
                            "Validasi dan sanitasi semua input pengguna."
                        ),
                    }
                    results.append(finding)
                    table_rows.append([param_name, payload[:35], status_label])
                    print_result("danger",
                        f"Parameter '{param_name}' - Payload ter-reflect!")
                    log.warning(
                        f"Reflected XSS terdeteksi: param={param_name}, "
                        f"payload={payload[:50]}"
                    )
                else:
                    # Periksa apakah payload ter-encode parsial
                    # (beberapa karakter lolos tapi tidak semua)
                    partial_markers = ["<script>", "onerror=", "onload=", "javascript:"]
                    for marker in partial_markers:
                        if marker in payload.lower() and marker in resp.text.lower():
                            status_label = f"{Colors.YELLOW}PERLU REVIEW{Colors.RESET}"
                            finding = {
                                "title": f"Encoding parsial pada parameter '{param_name}'",
                                "status": "PERLU REVIEW",
                                "detail": (
                                    f"Sebagian payload muncul di respons:\n"
                                    f"      Marker: {marker}"
                                ),
                                "recommendation": (
                                    "Periksa secara manual apakah encoding sudah "
                                    "diterapkan dengan benar pada semua konteks output."
                                ),
                            }
                            results.append(finding)
                            table_rows.append([param_name, marker, status_label])
                            break

            except requests.Timeout:
                log.debug(f"Timeout: {payload[:30]}")
            except requests.RequestException as e:
                log.debug(f"Request error: {e}")

            # Progress
            if tested % 10 == 0:
                pct = int((tested / total_tests) * 100)
                print(f"\r  {Colors.DIM}Progress: {tested}/{total_tests} ({pct}%){Colors.RESET}", end="")

    print(f"\r  {Colors.DIM}Progress: {total_tests}/{total_tests} (100%){Colors.RESET}")

    # Ringkasan
    print_section("Ringkasan XSS Check")

    if table_rows:
        print_table(["Parameter", "Payload/Marker", "Status"], table_rows)
    else:
        print_result("ok", "Tidak ada indikasi Reflected XSS yang terdeteksi.")

    if results:
        report_path = save_report("xss_checker", target_url, results)
        print(f"\n  {Colors.INFO}📄 Laporan disimpan: {report_path}{Colors.RESET}")

    print(f"\n  {Colors.DIM}Total tes: {total_tests} | Temuan: {len(results)}{Colors.RESET}")
    return results
