"""
modules/directory_checker.py - Directory / Path Enumeration Checker
=====================================================================
Memeriksa keberadaan direktori dan file sensitif pada web server.
Metode: Mengirim request GET ke path dari wordlist dan memeriksa
status code respons.

PENTING: Modul ini hanya memeriksa keberadaan path,
TIDAK mengakses atau mengunduh konten apa pun.
"""

import os
import sys
import requests
from urllib.parse import urljoin
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import Colors, DEFAULT_TIMEOUT, USER_AGENT, WORDLIST_DIR, DEFAULT_THREADS
from logger import (
    setup_logger, save_report, print_section,
    print_result, print_table
)

log = setup_logger("secaudit.directory_checker")

# Status code yang menandakan path ditemukan
FOUND_STATUS_CODES = {200, 201, 204, 301, 302, 307, 308, 401, 403}


def _load_wordlist() -> list[str]:
    """Memuat daftar direktori dari file wordlist."""
    wordlist_file = os.path.join(WORDLIST_DIR, "directories.txt")
    try:
        with open(wordlist_file, "r", encoding="utf-8") as f:
            paths = [line.strip() for line in f if line.strip() and not line.startswith("#")]
        log.info(f"Dimuat {len(paths)} path dari {wordlist_file}")
        return paths
    except FileNotFoundError:
        log.warning(f"Wordlist tidak ditemukan: {wordlist_file}")
        return ["admin", "login", "robots.txt", ".env", ".git", "wp-admin"]


def _check_path(base_url: str, path: str, headers: dict) -> dict | None:
    """
    Memeriksa satu path pada target.

    Args:
        base_url: URL dasar target
        path: Path yang akan diperiksa
        headers: Header HTTP untuk request

    Returns:
        Dict berisi hasil jika path ditemukan, None jika tidak
    """
    url = urljoin(base_url.rstrip("/") + "/", path)

    try:
        resp = requests.get(
            url, headers=headers,
            timeout=DEFAULT_TIMEOUT, verify=False,
            allow_redirects=False
        )

        if resp.status_code in FOUND_STATUS_CODES:
            # Tentukan tingkat keparahan berdasarkan jenis temuan
            sensitive_paths = [
                ".env", ".git", ".htpasswd", "config.php", "config.yml",
                "phpinfo.php", "info.php", "server-status", "server-info",
                ".htaccess", "wp-config.php", "database", "backup"
            ]

            auth_paths = ["admin", "administrator", "login", "dashboard",
                          "cpanel", "phpmyadmin", "adminer", "console"]

            if any(s in path.lower() for s in sensitive_paths):
                severity = "TINGGI"
            elif resp.status_code == 403:
                severity = "INFO"
            elif any(a in path.lower() for a in auth_paths):
                severity = "SEDANG"
            else:
                severity = "RENDAH"

            # Deskripsi status code
            status_desc = {
                200: "OK (Dapat diakses)",
                301: "Redirect Permanen",
                302: "Redirect Sementara",
                307: "Redirect Sementara",
                308: "Redirect Permanen",
                401: "Memerlukan Autentikasi",
                403: "Akses Ditolak (Forbidden)",
            }

            return {
                "path": path,
                "url": url,
                "status_code": resp.status_code,
                "status_desc": status_desc.get(resp.status_code, str(resp.status_code)),
                "content_length": len(resp.content),
                "severity": severity,
            }

    except requests.Timeout:
        log.debug(f"Timeout pada path: {path}")
    except requests.RequestException as e:
        log.debug(f"Error pada path {path}: {e}")

    return None


def run(target_url: str) -> list[dict]:
    """
    Menjalankan enumerasi direktori pada target URL.

    Args:
        target_url: URL dasar target (contoh: https://example.com)

    Returns:
        List dict berisi temuan
    """
    print_section("Directory / Path Checker")
    print(f"  {Colors.DIM}Target: {target_url}{Colors.RESET}")

    results = []
    headers = {"User-Agent": USER_AGENT}
    wordlist = _load_wordlist()

    print(f"  {Colors.INFO}Wordlist : {len(wordlist)} path{Colors.RESET}")
    print(f"  {Colors.INFO}Threads  : {DEFAULT_THREADS}{Colors.RESET}")
    print(f"\n  {Colors.DIM}Memulai scanning...{Colors.RESET}\n")

    # Verifikasi target bisa diakses
    try:
        test_resp = requests.get(
            target_url, headers=headers,
            timeout=DEFAULT_TIMEOUT, verify=False
        )
        log.info(f"Target accessible: {test_resp.status_code}")
    except requests.RequestException as e:
        print_result("danger", f"Gagal menghubungi target: {e}")
        log.error(f"Target tidak bisa diakses: {e}")
        return results

    found_items = []
    checked = 0
    total = len(wordlist)

    # Gunakan thread pool untuk scanning paralel
    with ThreadPoolExecutor(max_workers=DEFAULT_THREADS) as executor:
        futures = {
            executor.submit(_check_path, target_url, path, headers): path
            for path in wordlist
        }

        for future in as_completed(futures):
            checked += 1
            result = future.result()

            if result:
                found_items.append(result)

                # Warna berdasarkan severity
                if result["severity"] == "TINGGI":
                    print_result("danger",
                        f"/{result['path']} → {result['status_code']} "
                        f"({result['status_desc']}) [{result['severity']}]")
                elif result["severity"] == "SEDANG":
                    print_result("warning",
                        f"/{result['path']} → {result['status_code']} "
                        f"({result['status_desc']}) [{result['severity']}]")
                else:
                    print_result("info",
                        f"/{result['path']} → {result['status_code']} "
                        f"({result['status_desc']})")

            # Progress
            if checked % 10 == 0:
                pct = int((checked / total) * 100)
                print(f"\r  {Colors.DIM}Progress: {checked}/{total} ({pct}%){Colors.RESET}", end="")

    print(f"\r  {Colors.DIM}Progress: {total}/{total} (100%){Colors.RESET}")

    # Ringkasan
    print_section("Ringkasan Directory Check")

    if found_items:
        # Sortir berdasarkan severity
        severity_order = {"TINGGI": 0, "SEDANG": 1, "RENDAH": 2, "INFO": 3}
        found_items.sort(key=lambda x: severity_order.get(x["severity"], 4))

        table_rows = []
        for item in found_items:
            if item["severity"] == "TINGGI":
                sev_colored = f"{Colors.RED}{item['severity']}{Colors.RESET}"
            elif item["severity"] == "SEDANG":
                sev_colored = f"{Colors.YELLOW}{item['severity']}{Colors.RESET}"
            else:
                sev_colored = f"{Colors.CYAN}{item['severity']}{Colors.RESET}"

            table_rows.append([
                f"/{item['path']}",
                str(item["status_code"]),
                sev_colored
            ])

            # Tambahkan ke results untuk laporan
            results.append({
                "title": f"Path ditemukan: /{item['path']}",
                "status": item["severity"],
                "detail": (
                    f"URL: {item['url']}\n"
                    f"      Status: {item['status_code']} ({item['status_desc']})\n"
                    f"      Ukuran: {item['content_length']} bytes"
                ),
                "recommendation": (
                    "Pastikan path ini memang perlu diekspos secara publik. "
                    "Hapus atau lindungi file/direktori sensitif."
                    if item["severity"] in ("TINGGI", "SEDANG")
                    else None
                ),
            })

        print_table(["Path", "Status", "Severity"], table_rows)
    else:
        print_result("ok", "Tidak ada path sensitif yang ditemukan.")

    # Simpan laporan
    if results:
        report_path = save_report("directory_checker", target_url, results)
        print(f"\n  {Colors.INFO}📄 Laporan disimpan: {report_path}{Colors.RESET}")

    print(f"\n  {Colors.DIM}Total diperiksa: {total} | Ditemukan: {len(found_items)}{Colors.RESET}")
    return results
